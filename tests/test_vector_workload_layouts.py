"""Portable arithmetic rosters: wire layout, timing receipts, and workload identity."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.shard_plan import DurationHistory, ShardPlan, load_shard_plan
from pkcs11_check.core.vector_partition import vector_id
from tests.test_shard_plan import _build
from tests.test_shard_plan_merge import _planned_shard
from tests.test_vector_checks import KEEP, POLICY, RECORD, _merge
from tests.test_vector_costs import tree

_ADD = "arithmetic/test_addition.py"
_MULTIPLY = "arithmetic/test_multiplication.py"
_FILES = (_ADD, _MULTIPLY)
_WIDE = "wide-stripe-v1"


def _rows(path: str, count: int) -> tuple[str, ...]:
    return tuple(f"{path}::test_value[{i:02d}]" for i in range(count))


def _plan(
    root: Path,
    algorithm: str,
    history: DurationHistory = DurationHistory("absent", None, None),
) -> ShardPlan:
    addition, multiplication = _rows(_ADD, 19), _rows(_MULTIPLY, 13)
    roster = addition + multiplication
    plan = _build(
        root / "plan",
        num_shards=3,
        eligible=roster,
        admitted=roster,
        selected=roster,
        exclusions={},
        affinity_groups=((_ADD, addition), (_MULTIPLY, multiplication)),
        vector_files=_FILES,
        vector_algorithm=algorithm,
        duration_history=history,
    )
    assert load_shard_plan(root / "plan") == plan
    return plan


def _owners(plan: ShardPlan) -> dict[str, int]:
    pairs = [(node, shard.shard_id) for shard in plan.shards for node in shard.nodeids]
    assert tuple(sorted(node for node, _ in pairs)) == plan.admitted
    assert len({node for node, _ in pairs}) == len(pairs)
    return dict(pairs)


def _attempts(root: Path, plan: ShardPlan, absent: set[str]) -> list[Path]:
    def events(node: str) -> Iterator[dict[str, Any]]:
        skipped = node in absent
        measure = {
            "schema": 1,
            "id": vector_id(node),
            "stage": "unsupported" if skipped else "checked",
            "reason": {"kind": "mechanism-not-advertised", "name": "CKM_ABSENT", "id": 9}
            if skipped
            else None,
        }
        for phase in ("setup", "call", "teardown"):
            yield {
                "$report_type": "TestReport",
                "nodeid": node,
                "when": phase,
                "outcome": "skipped" if skipped and phase == "call" else "passed",
                "duration": 0.001,
                "user_properties": [["pkcs11_vector", measure]] if phase == "call" else [],
            }

    return [
        _planned_shard(
            root,
            plan,
            shard.shard_id,
            outcomes={node: "skipped" if node in absent else "passed" for node in shard.nodeids},
            report_rows=[row for node in shard.nodeids for row in events(node)],
        )
        for shard in plan.shards
    ]


@pytest.mark.parametrize("receipts", [(None, "e"), ("e", None), ("e", "f")])
def test_ignored_history_is_not_workload_for_either_consumer(
    tmp_path: Path, receipts: tuple[str | None, str | None]
) -> None:
    def history(mark: str | None) -> DurationHistory:
        if mark is None:
            return DurationHistory("absent", None, None)
        return DurationHistory("ignored", mark * 64, "file history is not a vector cost model")

    base, current = tmp_path / "base", tmp_path / "current"
    prior = _plan(base, _WIDE, history(receipts[0]))
    plan = _plan(current, _WIDE, history(receipts[1]))
    assert prior.shards == plan.shards and prior.admitted == plan.admitted
    assert prior.transport_id != plan.transport_id
    recorded = _merge(base, _attempts(base, prior, set()), RECORD)["vector_checks"]
    reference = base / "out" / POLICY
    block = _merge(
        current,
        _attempts(current, plan, set()),
        KEEP,
        str(reference),
        "--project-vector-costs",
        str(base / "plan"),
    )
    checks = block["vector_checks"]
    assert checks["status"] == "preserved" and checks["retained"] == len(plan.admitted)
    assert checks["scope_sha256"] == recorded["scope_sha256"]
    projection = block["vector_cost_projection"]
    assert projection["status"] == "projected", projection
    assert projection["source_transport_id"] == plan.transport_id
    assert projection["target_transport_id"] == prior.transport_id
    assert sum(shard["checked"]["count"] for shard in projection["shards"]) == len(plan.admitted)


@pytest.mark.parametrize("layout", ["digit-sum-v1", "pair-minimax-v1"])
def test_named_layout_change_preserves_exact_positive_ids(tmp_path: Path, layout: str) -> None:
    base, current = tmp_path / "base", tmp_path / "current"
    prior, plan = _plan(base, _WIDE), _plan(current, layout)
    assert prior.vector_algorithm == _WIDE and plan.vector_algorithm == layout
    assert prior.admitted == plan.admitted and prior.plan_id != plan.plan_id
    assert len(prior.shards) == len(plan.shards) == 3
    first, next_ = _owners(prior), _owners(plan)
    moved = [node for node in prior.admitted if first[node] != next_[node]]
    assert len(moved) >= 2
    absent = {moved[0], moved[-1]}
    recorded = _merge(base, _attempts(base, prior, absent), RECORD)["vector_checks"]
    reference = base / "out" / POLICY
    original = tree(reference.parent)
    attempts = _attempts(current, plan, absent)
    block = _merge(current, list(reversed(attempts)), KEEP, str(reference), RECORD)
    checks = block["vector_checks"]
    assert checks["status"] == "preserved" and checks["scope_sha256"] == recorded["scope_sha256"]
    assert checks["retained"] == len(plan.admitted) - len(absent)
    assert checks["lost"] == checks["gained"] == 0
    rows = [
        json.loads(line)
        for line in (current / "out" / "vector-coverage.jsonl").read_bytes().splitlines()
    ]
    assert {row["nodeid"]: row["shard_id"] for row in rows} == next_
    assert {row["nodeid"] for row in rows if row["reference_positive"]} == set(
        plan.admitted
    ) - absent
    assert {row["nodeid"] for row in rows if not row["reference_positive"]} == absent
    assert tree(reference.parent) == original
