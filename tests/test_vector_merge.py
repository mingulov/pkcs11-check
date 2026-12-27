"""Strict vector merge through native, self-consistent synthetic worker artifacts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.shard_execution import RECEIPT_FILENAME
from pkcs11_check.core.shard_plan import ShardPlan
from pkcs11_check.core.vector_partition import vector_id
from tests.test_shard_plan_merge import _merge_cli, _planned_shard
from tests.test_vector_shard_plan import FILE, vector_plan


def reports(plan: ShardPlan, i: int) -> list[dict[str, Any]]:
    rows = []
    for node in plan.shards[i].nodeids:
        proof = []
        if node.startswith(FILE + "::"):
            proof = [
                [
                    "pkcs11_vector",
                    {"schema": 1, "id": vector_id(node), "stage": "checked", "reason": None},
                ]
            ]
        for when in ("setup", "call", "teardown"):
            rows.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": node,
                    "when": when,
                    "outcome": "passed",
                    "duration": 0.001,
                    "user_properties": proof if when == "call" else [],
                }
            )
    return rows


def merge(tmp_path: Path, *workers: Path, code: int = 0) -> dict[str, Any]:
    out = tmp_path / "merged"
    result = _merge_cli(
        ["--plan", str(tmp_path / "plan"), *(str(w) for w in workers), "-o", str(out)]
    )
    assert result.exit_code == code, (result.exception, result.output)
    if code == 2:
        assert "refusing to replace non-empty output" not in result.output
        assert (out / "sentinel").read_bytes() == b"previous"
        return {}
    return json.loads((out / "results.json").read_bytes())


def rows(tmp_path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(x)
        for x in (tmp_path / "merged" / "vector-coverage.jsonl").read_bytes().splitlines()
    ]


@pytest.mark.parametrize("kind", ["missing", "started", "interrupted", "excluded"])
def test_silent_workers_never_count_as_attempts(tmp_path: Path, kind: str) -> None:
    plan = vector_plan(tmp_path / "plan", 2, 4)
    workers = [_planned_shard(tmp_path, plan, 0, report_rows=reports(plan, 0))]
    if kind == "started":
        workers.append(_planned_shard(tmp_path, plan, 1, started_only=True))
    elif kind != "missing":
        workers.append(
            _planned_shard(
                tmp_path,
                plan,
                1,
                state="incomplete",
                unaccounted=plan.shards[1].nodeids[1:],
                report_rows=reports(plan, 1)[:3],
                worker_exit_code=1,
                terminal_reason="interrupted",
                public_exit_class="finding_or_incomplete",
                null_hashes=("report",) if kind == "excluded" else (),
            )
        )
    result = merge(tmp_path, *workers, code=1)
    summary = result["shards"]["plan"]["vector_coverage"]
    assert summary["planned"] == 4 and not summary["accounting_complete"]
    assert summary["attempted"] == summary["checked"] == 2
    assert result["summary"]["incomplete"]
    observed = rows(tmp_path)
    assert sorted(x["nodeid"] for x in observed) == list(plan.admitted)
    for row in observed:
        if row["shard_id"] == 1:
            assert row["attempted"] is row["checked"] is None
            assert row["phase_us"] == [None, None, None]
            assert row["state"] == ("missing" if kind == "missing" else "unfinished")


@pytest.mark.parametrize("torn", [False, True])
def test_a_crash_after_the_last_test_keeps_the_attempts(tmp_path: Path, torn: bool) -> None:
    """Every test of the shard has a result; a report that is cut off proves none of them."""
    plan = vector_plan(tmp_path / "plan", 2, 4)
    last = _planned_shard(
        tmp_path,
        plan,
        1,
        state="incomplete",
        report_rows=reports(plan, 1),
        report_tail_bytes=b'{"$report_type": "Test' if torn else b"",
        worker_exit_code=1,
        terminal_reason="cleanup_unknown",
        cleanup_evidence="unknown",
        completion_evidence="complete",
        public_exit_class="finding_or_incomplete",
    )
    first = _planned_shard(tmp_path, plan, 0, report_rows=reports(plan, 0))
    summary = merge(tmp_path, first, last, code=1)["shards"]["plan"]["vector_coverage"]
    assert summary["attempted"] == summary["checked"] == (2 if torn else 4)
    assert summary["accounting_complete"] is not torn


@pytest.mark.parametrize(
    "problem",
    [
        "duplicate_call",
        "missing_call",
        "foreign_call",
        "false_capability",
        "absent_proof",
        "other_proof",
        "duplicate_proof",
        "torn",
        "duplicate_key",
        "attempts",
        "alien_pool",
    ],
)
def test_resealed_contradictions_do_not_replace_prior_output(tmp_path: Path, problem: str) -> None:
    plan = vector_plan(tmp_path / "plan", 2, 6)
    first = _planned_shard(tmp_path, plan, 0, report_rows=reports(plan, 0))
    raw = reports(plan, 1)
    tail = b""
    call = raw[1]
    proof = call["user_properties"][0][1]
    if problem == "duplicate_call":
        raw.insert(2, call)
    elif problem == "missing_call":
        raw.pop(1)
    elif problem == "foreign_call":
        raw.append(reports(plan, 0)[1])
    elif problem == "false_capability":
        proof.update(
            stage="unsupported",
            reason={"kind": "mechanism-not-advertised", "name": "CKM_TEST", "id": 1},
        )
    elif problem == "absent_proof":
        call["user_properties"] = []
    elif problem == "other_proof":
        proof["id"] = vector_id(raw[4]["nodeid"])
    elif problem == "duplicate_proof":
        call["user_properties"] *= 2
    elif problem == "torn":
        tail = b'{"$report_type":'
    elif problem == "duplicate_key":
        tail = b'{"id":"a","id":"b"}\n'
    second = _planned_shard(tmp_path, plan, 1, report_rows=raw, report_tail_bytes=tail)
    supplied = [first, second]
    if problem == "attempts":
        supplied.append(
            _planned_shard(
                tmp_path, plan, 1, report_rows=raw, dir_name="retry", resource_id="other"
            )
        )
    if problem == "alien_pool":
        path = second / RECEIPT_FILENAME
        obj = json.loads(path.read_bytes())
        obj["runtime_equivalence_sha256"] = "f" * 64
        path.write_text(json.dumps(obj), encoding="utf-8")
    # A directory with just a sentinel refuses even a valid merge. Publish
    # a genuine prior bundle so that the input contradiction must be caught.
    baseline = _planned_shard(tmp_path, plan, 1, report_rows=reports(plan, 1), dir_name="baseline")
    prior = merge(tmp_path, first, baseline)
    assert prior["shards"]["plan"]["vector_coverage"]["fully_checked"]
    out = tmp_path / "merged"
    (out / "sentinel").write_bytes(b"previous")

    def snapshot() -> dict[Path, bytes]:
        return {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}

    before = snapshot()
    merge(tmp_path, *supplied, code=2)
    assert snapshot() == before


def test_one_chosen_retry_and_mixed_denominators(tmp_path: Path) -> None:
    plan = vector_plan(tmp_path / "plan", 2, 8, extra=5)
    first = _planned_shard(tmp_path, plan, 0, report_rows=reports(plan, 0))
    second = _planned_shard(tmp_path, plan, 1, report_rows=reports(plan, 1))
    path = second / RECEIPT_FILENAME
    obj = json.loads(path.read_bytes())
    obj["attempt_id"] = "retry-5"
    path.write_bytes(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode() + b"\n")
    result = merge(tmp_path, second, first)
    block = result["shards"]["plan"]
    assert result["summary"]["total"] == 13
    assert block["vector_coverage"]["planned"] == 8
    assert block["vector_coverage"]["fully_checked"]
    assert block["shards"][1]["receipt_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert len(rows(tmp_path)) == 8
    assert all(r["attempt_id"] == "retry-5" for r in rows(tmp_path) if r["shard_id"] == 1)
