"""Plan expectations, supplied attempts and usable results are separate facts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import shard_execution as se
from pkcs11_check.core.plan_shape import inspect_plan
from pkcs11_check.core.shard_plan import ShardPlan
from tests.test_shard_plan_merge import _merge_cli, _plan_file, _planned_shard
from tests.test_vector_merge import reports
from tests.test_vector_shard_plan import vector_plan


def _merge(root: Path, workers: list[Path], code: int) -> dict[str, Any]:
    out = root / "out"
    result = _merge_cli(["--plan", str(root / "plan"), "-o", str(out), *map(str, workers)])
    assert result.exit_code == code, (result.exception, result.output)
    return json.loads((out / "results.json").read_bytes())


@pytest.mark.parametrize("vectors", [False, True])
@pytest.mark.parametrize("state", ["complete", "lost", "started", "empty"])
def test_expected_pool_not_worker_evidence(tmp_path: Path, vectors: bool, state: str) -> None:
    plan = vector_plan(tmp_path / "plan", 2, 7) if vectors else _plan_file(tmp_path)[0]
    workers = {}
    for i in (1, 0):
        if state == "empty" or (state == "lost" and i == 0):
            continue
        workers[i] = _planned_shard(
            tmp_path,
            plan,
            i,
            started_only=state == "started" and i == 0,
            report_rows=reports(plan, i) if vectors else None,
        )
    data = _merge(tmp_path, list(workers.values()), int(state != "complete"))
    assert "provenance" not in data and "run" not in data
    assert data["summary"]["incomplete"] is (state != "complete")
    block = data["shards"]["plan"]
    assert block["expected_pool"] == inspect_plan(plan)["pool"]
    assert block["expected_pool"]["module_sha256"] == plan.module_sha256
    assert block["receipt_set"]["counts"]["supplied"] == len(workers)
    assert [r["shard_id"] for r in block["shards"]] == sorted(workers)
    for row in block["shards"]:
        i = row["shard_id"]
        raw = (workers[i] / se.RECEIPT_FILENAME).read_bytes()
        receipt = json.loads(raw)
        assert row["receipt_sha256"] == hashlib.sha256(raw).hexdigest()
        for key in (
            "attempt_id",
            "resource_id",
            "observed_module_sha256",
            "observed_count",
            "observed_digest",
        ):
            assert row[key] == receipt[key]
        if row["state"] == "started":
            assert row["observed_module_sha256"] is None and row["included"] is False
        else:
            assert row["observed_module_sha256"] == plan.module_sha256 and row["included"] is True


def _partial(
    root: Path, plan: ShardPlan, observed: str | None, code: int, roster: str = "same"
) -> Path:
    shard = plan.shards[1]
    ids = shard.nodeids
    reason = "interrupted" if code == 1 else "harness_error"
    status = "finding_or_incomplete" if code == 1 else "harness_or_config"
    worker = _planned_shard(
        root,
        plan,
        1,
        state="incomplete",
        started_only=True,
        terminal_reason=reason,
        worker_exit_code=code,
        public_exit_class=status,
        unaccounted=ids[1:],
        report_rows=reports(plan, 1)[:3] if plan.vector_files else None,
    )
    binding = se.ShardBinding(plan=plan, shard_index=1, attempt_id="att-1", resource_id="runner-1")
    files = {
        "report": "report.jsonl",
        "results": "results.json",
        "outcomes": "outcomes.jsonl",
        "diagnostics": "diagnostics.jsonl",
    }
    receipt = se.build_terminal_receipt(
        binding,
        state="incomplete",
        observed_module_sha256=observed,
        observed_count=None if roster == "absent" else len(ids) + int(roster == "count"),
        observed_digest=None
        if roster == "absent"
        else hashlib.sha256(b"other roster").hexdigest()
        if roster == "digest"
        else shard.node_digest,
        accounted_nodeids=ids[:1],
        unaccounted_nodeids=ids[1:],
        artifact_sha256={
            k: hashlib.sha256((worker / v).read_bytes()).hexdigest() for k, v in files.items()
        },
        completion_evidence="prefix",
        cleanup_evidence="unknown",
        terminal_reason=reason,
        public_exit_class=status,
        worker_exit_code=code,
    )
    se.write_shard_receipt(worker / se.RECEIPT_FILENAME, receipt)
    return worker


@pytest.mark.parametrize("identity", ["unobserved", "different", "same"])
@pytest.mark.parametrize("code", [1, 2])
def test_partial_prefix_requires_the_planned_module(
    tmp_path: Path, identity: str, code: int
) -> None:
    plan, _ = _plan_file(tmp_path)
    first, second = plan.shards
    good = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={first.nodeids[0]: "failed", first.nodeids[1]: "passed"},
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
    )
    other = hashlib.sha256(b"another file").hexdigest()
    assert other != plan.module_sha256
    observed = {"unobserved": None, "different": other, "same": plan.module_sha256}[identity]
    partial = _partial(tmp_path, plan, observed, code)
    data = _merge(tmp_path, [partial, good], code)
    block = data["shards"]["plan"]
    included = identity == "same"
    assert data["summary"]["incomplete"] is True
    assert data["summary"]["failed"] == 1
    assert data["summary"]["passed"] == 1 + int(included)
    assert block["excluded_shard_ids"] == ([] if included else [1])
    row = block["shards"][1]
    assert row["included"] is included
    assert row["observed_module_sha256"] == observed
    assert row["unaccounted_nodeids"] == list(second.nodeids[1:])
    if not included:
        assert row["exclusion_reason"] == f"module-{identity}"
        assert second.nodeids[0] not in (tmp_path / "out" / "report.jsonl").read_text(
            encoding="utf-8"
        )


@pytest.mark.parametrize("roster", ["same", "absent", "count", "digest"])
def test_partial_roster_checks_preserve_fault_salvage(tmp_path: Path, roster: str) -> None:
    plan, _ = _plan_file(tmp_path)
    partial = _partial(tmp_path, plan, plan.module_sha256, 2, roster)
    data = _merge(tmp_path, [partial], 2)
    block = data["shards"]["plan"]
    # A fault can salvage a bound prefix with no durable recollection
    # facts. This is not the same as a known contradictory recollection.
    keep = roster in {"same", "absent"}
    assert data["summary"]["incomplete"] is True
    assert data["summary"].get("passed", 0) == int(keep)
    assert block["missing_shard_ids"] == [0]
    (row,) = block["shards"]
    assert row["shard_id"] == 1 and row["included"] is keep
    if not keep:
        assert row["exclusion_reason"] == "roster-different"


@pytest.mark.parametrize("match", [True, False])
def test_partial_vector_observations_never_receive_completed_credit(
    tmp_path: Path, match: bool
) -> None:
    plan = vector_plan(tmp_path / "plan", 2, 7)
    complete = _planned_shard(tmp_path, plan, 0, report_rows=reports(plan, 0))
    partial = _partial(tmp_path, plan, plan.module_sha256 if match else None, 1)
    data = _merge(tmp_path, [partial, complete], 1)
    n = len(plan.shards[0].nodeids)
    assert data["summary"]["passed"] == n + int(match)
    block = data["shards"]["plan"]
    assert block["shards"][1]["included"] is match
    summary = block["vector_coverage"]
    assert summary["status"] == "incomplete" and summary["planned"] == 7
    assert summary["attempted"] == summary["checked"] == summary["positive_checks"] == n
    rows = [
        json.loads(line) for line in (tmp_path / "out" / summary["path"]).read_bytes().splitlines()
    ]
    assert sorted(x["nodeid"] for x in rows) == list(plan.admitted)
    for row in rows:
        if row["shard_id"] == 1:
            assert row["attempt_id"] == "att-1"
            assert row["state"] == "unfinished" and row["checked"] is None


def test_module_exclusion_does_not_bypass_bound_artifact_checks(tmp_path: Path) -> None:
    plan, _ = _plan_file(tmp_path)
    partial = _partial(tmp_path, plan, None, 1)
    report = partial / "report.jsonl"
    report.write_bytes(report.read_bytes() + b"\n")
    out = tmp_path / "out"
    result = _merge_cli(["--plan", str(tmp_path / "plan"), "-o", str(out), str(partial)])
    assert result.exit_code == 2 and not out.exists()
    assert "hash mismatch" in " ".join(result.output.split())
