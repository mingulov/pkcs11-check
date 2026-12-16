"""A clean completed shard must not hide a non-test failure record."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_shard_plan_merge import _merge_cli, _plan_file, _planned_shard, _report


@pytest.mark.parametrize(
    ("kind", "status", "clean"),
    [
        ("CollectReport", "passed", True),
        ("CollectReport", "skipped", True),
        ("CollectReport", "failed", False),
        ("HarnessError", "failed", False),
        ("TeardownFinalize", "ok", True),
        ("TeardownFinalize", "error", False),
        ("TeardownFinalize", "timeout", False),
    ],
)
def test_completed_clean_checks_typed_diagnostics(
    tmp_path: Path, kind: str, status: str, clean: bool
) -> None:
    plan, path = _plan_file(tmp_path)
    ids = plan.shards[0].nodeids
    rows = [_report(n, "call", "passed") for n in ids]
    event = {"$report_type": kind, "nodeid": ids[0].partition("::")[0], "outcome": status}
    rows.insert(0 if kind == "CollectReport" else len(rows), event)
    left = _planned_shard(tmp_path, plan, 0, report_rows=rows)
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    res = _merge_cli(["--plan", str(path), str(left), str(right), "--output", str(out)])
    if clean:
        assert res.exit_code == 0, res.output
        merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
        assert merged["summary"]["passed"] == 4
    else:
        assert res.exit_code == 2, res.output
        assert "clean" in res.output and kind in res.output
        assert not out.exists()


def test_partial_evidence_remains_visible_with_collection_failure(tmp_path: Path) -> None:
    plan, path = _plan_file(tmp_path)
    a, b = plan.shards[0].nodeids
    left = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={a: "passed"},
        unaccounted=(b,),
        state="incomplete",
        terminal_reason="incomplete_evidence",
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
        report_rows=[
            _report(a, "call", "passed"),
            {"$report_type": "CollectReport", "nodeid": b.partition("::")[0], "outcome": "failed"},
        ],
    )
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    res = _merge_cli(["--plan", str(path), str(left), str(right), "--output", str(out)])
    assert res.exit_code == 1, res.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["incomplete"]
    assert merged["summary"]["passed"] == 3
