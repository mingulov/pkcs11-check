"""Completed receipts require the shape of the planned writer, not a legacy guess."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_shard_plan_merge import _merge_cli, _plan_file, _planned_shard


@pytest.mark.parametrize(
    "extra",
    [
        {"total": 2},
        {"incomplete": False},
        {"total": 2, "incomplete": None},
        {"total": 2, "incomplete": 0},
        {"total": 2, "incomplete": True},
        {"total": 2, "incomplete": False, "child_crash": "x"},
        {"total": 2, "incomplete": False, "child_timeout": True},
        {"total": 2, "incomplete": False, "child_crash": -1},
        {"total": 2, "incomplete": False, "child_timeout": 1},
        {"total": 2, "incomplete": False, "unexpected_counter": 1},
    ],
)
def test_completed_summary_refuses_invalid_shape(tmp_path: Path, extra: dict[str, object]) -> None:
    plan, plan_file = _plan_file(tmp_path)
    left = _planned_shard(tmp_path, plan, 0, summary_override={"passed": 2, **extra})
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(left), str(right), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert "summary" in result.output
    assert not out.exists()


@pytest.mark.parametrize("extra", [{}, {"child_crash": 0, "child_timeout": 0}])
def test_completed_summary_accepts_sparse_zeroes(tmp_path: Path, extra: dict[str, int]) -> None:
    plan, plan_file = _plan_file(tmp_path)
    summary = {"total": 2, "passed": 2, "incomplete": False, **extra}
    left = _planned_shard(tmp_path, plan, 0, summary_override=summary)
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(left), str(right), "--output", str(out)])
    assert result.exit_code == 0, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["passed"] == 4
