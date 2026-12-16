"""Ordinary completed passes require winning call evidence, not a ledger alone."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_shard_plan_merge import _merge_cli, _plan_file, _planned_shard, _report


@pytest.mark.parametrize(
    "shape",
    [
        "empty",
        "no_call",
        "missing_outcome",
        "missing_when",
        "duplicate",
        "foreign",
        "skipped",
        "xfailed",
        "prefix_double",
        "diagnostic",
    ],
)
def test_completed_pass_needs_its_own_winning_call(tmp_path: Path, shape: str) -> None:
    plan, plan_file = _plan_file(tmp_path)
    a, b = plan.shards[0].nodeids
    good = [_report(n, "call", "passed") for n in (a, b)]
    diagnostics = []
    summary = {"passed": 2, "total": 2, "incomplete": False}
    if shape == "empty":
        rows = []
    elif shape == "no_call":
        rows = [good[0], _report(b, "setup", "passed"), _report(b, "teardown", "passed")]
    elif shape in {"missing_outcome", "missing_when"}:
        rows = good
        del rows[-1][shape.removeprefix("missing_")]
    elif shape == "duplicate":
        rows = [good[0], good[0]]
    elif shape == "foreign":
        rows = [good[0], _report("other.py::" + b.partition("::")[2], "call", "passed")]
    elif shape == "skipped":
        rows = [good[0], _report(b, "setup", "skipped")]
    elif shape == "xfailed":
        rows = [good[0], _report(b, "call", "skipped", wasxfail="known")]
    elif shape == "prefix_double":
        rows = [_report("src/pkcs11_check/testcases/" + n, "call", "passed") for n in (a, b)]
        summary.update(passed=4, total=4)
    else:
        rows = good
        diagnostics = [{"kind": "collection", "outcome": "passed", "count": 2}]
        summary.update(passed=4, total=4)
    left = _planned_shard(
        tmp_path, plan, 0, report_rows=rows, diagnostics=diagnostics, summary_override=summary
    )
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(left), str(right), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert "pass" in result.output
    assert not out.exists()


def test_completed_passes_with_worker_local_paths(tmp_path: Path) -> None:
    plan, plan_file = _plan_file(tmp_path)
    a, b = plan.shards[0].nodeids
    rows = [
        _report("/home/build/" + a, "call", "passed"),
        _report("D:\\build\\" + b, "call", "passed"),
    ]
    left = _planned_shard(tmp_path, plan, 0, report_rows=rows)
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(left), str(right), "--output", str(out)])
    assert result.exit_code == 0, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["passed"] == 4


def test_repeated_confirmation_is_not_a_second_pass(tmp_path: Path) -> None:
    plan, plan_file = _plan_file(tmp_path)
    a, b = plan.shards[0].nodeids
    rows = [_report(n, "call", "passed") for n in (a, b, b)]
    left = _planned_shard(tmp_path, plan, 0, report_rows=rows)
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(left), str(right), "--output", str(out)])
    assert result.exit_code == 0, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["passed"] == 4


def test_pass_owner_requires_a_unique_path_and_unchanged_parameter_tail() -> None:
    from pkcs11_check.core.merge import _assigned_pass_owners

    tail = r"::test_one[a\b::c/d]"
    short = "test_one.py" + tail
    nested = "pkg/" + short
    ledger = {short: "passed", nested: "passed"}
    assert _assigned_pass_owners({nested: "passed"}, ledger) == {nested}
    assert _assigned_pass_owners({"/work/" + nested: "passed"}, ledger) == set()
    assert _assigned_pass_owners({r"D:\work\test_one.py" + tail: "passed"}, ledger) == {short}
    changed = short.replace(chr(92), "/")
    assert _assigned_pass_owners({changed: "passed"}, ledger) == set()
