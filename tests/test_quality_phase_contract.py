"""A passing fixture phase is not evidence that the test passed."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.file_runner import postprocess_jsonl_to_unified
from pkcs11_check.core.quality_audit import build_quality_audit
from tests._plain_cli_runner import PlainCliRunner

_NODE = "test_arithmetic.py::test_two"


def _event(when: str, outcome: str) -> dict[str, Any]:
    row: dict[str, Any] = {
        "$report_type": "TestReport",
        "nodeid": _NODE,
        "when": when,
        "outcome": outcome,
    }
    if outcome in {"xfailed", "xpassed"}:
        row["wasxfail"] = "known issue"
        row["outcome"] = "skipped" if outcome == "xfailed" else "passed"
    return row


@pytest.mark.parametrize(
    ("phase", "outcome", "logical", "rc", "expected"),
    [
        ("call", "failed", "failed", 1, True),
        ("call", "xfailed", "xfailed", 0, True),
        ("call", "skipped", "skipped", 0, True),
        ("setup", "failed", "error", 1, True),
        ("setup", "xfailed", "xfailed", 0, True),
        ("setup", "skipped", "skipped", 0, True),
        ("call", "passed", "passed", 0, False),
        ("call", "xpassed", "xpassed", 0, False),
    ],
    ids=("failure", "xfail", "skip", "setup-error", "setup-xfail", "setup-skip", "pass", "xpass"),
)
def test_merge_records_attempt_not_fixture_success(
    tmp_path: Path,
    phase: str,
    outcome: str,
    logical: str,
    rc: int,
    expected: bool,
) -> None:
    shard = tmp_path / "input"
    shard.mkdir()
    events: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    if phase == "call":
        events.append(_event("setup", "passed"))
    events.extend(
        [
            _event(phase, outcome),
            _event("teardown", "passed"),
            {"$report_type": "SessionFinish", "exitstatus": rc},
        ]
    )
    log = shard / "report.jsonl"
    log.write_text("".join(json.dumps(row) + "\n" for row in events), encoding="utf-8")
    postprocess_jsonl_to_unified(log, shard / "results.json")
    out = tmp_path / "merged"
    result = PlainCliRunner().invoke(app, ["merge-shards", str(shard), "-o", str(out)])
    assert result.exit_code == rc, (result.exception, result.output)
    summary = json.loads((out / "results.json").read_text(encoding="utf-8"))["summary"]
    assert summary["total"] == summary[logical] == 1
    assert not summary["incomplete"]
    quality = json.loads((out / "quality.json").read_text(encoding="utf-8"))
    assert quality["summary"][logical] == quality["summary"]["test_records"] == 1
    assert quality["never_passed_nodeids"] == ([_NODE] if expected else [])


@pytest.mark.parametrize("later", ("passed", "xpassed"))
def test_genuine_success_still_excludes_node_from_never_passed(later: str) -> None:
    for prior in ("failed", "xfailed"):
        rows = [_event("call", prior), _event("call", later)]
        for stream in (rows, list(reversed(rows))):
            quality = build_quality_audit(report_log_records=stream)
            assert quality["never_passed_nodeids"] == []
            assert quality["summary"]["test_records"] == 1


def test_fixture_only_observation_does_not_invent_test_outcome() -> None:
    result = build_quality_audit(report_log_records=[_event("setup", "passed")])
    assert result["summary"]["test_records"] == 1
    assert result["never_passed_nodeids"] == []
