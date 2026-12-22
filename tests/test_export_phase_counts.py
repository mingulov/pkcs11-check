"""S172: human export summary separates phase rows from test verdicts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

runner = PlainCliRunner()


def _report(nodeid: str, when: str, outcome: str, **extra: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": when,
        "outcome": outcome,
        "duration": 0.012,
        "user_properties": [],
    }
    record.update(extra)
    return record


def _write(path: Path, records: list[dict[str, Any]]) -> Path:
    framed = [
        {"$report_type": "SessionStart"},
        *records,
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    path.write_text("".join(json.dumps(r) + "\n" for r in framed), encoding="utf-8")
    return path


def _export(report: Path, ledger: Path) -> Any:
    return runner.invoke(
        app,
        [
            "evidence-export",
            str(report),
            str(ledger),
            "--lane",
            "soft",
            "--lane-os",
            "linux",
            "--lane-arch",
            "x86_64",
            "--framework-sha",
            "f" * 40,
            "--p11lab-sha",
            "p" * 40,
            "--image-digest",
            "img",
            "--corpus-hash",
            "c",
            "--disabled-hash",
            "d",
        ],
    )


def test_phase_row_counts_before_clean_status(tmp_path: Path) -> None:
    report = _write(
        tmp_path / "report.jsonl",
        [
            _report("tests/a.py::test_pass", "call", "passed"),
            _report("tests/b.py::test_fail", "call", "failed"),
            _report("tests/c.py::test_xfail", "setup", "skipped", wasxfail="expected"),
            _report("tests/d.py::test_skip", "call", "skipped"),
        ],
    )
    result = _export(report, tmp_path / "ledger.jsonl")
    assert result.exit_code == 0, result.output
    assert "phase rows: failed=1 skipped=1 xfailed=1" in result.output
    assert "exported clean ledger" in result.output


def test_pure_pass_exports_without_phase_line(tmp_path: Path) -> None:
    report = _write(
        tmp_path / "report.jsonl",
        [_report("tests/a.py::test_pass", "call", "passed")],
    )
    result = _export(report, tmp_path / "ledger.jsonl")
    assert result.exit_code == 0, result.output
    assert "phase rows:" not in result.output
    assert "exported clean ledger" in result.output
