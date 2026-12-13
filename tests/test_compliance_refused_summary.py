"""Public CLI handoff: a separately refused summary does not own the earlier run's files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from pkcs11_check.cli import compliance_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import _unit_details, file_runner
from pkcs11_check.core.preflight import CapabilityManifest
from tests._plain_cli_runner import PlainCliRunner

_UNIT = "src/pkcs11_check/testcases/test_example.py"
_NODE = _UNIT + "::test_clean"
_OWN_STATUS = "PASS"
_OWN_COUNT = 3
_OWN_NOTE = "only from A"


def _preflight(module: Path, **kw: Any) -> CapabilityManifest:
    kw["output_path"].write_text("{}", encoding="utf-8")
    return CapabilityManifest(
        status="ok",
        module_path=str(module),
        requested_interface=kw["interface"],
        interface_version="3.2",
        slot_index=kw["slot"],
        slot_count=1,
        mechanisms=[],
    )


def _worker(cmd: list[str], **_kw: Any) -> tuple[int, str, str]:
    report = {"$report_type": "TestReport", "nodeid": _NODE, "duration": 0.001, "outcome": "passed"}
    rows = [
        {"$report_type": "SessionStart"},
        {"$report_type": "CollectReport", "nodeid": "", "outcome": "passed"},
        {"$report_type": "CollectReport", "nodeid": _UNIT, "outcome": "passed"},
        {**report, "when": "setup"},
        {**report, "when": "call"},
        {
            **report,
            "when": "teardown",
            "user_properties": [
                ["pkcs11_rv_trace", [{"fn": "C_Digest", "rv": 0}]],
                [
                    "pkcs11_compliance_notes",
                    [
                        {"level": "vendor", "description": "only from A", "nodeid": _NODE},
                    ],
                ],
            ],
        },
        {
            "$report_type": "CoverageReport",
            "function_coverage": {
                "available": 2,
                "called_names": ["C_Digest", "C_GetInfo"],
                "called_counts": {"C_Digest": 1, "C_GetInfo": 3},
                "uncalled_names": [],
                "bootstrap_counts": {},
            },
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    log = Path(cmd[cmd.index("--report-log") + 1])
    log.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return 0, "", ""


def _read(module: Path, summary: Path) -> tuple[str, int, tuple[str, ...]]:
    result = PlainCliRunner().invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(summary)]
    )
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    functions = report["functions"]
    return (
        functions["C_Digest"]["status"],
        functions["C_GetInfo"]["tests"],
        tuple(note["description"] for note in report["compliance_notes"]),
    )


def _test(module: Path, summary: Path, *, resume: bool) -> None:
    args = [
        "test",
        "--module",
        str(module),
        "--isolation",
        "file",
        "--output",
        "json",
        "--output-file",
        str(summary),
        "--state-file",
        str(module.parent / "state.json"),
        "--ignore-disabled-tests",
    ]
    if resume:
        args.append("--resume")
    result = PlainCliRunner().invoke(app, args)
    assert result.exit_code == (2 if resume else 0), result.output
    if resume:
        assert "different module" in result.output


def _check_owning(module: Path, summary: Path) -> tuple[str, ...]:
    # Registry-insensitive: status and count stay exact, while the artifact
    # note only needs to be present -- generate_report also merges the
    # process-global PROCESS notes, which earlier tests in the same session
    # may have populated. Returns the observed notes as the baseline.
    status, count, notes = _read(module, summary)
    assert status == _OWN_STATUS
    assert count == _OWN_COUNT
    assert _OWN_NOTE in notes
    return notes


def _start(
    tmp: Path, monkeypatch: pytest.MonkeyPatch, filename: str
) -> tuple[Path, Path, Mock, tuple[str, ...]]:
    monkeypatch.chdir(tmp)
    monkeypatch.setattr(test_cmd, "_collect_module_reported_info", lambda *a, **k: None)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _preflight)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", lambda *a, **k: [_UNIT])
    monkeypatch.setattr(file_runner, "_load_available_mechanisms", lambda *a, **k: None)
    monkeypatch.setattr(_unit_details, "collect_pytest_nodeids", lambda *a, **k: [_NODE])
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    child = Mock(side_effect=_worker)
    monkeypatch.setattr(file_runner, "_run_subprocess_tee", child)
    a = tmp / "a.so"
    a.write_text("syntheticA", encoding="utf-8")
    first = tmp / filename
    _test(a, first, resume=False)
    assert child.call_count == 1
    baseline = _check_owning(a, first)
    return a, first, child, baseline


def test_literal_refused_suffix_is_a_valid_ordinary_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _start(tmp_path, monkeypatch, "ordinary.refused.json")


def test_refused_collection_cannot_borrow_previous_provider_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, first, child, baseline = _start(tmp_path, monkeypatch, "results.json")
    tracked = [
        first,
        tmp_path / "report.jsonl",
        tmp_path / "coverage.json",
        tmp_path / "state.json",
    ]
    saved = [p.read_bytes() for p in tracked]
    b = tmp_path / "b.so"
    b.write_text("syntheticB", encoding="utf-8")
    monkeypatch.setattr(
        test_cmd, "discover_pytest_units", Mock(side_effect=ValueError("collection unavailable"))
    )
    _test(b, first, resume=True)
    assert child.call_count == 1
    assert saved == [p.read_bytes() for p in tracked]
    refused = tmp_path / "results.refused.json"
    data = json.loads(refused.read_text(encoding="utf-8"))
    assert [u["target"] for u in data["units"]] == ["<collection>"]
    assert data["summary"]["incomplete"] is True
    assert data["summary"]["error"] == data["summary"]["total"] == 1
    _check_owning(a, first)

    alone = tmp_path / "separate" / refused.name
    alone.parent.mkdir()
    alone.write_bytes(refused.read_bytes())
    standalone = _read(b, alone)
    assert standalone[0] == "NOT_TESTED"
    assert standalone[1] == 0
    assert _OWN_NOTE not in standalone[2]
    assert set(standalone[2]) <= set(baseline)
    assert _read(b, refused) == standalone
