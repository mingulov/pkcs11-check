"""A unit disposition is not by itself a provider testcase outcome."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

_ROOT = "src/pkcs11_check/testcases/"
_KAT = _ROOT + "test_hkdf_data_kat.py"
_DIGEST = _ROOT + "test_digest.py"


def _report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unit: dict[str, Any]
) -> dict[str, Any]:
    module = tmp_path / "offline.so"
    module.touch()
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    counts = unit.get("counts", {})
    results = tmp_path / "results.json"
    payload = {
        "tool": "pkcs11-check",
        "contract_version": "1",
        "kind": "test-run",
        "summary": {
            **counts,
            "total": sum(counts.values()),
            "incomplete": unit.get("incomplete", False),
        },
        "units": [{"returncode": 0, "duration_s": 0.0, **unit}],
    }
    results.write_text(json.dumps(payload), encoding="utf-8")
    result = PlainCliRunner().invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(results)]
    )
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


def test_filtered_static_skip_cannot_be_a_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = {
        "target": _KAT,
        "status": "passed",
        "file_skip": True,
        "skip_reasons": {"HKDF_DATA not supported by module": 0},
    }
    report = _report(tmp_path, monkeypatch, unit)
    assert report["functions"]["C_DeriveKey"]["passed"] == 0
    assert report["aggregate"]["functions_tested"] == 0


def test_restored_execution_is_not_a_passing_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = {
        "target": _DIGEST,
        "status": "passed",
        "incomplete": True,
        "executions": [
            {
                "target": _DIGEST,
                "parent_nodeid": None,
                "role": "unit",
                "attempt": 0,
                "termination": {"kind": "exit", "raw_code": 0},
            }
        ],
    }
    report = _report(tmp_path, monkeypatch, unit)
    assert report["aggregate"]["functions_tested"] == 0
    assert report["functions"]["C_Digest"]["passed"] == 0


def test_empty_is_not_an_error_outcome(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = _report(tmp_path, monkeypatch, {"target": _DIGEST, "status": "empty"})
    assert report["functions"]["C_Digest"]["error"] == 0
    assert report["aggregate"]["functions_tested"] == 0


def test_empty_ckr_unit_is_not_executed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unit = {"target": _ROOT + "ckr/test_ckr_digest.py", "status": "empty"}
    report = _report(tmp_path, monkeypatch, unit)
    assert report["ckr_coverage"]["tested"] == 0


def test_pre_execution_harness_error_does_not_establish_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = {
        "target": _KAT,
        "status": "failed",
        "returncode": 1,
        "file_skip": True,
        "harness_error": True,
        "incomplete": True,
        "counts": {"error": 1},
        "tests": [{"nodeid": _KAT, "outcome": "error", "evidence_type": "harness"}],
    }
    report = _report(tmp_path, monkeypatch, unit)
    assert report["aggregate"]["functions_tested"] == 0
    # Keep the error visible even if it is moved out of the function table.
    assert report["functions"]["C_DeriveKey"]["error"] or report.get("harness_errors")


@pytest.mark.parametrize("outcome", ["passed", "xfailed", "failed", "skipped"])
def test_explicit_outcome_survives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    unit: dict[str, Any] = {
        "target": _KAT,
        "status": "failed" if outcome == "failed" else "passed",
        "returncode": int(outcome == "failed"),
        "counts": {outcome: 1},
    }
    if outcome == "skipped":
        unit.update(file_skip=True, skip_reasons={"HKDF_DATA not supported by module": 1})
    row = _report(tmp_path, monkeypatch, unit)["functions"]["C_DeriveKey"]
    assert row[outcome] == 1
    assert row["tests"] == 1
