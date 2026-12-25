"""Preserve attributed standard names without turning bare call counts into a pass."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.compliance_report import STANDARD_FUNCTIONS
from pkcs11_check.raw.metadata_std import FUNCTION_INDICES
from tests._plain_cli_runner import PIPED


def _read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, outcome: str | None = None
) -> dict[str, Any]:
    module = tmp_path / "offline.so"
    module.touch()
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *_a, **_k: {"interface_version": "3.2", "mechanisms": {}},
    )
    path = tmp_path / "results.json"
    # Adjudication (S58, 0.3.12): the explicit-finding cases carry a
    # unit for the traced node so the pair is artifact-associated.
    # A unit-less summary legitimately refuses a foreign trace (the
    # artifact-binding rule); that refusal is name-independent and was
    # verified for in-table names too, so it is a fixture correction,
    # not part of the legacy-table defect. Direct-observation cases
    # keep the unit-less shape: embedded coverage is owned by the
    # selected file itself.
    units: list[dict[str, Any]] = []
    if outcome is not None:
        units = [
            {
                "target": "testcases/test_probe.py",
                "status": "failed" if outcome == "failed" else "passed",
                "counts": {outcome: 1},
            }
        ]
    payload = {
        "kind": "test-run",
        "units": units,
        "coverage": {
            "function_coverage": {
                "called_names": [name],
                "called_counts": {name: 1 if outcome else 3},
            }
        },
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    if outcome is not None:
        record = {
            "$report_type": "TestReport",
            "nodeid": "testcases/test_probe.py::test_status",
            "when": "call",
            "outcome": "skipped" if outcome == "xfailed" else outcome,
            "user_properties": [["pkcs11_rv_trace", [{"fn": name, "rv": 5, "i": 0}]]],
        }
        if outcome == "xfailed":
            record["wasxfail"] = "known issue"
        (tmp_path / "report.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    result = PIPED.invoke(app, ["compliance-report", "-m", str(module), "--results", str(path)])
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


@pytest.mark.parametrize(
    "name",
    [
        "C_GetFunctionList",
        "C_GetInfo",
        "C_MessageEncryptFinal",
        "C_EncryptMessage",
        "C_GetSessionValidationFlags",
        "C_VerifySignature",
        "C_EncapsulateKey",
    ],
)
def test_direct_observation_survives_without_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    data = _read(tmp_path, monkeypatch, name)
    row = data["functions"].get(name)
    assert row is not None, f"observed standard name omitted: {name}"
    assert row["calls"] == 3
    assert row["tests"] is row["passed"] is row["failed"] is row["xfailed"] is None
    assert row["status"] == "CALLED"
    assert data["aggregate"]["functions_called"] == 1
    assert data["aggregate"]["functions_tested"] is None


@pytest.mark.parametrize("name", ["C_GetSessionValidationFlags", "C_GetSessionInfo"])
@pytest.mark.parametrize(("outcome", "status"), [("failed", "FAIL"), ("xfailed", "XFAIL")])
def test_explicit_call_finding_survives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, outcome: str, status: str
) -> None:
    data = _read(tmp_path, monkeypatch, name, outcome)
    row = data["functions"].get(name)
    assert row is not None, f"observed {outcome} association omitted: {name}"
    assert row[outcome] == 1 and row["passed"] == 0
    assert row["status"] == status
    assert data["aggregate"]["functions_tested"] == 1


def test_standard_functions_mirror_generated_metadata() -> None:
    # The projection table is the full declared standard set; a new
    # generated name must not silently fall out of the report again.
    assert set(STANDARD_FUNCTIONS) == set(FUNCTION_INDICES)
    assert len(STANDARD_FUNCTIONS) == len(set(STANDARD_FUNCTIONS))
