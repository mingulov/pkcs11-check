"""One compliance report must not include another run's evidence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

_ROOT = "src/pkcs11_check/testcases/"
_DIGEST = _ROOT + "test_digest.py::TestDigestProperties::test_sha256_empty_data"
_SIGN = _ROOT + "test_sign.py::TestRSASignature::test_rsa_pkcs_sign_verify"


def _note(node: str) -> dict[str, str]:
    return {"nodeid": node, "description": "saved observation", "level": "vendor"}


def _coverage(fn: str, info_count: int) -> dict[str, Any]:
    counts = {fn: 1, "C_GetInfo": info_count}
    return {
        "function_coverage": {
            "available": 3,
            "called": 2,
            "called_names": sorted(counts),
            "called_counts": counts,
            "uncalled_names": sorted({"C_Digest", "C_Sign"} - counts.keys()),
        }
    }


def _read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, log: str = "", coverage: bool = False
) -> dict[str, Any]:
    module = tmp_path / "offline.so"
    module.touch()
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    before = tmp_path / "before.json"
    unit = {
        "target": _DIGEST.split("::")[0],
        "status": "failed",
        "returncode": 1,
        "duration_s": 0.1,
        "counts": {"failed": 1},
        "tests": [{"nodeid": _DIGEST, "outcome": "failed"}],
        "compliance_notes": [_note(_DIGEST)],
    }
    payload = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {"failed": 1, "total": 1, "incomplete": False},
        "coverage": _coverage("C_Digest", 1),
        "units": [unit],
    }
    before.write_text(json.dumps(payload), encoding="utf-8")
    if coverage:
        (tmp_path / "coverage.json").write_text(
            json.dumps(_coverage("C_Sign", 4)), encoding="utf-8"
        )
    if log:
        node, fn = (_DIGEST, "C_Digest") if log == "matching" else (_SIGN, "C_Sign")
        record: dict[str, Any] = {
            "$report_type": "TestReport",
            "nodeid": node,
            "when": "call",
            "outcome": "failed" if log == "matching" else "skipped",
            "user_properties": [
                ["pkcs11_rv_trace", [{"fn": fn, "rv": 0}]],
                ["pkcs11_compliance_notes", [_note(node)]],
            ],
        }
        if log != "matching":
            record["wasxfail"] = "expected deviation"
        (tmp_path / "report.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    result = PlainCliRunner().invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(before)]
    )
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


def test_disjoint_log_cannot_supply_a_function_outcome(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read(tmp_path, monkeypatch, log="foreign")
    assert report["functions"]["C_Sign"]["xfailed"] == 0
    assert report["functions"]["C_Sign"]["tests"] == 0


def test_disjoint_log_cannot_supply_notes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = _read(tmp_path, monkeypatch, log="foreign")
    ids = [n.get("nodeid") for n in report["compliance_notes"]]
    foreign = ids.count(_SIGN)
    assert foreign == 0
    assert ids.count(_DIGEST) == 1


def test_embedded_count_wins_over_a_contradictory_sibling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read(tmp_path, monkeypatch, coverage=True)
    assert report["functions"]["C_GetInfo"]["tests"] == 1
    assert report["functions"]["C_Sign"]["tests"] == 0


def test_matching_log_supplies_trace_and_deduplicates_notes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read(tmp_path, monkeypatch, log="matching")
    assert report["functions"]["C_Digest"]["failed"] == 1
    assert report["functions"]["C_Digest"]["status"] == "FAIL"
    assert [n.get("nodeid") for n in report["compliance_notes"]].count(_DIGEST) == 1


def test_counts_without_a_trace_are_not_a_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _read(tmp_path, monkeypatch)
    assert report["functions"]["C_Digest"]["passed"] == 0
    assert report["functions"]["C_Sign"]["tests"] == 0
    assert [n.get("nodeid") for n in report["compliance_notes"]].count(_DIGEST) == 1
