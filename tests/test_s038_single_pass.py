"""S038: extract_groups reads the report log once, preserving ingest order."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pkcs11_check.report.extract as extract_mod
from pkcs11_check.report.extract import extract_groups


def _classification(reason: str = "not_operational") -> dict[str, Any]:
    return {
        "reason": reason,
        "outcome": "xfail",
        "severity": "LOW",
        "kind": None,
        "label": "RSA:sign",
        "summary": "synthetic",
        "operation": "C_Sign",
        "mechanism": "CKM_RSA_PKCS",
        "expected_ckr": None,
        "actual_ckr": "CKR_FUNCTION_FAILED",
        "spec_ref": "",
        "source": None,
        "vector_id": None,
        "schema": 1,
    }


def _write(path: Path) -> None:
    # Finalize record first in the file: its group must still ingest after
    # the ordinary classification occurrence (deferred-order contract).
    rows = [
        {
            "$report_type": "TeardownFinalize",
            "outcome": "failed",
            "rv_name": "CKR_FUNCTION_FAILED",
            "error": "finalize boom",
        },
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": "t.py::test_a",
            "outcome": "skipped",
            "user_properties": [["pkcs11_classification", [_classification()]]],
        },
    ]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def test_extract_groups_single_pass_and_deferred_finalize_order(
    tmp_path: Path, monkeypatch: Any
) -> None:
    path = tmp_path / "report.jsonl"
    _write(path)
    calls = {"n": 0}
    original = extract_mod._iter_report_records

    def counting(p: Any) -> Any:
        calls["n"] += 1
        return original(p)

    monkeypatch.setattr(extract_mod, "_iter_report_records", counting)
    groups = extract_groups(path, crashes=[])
    assert calls["n"] == 1
    assert [g["reason"] for g in groups] == ["not_operational", "self_contradiction"]
    assert groups[0]["count"] == 1
    assert groups[1]["count"] == 1
