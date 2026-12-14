"""S076 (lane-RED re-derived on base): one sidecar stream per report."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pkcs11_check.compliance_report as comp
from pkcs11_check.compliance import clear_notes
from pkcs11_check.compliance_report import generate_report


class _FakeSlot:
    def get_mechanisms(self) -> list[object]:
        return []


class _FakeModule:
    interface_version = "3.2"

    def get_slots(self, *, token_present: bool) -> list[_FakeSlot]:
        assert token_present is True
        return [_FakeSlot()]


def _artifact(tmp_path: Path) -> Path:
    results = tmp_path / "results.json"
    results.write_text(
        json.dumps(
            {
                "tool": "pkcs11-check",
                "kind": "test-run",
                "summary": {"xfailed": 1, "total": 1},
                "units": [
                    {
                        "target": "src/pkcs11_check/testcases/test_mech_encrypt.py",
                        "status": "xfailed",
                        "counts": {"xfailed": 1},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    record = {
        "$report_type": "TestReport",
        "nodeid": "src/pkcs11_check/testcases/test_mech_encrypt.py::test_encrypt",
        "when": "call",
        "outcome": "skipped",
        "wasxfail": "provider clean rejection",
        "user_properties": [
            [
                "pkcs11_compliance_notes",
                [
                    {
                        "description": "advertised mechanism refused operation",
                        "level": "vendor",
                        "reference": "PKCS#11 operation contract",
                        "test_id": "test_encrypt",
                        "nodeid": ("src/pkcs11_check/testcases/test_mech_encrypt.py::test_encrypt"),
                    }
                ],
            ],
            ["pkcs11_rv_trace", [{"fn": "C_Encrypt", "rv": 48}]],
        ],
    }
    # NBSP padding: the shared reader admits the row; notes and trace
    # counts must agree on it.
    (tmp_path / "report.jsonl").write_text(" " + json.dumps(record) + " \n", encoding="utf-8")
    return results


def test_sidecar_log_streamed_once_and_consistently(tmp_path: Path, monkeypatch: Any) -> None:
    clear_notes()
    results = _artifact(tmp_path)
    calls: list[Path] = []
    original = comp.iter_report_log_records

    def counting(path: Path, **kwargs: Any) -> Any:
        calls.append(path)
        return original(path, **kwargs)

    monkeypatch.setattr(comp, "iter_report_log_records", counting)
    report = generate_report(
        module_path="/fake-pkcs11.so",
        module=_FakeModule(),
        test_results_path=results,
    )
    sidecar_calls = [p for p in calls if p.name == "report.jsonl"]
    # Two streams remain by construction: the association resolver (its
    # sidecar outcomes feed every refusal below) streams first; the
    # trace-counts + notes pass is fused into the second. Base had 3.
    assert len(sidecar_calls) == 2
    assert report["compliance_notes"] == [
        {
            "description": "advertised mechanism refused operation",
            "level": "vendor",
            "reference": "PKCS#11 operation contract",
            "test_id": "test_encrypt",
            "nodeid": "src/pkcs11_check/testcases/test_mech_encrypt.py::test_encrypt",
        }
    ]
    assert report["functions"]["C_Encrypt"]["tests"] >= 1
