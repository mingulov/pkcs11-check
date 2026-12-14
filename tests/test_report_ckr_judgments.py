"""S090: grouped findings carry per-mode CKR judgment counts."""

from __future__ import annotations

import json
from pathlib import Path

from pkcs11_check.report.extract import extract_groups


def _report(path: Path, modes: list[str | None]) -> None:
    rows = []
    for i, mode in enumerate(modes):
        detail: dict[str, object] = {}
        if mode is not None:
            detail["ckr_mode"] = mode
        rows.append(
            {
                "$report_type": "TestReport",
                "when": "call",
                "nodeid": f"t.py::test_{i}",
                "outcome": "skipped",
                "user_properties": [
                    [
                        "pkcs11_classification",
                        [
                            {
                                "reason": "not_operational",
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
                                "detail": detail,
                                "schema": 1,
                            }
                        ],
                    ]
                ],
            }
        )
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def test_mixed_modes_counted_in_both_orders(tmp_path: Path) -> None:
    for modes in (["compat", "strict"], ["strict", "compat"]):
        path = tmp_path / "report.jsonl"
        _report(path, modes)
        groups = extract_groups(path, crashes=[])
        assert len(groups) == 1
        assert groups[0]["ckr_mode_counts"] == {"compat": 1, "strict": 1}


def test_unrecognized_mode_is_unattributed(tmp_path: Path) -> None:
    path = tmp_path / "report.jsonl"
    _report(path, ["strict", None, "bogus"])
    groups = extract_groups(path, crashes=[])
    assert groups[0]["ckr_mode_counts"] == {"strict": 1, "unattributed": 2}


def test_no_mode_no_field(tmp_path: Path) -> None:
    path = tmp_path / "report.jsonl"
    _report(path, [None, None])
    groups = extract_groups(path, crashes=[])
    assert "ckr_mode_counts" not in groups[0]
