"""S135 (lane-RED re-observed on base): three populations, three totals.

Case status (logical reducer), classified findings (occurrence
iterator), and grouped display are different populations. A pytest
marker xfail counts in case status with no classification; a teardown
deviation after a passing call classifies without naming a case in
the grouped sample. Never combine or substitute their totals.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.core._report_records import _build_detail_from_report_records
from pkcs11_check.core.report_log import iter_classification_occurrences


def _rec(nodeid: str, when: str, outcome: str, **extra: Any) -> dict[str, Any]:
    return {
        "$report_type": "TestReport",
        "when": when,
        "nodeid": nodeid,
        "outcome": outcome,
        **extra,
    }


def _classified(nodeid: str, when: str, outcome: str) -> dict[str, Any]:
    rec = _rec(nodeid, when, outcome)
    rec["user_properties"] = [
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
                    "schema": 1,
                }
            ],
        ]
    ]
    return rec


def test_marker_xfail_counts_without_classification() -> None:
    records = [_rec("t.py::marker", "call", "skipped", wasxfail="expected")]
    detail = _build_detail_from_report_records(records)
    assert detail is not None
    assert detail["counts"]["xfailed"] == 1
    assert list(iter_classification_occurrences(records)) == []


def test_teardown_deviation_after_pass_classifies() -> None:
    records = [
        _rec("t.py::td", "call", "passed"),
        _classified("t.py::td", "teardown", "skipped"),
    ]
    records[1]["wasxfail"] = "teardown deviation"
    detail = _build_detail_from_report_records(records)
    assert detail is not None
    occurrences = list(iter_classification_occurrences(records))
    assert len(occurrences) == 1
    assert occurrences[0].nodeid == "t.py::td"


def test_deviation_then_failure_keeps_both_populations() -> None:
    records = [
        _classified("t.py::mix", "call", "skipped"),
        _rec("t.py::mix", "call", "failed"),
    ]
    records[0]["wasxfail"] = "deviation"
    detail = _build_detail_from_report_records(records)
    assert detail is not None
    assert detail["counts"]["failed"] == 1
    assert detail["counts"]["xfailed"] == 0
    assert len(list(iter_classification_occurrences(records))) == 1
