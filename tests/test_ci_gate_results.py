"""The CI gate for a module with known findings: only new trouble turns it red."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from scripts.check_gate_results import check_gate


def _doc(**changes: Any) -> dict[str, Any]:
    summary: dict[str, Any] = dict.fromkeys(RESULT_OUTCOME_KEYS, 0)
    summary.update(total=10, passed=8, failed=1, skipped=1)
    summary.update(child_crash=0, child_timeout=0, incomplete=False)
    review: dict[str, Any] = {
        "status": "reviewed",
        "cases": [
            {"nodeid": "testcases/test_a.py::test_known", "note": "n", "decision": "expected"}
        ],
        "remaining": {"failed": 0, "xfailed": 0},
    }
    summary.update(changes.pop("summary", {}))
    review.update(changes)
    return {"summary": summary, "expected_failures": review}


def _write(tmp_path: Path, doc: dict[str, Any]) -> Path:
    path = tmp_path / "results.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _check(path: Path, exit_code: int = 1) -> str:
    return check_gate(path, exit_code=exit_code, min_total=10, min_passed=8)


def test_known_failures_stay_visible_and_green(tmp_path: Path) -> None:
    text = _check(_write(tmp_path, _doc()))
    assert "testcases/test_a.py::test_known" in text
    assert "expected" in text


def test_a_vanished_known_failure_is_shown_and_green(tmp_path: Path) -> None:
    case = {"nodeid": "testcases/test_a.py::test_known", "note": "n", "decision": "now_passing"}
    doc = _doc(cases=[case], summary={"failed": 0, "passed": 9})
    assert "now_passing" in _check(_write(tmp_path, doc), exit_code=0)


@pytest.mark.parametrize(
    "changes",
    [
        {"remaining": {"failed": 1, "xfailed": 0}},
        {"status": "unverified"},
        {"summary": {"incomplete": True}},
        {"summary": {"crashed": 1, "total": 11}},
        {"summary": {"timeout": 1, "total": 11}},
        {"summary": {"error": 1, "total": 11}},
        {"summary": {"crash_limited": 1, "total": 11}},
        {"summary": {"child_crash": 1}},
        {"summary": {"child_timeout": 1}},
        {"summary": {"total": 9, "passed": 7}},
        {"summary": {"passed": 7, "skipped": 2}},
        {"summary": {"total": 11}},
    ],
)
def test_new_trouble_is_red(tmp_path: Path, changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        _check(_write(tmp_path, _doc(**changes)))


@pytest.mark.parametrize("exit_code", [2, 3, 130, -9])
def test_an_unexpected_exit_of_the_run_is_red(tmp_path: Path, exit_code: int) -> None:
    with pytest.raises(ValueError):
        _check(_write(tmp_path, _doc()), exit_code=exit_code)


def test_a_missing_review_is_red(tmp_path: Path) -> None:
    doc = _doc()
    del doc["expected_failures"]
    with pytest.raises(ValueError):
        _check(_write(tmp_path, doc))


def test_no_results_file_is_red(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        _check(tmp_path / "results.json")


NODE = "testcases/test_b.py::test_raw"


def _row(code: str = "CKR_KEY_HANDLE_INVALID", reason: str = "unclassified") -> dict[str, Any]:
    record = {"reason": reason, "summary": f"E   Unexpected CK_RV {code}; expected one of: CKR_OK"}
    return {
        "$report_type": "TestReport",
        "nodeid": f"src/pkcs11_check/{NODE}",
        "when": "call",
        "outcome": "failed",
        "user_properties": [["pkcs11_classification", [record]]],
    }


def _listed(tmp_path: Path, rows: list[dict[str, Any]], failed: int) -> str:
    doc = _doc(remaining={"failed": failed, "xfailed": 0})
    path = _write(tmp_path, doc)
    report = "".join(json.dumps(row) + "\n" for row in rows)
    (tmp_path / "report.jsonl").write_text(report, encoding="utf-8")
    listing = tmp_path / "unclassified.txt"
    listing.write_text(f"# comment\n{NODE} CKR_KEY_HANDLE_INVALID\n", encoding="utf-8")
    return check_gate(path, exit_code=1, min_total=10, min_passed=8, unclassified=listing)


def test_a_listed_unclassified_failure_is_shown_and_green(tmp_path: Path) -> None:
    assert f"expected: {NODE}" in _listed(tmp_path, [_row()], failed=1)


def test_a_listed_failure_that_vanished_is_shown_and_green(tmp_path: Path) -> None:
    assert f"not failing: {NODE}" in _listed(tmp_path, [], failed=0)


@pytest.mark.parametrize(
    "row",
    [_row(code="CKR_GENERAL_ERROR"), _row(reason="probe_incomplete"), {**_row(), "nodeid": "x"}],
)
def test_a_listed_test_failing_differently_is_red(tmp_path: Path, row: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        _listed(tmp_path, [row], failed=1)


def test_a_second_new_failure_beside_a_listed_one_is_red(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _listed(tmp_path, [_row()], failed=2)
