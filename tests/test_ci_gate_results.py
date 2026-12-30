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


@pytest.mark.parametrize(("failed", "exit_code"), [(0, 1), (1, 0)])
def test_an_exit_code_that_the_failures_do_not_explain_is_red(
    tmp_path: Path, failed: int, exit_code: int
) -> None:
    """The run can also exit with 1 because it could not write a report."""
    doc = _doc(summary={"failed": failed, "passed": 9 - failed})
    with pytest.raises(ValueError, match=f"failed={failed}, run exit code {exit_code}"):
        _check(_write(tmp_path, doc), exit_code=exit_code)


def test_an_entry_for_a_test_that_did_not_run_is_red(tmp_path: Path) -> None:
    """A renamed test would otherwise leave its old entry behind."""
    case = {"nodeid": "testcases/test_a.py::test_old", "note": "n", "decision": "not_observed"}
    doc = _doc(cases=[case], summary={"failed": 0, "passed": 9})
    with pytest.raises(ValueError, match="test_old"):
        _check(_write(tmp_path, doc), exit_code=0)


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


def _doc_without_list(**summary: Any) -> dict[str, Any]:
    doc = _doc(summary={"failed": 0, "passed": 9, **summary})
    del doc["expected_failures"]
    return doc


def test_a_run_without_a_list_and_without_a_failure_is_green(tmp_path: Path) -> None:
    assert "passed=9" in _check(_write(tmp_path, _doc_without_list()), exit_code=0)


@pytest.mark.parametrize(
    ("exit_code", "summary"),
    [(1, {}), (0, {"failed": 1, "passed": 8}), (0, {"crashed": 1, "total": 11})],
)
def test_a_run_without_a_list_is_red_for_any_trouble(
    tmp_path: Path, exit_code: int, summary: dict[str, Any]
) -> None:
    with pytest.raises(ValueError, match="failed=|crashed="):
        _check(_write(tmp_path, _doc_without_list(**summary)), exit_code=exit_code)
