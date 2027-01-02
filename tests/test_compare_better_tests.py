"""compare-results also names what got better, and what is xfailed for the first time."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.core.deviations import outcome_word
from pkcs11_check.core.moved_tests import shipped_moved_tests
from tests.test_compare_lost_passes import _ALL_PASS, _FILE, _compare, _run

_NAME = "test_digest.py::test_a"


@pytest.mark.parametrize("before", ["failed", "crashed", "timeout", "error", "xfailed"])
def test_a_repaired_test_has_a_name_also_in_a_file_that_stays_red(
    tmp_path: Path, before: str
) -> None:
    red = {**_ALL_PASS, "test_b": "failed"}
    base = _run(tmp_path / "a", {_FILE: {**red, "test_a": before}})
    curr = _run(tmp_path / "b", {_FILE: red})
    code, report, text = _compare(base, curr)
    assert code == 0
    assert report["no_longer_failing"] == [
        {"target": _NAME, "number": 1, "baseline": before, "current": "passed"}
    ]
    assert (
        f"NO LONGER A FAILURE OR DEVIATION (1):\n  {_NAME}: {outcome_word(before)} -> passed\n"
        in text
    )
    assert "RESULT: NO REGRESSIONS" in text


def test_a_failure_that_becomes_xfailed_or_skipped_is_no_pass(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: {"test_a": "failed", "test_b": "failed", "c": "xfailed"}})
    curr = _run(tmp_path / "b", {_FILE: {"test_a": "xfailed", "test_b": "skipped", "c": "failed"}})
    _, report, text = _compare(base, curr)
    changes = [(c["target"][-6:], c["current"]) for c in report["no_longer_failing"]]
    assert changes == [("test_a", "xfailed"), ("test_b", "skipped")]
    assert f"FAILED BEFORE, A DEVIATION NOW (1):\n  {_NAME}: failed -> deviation\n" in text
    other = "test_digest.py::test_b: failed -> skipped"
    assert f"A FAILURE OR DEVIATION BEFORE, NOT TESTED NOW (1):\n  {other}\n" in text
    assert "NO LONGER FAILING" not in text
    assert "newly_xfailed" not in report  # It is in the other list already.


@pytest.mark.parametrize(
    ("now", "fixed"), [("passed", True), ("xfailed", False), ("skipped", False)]
)
def test_a_file_is_fixed_only_if_its_failed_tests_pass(
    tmp_path: Path, now: str, fixed: bool
) -> None:
    base = _run(tmp_path / "a", {_FILE: {**_ALL_PASS, "test_a": "failed"}})
    _, _, text = _compare(base, _run(tmp_path / "b", {_FILE: {**_ALL_PASS, "test_a": now}}))
    assert ("FIXED: test_digest.py" in text) is fixed
    told = "test_digest.py: no failed test now, but 1 of them did not pass"
    assert (told in text) is not fixed


@pytest.mark.parametrize("before", ["skipped", None])
def test_a_test_that_is_xfailed_for_the_first_time_is_named(
    tmp_path: Path, before: str | None
) -> None:
    earlier = {} if before is None else {"test_new": before}
    base = _run(tmp_path / "a", {_FILE: {**_ALL_PASS, **earlier}})
    curr = _run(tmp_path / "b", {_FILE: {**_ALL_PASS, "test_new": "xfailed"}})
    code, report, text = _compare(base, curr)
    assert code == 0
    assert report["newly_xfailed"] == [
        {"target": "test_digest.py::test_new", "number": 1, "baseline": before}
    ]
    told = "" if before is None else " (skipped before)"
    assert (
        f"A DEVIATION NOW, SKIPPED OR ABSENT BEFORE (1):\n  test_digest.py::test_new{told}\n"
        in text
    )


def test_without_the_names_nothing_is_claimed(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: {**_ALL_PASS, "test_a": "failed"}}, log=False)
    curr = _run(tmp_path / "b", {_FILE: {**_ALL_PASS, "test_new": "xfailed"}}, log=False)
    _, report, text = _compare(base, curr)
    assert "no_longer_failing" not in report
    assert "newly_xfailed" not in report
    assert "names of the passed tests" in text


def test_equal_runs_have_neither_list(tmp_path: Path) -> None:
    tests = {**_ALL_PASS, "test_a": "failed", "test_b": "xfailed"}
    _, report, text = _compare(
        _run(tmp_path / "a", {_FILE: tests}), _run(tmp_path / "b", {_FILE: tests})
    )
    assert not {"no_longer_failing", "newly_xfailed"} & report.keys()
    assert "A DEVIATION NOW" not in text


def test_the_xfailed_tests_of_a_new_file_are_named(tmp_path: Path) -> None:
    new = "src/pkcs11_check/testcases/test_new.py"
    tests = {"test_a": "xfailed", "test_b": "passed", "test_c": "skipped"}
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    curr = _run(tmp_path / "b", {_FILE: _ALL_PASS, new: tests})
    code, report, text = _compare(base, curr)
    assert code == 0
    assert report["added"] == ["test_new.py"]
    assert report["newly_xfailed"] == [
        {"target": "test_new.py::test_a", "number": 1, "baseline": None}
    ]
    assert "A DEVIATION NOW, SKIPPED OR ABSENT BEFORE (1):\n  test_new.py::test_a\n" in text


@pytest.mark.parametrize("log", [True, False], ids=["cases-known", "cases-unknown"])
def test_a_moved_file_is_no_new_one(tmp_path: Path, log: bool) -> None:
    old, new = next(iter(shipped_moved_tests().files.items()))
    tests = {"test_a": "xfailed", "test_b": "passed"}
    base = _run(tmp_path / "a", {f"src/pkcs11_check/{old}": tests}, log=log)
    curr = _run(tmp_path / "b", {f"src/pkcs11_check/{new}": tests}, log=log)
    _, report, _ = _compare(base, curr)
    assert report["moved_files"][0]["cases"] == ("same" if log else "unknown")
    assert "newly_xfailed" not in report
