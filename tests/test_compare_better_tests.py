"""compare-results also names what got better, and what is xfailed for the first time."""

from __future__ import annotations

from pathlib import Path

import pytest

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
    assert f"NO LONGER FAILING OR XFAILED (1):\n  {_NAME}: {before} -> passed\n" in text
    assert "RESULT: NO REGRESSIONS" in text


def test_a_failure_that_becomes_xfailed_or_skipped_is_no_pass(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: {"test_a": "failed", "test_b": "failed", "c": "xfailed"}})
    curr = _run(tmp_path / "b", {_FILE: {"test_a": "xfailed", "test_b": "skipped", "c": "failed"}})
    _, report, text = _compare(base, curr)
    changes = [(c["target"][-6:], c["current"]) for c in report["no_longer_failing"]]
    assert changes == [("test_a", "xfailed"), ("test_b", "skipped")]
    assert f"  {_NAME}: failed -> xfailed\n" in text
    assert "newly_xfailed" not in report  # It is in the other list already.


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
    assert f"XFAILED NOW, SKIPPED OR ABSENT BEFORE (1):\n  test_digest.py::test_new{told}\n" in text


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
    assert "XFAILED" not in text
