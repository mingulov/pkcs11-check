"""The comparison says what a test was before it began to fail: passed, skipped or not there."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.core._compare_cases import CaseChange
from pkcs11_check.core.compare_results import ResultsComparison, compare_loaded, read_results
from tests.test_compare_lost_passes import _ALL_PASS, _FILE, _run

_NAME = "test_digest.py::test_a"


def _compared(base: Path, curr: Path) -> ResultsComparison:
    return compare_loaded((base, read_results(base)), (curr, read_results(curr)))[0]


@pytest.mark.parametrize("before", ["passed", "xfailed", "skipped", None])
@pytest.mark.parametrize("now", ["failed", "crashed", "timeout", "error"])
def test_each_earlier_result_has_its_name(tmp_path: Path, before: str | None, now: str) -> None:
    earlier = {} if before is None else {"test_a": before}
    others = {name: outcome for name, outcome in _ALL_PASS.items() if name != "test_a"}
    base = _run(tmp_path / "a", {_FILE: {**others, **earlier}})
    curr = _run(tmp_path / "b", {_FILE: {**others, "test_a": now}})
    found = _compared(base, curr).cases.newly_failing
    assert found == (CaseChange(_NAME, before or "", now),)


def test_a_failure_of_the_baseline_is_not_new(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: {**_ALL_PASS, "test_a": "failed"}})
    curr = _run(tmp_path / "b", {_FILE: {**_ALL_PASS, "test_a": "crashed"}})
    assert _compared(base, curr).cases.newly_failing == ()


def test_a_file_that_was_skipped_as_a_whole_was_skipped(tmp_path: Path) -> None:
    """A new mechanism: the runner had skipped the file before its tests had a name."""
    base = _run(tmp_path / "a", {_FILE: {}, "src/x/test_b.py": _ALL_PASS}, unnamed_skips=3)
    curr = _run(tmp_path / "b", {_FILE: {"test_a": "failed"}, "src/x/test_b.py": _ALL_PASS})
    assert _compared(base, curr).cases.newly_failing == (CaseChange(_NAME, "skipped", "failed"),)


def test_a_new_file_was_not_there(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {"src/x/test_b.py": _ALL_PASS})
    curr = _run(tmp_path / "b", {_FILE: {"test_a": "failed"}, "src/x/test_b.py": _ALL_PASS})
    assert _compared(base, curr).cases.newly_failing == (CaseChange(_NAME, "", "failed"),)


def test_without_the_log_of_the_baseline_the_earlier_result_is_not_known(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS}, log=False)
    curr = _run(tmp_path / "b", {_FILE: {**_ALL_PASS, "test_a": "failed"}})
    assert _compared(base, curr).cases.newly_failing == (CaseChange(_NAME, "unknown", "failed"),)


def test_it_can_be_the_failure_that_had_no_name(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: {**_ALL_PASS, "test_a": "failed"}}, log=False)
    data = json.loads(base.read_text(encoding="utf-8"))
    data["units"][0]["tests"] = []
    base.write_text(json.dumps(data), encoding="utf-8")
    curr = _run(tmp_path / "b", {_FILE: {**_ALL_PASS, "test_a": "failed"}})
    assert _compared(base, curr).cases.newly_failing == ()
