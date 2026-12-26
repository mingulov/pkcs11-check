"""report checks: one attempt that checked everything is not the same as several together."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.check_evidence import PROPERTY, VERSION
from pkcs11_check.core.moved_tests import shipped_moved_tests
from pkcs11_check.report.__main__ import main as report_main
from pkcs11_check.report.checks import compare_checks, read_checks
from tests.test_check_evidence import _check, _log

_NAME = "test_x.py::t"
_A, _B = _check("reference_bytes", data="a"), _check("reference_bytes", data="b")


def _attempt(
    *checks: dict[str, str],
    planned: int = 2,
    outcome: str = "passed",
    teardown: bool = True,
    evidence: bool = True,
) -> list[dict[str, Any]]:
    row = {"$report_type": "TestReport", "nodeid": _NAME, "outcome": "passed"}
    value = {"v": VERSION, "planned": planned, "checks": list(checks)}
    saved = {"user_properties": [[PROPERTY, value]]} if evidence else {}
    rows = [{**row, "when": "setup"}, {**row, **saved, "when": "call", "outcome": outcome}]
    # pytest repeats the properties of the call in the teardown report.
    return [*rows, {**row, **saved, "when": "teardown"}] if teardown else rows


def _skipped() -> list[dict[str, Any]]:
    row = {"$report_type": "TestReport", "nodeid": _NAME}
    return [
        {**row, "when": "setup", "outcome": "skipped"},
        {**row, "when": "teardown", "outcome": "passed"},
    ]


def _report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], *attempts: list[dict[str, Any]]
) -> tuple[int, dict[str, Any]]:
    before = _log(tmp_path / "before.jsonl", *_attempt(_A, _B))
    after = _log(tmp_path / "after.jsonl", *(row for attempt in attempts for row in attempt))
    code = report_main(["checks", "--report-log", str(after), "--before", str(before), "--json"])
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize(
    ("attempts", "complete", "combined", "code"),
    [
        ([_attempt(_A, _B)], [True], False, 0),
        ([_attempt(_A), _attempt(_B)], [False, False], True, 0),
        ([_attempt(_A), _attempt(_A)], [False, False], False, 1),
        ([_attempt(_A), _attempt(_A, _B)], [False, True], False, 0),
        # The plan of 1 is complete for itself, but not for the largest plan of the test.
        ([_attempt(_A, planned=1), _attempt(_B)], [False, False], True, 0),
        ([_skipped(), _attempt(_A, _B)], [False, True], False, 0),
        ([_skipped(), _attempt(_A), _attempt(_B)], [False, False, False], True, 0),
    ],
    ids=[
        "together",
        "a-then-b",
        "a-twice",
        "a-then-both",
        "other-plan",
        "skipped-first",
        "skipped-a-b",
    ],
)
def test_only_the_union_covers_the_inputs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    attempts: list[Any],
    complete: list[bool | None],
    combined: bool,
    code: int,
) -> None:
    result, report = _report(tmp_path, capsys, *attempts)
    assert result == code  # the same as without the attempt view
    case = report["cases"][_NAME]
    assert [each["complete"] for each in case["attempts"]] == complete
    assert case["only_combined"] is combined
    assert bool(report["summary"]["only_combined"]) is combined
    assert bool(report["changes"]["only_combined"]) is combined


def test_another_reference_is_no_other_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    other = {**_A, "reference": "another table"}
    _code, report = _report(tmp_path, capsys, _attempt(_A), _attempt(other))
    case = report["cases"][_NAME]
    assert case["only_combined"] is False  # input b has no result in any attempt
    assert [each["checks"] for each in case["attempts"]] == [[_A], [other]]


def test_a_missing_teardown_stays_visible_after_a_complete_retry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, report = _report(tmp_path, capsys, _attempt(_A, teardown=False), _attempt(_A, _B))
    case = report["cases"][_NAME]
    assert code == 1  # as today: an attempt ended without a result
    assert [each["finished"] for each in case["attempts"]] == [False, True]
    assert case["only_combined"] is False


def test_an_earlier_mismatch_is_not_erased_by_a_whole_attempt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    wrong = {**_A, "status": "mismatch"}
    code, report = _report(tmp_path, capsys, _attempt(wrong, outcome="failed"), _attempt(_A, _B))
    assert code == 1
    assert report["cases"][_NAME]["outcome"] == "failed"


def test_an_attempt_without_a_record_is_unknown(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _code, report = _report(tmp_path, capsys, _attempt(evidence=False), _attempt(_A), _attempt(_B))
    case = report["cases"][_NAME]
    assert [each["complete"] for each in case["attempts"]] == [None, False, False]
    assert case["only_combined"] is None  # the unknown attempt may have been the whole one


def test_an_attempt_that_died_in_its_call_is_unknown(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    died = _attempt()[:1]  # only the setup was saved
    _code, report = _report(tmp_path, capsys, died, _attempt(_A), _attempt(_B))
    case = report["cases"][_NAME]
    assert case["only_combined"] is None
    assert [each["inputs"] for each in case["attempts"]] == [None, 1, 1]
    assert case["attempts"][0]["complete"] is False  # it did not reach its end
    assert len(report["summary"]["attempts_unknown"]) == 1


def test_small_plans_do_not_hide_that_no_attempt_did_the_earlier_work(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, report = _report(tmp_path, capsys, _attempt(_A, planned=1), _attempt(_B, planned=1))
    assert code == 0
    assert report["changes"]["lost"] == []
    assert len(report["changes"]["only_combined"]) == 1


@pytest.mark.parametrize(
    "other", [{**_A, "reference": "another table"}, _check("length", data="a")]
)
def test_one_whole_attempt_needs_the_same_reference_and_method(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], other: dict[str, str]
) -> None:
    """Each attempt has a result for both inputs, but none has both earlier comparisons."""
    weak_b = _check("length", data="b")
    code, report = _report(tmp_path, capsys, _attempt(_A, weak_b), _attempt(other, _B))
    assert code == 0
    assert report["summary"]["only_combined"] == []
    assert len(report["changes"]["only_combined"]) == 1


def test_a_combination_in_both_reports_is_no_change(tmp_path: Path) -> None:
    log = _log(tmp_path / "log.jsonl", *_attempt(_A), *_attempt(_B))
    assert compare_checks(read_checks(log), read_checks(log))["only_combined"] == []


def test_the_marker_of_another_process_ends_an_attempt(tmp_path: Path) -> None:
    def marker(number: int) -> dict[str, Any]:
        return {"$report_type": "IsolatedUnitReport", "target": "test_x.py", "attempt": number}

    first, second = _attempt(_A)[:1], _attempt(_B)[1:]  # the second has no saved setup
    log = _log(tmp_path / "log.jsonl", marker(0), *first, marker(1), *second)
    attempts = read_checks(log)[_NAME].attempts
    assert [(each.number, each.phases, each.finished) for each in attempts] == [
        (0, ["setup"], False),
        (1, ["call", "teardown"], None),
    ]
    assert attempts[1].complete(1) is None


def test_the_moved_file_keeps_its_attempts(tmp_path: Path) -> None:
    ((old, new),) = shipped_moved_tests().files.items()

    def saved(name: str, file: str, *rows: dict[str, Any]) -> Any:
        nodeid = f"pkcs11_check/{file}::t"
        return read_checks(_log(tmp_path / name, *({**row, "nodeid": nodeid} for row in rows)))

    before = saved("old.jsonl", old, *_attempt(_A, _B))
    after = saved("new.jsonl", new, *_attempt(_A), *_attempt(_B))
    changes = compare_checks(before, after)
    assert changes["lost"] == [] and len(changes["only_combined"]) == 1


def test_the_text_names_the_test_once_in_each_list(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = _log(tmp_path / "log.jsonl", *_attempt(_A), *_attempt(_B))
    before = _log(tmp_path / "before.jsonl", *_attempt(_A, _B))
    assert report_main(["checks", "--report-log", str(log), "--before", str(before)]) == 0
    shown = capsys.readouterr().out
    assert "only over several attempts: 1" in shown
    assert "now only by several together: 1" in shown
    assert shown.count(f"{_NAME}: 2 attempts with 1, 1 of 2 planned inputs") == 2
    assert "ot known" not in shown


@pytest.mark.parametrize("echoes", [1, 2])
def test_a_repeated_teardown_is_no_attempt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], echoes: int
) -> None:
    echo = _attempt(_A)[-1:] * echoes
    _code, report = _report(tmp_path, capsys, _attempt(_A), echo, _attempt(_B))
    case = report["cases"][_NAME]
    assert [each["phases"] for each in case["attempts"]] == [["setup", "call", "teardown"]] * 2
    assert case["only_combined"] is True
