"""Report counters are not isolated scheduler outcomes."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import file_runner as runner
from pkcs11_check.core._report_records import _isolated_unit_report
from pkcs11_check.core._run_units import FileRunResult, FileRunState


def _example() -> FileRunState:
    # Multiple recorded calls for the same ID still count only once.
    active, static, empty = "test_one.py", "test_two.py", "test_three.py"
    rows = [_isolated_unit_report(active, 0)]
    for name, verdict in [("a", "passed"), ("b", "passed"), ("c", "skipped"), ("b", "passed")]:
        for phase in ("setup", "call", "teardown"):
            rows.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": f"{active}::test_{name}",
                    "when": phase,
                    "outcome": verdict if phase == "call" else "passed",
                }
            )
    units = [active, static, empty]
    return FileRunState(
        units,
        "synthetic",
        [FileRunResult(u, "passed", 0, 0.1) for u in units],
        report_records_by_unit={
            active: rows,
            static: [_isolated_unit_report(static, 0, reason="unavailable", skipped=3)],
            empty: [_isolated_unit_report(empty, 0, reason="unavailable", skipped=0)],
        },
    )


def _display(state: FileRunState, tmp_path: Path, *, resumed: bool = False) -> tuple[str, int]:
    buf = io.StringIO()
    console = Console(file=buf, width=160, force_terminal=False)
    args: dict[str, Any] = dict(
        state=state,
        state_file=tmp_path / "state.json",
        report_config=None,
        collected_items=None,
        resume=resumed,
        console=console,
        provenance=None,
        parent_provenance_record={},
    )
    if resumed:
        code = runner._exit_code_for_no_pending_units(
            **args, units=state.units, collection_failure_present=False
        )
    else:
        details, incomplete = runner._write_final_reports(
            **args, per_unit_details={}, executed_units=set(state.units)
        )
        code = runner._final_state_exit_code(state, 0, details, incomplete)
    return buf.getvalue(), code


@pytest.mark.parametrize("resumed", [False, True])
def test_report_counts_explain_static_skips_without_counting_phases(
    tmp_path: Path,
    resumed: bool,
) -> None:
    text, code = _display(_example(), tmp_path, resumed=resumed)
    assert code == 0
    assert "Report counters: 2 passed, 4 skipped" in text
    assert "Pre-execution: 3 skipped cases, 1 proved-empty unit" in text
    assert "Scheduler units | Totals: 3 passed (3 total)" in text
    assert text.count("3 passed") == 1


def test_unit_totals_count_each_status_as_it_is_written(tmp_path: Path) -> None:
    """A status from a changed state file is shown, not read as markup."""
    state = _example()
    pairs = zip(state.units, ("a", "b", "[/red]"), strict=True)
    state.results = [FileRunResult(unit, status, 0, 0.1) for unit, status in pairs]
    text, _code = _display(state, tmp_path)
    assert "Scheduler units | Totals: 1 [/red], 1 a, 1 b (3 total)" in text


def test_unknown_skip_is_incomplete_not_a_skipped_case(tmp_path: Path) -> None:
    state = _example()
    static = state.units[1]
    state.results[1] = FileRunResult(static, "failed", 1, 0)
    state.report_records_by_unit[static] = [
        _isolated_unit_report(static, 0, reason="unprovable-unavailable", skipped=0)
    ]
    text, code = _display(state, tmp_path)
    assert code != 0
    assert "Report counters (incomplete): 2 passed, 1 skipped, 1 error" in text
    assert "1 unproved count" in text
    assert "1 proved-empty unit" in text


def test_missing_detail_does_not_invent_cases(tmp_path: Path) -> None:
    state = _example()
    state.report_records_by_unit.clear()
    text, code = _display(state, tmp_path)
    assert code == 0  # Best-effort rendering is not a new verdict gate.
    assert "Report counters: unavailable" in text
    counters = next(line for line in text.splitlines() if line.startswith("Report counters"))
    assert "skipped" not in counters and "passed" not in counters


def test_a_file_without_a_selected_test_is_not_incomplete(tmp_path: Path) -> None:
    """pytest ends with code 5 there and writes no result: the file has none, and none is lost."""
    state = _example()
    state.units.append("test_other.py")
    state.results.append(FileRunResult("test_other.py", "empty", 5, 0.1))
    text, code = _display(state, tmp_path)
    assert code == 0
    assert "Report counters: 2 passed, 4 skipped" in text


def test_pre_execution_skips_do_not_absorb_runtime_skips_in_the_same_file(tmp_path: Path) -> None:
    a, b = "test_one.py::test_a", "test_one.py::test_b"
    state = FileRunState(
        [a, b],
        "synthetic",
        [FileRunResult(k, "passed", 0, 0) for k in (a, b)],
        report_records_by_unit={
            a: [_isolated_unit_report(a, 0, reason="unavailable", skipped=1)],
            b: [
                _isolated_unit_report(b, 0),
                {"$report_type": "TestReport", "nodeid": b, "when": "call", "outcome": "skipped"},
            ],
        },
    )
    text, code = _display(state, tmp_path)
    assert code == 0
    assert "Report counters: 2 skipped" in text
    assert "Pre-execution: 1 skipped case\n" in text


def test_proved_empty_records_zero_not_an_invented_skip(tmp_path: Path) -> None:
    target = "test_empty.py"
    state = FileRunState(
        [target],
        "synthetic",
        [FileRunResult(target, "passed", 0, 0)],
        report_records_by_unit={
            target: [_isolated_unit_report(target, 0, reason="unavailable", skipped=0)]
        },
    )
    text, code = _display(state, tmp_path)
    assert code == 0
    assert "Report counters: 0 recorded outcomes" in text
    assert "Pre-execution: 1 proved-empty unit" in text
    assert "skipped" not in text


@pytest.mark.parametrize("error", [OSError, ValueError])
@pytest.mark.parametrize("failed", [False, True])
def test_display_failure_cannot_change_report_completeness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: type[Exception],
    failed: bool,
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise error("closed console")

    state = _example()
    if failed:
        state.results[0] = FileRunResult(state.units[0], "failed", 1, 0)
    _, expected = _display(state, tmp_path)
    assert bool(expected) is failed
    capsys.readouterr()
    monkeypatch.setattr(Console, "print", broken)
    _, code = _display(state, tmp_path)
    assert code == expected
    assert capsys.readouterr().err.splitlines() == [
        f"Warning: could not display isolated report counters ({error.__name__})"
    ]


def test_closed_diagnostic_stream_preserves_the_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise OSError("closed console")

    closed = io.StringIO()
    closed.close()
    with monkeypatch.context() as patch:
        patch.setattr(Console, "print", broken)
        patch.setattr(runner.sys, "stderr", closed)
        _, code = _display(_example(), tmp_path)
    assert code == 0


def test_counter_bug_is_not_treated_as_a_broken_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def invalid(*args: object, **kwargs: object) -> None:
        raise ValueError("invalid accounting")

    monkeypatch.setattr(runner, "_report_counter_lines", invalid)
    with pytest.raises(ValueError, match="invalid accounting"):
        _display(_example(), tmp_path)
