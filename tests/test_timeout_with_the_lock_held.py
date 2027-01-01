"""The time limit of a test also ends a call that keeps the interpreter lock for ever.

No thread of Python runs then, so the usual timer cannot act. Such a call is what is left when
a module has broken the memory of Python.
"""

from __future__ import annotations

import json
import sys
import threading
from collections.abc import Iterator
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console

from pkcs11_check import plugin
from pkcs11_check.core import child_progress
from pkcs11_check.core.file_runner import (
    IsolatedReportConfig,
    load_run_state,
    run_isolated_pytest_units,
)
from pkcs11_check.core.report_log import iter_report_log_records

_LIMIT = 3
# PyDLL does not release the lock, unlike CDLL.
_TESTS = """
import ctypes, sys

def hold_the_lock(seconds):
    if sys.platform == "win32":
        ctypes.PyDLL("kernel32").Sleep(seconds * 1000)
    else:
        ctypes.PyDLL(None).sleep(seconds)

def test_before():
    pass

def test_that_hangs():
    hold_the_lock(600)

def test_after():
    pass
"""


@pytest.mark.timeout(180)
def test_the_report_names_the_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    file = tmp_path / "test_lock.py"
    file.write_text(_TESTS, encoding="utf-8")
    state_file, results = tmp_path / "state.json", tmp_path / "results.json"
    log = tmp_path / "report.jsonl"
    shown = StringIO()

    code = run_isolated_pytest_units(
        [str(file)],
        [f"--timeout={_LIMIT}"],
        timeout=_LIMIT,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig("json", results, jsonl_path=log),
        resume=False,
        stop_on_failure=False,
        console=Console(file=shown, force_terminal=False, width=400),
        granularity="file",
    )

    assert code == 1
    state = load_run_state(state_file)
    assert state is not None
    assert [result.status for result in state.results] == ["timeout"], shown.getvalue()
    summary = json.loads(results.read_text(encoding="utf-8"))["summary"]
    assert (summary["passed"], summary["timeout"], summary["crashed"]) == (1, 1, 0)
    ended = [
        record["nodeid"].rpartition("::")[2]
        for record in iter_report_log_records(log)
        if record["$report_type"] == "TimeoutExpired"
    ]
    assert ended == ["test_that_hangs"]
    log_text = capfd.readouterr().err
    assert "hold_the_lock" in log_text  # the stack, as after a usual timeout
    (line,) = [each for each in log_text.splitlines() if "per-test timeout expired" in each]
    assert line.endswith("test_lock.py::test_that_hangs ===")


def test_the_parent_writes_the_record_of_the_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for timed_out in (True, False):
        log = tmp_path / f"{timed_out}.jsonl"
        monkeypatch.setenv(child_progress.PROGRESS_ENV, f"{log}.progress")
        child_progress.begin()
        child_progress.note_test("test_a.py::test_x")
        child_progress.settle(log, timed_out=timed_out)
        kinds = [record["$report_type"] for record in iter_report_log_records(log)]
        assert kinds == ["TimeoutExpired"] * timed_out + [child_progress.CUT_OFF_TYPE]
        child_progress.end()


def test_a_run_in_one_process_has_no_second_timer(monkeypatch: pytest.MonkeyPatch) -> None:
    """It would end the whole command, before the results are written."""
    monkeypatch.setattr(plugin, "_second_timer_output", None)
    monkeypatch.setattr(plugin, "_second_timer_ends", None)
    started: list[object] = []
    monkeypatch.setattr(
        plugin.faulthandler, "dump_traceback_later", lambda *a, **_k: started.append(a)
    )
    plugin._start_second_timer(5)
    assert started == []
    monkeypatch.setattr(plugin, "_second_timer_output", sys.__stderr__)
    plugin._start_second_timer(5)
    ((seconds,),) = started
    assert 0 <= seconds - 5 - plugin._SECOND_TIMER_DELAY <= 5


class _Item:
    nodeid = "test_a.py::test_x"

    def get_closest_marker(self, name: str) -> None:
        return None


class _Settings:
    method = "thread"
    timeout = 30


@pytest.fixture
def second_timer(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """What happens to the timer that needs no lock, in a process that runs one file."""
    seen: list[str] = []
    monkeypatch.setenv(plugin.UNIT_CHILD_ENV, "1")
    monkeypatch.setattr(plugin, "_second_timer_output", sys.__stderr__)
    monkeypatch.setattr(plugin, "_second_timer_ends", None)
    for name, what in (("dump_traceback_later", "set"), ("cancel_dump_traceback_later", "away")):
        monkeypatch.setattr(plugin.faulthandler, name, lambda *a, _w=what, **k: seen.append(_w))
    yield seen
    plugin._stop_second_timer()


def _start_and_end(item: _Item) -> None:
    plugin.pytest_timeout_set_timer(item, _Settings())
    plugin.pytest_runtest_logstart(item.nodeid, ("", 0, ""))
    plugin.pytest_timeout_cancel_timer(item)


def test_tests_that_follow_each_other_share_the_second_timer(second_timer: list[str]) -> None:
    for _ in range(3):
        _start_and_end(_Item())
    assert second_timer == ["set"]


def test_a_test_without_a_limit_has_no_second_timer(second_timer: list[str]) -> None:
    """The one of the test before must not end it."""
    _start_and_end(_Item())
    plugin.pytest_runtest_logstart("test_a.py::test_without_limit", ("", 0, ""))
    assert second_timer == ["set", "away"]


def test_a_shorter_limit_sets_the_second_timer_again(second_timer: list[str]) -> None:
    _start_and_end(_Item())
    short = _Settings()
    short.timeout = 3
    item = _Item()
    plugin.pytest_timeout_set_timer(item, short)
    plugin.pytest_timeout_cancel_timer(item)
    assert second_timer == ["set", "set"]


def test_the_limit_of_a_test_that_ended_does_not_end_the_next(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expired: list[object] = []
    over = threading.Event()
    monkeypatch.setattr(plugin, "_on_timeout_expired", lambda i: (expired.append(i), over.set()))
    limits = plugin._Watchdog()
    first, second = object(), object()
    ended = limits.watch(first, 0.2)
    ended.cancel()
    hangs = limits.watch(second, 0.5)
    ended.cancel()  # late, and only for its own test
    assert over.wait(10)
    hangs.cancel()
    assert expired == [second]
