"""One line for each process that called the module, however it ended."""

from __future__ import annotations

import ctypes
import json
import os
import signal
import subprocess
import sys
import textwrap
import time
import warnings
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import file_runner, process_log
from tests._child_crash import CRASH

_START = """
import os, sys, threading, time
from ctypes import byref, c_ulong
from pkcs11_check.core.process_log import follow, run

def call(name, *args, rv=0, does=None, mechanism=None):
    def function(*_):
        if does is not None:
            does()
        return rv
    result = run(name, function, args, mechanism)
    follow(name, args, result)
    return result
"""


@pytest.fixture()
def log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.delenv(process_log.FOLDER_ENV, raising=False)
    path = tmp_path / "processes.jsonl"
    process_log.start_run(path)
    yield path
    process_log.finish_run()
    assert process_log.FOLDER_ENV not in os.environ


def _child(body: str, **env: str) -> subprocess.Popen[str]:
    code = _START + textwrap.dedent(body)
    return subprocess.Popen(
        [sys.executable, "-c", code],
        env={**os.environ, **env},
        stdout=subprocess.PIPE,
        encoding="utf-8",
    )


def _rows(path: Path) -> list[dict[str, Any]]:
    process_log.finish_run()
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _said_after(child: subprocess.Popen[str]) -> list[str]:
    child.communicate(timeout=60)
    process_log.note_end(child.pid, child.returncode)
    return process_log.finish_run()


def _row_of(path: Path, body: str, **env: str) -> dict[str, Any]:
    child = _child(body, **env)
    child.communicate(timeout=60)
    process_log.note_end(child.pid, child.returncode)
    (row,) = _rows(path)
    assert (row["pid"] == child.pid) is not process_log._python_is_a_launcher()
    return row


def test_what_a_process_did_is_in_its_line(log: Path) -> None:
    before = time.time()
    row = _row_of(
        log,
        """
        from pkcs11_check.core.process_log import note_module
        note_module("/lib/m.so")
        session = c_ulong(0)
        call("C_Initialize", None)
        for handle in (5, 6, 7):
            made = lambda: setattr(session, "value", handle)
            call("C_OpenSession", 2, 4, None, None, byref(session), does=made)
        call("C_OpenSession", 3, 4, None, None, byref(session), rv=0xB1)
        call("C_Login", 5, 1, b"1234", 4, rv=0xA0)
        call("C_Login", 5, 1, b"1234", 4)
        call("C_Login", 5, 0, b"5678", 4, rv=0x104)
        call("C_Logout", 5)
        call("C_CloseSession", 6)
        call("C_Sign", 5, b"x", 1, None, byref(session))
        call("C_Sign", 5, b"x", 1, b"room", byref(session), rv=0x150)
        call("C_GetTokenInfo", c_ulong(9), None, does=lambda: time.sleep(0.02))
        """,
        PYTEST_CURRENT_TEST="test_x.py::test_y[a b] (call)",
        PKCS11_CHECK_WORKER="w2",
        PKCS11_CHECK_RUN_ID="R1",
    )
    assert row["parent_pid"] == os.getpid()
    assert row["modules"] == ["/lib/m.so"]
    assert (row["test"], row["worker"], row["run_id"]) == ("test_x.py::test_y[a b]", "w2", "R1")
    first, last = (
        datetime.fromisoformat(row[name]).timestamp() for name in ("first_call", "last_call")
    )
    assert before - 1 < first < last < time.time() + 1
    nanoseconds = row["last_call_monotonic_ns"] - row["first_call_monotonic_ns"]
    assert last - first == pytest.approx(nanoseconds / 1e9, abs=0.001)
    assert (row["end"], row["finished"], row["running"]) == ({"exit_code": 0}, True, [])
    assert (row["calls"], row["threads"]) == (13, {"count": 1, "calls": [13]})
    assert row["sessions"] == {
        "opened": 3,
        "closed": 1,
        "ended_by_finalize": 0,
        "most_open": 3,
        "open_at_the_end": 2,
    }
    assert row["logins"] == [
        {"function": "C_Login", "user_type": 1, "rv": "0xa0", "count": 1},
        {"function": "C_Login", "user_type": 1, "rv": "0x0", "count": 1},
        {"function": "C_Login", "user_type": 0, "rv": "0x104", "count": 1},
        {"function": "C_Logout", "user_type": None, "rv": "0x0", "count": 1},
    ]
    assert row["slots"] == {"2": 10, "3": 1, "9": 1}
    sign = row["functions"]["C_Sign"]
    assert (sign["calls"], sign["returned"]) == (2, 2)
    assert (sign["length_queries"], sign["buffer_too_small"]) == (1, 1)
    slow = row["functions"]["C_GetTokenInfo"]
    assert 20_000 <= slow["longest_us"] <= slow["total_us"] < 5_000_000
    assert sum(slow["histogram_us"].values()) == 1 and min(map(int, slow["histogram_us"])) > 16_384
    assert not {"1234", "5678"} & set(json.dumps(row).split('"'))


def test_the_calls_of_each_thread_are_counted(log: Path) -> None:
    row = _row_of(
        log,
        """
        def work(count):
            for _ in range(count):
                call("C_GetInfo", None)
        threads = [threading.Thread(target=work, args=(100 * n,)) for n in (1, 2, 3)]
        [t.start() for t in threads]; [t.join() for t in threads]
        call("C_Finalize", None)
        """,
    )
    assert row["threads"]["count"] == 4 and sorted(row["threads"]["calls"]) == [1, 100, 200, 300]
    assert row["functions"]["C_GetInfo"]["calls"] == 600


def test_threads_that_call_a_function_first_at_the_same_time_share_its_row(log: Path) -> None:
    row = _row_of(
        log,
        """
        class Rows(dict):
            def get(self, name, default=None):
                found = super().get(name, default)
                if threading.current_thread() in threads:  # each has looked before one makes it
                    threads.remove(threading.current_thread())
                    all_have_looked.wait(30)
                return found

        call("C_Initialize", None)
        from pkcs11_check.core.process_log import _record
        _record._functions = Rows(_record._functions)
        all_have_looked = threading.Barrier(4)
        work = [threading.Thread(target=call, args=("C_GetInfo", None)) for _ in range(4)]
        threads = list(work)
        [t.start() for t in work]; [t.join() for t in work]
        """,
    )
    assert row["functions"]["C_GetInfo"]["calls"] == 4 and row["calls"] == 5


@pytest.mark.parametrize("how", ["crash", "kill"])
def test_the_call_in_which_a_process_ended_is_named(log: Path, how: str) -> None:
    ending = f"import os, signal, sys; {CRASH}" if how == "crash" else "say(); time.sleep(60)"
    child = _child(
        f"""
        def say():
            print("in the call", flush=True)
        def end():
            {ending}
        call("C_Initialize", None)
        call("C_SignInit", 5, None, 7, does=end, mechanism=0x251)
        """
    )
    if how == "kill":
        assert child.stdout is not None and child.stdout.readline() == "in the call\n"
        child.kill()
    child.communicate(timeout=60)
    process_log.note_end(child.pid, child.returncode)
    (row,) = _rows(log)
    (running,) = row["running"]
    assert (running["function"], running["mechanism"]) == ("C_SignInit", "0x00000251")
    assert row["first_call_monotonic_ns"] < running["since_monotonic_ns"]
    assert row["finished"] is False and row["calls"] == 2
    assert row["functions"]["C_SignInit"]["returned"] == 0
    if os.name == "posix":
        number = child.returncode * -1
        assert row["end"] == {"signal": number, "name": signal.Signals(number).name}
    else:
        assert row["end"] == {"exit_code": child.returncode}


def test_the_name_of_a_call_is_right_again_after_a_wild_write(log: Path) -> None:
    """Also if the next call is of the same function."""
    row = _row_of(
        log,
        """
        import ctypes
        from pkcs11_check.core import process_log
        def writes():
            name = type(row).function
            ctypes.memset(ctypes.addressof(row) + name.offset, 0x41, name.size)
        call("C_Initialize", None)
        row = process_log._record._page.threads[0]
        call("C_SignUpdate", 5, b"x", 1, does=writes)
        call("C_SignUpdate", 5, b"x", 1, does=lambda: os._exit(3))
        """,
    )
    (running,) = row["running"]
    assert running["function"] == "C_SignUpdate" and row["end"] == {"exit_code": 3}
    assert row["functions"]["C_SignUpdate"]["calls"] == 2


@pytest.mark.parametrize("value", [0x00, 0x41, 0xFF])
def test_no_call_fails_after_a_wild_write_over_the_whole_file(log: Path, value: int) -> None:
    """The record goes on, so it can still name the call in which the process dies."""
    child = _child(
        f"""
        import ctypes
        from pkcs11_check.core import process_log
        def writes():
            page = process_log._record._page
            ctypes.memset(ctypes.addressof(page), {value}, ctypes.sizeof(page))
        length, handle = c_ulong(4), c_ulong(8)
        mechanism = process_log._U64(0x1)
        for _ in range(2):
            call("C_Initialize", None, does=writes)
            call("C_OpenSession", 2, 4, None, None, byref(handle), does=writes)
            call("C_Login", 8, 1, b"1234", 4, does=writes)
            call("C_GenerateKey", 8, byref(mechanism), None, 0, byref(handle), does=writes)
            call("C_EncryptInit", 8, byref(mechanism), 8, mechanism=1, does=writes)
            call("C_Encrypt", 8, b"x", 1, None, byref(length), does=writes)
            call("C_Encrypt", 8, b"x", 1, b"room", byref(length), rv=0x150, does=writes)
            call("C_Encrypt", 8, b"x", 1, b"room", byref(length), does=writes)
            call("C_CloseSession", 8, does=writes)
            call("C_Finalize", None, does=writes)
        assert process_log._record is not None
        print("all calls were made")
        """
    )
    assert child.communicate(timeout=60)[0] == "all calls were made\n" and child.returncode == 0
    process_log.note_end(child.pid, child.returncode)
    assert process_log.running_calls(child.pid) == []
    assert _rows(log) == []


@pytest.mark.skipif(os.name == "nt", reason="Windows has no closed range")
@pytest.mark.parametrize("start", [-(1 << 20), 1 << 20])
def test_a_long_write_ends_the_process_before_it_gets_to_its_file(log: Path, start: int) -> None:
    row = _row_of(
        log,
        f"""
        import ctypes
        from pkcs11_check.core import process_log
        def writes():
            ctypes.memset(ctypes.addressof(process_log._record._page) + {start}, 0x41, 1 << 21)
        call("C_Initialize", None)
        call("C_SignInit", 5, None, 7, does=writes, mechanism=0x251)
        """,
    )
    (running,) = row["running"]
    assert (running["function"], running["mechanism"]) == ("C_SignInit", "0x00000251")
    assert row["end"]["name"] in ("SIGSEGV", "SIGBUS") and row["calls"] == 2


def test_sessions_end_with_their_slot_and_with_the_module(log: Path) -> None:
    row = _row_of(
        log,
        """
        session = c_ulong(0)
        for slot, handle in ((1, 5), (1, 6), (2, 7), (2, 7)):
            made = lambda: setattr(session, "value", handle)
            call("C_OpenSession", slot, 4, None, None, byref(session), does=made)
        call("C_CloseAllSessions", 1)
        call("C_CloseSession", 99, rv=0xB3)
        call("C_Finalize", None)
        """,
    )
    assert row["sessions"] == {
        "opened": 4,
        "closed": 2,
        "ended_by_finalize": 1,
        "most_open": 3,
        "open_at_the_end": 0,
    }


@pytest.mark.skipif(not hasattr(os, "fork"), reason="this system has no fork")
def test_a_forked_process_has_a_line_of_its_own(log: Path) -> None:
    child = _child(
        """
        from pkcs11_check.core.process_log import note_end
        call("C_Initialize", None)
        pid = os.fork()
        if pid == 0:
            call("C_GetInfo", None)
            os._exit(3)
        note_end(pid, os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
        call("C_Finalize", None)
        """
    )
    child.communicate(timeout=60)
    process_log.note_end(child.pid, child.returncode)
    rows = {row["pid"]: row for row in _rows(log)}
    parent = rows.pop(child.pid)
    (forked,) = rows.values()
    assert set(parent["functions"]) == {"C_Initialize", "C_Finalize"}
    assert (set(forked["functions"]), forked["parent_pid"]) == ({"C_GetInfo"}, child.pid)
    assert (parent["end"], forked["end"]) == ({"exit_code": 0}, {"exit_code": 3})


#: `copied` calls a function in C that returns twice: here, and in a copy of the process of which
#: Python knows nothing.
_COPIES = """
import ctypes
from pkcs11_check.core import process_log
copies = []
def copied():
    copies.append(ctypes.CDLL(None).fork())
def end_of_the_copy():
    return os.waitstatus_to_exitcode(os.waitpid(copies[-1], 0)[1])
"""


@pytest.mark.skipif(not hasattr(os, "fork"), reason="Windows makes no copy of a process")
@pytest.mark.parametrize("asks_for_the_number", [False, True])
@pytest.mark.parametrize("has_record", [True, False])
def test_a_copy_that_comes_back_from_the_module_ends(
    log: Path, asks_for_the_number: bool, has_record: bool
) -> None:
    """It would go on with the same tests, and nothing would end it."""
    body = f"""
        if {asks_for_the_number}:
            process_log._mark = process_log._SameNumber()
        call("C_Initialize", None)
        call("C_GetInfo", None, does=copied)
        print("here", end_of_the_copy(), flush=True)
        call("C_Finalize", None)
        """
    env = {} if has_record else {process_log.FOLDER_ENV: ""}
    child = _child(_COPIES + textwrap.dedent(body), **env)
    assert child.communicate(timeout=60)[0] == "here 0\n" and child.returncode == 0
    process_log.note_end(child.pid, 0)
    remarks = process_log.finish_run()
    if not has_record:
        assert remarks == [] and not log.exists()
        return
    (row,) = _rows(log)
    assert (row["copied_in"], row["calls"], row["running"]) == ("C_GetInfo", 3, [])
    assert row["functions"]["C_GetInfo"]["returned"] == 1
    (remark,) = remarks
    assert "in C_GetInfo" in remark


@pytest.mark.skipif(not hasattr(os, "fork"), reason="Windows makes no copy of a process")
@pytest.mark.parametrize("has_record", [True, False])
def test_a_wild_write_into_the_mark_ends_no_process(log: Path, has_record: bool) -> None:
    """The process goes on, and a copy of it is still ended."""
    body = """
        def writes():
            if isinstance(process_log._mark, memoryview):
                process_log._mark[0] = 0
        call("C_Initialize", None, does=writes)
        print("goes on", flush=True)
        call("C_GetInfo", None, does=copied)
        print("here", end_of_the_copy(), flush=True)
        """
    env = {} if has_record else {process_log.FOLDER_ENV: ""}
    child = _child(_COPIES + textwrap.dedent(body), **env)
    assert child.communicate(timeout=60)[0] == "goes on\nhere 0\n" and child.returncode == 0
    if has_record:
        assert _rows(log)[0]["copied_in"] == "C_GetInfo"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="Windows makes no copy of a process")
def test_a_process_of_the_module_that_does_not_come_back_is_left_alone(log: Path) -> None:
    body = """
        def helper():
            copied()
            if copies[-1] == 0:
                time.sleep(0.2)
                os._exit(7)
        call("C_Initialize", None, does=helper)
        call("C_GetInfo", None)
        assert end_of_the_copy() == 7
        """
    assert _said_after(_child(_COPIES + textwrap.dedent(body))) == []
    (row,) = _rows(log)
    assert (row["copied_in"], row["calls"], row["end"]) == (None, 2, {"exit_code": 0})


def test_a_wild_write_is_not_taken_for_a_copy(log: Path) -> None:
    body = """
        from pkcs11_check.core import process_log
        call("C_GetInfo", None)
        process_log._record._page.copied_in = b"AAAA"
        """
    assert _said_after(_child(body)) == []
    assert _rows(log)[0]["copied_in"] == "AAAA"


def test_a_process_nobody_waited_for_has_no_end(log: Path) -> None:
    child = _child('call("C_GetInfo", None)')
    child.communicate(timeout=60)
    assert process_log.collect() == 0  # it may still run
    (row,) = _rows(log)
    assert row["end"] is None and row["finished"] is True


@pytest.mark.skipif(process_log._python_is_a_launcher(), reason="here all others are such tests")
def test_a_process_behind_a_launcher_gets_its_end_and_its_real_parent(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The python.exe of a virtual environment on Windows starts the real one and waits for it."""
    launcher = "import subprocess, sys; sys.exit(subprocess.call([sys.executable, '-c', {!r}]))"
    code = f"{_START}\ncall('C_GetInfo', None); sys.exit(4)"
    child = subprocess.Popen([sys.executable, "-c", launcher.format(code)])
    child.communicate(timeout=60)
    process_log.note_end(child.pid, child.returncode)
    assert process_log.collect() == 0  # on other systems it is a process that nobody waited for
    monkeypatch.setattr(process_log, "_python_is_a_launcher", lambda: True)
    folder = Path(os.environ[process_log.FOLDER_ENV])
    (folder / f"1-1{process_log._SUFFIX}").touch()  # just being made
    (folder / f"2-1{process_log._SUFFIX}").mkdir()  # cannot be read, like one that is gone
    process_log.note_end(child.pid, child.returncode)
    (folder / f"2-1{process_log._SUFFIX}").rmdir()
    (row,) = _rows(log)
    assert row["pid"] != child.pid and row["parent_pid"] == os.getpid()
    assert row["end"] == {"exit_code": 4}


def test_a_file_that_is_still_in_use_waits_for_the_next_time(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On Windows, the process behind a launcher that was killed ends a little later."""
    process_log.run("C_GetInfo", lambda *_: 0, (None,))
    process_log.note_end(os.getpid(), 0)
    with monkeypatch.context() as patch, warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        patch.setattr(Path, "unlink", lambda *_, **__: (_ for _ in ()).throw(PermissionError()))
        assert process_log.collect() == 0
    assert seen == []
    process_log.forget()  # on Windows this process really had it in use
    assert process_log.collect() == 1 and len(_rows(log)) == 1


@pytest.mark.skipif(
    process_log._python_is_a_launcher(), reason="the number is that of the launcher"
)
def test_an_end_goes_past_an_earlier_process_that_had_the_number_of_the_launcher(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows gives the number of a process that has ended to a new one."""
    code = f"{_START}\ncall('C_GetInfo', None); os._exit(4)"
    child = subprocess.Popen([sys.executable, "-c", code])
    child.communicate(timeout=60)
    folder = Path(os.environ[process_log.FOLDER_ENV])
    (own,) = folder.glob(f"{child.pid}-*")
    earlier = folder / f"{os.getpid()}-1{process_log._SUFFIX}"  # had the number of this one
    earlier.write_bytes(own.read_bytes())
    process_log.note_end(os.getpid(), 0)
    monkeypatch.setattr(process_log, "_python_is_a_launcher", lambda: True)
    process_log.note_end(os.getpid(), 4)
    ends = [row["end"] for row in _rows(log)]
    assert sorted(ends, key=str) == [{"exit_code": 0}, {"exit_code": 4}]


@pytest.mark.parametrize("outer", [{}, {"PYTEST_CURRENT_TEST": "b.py::who_started_it (call)"}])
def test_a_process_that_runs_many_tests_names_none(log: Path, outer: dict[str, str]) -> None:
    """Only a process that a test has started belongs to it, whatever the program is called."""
    many = """
        os.environ["PYTEST_CURRENT_TEST"] = "a.py::first (call)"
        call("C_GetInfo", None)
    """
    assert _row_of(log, many, **outer)["test"] is None


def test_a_process_that_ctrl_c_ended_has_its_end(
    log: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ready = tmp_path / "ready"

    def interrupted(*_: Any) -> None:
        while not ready.exists():
            time.sleep(0.05)
        raise KeyboardInterrupt

    monkeypatch.setattr(file_runner, "_wait_for_child", interrupted)
    code = f"{_START}\ncall('C_GetInfo', None); open({str(ready)!r}, 'w'); time.sleep(600)"
    with pytest.raises(KeyboardInterrupt):
        file_runner._run_subprocess_tee(
            [sys.executable, "-c", code], env=dict(os.environ), timeout=9
        )
    (row,) = _rows(log)
    assert row["end"] is not None and row["finished"] is False


def test_lines_are_added_while_the_run_goes_on(log: Path) -> None:
    for count in (1, 2):
        child = _child('call("C_GetInfo", None)')
        child.communicate(timeout=60)
        process_log.note_end(child.pid, child.returncode)
        assert process_log.collect() == 1
        assert len(log.read_text(encoding="utf-8").splitlines()) == count
    assert len(_rows(log)) == 2


@pytest.mark.skipif(sys.platform == "win32", reason="no limit for the size of a file")
def test_a_full_disk_leaves_no_half_line_and_loses_none(log: Path) -> None:
    import resource

    def ended() -> None:
        child = _child('call("C_GetInfo", None)')
        child.communicate(timeout=60)
        process_log.note_end(child.pid, child.returncode)

    ended()
    assert process_log.collect() == 1
    before = log.read_bytes()
    ended()
    _, most = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (len(before) + 20, most))
    try:
        with pytest.warns(match="cannot be written"):
            assert process_log.collect() == 0
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (most, most))
    assert log.read_bytes() == before
    ended()
    assert process_log.collect() == 2
    assert len({row["pid"] for row in _rows(log)}) == 3


def test_a_process_that_does_not_call_the_module_has_no_line(log: Path) -> None:
    child = _child("pass")
    child.communicate(timeout=60)
    process_log.note_end(child.pid, child.returncode)
    assert _rows(log) == [] and not log.exists()


def test_a_new_run_starts_a_new_file_and_a_resumed_one_adds_to_it(tmp_path: Path) -> None:
    path = tmp_path / "processes.jsonl"
    for resume, lines in ((False, 1), (False, 1), (True, 2)):
        process_log.start_run(path, resume=resume)
        process_log.run("C_GetInfo", lambda *_: 0, (None,))
        assert len(_rows(path)) == lines


def test_without_a_run_a_call_is_only_a_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(process_log.FOLDER_ENV, raising=False)
    process_log.forget()
    assert process_log.run("C_GetInfo", lambda *args: len(args), (1, 2)) == 2
    process_log.follow("C_OpenSession", (1,), 0)
    process_log.note_end(os.getpid(), 0)
    assert process_log.collect() == 0


def test_a_folder_that_cannot_be_used_costs_one_warning_and_no_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(process_log.FOLDER_ENV, str(tmp_path / "gone"))
    process_log.forget()
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        assert [process_log.run("C_GetInfo", lambda *_: 7, (None,)) for _ in range(3)] == [7] * 3
    assert len(seen) == 1 and "process" in str(seen[0].message)
    process_log.forget()


def test_an_argument_of_any_kind_is_no_problem(log: Path) -> None:
    """Probes give modules the strangest arguments."""
    for name in ("C_OpenSession", "C_CloseSession", "C_CloseAllSessions", "C_Login", "C_Sign"):
        for args in ((), (None,) * 5, (object(),) * 5, (-1, "x", b"", 2**70, 1.5)):
            process_log.run(name, lambda *_: 0, args)
            process_log.follow(name, args, 0)
    (row,) = _rows(log)
    assert row["calls"] == 20


@pytest.mark.skipif(sys.platform != "linux", reason="other systems count blocks later")
def test_the_file_has_its_place_on_the_disk_from_the_start(log: Path) -> None:
    """Else a full disk would end the process at a later call, like a crash of the module."""
    process_log.run("C_GetInfo", lambda *_: 0, (None,))
    (file,) = Path(os.environ[process_log.FOLDER_ENV]).iterdir()
    assert file.stat().st_blocks * 512 >= file.stat().st_size > 0


def test_a_number_that_is_used_again_is_the_newer_process(log: Path) -> None:
    for _ in range(2):
        process_log.forget()
        process_log.run("C_GetInfo", lambda *_: 0, (None,))
    process_log.note_end(os.getpid(), 3)
    ends = [
        row["end"] for row in sorted(_rows(log), key=lambda row: row["first_call_monotonic_ns"])
    ]
    assert ends == [None, {"exit_code": 3}]


def test_a_call_without_a_buffer_asks_for_the_length_only_if_it_gives_a_place_for_it(
    log: Path,
) -> None:
    place = ctypes.byref(ctypes.c_ulong(0))
    calls = {
        "C_GetInterfaceList": [(None, place), (b"room", place)],
        "C_SignMessageNext": [
            (5, None, 0, b"x", 1, None, None),
            (5, None, 0, b"x", 1, None, place),
        ],
        "C_EncryptMessageNext": [(5, None, 0, b"x", 1, None, place, 0)],
        "C_Sign": [(5, b"x", 1, None, None)],
    }
    for name, each in calls.items():
        for args in each:
            process_log.call(name, lambda *_: 0, args)
    (row,) = _rows(log)
    asked = {name: function["length_queries"] for name, function in row["functions"].items()}
    assert asked == {
        "C_GetInterfaceList": 1,
        "C_SignMessageNext": 1,
        "C_EncryptMessageNext": 1,
        "C_Sign": 0,
    }


def test_a_long_name_costs_only_its_end(log: Path) -> None:
    # As the environment gives it, also where the system knows only ASCII.
    name = os.fsdecode(("test_ä.py::test_" + "ä" * 5000).encode())
    row = _row_of(log, 'call("C_GetInfo", None)', PYTEST_CURRENT_TEST=f"{name} (call)")
    assert name.startswith(row["test"]) and len(row["test"]) >= 600


def test_a_process_that_is_just_starting_is_left_alone(log: Path) -> None:
    starting = Path(os.environ[process_log.FOLDER_ENV], f"1-1{process_log._SUFFIX}")
    starting.touch()
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        assert process_log.collect() == 0
        assert starting.exists() and _rows(log) == []
    assert seen == []


@pytest.mark.parametrize(
    "calls", [None, "x", [1], [{}], [{"function": 5}], [{"function": None, "mechanism": "0x1"}]]
)
def test_calls_from_a_damaged_file_are_no_error(calls: object) -> None:
    assert process_log.calls_text(calls) == ""


@pytest.mark.parametrize("mechanism", ["zz", 5, None, [1]])
def test_a_damaged_mechanism_leaves_the_name_of_the_call(mechanism: object) -> None:
    calls = [{"function": "C_Sign", "mechanism": mechanism}]
    assert process_log.calls_text(calls) == "C_Sign"
