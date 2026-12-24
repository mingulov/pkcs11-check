"""A probe that is ended at its limit says how far it got, and only a call counts as a hang."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.testcases._probes import _progress, runner
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed

# The real probe children load this first: it stands in for the module and its session.
_STAND_IN = """
import os, time
from pkcs11_check.testcases._probes import session

def _pause(name):
    time.sleep(float(os.environ.get("STAND_IN_" + name, "0")))

def _work(how, template, count):
    # What a module may do with a list of attributes that is really there.
    taken = []
    for page in range(count):
        if how == "read":  # 170 attributes on each memory page
            template[(page * 170) % count].type
            time.sleep(0.01)
        elif how == "take":
            taken.append(bytearray(32 << 20))
            time.sleep(0.2)
        elif how == "sleep":
            time.sleep(1)
        elif how == "refuse slowly":
            time.sleep(12)
            return
        else:
            assert how == "loop"

class Module:
    rv_trace = ()
    call_log = {}
    mechanism_counts = {}
    call_log_ok = {}
    mechanism_rv_counts = {}

    @classmethod
    def from_lib(cls, *args, **kwargs):
        return cls()

    def C_Initialize(self, args):
        return 0

    def _call(self, name, *args):
        _pause("CALL")
        if name == "C_CreateObject" and "STAND_IN_LARGE" in os.environ:
            _work(os.environ["STAND_IN_LARGE"], args[1], args[2])
        return 0

    def C_CreateObject(self, *args):
        return self._call("C_CreateObject", *args)

    def C_GenerateKey(self, *args):
        for _ in range(int(os.environ.get("STAND_IN_CALLS", "1"))):
            rv = self._call("C_GenerateKey", *args)
        return rv

    def C_CloseSession(self, handle):
        return 0

    def C_Finalize(self, args):
        _pause("FINALIZE")
        return 0

_pause("START")
session.RawPKCS11 = Module
session.get_slot_ids = lambda raw: [0]
session.resolve_slot_id = lambda slots, slot: 0
session.open_session = lambda raw, slot, flags: 1
session.login_user = lambda *args: _pause("LOGIN")
session.close_session_quietly = lambda raw, handle: None
"""


@pytest.fixture()
def stand_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "sitecustomize.py").write_text(_STAND_IN, encoding="utf-8")
    paths = [str(tmp_path), os.environ.get("PYTHONPATH", "")]
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(filter(None, paths)))
    monkeypatch.setattr(runner, "_test_timeout", None)
    monkeypatch.setattr(runner, "_test_started", None)
    classification.clear()


def _probe(**limits: Any) -> runner.ProbeResult:
    return runner.run_probe(
        "arithmetic_overflow",
        {
            "module_path": "stand-in",
            "which": "key_value_len_overflow",
            "mech_name": "CKM_AES_KEY_GEN",
        },
        pin="1234",
        **limits,
    )


def _verdict(result: runner.ProbeResult) -> tuple[str, str]:
    with pytest.raises(pytest.fail.Exception):
        assert_subprocess_completed(
            result.returncode,
            result.stdout,
            result.stderr,
            context="probe",
            observation=result.observation,
        )
    (record,) = classification.get_records()
    return record.reason, record.summary


@pytest.mark.parametrize("slow", ["START", "LOGIN"])
def test_a_slow_start_or_login_is_not_a_hang(
    stand_in: None, monkeypatch: pytest.MonkeyPatch, slow: str
) -> None:
    monkeypatch.setenv(f"STAND_IN_{slow}", "8")

    result = _probe()

    assert (result.returncode, "rv=0" in result.stdout) == (0, True), result.stderr


@pytest.mark.parametrize(
    ("slow", "reason", "text"),
    [
        ("LOGIN", "probe_incomplete", "the call under test was never made"),
        ("CALL", "crash", "module hung -- subprocess timed out without returning"),
        ("FINALIZE", "crash", "module hung while closing"),
    ],
)
def test_the_verdict_names_where_the_probe_stood(
    stand_in: None, monkeypatch: pytest.MonkeyPatch, slow: str, reason: str, text: str
) -> None:
    monkeypatch.setenv(f"STAND_IN_{slow}", "600")

    result = _probe(timeout=30 if slow == "CALL" else 20)

    assert result.returncode == 124, result.stderr
    assert ("rv=0" in result.stdout) is (slow == "FINALIZE")
    got_reason, summary = _verdict(result)
    assert got_reason == reason
    assert text in summary


def test_many_slow_calls_are_not_a_hang(stand_in: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every call returns after 2 s, there are only too many of them for the limit."""
    monkeypatch.setattr(runner, "_test_file", "test_a.py")
    monkeypatch.setattr(runner, "_hung_files", set())
    monkeypatch.setenv("STAND_IN_CALL", "2")
    monkeypatch.setenv("STAND_IN_CALLS", "100")

    result = _probe(timeout=20)

    assert result.returncode == 124, result.stderr
    reason, summary = _verdict(result)
    assert reason == "probe_incomplete"
    assert "module hung" not in summary
    assert "its last call had begun only shortly before" in summary
    assert not runner._hung_files


def test_a_line_from_the_module_does_not_name_the_phase(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = runner.ProbeResult(
        returncode=124,
        stdout="",
        stderr="_P11CHECK_PROBE_PHASE:setup\n_P11CHECK_PROBE_PHASE:call\n_P11CHECK_SUBPROCESS_TIMEOUT:1s\n",
        observation=None,
        cleanup_state=None,
        cleanup_detail=None,
    )

    assert _verdict(result)[0] == "crash"


@pytest.mark.parametrize(
    ("test_limit", "probe_limit"), [(None, 60), (0, 60), (180, 60), (60, 48), (10, 8), (1, 1)]
)
def test_the_probe_limit_ends_before_the_test_limit(
    monkeypatch: pytest.MonkeyPatch, test_limit: float | None, probe_limit: int
) -> None:
    monkeypatch.setattr(runner, "_test_timeout", test_limit)

    assert runner.default_probe_timeout() == probe_limit


def _in_file(monkeypatch: pytest.MonkeyPatch, *, full: int = 40, short: int = 16) -> None:
    """Run the probes as those of one test file, with limits that a test can wait for."""
    monkeypatch.setattr(runner, "PROBE_TIMEOUT_SECONDS", full)
    monkeypatch.setattr(runner, "HUNG_PROBE_TIMEOUT_SECONDS", short)
    monkeypatch.setattr(runner, "_hung_files", set())
    monkeypatch.setattr(runner, "_stuck_files", set())
    monkeypatch.setattr(runner, "_test_file", "test_a.py")


def test_after_a_hang_the_other_probes_of_the_file_get_a_short_limit(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _in_file(monkeypatch)
    monkeypatch.setenv("STAND_IN_CALL", "600")

    first = _probe()
    second = _probe()
    monkeypatch.setattr(runner, "_test_file", "test_b.py")
    other_file = runner.default_probe_timeout()

    assert "_P11CHECK_SUBPROCESS_TIMEOUT:40s" in first.stderr
    assert "_P11CHECK_SUBPROCESS_TIMEOUT:16s" in second.stderr, second.stderr
    assert "limit was" not in _verdict(first)[1]
    classification.clear()
    reason, summary = _verdict(second)
    assert reason == "crash"
    assert "module hung" in summary
    assert "limit was 16 s instead of 40 s, because an earlier probe of this test file" in summary
    assert other_file == 40


def test_a_setup_that_the_short_limit_stops_is_run_again_with_the_full_one(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _in_file(monkeypatch, full=60, short=8)
    runner._hung_files.add("test_a.py")
    monkeypatch.setenv("STAND_IN_LOGIN", "10")

    result = _probe()

    assert (result.returncode, "rv=0" in result.stdout) == (0, True), result.stderr


def test_slow_calls_that_the_short_limit_stops_are_run_again_with_the_full_one(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _in_file(monkeypatch, full=60, short=8)
    runner._hung_files.add("test_a.py")
    monkeypatch.setenv("STAND_IN_CALL", "1")
    monkeypatch.setenv("STAND_IN_CALLS", "10")

    result = _probe()

    assert (result.returncode, "rv=0" in result.stdout) == (0, True), result.stderr


def _large_probe(**limits: Any) -> runner.ProbeResult:
    """A list of 0x100000000 attributes, which are really there."""
    return runner.run_probe(
        "arithmetic_overflow",
        {
            "module_path": "stand-in",
            "which": "template_count_overflow",
            "op": "C_CreateObject",
            "count": 1 << 32,
        },
        pin="1234",
        **limits,
    )


_ON_LINUX = pytest.mark.skipif(
    not _progress.can_measure(), reason="the use of CPU time and memory is measured on Linux only"
)


@_ON_LINUX
@pytest.mark.parametrize(
    ("module", "seen", "not_seen"),
    [
        ("sleep", "it was waiting", "endless loop"),
        ("read", "it was still working through the data", "endless loop"),
        ("loop", "so does an endless loop", "still working"),
    ],
)
def test_a_large_request_that_does_not_end_is_unfinished_and_says_what_was_seen(
    stand_in: None, monkeypatch: pytest.MonkeyPatch, module: str, seen: str, not_seen: str
) -> None:
    """PKCS#11 sets no limit for it, so it is no hang. It is neither passed nor skipped."""
    _in_file(monkeypatch, full=18, short=12)
    monkeypatch.setenv("STAND_IN_LARGE", module)

    result = _large_probe(timeout=18)

    assert result.returncode == 124, result.stderr
    reason, summary = _verdict(result)
    assert reason == "probe_incomplete"
    assert "module hung" not in summary
    assert "how it would have ended is unknown" in summary
    assert "C_CreateObject had been running for" in summary
    assert seen in summary
    assert not_seen not in summary
    assert classification.get_records()[0].detail["progress"] in summary
    assert not runner._hung_files


@_ON_LINUX
def test_a_slow_module_gets_the_full_limit_while_it_takes_little_memory(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _in_file(monkeypatch, full=60, short=8)
    monkeypatch.setenv("STAND_IN_LARGE", "refuse slowly")

    result = _large_probe(watch_memory=True)

    assert (result.returncode, "rv=0" in result.stdout) == (0, True), result.stderr


@_ON_LINUX
def test_a_module_that_takes_more_memory_every_second_is_ended_early(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _in_file(monkeypatch, full=60, short=8)
    monkeypatch.setattr(_progress, "MEMORY_LIMIT_BYTES", 256 << 20)
    monkeypatch.setenv("STAND_IN_LARGE", "take")

    result = _large_probe(watch_memory=True)

    reason, summary = _verdict(result)
    assert reason == "probe_incomplete"
    assert " s instead of 60 s, because the process had taken " in summary
    assert "it was still working through the data" in summary


@_ON_LINUX
def test_after_a_large_request_got_nowhere_the_next_ones_get_the_short_limit(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _in_file(monkeypatch, full=24, short=12)
    monkeypatch.setenv("STAND_IN_LARGE", "loop")

    first = _large_probe(watch_memory=True)
    second = _large_probe(watch_memory=True)

    assert "_P11CHECK_SUBPROCESS_TIMEOUT:24s" in first.stderr, first.stderr
    assert "_P11CHECK_SUBPROCESS_TIMEOUT:12s" in second.stderr, second.stderr
    reason, summary = _verdict(second)
    assert reason == "probe_incomplete"
    assert "limit was 12 s instead of 24 s, because an earlier probe" in summary


def test_where_memory_cannot_be_measured_the_short_limit_holds(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _in_file(monkeypatch, full=40, short=12)
    monkeypatch.setattr(_progress, "can_measure", lambda: False)
    monkeypatch.setattr(_progress, "take_sample", lambda pid: None)
    monkeypatch.setenv("STAND_IN_LARGE", "loop")

    result = _large_probe(watch_memory=True)
    if "SETUP_XFAIL" in result.stdout:
        pytest.skip("this system has no memory of this kind")

    assert "_P11CHECK_SUBPROCESS_TIMEOUT:12s" in result.stderr, result.stderr
    reason, summary = _verdict(result)
    assert reason == "probe_incomplete"
    assert "limit was 12 s instead of 40 s, because a module that works on such" in summary
    assert "what it did cannot be measured on this system" in summary


class _Clock:
    """Stands in for the clock and for the launches: each one runs until its limit."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, phase: str = "setup") -> None:
        self.now = 1000.0
        self.limits: list[int] = []
        self.phase = phase
        monkeypatch.setattr(runner, "_clock", lambda: self.now)
        monkeypatch.setattr(runner, "_launch_probe", self.launch)
        for name in ("_test_timeout", "_test_started", "_test_file"):
            monkeypatch.setattr(runner, name, None)
        monkeypatch.setattr(runner, "_hung_files", {"test_a.py"})

    def launch(self, *args: object, timeout: int, limit_note: str = "", **kw: object):
        self.limits.append(timeout)
        self.now += timeout
        return runner.ProbeResult(
            returncode=124,
            stdout="",
            stderr=f"_P11CHECK_PROBE_PHASE:{self.phase}\n_P11CHECK_PROBE_LIMIT:{limit_note}\n",
            observation=None,
            cleanup_state=None,
            cleanup_detail=None,
        )


@pytest.mark.parametrize(
    ("test_limit", "launches"),
    [(20, [16]), (30, [24]), (60, [15, 33]), (120, [15, 60]), (None, [15, 60])],
)
def test_the_short_launch_and_its_repeat_share_the_time_of_the_test(
    monkeypatch: pytest.MonkeyPatch, test_limit: float | None, launches: list[int]
) -> None:
    clock = _Clock(monkeypatch)
    runner.set_test_timeout(test_limit, "test_a.py")

    _probe()

    assert clock.limits == launches
    assert test_limit is None or sum(clock.limits) <= test_limit * 0.8


@pytest.mark.parametrize(
    ("test_limit", "used", "limit"),
    [(60, 0, 48), (60, 20, 28), (60, 40, 15), (180, 10, 60), (180, 120, 24), (10, 9, 8)],
)
def test_a_later_probe_of_a_test_gets_what_is_left_of_its_time(
    monkeypatch: pytest.MonkeyPatch, test_limit: float, used: int, limit: int
) -> None:
    clock = _Clock(monkeypatch, phase="call")
    monkeypatch.setattr(runner, "_hung_files", set())
    runner.set_test_timeout(test_limit, "test_b.py")
    clock.now += used

    result = _probe()

    assert clock.limits == [limit]
    usual = min(60, int(test_limit * 0.8))
    assert (f"instead of {usual} s, because the test has one time limit" in result.stderr) is (
        limit < usual
    )
