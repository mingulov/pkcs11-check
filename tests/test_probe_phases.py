"""A probe that is ended at its limit says how far it got, and only a call counts as a hang.

No test here waits for a limit, so none depends on the speed of the machine: the launches of a
real probe child end when the child has reached a point, and the clock of the runner is set.
"""

from __future__ import annotations

import ast
import inspect
import mmap
import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.testcases._probes import _progress, runner
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.security import test_arithmetic_overflow

# The real probe children load this first: it stands in for the module and its session.
_STAND_IN = """
import ctypes, os, time
from pkcs11_check.testcases._probes import _emit, honeypot, session

calls = 0

def _reached(point):
    # Say so, and go no further until the parent allows it (or has gone away).
    if os.environ.get("STAND_IN_STOPS_AT") != point:
        return
    os.mkdir(os.environ["STAND_IN_REACHED"])
    for _ in range(12000):
        if os.path.exists(os.environ["STAND_IN_MAY_GO_ON"]):
            return
        time.sleep(0.01)

def _region(minimum_length=0):
    # The call that gets it does not use it, so the gigabytes need not be there.
    _emit.note_large_region()
    memory = (ctypes.c_ubyte * 4096)()
    return honeypot.ZeroRegion(
        ptr=ctypes.cast(memory, ctypes.POINTER(ctypes.c_ubyte)), mapped_length=minimum_length
    )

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
        global calls
        calls += 1
        _reached(f"call {calls}")
        return 0

    def C_CreateObject(self, *args):
        return self._call("C_CreateObject", *args)

    def C_GenerateKey(self, *args):
        for _ in range(3):
            rv = self._call("C_GenerateKey", *args)
        return rv

    def C_CloseSession(self, handle):
        return 0

    def C_Finalize(self, args):
        _reached("finalize")
        return 0

honeypot.demand_zero_region = _region
session.RawPKCS11 = Module
session.get_slot_ids = lambda raw: [0]
session.resolve_slot_id = lambda slots, slot: 0
session.open_session = lambda raw, slot, flags: 1
session.login_user = lambda *args: _reached("login")
session.close_session_quietly = lambda raw, handle: None
"""


class _Launches:
    """Replaces the wait for a child: a launch is over when the child has reached its point."""

    def __init__(self, folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.folder = folder
        #: Made by the child. Each launch has its own: Windows can refuse to remove a folder
        #: that another process has just made.
        self.reached = folder / "reached-1"
        self.may_go_on = folder / "may-go-on"
        self.monkeypatch = monkeypatch
        self.limits: list[float] = []
        self.watched: list[float | None] = []
        #: From this launch on the child may go on, and it is waited for.
        self.finish_from: int | None = None
        #: Whether the call that is running began only shortly before the limit.
        self.last_call_is_young = False
        self.samples: list[_progress.Sample] = []
        self.took_memory: int | None = None
        self.later = 0.0
        monkeypatch.setattr(runner, "_wait_for", self.wait)
        monkeypatch.setattr(
            runner, "time", SimpleNamespace(monotonic=lambda: time.monotonic() + self.later)
        )
        monkeypatch.setenv("STAND_IN_REACHED", str(self.reached))
        monkeypatch.setenv("STAND_IN_MAY_GO_ON", str(self.may_go_on))

    def wait(
        self,
        proc: subprocess.Popen[str],
        timeout: float,
        samples: list[_progress.Sample],
        *,
        watch_memory_after: float | None = None,
    ) -> tuple[Any, Any]:
        self.limits.append(timeout)
        self.watched.append(watch_memory_after)
        reached, self.reached = self.reached, self.folder / f"reached-{len(self.limits) + 1}"
        self.monkeypatch.setenv("STAND_IN_REACHED", str(self.reached))  # for the next launch
        if self.finish_from is not None and len(self.limits) >= self.finish_from:
            self.may_go_on.touch()
            return proc.communicate()
        while not reached.exists():
            if proc.poll() is not None:
                return proc.communicate()
            time.sleep(0.01)
        samples.extend(self.samples)
        if not self.last_call_is_young:
            self.later += timeout
        if self.took_memory is not None:
            raise runner._TookTooMuchMemoryError(20, self.took_memory)
        raise subprocess.TimeoutExpired(proc.args, timeout)


@pytest.fixture()
def launches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Launches:
    (tmp_path / "sitecustomize.py").write_text(_STAND_IN, encoding="utf-8")
    paths = [str(tmp_path), os.environ.get("PYTHONPATH", "")]
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(filter(None, paths)))
    monkeypatch.setattr(runner, "_test_timeout", None)
    monkeypatch.setattr(runner, "_test_started", None)
    monkeypatch.setattr(runner, "_hung_files", set())
    monkeypatch.setattr(runner, "_stuck_files", set())
    monkeypatch.setattr(runner, "_test_file", "test_a.py")
    monkeypatch.setattr(_progress, "can_measure", lambda: True)
    classification.clear()
    return _Launches(tmp_path, monkeypatch)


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


def test_a_probe_that_ends_in_time_has_the_common_limit(launches: _Launches) -> None:
    launches.finish_from = 1

    result = _probe()

    assert (result.returncode, "rv=0" in result.stdout) == (0, True), result.stderr
    assert launches.limits == [60]


@pytest.mark.parametrize(
    ("point", "reason", "text"),
    [
        ("login", "probe_incomplete", "the call under test was never made"),
        ("call 1", "crash", "module hung -- subprocess timed out without returning"),
        ("finalize", "crash", "module hung while closing"),
    ],
)
def test_the_verdict_names_where_the_probe_stood(
    launches: _Launches, monkeypatch: pytest.MonkeyPatch, point: str, reason: str, text: str
) -> None:
    monkeypatch.setenv("STAND_IN_STOPS_AT", point)

    result = _probe()

    assert result.returncode == 124, result.stderr
    assert ("rv=0" in result.stdout) is (point == "finalize")
    got_reason, summary = _verdict(result)
    assert got_reason == reason
    assert text in summary
    assert runner._hung_files == ({"test_a.py"} if point == "call 1" else set())


def test_many_slow_calls_are_not_a_hang(
    launches: _Launches, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every call returns, there are only too many of them for the limit."""
    monkeypatch.setenv("STAND_IN_STOPS_AT", "call 3")
    launches.last_call_is_young = True

    result = _probe(timeout=100_000)

    assert result.returncode == 124, result.stderr
    reason, summary = _verdict(result)
    assert reason == "probe_incomplete"
    assert "module hung" not in summary
    assert "its last call had begun only shortly before" in summary
    assert not runner._hung_files


def test_a_line_from_the_module_does_not_name_the_phase() -> None:
    classification.clear()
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
    monkeypatch.setattr(runner, "_test_started", None)  # not the time of an earlier test

    assert runner.default_probe_timeout() == probe_limit


def test_after_a_hang_the_other_probes_of_the_file_get_a_short_limit(
    launches: _Launches, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STAND_IN_STOPS_AT", "call 1")

    first = _probe()
    second = _probe()
    monkeypatch.setattr(runner, "_test_file", "test_b.py")
    _probe()

    assert launches.limits == [60, 15, 60]
    assert "_P11CHECK_SUBPROCESS_TIMEOUT:60s" in first.stderr
    assert "_P11CHECK_SUBPROCESS_TIMEOUT:15s" in second.stderr, second.stderr
    assert "limit was" not in _verdict(first)[1]
    classification.clear()
    reason, summary = _verdict(second)
    assert reason == "crash"
    assert "module hung" in summary
    assert "limit was 15 s instead of 60 s, because an earlier probe of this test file" in summary


@pytest.mark.parametrize("point", ["login", "call 3"])
def test_a_setup_or_slow_calls_that_the_short_limit_stops_are_run_again_with_the_full_one(
    launches: _Launches, monkeypatch: pytest.MonkeyPatch, point: str
) -> None:
    monkeypatch.setattr(runner, "PROBE_TIMEOUT_SECONDS", 200_000)
    monkeypatch.setattr(runner, "HUNG_PROBE_TIMEOUT_SECONDS", 100_000)
    runner._hung_files.add("test_a.py")
    monkeypatch.setenv("STAND_IN_STOPS_AT", point)
    launches.last_call_is_young = True
    launches.finish_from = 2

    result = _probe()

    assert (result.returncode, "rv=0" in result.stdout) == (0, True), result.stderr
    assert launches.limits == [100_000, 200_000]


def _large_probe(**limits: Any) -> runner.ProbeResult:
    """A list of 0x100000000 attributes, which are said to be there."""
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


def _samples(*, cpu: float, reached: int, memory: int = 0) -> list[_progress.Sample]:
    """What two measurements, 10 s apart, may give."""
    return [
        _progress.Sample(at=100.0, cpu_seconds=1.0, memory_bytes=50 << 20, reached_bytes=99 << 20),
        _progress.Sample(
            at=110.0,
            cpu_seconds=1.0 + cpu,
            memory_bytes=memory or 50 << 20,
            reached_bytes=(99 << 20) + reached,
        ),
    ]


_SLEEP = _samples(cpu=0.1, reached=0)
_LOOP = _samples(cpu=10.0, reached=8 << 20)
_WORK = _samples(cpu=5.0, reached=700 << 20, memory=90 << 20)


@pytest.mark.parametrize(
    ("samples", "seen", "not_seen"),
    [
        (_SLEEP, "it was waiting", "endless loop"),
        (_LOOP, "so does an endless loop", "using new memory"),
        (
            _WORK,
            "went on to 700 MiB that it had not touched before (its memory changed by +40 MiB)",
            "endless loop",
        ),
        ([], "what it did cannot be measured on this system", "endless loop"),
    ],
    ids=["sleep", "loop", "work", "unknown"],
)
def test_a_large_request_that_does_not_end_is_unfinished_and_says_what_was_seen(
    launches: _Launches,
    monkeypatch: pytest.MonkeyPatch,
    samples: list[_progress.Sample],
    seen: str,
    not_seen: str,
) -> None:
    """PKCS#11 sets no limit for it, so it is no hang. It is neither passed nor skipped."""
    monkeypatch.setenv("STAND_IN_STOPS_AT", "call 1")
    launches.samples = samples

    result = _large_probe()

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


def test_a_probe_that_took_too_much_memory_says_so(
    launches: _Launches, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STAND_IN_STOPS_AT", "call 1")
    launches.samples = _WORK
    launches.took_memory = 2000 << 20

    result = _large_probe(watch_memory=True)

    reason, summary = _verdict(result)
    assert reason == "probe_incomplete"
    assert "ended after 20 s of 60 s, because its process had taken 2000 MiB of memory" in summary
    assert "_P11CHECK_SUBPROCESS_TIMEOUT:20s" in result.stderr


def test_taking_memory_in_another_call_is_not_called_a_hang(
    launches: _Launches, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STAND_IN_STOPS_AT", "call 1")
    launches.took_memory = 3000 << 20

    reason, summary = _verdict(_probe())

    assert reason == "probe_incomplete"
    assert "its process had taken 3000 MiB of memory" in summary
    assert "hung" not in summary


@pytest.mark.parametrize(
    ("samples", "limits"), [(_LOOP, [60, 15]), (_SLEEP, [60, 15]), (_WORK, [60, 60])]
)
def test_after_a_large_request_got_nowhere_the_next_ones_get_the_short_limit(
    launches: _Launches,
    monkeypatch: pytest.MonkeyPatch,
    samples: list[_progress.Sample],
    limits: list[int],
) -> None:
    monkeypatch.setenv("STAND_IN_STOPS_AT", "call 1")
    launches.samples = samples

    _large_probe(watch_memory=True)
    second = _large_probe(watch_memory=True)

    assert launches.limits == limits
    # A launch with the full limit is ended early if it takes a lot of memory.
    assert launches.watched == [15, 15 if limits[1] == 60 else None]
    reason, summary = _verdict(second)
    assert reason == "probe_incomplete"
    text = "limit was 15 s instead of 60 s, because an earlier probe of this test file got nowhere"
    assert (text in summary) is (limits[1] == 15)


def test_where_memory_cannot_be_measured_the_short_limit_holds(
    launches: _Launches, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_progress, "can_measure", lambda: False)
    monkeypatch.setenv("STAND_IN_STOPS_AT", "call 1")

    result = _large_probe(watch_memory=True)

    assert launches.limits == [15]
    reason, summary = _verdict(result)
    assert reason == "probe_incomplete"
    assert "limit was 15 s instead of 60 s, because a module that works on such" in summary
    assert "what it did cannot be measured on this system" in summary


class _Child:
    """A process that ends at a time of the clock and has this memory at each time."""

    pid = 0

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, *, ends: float, memory: dict[float, int]
    ) -> None:
        self.now, self.ends, self.memory = 0.0, ends, memory
        self.measured: list[float] = []
        monkeypatch.setattr(runner, "time", SimpleNamespace(monotonic=lambda: self.now))
        monkeypatch.setattr(_progress, "take_sample", self.sample)

    def communicate(self, timeout: float) -> tuple[None, None]:
        if self.ends <= self.now + timeout:
            self.now = self.ends
            return None, None
        self.now += timeout
        raise subprocess.TimeoutExpired("child", timeout)

    def sample(self, _pid: int) -> _progress.Sample | None:
        self.measured.append(self.now)
        taken = [size for since, size in self.memory.items() if since <= self.now]
        return _progress.Sample(self.now, 0.0, taken[-1], 0) if taken else None


_NEVER = float("inf")
_LOT = _progress.MEMORY_LIMIT_BYTES + 1
_TOO_MUCH = _progress.EARLY_MEMORY_LIMIT_BYTES + 1


@pytest.mark.parametrize(
    ("ends", "watch_after", "memory", "over_at", "measured"),
    [
        (_NEVER, None, {0: _LOT}, None, 2),  # nobody asked to watch it
        (40, None, {0: 0}, 40, 1),
        (_NEVER, 15, {0: _LOT - 1}, None, 60),
        (_NEVER, 15, {}, None, 60),  # it cannot be measured any more
        (40, 15, {0: 0}, 40, 39),  # only slow
        (0.5, 15, {0: _TOO_MUCH}, 0.5, 0),  # most probes end before the first measurement
        (_NEVER, 15, {0: _LOT}, 15, 15),
        (_NEVER, 15, {0: _LOT, 10: 0}, None, 60),  # it gave the memory back
        (_NEVER, 15, {0: 0, 30: _LOT}, 30, 30),
        (_NEVER, 15, {0: 0, 3: _TOO_MUCH}, 3, 3),  # it would take all memory of the machine
    ],
)
def test_a_child_is_ended_early_only_if_it_has_taken_a_lot_of_memory(
    monkeypatch: pytest.MonkeyPatch,
    ends: float,
    watch_after: float | None,
    memory: dict[float, int],
    over_at: float | None,
    measured: int,
) -> None:
    child = _Child(monkeypatch, ends=ends, memory=memory)
    samples: list[_progress.Sample] = []
    how = "returned"
    try:
        runner._wait_for(child, 60, samples, watch_memory_after=watch_after)  # type: ignore[arg-type]
    except subprocess.TimeoutExpired:
        how = "limit"
    except runner._TookTooMuchMemoryError as error:
        how = "memory"
        assert (error.seconds, error.memory) == (over_at, max(memory.values()))

    assert how == ("limit" if over_at is None else "returned" if ends < _NEVER else "memory")
    assert child.now == (over_at or 60)
    assert len(child.measured) == measured
    assert len(samples) == (measured if memory else 0)


def test_progress_is_that_of_the_second_half() -> None:
    samples = [
        _progress.Sample(at=at, cpu_seconds=at / 2, memory_bytes=0, reached_bytes=int(at) << 20)
        for at in (10.0, 20.0, 30.0, 40.0, 50.0)
    ]
    # From 30 to 50, and what it had reached is the least of 50 and the least of 30 and 40.
    assert _progress.progress(samples) == _progress.Progress(20.0, 10.0, 0, 20 << 20)
    assert _progress.progress(samples[:1]) is None


@pytest.mark.parametrize(
    ("reached", "advancing"),
    [
        (lambda at: at * 100, True),  # it reads on
        (lambda at: min(at, 20) * 100, False),  # it has stopped to read
        (lambda at: 500 * (at % 3), False),  # it takes memory and gives it back
        (lambda at: 100 * at if at < 30 else 0, False),  # it gave everything back
    ],
    ids=["reads-on", "stopped", "takes-and-returns", "gave-back"],
)
def test_only_memory_that_the_process_keeps_is_progress(
    reached: Callable[[int], int], advancing: bool
) -> None:
    samples = [
        _progress.Sample(at=at, cpu_seconds=at, memory_bytes=0, reached_bytes=reached(at) << 20)
        for at in range(60)
    ]
    done = _progress.progress(samples)
    assert done is not None and done.is_advancing is advancing


_MEMORY = """
import ctypes, mmap, sys, time
libc = ctypes.CDLL(None)
for name in ("mmap", "munmap", "memchr"):
    getattr(libc, name).restype = ctypes.c_void_p
place = mmap.mmap(-1, 1 << 40, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | mmap.MAP_NORESERVE)
start = ctypes.addressof(ctypes.c_char.from_buffer(place))
print("ready", flush=True)
size, at = 4 << 20, 0
while True:
    if sys.argv[1] == "walk":
        libc.memchr(ctypes.c_void_p(start + at), 1, ctypes.c_size_t(size))
        at += size
        time.sleep(0.001)
    else:
        piece = mmap.mmap(-1, size)
        piece[:] = bytes(size)
        piece.close()
"""


@pytest.mark.skipif(
    sys.platform != "linux", reason="the memory of a process is measured on Linux only"
)
@pytest.mark.parametrize(("kind", "advancing"), [("walk", True), ("loop", False)])
def test_a_walk_through_a_list_is_told_from_a_loop_that_takes_and_returns_memory(
    kind: str, advancing: bool
) -> None:
    """Reading a list of zeros takes no memory, and a loop has as many page faults as a walk."""
    with subprocess.Popen([sys.executable, "-c", _MEMORY, kind], stdout=subprocess.PIPE) as child:
        assert child.stdout is not None
        child.stdout.readline()
        samples = []
        for _ in range(12):
            time.sleep(0.05)
            samples.append(_progress.take_sample(child.pid))
        child.kill()
    done = _progress.progress([sample for sample in samples if sample is not None])
    assert done is not None and done.is_advancing is advancing, done


@pytest.mark.skipif(
    not _progress.can_measure(), reason="the use of CPU time and memory is measured on Linux only"
)
def test_a_sample_shows_work_and_new_memory() -> None:
    before = _progress.take_sample(os.getpid())
    assert before is not None
    regions = []
    while True:  # Until it shows, however long that takes on this machine.
        region = mmap.mmap(-1, 1 << 20)
        for page in range(0, len(region), mmap.PAGESIZE):
            region[page] = 1
        regions.append(region)
        after = _progress.take_sample(os.getpid())
        assert after is not None
        if after.cpu_seconds > before.cpu_seconds and len(regions) >= 40:
            break
        if len(regions) == 80:
            regions.clear()

    done = _progress.progress([before, after])
    assert done is not None and done.is_advancing
    assert after.at > before.at
    assert after.memory_bytes > 0
    assert _progress.take_sample(-1) is None


def test_each_probe_with_billions_of_attributes_is_watched() -> None:
    """A module that starts to work on such a list may take more memory every second."""
    tree = ast.parse(inspect.getsource(test_arithmetic_overflow))
    watched = {
        function.name: [
            any(key.arg == "watch_memory" and ast.unparse(key.value) == "True" for key in keywords)
            for call in ast.walk(function)
            if isinstance(call, ast.Call) and ast.unparse(call.func) == "run_probe"
            for keywords in (call.keywords,)
        ]
        for function in ast.walk(tree)
        if isinstance(function, ast.FunctionDef) and "count_overflow" in function.name
    }
    assert len(watched) == 5
    assert all(calls == [True] for calls in watched.values()), watched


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
