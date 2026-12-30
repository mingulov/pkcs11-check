"""Child-side tests for finalize-with-live-threads (#116): fix round 1.

F-H1: the STILL_ALIVE exit path is proven LIVE -- a real subprocess with
parked non-daemon threads must exit 3 promptly (the pre-fix ``SystemExit``
shape joins those threads at shutdown and hangs), and the exit must leave
a parseable coverage file so the launcher reads it as our exit, never as
a module abrupt-exit.

F-H2: a destroy that never produced a provider RV is flagged harness-side
by the worker (unit test with a dead binding), and the main-thread scan
picks ANY tagged error out of a mixed list (pure test).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import rv
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_SESSION_HANDLE,
    CK_TOKEN_INFO,
    CK_ULONG,
    CKF_GENERATE,
    CKF_RNG,
    CKM_AES_KEY_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_RANDOM_NO_RNG,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases._probes import finalize_live_threads as child_probe
from pkcs11_check.testcases._probes.finalize_live_threads import (
    _harness_side_error,
    _join_workers,
    _run_case,
    _worker,
)


@pytest.fixture(autouse=True)
def _no_thread_outlives_its_test() -> Iterator[None]:
    """A worker that ends late would print into the next test. Some tests block theirs."""
    before = set(threading.enumerate())
    yield
    until = time.monotonic() + 1
    for thread in set(threading.enumerate()) - before:
        thread.join(timeout=max(0.0, until - time.monotonic()))


_STILL_ALIVE_DRIVER = (
    "import threading\n"
    "from pkcs11_check.testcases._probes.finalize_live_threads import _exit_still_alive\n"
    "release = threading.Event()\n"
    "for i in range(2):\n"
    "    t = threading.Thread(target=release.wait, daemon=False, name=f'flive-w{i}')\n"
    "    t.start()\n"
    "class _Ctx:\n"
    "    def cleanup(self):\n"
    "        pass\n"
    "_exit_still_alive(_Ctx(), ['flive-w0', 'flive-w1'])\n"
)


def test_still_alive_exit_does_not_join_stuck_workers() -> None:
    """F-H1 live: parked non-daemon threads + STILL_ALIVE exit -> rc 3, fast.

    The driver parks two non-daemon threads in ``Event.wait()`` (never set)
    and calls the real ``_exit_still_alive``. The pre-fix shape (raising
    ``SystemExit``) joins those threads at interpreter shutdown and hangs
    until the outer kill; this test's timeout IS the assertion -- a hang
    fails instead of passing silently.
    """
    start = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-c", _STILL_ALIVE_DRIVER],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    elapsed = time.monotonic() - start
    assert proc.returncode == 3
    assert "STILL_ALIVE:flive-w0,flive-w1" in proc.stdout
    assert elapsed < 30


def test_still_alive_exit_leaves_finalizer_proof(tmp_path: Path) -> None:
    """F-H1: the exit-3 path leaves a parseable coverage file (no abrupt-exit)."""
    cov_path = tmp_path / "coverage.json"
    env = dict(os.environ)
    env["_P11CHECK_SUBPROCESS_COVERAGE"] = str(cov_path)
    proc = subprocess.run(
        [sys.executable, "-c", _STILL_ALIVE_DRIVER],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        env=env,
    )
    assert proc.returncode == 3
    payload = json.loads(cov_path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)


class _DeadDestroyRaw:
    """C_* surface whose destroy never reaches a provider (dead binding)."""

    def C_OpenSession(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        import ctypes

        from pkcs11_check.raw.types_std import CK_SESSION_HANDLE

        handle_ptr = args[4]
        ctypes.cast(handle_ptr, ctypes.POINTER(CK_SESSION_HANDLE)).contents.value = 7
        return 0

    def C_GenerateRandom(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        return 0

    def C_GenerateKey(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        import ctypes

        from pkcs11_check.raw.types_std import CK_OBJECT_HANDLE

        key_ptr = args[4]
        ctypes.cast(key_ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = 41
        return 0

    def C_DestroyObject(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        raise AttributeError("dead binding")


def test_worker_flags_destroy_without_provider_rv(capsys: pytest.CaptureFixture[str]) -> None:
    """F-H2 child half: destroy returning None is flagged harness-side, not raised."""
    raw: Any = _DeadDestroyRaw()
    errors: list[str] = []
    errors_lock = threading.Lock()
    _worker(
        0,
        raw,
        1,
        None,
        {"aes": True, "rsa": False, "digest": False, "random": True},
        threading.Barrier(1),
        threading.Barrier(2),
        threading.Event(),
        errors,
        errors_lock,
        child_probe.Pace(),
        child_probe.LeftOut(),
        child_probe.Refusals(),
    )
    assert errors == ["worker0:destroy:destroy_no_provider_rv"]
    assert "WORKER_FAILED:0:destroy:destroy_no_provider_rv" in capsys.readouterr().out


def test_harness_side_error_scan() -> None:
    """F-H2 scan: ANY tagged error wins, in any position; untagged reads clean."""
    assert _harness_side_error([]) is None
    assert _harness_side_error(["worker0:random:0x00000030"]) is None
    assert (
        _harness_side_error(["worker0:login:login_pin_incorrect"])
        == "worker0:login:login_pin_incorrect"
    )
    mixed = ["worker0:random:0x00000030", "worker1:destroy:destroy_no_provider_rv"]
    assert _harness_side_error(mixed) == "worker1:destroy:destroy_no_provider_rv"


class _FakeClock:
    """Controllable monotonic clock: joins consume their full timeout, instantly."""

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += max(0.0, seconds)


class _StuckThread:
    """Duck-typed stuck worker: alive forever, each join burns its timeout."""

    def __init__(self, name: str, clock: _FakeClock) -> None:
        self.name = name
        self._clock = clock

    def join(self, timeout: float | None = None) -> None:
        self._clock.advance(timeout or 0.0)

    def is_alive(self) -> bool:
        return True


class _FinishingThread:
    """Duck-typed worker that finishes after a fixed number of join calls."""

    def __init__(self, name: str, clock: _FakeClock, joins_to_finish: int) -> None:
        self.name = name
        self._clock = clock
        self._joins = 0
        self._joins_to_finish = joins_to_finish

    def join(self, timeout: float | None = None) -> None:
        self._joins += 1
        self._clock.advance(timeout or 0.0)

    def is_alive(self) -> bool:
        return self._joins < self._joins_to_finish


@pytest.mark.parametrize("workers", [4, 16])
def test_join_workers_bounded_by_one_shared_deadline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], workers: int
) -> None:
    """Joining N stuck workers costs one bound + one grace, never N x bound.

    Serial per-thread joins bill 160 s at N=4 and 640 s at N=16 against the
    120 s outer budget, so the launcher kills the child before its exit-3
    proof. The real join loop must report every stuck worker within a single
    shared deadline per pass.
    """
    clock = _FakeClock()
    monkeypatch.setattr(time, "monotonic", clock.monotonic)
    threads = [_StuckThread(f"flive-w{i}", clock) for i in range(workers)]
    stuck = _join_workers(threads)  # type: ignore[arg-type]
    assert sorted(stuck) == sorted(f"flive-w{i}" for i in range(workers))
    assert "THREAD_TIMEOUT:" in capsys.readouterr().out
    elapsed = clock.now - 1000.0
    bound = child_probe.JOIN_BOUND_SECONDS + child_probe.REJOIN_GRACE_SECONDS
    assert elapsed <= bound + 1.0


def test_join_workers_shared_deadline_never_sticks_healthy_siblings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A stuck thread must not starve a healthy sibling out of the budget.

    Guards the naive shared-deadline shape (stop joining once the budget is
    spent): the stuck thread would burn the whole pass and the healthy one
    would be misreported STILL_ALIVE. Round-robin slices join both.
    """
    clock = _FakeClock()
    monkeypatch.setattr(time, "monotonic", clock.monotonic)
    threads = [
        _StuckThread("flive-w0", clock),
        _FinishingThread("flive-w1", clock, joins_to_finish=2),
    ]
    stuck = _join_workers(threads)  # type: ignore[arg-type]
    assert stuck == ["flive-w0"]
    assert "THREAD_TIMEOUT:" in capsys.readouterr().out


def test_join_workers_wall_time_bounded_for_stuck_threads(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Live proof through the real loop: 4 stuck threads cost one bound and one grace."""
    monkeypatch.setattr(child_probe, "JOIN_BOUND_SECONDS", 0.2)
    monkeypatch.setattr(child_probe, "REJOIN_GRACE_SECONDS", 0.2)
    waits: list[float] = []

    class _Counted(threading.Thread):
        def join(self, timeout: float | None = None) -> None:
            assert timeout is not None
            waits.append(timeout)
            super().join(timeout)

    release = threading.Event()  # never set: every thread stays stuck
    threads = [_Counted(target=release.wait, daemon=True, name=f"flive-w{i}") for i in range(4)]
    for thread in threads:
        thread.start()
    stuck = _join_workers(threads)
    assert sorted(stuck) == [f"flive-w{i}" for i in range(4)]
    assert "THREAD_TIMEOUT:" in capsys.readouterr().out
    # Serial joins ask for 4 x (0.2 + 0.2) = 1.6 s, a shared deadline for 0.4 s at most.
    # The sum of what was asked for does not depend on how busy the machine is.
    assert sum(waits) <= 0.4 + 0.01


def test_join_workers_healthy_threads_join_without_timeout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Control: exited threads join clean with no THREAD_TIMEOUT marker."""
    release = threading.Event()
    release.set()
    threads = [
        threading.Thread(target=release.wait, daemon=True, name=f"flive-w{i}") for i in range(4)
    ]
    for thread in threads:
        thread.start()
    assert _join_workers(threads) == []
    assert "THREAD_TIMEOUT" not in capsys.readouterr().out


def test_join_workers_late_join_within_grace_returns_clean(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Control: a miss on the first pass that joins in grace is not stuck."""
    monkeypatch.setattr(child_probe, "JOIN_BOUND_SECONDS", 0.15)
    monkeypatch.setattr(child_probe, "REJOIN_GRACE_SECONDS", 20.0)
    release = threading.Event()
    thread = threading.Thread(target=release.wait, daemon=True, name="flive-w0")
    say = child_probe._say

    def missed(line: str) -> None:
        say(line)
        release.set()  # the worker ends after the first pass has missed it, not at a set time

    monkeypatch.setattr(child_probe, "_say", missed)
    thread.start()
    assert _join_workers([thread]) == []
    assert "THREAD_TIMEOUT:flive-w0" in capsys.readouterr().out


class _AccessViolationRaw:
    """C_* surface whose GenerateRandom dies like a Windows ctypes AV."""

    def C_OpenSession(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        import ctypes

        handle_ptr = args[4]
        ctypes.cast(handle_ptr, ctypes.POINTER(CK_SESSION_HANDLE)).contents.value = 7
        return 0

    def C_GenerateRandom(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        raise OSError("Exception: access violation reading 0x0000000000000000")


class _OrdinaryFailureRaw(_AccessViolationRaw):
    """Same shape, but the worker dies of a plain Python error (control)."""

    def C_GenerateRandom(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        raise RuntimeError("boom")


def test_worker_access_violation_reports_crash_not_failure(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A Windows ctypes AV in a worker is a crash marker, never wrong_result.

    ctypes translates the access violation to OSError, which the generic
    handler used to record as WORKER_FAILED (parent: wrong_result),
    bypassing the Windows crash classifier. The AV shape must surface as
    WORKER_CRASH with the NTSTATUS code.
    """
    errors: list[str] = []
    _worker(
        0,
        _AccessViolationRaw(),
        1,
        None,
        {"aes": False, "rsa": False, "digest": False, "random": True},
        threading.Barrier(1),
        threading.Barrier(2),
        threading.Event(),
        errors,
        threading.Lock(),
        child_probe.Pace(),
        child_probe.LeftOut(),
        child_probe.Refusals(),
    )
    assert errors == ["worker0:random:0xc0000005:crash"]
    out = capsys.readouterr().out
    assert "WORKER_CRASH:0:random:0xc0000005" in out
    assert "WORKER_FAILED" not in out


def test_worker_ordinary_exception_stays_worker_failed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Control: a plain Python error keeps the WORKER_FAILED shape."""
    errors: list[str] = []
    _worker(
        0,
        _OrdinaryFailureRaw(),
        1,
        None,
        {"aes": False, "rsa": False, "digest": False, "random": True},
        threading.Barrier(1),
        threading.Barrier(2),
        threading.Event(),
        errors,
        threading.Lock(),
        child_probe.Pace(),
        child_probe.LeftOut(),
        child_probe.Refusals(),
    )
    assert errors == ["worker0:random:RuntimeError:internal"]
    out = capsys.readouterr().out
    assert "WORKER_FAILED:0:random:RuntimeError" in out
    assert "WORKER_CRASH" not in out


class _ScriptedRngRaw:
    """C_* surface scripting the RNG-probe legs of the child main line.

    Token flags, the probe GenerateRandom RV, and the probe C_CloseSession
    RV are scripted; every other call succeeds. The probe session is the
    first opened (handle 11); worker sessions take later handles.
    """

    def __init__(self, *, token_flags: int, probe_random_rv: int, probe_close_rv: int) -> None:
        self._token_flags = token_flags
        self._probe_random_rv = probe_random_rv
        self._probe_close_rv = probe_close_rv
        self._opens = 0

    def C_Initialize(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        return 0

    def C_Finalize(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        return 0

    def C_GetSlotList(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        import ctypes

        count_ptr = args[2]
        ctypes.cast(count_ptr, ctypes.POINTER(CK_ULONG)).contents.value = 1
        if args[1] is not None:
            args[1][0] = 7
        return 0

    def C_GetMechanismInfo(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        return int(CKR_MECHANISM_INVALID)

    def C_GetTokenInfo(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        import ctypes

        info_ptr = args[1]
        ctypes.cast(info_ptr, ctypes.POINTER(CK_TOKEN_INFO)).contents.flags = self._token_flags
        return 0

    def C_OpenSession(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        import ctypes

        self._opens += 1
        handle = 10 + self._opens
        session_ptr = args[4]
        ctypes.cast(session_ptr, ctypes.POINTER(CK_SESSION_HANDLE)).contents.value = handle
        return 0

    def C_GenerateRandom(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        if args[2] == 8:
            return self._probe_random_rv
        return 0

    def C_CloseSession(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        if args[0] == 11:
            return self._probe_close_rv
        return 0

    def C_Logout(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        return 0


def _run_rng_child(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *,
    token_flags: int,
    probe_random_rv: int,
    probe_close_rv: int,
) -> list[str]:
    """Run the child main line with a scripted RNG probe; return marker lines."""
    from types import SimpleNamespace

    monkeypatch.delenv("_P11CHECK_PIN", raising=False)
    raw = _ScriptedRngRaw(
        token_flags=token_flags,
        probe_random_rv=probe_random_rv,
        probe_close_rv=probe_close_rv,
    )
    ctx = SimpleNamespace(raw=raw, slot_id=0)
    _run_case(ctx, {"workers": 1})
    return capsys.readouterr().out.splitlines()


def test_rng_probe_close_failure_preserved_with_random_refusal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """DEVICE_ERROR from both the random probe and its close is not a skip.

    The close RV used to be discarded and any random-probe refusal became
    SKIP_NO_RNG. The independent close failure must survive as its own
    cleanup record.
    """
    lines = _run_rng_child(
        monkeypatch,
        capsys,
        token_flags=0,
        probe_random_rv=int(CKR_DEVICE_ERROR),
        probe_close_rv=int(CKR_DEVICE_ERROR),
    )
    assert any(line.startswith("CLEANUP_FAILED:close:") for line in lines)
    assert not any(line.startswith("SKIP_NO_RNG:") for line in lines)
    assert "OK" not in lines


def test_rng_probe_non_absence_refusal_is_setup_refusal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A non-absence random-probe refusal (DEVICE_ERROR) must not skip.

    Only an absence-specific status (RANDOM_NO_RNG / FUNCTION_NOT_SUPPORTED)
    earns SKIP_NO_RNG; anything else leaves the precondition unestablished.
    """
    lines = _run_rng_child(
        monkeypatch,
        capsys,
        token_flags=0,
        probe_random_rv=int(CKR_DEVICE_ERROR),
        probe_close_rv=0,
    )
    assert any(line.startswith("SETUP_XFAIL:") for line in lines)
    assert not any(line.startswith("SKIP_NO_RNG:") for line in lines)
    assert "OK" not in lines


def test_rng_probe_close_failure_preserved_after_ok_random(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A refused probe close after a working RNG is still its own record."""
    lines = _run_rng_child(
        monkeypatch,
        capsys,
        token_flags=0,
        probe_random_rv=0,
        probe_close_rv=int(CKR_DEVICE_ERROR),
    )
    assert any(line.startswith("CLEANUP_FAILED:close:") for line in lines)
    assert not any(line.startswith("SKIP_NO_RNG:") for line in lines)
    assert "OK" not in lines


def test_rng_probe_close_failure_wins_over_absence_skip(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An absence refusal plus a refused close records the close, not a skip."""
    lines = _run_rng_child(
        monkeypatch,
        capsys,
        token_flags=0,
        probe_random_rv=int(CKR_RANDOM_NO_RNG),
        probe_close_rv=int(CKR_DEVICE_ERROR),
    )
    assert any(line.startswith("CLEANUP_FAILED:close:") for line in lines)
    assert not any(line.startswith("SKIP_NO_RNG:") for line in lines)
    assert "OK" not in lines


def test_rng_probe_absence_random_no_rng_skips(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Control: RANDOM_NO_RNG with a clean close still skips."""
    lines = _run_rng_child(
        monkeypatch,
        capsys,
        token_flags=0,
        probe_random_rv=int(CKR_RANDOM_NO_RNG),
        probe_close_rv=0,
    )
    assert any(line.startswith("SKIP_NO_RNG:") for line in lines)
    assert "OK" not in lines


def test_rng_probe_absence_function_not_supported_skips(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Control: FUNCTION_NOT_SUPPORTED with a clean close still skips."""
    lines = _run_rng_child(
        monkeypatch,
        capsys,
        token_flags=0,
        probe_random_rv=int(CKR_FUNCTION_NOT_SUPPORTED),
        probe_close_rv=0,
    )
    assert any(line.startswith("SKIP_NO_RNG:") for line in lines)
    assert "OK" not in lines


def test_rng_probe_ok_random_runs_legs(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Control: a working RNG despite the unset flag runs the full leg."""
    lines = _run_rng_child(monkeypatch, capsys, token_flags=0, probe_random_rv=0, probe_close_rv=0)
    assert "WORKER_DONE:0" in lines
    assert "FINALIZE_ENTER" in lines
    assert "FINALIZE_RV=0x00000000" in lines
    assert "OK" in lines
    assert not any(line.startswith("SKIP_NO_RNG:") for line in lines)
    assert not any(line.startswith("CLEANUP_FAILED:") for line in lines)


@pytest.mark.parametrize("flag", [0, int(CKF_GENERATE)])
def test_stimulus_needs_the_operation_flag(flag: int) -> None:
    """A mechanism listed without key generation must not be used to generate a key."""

    def info(_slot: int, _mechanism: int, out: Any) -> int:
        out._obj.flags = flag
        return int(CKR_OK)

    raw: Any = SimpleNamespace(C_GetMechanismInfo=info)
    supported = child_probe._mech_supported(raw, 0, int(CKM_AES_KEY_GEN), int(CKF_GENERATE))
    assert supported is bool(flag)


@pytest.mark.parametrize("code", [CKR_RANDOM_NO_RNG, CKR_FUNCTION_NOT_SUPPORTED])
def test_a_token_without_rng_still_runs_the_threads_with_other_work(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], code: int
) -> None:
    """The threads need something to do, not random numbers."""
    from pkcs11_check.testcases._probes import finalize_live_threads as probe

    seen: list[dict[str, bool]] = []

    class StartedError(Exception):
        """The threads were started; what they do is tested elsewhere."""

    def thread(*_args: Any, args: tuple[Any, ...], **_kwargs: Any) -> Any:
        seen.append(dict(args[4]))
        raise StartedError

    monkeypatch.setattr(
        probe, "_mech_supported", lambda _raw, _slot, mech, _flag: mech == int(CKM_SHA256)
    )
    monkeypatch.setattr(probe.threading, "Thread", thread)
    with pytest.raises(StartedError):
        _run_rng_child(
            monkeypatch,
            capsys,
            token_flags=0,
            probe_random_rv=int(code),
            probe_close_rv=0,
        )
    lines = capsys.readouterr().out.splitlines()
    assert f"STIMULUS_SKIPPED:random:0x{int(code):08x}" in lines
    assert not any(line.startswith("SKIP_NO_RNG:") for line in lines)
    assert seen == [{"aes": False, "rsa": False, "digest": True, "random": False}]


class _Clock:
    """A token that serves one call at a time, on a clock that only the token moves."""

    def __init__(self, seconds: float) -> None:
        self.now, self.seconds, self.pairs = 0.0, seconds, 0

    def make_pair(self) -> None:
        self.now += self.seconds
        self.pairs += 1


@pytest.mark.parametrize(
    ("seconds", "pairs"), [(0.0, 16), (0.1, 16), (2.0, 11), (9.0, 3), (31.0, 2), (80.0, 2)]
)
def test_the_key_pairs_fit_the_time_of_a_slow_token(
    monkeypatch: pytest.MonkeyPatch, seconds: float, pairs: int
) -> None:
    clock = _Clock(seconds)
    monkeypatch.setattr(child_probe.time, "monotonic", lambda: clock.now)
    pace = child_probe.Pace()
    assert [pace.start_pair(), pace.start_pair()] == [True, True]  # both before one ends
    for _ in range(2):
        clock.make_pair()
        pace.end_pair()
    for _ in range(14):
        if pace.start_pair():
            clock.make_pair()
            pace.end_pair()
    assert clock.pairs == pairs


def test_a_failed_first_pair_does_not_hold_the_others() -> None:
    pace = child_probe.Pace()
    assert pace.start_pair() and pace.start_pair()
    got: list[bool] = []
    waiting = threading.Thread(target=lambda: got.append(pace.start_pair()), daemon=True)
    waiting.start()
    pace.end_pair()
    pace.end_pair()
    waiting.join(timeout=10)
    assert got == [True]


def _run_worker(
    monkeypatch: pytest.MonkeyPatch,
    call: str,
    code: int | None,
    pace: child_probe.Pace | None = None,
    left_out: child_probe.LeftOut | None = None,
    pin: bytes | None = None,
    refusals: Any = (),
) -> list[str]:
    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        if code is None:
            return 5, 6
        raise CkrAssertionError("refused", int(code))

    monkeypatch.setattr(child_probe, call, refuse)
    errors: list[str] = []
    release = threading.Event()
    release.set()
    _worker(
        0,
        _ScriptedRngRaw(token_flags=0, probe_random_rv=0, probe_close_rv=0),  # type: ignore[arg-type]
        1,
        pin,
        {"aes": call == "gen_aes_key", "rsa": call == "gen_rsa_keypair"}
        | {"digest": False, "random": True},
        threading.Barrier(1),
        threading.Barrier(1),
        release,
        errors,
        threading.Lock(),
        pace or child_probe.Pace(),
        left_out or child_probe.LeftOut(),
        child_probe.Refusals(refusals),
    )
    return errors


_KEY_CALLS = pytest.mark.parametrize(
    ("call", "name"), [("gen_aes_key", "aes"), ("gen_rsa_keypair", "rsa")], ids=["aes", "rsa"]
)


@_KEY_CALLS
def test_no_room_for_a_key_is_no_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], call: str, name: str
) -> None:
    assert _run_worker(monkeypatch, call, int(CKR_DEVICE_MEMORY)) == []
    lines = capsys.readouterr().out.splitlines()
    assert lines == [f"STIMULUS_SKIPPED:{name}:0x00000031", "WORKER_DONE:0"]


@pytest.mark.parametrize("code", [CKR_FUNCTION_NOT_SUPPORTED, CKR_TOKEN_WRITE_PROTECTED])
@_KEY_CALLS
def test_a_module_that_generates_no_keys_does_the_rest(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    call: str,
    name: str,
    code: int,
) -> None:
    assert _run_worker(monkeypatch, call, int(code)) == []
    lines = capsys.readouterr().out.splitlines()
    assert lines == [f"STIMULUS_SKIPPED:{name}:0x{int(code):08x}", "WORKER_DONE:0"]


@pytest.mark.parametrize(
    ("codes", "lines"),
    [
        ([CKR_FUNCTION_NOT_SUPPORTED], ["STIMULUS_SKIPPED:destroy:0x00000054", "WORKER_DONE:0"]),
        ([CKR_OK, CKR_FUNCTION_NOT_SUPPORTED], ["CLEANUP_FAILED:destroy:0x00000054"]),
    ],
    ids=["never", "worked-before"],
)
def test_keys_that_cannot_be_destroyed_end_with_their_session(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    codes: list[int],
    lines: list[str],
) -> None:
    left = list(codes)
    monkeypatch.setattr(rv, "ever_accepted", set())
    monkeypatch.setattr(rv.last_call, "seen", None)
    key = rv.ObjectCall("C_DestroyObject", None, 3, session=(0, True, None))
    asked = rv.Asked("C_DestroyObject", None, about=key)

    def destroy(*_args: Any) -> int:  # and what raw.api does after each call
        code = int(left.pop(0))
        rv.last_call.seen = (asked, code)
        if code == CKR_OK:
            rv.note_accepted(asked)
        return code

    monkeypatch.setattr(child_probe, "destroy_quietly", destroy)
    _run_worker(monkeypatch, "gen_rsa_keypair", None)
    assert capsys.readouterr().out.splitlines() == lines and left == []


@pytest.mark.parametrize("worked", [False, True], ids=["never", "by-another-thread"])
def test_what_another_thread_could_do_is_not_missing(
    monkeypatch: pytest.MonkeyPatch, worked: bool
) -> None:
    """The first key of this thread was refused; what the module lacks shows at the end."""
    monkeypatch.setattr(rv, "ever_accepted", set())
    monkeypatch.setattr(rv.last_call, "seen", None)
    left_out = child_probe.LeftOut()
    key = rv.ObjectCall("C_DestroyObject", None, 3, session=(0, True, None))
    asked = rv.Asked("C_DestroyObject", None, about=key)

    def refused(*_args: Any) -> int:
        code = int(CKR_FUNCTION_NOT_SUPPORTED)
        rv.last_call.seen = (asked, code)  # as raw.api does after each call
        return code

    monkeypatch.setattr(child_probe, "destroy_quietly", refused)
    assert _run_worker(monkeypatch, "gen_rsa_keypair", None, left_out=left_out) == []
    assert left_out.worked_elsewhere() == []
    if worked:
        rv.note_accepted(asked)
    expected = [("0:destroy", int(CKR_FUNCTION_NOT_SUPPORTED))] if worked else []
    assert left_out.worked_elsewhere() == expected


def test_the_threads_are_compared_before_the_finalize(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        child_probe.LeftOut,
        "worked_elsewhere",
        lambda _self: [("0:destroy", int(CKR_FUNCTION_NOT_SUPPORTED))],
    )
    lines = _run_rng_child(monkeypatch, capsys, token_flags=0, probe_random_rv=0, probe_close_rv=0)
    assert lines[-2:] == [
        "WORKER_FAILED:0:destroy:0x00000054",
        "BARRIER_BROKEN:worker0:destroy:0x00000054",
    ]
    assert "FINALIZE_ENTER" not in lines


@pytest.mark.parametrize("call", ["gen_aes_key", "gen_rsa_keypair"])
def test_a_generator_that_worked_before_is_not_missing(
    monkeypatch: pytest.MonkeyPatch, call: str
) -> None:
    aes = call == "gen_aes_key"
    function = "C_GenerateKey" if aes else "C_GenerateKeyPair"
    mechanism = CKM_AES_KEY_GEN if aes else CKM_RSA_PKCS_KEY_PAIR_GEN
    monkeypatch.setattr(rv, "ever_accepted", set())
    rv.note_accepted(rv.Asked(function, int(mechanism)))
    assert _run_worker(monkeypatch, call, int(CKR_FUNCTION_NOT_SUPPORTED))


@_KEY_CALLS
def test_a_step_after_the_deadline_is_left_out(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], call: str, name: str
) -> None:
    monkeypatch.setattr(child_probe, "WORK_SECONDS", -1)
    assert _run_worker(monkeypatch, call, int(CKR_DEVICE_ERROR), child_probe.Pace()) == []
    lines = capsys.readouterr().out.splitlines()
    assert lines == [f"STIMULUS_SKIPPED:{name}:no-time", "WORKER_DONE:0"]


@_KEY_CALLS
def test_another_error_for_a_key_stays_a_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], call: str, name: str
) -> None:
    assert _run_worker(monkeypatch, call, int(CKR_DEVICE_ERROR)), name
    assert "WORKER_FAILED:0:" in capsys.readouterr().out


def test_a_race_in_the_first_calls_is_seen(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """No call for a key comes before the threads: a module that starts up late fails."""
    monkeypatch.setenv("_P11CHECK_PIN", "1234")
    monkeypatch.setattr(child_probe, "login_user", lambda *_a: None)
    monkeypatch.setattr(child_probe, "logout", lambda *_a: None)
    monkeypatch.setattr(child_probe, "_mech_supported", lambda *a: a[2] == int(CKM_AES_KEY_GEN))
    at_once = threading.Barrier(4)

    def first_key(*_args: Any, **_kwargs: Any) -> int:
        at_once.wait(timeout=10)  # breaks if a thread or a round comes alone
        raise CkrAssertionError("the start of the module is not thread-safe", 5)

    monkeypatch.setattr(child_probe, "gen_aes_key", first_key)
    raw = _ScriptedRngRaw(token_flags=int(CKF_RNG), probe_random_rv=0, probe_close_rv=0)
    _run_case(SimpleNamespace(raw=raw, slot_id=0), {"workers": 4})  # type: ignore[arg-type]
    lines = capsys.readouterr().out.splitlines()
    failed = [line for line in lines if line.startswith("WORKER_FAILED:")]
    assert failed and all(line.endswith(":aes_keygen:0x00000005") for line in failed)
    assert any(line.startswith("BARRIER_BROKEN:") for line in lines)


@pytest.mark.parametrize(
    ("code", "pin", "lines"),
    [
        (CKR_USER_NOT_LOGGED_IN, None, ["STIMULUS_SKIPPED:random:0x00000101", "WORKER_DONE:0"]),
        (CKR_USER_NOT_LOGGED_IN, b"1234", ["WORKER_FAILED:0:random:0x00000101"]),
        (CKR_DEVICE_ERROR, None, ["WORKER_FAILED:0:random:0x00000030"]),
    ],
    ids=["no PIN", "with a PIN", "fault"],
)
def test_without_a_pin_a_thread_leaves_out_what_wants_a_login(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    code: int,
    pin: bytes | None,
    lines: list[str],
) -> None:
    monkeypatch.setattr(child_probe, "login_user", lambda *_args: None)
    _run_worker(monkeypatch, "generate_random", int(code), pin=pin)
    assert capsys.readouterr().out.splitlines() == lines


_FAILED = int(CKR_FUNCTION_FAILED)


@pytest.mark.parametrize("refusals", ["any", ["rsa_keygen:0x00000006", "aes_keygen:0x00000006"]])
@_KEY_CALLS
def test_a_refusal_that_is_no_matter_of_threads_is_left_out(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    call: str,
    name: str,
    refusals: Any,
) -> None:
    """The thread goes on with its other work, and the parent hears of it."""
    assert _run_worker(monkeypatch, call, _FAILED, refusals=refusals) == []
    lines = capsys.readouterr().out.splitlines()
    assert lines == [f"STIMULUS_SKIPPED:{name}_keygen:0x00000006:refused", "WORKER_DONE:0"]


@pytest.mark.parametrize(
    ("refusals", "code"),
    [
        ((), _FAILED),
        (["aes_keygen:0x00000005"], _FAILED),
        ("any", int(CKR_DEVICE_ERROR)),
        ("any", int(CKR_GENERAL_ERROR)),
        ("any", 0x7777),
    ],
)
def test_an_unexpected_refusal_and_a_broken_code_stay_failures(
    monkeypatch: pytest.MonkeyPatch, refusals: Any, code: int
) -> None:
    errors = _run_worker(monkeypatch, "gen_aes_key", code, refusals=refusals)
    assert errors == [f"worker0:aes_keygen:0x{code:08x}"]


def test_a_missing_logout_is_a_refusal_too(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def missing(*_args: Any) -> None:
        raise AttributeError("C_Logout not available in this module")

    monkeypatch.setattr(child_probe, "logout", missing)
    monkeypatch.setattr(child_probe, "login_user", lambda *_a: None)
    assert _run_worker(monkeypatch, "generate_random", None, pin=b"1", refusals="any") == []
    assert "STIMULUS_SKIPPED:logout:missing:refused" in capsys.readouterr().out
    assert _run_worker(monkeypatch, "generate_random", None, pin=b"1") == [
        "worker0:logout:AttributeError:internal"
    ]


def test_without_a_pin_a_thread_does_not_log_out(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nobody is logged in then, and a strange answer would end the test before the unload."""

    def strange(*_args: Any) -> None:
        raise CkrAssertionError("refused", 0x7B)

    monkeypatch.setattr(child_probe, "logout", strange)
    monkeypatch.setattr(child_probe, "login_user", lambda *_a: None)
    assert _run_worker(monkeypatch, "generate_random", None) == []
    assert _run_worker(monkeypatch, "generate_random", None, pin=b"1") == [
        "worker0:logout:0x0000007b"
    ]


def test_a_mistake_of_our_own_is_no_missing_function(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_args: Any) -> None:
        raise AttributeError("'NoneType' object has no attribute 'x'")

    monkeypatch.setattr(child_probe, "logout", broken)
    monkeypatch.setattr(child_probe, "login_user", lambda *_a: None)
    errors = _run_worker(monkeypatch, "generate_random", None, pin=b"1", refusals="any")
    assert errors == ["worker0:logout:AttributeError:internal"]


def test_a_wrong_pin_is_never_left_out(monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(*_args: Any) -> None:
        raise CkrAssertionError("refused", int(CKR_PIN_INCORRECT))

    monkeypatch.setattr(child_probe, "login_user", refused)
    errors = _run_worker(monkeypatch, "generate_random", None, pin=b"1", refusals="any")
    assert errors == ["worker0:login:login_pin_incorrect"]
