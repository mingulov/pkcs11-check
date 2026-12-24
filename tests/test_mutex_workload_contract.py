"""Verdict contracts of the threaded workload over application mutex callbacks.

The production test and its probe body run against a scripted library that really calls
the callbacks: a correct library must pass whether or not it uses them, and one that
misuses a mutex or gives wrong digests must fail.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import io
import itertools
import threading
import time
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw.types_std import (
    CKM_SHA256,
    CKR_CANT_LOCK,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_MUTEX_BAD,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SESSION_COUNT,
    CKR_SESSION_HANDLE_INVALID,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases import test_mutex_callback_safety as subject
from pkcs11_check.testcases._probes import mutex_workload as probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._probes.session import ProbeContext

# _run shortens these; the values a real run uses are checked separately.
_REAL_DIGESTS, _REAL_THREADS = probe.DIGESTS, probe.THREADS
_SKIPS: list[str] = []

_BREAKAGE = {
    "CKR_OPERATION_ACTIVE": CKR_OPERATION_ACTIVE,
    "CKR_OPERATION_NOT_INITIALIZED": CKR_OPERATION_NOT_INITIALIZED,
    "CKR_SESSION_HANDLE_INVALID": CKR_SESSION_HANDLE_INVALID,
    "CKR_CRYPTOKI_NOT_INITIALIZED": CKR_CRYPTOKI_NOT_INITIALIZED,
}


class _DeathError(BaseException):
    pass


class _Library:
    def __init__(self, *bugs: str, absent: bool = False, sessions: int = 99) -> None:
        self.bugs, self.absent = set(bugs), absent
        self.limit = sessions
        self.shared = bytearray()
        self.logged_in = False
        self.messages: list[bytes] = []
        self.pair = threading.Barrier(2)
        self.met: set[int] = set()
        self.rendezvous = threading.Barrier(max(min(sessions, probe.THREADS), 1))
        self.args: Any = None
        self.mutex = 0
        self.other = 0
        self.sessions = itertools.count(1)
        self.data: dict[int, bytes] = {}
        self.finalized = 0

    def _create(self) -> int:
        out = ctypes.c_void_p()
        assert self.args.CreateMutex(ctypes.addressof(out)) == CKR_OK
        return int(out.value or 0)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        if self.bugs & {"no_callbacks", "shared_buffer"}:
            yield
            return
        rv = self.args.LockMutex(self.mutex)
        try:
            yield
        finally:
            if rv == CKR_OK:
                self.args.UnlockMutex(self.mutex)

    def C_Initialize(self, args: Any) -> int:  # noqa: N802
        self.args = args._obj
        assert not self.args.flags
        if "cant_lock" in self.bugs:
            return int(CKR_CANT_LOCK)
        if "init_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        if "no_callbacks" in self.bugs:
            return int(CKR_OK)
        self.mutex, self.other = self._create(), self._create()
        # Two different mutexes may be held together.
        self.args.LockMutex(self.mutex)
        self.args.LockMutex(self.other)
        self.args.UnlockMutex(self.other)
        self.args.UnlockMutex(self.mutex)
        if "relock" in self.bugs:
            self.args.LockMutex(self.mutex)
            self.args.LockMutex(self.mutex)
            self.args.UnlockMutex(self.mutex)
            self.args.UnlockMutex(self.mutex)
        if "unlock_unlocked" in self.bugs:
            assert self.args.UnlockMutex(self.mutex) != CKR_OK
        if "unknown_mutex" in self.bugs:
            assert self.args.LockMutex(999) == CKR_MUTEX_BAD
        if "lock_null" in self.bugs:
            assert self.args.LockMutex(None) == CKR_MUTEX_BAD
        if "unlock_by_other" in self.bugs:
            self.args.LockMutex(self.mutex)
            thread = threading.Thread(target=self.args.UnlockMutex, args=(self.mutex,))
            thread.start()
            thread.join()
        if "destroy_locked" in self.bugs:
            doomed = self._create()
            self.args.LockMutex(doomed)
            self.args.DestroyMutex(doomed)
        return int(CKR_OK)

    def C_Finalize(self, _reserved: Any) -> int:  # noqa: N802
        self.finalized += 1
        if "no_callbacks" not in self.bugs and self.mutex:
            if "held_at_finalize" in self.bugs:
                self.args.LockMutex(self.other)
            elif "keeps_mutexes" not in self.bugs:
                self.args.DestroyMutex(self.other)
                self.args.DestroyMutex(self.mutex)
            if "use_after_destroy" in self.bugs:
                self.args.LockMutex(self.mutex)
            if "null_destroy" in self.bugs:
                self.args.DestroyMutex(None)
        return int(CKR_FUNCTION_FAILED if "finalize_refused" in self.bugs else CKR_OK)

    def C_GetSlotList(self, _present: int, slots: Any, count: Any) -> int:  # noqa: N802
        if slots is not None:
            slots[0] = 5
        count._obj.value = 1
        return int(CKR_OK)

    def C_GetMechanismList(self, _slot: int, mechanisms: Any, count: Any) -> int:  # noqa: N802
        if mechanisms is not None:
            mechanisms[0] = 0 if self.absent else int(CKM_SHA256)
        count._obj.value = 1
        return int(CKR_OK)

    def C_OpenSession(  # noqa: N802
        self, _slot: int, _flags: int, _app: Any, _notify: Any, out: Any
    ) -> int:
        with self._locked():
            number = next(self.sessions)
            # The control session is closed before the threaded ones open.
            if number > 1 + self.limit:
                return int(CKR_SESSION_COUNT)
            out._obj.value = number
        return int(CKR_OK)

    def C_Login(self, _session: int, _user: int, _pin: Any, _length: int) -> int:  # noqa: N802
        if "login_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        self.logged_in = True
        return int(CKR_OK)

    def C_CloseSession(self, _session: int) -> int:  # noqa: N802
        with self._locked():
            return int(CKR_OK)

    token_reads = 0

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        self.token_reads += 1
        info._obj.ulMaxSessionCount = info._obj.ulMaxRwSessionCount = self.limit
        return int(CKR_OK)

    def C_DigestInit(self, _session: int, _mechanism: Any) -> int:  # noqa: N802
        if "never_unlocks" in self.bugs:
            # Takes the second mutex for this thread and keeps it.
            self.args.LockMutex(self.other)
        with self._locked():
            return int(CKR_OK)

    def C_Digest(  # noqa: N802
        self, session: int, data: Any, length: int, out: Any, size: Any
    ) -> int:
        if "needs_login" in self.bugs and not self.logged_in:
            return int(CKR_USER_NOT_LOGGED_IN)
        # Session 1 is the control; with a login, 2 holds it and 3 repeats the control.
        threaded = session > (3 if "needs_login" in self.bugs else 1)
        if threaded and session not in self.met:
            # Every thread is inside C_Digest at once before any of them goes on.
            self.met.add(session)
            self.rendezvous.wait(timeout=60)
        with self._locked():
            message = bytes(data)[:length]
            self.messages.append((session, len(message), message[:40]))
            if "slow" in self.bugs:
                time.sleep(0.3)
            if "thread_dies" in self.bugs and threaded:
                raise _DeathError
            if "shared_buffer" in self.bugs:
                # One static copy of the input for every caller, and no lock around it.
                self.shared = bytearray(message)
                if threaded:
                    with contextlib.suppress(threading.BrokenBarrierError):
                        self.pair.wait(timeout=0.2)
                message = bytes(self.shared)
            if "control_error" in self.bugs:
                return int(CKR_DEVICE_MEMORY)
            if threaded and "thread_memory" in self.bugs:
                return int(CKR_DEVICE_MEMORY)
            for name, rv in _BREAKAGE.items():
                if threaded and name in self.bugs:
                    return int(rv)
            digest = bytearray(hashlib.sha256(message).digest())
            if "wrong_digest" in self.bugs or (threaded and "wrong_thread_digest" in self.bugs):
                digest[0] ^= 1
            if "wrong_control_digest" in self.bugs and not threaded:
                digest[0] ^= 1
            ctypes.memmove(out, bytes(digest), 32)
            size._obj.value = 32
        return int(CKR_OK)


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    yield
    C.clear()
    compliance.clear_notes()


class _Request:
    """Hands out the module, as the parent test loads it only after a refused session."""

    def __init__(self, library: _Library) -> None:
        self.library = library

    def getfixturevalue(self, name: str) -> Any:
        assert name == "p11_module"
        return SimpleNamespace(raw=self.library)


def _run(
    monkeypatch: pytest.MonkeyPatch,
    library: _Library,
    rc: int = 0,
    *,
    digests: int = 5,
    lock_timeout: float = 1.0,
) -> str:
    def run_probe(_name: str, _params: dict[str, Any], **_kw: Any) -> ProbeResult:
        out = io.StringIO()
        context = ProbeContext(library, None, 0, lambda: None, "fake")  # type: ignore[arg-type]
        with contextlib.redirect_stdout(out):
            probe._main(context, {})
        return ProbeResult(rc, out.getvalue(), "")

    monkeypatch.setattr(subject, "run_probe", run_probe)
    monkeypatch.setattr(probe, "DIGESTS", digests)
    monkeypatch.setattr(probe, "LOCK_TIMEOUT", lock_timeout)
    config = SimpleNamespace(module="fake", slot=0, pin=None)
    try:
        subject.TestMutexCallbackUse().test_threaded_digests_with_application_mutexes(
            config, _Request(library)
        )
    except pytest.skip.Exception as exc:
        _SKIPS.append(str(exc))
        return "skip"
    except pytest.fail.Exception as exc:
        return "xfail" if isinstance(exc, pytest.xfail.Exception) else "fail"
    return "pass"


@pytest.mark.parametrize(
    ("bugs", "note"),
    [
        ((), None),
        (("no_callbacks",), "never called LockMutex"),
        (("keeps_mutexes",), "2 mutexes not destroyed"),
        (("null_destroy",), "DestroyMutex was called with NULL"),
        # Section 3.7 says nothing about either of these.
        (("destroy_locked",), "DestroyMutex of a locked mutex"),
        (("held_at_finalize",), "still locked after C_Finalize"),
    ],
)
def test_correct_libraries_pass(
    monkeypatch: pytest.MonkeyPatch, bugs: tuple[str, ...], note: str | None
) -> None:
    library = _Library(*bugs)
    assert _run(monkeypatch, library) == "pass"
    assert library.finalized == 1
    notes = [entry.description for entry in compliance.get_notes()]
    assert notes == [] if note is None else any(note in text for text in notes)


@pytest.mark.parametrize(
    ("bug", "text"),
    [
        ("relock", "already holds the mutex"),
        ("unlock_unlocked", "UnlockMutex of a mutex that is not locked"),
        ("unknown_mutex", "LockMutex of an unknown mutex"),
        ("lock_null", "LockMutex of an unknown mutex"),
        ("unlock_by_other", "by a thread that does not hold"),
        ("use_after_destroy", "LockMutex of a destroyed mutex"),
        ("never_unlocks", "never unlocked"),
        ("wrong_digest", "wrong digests"),
        ("wrong_thread_digest", "wrong digests"),
        ("wrong_control_digest", "wrong digests"),
        ("shared_buffer", "wrong digests"),
        *((name, "disturb each other") for name in _BREAKAGE),
    ],
)
def test_defects_fail(monkeypatch: pytest.MonkeyPatch, bug: str, text: str) -> None:
    assert _run(monkeypatch, _Library(bug)) == "fail"
    assert text in C.get_records()[-1].label


def test_a_stuck_mutex_costs_one_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe, "LOCK_TIMEOUT", 0.2)
    tracker = probe.MutexTracker()
    handle = ctypes.c_void_p()
    tracker.create(ctypes.addressof(handle))
    holder = threading.Thread(target=tracker.lock, args=(handle.value,))
    holder.start()
    holder.join()
    started = time.monotonic()
    assert {tracker.lock(handle.value) for _ in range(20)} == {int(CKR_GENERAL_ERROR)}
    assert time.monotonic() - started < 2
    assert any("never unlocked" in text for text in tracker.violations)


@pytest.mark.parametrize(
    "bug", ["init_refused", "control_error", "thread_memory", "finalize_refused"]
)
def test_clean_refusals_xfail(monkeypatch: pytest.MonkeyPatch, bug: str) -> None:
    assert _run(monkeypatch, _Library(bug)) == "xfail"


@pytest.mark.parametrize("threaded", [False, True])
@pytest.mark.parametrize(
    "function",
    ["C_Initialize", "C_Finalize", "C_GetSlotList", "C_OpenSession", "C_Digest", "C_CloseSession"],
)
def test_an_undefined_code_fails(
    monkeypatch: pytest.MonkeyPatch, function: str, threaded: bool
) -> None:
    library = _Library()
    real, calls = getattr(library, function), itertools.count()
    # The first session and its trial and control digests belong to the single thread.
    first = {"C_OpenSession": 1, "C_CloseSession": 1, "C_Digest": 6}.get(function, 0)

    def answer(*args: Any) -> int:
        rv = int(real(*args))
        return 0x1234 if next(calls) >= (first if threaded else 0) else rv

    monkeypatch.setattr(library, function, answer)
    assert _run(monkeypatch, library) == "fail"
    record = next(each for each in C.get_records() if each.outcome == "fail")
    assert (record.reason, record.kind) == ("self_contradiction", "metadata")
    assert record.operation == function


def test_cant_lock_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, _Library("cant_lock")) == "skip"


def test_missing_sha256_skips_and_finalizes(monkeypatch: pytest.MonkeyPatch) -> None:
    library = _Library(absent=True)
    assert _run(monkeypatch, library) == "skip"
    assert library.finalized == 1


def test_a_crash_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, _Library(), rc=-11) == "fail"
    assert C.get_records()[-1].reason == "crash"


def test_a_failing_control_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, _Library("control_error")) == "xfail"
    assert "one thread already fails" in C.get_records()[-1].label


def test_every_thread_digests_long_messages_repeatedly(monkeypatch: pytest.MonkeyPatch) -> None:
    library = _Library()
    assert _run(monkeypatch, library) == "pass"
    per_session = {s: [m for m in library.messages if m[0] == s] for s in range(1, 6)}
    assert [len(calls) for calls in per_session.values()] == [6, 5, 5, 5, 5]  # one is a trial
    lengths = [length for _s, length, _head in library.messages]
    assert lengths[0] == probe.TRIAL_BYTES and set(lengths[1:]) == {probe.MESSAGE_BYTES}
    assert probe.MESSAGE_BYTES >= 64 * 1024


def test_the_time_budget_bounds_a_slow_library(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe, "CONTROL_BUDGET", 0.0)
    monkeypatch.setattr(probe, "THREADED_BUDGET", 0.0)
    library = _Library()
    assert _run(monkeypatch, library) == "pass"
    assert len(library.messages) == 2 + probe.THREADS


def test_a_slow_library_gets_shorter_messages(monkeypatch: pytest.MonkeyPatch) -> None:
    """At 20 KB/s five digests of 256 KiB would take a minute, which looks like a hang."""
    monkeypatch.setattr(probe, "CONTROL_BUDGET", 0.0)
    monkeypatch.setattr(probe, "THREADED_BUDGET", 0.0)
    monkeypatch.setattr(probe, "MESSAGE_SECONDS", 0.4)
    library, one_at_a_time = _Library(), threading.Lock()
    digest = library.C_Digest

    def slow(session: int, data: Any, length: int, out: Any, size: Any) -> int:
        with one_at_a_time:
            time.sleep(length / 20_000)
        return digest(session, data, length, out, size)

    monkeypatch.setattr(library, "C_Digest", slow)
    assert _run(monkeypatch, library) == "pass"
    lengths = {length for _s, length, _head in library.messages}
    assert max(lengths) <= 0.4 * 20_000 and min(lengths) == probe.TRIAL_BYTES


@pytest.mark.parametrize("sessions", [2, 3])
def test_a_token_with_few_sessions_uses_those(
    monkeypatch: pytest.MonkeyPatch, sessions: int
) -> None:
    library = _Library(sessions=sessions)
    assert _run(monkeypatch, library) == "pass"
    assert {s for s, _length, _head in library.messages} == set(range(1, sessions + 2))


def test_a_token_with_one_session_is_not_called_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, _Library(sessions=1)) == "skip"
    assert "only one session" in _SKIPS[-1]


def test_calls_that_never_overlap_are_not_called_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(probe._InFlight, "__enter__", lambda _self: None)
    monkeypatch.setattr(probe._InFlight, "__exit__", lambda _self, *_exc: None)
    assert _run(monkeypatch, _Library()) == "skip"


def test_overlapping_calls_are_counted() -> None:
    calls = probe._InFlight()
    with calls, calls:
        pass
    with calls:
        pass
    assert calls.overlapped == 1


def test_a_token_that_wants_a_login_gets_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("_P11CHECK_PIN", "1234")
    library = _Library("needs_login")
    assert _run(monkeypatch, library) == "pass"
    assert library.logged_in


def test_a_login_need_without_a_pin_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("_P11CHECK_PIN", raising=False)
    assert _run(monkeypatch, _Library("needs_login")) == "skip"


def test_a_refused_login_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("_P11CHECK_PIN", "1234")
    assert _run(monkeypatch, _Library("needs_login", "login_refused")) == "xfail"


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_a_dead_workload_thread_is_not_a_result(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(RuntimeError, match="a workload thread died"):
        _run(monkeypatch, _Library("thread_dies"))


def test_real_runs_repeat_on_several_threads() -> None:
    assert _REAL_DIGESTS >= 20
    assert _REAL_THREADS >= 4


def test_a_slow_library_with_one_lock_is_not_blamed(monkeypatch: pytest.MonkeyPatch) -> None:
    # Each digest takes longer than the limit, as one through a slow network can.
    assert _run(monkeypatch, _Library("slow"), digests=1, lock_timeout=0.05) == "pass"


def test_threads_that_wait_for_each_other_are_stuck(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both still run, but none of them will ever release its mutex."""
    monkeypatch.setattr(probe, "LOCK_TIMEOUT", 0.2)
    tracker = probe.MutexTracker()
    handles = [ctypes.c_void_p(), ctypes.c_void_p()]
    for handle in handles:
        tracker.create(ctypes.addressof(handle))
    both = threading.Barrier(2)

    def cross(first: int | None, second: int | None) -> None:
        tracker.lock(first)
        both.wait(timeout=30)
        if tracker.lock(second) == CKR_OK:
            tracker.unlock(second)
        tracker.unlock(first)

    one, other = (handle.value for handle in handles)
    workers = [probe._Worker(target=cross, args=pair) for pair in ((one, other), (other, one))]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=30)
        assert not worker.is_alive()
    assert any("never unlocked" in text for text in tracker.violations)


class _Limited(_Library):
    """A token with a real limit on the open sessions; ``together`` threads must meet."""

    def __init__(self, *bugs: str, most: int, together: int, declares: int = 0) -> None:
        super().__init__(*bugs)
        self.rendezvous = threading.Barrier(1)  # the base one counts session numbers
        self.most, self.declares = most, declares or most
        self.open: set[int] = set()
        self.closed = 0
        self.workers: set[int] = set()
        self.arrived = threading.Barrier(together) if together > 1 else None

    def C_OpenSession(  # noqa: N802
        self, _slot: int, _flags: int, _app: Any, _notify: Any, out: Any
    ) -> int:
        if len(self.open) >= self.most:
            return int(CKR_SESSION_COUNT)
        out._obj.value = next(self.sessions)
        self.open.add(out._obj.value)
        return int(CKR_OK)

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        self.open.remove(session)
        self.closed += 1
        return int(CKR_OK)

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        self.token_reads += 1
        info._obj.ulMaxSessionCount = info._obj.ulMaxRwSessionCount = self.declares
        return int(CKR_OK)

    def C_Digest(self, session: int, *args: Any) -> int:  # noqa: N802
        ident = threading.get_ident()
        # The barrier is for the threaded phase, which starts once every control session is
        # closed: one, or two with a login. Counting threads would include foreign ones,
        # such as the timer of pytest-timeout on Windows.
        threaded = self.closed > ("needs_login" in self.bugs)
        if self.arrived is not None and threaded and ident not in self.workers:
            self.workers.add(ident)
            self.arrived.wait(timeout=60)
        assert session in self.open
        return int(super().C_Digest(session, *args))


@pytest.mark.parametrize("login", [False, True], ids=["no-login", "login"])
def test_the_login_session_works_too_where_the_token_has_few(
    monkeypatch: pytest.MonkeyPatch, login: bool
) -> None:
    monkeypatch.setenv("_P11CHECK_PIN", "1234")
    library = _Limited(*(["needs_login"] if login else []), most=2, together=2)
    assert _run(monkeypatch, library) == "pass"
    assert len(library.workers) == 2
    assert library.token_reads == 1


@pytest.mark.parametrize("login", [False, True], ids=["no-login", "login"])
def test_one_session_is_a_checked_skip(monkeypatch: pytest.MonkeyPatch, login: bool) -> None:
    monkeypatch.setenv("_P11CHECK_PIN", "1234")
    compliance.clear_notes()
    library = _Limited(*(["needs_login"] if login else []), most=1, together=1, declares=9)
    assert _run(monkeypatch, library) == "skip"
    assert "only one session" in _SKIPS[-1]
    assert any("but the token declares" in note.description for note in compliance.get_notes())
    compliance.clear_notes()


def test_no_session_at_all_is_not_called_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    library = _Limited(most=0, together=1)
    assert _run(monkeypatch, library) == "skip"
    assert library.token_reads == 1


def test_the_token_info_is_read_only_after_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    library = _Library()
    assert _run(monkeypatch, library) == "pass"
    assert library.token_reads == 0
