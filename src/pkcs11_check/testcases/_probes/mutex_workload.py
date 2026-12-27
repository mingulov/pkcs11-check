"""Probe: a threaded digest workload over application-supplied mutex callbacks.

``C_Initialize`` gets four callbacks backed by real locks and no ``CKF_OS_LOCKING_OK``
(PKCS#11 v3.2 section 5.4.1, mode 3). The callbacks record every use of a mutex that a
correct library cannot make; section 3.7 leaves relocking by the holder and unlocking by
another thread undefined. One thread digests first (control), then several threads, each
with its own session, start together and digest long messages so that their calls overlap.
Where the token has too few sessions, the idle one that holds the login works too.
The work is bounded by count and by time.

Output protocol:
  SETUP_XFAIL:<reason>   -- no usable slot
  SETUP_REFUSED:C_GetSlotList:<code> -- the slot list was refused
  NO_MECHANISM           -- the slot does not list CKM_SHA256
  REPORT:{json}          -- return values, wrong digests, overlapping calls, mutex violations,
                            observations and call counts
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import threading
import time
from typing import Any

from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.bootstrap import get_slot_ids, open_session, resolve_slot_id
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import OutputLengthOverrunError, output_bytes
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_C_INITIALIZE_ARGS,
    CK_CREATEMUTEX,
    CK_DESTROYMUTEX,
    CK_LOCKMUTEX,
    CK_ULONG,
    CK_UNLOCKMUTEX,
    CKF_SERIAL_SESSION,
    CKM_SHA256,
    CKR_GENERAL_ERROR,
    CKR_MUTEX_BAD,
    CKR_MUTEX_NOT_LOCKED,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKU_USER,
)
from pkcs11_check.testcases._probes.session import (
    Level,
    ProbeContext,
    mechanism_advertised,
    probe_main,
)

THREADS = 4
DIGESTS = 50
# A message long enough for the calls of different threads to overlap. A slow module gets
# shorter ones: digests of about one second overlap as well and end long before the timeout.
MESSAGE_BYTES = 256 * 1024
TRIAL_BYTES = 4 * 1024
MESSAGE_SECONDS = stretched(1.0)
MESSAGES = 4
# Seconds after which no further digest starts, to stay well inside the probe timeout.
CONTROL_BUDGET = stretched(5.0)
THREADED_BUDGET = stretched(10.0)
LOCK_TIMEOUT = stretched(20.0)
START_TIMEOUT = stretched(30.0)  # well inside the limit of the whole probe


class _Worker(threading.Thread):
    """A thread of the workload. While it runs, it is inside a call or will make another."""


class _Mutex:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.holder: int | None = None
        self.depth = 0
        self.stuck = False
        self.releases = 0


class MutexTracker:
    """The application's mutex functions, noting every impossible use."""

    def __init__(self) -> None:
        self.mutexes: dict[int, _Mutex] = {}
        self.destroyed: set[int] = set()
        self.violations: set[str] = set()
        # Uses that section 3.7 says nothing about.
        self.observations: set[str] = set()
        self.calls = {"CreateMutex": 0, "DestroyMutex": 0, "LockMutex": 0, "UnlockMutex": 0}
        self.null_destroys = 0
        self._waiting: set[int] = set()
        self._guard = threading.Lock()
        self._next = 0
        # Kept alive for the whole process: the library holds these pointers.
        self.create_fn = CK_CREATEMUTEX(self.create)
        self.destroy_fn = CK_DESTROYMUTEX(self.destroy)
        self.lock_fn = CK_LOCKMUTEX(self.lock)
        self.unlock_fn = CK_UNLOCKMUTEX(self.unlock)

    def _find(self, function: str, handle: int | None) -> _Mutex | None:
        with self._guard:
            self.calls[function] += 1
            mutex = self.mutexes.get(handle or 0)
        if mutex is None:
            kind = "a destroyed" if handle in self.destroyed else "an unknown"
            self.violations.add(f"{function} of {kind} mutex")
        return mutex

    def create(self, out: int) -> int:
        with self._guard:
            self.calls["CreateMutex"] += 1
            self._next += 1
            self.mutexes[self._next] = _Mutex()
            ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p))[0] = self._next
        return int(CKR_OK)

    def destroy(self, handle: int | None) -> int:
        if not handle:
            self.null_destroys += 1
            return int(CKR_MUTEX_BAD)
        mutex = self._find("DestroyMutex", handle)
        if mutex is None:
            return int(CKR_MUTEX_BAD)
        if mutex.holder is not None:
            self.observations.add("DestroyMutex of a locked mutex")
        with self._guard:
            self.mutexes.pop(handle, None)
            self.destroyed.add(handle)
        return int(CKR_OK)

    def lock(self, handle: int | None) -> int:
        mutex = self._find("LockMutex", handle)
        if mutex is None:
            return int(CKR_MUTEX_BAD)
        me = threading.get_ident()
        if mutex.holder == me:
            self.violations.add("LockMutex by the thread that already holds the mutex")
        elif mutex.stuck:
            return int(CKR_GENERAL_ERROR)  # Reported once; more waits would end in a timeout.
        else:
            # A mutex is stuck when it is not released at all for the whole timeout, and
            # its holder is not at work: one call to a slow remote token can take longer.
            released = mutex.releases
            self._waiting.add(me)
            try:
                while not mutex.lock.acquire(timeout=LOCK_TIMEOUT):
                    if mutex.releases == released and not self._at_work(mutex.holder):
                        mutex.stuck = True
                        self.violations.add(
                            f"LockMutex waited {LOCK_TIMEOUT:.0f} s for a mutex never unlocked"
                        )
                        return int(CKR_GENERAL_ERROR)
                    released = mutex.releases
            finally:
                self._waiting.discard(me)
        mutex.holder = me
        mutex.depth += 1
        return int(CKR_OK)

    def _at_work(self, holder: int | None) -> bool:
        """Whether the holder is a worker that still runs and does not wait for a mutex itself."""
        return holder not in self._waiting and any(
            isinstance(thread, _Worker) and thread.ident == holder
            for thread in threading.enumerate()
        )

    def unlock(self, handle: int | None) -> int:
        mutex = self._find("UnlockMutex", handle)
        if mutex is None:
            return int(CKR_MUTEX_BAD)
        if mutex.holder is None:
            self.violations.add("UnlockMutex of a mutex that is not locked")
            return int(CKR_MUTEX_NOT_LOCKED)
        if mutex.holder != threading.get_ident():
            self.violations.add("UnlockMutex by a thread that does not hold the mutex")
        mutex.depth -= 1
        if not mutex.depth:
            mutex.holder = None
            mutex.releases += 1
            mutex.lock.release()
        return int(CKR_OK)

    def held(self) -> int:
        return sum(mutex.holder is not None for mutex in self.mutexes.values())


class _InFlight:
    """Counts the digest calls that started while another one was running."""

    def __init__(self) -> None:
        self.running = 0
        self.overlapped = 0
        self._guard = threading.Lock()

    def __enter__(self) -> None:
        with self._guard:
            self.overlapped += bool(self.running)
            self.running += 1

    def __exit__(self, *_exc: object) -> None:
        with self._guard:
            self.running -= 1


def _messages(worker: int, length: int) -> list[tuple[Any, bytes]]:
    """Distinct long inputs of one worker, with the digests they must give."""
    made = []
    for number in range(MESSAGES):
        head = f"worker {worker} message {number};".encode()
        data = (head * (length // len(head) + 1))[:length]
        buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        made.append((buffer, hashlib.sha256(data).digest()))
    return made


def _digest_in_session(
    raw: Any,
    session: int,
    messages: list[tuple[Any, bytes]],
    deadline: float,
    calls: _InFlight,
    report: dict[str, Any],
) -> None:
    """Digest known data repeatedly and record every bad answer."""
    errors: list[str] = report["errors"]
    mech = mech_simple(CKM_SHA256)
    for number in range(DIGESTS):
        if number and time.monotonic() > deadline:
            break
        buffer, expected = messages[number % len(messages)]
        rv = raw.C_DigestInit(session, mech.byref())
        if rv != CKR_OK:
            errors.append(f"C_DigestInit:{ckr_name(rv)}")
            break
        out, size = (ctypes.c_ubyte * 32)(), CK_ULONG(32)
        with calls:
            rv = raw.C_Digest(session, buffer, len(buffer), out, ctypes.byref(size))
        if rv != CKR_OK:
            errors.append(f"C_Digest:{ckr_name(rv)}")
            break
        report["digests"] += 1
        if output_bytes("C_Digest", out, size.value) != expected:
            report["wrong"] += 1


def _workload(
    raw: Any,
    slot: int,
    threads: int,
    budget: float,
    length: int | None = None,
    spare: int | None = None,
) -> dict[str, Any]:
    """Digest in up to ``threads`` sessions at once; fewer if the token has no more.

    ``spare`` is an idle session that stays open; it works too once no other can be opened.
    ``session_refusal`` in the result is the number of sessions open at such a refusal.

    Without a ``length`` one short digest is timed first, and the messages get the length
    that suits the module.
    """
    sessions: list[int] = []
    errors: set[str] = set()
    refusal: dict[str, int] = {}
    for _ in range(threads):
        try:
            sessions.append(open_session(raw, slot, CKF_SERIAL_SESSION))
        except CkrAssertionError as exc:
            if exc.rv != CKR_SESSION_COUNT:
                errors.add(f"C_OpenSession:{ckr_name(exc.rv)}")
            else:
                if spare is not None:
                    sessions.append(spare)
                refusal["session_refusal"] = len(sessions)
            break
    reports: list[dict[str, Any]] = [
        {"errors": [], "wrong": 0, "digests": 0, "done": False} for _ in sessions
    ]
    calls = _InFlight()
    trial: dict[str, Any] = {"errors": [], "wrong": 0, "digests": 0}
    if length is None:
        length = MESSAGE_BYTES
        if sessions:
            started = time.monotonic()
            _digest_in_session(raw, sessions[0], _messages(0, TRIAL_BYTES), started, calls, trial)
            spent = max(time.monotonic() - started, 1e-6) / max(trial["digests"], 1)
            suits = int(TRIAL_BYTES * MESSAGE_SECONDS / spent)
            length = min(MESSAGE_BYTES, max(TRIAL_BYTES, suits))
    inputs = [_messages(worker, length) for worker in range(len(sessions))]
    start = threading.Barrier(max(len(sessions), 1), timeout=START_TIMEOUT)
    overruns: list[OutputLengthOverrunError] = []

    def run(worker: int) -> None:
        start.wait()
        deadline = time.monotonic() + budget
        if not trial["errors"]:
            try:
                _digest_in_session(
                    raw, sessions[worker], inputs[worker], deadline, calls, reports[worker]
                )
            except OutputLengthOverrunError as error:
                overruns.append(error)
        reports[worker]["done"] = True

    pool = [_Worker(target=run, args=(worker,)) for worker in range(len(sessions))]
    for thread in pool:
        thread.start()
    for thread in pool:
        thread.join()
    if overruns:
        raise overruns[0]
    if not all(report["done"] for report in reports):
        raise RuntimeError("a workload thread died")
    for session in sessions:
        if session == spare:
            continue
        rv = raw.C_CloseSession(session)
        if rv != CKR_OK:
            errors.add(f"C_CloseSession:{ckr_name(rv)}")
    return refusal | {
        "errors": sorted(
            errors | {error for report in (trial, *reports) for error in report["errors"]}
        ),
        "wrong": sum(report["wrong"] for report in (trial, *reports)),
        "digests": sum(report["digests"] for report in reports),
        "message_bytes": length,
        "sessions": len(sessions),
        "overlapped": calls.overlapped,
    }


def _control(ctx: ProbeContext) -> tuple[dict[str, Any], int | None]:
    """One thread digests; a token that wants a login for that gets one.

    The second value is the session that holds the login, or None without one.
    """
    raw, slot = ctx.raw, ctx.slot_id
    assert slot is not None
    control = _workload(raw, slot, 1, CONTROL_BUDGET)
    if not any(e.endswith(ckr_name(CKR_USER_NOT_LOGGED_IN)) for e in control["errors"]):
        return control, None
    text = os.environ.get("_P11CHECK_PIN")
    if text is None:
        return {**control, "needs_pin": True}, None
    # The login holds while a session is open; C_Finalize closes it.
    try:
        session = open_session(raw, slot, CKF_SERIAL_SESSION)
    except CkrAssertionError as exc:
        if exc.rv != CKR_SESSION_COUNT:
            raise
        return {**control, "errors": [], "sessions": 0, "session_refusal": 0}, None
    value = text.encode()
    pin = (ctypes.c_ubyte * len(value)).from_buffer_copy(value)
    rv = raw.C_Login(session, CKU_USER, pin, len(value))
    if rv not in (CKR_OK, CKR_USER_ALREADY_LOGGED_IN):
        return {**control, "errors": [f"C_Login:{ckr_name(rv)}"]}, session
    return _workload(raw, slot, 1, CONTROL_BUDGET, spare=session), session


def _main(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    raw, tracker = ctx.raw, MutexTracker()
    args = CK_C_INITIALIZE_ARGS()
    args.CreateMutex = tracker.create_fn
    args.DestroyMutex = tracker.destroy_fn
    args.LockMutex = tracker.lock_fn
    args.UnlockMutex = tracker.unlock_fn

    report: dict[str, Any] = {"init": int(raw.C_Initialize(ctypes.byref(args)))}
    if report["init"] == CKR_OK:
        finalized = False
        try:
            try:
                slots = get_slot_ids(raw)
            except CkrAssertionError as exc:
                print(f"SETUP_REFUSED:C_GetSlotList:0x{exc.rv:08x}")
                return
            if not slots:
                print("SETUP_XFAIL:no slot with a present token")
                return
            ctx.slot_id = resolve_slot_id(slots, ctx.slot_id)
            if not mechanism_advertised(ctx, int(CKM_SHA256)):
                print("NO_MECHANISM")
                return
            report["control"], login = _control(ctx)
            length = report["control"]["message_bytes"]
            report["threaded"] = _workload(
                raw, ctx.slot_id, THREADS, THREADED_BUDGET, length, spare=login
            )
            report["final"] = int(raw.C_Finalize(None))
            finalized = True
        finally:
            # A library left initialized could call the callbacks while Python shuts down.
            if not finalized:
                raw.C_Finalize(None)
        if report["final"] == CKR_OK:
            if tracker.held():
                tracker.observations.add("mutex still locked after C_Finalize")
            report["never_destroyed"] = len(tracker.mutexes)
    report["violations"] = sorted(tracker.violations)
    report["observations"] = sorted(tracker.observations)
    report["calls"] = tracker.calls
    report["null_destroys"] = tracker.null_destroys
    print("REPORT:" + json.dumps(report), flush=True)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOAD)
