"""Probe: a threaded digest workload over application-supplied mutex callbacks.

``C_Initialize`` gets four callbacks backed by real locks and no ``CKF_OS_LOCKING_OK``
(PKCS#11 v3.2 section 5.4.1, mode 3). The callbacks record every use of a mutex that a
correct library cannot make; section 3.7 leaves relocking by the holder and unlocking by
another thread undefined. One thread digests first (control), then several threads, each
with its own session.

Output protocol:
  SETUP_XFAIL:<reason>   -- no usable slot
  NO_MECHANISM           -- the slot does not list CKM_SHA256
  REPORT:{json}          -- return values, wrong digests, mutex violations and call counts
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import threading
from typing import Any

from pkcs11_check.raw.bootstrap import get_slot_ids, open_session, resolve_slot_id
from pkcs11_check.raw.pack import mech_simple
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
)
from pkcs11_check.testcases._probes.session import (
    Level,
    ProbeContext,
    mechanism_advertised,
    probe_main,
)

THREADS = 4
DIGESTS = 50
LOCK_TIMEOUT = 10.0


class _Mutex:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.holder: int | None = None
        self.depth = 0


class MutexTracker:
    """The application's mutex functions, noting every impossible use."""

    def __init__(self) -> None:
        self.mutexes: dict[int, _Mutex] = {}
        self.destroyed: set[int] = set()
        self.violations: set[str] = set()
        self.calls = {"CreateMutex": 0, "DestroyMutex": 0, "LockMutex": 0, "UnlockMutex": 0}
        self.null_destroys = 0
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
            self.violations.add("DestroyMutex of a locked mutex")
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
        elif not mutex.lock.acquire(timeout=LOCK_TIMEOUT):
            self.violations.add(f"LockMutex waited {LOCK_TIMEOUT:.0f} s for a mutex never unlocked")
            return int(CKR_GENERAL_ERROR)
        mutex.holder = me
        mutex.depth += 1
        return int(CKR_OK)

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
            mutex.lock.release()
        return int(CKR_OK)

    def held(self) -> int:
        return sum(mutex.holder is not None for mutex in self.mutexes.values())


def _digest_in_session(raw: Any, slot: int, worker: int, report: dict[str, Any]) -> None:
    """Open a session, digest known data repeatedly and record every bad answer."""
    errors: list[str] = report["errors"]
    try:
        session = open_session(raw, slot, CKF_SERIAL_SESSION)
    except CkrAssertionError as exc:
        errors.append(f"C_OpenSession:{ckr_name(exc.rv)}")
        return
    mech = mech_simple(CKM_SHA256)
    for number in range(DIGESTS):
        data = f"worker {worker} message {number}".encode() * 8
        rv = raw.C_DigestInit(session, mech.byref())
        if rv != CKR_OK:
            errors.append(f"C_DigestInit:{ckr_name(rv)}")
            break
        out, size = (ctypes.c_ubyte * 32)(), CK_ULONG(32)
        buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        rv = raw.C_Digest(session, buffer, len(data), out, ctypes.byref(size))
        if rv != CKR_OK:
            errors.append(f"C_Digest:{ckr_name(rv)}")
            break
        if bytes(out)[: size.value] != hashlib.sha256(data).digest():
            report["wrong"] += 1
    rv = raw.C_CloseSession(session)
    if rv != CKR_OK:
        errors.append(f"C_CloseSession:{ckr_name(rv)}")


def _workload(raw: Any, slot: int, threads: int) -> dict[str, Any]:
    reports: list[dict[str, Any]] = [
        {"errors": [], "wrong": 0, "done": False} for _ in range(threads)
    ]

    def run(worker: int) -> None:
        _digest_in_session(raw, slot, worker, reports[worker])
        reports[worker]["done"] = True

    pool = [threading.Thread(target=run, args=(worker,)) for worker in range(threads)]
    for thread in pool:
        thread.start()
    for thread in pool:
        thread.join()
    if not all(report["done"] for report in reports):
        raise RuntimeError("a workload thread died")
    return {
        "errors": sorted({error for report in reports for error in report["errors"]}),
        "wrong": sum(report["wrong"] for report in reports),
    }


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
                print(f"SETUP_XFAIL:C_GetSlotList rejected with {ckr_name(exc.rv)}")
                return
            if not slots:
                print("SETUP_XFAIL:no slot with a present token")
                return
            ctx.slot_id = resolve_slot_id(slots, ctx.slot_id)
            if not mechanism_advertised(ctx, int(CKM_SHA256)):
                print("NO_MECHANISM")
                return
            report["control"] = _workload(raw, ctx.slot_id, 1)
            report["threaded"] = _workload(raw, ctx.slot_id, THREADS)
            report["final"] = int(raw.C_Finalize(None))
            finalized = True
        finally:
            # A library left initialized could call the callbacks while Python shuts down.
            if not finalized:
                raw.C_Finalize(None)
        if report["final"] == CKR_OK:
            if tracker.held():
                tracker.violations.add("mutex still locked after C_Finalize")
            report["never_destroyed"] = len(tracker.mutexes)
    report["violations"] = sorted(tracker.violations)
    report["calls"] = tracker.calls
    report["null_destroys"] = tracker.null_destroys
    print("REPORT:" + json.dumps(report), flush=True)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOAD)
