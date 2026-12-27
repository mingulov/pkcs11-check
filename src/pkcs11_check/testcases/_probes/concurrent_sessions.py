"""Child probe: several threads work in one module at the same time.

The child initializes with ``CKF_OS_LOCKING_OK``, so the module has promised to be safe for
this (PKCS#11 v3.2, C_Initialize). Each thread has its own session, because one session that
is shared by threads has no defined result. All objects are session objects. Where the token
gives no session to every thread, a read-only one serves, and one thread may use the session
of the main thread, which is idle then.

The same work is done by one thread first. What fails there says nothing about threads. The
child prints one line, ``RESULT:{...}``, with what happened; the test judges it. The workloads
that change sessions and objects while others work are in ``_changing_threads``.

The calls are made without the usual helpers: these end a stale operation and try again, and
that would hide a module that mixes up the operations of two sessions.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import threading
import time
from collections.abc import Callable
from ctypes import byref
from typing import Any

from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import (
    UnconfirmedSessionHandleError,
    get_slot_ids,
    login_user,
    open_session,
    resolve_slot_id,
    usual_flags,
)
from pkcs11_check.raw.pack import (
    PackedMechanism,
    attr_bytes,
    attr_ulong,
    mech_bytes,
    mech_simple,
    template,
)
from pkcs11_check.raw.recipes import (
    OutputLengthOverrunError,
    destroy_quietly,
    fitting,
    output_bytes,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.same_object import with_known_handles
from pkcs11_check.raw.types_std import (
    CK_C_INITIALIZE_ARGS,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_CLASS,
    CKA_LABEL,
    CKA_TOKEN,
    CKF_OS_LOCKING_OK,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_AES_CBC,
    CKM_SHA256,
    CKO_SECRET_KEY,
    CKR_CANT_LOCK,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_SESSION_COUNT,
    CKR_USER_NOT_LOGGED_IN,
    CKU_USER,
)
from pkcs11_check.testcases._probes import _changing_threads
from pkcs11_check.testcases._probes._changing_threads import RefusedError, call
from pkcs11_check.testcases._probes._emit import emit_harness_error
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main
from pkcs11_check.testcases._usable_sizes import gen_aes_key

#: A slow module does fewer rounds; it must not look like one that hangs.
_BUDGET_SECONDS = stretched(30.0)
_WITNESS = b"pkcs11-check-concurrency-witness"


def _two_parts(
    raw: RawPKCS11, session: int, name: str, mech: PackedMechanism, data: bytes, *key: int
) -> bytes:
    """``name`` is Digest or Encrypt. Two Update calls give other threads time to interfere."""
    call(raw, f"C_{name}Init", session, mech.byref(), *key)
    out = (ctypes.c_ubyte * (len(data) + 64))()
    result = b""
    middle = 16 * (len(data) // 32)
    for part in (data[:middle], data[middle:]):
        if name == "Digest":
            call(raw, "C_DigestUpdate", session, to_ubyte_buf(part), len(part))
            continue
        size = CK_ULONG(len(out))
        call(raw, "C_EncryptUpdate", session, to_ubyte_buf(part), len(part), out, byref(size))
        result += output_bytes("C_EncryptUpdate", out, size.value)
    size = CK_ULONG(len(out))
    call(raw, f"C_{name}Final", session, out, byref(size))
    return result + output_bytes(f"C_{name}Final", out, size.value)


def _new_key(raw: RawPKCS11, session: int, label: bytes = b"") -> int:
    attrs = {CKA_TOKEN: False, **({CKA_LABEL: label} if label else {})}
    try:
        return gen_aes_key(raw, session, 128, attrs=attrs)
    except CkrAssertionError as error:
        raise RefusedError("C_GenerateKey", int(error.rv)) from None


class Workload:
    """What one thread does again and again. ``unique`` values must never occur twice."""

    def __init__(self, raw: RawPKCS11, session: int, name: str, threads: int) -> None:
        self.raw, self.name = raw, name
        self.key = 0
        self.unique: list[str] = []
        self._lock = threading.Lock()
        self.data = [bytes([index + 1]) * (32 * (index + 1)) for index in range(threads)]
        self.expected: list[bytes] = []
        if name == "digest":
            self.expected = [hashlib.sha256(data).digest() for data in self.data]
        elif name in ("encrypt", "search"):
            self.key = _new_key(raw, session, _WITNESS if name == "search" else b"")
        if name == "encrypt":
            self.expected = [self._encrypt(session, data) for data in self.data]

    def _encrypt(self, session: int, data: bytes) -> bytes:
        mech = mech_bytes(CKM_AES_CBC, bytes(16))
        return _two_parts(self.raw, session, "Encrypt", mech, data, self.key)

    def round(self, session: int, index: int, kept: list[int]) -> bool:
        """Do the work once; False means a wrong result. ``kept`` objects live on."""
        if self.name == "digest":
            mech = mech_simple(CKM_SHA256)
            found = _two_parts(self.raw, session, "Digest", mech, self.data[index])
            return found == self.expected[index]
        if self.name == "encrypt":
            return self._encrypt(session, self.data[index]) == self.expected[index]
        if self.name == "random":
            buffer = (ctypes.c_ubyte * 32)()
            call(self.raw, "C_GenerateRandom", session, buffer, 32)
            with self._lock:
                self.unique.append(bytes(buffer).hex())
            return True
        # The search looks for one object while the threads make and remove others.
        key = _new_key(self.raw, session)
        if self.name == "keygen" and len(kept) < 8:
            kept.append(key)
            with self._lock:
                self.unique.append(hex(key))
        else:
            call(self.raw, "C_DestroyObject", session, key)
        return self.name == "keygen" or self._find(session) == [self.key]

    def _find(self, session: int) -> list[int]:
        wanted = template(attr_ulong(CKA_CLASS, CKO_SECRET_KEY), attr_bytes(CKA_LABEL, _WITNESS))
        call(self.raw, "C_FindObjectsInit", session, wanted.ptr, wanted.count)
        found, count = (CK_OBJECT_HANDLE * 4)(), CK_ULONG(0)
        call(self.raw, "C_FindObjects", session, found, 4, byref(count))
        call(self.raw, "C_FindObjectsFinal", session)
        # A module may return the object under a new handle.
        handles = found[: fitting("C_FindObjects", len(found), count.value, "handles")]
        return with_known_handles(self.raw, session, handles, (self.key,))


def run_threads(
    raw: RawPKCS11,
    slot: int,
    flags: int,
    main_session: int,
    work: Workload,
    threads: int,
    rounds: int,
    seconds: float,
) -> dict[str, Any]:
    """Start the threads together and collect what they saw."""
    sessions: list[int] = [main_session]
    wrong: list[int] = []
    refused: list[tuple[str, int]] = []
    internal: list[str] = []
    crashed: list[str] = []
    overruns: list[OutputLengthOverrunError] = []
    no_handle: list[int] = []
    borrowed: list[int] = []  # the thread that works in the main session
    refused_flags: list[int] = []
    lock = threading.Lock()
    # All sessions are open before the work starts, and all objects exist until it ends.
    start, end = threading.Barrier(threads), threading.Barrier(threads)

    def attempt(action: Callable[[], None]) -> None:
        try:
            action()
        except (RefusedError, CkrAssertionError) as error:
            # Only open_session() reports a refusal the second way.
            function = error.function if isinstance(error, RefusedError) else "C_OpenSession"
            with lock:
                refused.append((function, int(error.rv)))
        except UnconfirmedSessionHandleError:
            with lock:
                no_handle.append(1)
        except OSError as error:
            # On Windows ctypes turns a fault or a C++ exception of the module into this.
            code = ctypes_access_violation_code(error)
            with lock:
                crashed.append(str(error) if code is None else f"0x{code:08x}")
        except OutputLengthOverrunError as error:
            with lock:
                overruns.append(error)
        except Exception as error:
            with lock:
                internal.append(f"{type(error).__name__}: {error}")

    def thread(index: int) -> None:
        own: list[int] = []
        kept: list[int] = []

        def begin() -> None:
            asked = flags
            try:
                try:
                    own.append(open_session(raw, slot, asked))
                except CkrAssertionError as error:
                    if error.rv != CKR_SESSION_COUNT or not asked & CKF_RW_SESSION:
                        raise
                    # All objects are session objects: a read-only session will do.
                    with lock:
                        refused_flags.append(asked)
                    asked &= ~CKF_RW_SESSION
                    own.append(open_session(raw, slot, asked))
            except CkrAssertionError as error:
                if error.rv == CKR_SESSION_COUNT:
                    with lock:
                        refused_flags.append(asked)
                raise
            with lock:
                sessions.append(own[0])

        def rest() -> None:
            for count in range(rounds):
                if count and time.monotonic() > deadline:
                    break
                if not work.round(own[0], index, kept):
                    with lock:
                        wrong.append(index)

        def finish() -> None:
            for key in kept:
                call(raw, "C_DestroyObject", own[0], key)
            if index not in borrowed:
                call(raw, "C_CloseSession", own[0])

        attempt(begin)
        start.wait()
        if not own:
            # The main thread only waits now, so one thread may work in its session. That
            # is worth it only beside a thread that got a session of its own.
            with lock:
                if len(sessions) > 1 and refused_flags and not borrowed:
                    borrowed.append(index)
                    own.append(main_session)
        if own:
            attempt(rest)
        end.wait()
        if own:
            attempt(finish)

    deadline = time.monotonic() + seconds
    running = [threading.Thread(target=thread, args=(index,)) for index in range(threads)]
    for item in running:
        item.start()
    for item in running:
        item.join()
    if overruns:
        raise overruns[0]
    found: dict[str, Any] = {}
    if refused_flags:
        # The narrowest request that was refused, and the sessions that were open.
        found["session_refusal"] = [min(refused_flags), len(sessions)]
    return found | {
        "threads": len(sessions) - 1 + len(borrowed),
        "same_session_handles": len(sessions) - len(set(sessions)),
        "same_values": len(work.unique) - len(set(work.unique)),
        "no_handle": len(no_handle),
        "wrong": len(wrong),
        "refused": sorted(set(refused)),
        "internal": internal,
        "crashed": crashed,
    }


def _open_first(raw: RawPKCS11, slot: int, flags: int) -> int:
    try:
        return open_session(raw, slot, flags)
    except CkrAssertionError as error:
        raise RefusedError("C_OpenSession", error.rv) from None


def _try_further_session(raw: RawPKCS11, slot: int, flags: int) -> None:
    """One thread alone opens a second session, so a refusal is not taken for one of threads."""
    try:
        session = open_session(raw, slot, flags)
    except UnconfirmedSessionHandleError:
        return  # the threads find it as well, and it has a verdict of its own there
    except CkrAssertionError as error:
        if error.rv == CKR_SESSION_COUNT:
            return  # a limit, which the threads work with
        raise RefusedError("C_OpenSession", error.rv) from None
    call(raw, "C_CloseSession", session)


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    raw = ctx.raw
    name, threads, rounds = str(extra["workload"]), int(extra["threads"]), int(extra["rounds"])
    seconds = float(extra.get("seconds", _BUDGET_SECONDS))
    args = CK_C_INITIALIZE_ARGS()
    args.flags = int(CKF_OS_LOCKING_OK)
    rv = int(raw.C_Initialize(byref(args)))
    if rv == CKR_CANT_LOCK:
        _print({"cant_lock": True})
        return
    pin = os.environ.get("_P11CHECK_PIN")
    try:
        if rv != CKR_OK:
            raise RefusedError("C_Initialize", rv)
        slot = resolve_slot_id(get_slot_ids(raw), ctx.slot_id)
        session = _open_first(raw, slot, CKF_SERIAL_SESSION | CKF_RW_SESSION)
        flags = usual_flags(slot)  # of that session; all objects are session objects
        if pin:
            # Once, before the threads: a login counts for all sessions of the application.
            try:
                login_user(raw, session, CKU_USER, pin.encode())
            except CkrAssertionError as error:
                if error.rv == CKR_PIN_INCORRECT:
                    emit_harness_error(error, phase="C_Login with configured PIN")
                    raise SystemExit(1) from None
                raise
        if name == "long-call":
            _finish(raw, _changing_threads.measure_long_call(raw, slot, flags, session))
            return
        if name in _changing_threads.CASES:
            found = _changing_threads.run_case(
                name,
                raw,
                slot,
                flags,
                session,
                threads=threads,
                rounds=rounds,
                seconds=seconds,
                tag=str(extra.get("tag", "")),
            )
            _finish(raw, found)
            return
        work = Workload(raw, session, name, threads)
        for index in range(threads):
            kept: list[int] = []
            if not work.round(session, index, kept):
                _print({"alone": "wrong result"})
                return
            for key in kept:
                destroy_quietly(raw, session, key)
        work.unique.clear()
        _try_further_session(raw, slot, flags)
    except (RefusedError, CkrAssertionError) as error:
        if error.rv == CKR_USER_NOT_LOGGED_IN and not pin:
            _print({"no_pin": True})
            return
        function = error.function if isinstance(error, RefusedError) else error.called or ""
        _print({"alone": "refused", "rv": int(error.rv), "function": function})
        return
    _finish(raw, run_threads(raw, slot, flags, session, work, threads, rounds, seconds))


def _finish(raw: RawPKCS11, result: dict[str, Any]) -> None:
    # Printed first: a crash in C_Finalize must not lose it.
    _print(result)
    print(f"FINALIZE:{int(raw.C_Finalize(None))}", flush=True)


def _print(result: dict[str, Any]) -> None:
    print("RESULT:" + json.dumps(result), flush=True)


def main() -> None:
    probe_main(_run_case, level=Level.LOAD)


if __name__ == "__main__":
    main()
