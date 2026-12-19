"""Probe: safety of application-supplied ``CK_C_INITIALIZE_ARGS`` mutex callbacks.

Raw pre-auth ctypes path (no session, no login; Invariant I3): the child loads the
module via ``ctypes.CDLL`` and calls ``C_Initialize`` with a ``CK_C_INITIALIZE_ARGS``
whose four mutex callbacks are Python functions.  ``C_*`` functions are resolved
directly off the loaded ``CDLL`` (``lib.C_Initialize`` / ``lib.C_Finalize`` /
``lib.C_GetInfo``), exactly as the legacy inline subprocess bodies did.
Entry points resolve through ``ctx.lib``, which falls back to
``CK_FUNCTION_LIST`` slots when a module exports only discovery symbols
(fw#115); inputs stay byte-identical either way.  Migrated from the
legacy ``test_mutex_callback_safety.py`` child scripts, except that a successful
CreateMutex now stores a mutex handle: the module must see a working CreateMutex, so
that only the failing LockMutex is measured.

Dispatch on ``extra["probe"]``:
  ``"create_returns_general_error"`` -- CreateMutex returns CKR_GENERAL_ERROR.
  ``"lock_returns_general_error"``   -- LockMutex returns CKR_GENERAL_ERROR, then C_GetInfo.
  ``"python_exception_in_create"``   -- CreateMutex raises a Python exception.

Output protocol:
  ``RV=0x{rv:08x}``        -- C_Initialize return value (create / python-exception probes).
  ``INIT_RV=0x{rv:08x}``   -- C_Initialize return value (lock probe).
  ``CALL_RV=0x{rv2:08x}``  -- C_GetInfo return value (lock probe, only when INIT_RV == CKR_OK).

  ``CALLED={function}:{n}`` -- how often the failing callback ran during that call
                              (create and lock probes, after the RV lines).

Exactly one RV result is emitted.  The lock probe emits exactly one INIT_RV, and emits
CALL_RV only after CKR_OK initialization.

Required ``extra`` keys:
  ``"probe"`` -- one of the three names above.

Launch with ``coverage="raw"`` (the raw CDLL path has no RawPKCS11 wrapper; I6).
"""

from __future__ import annotations

import ctypes
from ctypes import POINTER, byref, c_void_p, cast
from itertools import count
from typing import Any

from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.raw.types_std import (
    CK_C_INITIALIZE_ARGS,
    CK_CREATEMUTEX,
    CK_DESTROYMUTEX,
    CK_INFO,
    CK_LOCKMUTEX,
    CK_RV,
    CK_UNLOCKMUTEX,
    CKR_GENERAL_ERROR,
    CKR_OK,
)
from pkcs11_check.testcases._probes.raw_session import RawCtypesContext, probe_main_raw


def _create_returns_general_error(lib: ctypes.CDLL) -> None:
    calls = 0

    def _create_fail(pp: Any) -> int:
        nonlocal calls
        calls += 1
        return int(CKR_GENERAL_ERROR)

    def _stub(p: Any) -> int:
        return int(CKR_OK)

    create_fn = CK_CREATEMUTEX(_create_fail)
    destroy_fn = CK_DESTROYMUTEX(_stub)
    lock_fn = CK_LOCKMUTEX(_stub)
    unlock_fn = CK_UNLOCKMUTEX(_stub)

    args = CK_C_INITIALIZE_ARGS()
    args.CreateMutex = create_fn
    args.DestroyMutex = destroy_fn
    args.LockMutex = lock_fn
    args.UnlockMutex = unlock_fn

    c_init = lib.C_Initialize
    c_init.restype = CK_RV
    c_init.argtypes = [c_void_p]
    rv = c_init(cast(byref(args), c_void_p))
    print(f"RV=0x{rv:08x}", flush=True)
    print(f"CALLED=C_Initialize:{calls}", flush=True)

    # Cleanup best-effort.
    c_final = lib.C_Finalize
    c_final.restype = CK_RV
    c_final.argtypes = [c_void_p]
    c_final(None)


def _lock_returns_general_error(lib: ctypes.CDLL) -> None:
    calls = 0
    handles = count(1)

    def _create(pp: Any) -> int:
        # Allocate a unique sentinel for each mutex.
        # Module passes a void** -- we write a non-NULL value.
        cast(pp, POINTER(c_void_p))[0] = next(handles)
        return int(CKR_OK)

    def _destroy(p: Any) -> int:
        return int(CKR_OK)

    def _lock_fail(p: Any) -> int:
        nonlocal calls
        calls += 1
        return int(CKR_GENERAL_ERROR)

    def _unlock(p: Any) -> int:
        return int(CKR_OK)

    create_fn = CK_CREATEMUTEX(_create)
    destroy_fn = CK_DESTROYMUTEX(_destroy)
    lock_fn = CK_LOCKMUTEX(_lock_fail)
    unlock_fn = CK_UNLOCKMUTEX(_unlock)

    args = CK_C_INITIALIZE_ARGS()
    args.CreateMutex = create_fn
    args.DestroyMutex = destroy_fn
    args.LockMutex = lock_fn
    args.UnlockMutex = unlock_fn

    c_init = lib.C_Initialize
    c_init.restype = CK_RV
    c_init.argtypes = [c_void_p]
    rv = c_init(cast(byref(args), c_void_p))
    print(f"INIT_RV=0x{rv:08x}", flush=True)

    during_init = calls

    if rv == CKR_OK:
        # Try a trivial call that should internally lock.
        # C_GetInfo is the safest probe.
        info = CK_INFO()
        c_getinfo = lib.C_GetInfo
        c_getinfo.restype = CK_RV
        c_getinfo.argtypes = [c_void_p]
        rv2 = c_getinfo(cast(byref(info), c_void_p))
        print(f"CALL_RV=0x{rv2:08x}", flush=True)
        print(f"CALLED=C_Initialize:{during_init}", flush=True)
        print(f"CALLED=C_GetInfo:{calls - during_init}", flush=True)

        c_final = lib.C_Finalize
        c_final.restype = CK_RV
        c_final.argtypes = [c_void_p]
        c_final(None)


def _python_exception_in_create(lib: ctypes.CDLL) -> None:
    def _create_raise(pp: Any) -> int:
        raise RuntimeError("callback failure")

    def _stub(p: Any) -> int:
        return int(CKR_OK)

    create_fn = CK_CREATEMUTEX(_create_raise)
    destroy_fn = CK_DESTROYMUTEX(_stub)
    lock_fn = CK_LOCKMUTEX(_stub)
    unlock_fn = CK_UNLOCKMUTEX(_stub)

    args = CK_C_INITIALIZE_ARGS()
    args.CreateMutex = create_fn
    args.DestroyMutex = destroy_fn
    args.LockMutex = lock_fn
    args.UnlockMutex = unlock_fn

    c_init = lib.C_Initialize
    c_init.restype = CK_RV
    c_init.argtypes = [c_void_p]
    rv = c_init(cast(byref(args), c_void_p))
    print(f"RV=0x{rv:08x}", flush=True)

    try:
        c_final = lib.C_Finalize
        c_final.restype = CK_RV
        c_final.argtypes = [c_void_p]
        c_final(None)
    except OSError as exc:
        # A ctypes-translated Windows access violation is a provider crash finding,
        # not ordinary best-effort teardown noise.
        if ctypes_access_violation_code(exc) is not None:
            raise


_PROBES = {
    "create_returns_general_error": _create_returns_general_error,
    "lock_returns_general_error": _lock_returns_general_error,
    "python_exception_in_create": _python_exception_in_create,
}


def _run(ctx: RawCtypesContext, extra: dict[str, Any]) -> None:
    probe = extra["probe"]
    try:
        run_fn = _PROBES[probe]
    except KeyError:
        raise ValueError(f"unknown probe {probe!r}") from None
    run_fn(ctx.lib)


if __name__ == "__main__":
    probe_main_raw(_run)
