"""Probe: general-purpose ``C_*`` error conditions driven through raw ctypes.

Pure pre-auth path -- no session, no login (Invariant I3): ``C_Initialize`` /
``C_Finalize`` / ``C_GetInterfaceList`` affect global library state and are reachable
without a token, so they run through ``probe_main_raw`` (loads the CDLL +
``C_GetFunctionList`` only) and this probe does ``C_Initialize`` itself, mirroring the
legacy ``ckr/test_ckr_general.py`` inline children.  The CK_FUNCTION_LIST members are
resolved through the shared caller (``_ckr_ctypes.make_caller``); ``C_GetInterfaceList``
(a v3.0 function absent from the 2.40 function list and from ``FUNC_INDICES``) is resolved
as a *direct* exported CDLL symbol via ``ctx.lib`` -- a module that does not export it
raises ``AttributeError`` and the probe emits ``CKR:NO_METHOD``.

Dispatch on ``extra["probe"]``:
  ``"double_initialize"``        -> ``C_Initialize`` twice, report the 2nd CK_RV
  ``"finalize_not_initialized"`` -> Init, Finalize, Finalize again, report the 2nd
  ``"get_interface_list"``       -> ``C_GetInterfaceList(NULL, &count)``

Output protocol, for ``assert_ckr_subprocess_ok`` and ``printed_rv``:
  ``CKR:0x{rv:08x}``                   -- the CK_RV of the call under test
  ``CKR:NO_METHOD``                    -- module does not export C_GetInterfaceList
  ``OK``                               -- the call under test was made
  ``SETUP_REFUSED:{function}:0x{rv}``  -- a call before it was refused; nothing follows

Required ``extra`` keys:
  ``"probe"`` -- ``"double_initialize"`` / ``"finalize_not_initialized"`` /
                 ``"get_interface_list"``

Launch with ``coverage="raw"`` (the raw CDLL path has no RawPKCS11 wrapper; I6).
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from typing import Any

from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_OK,
)
from pkcs11_check.testcases._probes._ckr_ctypes import make_caller
from pkcs11_check.testcases._probes.raw_session import RawCtypesContext, probe_main_raw


def _prepare(call_func: Callable[..., int], name: str, *also: int) -> bool:
    """Call ``name``, which has to work before the call under test; report a refusal."""
    rv = call_func(name, ctypes.c_void_p(None))
    if rv == CKR_OK or rv in also:
        return True
    print(f"SETUP_REFUSED:{name}:0x{rv:08x}")
    return False


def _double_initialize(call_func: Callable[..., int]) -> None:
    """C_Initialize twice; report the second CK_RV (Sec.5.4.1)."""
    if not _prepare(call_func, "C_Initialize", CKR_CRYPTOKI_ALREADY_INITIALIZED):
        return
    rv2 = call_func("C_Initialize", ctypes.c_void_p(None))
    print(f"CKR:0x{rv2:08x}")
    print("OK")
    call_func("C_Finalize", ctypes.c_void_p(None))


def _finalize_not_initialized(call_func: Callable[..., int]) -> None:
    """Init, Finalize, then Finalize again; report the second Finalize CK_RV."""
    if not _prepare(call_func, "C_Initialize", CKR_CRYPTOKI_ALREADY_INITIALIZED):
        return
    if not _prepare(call_func, "C_Finalize"):
        return
    rv = call_func("C_Finalize", ctypes.c_void_p(None))
    print(f"CKR:0x{rv:08x}")
    print("OK")


def _get_interface_list(ctx: RawCtypesContext, call_func: Callable[..., int]) -> None:
    """C_GetInterfaceList(NULL, &count) via the direct exported symbol.

    ``C_GetInterfaceList`` is a v3.0 function that is not present in the 2.40
    CK_FUNCTION_LIST resolved by ``make_caller``; it is resolved here as a direct
    exported CDLL symbol.  A v2.40 module that does not export it raises
    ``AttributeError`` -> ``CKR:NO_METHOD`` (mirrors the legacy RawPKCS11 path, which
    raised ``AttributeError`` when the function was absent from the negotiated list).
    """
    call_func("C_Initialize", ctypes.c_void_p(None))
    try:
        try:
            c_get_interface_list = ctx.lib.C_GetInterfaceList
        except AttributeError:
            print("CKR:NO_METHOD")  # v2.40 module, C_GetInterfaceList not available
            print("OK")
            return
        c_get_interface_list.restype = ctypes.c_ulong  # CK_RV
        c_get_interface_list.argtypes = [ctypes.c_void_p, ctypes.POINTER(CK_ULONG)]
        count = CK_ULONG(0)
        rv = c_get_interface_list(None, ctypes.byref(count))
        print(f"CKR:0x{rv:08x}")
        print("OK")
    finally:
        call_func("C_Finalize", ctypes.c_void_p(None))


def _run(ctx: RawCtypesContext, extra: dict[str, Any]) -> None:
    call_func, _get_func = make_caller(ctx.func_list, ctx.module_path)

    probe = extra["probe"]
    if probe == "double_initialize":
        _double_initialize(call_func)
    elif probe == "finalize_not_initialized":
        _finalize_not_initialized(call_func)
    elif probe == "get_interface_list":
        _get_interface_list(ctx, call_func)
    else:
        raise ValueError(f"unknown probe {probe!r}")


if __name__ == "__main__":
    probe_main_raw(_run)
