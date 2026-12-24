"""Probe: C_SessionCancel with caller-chosen flags during a digest (fw#125).

It exercises the v3.0 ``C_SessionCancel`` function through a manually v3.0-negotiated
``RawPKCS11`` session.  A ``CKM_SHA256`` digest gets its first data, then comes
``C_SessionCancel`` with the ``cancel_flags`` extra, and then the probe looks at the effect:

- without CKF_DIGEST the digest must go on: ``C_DigestUpdate`` with more data and
  ``C_DigestFinal`` give the hash of all the data;
- with CKF_DIGEST the digest must be gone: ``C_DigestUpdate`` is refused, and a new digest
  gives the hash of the new data only.

A second ``C_DigestInit`` alone proves neither: a module may let it replace an active digest.
When the last digest goes wrong, the same calls without a cancel, on another session, show
whether the cancel has anything to do with it.

Runs through ``probe_main_raw`` (the raw ctypes CDLL path): ``probe_main_raw`` loads the
module and calls ``C_GetFunctionList`` (giving ``ctx.lib`` + ``ctx.func_list``).  The probe
then manually calls ``C_GetInterface`` with the exact transported version for explicit
``3.0``/``3.1``/``3.2`` selections and constructs ``RawPKCS11`` from the returned
``pFunctionList``.  With ``auto`` it preserves the legacy default request and fallback
behavior.  ``RawPKCS11.from_lib`` is not used because its auto path also tries an exact
3.2 interface first, which would change which ``C_SessionCancel`` pointer this legacy
probe exercises.  So the session-path ``probe_main`` is NOT used here.

The PIN travels ONLY via the ``_P11CHECK_PIN`` env var (Invariant I3): the probe opens a
session and, when the env var is set, logs in as ``CKU_USER`` -- exactly as the legacy
child did (which already read the PIN from the env, never embedding it in the script).

Output protocol, one marker a line; ``<rv>`` is ``OK`` or ``0x{rv:08x}``:
  ``SKIP:C_DigestInit=0x{rv:08x}``  -- module rejected the initial DigestInit (capability gap)
  ``BEFORE:<rv>``                   -- the first C_DigestUpdate failed; no cancel was tried
  ``CANCEL:NOT_AVAILABLE``          -- C_SessionCancel absent from the negotiated function list
  ``CANCEL:NOT_SUPPORTED``          -- C_SessionCancel returned CKR_FUNCTION_NOT_SUPPORTED
  ``CANCEL:<rv>``                   -- C_SessionCancel returned this code
  ``UPDATE:<rv>``                   -- C_DigestUpdate right after the cancel
  ``REDIGEST:<rv>``                 -- the new C_DigestInit (only with CKF_DIGEST)
  ``MORE:<rv>``                     -- C_DigestUpdate of the new digest (only with CKF_DIGEST)
  ``FINAL:<rv>``                    -- the end of the last digest
  ``RESULT:RIGHT`` / ``WRONG``      -- its value compared with hashlib
  ``CONTROL:RIGHT`` / ``WRONG``     -- the same digest without a cancel, after a failure

Required ``extra`` keys:
  ``"probe"``       -- must be ``"cancel_after_digest_init"``.
  ``"slot_index"``  -- positional index into the discovered slot list (legacy ``p11_config.slot``).

Launch with ``coverage="raw"`` and ``pin=pin_from_config(p11_config)``.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
from ctypes import POINTER, byref, c_ubyte, c_ulong, c_void_p, pointer
from typing import Any

from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import get_slot_ids, open_session
from pkcs11_check.raw.types_std import (
    CK_INTERFACE_PTR,
    CK_INTERFACE_PTR_PTR,
    CK_MECHANISM,
    CK_VERSION,
    CKF_DIGEST,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_SHA256,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_USER_ALREADY_LOGGED_IN,
    CKU_USER,
)
from pkcs11_check.testcases._probes.raw_session import RawCtypesContext, probe_main_raw


def _negotiate_v30(ctx: RawCtypesContext) -> RawPKCS11:
    """Build a RawPKCS11 with the requested v3 interface.

    This child intentionally retains the legacy manual construction (I5): the base v2.40
    function list from ``ctx.func_list`` plus the exact interface table returned by
    ``C_GetInterface``.  Unlike ``RawPKCS11.from_lib(interface="auto")``, an explicit
    selector is never upgraded to another table.  The ``auto`` path keeps the historical
    default-v3 request.
    """
    requested = ctx.interface
    if requested == "2.40":
        raise RuntimeError("v30_session requires a PKCS#11 v3 interface, got 2.40")
    if requested == "auto":
        requested_version: tuple[int, int] | None = None
    else:
        try:
            major, minor = (int(part) for part in requested.split("."))
        except (AttributeError, ValueError):
            raise ValueError(f"unknown PKCS#11 interface {requested!r}") from None
        if (major, minor) not in ((3, 0), (3, 1), (3, 2)):
            raise ValueError(f"v30_session requires a PKCS#11 v3 interface, got {requested!r}")
        requested_version = (major, minor)

    fl3_val = 0
    try:
        get_iface = ctx.lib.C_GetInterface
        get_iface.restype = c_ulong
        get_iface.argtypes = [c_void_p, POINTER(CK_VERSION), CK_INTERFACE_PTR_PTR, c_ulong]
    except AttributeError:
        if requested_version is not None:
            raise RuntimeError(
                f"requested PKCS#11 interface {requested!r} requires C_GetInterface"
            ) from None
        return RawPKCS11(ctx.func_list.value, funclist3_ptr=0, module_id=ctx.module_path)

    requested_version_obj: CK_VERSION | None = None
    if requested_version is not None:
        requested_version_obj = CK_VERSION()
        requested_version_obj.major, requested_version_obj.minor = requested_version
    iface_ptr = CK_INTERFACE_PTR()
    rv = get_iface(
        None,
        byref(requested_version_obj) if requested_version_obj is not None else None,
        byref(iface_ptr),
        0,
    )
    if rv != CKR_OK:
        if requested_version is None:
            return RawPKCS11(ctx.func_list.value, funclist3_ptr=0, module_id=ctx.module_path)
        raise RuntimeError(
            f"C_GetInterface for requested PKCS#11 interface {requested!r} "
            f"returned CK_RV 0x{int(rv):08x}"
        )
    if not bool(iface_ptr):
        if requested_version is None:
            return RawPKCS11(ctx.func_list.value, funclist3_ptr=0, module_id=ctx.module_path)
        raise RuntimeError(
            f"C_GetInterface for requested PKCS#11 interface {requested!r} returned NULL"
        )
    fl3_val = int(iface_ptr.contents.pFunctionList or 0)
    if not fl3_val:
        if requested_version is None:
            return RawPKCS11(ctx.func_list.value, funclist3_ptr=0, module_id=ctx.module_path)
        raise RuntimeError(
            f"C_GetInterface for requested PKCS#11 interface {requested!r} returned "
            "NULL pFunctionList"
        )

    if requested_version is not None:
        actual = ctypes.cast(fl3_val, POINTER(CK_VERSION)).contents
        actual_version = (int(actual.major), int(actual.minor))
        if actual_version != requested_version:
            raise RuntimeError(
                f"requested PKCS#11 interface {requested!r}, got "
                f"{actual_version[0]}.{actual_version[1]}"
            )
    return RawPKCS11(ctx.func_list.value, funclist3_ptr=fl3_val, module_id=ctx.module_path)


def _teardown(raw: RawPKCS11, session_handle: int) -> None:
    """Best-effort clean C_CloseSession + C_Finalize; provider faults propagate."""
    try:
        raw.C_CloseSession(session_handle)
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
    except (AttributeError, ctypes.ArgumentError):
        pass
    try:
        raw.C_Finalize(None)
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
    except (AttributeError, ctypes.ArgumentError):
        pass


_BEFORE = b"data before the cancel, "
_AFTER = b"data after it"


def _say(tag: str, rv: int) -> int:
    print(f"{tag}:OK" if rv == CKR_OK else f"{tag}:0x{rv:08x}")
    return rv


def _update(raw: RawPKCS11, sh: int, data: bytes) -> int:
    return int(raw.C_DigestUpdate(sh, (c_ubyte * len(data))(*data), len(data)))


def _final(raw: RawPKCS11, sh: int) -> tuple[int, bytes]:
    out, out_len = (c_ubyte * 64)(), c_ulong(64)
    rv = int(raw.C_DigestFinal(sh, out, byref(out_len)))
    return rv, bytes(out[: min(out_len.value, 64)])


def _open(raw: RawPKCS11, slot: int) -> int:
    session_handle = c_ulong(0)
    rv = raw.C_OpenSession(
        slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, None, CK_NOTIFY(), byref(session_handle)
    )
    assert rv == CKR_OK, f"C_OpenSession: 0x{rv:08x}"
    return session_handle.value


def _digest_is_right(raw: RawPKCS11, sh: int, parts: tuple[bytes, ...]) -> bool:
    """The control: the same digest in the same parts, on a session without a cancel."""
    mech = CK_MECHANISM(CKM_SHA256, None, 0)
    if raw.C_DigestInit(sh, pointer(mech)) != CKR_OK:
        return False
    if any(_update(raw, sh, part) != CKR_OK for part in parts):
        return False
    return _final(raw, sh) == (CKR_OK, hashlib.sha256(b"".join(parts)).digest())


def _cancel_after_digest_init(ctx: RawCtypesContext, extra: dict[str, Any]) -> None:
    """Cancel during a digest and look at the effect; prints the markers of the protocol."""
    slot_index = extra["slot_index"]
    cancel_flags = int(extra.get("cancel_flags", 0))
    raw = _negotiate_v30(ctx)

    rv = raw.C_Initialize(None)
    assert rv in (  # audit-ok: init idempotency
        CKR_OK,
        CKR_CRYPTOKI_ALREADY_INITIALIZED,
    ), f"C_Initialize: 0x{rv:08x}"

    slot_ids = get_slot_ids(raw)
    assert len(slot_ids) > slot_index, (
        f"slot index {slot_index} unavailable; found {len(slot_ids)} slots"
    )
<<<<<<< HEAD
    slot = slot_ids[slot_index]
    sh = _open(raw, slot)
=======
    sh = open_session(raw, slot_ids[slot_index], CKF_SERIAL_SESSION | CKF_RW_SESSION)
>>>>>>> fix/search-and-strength

    _pin = os.environ.get("_P11CHECK_PIN")
    if _pin:
        pin = _pin.encode()
        pin_buf = (c_ubyte * len(pin))(*pin)
        rv = raw.C_Login(sh, CKU_USER, pin_buf, len(pin))
        assert rv in (  # audit-ok: login idempotency
            CKR_OK,
            CKR_USER_ALREADY_LOGGED_IN,
        ), f"C_Login: 0x{rv:08x}"

    mech = CK_MECHANISM(CKM_SHA256, None, 0)
    rv = raw.C_DigestInit(sh, pointer(mech))
    if rv != CKR_OK:
        print(f"SKIP:C_DigestInit=0x{rv:08x}")
        _teardown(raw, sh)
        return

    rv = _update(raw, sh, _BEFORE)
    if rv != CKR_OK:
        _say("BEFORE", rv)
        _teardown(raw, sh)
        return

    # Attempt C_SessionCancel via RawPKCS11.
    try:
        rv_cancel = raw.C_SessionCancel(sh, cancel_flags)
    except AttributeError:
        print("CANCEL:NOT_AVAILABLE")
        _teardown(raw, sh)
        return

    if rv_cancel == CKR_FUNCTION_NOT_SUPPORTED:
        print("CANCEL:NOT_SUPPORTED")
        _teardown(raw, sh)
        return
    if _say("CANCEL", rv_cancel) != CKR_OK:
        _teardown(raw, sh)
        return

    # Right after the cancel, before anything else could end or replace the digest.
    updated = _say("UPDATE", _update(raw, sh, _AFTER))
    parts: tuple[bytes, ...] = (_BEFORE, _AFTER)
    going_on = updated == CKR_OK
    if cancel_flags & CKF_DIGEST:
        parts = (_AFTER,)
        if going_on:
            _teardown(raw, sh)  # the digest is still there: nothing more to learn
            return
        going_on = _say("REDIGEST", raw.C_DigestInit(sh, pointer(mech))) == CKR_OK
        if not going_on:
            _teardown(raw, sh)
            return
        going_on = _say("MORE", _update(raw, sh, _AFTER)) == CKR_OK
    right = False
    if going_on:
        rv, digest = _final(raw, sh)
        _say("FINAL", rv)
        right = rv == CKR_OK and digest == hashlib.sha256(b"".join(parts)).digest()
    print("RESULT:RIGHT" if right else "RESULT:WRONG")
    if not right:
        raw.C_CloseSession(sh)  # first: a token may have room for one session only
        sh = _open(raw, slot)
        print("CONTROL:RIGHT" if _digest_is_right(raw, sh, parts) else "CONTROL:WRONG")
    _teardown(raw, sh)


_PROBES = {
    "cancel_after_digest_init": _cancel_after_digest_init,
}


def _run(ctx: RawCtypesContext, extra: dict[str, Any]) -> None:
    probe = extra["probe"]
    try:
        handler = _PROBES[probe]
    except KeyError:
        raise ValueError(f"unknown probe {probe!r}") from None
    handler(ctx, extra)


if __name__ == "__main__":
    probe_main_raw(_run)
