"""Explicit raw PKCS#11 bootstrap helpers."""

from __future__ import annotations

import ctypes
from collections.abc import Sequence
from ctypes import byref

from pkcs11_check.core.crash_codes import ctypes_access_violation_code

from .api import _PTR_SIZE, RawPKCS11, function_list_header_size
from .metadata_std import FUNCTION_INDICES
from .rv import expect_rv
from .types_std import (
    CK_NOTIFY,
    CK_SESSION_HANDLE,
    CK_SLOT_ID,
    CK_TOKEN_INFO,
    CK_ULONG,
    CK_UTF8CHAR,
    CKR_OK,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
)


def get_slot_ids(raw: RawPKCS11, token_present: bool = True, label: str | None = None) -> list[int]:
    count = CK_ULONG()
    present = 1 if token_present else 0
    expect_rv(raw.C_GetSlotList(present, None, byref(count)), CKR_OK)
    if count.value == 0:
        return []
    slots = (CK_SLOT_ID * count.value)()
    expect_rv(raw.C_GetSlotList(present, slots, byref(count)), CKR_OK)

    found_slots = [slots[index] for index in range(count.value)]
    if label is None:
        return found_slots

    # Filter by label. M-13: decode via the shared token-field helper so
    # non-UTF-8 label bytes degrade the measurement instead of raising.
    # Local import: core/loader.py imports this module (cycle at top level).
    from pkcs11_check.core.loader import decode_token_field

    matching = []
    for slot_id in found_slots:
        info = CK_TOKEN_INFO()
        if raw.C_GetTokenInfo(slot_id, byref(info)) == CKR_OK:
            token_label = decode_token_field(bytes(info.label))
            if label in token_label:
                matching.append(slot_id)
    return matching


def null_function_list_entries(table_address: int, names: Sequence[str]) -> list[str]:
    """Return the *names* whose slot in the CK_FUNCTION_LIST at *table_address* is NULL.

    Reads the table directly (ABI-aware header offset), so it observes what the
    module's own ``C_GetFunctionList`` returned rather than what the loader kept.
    """
    null: list[str] = []
    for name in names:
        offset = function_list_header_size() + FUNCTION_INDICES[name] * _PTR_SIZE
        entry = ctypes.cast(table_address + offset, ctypes.POINTER(ctypes.c_void_p))
        if not entry.contents.value:
            null.append(name)
    return null


def resolve_slot_id[T](slots: Sequence[T], slot_index: int | None) -> T:
    """Resolve a slot *index* (``config.slot`` / ``--slot`` semantics) to one list entry.

    ``config.slot`` is an index into the present-token slot list, not a raw PKCS#11 slot ID
    (which can be a large dynamic value on SoftHSM2/kryoptic/tpm2/wolfPKCS11). The session
    fixtures, the probe harness, preflight, and ``P11Module.get_token`` MUST resolve it
    identically; keeping the logic here is the single source they all call, so a probe can
    never again pass the raw index to ``C_OpenSession`` and crash with
    ``CKR_SLOT_ID_INVALID`` -- and no consumer can silently test the wrong slot.

    Generic over the list element so slot-ID lists and slot-object lists share it.

    Raises ``ValueError`` on an empty slot list (no present-token slot) instead of an opaque
    ``IndexError``. A negative or out-of-range index raises ``IndexError``: silently falling
    back to the first slot (or wrapping to the last via Python negative indexing) would run
    the suite against a token the operator never asked for.
    """
    if not slots:
        raise ValueError("no present-token slot to resolve config.slot against")
    idx = slot_index if slot_index is not None else 0
    if not 0 <= idx < len(slots):
        raise IndexError(f"slot {idx} not found (token-present slots: {len(slots)})")
    return slots[idx]


def open_session(raw: RawPKCS11, slot_id: int, flags: int) -> int:
    session = CK_SESSION_HANDLE()
    expect_rv(
        raw.C_OpenSession(
            slot_id,
            flags,
            None,
            CK_NOTIFY(),
            byref(session),
        ),
        CKR_OK,
    )
    return session.value


def login_user(
    raw: RawPKCS11, session: int, user_type: int, pin: bytes | bytearray | memoryview
) -> None:
    if isinstance(pin, str):
        raise TypeError("pin must be bytes-like")
    try:
        pin_bytes = bytes(memoryview(pin))
    except TypeError as exc:
        raise TypeError("pin must be bytes-like") from exc
    pin_buffer = (CK_UTF8CHAR * len(pin_bytes))(*pin_bytes)
    expect_rv(
        raw.C_Login(
            session,
            user_type,
            pin_buffer,
            len(pin_bytes),
        ),
        CKR_OK,
        CKR_USER_ALREADY_LOGGED_IN,
    )


def close_session_quietly(raw: RawPKCS11, session: int) -> int | None:
    """Close a session best-effort; return the exact RV (None on raise)."""
    try:
        rv = raw.C_CloseSession(session)
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
        return None
    except (AttributeError, ctypes.ArgumentError):
        return None
    try:
        return int(rv) if rv is not None else None
    except (TypeError, ValueError):
        return None


def logout(raw: RawPKCS11, session: int) -> None:
    """C_Logout -- log out from a token session."""
    expect_rv(raw.C_Logout(session), CKR_OK, CKR_USER_NOT_LOGGED_IN)


def logout_quietly(raw: RawPKCS11, session: int) -> int | None:
    """C_Logout -- log out, ignoring errors (for use in finally blocks).

    Returns the exact RV (None on a swallowed raise), mirroring
    ``close_session_quietly`` (IN6a structured cleanup observations).
    """
    try:
        rv = raw.C_Logout(session)
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
        return None
    except (AttributeError, ctypes.ArgumentError):
        return None
    try:
        return int(rv) if rv is not None else None
    except (TypeError, ValueError):
        return None


def login_user_with_name(
    raw: RawPKCS11,
    session: int,
    user_type: int,
    pin: bytes | bytearray | memoryview,
    username: bytes = b"",
) -> None:
    """C_LoginUser (v3.0+) -- login with an explicit username."""
    if isinstance(pin, str):
        raise TypeError("pin must be bytes-like")
    try:
        pin_bytes = bytes(memoryview(pin))
    except TypeError as exc:
        raise TypeError("pin must be bytes-like") from exc
    pin_buffer = (CK_UTF8CHAR * len(pin_bytes))(*pin_bytes)
    user_buffer = (CK_UTF8CHAR * len(username))(*username) if username else None
    user_len = len(username) if username else 0
    fn = getattr(raw, "C_LoginUser", None)
    if fn is None:
        raise AttributeError("C_LoginUser not available in this module")
    expect_rv(
        fn(session, user_type, pin_buffer, len(pin_bytes), user_buffer, user_len),
        CKR_OK,
        CKR_USER_ALREADY_LOGGED_IN,
    )


__all__ = [
    "close_session_quietly",
    "get_slot_ids",
    "login_user",
    "login_user_with_name",
    "logout",
    "logout_quietly",
    "open_session",
    "resolve_slot_id",
]
