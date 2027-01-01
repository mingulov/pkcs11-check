"""Explicit raw PKCS#11 bootstrap helpers."""

from __future__ import annotations

import ctypes
import os
import sys
from collections import Counter
from collections.abc import Sequence
from ctypes import byref

from pkcs11_check.core.crash_codes import ctypes_access_violation_code

from . import key_login, known_state, write_protection
from .api import _PTR_SIZE, RawPKCS11, function_list_header_size
from .metadata_std import FUNCTION_INDICES
from .rv import CkrAssertionError, expect_rv
from .types_std import (
    CK_INVALID_HANDLE,
    CK_NOTIFY,
    CK_SESSION_HANDLE,
    CK_SLOT_ID,
    CK_TOKEN_INFO,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CK_UTF8CHAR,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_OK,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKU_USER,
)

#: Set for a token selected by URI, and for each one of `ci`; see core/target_binding.py.
TARGET_BINDING_ENV = "PKCS11_CHECK_TARGET_BINDING"


def _confirm_bound_target(
    raw: RawPKCS11, positions: Sequence[int | None], token_present: bool
) -> None:
    """Re-confirm a bound token before its position in the list is used."""
    binding = os.environ.get(TARGET_BINDING_ENV) if token_present else None
    if binding is not None:
        from pkcs11_check.core.target_binding import check_bound_target

        check_bound_target(raw, positions, binding)


class UnconfirmedSlotListError(ValueError):
    """The module did not establish all positions of its ordered slot list."""

    def __init__(self, message: str, entries: tuple[int | None, ...] = ()) -> None:
        super().__init__(message)
        self.entries = entries


class TargetNotConfirmedError(BaseException):
    """The selected token can no longer be proven to be at its position.

    Deliberately not an Exception: many checks read a failure to reach the token as a
    capability gap and then skip or expect a failure. None of them may do that to a
    target that is not confirmed. ``rv`` is set when the module reported an error.
    """

    def __init__(self, message: str, rv: int | None = None) -> None:
        super().__init__(message)
        self.rv = rv


_target_error_type: type[TargetNotConfirmedError] = TargetNotConfirmedError


def set_target_error_type(error_type: type[TargetNotConfirmedError]) -> None:
    """Choose the subclass raised in this process.

    The pytest plugin supplies one that pytest treats as a test outcome: pytest does not
    cache any other BaseException raised by a fixture, and then fails later tests with an
    internal assertion. This layer stays independent of pytest.
    """
    global _target_error_type
    _target_error_type = error_type


def target_not_confirmed(message: str, rv: int | None = None) -> TargetNotConfirmedError:
    """Build the refusal to raise for a target that cannot be confirmed."""
    return _target_error_type(message, rv)


class UnconfirmedSessionHandleError(RuntimeError):
    """An open returned CKR_OK without a usable session handle."""


def get_slot_ids(raw: RawPKCS11, token_present: bool = True, label: str | None = None) -> list[int]:
    """Read an ordered slot inventory; never substitute an unwritten array entry."""
    # Slot IDs span the entire unsigned domain *including zero*. No magic ID
    # means "missing". Compare two ordered replies with different initial bytes.
    present = int(token_present)
    count = CK_ULONG(CK_UNAVAILABLE_INFORMATION)
    expect_rv(
        raw.C_GetSlotList(present, None, byref(count)),
        CKR_OK,
        context="C_GetSlotList count",
        operation="C_GetSlotList",
    )
    capacity = count.value
    if capacity > 100_000:
        raise UnconfirmedSlotListError("slot count unconfirmed or exceeds the bounded inventory")
    if capacity == 0:
        _confirm_bound_target(raw, [], token_present)
        return []
    reads: list[list[int]] = []
    mask = int(CK_UNAVAILABLE_INFORMATION)
    for attempt in range(2):
        slots = (CK_SLOT_ID * capacity)()
        ctypes.memset(byref(slots), 0xA5, ctypes.sizeof(slots))
        if attempt:
            # Every byte in each confirm buffer differs from that position's
            # first candidate. Equality now proves a whole second write even
            # if the first value happened to include initialization bytes.
            for i, candidate in enumerate(reads[0]):
                slots[i] = mask ^ candidate
        count = CK_ULONG(capacity)
        expect_rv(
            raw.C_GetSlotList(present, slots, byref(count)),
            CKR_OK,
            context="C_GetSlotList fill",
            operation="C_GetSlotList",
        )
        if count.value > capacity:
            raise UnconfirmedSlotListError("slot count grew beyond the supplied capacity; reselect")
        reads.append(list(slots[: count.value]))
    first, second = reads
    a, b = Counter(first), Counter(second)
    entries = tuple(
        x if i < len(second) and second[i] == x and a[x] == b[x] == 1 else None
        for i, x in enumerate(first)
    ) + (None,) * (capacity - len(first))
    if len(first) != capacity or len(second) != capacity or None in entries:
        _confirm_bound_target(raw, entries, token_present)
        raise UnconfirmedSlotListError(
            "slot inventory changed or contains unconfirmed entries; reselect the token",
            entries,
        )
    found_slots = first
    _confirm_bound_target(raw, found_slots, token_present)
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
        raise IndexError(
            f"slot {idx} not found: this is an index, and the module has {len(slots)} slot(s) "
            "with a token (0 is the first, `pkcs11-check info` lists them)"
        )
    selected = slots[idx]
    if selected is None:
        raise UnconfirmedSlotListError(f"slot index {idx} was not confirmed; reselect the token")
    if isinstance(selected, int):
        known_state.tested_slot = selected
    return selected


def slot_positions(raw: RawPKCS11, token_present: bool = True) -> Sequence[int | None]:
    """Preserve ordinal positions, including holes; do not shift later healthy slots."""
    try:
        return get_slot_ids(raw, token_present=token_present)
    except UnconfirmedSlotListError as exc:
        if not exc.entries:
            raise
        return exc.entries


# No byte pattern that a module is likely to return: every value but zero is a valid handle,
# also one with all high bits set (a sign-extended 32-bit handle).
_UNWRITTEN_HANDLE = CK_SESSION_HANDLE(0x9E3779B97F4A7C15).value


def session_handle_output() -> CK_SESSION_HANDLE:
    # CK_INVALID_HANDLE catches only a completely unwritten zero output. A
    # nonzero prefill also makes a short write observable. Do not retry opens.
    return CK_SESSION_HANDLE(_UNWRITTEN_HANDLE)


def confirmed_session_handle(value: int) -> int:
    """Refuse a handle that ``C_OpenSession`` did not write, or wrote only in part.

    A write of 32 bits into a handle of 64 leaves the second half of the output untouched.
    In a handle of 32 bits three bytes are compared: two would refuse one of 65536 random
    handles of a correct module.
    """
    size = ctypes.sizeof(CK_SESSION_HANDLE)
    kept = slice(4 if size == 8 else 1, None)
    unwritten = _UNWRITTEN_HANDLE.to_bytes(size, sys.byteorder)[kept]
    if value == CK_INVALID_HANDLE or value.to_bytes(size, sys.byteorder)[kept] == unwritten:
        # No state-changing confirmation, login or close on an ambiguous handle.
        raise UnconfirmedSessionHandleError(
            "C_OpenSession returned CKR_OK without a confirmed handle"
        )
    return value


def open_session(raw: RawPKCS11, slot_id: int, flags: int, *, exact: bool = False) -> int:
    """Open a session.

    On a write-protected token a read/write session becomes a read-only one: the only kind
    that it has, and enough for everything but changes of the token. It is asked once per
    process, see `write_protection`. ``exact`` is for a test of the read/write session itself.
    Every other refusal is raised.
    """
    if flags & CKF_RW_SESSION and not exact and write_protection.is_known(slot_id):
        write_protection.watch(raw)
        flags &= ~CKF_RW_SESSION
    session = session_handle_output()
    rv = raw.C_OpenSession(
        slot_id,
        flags,
        None,
        CK_NOTIFY(),
        byref(session),
    )
    try:
        expect_rv(rv, CKR_OK)
    except CkrAssertionError:
        if rv != CKR_TOKEN_WRITE_PROTECTED or not flags & CKF_RW_SESSION:
            raise
        write_protection.found(raw, slot_id)
        if exact:
            raise
    else:
        return confirmed_session_handle(session.value)
    return open_session(raw, slot_id, flags & ~CKF_RW_SESSION)


def usual_flags(slot_id: int) -> int:
    """The flags with which `open_session` opens the session of a test.

    For a test that has to call ``C_OpenSession`` itself, but not because of these flags.
    """
    if write_protection.is_known(slot_id):
        return int(CKF_SERIAL_SESSION)
    return int(CKF_SERIAL_SESSION | CKF_RW_SESSION)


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
    rv = raw.C_Login(session, user_type, pin_buffer, len(pin_bytes))
    expect_rv(rv, CKR_OK, CKR_USER_ALREADY_LOGGED_IN)
    if rv == CKR_OK and user_type == CKU_USER:
        key_login.user_logged_in(session, pin_bytes)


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
    "usual_flags",
]
