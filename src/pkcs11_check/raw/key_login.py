"""The login that each use of a key with CKA_ALWAYS_AUTHENTICATE needs.

The attribute is false unless the client asks for something else (PKCS#11 v3.2 section 4.9), but
a token may set it by itself on every private key. Then it refuses the use of the key with
CKR_USER_NOT_LOGGED_IN although the user is logged in. Only after such an answer the attribute is
read, so that it costs no other token a call. From then on the key gets its login,
C_Login(CKU_CONTEXT_SPECIFIC) after each C_*Init.

A key that a test asked for with the attribute is left alone: that test is about the refusal.

The PIN of that login is the one with which the user has just logged in. It is forgotten when a
call may have changed it, and for good when the token refuses it here: a further try may lock it.
"""

from __future__ import annotations

import ctypes
import functools
from collections.abc import Callable
from typing import Any

from . import known_state
from .rv import NO_REASON_RVS, CkrAssertionError, is_undefined_ckr, last_call, refusal_name
from .types_std import (
    CK_ATTRIBUTE,
    CK_BBOOL,
    CK_UTF8CHAR,
    CKA_ALWAYS_AUTHENTICATE,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_USER_NOT_LOGGED_IN,
    CKU_CONTEXT_SPECIFIC,
    CKU_USER,
)

#: The PIN of the user by slot, in a buffer of C, which shows nothing when it is printed.
_pins: dict[int, ctypes.Array[Any]] = {}
#: The slots whose token refused such a login, with its answer.
_refused: dict[int, int] = {}
#: The slots with a note about their keys.
_noted: set[int] = set()

NOTE = (
    "the token sets CKA_ALWAYS_AUTHENTICATE on private keys that were not asked for with it, "
    "against the default: the tests log in for each use of them"
)


def _slot(session: int) -> int | None:
    return known_state.sessions.get(session, (None, False))[0]


def user_logged_in(session: int, pin: bytes) -> None:
    """The token took ``pin`` as the one of the user."""
    slot = _slot(session)
    if slot is not None and pin and slot not in _refused:
        _pins[slot] = (CK_UTF8CHAR * len(pin))(*pin)


def pin_changed() -> None:
    """A call may have changed the PIN of a token: do not send the old one."""
    _pins.clear()


def forget_everything() -> None:
    """Test hook: behave like a new process."""
    for each in (_pins, _refused, _noted):
        each.clear()


def wanted(raw: Any, session: int, key: int, rv: int, *, by_default: bool = False) -> bool:
    """Whether ``rv``, the answer to a use of ``key``, means that the key wants a login.

    Then the operation has ended. Start it again and call `log_in` after its C_*Init.
    ``by_default`` says that the caller made the key without a recipe, and without a word about
    the attribute.
    """
    if rv != CKR_USER_NOT_LOGGED_IN:
        return False
    slot = _slot(session)
    if (
        slot is None
        or slot not in _pins
        or known_state.logins.get(slot) != CKU_USER
        or not (by_default or known_state.made_with_default_login(key))
        or not _reads_true(raw, session, key)
    ):
        return False
    known_state.wants_login.add(key)
    if slot not in _noted:
        _noted.add(slot)
        _note()
    return True


def _reads_true(raw: Any, session: int, key: int) -> bool:
    value = CK_BBOOL(0)
    asked = CK_ATTRIBUTE(
        CKA_ALWAYS_AUTHENTICATE, ctypes.cast(ctypes.byref(value), ctypes.c_void_p), 1
    )
    with last_call.kept():
        rv = raw.C_GetAttributeValue(session, key, ctypes.byref(asked), 1)
    return bool(rv == CKR_OK and asked.ulValueLen == 1 and value.value)


def _note() -> None:
    from pkcs11_check.compliance import ComplianceLevel, note

    note(NOTE, ComplianceLevel.STANDARD, reference="PKCS#11 v3.2 section 4.9")


def log_in(raw: Any, session: int, key: int, send: Callable[..., int] | None = None) -> None:
    """Log in for the operation with ``key`` that was just started, if `wanted` said so.

    If the token refuses the login, the operation gets its answer: it refuses that too.
    CKR_OPERATION_NOT_INITIALIZED is not about the PIN: the token sees no operation, as it may
    happen with those of the message API only. An error of the module itself, or a code that is
    not defined, goes on record at once: the operation may succeed all the same.
    """
    slot = _slot(session)
    pin = None if slot is None or key not in known_state.wants_login else _pins.get(slot)
    if slot is None or pin is None:
        return
    args = (int(CKU_CONTEXT_SPECIFIC), pin, len(pin))
    rv = raw.C_Login(session, *args) if send is None else send(*args)
    if rv not in (CKR_OK, CKR_OPERATION_NOT_INITIALIZED):
        _pins.pop(slot, None)
        _refused[slot] = int(rv)
        if _is_a_fault(rv):
            _record("not_operational", rv, "for the use of a key")


def _is_a_fault(rv: int) -> bool:
    return rv in NO_REASON_RVS or is_undefined_ckr(rv)


def _record(reason: str, rv: int, what: str) -> None:
    from pkcs11_check.classification import record_as

    record_as(
        reason,
        kind="lifecycle",
        label="C_Login(CKU_CONTEXT_SPECIFIC)",
        operation="C_Login",
        inherit_mechanism=False,
        actual=int(rv),
        summary=f"C_Login(CKU_CONTEXT_SPECIFIC) returned {refusal_name(rv)} {what}",
    )


def _tell_the_login(refused: CkrAssertionError, session: int) -> None:
    slot = _slot(session)
    if refused.rv == CKR_USER_NOT_LOGGED_IN and slot in _refused:
        answer = refusal_name(_refused[slot])
        refused.add_note(f"C_Login(CKU_CONTEXT_SPECIFIC) for such a key returned {answer}")


def with_login[**P, T](use: Callable[P, T]) -> Callable[P, T]:
    """For a recipe ``use(raw, session, key, ...)`` that calls `log_in` after its C_*Init.

    If the token refuses the operation because the key wants a login, it runs again. If it
    refused that login too, the error of the operation says so: its own code does not. An
    operation that works after a refused login is on record: one of the two answers is wrong.
    """

    def compared(session: int, *args: P.args, **kwargs: P.kwargs) -> T:
        slot = _slot(session)
        before = slot in _refused
        result = use(*args, **kwargs)
        if slot is not None and slot in _refused and not before:
            if not _is_a_fault(_refused[slot]):
                what = "for a key that wants this login, but then the operation succeeded"
                _record("self_contradiction", _refused[slot], what)
        return result

    @functools.wraps(use)
    def again(*args: P.args, **kwargs: P.kwargs) -> T:
        given: dict[str, Any] = dict(zip(("raw", "session", "key"), args, strict=False))
        given |= kwargs
        try:
            return compared(given["session"], *args, **kwargs)
        except CkrAssertionError as exc:
            if not wanted(given["raw"], given["session"], given["key"], exc.rv):
                _tell_the_login(exc, given["session"])
                raise
        try:
            return compared(given["session"], *args, **kwargs)
        except CkrAssertionError as exc:
            _tell_the_login(exc, given["session"])
            raise

    return again
