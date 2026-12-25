"""Start and end an operation of the message API, and notice one that did not end.

The tests of one file share a session. If ``C_MessageEncryptFinal`` answers ``CKR_OK`` and the
operation stays active, every later start is refused with ``CKR_OPERATION_ACTIVE``. That is a
fault of its own, and the refusal says nothing about the later request. An operation of another
kind that was started since then may be the active one as well: then nothing is said about it.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.classification import record_as
from pkcs11_check.raw import key_login
from pkcs11_check.raw.operations import last_start
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.recipes import _cancel_operation, request_session_reopen
from pkcs11_check.raw.types_std import (
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
)

_FLAGS = {
    "C_MessageEncryptFinal": CKF_MESSAGE_ENCRYPT,
    "C_MessageDecryptFinal": CKF_MESSAGE_DECRYPT,
    "C_MessageSignFinal": CKF_MESSAGE_SIGN,
    "C_MessageVerifyFinal": CKF_MESSAGE_VERIFY,
}
_ANY_MESSAGE = CKF_MESSAGE_ENCRYPT | CKF_MESSAGE_DECRYPT | CKF_MESSAGE_SIGN | CKF_MESSAGE_VERIFY

#: By session, the function that ended its last message operation with CKR_OK.
_ended: dict[int, str] = {}


def start_message(
    raw: Any, session: int, function: str, mechanism: PackedMechanism, key: int
) -> int:
    """Call ``C_Message*Init`` and return its CK_RV.

    An operation that is still active although it was ended is recorded as a failure. It is
    cancelled and the start is sent again, so the test keeps its own question. If that does not
    help, the next test gets a new session.
    """
    init = getattr(raw, function)
    rv = int(init(session, mechanism.byref(), key))
    if rv == CKR_OPERATION_ACTIVE:
        final = _ended.pop(session, None)
        other = not (last_start(session) or "C_Message").startswith("C_Message")
        if final is not None and not other:
            record_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{final} did not end the operation",
                operation=final,
                inherit_mechanism=False,
                expected=CKR_OK,
                actual=rv,
                summary=f"{final} answered CKR_OK, but the next {function} of the session "
                "answered CKR_OPERATION_ACTIVE",
            )
        _cancel_operation(raw, session, int(_ANY_MESSAGE))
        rv = int(init(session, mechanism.byref(), key))
        if rv == CKR_OPERATION_ACTIVE:
            request_session_reopen()
    if rv == CKR_OK:
        _ended.pop(session, None)
        key_login.log_in(raw, session, key)
    return rv


def end_message(raw: Any, session: int, function: str) -> int:
    """Call ``C_Message*Final`` and return its CK_RV; cancel the operation if that fails."""
    final = getattr(raw, function, None)
    rv = int(CKR_FUNCTION_NOT_SUPPORTED) if final is None else int(final(session))
    if rv == CKR_OK:
        _ended[session] = function
    elif rv != CKR_OPERATION_NOT_INITIALIZED:
        _cancel_operation(raw, session, int(_FLAGS[function]))
    return rv
