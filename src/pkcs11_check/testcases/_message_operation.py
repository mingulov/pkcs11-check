"""Start and end an operation of the message API, and notice one that did not end.

The tests of one file share a session. If ``C_MessageEncryptFinal`` answers ``CKR_OK`` and the
operation stays active, every later start is refused with ``CKR_OPERATION_ACTIVE``. That is a
fault of its own, and the refusal says nothing about the later request. An operation of another
kind that was started since then may be the active one as well: then nothing is said about it.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import record_as
from pkcs11_check.raw import key_login
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.operations import last_start
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.recipes import _cancel_operation, request_session_reopen
from pkcs11_check.raw.types_std import (
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKF_MULTI_MESSAGE,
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


def messages_in_parts_work(
    rs: Any, packed: PackedMechanism, key: int, kind: str, *parameter: Any
) -> bool:
    """Whether CKF_MULTI_MESSAGE promises messages in parts, or C_*MessageBegin works without it.

    ``kind`` is Encrypt, Decrypt, Sign or Verify. ``parameter`` is the pointer and the length for
    the message, if it needs them. The operation is ended again. A module that only forgot the
    flag gets the same tests so, and `test_message_flags` says that the flag is missing.
    """
    if rs.has_mechanism_flag(int(packed.ck.mechanism), int(CKF_MULTI_MESSAGE)):
        return True
    begin = getattr(rs.raw, f"C_{kind}MessageBegin", None)
    if begin is None or start_message(rs.raw, rs.sh, f"C_Message{kind}Init", packed, key) != CKR_OK:
        return False
    try:
        data = (None, 0) if kind in ("Encrypt", "Decrypt") else ()
        return bool(begin(rs.sh, *(parameter or (None, 0)), *data) == CKR_OK)
    finally:
        # The message is not complete, so Final may refuse: that ends the operation as well.
        end_message(rs.raw, rs.sh, f"C_Message{kind}Final")


def require_messages_in_parts(
    rs: Any, packed: PackedMechanism, key: int, kind: str, *parameter: Any
) -> None:
    """Skip if the module neither promises messages in parts nor takes one."""
    if not messages_in_parts_work(rs, packed, key, kind, *parameter):
        name = ckm_name(int(packed.ck.mechanism))
        pytest.skip(
            f"{name} does not advertise CKF_MULTI_MESSAGE, and C_{kind}MessageBegin refuses it"
        )
