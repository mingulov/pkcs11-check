"""Start and end an operation of C_VerifySignatureInit, and notice one that did not end.

C_VerifySignature and C_VerifySignatureFinal always end the operation. If one does not, every
later start in the session is refused with CKR_OPERATION_ACTIVE. That is a fault of its own,
and the refusal says nothing about the later request. See `_message_operation` for the same
with the message functions.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.classification import record_as
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.recipes import _cancel_operation, request_session_reopen, to_ubyte_buf
from pkcs11_check.raw.types_std import CKF_VERIFY, CKR_OK, CKR_OPERATION_ACTIVE

START = "C_VerifySignatureInit"

#: By session, the function that ended its last operation of this kind.
_ended: dict[int, str] = {}


def start(raw: Any, session: int, mechanism: PackedMechanism, key: int, signature: bytes) -> int:
    """Call C_VerifySignatureInit and return its CK_RV.

    An operation that is still active although it was ended is recorded as a failure. It is
    abandoned and the start is sent again, so the test keeps its own question. If that does not
    help, the next test gets a new session.
    """

    def send() -> int:
        given = to_ubyte_buf(signature)
        return int(
            raw.C_VerifySignatureInit(session, mechanism.byref(), key, given, len(signature))
        )

    rv = send()
    if rv == CKR_OPERATION_ACTIVE:
        last = _ended.pop(session, None)
        if last is not None:
            record_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{last} did not end the operation",
                operation=last,
                inherit_mechanism=False,
                expected=CKR_OK,
                actual=rv,
                summary=f"{last} gave its verdict, which always ends the operation, but the next "
                f"{START} of the session answered CKR_OPERATION_ACTIVE",
            )
        abandon(raw, session)
        rv = send()
        if rv == CKR_OPERATION_ACTIVE:
            request_session_reopen()
    if rv == CKR_OK:
        _ended.pop(session, None)
    return rv


def verify(raw: Any, session: int, data: bytes) -> int:
    """Call C_VerifySignature and return its CK_RV."""
    rv = int(raw.C_VerifySignature(session, to_ubyte_buf(data), len(data)))
    _ended[session] = "C_VerifySignature"
    return rv


def finish(raw: Any, session: int) -> int:
    """Call C_VerifySignatureFinal and return its CK_RV."""
    rv = int(raw.C_VerifySignatureFinal(session))
    _ended[session] = "C_VerifySignatureFinal"
    return rv


def abandon(raw: Any, session: int) -> None:
    """End an operation that a test leaves in the middle, or that a fault left active.

    A module may be unable to cancel, but a verdict always ends the operation. Which of the two
    functions gives it depends on the data so far, and the answers do not matter.
    """
    _cancel_operation(raw, session, int(CKF_VERIFY))
    raw.C_VerifySignature(session, to_ubyte_buf(bytes(1)), 1)
    if "C_VerifySignatureFinal" in raw.available_function_names():
        raw.C_VerifySignatureFinal(session)
