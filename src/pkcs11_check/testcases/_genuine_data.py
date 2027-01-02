"""One verdict for a module that calls genuine data invalid.

A ciphertext, wrapped key or signature that another implementation or the module itself made
with the right key is genuine. So is every ciphertext of the right length for ML-KEM, which
answers a changed one with another secret. A module may refuse it for its length, its
parameters or its key, and says so with codes of their own. A code that judges the content is
a wrong result: a client throws away good data, or takes it for an attack. This is the only
place with that rule.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator
from contextlib import contextmanager
from typing import Any

from pkcs11_check.classification import fail_as, record_as, record_wrong_step, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_undefined_ckr, refusal_name
from pkcs11_check.raw.types_std import (
    CKR_AEAD_DECRYPT_FAILED,
    CKR_DATA_INVALID,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_GENERAL_ERROR,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_WRAPPED_KEY_INVALID,
)
from pkcs11_check.testcases._error_tuples import lists_refusal
from pkcs11_check.testcases._mechanism_requirements import FLAG_OF_FUNCTION, flag_is_set

#: The functions that open or check data, and so can call it invalid.
_DECRYPT = frozenset(
    {"C_Decrypt", "C_DecryptUpdate", "C_DecryptFinal", "C_DecryptMessage", "C_DecryptMessageNext"}
    | {"C_DecryptDigestUpdate", "C_DecryptVerifyUpdate", "C_DecryptAtomic"}
)
_UNWRAP = frozenset({"C_UnwrapKey", "C_UnwrapKeyAuthenticated", "C_DecapsulateKey"})
GETS_A_SIGNATURE = frozenset(
    {"C_Verify", "C_VerifyFinal", "C_VerifyRecover", "C_VerifyMessage", "C_VerifyMessageNext"}
    # The start of this one already gets the signature.
    | {"C_VerifySignatureInit", "C_VerifySignatureUpdate"}
    | {"C_VerifySignature", "C_VerifySignatureFinal", "C_VerifyAtomic"}
)
#: A genuine signature has the length that the key and the parameters ask for. A module that
#: does not take the key, the hash or the length of the salt has codes about those.
_BAD_SIGNATURE = frozenset({CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE})
_BAD_CIPHERTEXT = frozenset({CKR_ENCRYPTED_DATA_INVALID, CKR_AEAD_DECRYPT_FAILED})
#: The same from a decryption. From C_UnwrapKey and its relatives these two may also mean that
#: the bytes inside are no key of the type in the template.
_OR_NO_SUCH_KEY = frozenset({CKR_WRAPPED_KEY_INVALID, CKR_DATA_INVALID})


#: Codes about the module or the device, and not about what was asked.
_OWN_FAULT = frozenset({CKR_DEVICE_ERROR, CKR_DEVICE_REMOVED, CKR_GENERAL_ERROR})


def _is_offered(rs: Any, function: str | None, mechanism: int | None) -> bool:
    """Whether the token has the flag for ``function``, or had already started with the mechanism.

    Then the refusal is no missing feature.
    """
    flag = FLAG_OF_FUNCTION.get(function or "")
    return mechanism is not None and (flag is None or flag_is_set(rs, mechanism, flag) is True)


def record_replaced(rs: Any, refused: CkrAssertionError, wanted: str, used: str) -> None:
    """A test goes on with ``used``, because the module refused to make ``wanted``.

    The refusal is a deviation if the token offers this step, and so is an error of the module
    itself or a code that is not defined. Otherwise a note says that the test is weaker.
    """
    function = refused.called or refused.operation
    text = f"{function or 'the module'} refused {wanted} with {ckr_name(refused.rv)}"
    if (
        refused.rv in _OWN_FAULT
        or is_undefined_ckr(refused.rv)
        or _is_offered(rs, function, refused.mechanism)
    ):
        record_wrong_step(
            "not_operational",
            label=wanted,
            operation=function,
            actual=refused.rv,
            summary=f"{text}; the test used {used} instead",
        )
        return
    note(f"{text}; the test used {used} instead", ComplianceLevel.STANDARD)


def calls_data_invalid(exc: BaseException, *, holds_valid_key: bool = False) -> bool:
    """Whether the module judged the content of the data that ``exc`` is about, as invalid.

    ``holds_valid_key`` says that the data of an unwrap is a valid key of the type in the
    template, with a length that this type allows. Without it CKR_WRAPPED_KEY_INVALID may be
    right. CKR_DATA_INVALID from a function that takes plaintext, such as C_Sign or C_Verify,
    does not count: there it can be a limit, such as raw RSA for a DigestInfo only.
    """
    if not isinstance(exc, CkrAssertionError):
        return False
    function = exc.called or exc.operation
    if function in GETS_A_SIGNATURE:
        return exc.rv in _BAD_SIGNATURE
    if function in _DECRYPT:
        return exc.rv in _BAD_CIPHERTEXT | _OR_NO_SUCH_KEY
    if function in _UNWRAP:
        return exc.rv in _BAD_CIPHERTEXT or (holds_valid_key and exc.rv in _OR_NO_SUCH_KEY)
    return function is None and exc.rv in _BAD_CIPHERTEXT


def may_be_refused(exc: BaseException) -> None:
    """Note that the module may refuse the request of ``exc``, or has to.

    Another request, a valid one, may have worked before with the same mechanism, kind of key
    and size. That shows nothing about this one, so no refusal of it is a contradiction. The
    verdict on a poor code then does not depend on the order of the tests. Call it before the
    record is made, and never for a request that has to work.
    """
    if isinstance(exc, CkrAssertionError):
        exc.wanted_ok = False


def xfail_poor_code(
    exc: BaseException, *, label: str, also: Collection[int] = (), **fields: Any
) -> None:
    """An expected failure if a request that has to be refused got CKR_GENERAL_ERROR.

    The refusal is right and only the code is poor. ``also`` names more codes that are poor for
    this request. Every other code goes on to the caller.
    """
    if isinstance(exc, CkrAssertionError) and lists_refusal(exc.rv, {CKR_GENERAL_ERROR, *also}):
        may_be_refused(exc)
        fields = {"operation": exc.called or exc.operation, **fields}
        summary = f"{label}: refused with {refusal_name(exc.rv)}, which does not say why"
        xfail_as("nonspec_reject", label=label, actual=exc.rv, summary=summary, **fields)


def verdict_text(exc: CkrAssertionError) -> str:
    function = exc.called or exc.operation or "the module"
    return f"{function} called valid data invalid with {ckr_name(exc.rv)}"


def record_called_invalid(exc: BaseException) -> bool:
    """Record the verdict for an ``exc`` that ended a test, if it is one about data.

    For the common rule for errors that no test judged. The caller of the module wanted
    CKR_OK, so the data was genuine. Without this the failure has no reason and no severity
    of its own.
    """
    if not isinstance(exc, CkrAssertionError) or not exc.wanted_ok:
        return False
    if exc.called is not None and exc.operation not in (None, exc.called):
        return False  # the code of one call, judged after another
    if not calls_data_invalid(exc):
        return False
    record = record_as("wrong_result", **_fields(exc, label=exc.called or exc.operation or "data"))
    setattr(exc, "_pkcs11_check_classification", record)
    return True


def _fields(exc: CkrAssertionError, *, label: str) -> dict[str, Any]:
    return {
        "kind": "crypto",
        "label": label,
        "operation": exc.called or exc.operation,
        "actual": exc.rv,
        "summary": f"{label}: {verdict_text(exc)}",
    }


def fail_if_called_invalid(
    exc: BaseException, *, label: str, holds_valid_key: bool = False, **fields: Any
) -> None:
    """Fail if the module judged the content of genuine data as invalid with ``exc``.

    Call it only where the data is genuine, before any verdict that excuses a refusal.
    ``fields`` go to the record, such as ``source`` and ``vector_id``.
    """
    if not calls_data_invalid(exc, holds_valid_key=holds_valid_key):
        return
    assert isinstance(exc, CkrAssertionError)
    fail_as("wrong_result", **{**_fields(exc, label=label), **fields})


@contextmanager
def valid_key_inside(label: str, **fields: Any) -> Iterator[None]:
    """`fail_if_called_invalid` for a block that opens a genuine and valid key.

    For a test that does not judge a refusal itself. Any other error goes on as it was.
    """
    try:
        yield
    except CkrAssertionError as exc:
        fail_if_called_invalid(exc, label=label, holds_valid_key=True, **fields)
        raise


def fail_if_code_calls_invalid(
    rv: int, function: str, *, label: str, holds_valid_key: bool = False, **fields: Any
) -> None:
    """`fail_if_called_invalid` for the plain code that ``function`` returned."""
    exc = CkrAssertionError(f"{function} returned {ckr_name(rv)}", int(rv), function)
    fail_if_called_invalid(exc, label=label, holds_valid_key=holds_valid_key, **fields)


def require_verified(
    verified: object,
    *,
    mechanism: int,
    label: str | None = None,
    operation: str = "C_Verify",
    made_by: str = "C_Sign of this module",
    **fields: Any,
) -> None:
    """Fail if the module called a genuine signature or MAC invalid.

    ``verified`` is the answer of `verify_single` and the like. It is False only for the two
    codes about the signature, every other code is an error there. ``made_by`` tells the reader
    whose signature it was: of a module that refuses its own, either function may be wrong.
    """
    if verified:
        return
    name = ckm_name(int(mechanism))
    label = label or name
    judged: dict[str, Any] = {
        "kind": "crypto",
        "label": label,
        "operation": operation,
        "mechanism": name,
        "expected": "CKR_OK",
        "actual": "CKR_SIGNATURE_INVALID or CKR_SIGNATURE_LEN_RANGE",
        "summary": f"{label}: {operation} called the signature from {made_by} invalid",
    }
    fail_as("wrong_result", **{**judged, **fields})
