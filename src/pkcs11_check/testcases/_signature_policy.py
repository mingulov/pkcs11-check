"""Shared result policy for signature-vector verification tests."""

from __future__ import annotations

from collections.abc import Collection, Iterator
from contextlib import contextmanager
from typing import Any, NoReturn

from pkcs11_check.classification import classify, fail_as, xfail_as
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_refusal, refusal_name
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_PUBLIC_KEY_INVALID,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._error_tuples import lists_refusal
from pkcs11_check.testcases._genuine_data import (
    GETS_A_SIGNATURE,
    fail_if_called_invalid,
    may_be_refused,
    xfail_poor_code,
)
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases.conftest import is_known_error, xfail_if_known_ckr

# CK_RVs that mean the module CANNOT run C_Verify for this (mechanism, key) at
# all -- the verify capability is absent, so this is an "advertised but not
# operational" deviation.  CANONICAL source; _local_verify.py re-exports this.
MODULE_VERIFY_UNUSABLE_RVS = (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
)

SIGNATURE_REJECT_RVS = (
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)

NON_CLEAN_SIGNATURE_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_INVALID,
    # Digest-length pinning (some modules accept exactly 32B for CKM_ECDSA): the
    # module rejected the request before evaluating the signature -- xfail
    # evidence, never a clean signature-reject pass (PKCS#11 v3.2, 6.3.12,
    # accepts any hash length and truncates it to the group order).
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    # Collateral of a stale verify operation the provider leaked after a prior
    # reject (spec violation; reported as a FAIL by test_operation_termination.py):
    # the poisoned C_*Init never evaluated this vector's signature. On the shared
    # session this is only a first attempt: _blocked_case.py reports the leak and
    # judges the vector again on a new session. It remains xfail evidence where
    # that second attempt is blocked too, never a clean reject.
    CKR_OPERATION_ACTIVE,
)


# An advertised mechanism whose positive operation (sign / encrypt / wrap /
# roundtrip) cleanly refuses at runtime -- the mechanism is listed but is not
# operational in this configuration. FIPS 140-3 is the canonical case: it
# deprecates SHA-1 for signature generation and restricts RSA PKCS#1 v1.5
# encryption/key-transport, so a FIPS-mode module may advertise CKM_ECDSA_SHA1 /
# CKM_RSA_PKCS yet return CKR_DEVICE_ERROR on the actual op. A clean refusal
# produces no output, so per the classification model it is an "advertised but
# not operational" deviation (xfail), never a crypto break. Wrong output (e.g.
# a produced signature/ciphertext that does not round-trip) is caught by the
# runner's verify/decrypt assertion, not here.
OP_NOT_OPERATIONAL_RVS = (
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_ARGUMENTS_BAD,
)


def xfail_if_op_not_operational(exc: AssertionError, label: str) -> NoReturn:
    """Classify a clean runtime refusal of an ADVERTISED positive op.

    For sign / encrypt / wrap roundtrips: xfails a known runtime-reject CK_RV as
    'advertised but not operational'; re-raises anything else (including a
    non-CKR harness/ctypes error, which must never be read as not-operational).
    """
    xfail_if_known_ckr(
        exc,
        OP_NOT_OPERATIONAL_RVS,
        f"{label}: advertised mechanism not operational (refused at runtime)",
        holds_valid_key=True,
    )
    raise exc


def _fail_signature_before_delivery(exc: CkrAssertionError, label: str, operation: str) -> NoReturn:
    fail_as(
        "self_contradiction",
        kind="lifecycle",
        label=label,
        operation=operation,
        expected=CKR_OK,
        actual=exc.rv,
        summary=f"{label}: {operation} returned {ckr_name(exc.rv)}; signature comparison not run",
    )


def _refusal_text(exc: CkrAssertionError, signature: str) -> str:
    """Who refused what. A call that gets no signature did not refuse one: C_VerifyInit only gets
    the mechanism with its parameters and the key, and C_VerifyUpdate the data."""
    function = exc.called or exc.operation or "C_Verify"
    if function in GETS_A_SIGNATURE:
        article = "a" if signature[0] not in "aeiou" else "an"
        return f"{function} refused {article} {signature} with {refusal_name(exc.rv)}"
    return f"{function} refused with {refusal_name(exc.rv)} before it got the {signature}"


#: The refusals of a genuine signature that are an expected failure, unless a file has a list.
_GENUINE_REFUSALS = frozenset(MODULE_VERIFY_UNUSABLE_RVS + NON_CLEAN_SIGNATURE_REJECT_RVS)


def judge_refused_genuine(
    exc: AssertionError,
    label: str,
    *,
    refusals: Collection[int] = _GENUINE_REFUSALS,
    summary: str | None = None,
    source: str | None = None,
    vector_id: str | None = None,
) -> NoReturn:
    """Judge the refusal of a genuine signature or MAC, while ``exc`` is handled.

    To call it invalid is a wrong result, with ``summary`` as the text. A clean refusal, or
    another code of ``refusals``, is an expected failure, unless the module did the same before:
    `record_as` knows that, and only has to be told that the signature is good. The module cannot
    be asked about a vector, and only a test that calls this knows. For a wrong signature, or one
    that the module may refuse, there is `signature_rejected_or_xfail`.
    """
    if not isinstance(exc, CkrAssertionError):
        raise exc
    fields: dict[str, Any] = {"source": source, "vector_id": vector_id}
    text = {} if summary is None else {"summary": summary}
    fail_if_called_invalid(exc, label=label, **{**fields, **text})
    if exc.rv in SIGNATURE_REJECT_RVS and exc.operation in ("C_VerifyInit", "C_VerifyUpdate"):
        _fail_signature_before_delivery(exc, label, exc.operation)
    exc.may_be_wrong = False
    if is_refusal(exc.rv) or lists_refusal(exc.rv, set(refusals)):
        function = exc.called or exc.operation or "C_Verify"
        xfail_as(
            "not_operational",
            kind="lifecycle",
            label=label,
            operation=function,
            actual=exc.rv,
            summary=f"{label}: {_refusal_text(exc, 'genuine signature')}: "
            "advertised but not operational",
            **fields,
        )
    classify_rv_validity_or_none(
        exc.rv, label=label, operation=exc.operation or "C_Verify", kind="crypto"
    )
    raise exc


#: The answers to a public key that is bad, or that the module may refuse. "The public key fails a
#: public key validation. [...] This error code may be returned by C_CreateObject" (v3.2, 5.1.6).
REFUSED_PUBLIC_KEY_RVS = (CKR_PUBLIC_KEY_INVALID, CKR_ATTRIBUTE_VALUE_INVALID)


def judge_refused_public_key(
    exc: AssertionError, label: str, *, poor_codes: tuple[int, ...] = ()
) -> None:
    """Judge the refusal of a public key that is bad, or that the module may refuse.

    Not for a good key: there, both codes are a false statement. ``poor_codes`` are further codes
    that are no more than an expected failure, such as CKR_FUNCTION_FAILED.
    """
    if is_known_error(exc, REFUSED_PUBLIC_KEY_RVS):
        return
    if isinstance(exc, CkrAssertionError) and (
        is_clean_refusal(exc) or lists_refusal(exc.rv, poor_codes)
    ):
        # This is no refusal of a valid request, so it does not say that something is missing.
        xfail_as(
            "nonspec_reject",
            kind="crypto",
            label=label,
            operation="C_CreateObject",
            inherit_mechanism=False,
            actual=exc.rv,
            summary=f"{label} refused with {refusal_name(exc.rv)}, so the reason is unproven",
        )
    raise exc


def signature_rejected_or_xfail(
    exc: AssertionError, label: str, *, key_is_good: bool = True
) -> bool:
    """Classify an exception from the verification of a signature that is wrong, or may be.

    A genuine one is for `judge_refused_genuine`.

    A signature-reject CKR is an ordinary result only from a terminal call
    that received the signature. A prior stage cannot have evaluated it.
    Generic failure CKRs remain nonpassing, recorded as xfail evidence.

    When the module cannot attempt C_Verify at all (MODULE_VERIFY_UNUSABLE_RVS),
    the verify capability is absent -- classified as ``not_operational``
    (lifecycle) before the reject-vs-xfail handling below.

    With ``key_is_good`` the start of the verification is a valid request: the module has not
    seen the signature yet. So an error of a start that worked before is a contradiction. It is
    False for a key that the module may refuse, such as a point of low order: some modules look
    at the point only at the start.
    """
    if isinstance(exc, CkrAssertionError):
        exc.had_wrong_data()
        if not key_is_good:
            may_be_refused(exc)
            if exc.rv == CKR_PUBLIC_KEY_INVALID:
                return False
    if isinstance(exc, CkrAssertionError) and is_known_error(exc, MODULE_VERIFY_UNUSABLE_RVS):
        xfail_as(
            "not_operational",
            kind="lifecycle",
            label=label,
            operation=exc.called or exc.operation or "C_Verify",
            actual=exc.rv,
            summary=f"{label}: {_refusal_text(exc, 'signature')}: advertised but not operational",
        )
    if isinstance(exc, CkrAssertionError) and exc.rv in SIGNATURE_REJECT_RVS:
        stage = exc.operation
        if stage in ("C_Verify", "C_VerifyFinal"):
            return False
        if stage == "C_VerifyInit":
            _fail_signature_before_delivery(exc, label, "C_VerifyInit")
        if stage == "C_VerifyUpdate":
            _fail_signature_before_delivery(exc, label, "C_VerifyUpdate")
        # An unknown or unowned phase must never be read as a clean rejection.
        raise exc
    if isinstance(exc, CkrAssertionError):
        classify_rv_validity_or_none(
            exc.rv, label=label, operation=exc.operation or "C_Verify", kind="crypto"
        )
        if lists_refusal(exc.rv, set(NON_CLEAN_SIGNATURE_REJECT_RVS)):
            xfail_as(
                "not_operational",
                label=label,
                operation=exc.called or exc.operation or "C_Verify",
                actual=exc.rv,
                summary=f"{label}: {_refusal_text(exc, 'signature')}, so nothing shows "
                "whether the module finds it wrong",
            )
    raise exc


#: Clean refusals of a wrong signature that do not say what is wrong: the data are good.
_POOR_FOR_A_FORGERY = (
    CKR_ARGUMENTS_BAD,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
)


@contextmanager
def vendor_code_xfails(what: str, *, mechanism: str) -> Iterator[None]:
    """Judge a code that gives no reason, for a verification with ``what``, a forgery or a change.

    The module refused with a vendor-defined code, with CKR_GENERAL_ERROR or with one of
    `_POOR_FOR_A_FORGERY`: expected failure. Every other code goes on to the caller, see
    `classify_rv_validity_or_none`. So do these codes of a call that gets no signature: it is a
    valid request, such as C_VerifyInit with a good key.
    """
    try:
        yield
    except CkrAssertionError as exc:
        exc.had_wrong_data()
        if (exc.called or exc.operation) in GETS_A_SIGNATURE:
            xfail_poor_code(
                exc,
                label=f"{mechanism}:{what}",
                also=_POOR_FOR_A_FORGERY,
                kind="crypto",
                mechanism=mechanism,
            )
        classify_rv_validity_or_none(
            exc.rv,
            label=f"{mechanism}:{what}",
            operation=exc.operation or "C_Verify",
            kind="crypto",
            mechanism=mechanism,
        )
        raise


def require_rejected(
    accepted: object, *, what: str, mechanism: str, operation: str = "C_Verify"
) -> None:
    """Fail if the module accepted ``what``, which it must refuse (a forgery or a change)."""
    if accepted:
        classify(
            "accepted_invalid",
            kind="crypto",
            label=f"{mechanism}:{what}",
            operation=operation,
            mechanism=mechanism,
            summary=f"{operation} ({mechanism}) accepted {what}",
        )
