"""Centralized PKCS#11 CKR spec assertion helpers.

The per-family spec DATA TABLES live in _ckr_spec_tables.py and the shared primitives
(CkrExpectation / full_compat / universals) in _ckr_spec_base.py; both are re-exported
here so the public import surface (`from ._ckr_spec import CKR_ENCRYPT, assert_ckr, ...`)
is unchanged. Source of truth: OASIS PKCS#11 v3.2. CKR codes are ints; tests check raw
CK_RV values, not exception types.
"""

from __future__ import annotations

from pkcs11_check import classification as C
from pkcs11_check.raw.rv import ckr_name, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CKR_KEY_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
)
from pkcs11_check.testcases._error_tuples import fits
from pkcs11_check.testcases.ckr._ckr_spec_base import (
    _SESSION_UNIVERSAL,
    _TOKEN_UNIVERSAL,
    _UNIVERSAL,
    CkrExpectation,
    full_compat,
)
from pkcs11_check.testcases.ckr._ckr_spec_tables import (
    CKR_ASYNC,
    CKR_DECRYPT,
    CKR_DERIVE,
    CKR_DIGEST,
    CKR_ENCRYPT,
    CKR_GENERAL,
    CKR_KEM,
    CKR_KEYGEN,
    CKR_MSG_DECRYPT,
    CKR_MSG_ENCRYPT,
    CKR_MSG_SIGN,
    CKR_MSG_VERIFY,
    CKR_OBJECT,
    CKR_RANDOM,
    CKR_SESSION,
    CKR_SIGN,
    CKR_SLOT_TOKEN,
    CKR_STATE,
    CKR_UNTESTABLE,
    CKR_VERIFY,
    CKR_VERIFY_SIGNATURE,
    CKR_WRAP,
    CKR_WRAP_AUTH,
)

# ---------------------------------------------------------------------------
# assert_ckr - the single validation point
# ---------------------------------------------------------------------------


def _ckr_summary_prefix(expectation: CkrExpectation) -> str:
    """Build the summary prefix string: ``function(condition)``."""
    return f"{expectation.function}({expectation.condition})"


def _classify_outside_acceptable_set(
    expectation: CkrExpectation,
    actual: int,
    spec_codes: tuple[int, ...],
    full: tuple[int, ...],
    mode: str,
) -> None:
    """Emit a Classification for a code outside the full acceptable set.

    Mirrors the ``_classify_unexpected_clean_rv`` directional rule in
    testcases/conftest.py (F-023):
    - undefined (neither standard nor vendor-defined) -> self_contradiction
      (kind="metadata") -> fail/HIGH: an arbitrary integer is not a
      recognized clean CKR.
    - vendor-defined CK_RV      -> nonspec_reject -> xfail.
    - defined standard code     -> nonspec_reject -> xfail.
    """
    prefix = _ckr_summary_prefix(expectation)
    accepted = list(dict.fromkeys(ckr_name(c) for c in full))
    if not is_standard_ckr(actual) and not is_vendor_defined_ckr(actual):
        # Completely undefined CK_RV: return-value-contract violation.
        C.classify(
            "self_contradiction",
            kind="metadata",
            label=expectation.condition,
            operation=expectation.function,
            actual=actual,
            expected=spec_codes,
            spec_ref=expectation.spec_ref,
            summary=f"{prefix}: rejected with undefined CK_RV {ckr_name(actual)}, "
            f"not in acceptable set {accepted} [{expectation.spec_ref}]",
            detail={"ckr_mode": mode},
        )
        return
    # F-023: a recognized (vendor-defined or standard) code outside the
    # acceptable set is a clean non-spec rejection -- a noted deviation,
    # not a self-contradiction.
    C.classify(
        "nonspec_reject",
        kind=expectation.kind,
        label=expectation.condition,
        operation=expectation.function,
        actual=actual,
        expected=spec_codes,
        spec_ref=expectation.spec_ref,
        summary=(
            f"{prefix}: got {ckr_name(actual)}, "
            f"not in acceptable set {accepted} "
            f"[{expectation.spec_ref}]"
        ),
        detail={"ckr_mode": mode},
    )


def _classify_recorded_leniency(
    expectation: CkrExpectation,
    spec_codes: tuple[int, ...],
    mode: str,
) -> None:
    """Emit honest_deviation for a tolerated CKR_OK (M-14 recorded leniency)."""
    prefix = _ckr_summary_prefix(expectation)
    C.classify(
        "honest_deviation",
        kind=expectation.kind,
        label=expectation.condition,
        operation=expectation.function,
        actual=CKR_OK,
        expected=spec_codes,
        spec_ref=expectation.spec_ref,
        summary=(
            f"{prefix}: accepted (CKR_OK) but spec prefers "
            f"{[ckr_name(c) for c in spec_codes]}; tolerated as a noted deviation "
            f"[{expectation.spec_ref}]"
        ),
        detail={"ckr_mode": mode},
    )


_TAKES_A_KEY = frozenset(
    {
        "C_DecapsulateKey",
        "C_DecryptInit",
        "C_DeriveKey",
        "C_EncapsulateKey",
        "C_EncryptInit",
        "C_SignInit",
        "C_UnwrapKey",
        "C_VerifyInit",
        "C_WrapKey",
    }
)
_ABOUT_HANDLES = frozenset(
    {
        CKR_KEY_HANDLE_INVALID,
        CKR_OBJECT_HANDLE_INVALID,
        CKR_UNWRAPPING_KEY_HANDLE_INVALID,
        CKR_WRAPPING_KEY_HANDLE_INVALID,
    }
)


def _does_not_know_its_key(expectation: CkrExpectation, actual: int) -> bool:
    """Whether the module says that a key does not exist which it made right before.

    A test that expects no code about a handle passes the handle of such a key.
    """
    spec = expectation.spec_ckr
    codes = spec if isinstance(spec, tuple) else (spec,)
    return (
        actual == CKR_OBJECT_HANDLE_INVALID
        and expectation.function in _TAKES_A_KEY
        and _ABOUT_HANDLES.isdisjoint(codes)
    )


def assert_ckr(
    expectation: CkrExpectation,
    actual: int,
    strict: bool,
    *,
    given: str = "",
) -> None:
    """Validate a negative-op CKR three ways (compat) or exactly (strict).

    actual is a raw CK_RV integer (e.g. from raw.C_EncryptInit()). given names the bad
    argument for the text about CKR_OK, such as "an AES key with CKM_RSA_PKCS".

    - Strict mode: rv must match spec_ckr exactly. Deviation = test failure.
    - Compat mode (the provider-general classifier):
        * rv == CKR_OK            -> fail (accepted invalid; must reject),
                                     unless allow_success is set -> pass, or
                                     honest_deviation xfail when the entry also
                                     sets record_leniency (M-14).
        * rv not in full_compat   -> xfail for a recognized (standard or
                                     vendor-defined) code (clean non-spec
                                     rejection; a noted deviation);
                                     fail only for an undefined CK_RV
                                     (return-value-contract violation).
        * rv fits spec_codes      -> pass (spec-preferred rejection, see `fits`).
        * rv in full_compat but
          fits no spec code       -> xfail (clean but non-spec rejection;
                                     a noted deviation to investigate later).

    In both modes CKR_OBJECT_HANDLE_INVALID for a key that the module made right before is a
    contradiction, and a fail.

    Each decision point emits a structured :class:`~pkcs11_check.classification.Classification`
    record via :func:`~pkcs11_check.classification.classify`.

    Design note: strict mode keeps its separate, exact meaning -- any
    non-spec code (including compat-acceptable deviations) is a fail there
    (via ``self_contradiction(kind="metadata")``). Only the compat path
    follows the directional rule above.
    """
    spec_codes = (
        expectation.spec_ckr if isinstance(expectation.spec_ckr, tuple) else (expectation.spec_ckr,)
    )
    prefix = _ckr_summary_prefix(expectation)
    accepted = f"accepted {given} (CKR_OK)" if given else "accepted (CKR_OK)"
    # H-4: the judging mode is part of the record -- strict and compat disagree
    # by design, so a record without its mode is unactionable evidence.
    mode = "strict" if strict else "compat"

    if _does_not_know_its_key(expectation, actual):
        C.classify(
            "self_contradiction",
            kind="lifecycle",
            label=expectation.condition,
            operation=expectation.function,
            actual=actual,
            expected=spec_codes,
            spec_ref=expectation.spec_ref,
            summary=f"{prefix}: {ckr_name(actual)} for the handle of a key that the module "
            f"returned before [{expectation.spec_ref}]",
            detail={"ckr_mode": mode},
        )
        return

    if strict:
        # A permissive op (allow_success) returning CKR_OK is a pass in both modes;
        # CKR_OK is never in spec_codes, so this short-circuit is required for strict
        # mode to agree with the compat branch (audit M-CLASS-3).
        if actual == CKR_OK and expectation.allow_success:
            if expectation.record_leniency:
                _classify_recorded_leniency(expectation, spec_codes, mode)
            return
        if actual not in spec_codes:
            if actual == CKR_OK:
                # Accepted when it must reject (strict mode, no allow_success).
                C.classify(
                    "accepted_invalid",
                    kind=expectation.kind,
                    label=expectation.condition,
                    operation=expectation.function,
                    actual=actual,
                    expected=spec_codes,
                    spec_ref=expectation.spec_ref,
                    summary=f"{prefix}: {accepted} but must reject [{expectation.spec_ref}]",
                    detail={"ckr_mode": mode},
                )
            else:
                # Non-CKR_OK deviation from spec in strict mode: preserve fail outcome.
                # REVIEW NOTE: compat-acceptable codes (e.g. CKR_FUNCTION_FAILED) that are
                # not spec-mandated land here in strict mode and stay as fail/self_contradiction
                # rather than xfail/nonspec_reject — consistent with pre-refactor behavior.
                C.classify(
                    "self_contradiction",
                    kind="metadata",
                    label=expectation.condition,
                    operation=expectation.function,
                    actual=actual,
                    expected=spec_codes,
                    spec_ref=expectation.spec_ref,
                    summary=(
                        f"{prefix}: spec requires {[ckr_name(c) for c in spec_codes]}, "
                        f"got {ckr_name(actual)} [{expectation.spec_ref}]"
                    ),
                    detail={"ckr_mode": mode},
                )
    else:
        if actual == CKR_OK:
            if expectation.allow_success:
                if expectation.record_leniency:
                    _classify_recorded_leniency(expectation, spec_codes, mode)
                return
            C.classify(
                "accepted_invalid",
                kind=expectation.kind,
                label=expectation.condition,
                operation=expectation.function,
                actual=actual,
                expected=spec_codes,
                spec_ref=expectation.spec_ref,
                summary=f"{prefix}: {accepted} but must reject [{expectation.spec_ref}]",
                detail={"ckr_mode": mode},
            )
            return
        if fits(actual, spec_codes):
            return
        full = full_compat(expectation.compat_tuple)
        if actual not in full:
            _classify_outside_acceptable_set(expectation, actual, spec_codes, full, mode)
            return
        C.classify(
            "nonspec_reject",
            kind=expectation.kind,
            label=expectation.condition,
            operation=expectation.function,
            actual=actual,
            expected=spec_codes,
            spec_ref=expectation.spec_ref,
            summary=(
                f"{prefix}: rejected with {ckr_name(actual)}, "
                f"spec prefers {[ckr_name(c) for c in spec_codes]} "
                f"[{expectation.spec_ref}]"
            ),
            detail={"ckr_mode": mode},
        )


__all__ = [
    "CkrExpectation",
    "assert_ckr",
    "full_compat",
    "_UNIVERSAL",
    "_SESSION_UNIVERSAL",
    "_TOKEN_UNIVERSAL",
    "CKR_ENCRYPT",
    "CKR_DECRYPT",
    "CKR_SIGN",
    "CKR_VERIFY",
    "CKR_DIGEST",
    "CKR_KEYGEN",
    "CKR_DERIVE",
    "CKR_KEM",
    "CKR_WRAP",
    "CKR_OBJECT",
    "CKR_SESSION",
    "CKR_RANDOM",
    "CKR_STATE",
    "CKR_SLOT_TOKEN",
    "CKR_GENERAL",
    "CKR_VERIFY_SIGNATURE",
    "CKR_MSG_ENCRYPT",
    "CKR_MSG_DECRYPT",
    "CKR_MSG_SIGN",
    "CKR_MSG_VERIFY",
    "CKR_WRAP_AUTH",
    "CKR_ASYNC",
    "CKR_UNTESTABLE",
]
