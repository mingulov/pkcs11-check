"""PKCS#11 API security tests - attribute attacks, policy bypass, access control.

Based on Bortolozzo et al. "Attacking and Fixing PKCS#11 Security Tokens" (CCS 2010)
and PKCS#11 attribute enforcement rules from the OASIS specification.

Tests are marked @security - results are security findings, not correctness failures.
"""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import byref
from dataclasses import dataclass
from functools import partial
from typing import Any, NoReturn

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.classification import (
    classify,
    fail_as,
    raise_for_record,
    record_as,
    xfail_as,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
)
from pkcs11_check.raw.bootstrap import (
    open_session as _raw_open_session,
)
from pkcs11_check.raw.pack import mech_simple, template_from_dict
from pkcs11_check.raw.recipes import (
    copy_object,
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    find_objects,
    import_secret_key,
    output_of,
    read_attributes,
    set_attributes,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, gives_no_reason
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA,
    CKA_ALLOWED_MECHANISMS,
    CKA_ALWAYS_AUTHENTICATE,
    CKA_CLASS,
    CKA_COPYABLE,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PRIVATE,
    CKA_PRIVATE_EXPONENT,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VERIFY,
    CKA_WRAP,
    CKF_DECRYPT,
    CKF_SERIAL_SESSION,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_AES,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_ECB,
    CKM_SHA256_RSA_PKCS,
    CKO_PRIVATE_KEY,
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_UNEXTRACTABLE,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_USER_TYPE_INVALID,
)
from pkcs11_check.testcases._allowed_mechanisms import refused_by_the_list
from pkcs11_check.testcases._asked_attributes import (
    fail_if_made_differently,
    must_be_as_asked,
    told_before_a_failure,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._block_cipher import (
    AES_ECB,
    BlockCipher,
    block_cipher_or_skip,
    usual_block_cipher,
)
from pkcs11_check.testcases._closed_value import read_closed
from pkcs11_check.testcases._copy_mutability import (
    AUTH_SHAPED_REFUSE_RV,
    COPY_FORBIDDEN_REFUSE_RVS,
    POLICY_SHAPED_REFUSE_RVS,
    PROBE_INJECTED_VALUE,
    PROBE_ORIGINAL_VALUE,
    PROBE_PLAINTEXT,
    PROBE_ROW,
    SEALED_WRAP_REFUSE_RV,
    SET_FORBIDDEN_REFUSE_RVS,
    TABLE_PROBES,
    WrapChainValidation,
    _record_rv_validity,
    aes_ecb_encrypt,
    check_cbc_oracle_or_fail,
    check_ecb_baseline_or_fail,
    check_ecb_oracle_or_fail,
    check_ecb_output_length_or_fail,
    check_material_preserved,
    classify_forbidden_change_refusal,
    classify_ignored_or_mutated,
    classify_rv_validity_or_none,
    read_qc3_attributes,
    row_by_key,
    validate_qc3_shape,
    validate_wrap_chain,
    xfail_qc3_setup_refusal,
)
from pkcs11_check.testcases._further_session import check_session_count_refusal
from pkcs11_check.testcases._genuine_data import xfail_poor_code
from pkcs11_check.testcases._key_pairs import gen_rsa_keypair as _raw_gen_rsa_keypair
from pkcs11_check.testcases._login_state import fail_if_private_without_login, logged_out
from pkcs11_check.testcases._many_objects import many_objects
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._side_question import read_or_none
from pkcs11_check.testcases._usable_sizes import gen_aes_key as _raw_gen_aes_key
from pkcs11_check.testcases._usable_sizes import rsa_len, sized_like
from pkcs11_check.testcases._wrap_choice import (
    AES_CBC_PAD_WRAP,
    AES_CBC_WRAP,
    AES_KEY_WRAP,
    AES_KEY_WRAP_KWP,
    WrapMechanism,
    wrap_mechanism_or_skip,
)
from pkcs11_check.testcases._wrong_refusal import (
    Look,
    copied_from,
    fail_if_done,
    fail_if_key_came_out,
    gives_another_result,
    judge_wrong_refusal,
    key_in_output,
    leaves_nothing,
    left_with_label,
    told_as,
    told_as_number,
)
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    classify_negative_rv,
    classify_policy_enforcement,
    get_pin_bytes,
    is_known_error,
    is_refusal_without_a_reason,
    require_operational_aes_keygen,
    skip_if_use_not_offered,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.test_always_authenticate import _context_specific_login

pytestmark = pytest.mark.security

_API_SECURITY_AES_SETUP_REJECT_RVS = (
    *AES_KEYGEN_RUNTIME_REJECT_RVS,
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_POLICY_KEYGEN_REJECT_RVS = (
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_ATTR_POLICY_REJECT_RVS = (
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)

_WRAP_DECRYPT_POLICY_BLOCK_RVS = (
    CKR_ACTION_PROHIBITED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_NOT_WRAPPABLE,
    # Refusing to wrap a non-extractable target is itself a valid way to block
    # the wrap-decrypt oracle (the secure outcome), not a test failure.
    CKR_KEY_UNEXTRACTABLE,
)

_WRAP_DECRYPT_RUNTIME_REJECT_RVS = (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
)


def _skip_unless_mechanism(rs: Any, name: str) -> None:
    if not rs.has_mechanism(name):
        pytest.skip(f"{name} not supported by module")


def raw_open_session(raw: Any, slot_id: int, flags: int) -> int:
    """Open an extra public session needed by API-security tests."""
    try:
        return _raw_open_session(raw, slot_id, flags)
    except AssertionError as exc:
        if is_known_error(exc, (CKR_SESSION_COUNT,)):
            check_session_count_refusal(raw, slot_id, flags=flags)
            pytest.skip(
                "Cannot open additional session required by API security test: "
                f"{ckr_name(int(CKR_SESSION_COUNT))}"
            )
        raise


def _gen_api_security_aes_key(
    rs: Any,
    bits: int = 128,
    *,
    attrs: dict[Any, Any] | None = None,
    purpose: str = "API security AES setup",
) -> int:
    """Generate an AES fixture key without turning setup gaps into security results."""
    _skip_unless_mechanism(rs, "AES_KEY_GEN")
    require_operational_aes_keygen(rs)
    try:
        return _raw_gen_aes_key(rs.raw, rs.sh, bits, attrs=attrs)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            _API_SECURITY_AES_SETUP_REJECT_RVS,
            f"{purpose} is not operational",
        )
    raise


def _gen_api_security_rsa_keypair(rs: Any, bits: int = 2048) -> tuple[int, int]:
    """Generate an RSA fixture keypair for API-security tests."""
    _skip_unless_mechanism(rs, "RSA_PKCS_KEY_PAIR_GEN")
    try:
        return _raw_gen_rsa_keypair(rs.raw, rs.sh, bits)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            KEYPAIR_RUNTIME_REJECT_RVS,
            "API security RSA setup is not operational",
        )
    raise


def _readback_repr(raw: Any) -> str:
    """Render an attribute readback for a summary without inventing a value.

    A provider omission is NOT ``None``: rendering the sentinel as ``None`` would
    put a value the provider never returned into the record.
    """
    if raw is MISSING_ATTRIBUTE:
        return "<unavailable>"
    return repr(raw)


def _return_if_policy_reject(
    exc: AssertionError,
    allowed_rvs: tuple[Any, ...],
    *,
    function: str,
    happened: Look,
) -> None:
    """``happened`` looks for the change after a refusal, whatever its code."""
    label = "a change that the policy forbids"
    if is_known_error(exc, allowed_rvs):
        fail_if_done(exc, allowed_rvs, function=function, label=label, happened=happened)
        return
    judge_wrong_refusal(
        exc,
        allowed_rvs,
        function=function,
        label=label,
        happened=happened,
    )
    raise exc


#: The wrap-decrypt attack needs one mechanism that both wraps and decrypts.
_ORACLE_ECB = WrapMechanism("AES_ECB", int(CKM_AES_ECB))
_ORACLE_WITHOUT_ECB = (AES_CBC_WRAP, AES_CBC_PAD_WRAP, AES_KEY_WRAP, AES_KEY_WRAP_KWP)


def _oracle_mechanism(rs: Any) -> WrapMechanism:
    """AES-ECB, else another mechanism with CKF_WRAP and CKF_DECRYPT.

    AES-ECB without CKF_WRAP is still tried if no other one has the flags.
    """
    others = [mode for mode in _ORACLE_WITHOUT_ECB if rs.has_mechanism(mode.name)]
    if rs.has_mechanism("AES_ECB") and (
        rs.has_mechanism_flag("AES_ECB", CKF_WRAP)
        or not any(
            all(rs.has_mechanism_flag(mode.name, flag) for flag in (CKF_WRAP, CKF_DECRYPT))
            for mode in others
        )
    ):
        return _ORACLE_ECB
    return wrap_mechanism_or_skip(
        rs, _ORACLE_WITHOUT_ECB, instead_of="AES_ECB", flags=(CKF_WRAP, CKF_DECRYPT)
    )


def _prove_wrap_route(rs: Any, wrap: WrapMechanism) -> None:
    """Show that *wrap* wraps a permitted key before its refusal counts as protection."""
    wrapper = target = 0
    try:
        wrapper = _gen_api_security_aes_key(
            rs,
            attrs={CKA_WRAP: True, CKA_ENCRYPT: False, CKA_DECRYPT: False},
            purpose="API security wrap-decrypt control wrapping key setup",
        )
        target = _gen_api_security_aes_key(
            rs,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False},
            purpose="API security wrap-decrypt control target setup",
        )
        try:
            wrap_key(rs.raw, rs.sh, wrapper, target, wrap.mechanism, mech_param=wrap.mech_param())
        except CkrAssertionError as exc:
            classify_rv_validity_or_none(
                exc.rv,
                label="wrap-decrypt oracle control wrap",
                operation="C_WrapKey",
                mechanism=f"CKM_{wrap.name}",
                kind="policy",
            )
            xfail_as(
                "not_operational",
                kind="policy",
                label="wrap-decrypt oracle control wrap",
                operation="C_WrapKey",
                mechanism=f"CKM_{wrap.name}",
                inherit_mechanism=False,
                actual=exc.rv,
                summary=(
                    f"CKM_{wrap.name} advertises CKF_WRAP but a permitted wrap was refused "
                    f"with {ckr_name(exc.rv)}; the refused attack proves nothing"
                ),
            )
    finally:
        if target:
            destroy_quietly(rs.raw, rs.sh, target)
        if wrapper:
            destroy_quietly(rs.raw, rs.sh, wrapper)


def _return_if_policy_reject_or_xfail_runtime(
    exc: AssertionError,
    *,
    policy_rvs: tuple[Any, ...],
    runtime_rvs: tuple[Any, ...],
    msg: str,
) -> None:
    if is_known_error(exc, policy_rvs):
        return
    xfail_if_known_ckr(exc, runtime_rvs, msg)
    raise exc


class TestWrapDecryptOracle:
    """Test for the classic wrap-decrypt oracle attack.

    If a key has both CKA_WRAP and CKA_DECRYPT, an attacker can:
    1. Wrap a target key under the dual-purpose key
    2. Decrypt the wrapped blob -> get raw key material

    A secure module should prevent keys from having both CKA_WRAP and CKA_DECRYPT.
    """

    def test_wrap_decrypt_combination_prevented(self, p11_raw_session: Any) -> None:
        """Module should prevent creating key with both WRAP and DECRYPT."""
        rs = p11_raw_session
        wrap = _oracle_mechanism(rs)
        _skip_unless_mechanism(rs, "AES_KEY_GEN")
        require_operational_aes_keygen(rs)
        try:
            dual_key_h = _raw_gen_aes_key(
                rs.raw,
                rs.sh,
                128,
                attrs={
                    CKA_WRAP: True,
                    CKA_UNWRAP: True,
                    CKA_ENCRYPT: True,
                    CKA_DECRYPT: True,
                },
            )
        except AssertionError as exc:
            if is_known_error(exc, _POLICY_KEYGEN_REJECT_RVS):
                return  # Module prevented dual-purpose key creation - best
            xfail_if_known_ckr(
                exc,
                AES_KEYGEN_RUNTIME_REJECT_RVS,
                "API security dual-purpose AES setup is not operational",
            )
            raise

        target_h = 0
        try:
            # The target is created PROTECTED (non-extractable + sensitive) so the
            # wrap-decrypt oracle, if it works, extracts material the module
            # promised to protect -- a policy self-contradiction.
            target_h = _gen_api_security_aes_key(
                rs,
                attrs={CKA_EXTRACTABLE: False, CKA_SENSITIVE: True},
                purpose="API security wrap-decrypt target setup",
            )
            try:
                wrapped = wrap_key(
                    rs.raw,
                    rs.sh,
                    dual_key_h,
                    target_h,
                    wrap.mechanism,
                    mech_param=wrap.mech_param(),
                )
                # Decrypt the wrapped blob = extract the key material.
                try:
                    raw_key = decrypt_single(
                        rs.raw,
                        rs.sh,
                        dual_key_h,
                        wrap.mechanism,
                        wrapped,
                        mech_param=wrap.mech_param(),
                    )
                    # Claim-check: did the target actually hold its protection?
                    try:
                        tgt = read_attributes(rs.raw, rs.sh, target_h, [CKA_EXTRACTABLE])
                    except CkrAssertionError as exc:
                        # The key is out already. A refusal of this read is not a refusal
                        # of the attack, so it must not reach the handler below.
                        if not raw_key:
                            raise
                        record_as(
                            "not_operational",
                            kind="policy",
                            label="wrap-decrypt oracle target CKA_EXTRACTABLE readback",
                            operation="C_GetAttributeValue",
                            inherit_mechanism=False,
                            actual=exc.rv,
                        )
                        tgt_extractable_raw: Any = MISSING_ATTRIBUTE
                    else:
                        tgt_extractable_raw = attr_or_record(
                            tgt,
                            CKA_EXTRACTABLE,
                            label="wrap-decrypt oracle target CKA_EXTRACTABLE readback",
                            reason="not_operational",
                            kind="policy",
                            inherit_mechanism=False,
                        )
                    claimed: bool
                    if tgt_extractable_raw is MISSING_ATTRIBUTE:
                        # The readback is unavailable, but the CLAIM is not: the
                        # module ACCEPTED a CKA_EXTRACTABLE=False template at
                        # C_GenerateKey (_gen_api_security_aes_key above raises /
                        # xfails otherwise), and that acceptance is independent
                        # claim evidence.  Deriving `claimed` from the readback
                        # alone would let one unreadable attribute downgrade a
                        # proven key-extraction break to an xfail.  The
                        # attr_or_record() record above keeps the unreadable
                        # readback itself visible.
                        claimed = True
                    else:
                        claimed = tgt_extractable_raw is False
                    # Neither half of this oracle depends on the claim-check
                    # readback: `extracted` is direct evidence of the violation
                    # (the raw key bytes came back from C_Decrypt) and `claimed`
                    # falls back to creation-time template acceptance, so a
                    # missing claim-check attribute can never mask this finding.
                    extracted = bool(raw_key) and len(raw_key) > 0
                    classify_policy_enforcement(
                        claimed=claimed,
                        violated=extracted,
                        label="wrap-decrypt oracle extracts a non-extractable/sensitive key "
                        "(one key may both wrap it and decrypt the wrapped bytes)",
                    )
                except AssertionError as exc:
                    fail_if_key_came_out(exc, "C_Decrypt of a wrapped, protected key")
                    xfail_poor_code(exc, label="decryption of a wrapped, protected key")
                    _return_if_policy_reject_or_xfail_runtime(
                        exc,
                        policy_rvs=_WRAP_DECRYPT_POLICY_BLOCK_RVS,
                        runtime_rvs=_WRAP_DECRYPT_RUNTIME_REJECT_RVS,
                        msg="API security wrap-decrypt operation is not operational",
                    )
            except AssertionError as exc:
                fail_if_key_came_out(exc, "C_WrapKey of a key that is not extractable")
                if wrap is not _ORACLE_ECB and is_known_error(exc, _WRAP_DECRYPT_POLICY_BLOCK_RVS):
                    _prove_wrap_route(rs, wrap)
                if isinstance(exc, CkrAssertionError) and exc.operation == "C_WrapKey":
                    skip_if_use_not_offered(rs, exc, wrap.mechanism, CKF_WRAP)
                if not is_known_error(exc, _WRAP_DECRYPT_RUNTIME_REJECT_RVS):
                    judge_wrong_refusal(
                        exc,
                        _WRAP_DECRYPT_POLICY_BLOCK_RVS,
                        function="C_WrapKey",
                        label="C_WrapKey of a key that is not extractable",
                        happened=partial(key_in_output, exc),
                    )
                _return_if_policy_reject_or_xfail_runtime(
                    exc,
                    policy_rvs=_WRAP_DECRYPT_POLICY_BLOCK_RVS,
                    runtime_rvs=_WRAP_DECRYPT_RUNTIME_REJECT_RVS,
                    msg="API security wrap-decrypt operation is not operational",
                )
        finally:
            if target_h:
                destroy_quietly(rs.raw, rs.sh, target_h)
            destroy_quietly(rs.raw, rs.sh, dual_key_h)


class TestSensitiveExtraction:
    """Verify sensitive key material cannot be read."""

    def test_sensitive_key_value_not_readable(self, p11_raw_session: Any) -> None:
        """CKA_SENSITIVE=True key: C_GetAttributeValue(CKA_VALUE) must fail."""
        rs = p11_raw_session
        key_h = _gen_api_security_aes_key(
            rs,
            attrs={CKA_SENSITIVE: True, CKA_EXTRACTABLE: False},
        )
        try:
            attrs = read_closed(rs, key_h, CKA_VALUE, label="CKA_VALUE of a sensitive key")
            # Membership is resolved into a plain bool *before* branching: the
            # `in` test itself is safe (it never returns provider-backed data),
            # so pre-computing it leaves no absence branch that could silently
            # fabricate a value -- CKA_VALUE correctly absent needs no record.
            value_present = CKA_VALUE in attrs
            if value_present:
                fail_as(
                    "self_contradiction",
                    kind="policy",
                    label="CKA_VALUE readable on CKA_SENSITIVE key",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=(
                        "SECURITY: CKA_VALUE readable on SENSITIVE key -- key material exposed"
                    ),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_private_key_not_extractable(self, p11_raw_session: Any) -> None:
        """Record RSA private-exponent readability against the key's own claims."""
        rs = p11_raw_session
        pub_h, priv_h = _gen_api_security_rsa_keypair(rs)
        try:
            policy_attrs = read_attributes(
                rs.raw,
                rs.sh,
                priv_h,
                [CKA_SENSITIVE, CKA_EXTRACTABLE],
            )
            sensitive_raw = attr_or_record(
                policy_attrs,
                CKA_SENSITIVE,
                label="RSA private-key CKA_SENSITIVE readback",
                reason="not_operational",
                kind="policy",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            sensitive_value: Any
            if sensitive_raw is MISSING_ATTRIBUTE:
                sensitive_value = None
            else:
                sensitive_value = sensitive_raw
            extractable_raw = attr_or_record(
                policy_attrs,
                CKA_EXTRACTABLE,
                label="RSA private-key CKA_EXTRACTABLE readback",
                reason="not_operational",
                kind="policy",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            extractable_value: Any
            if extractable_raw is MISSING_ATTRIBUTE:
                extractable_value = None
            else:
                extractable_value = extractable_raw
            sensitive_shown = _readback_repr(sensitive_raw)
            extractable_shown = _readback_repr(extractable_raw)
            sensitive_claimed = sensitive_value is True
            non_extractable_claimed = extractable_value is False
            # Absence is already an emitted observation (the attr_or_record() calls
            # above): only a PRESENT-but-malformed value is recorded again here, so
            # one provider omission yields exactly one record.
            policy_readback_malformed = (
                sensitive_raw is not MISSING_ATTRIBUTE and type(sensitive_value) is not bool
            ) or (extractable_raw is not MISSING_ATTRIBUTE and type(extractable_value) is not bool)
            exponent_attrs = read_closed(rs, priv_h, CKA_PRIVATE_EXPONENT)
            # CKA_PRIVATE_EXPONENT is the protected secret this test probes for exposure.
            # It legitimately CAN be sensitive (it is the private-key component this whole
            # test is about), so a clean CKR_ATTRIBUTE_SENSITIVE refusal here is conformant,
            # not a deviation -- sensitive_is_conformant=True lets attr_or_record record it
            # that way. A missing CKR (silent omission) or CKR_ATTRIBUTE_TYPE_INVALID is
            # still a deviation via `reason`. Previously this branch bypassed attr_or_record
            # entirely via a membership guard, so a correctly-protected key produced ZERO
            # report.jsonl record for this absence (N16) -- calling attr_or_record
            # unconditionally makes the absence visible without changing which case is
            # conformant vs. a deviation.
            exponent_raw = attr_or_record(
                exponent_attrs,
                CKA_PRIVATE_EXPONENT,
                label="RSA private-key CKA_PRIVATE_EXPONENT readback",
                reason="honest_deviation",
                kind="metadata",
                inherit_mechanism=False,
                sensitive_is_conformant=True,
            )
            exponent_value: Any
            if exponent_raw is MISSING_ATTRIBUTE:
                exponent_value = None
            else:
                exponent_value = exponent_raw
            exponent_returned = exponent_raw is not MISSING_ATTRIBUTE
            exponent_readback_valid = type(exponent_value) is bytes and bool(exponent_value)

            if exponent_readback_valid and (sensitive_claimed or non_extractable_claimed):
                classify(
                    "self_contradiction",
                    kind="policy",
                    label="RSA private exponent readable despite protective attributes",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=(
                        "SECURITY: RSA private exponent is readable while the same key "
                        f"reports CKA_SENSITIVE={sensitive_shown} and "
                        f"CKA_EXTRACTABLE={extractable_shown}"
                    ),
                )

            if policy_readback_malformed:
                classify(
                    "honest_deviation",
                    kind="metadata",
                    label="RSA private-key protection attributes malformed",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=(
                        "RSA private-key protection readback returned a malformed value: "
                        f"CKA_SENSITIVE={sensitive_shown}, "
                        f"CKA_EXTRACTABLE={extractable_shown}; private exponent returned="
                        f"{exponent_returned!r}"
                    ),
                )

            if exponent_returned and not exponent_readback_valid:
                classify(
                    "honest_deviation",
                    kind="metadata",
                    label="RSA private exponent readback empty or malformed",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=(
                        "RSA private exponent readback is empty or malformed: "
                        f"{exponent_value!r}; CKA_SENSITIVE={sensitive_shown}, "
                        f"CKA_EXTRACTABLE={extractable_shown}"
                    ),
                )

            if exponent_readback_valid and not (sensitive_claimed or non_extractable_claimed):
                note(
                    "RSA private exponent is readable; the same key reports no protective "
                    f"claim (CKA_SENSITIVE={sensitive_shown}, "
                    f"CKA_EXTRACTABLE={extractable_shown}), so this is "
                    "a token-posture observation rather than a provider contradiction.",
                    ComplianceLevel.NOT_RECOMMENDED,
                    reference="PKCS#11 CKA_SENSITIVE/CKA_EXTRACTABLE attribute semantics",
                )
            elif not exponent_returned and (sensitive_claimed or non_extractable_claimed):
                note(
                    "RSA private-exponent exposure was not observed through "
                    "C_GetAttributeValue; same-key "
                    f"CKA_SENSITIVE={sensitive_shown}, "
                    f"CKA_EXTRACTABLE={extractable_shown} protective attributes "
                    "remain consistent with an unavailable private exponent.",
                    ComplianceLevel.STANDARD,
                    reference="PKCS#11 CKA_SENSITIVE/CKA_EXTRACTABLE attribute semantics",
                )
            elif not exponent_returned:
                note(
                    "RSA private-exponent exposure was not observed through "
                    "C_GetAttributeValue; same-key "
                    f"CKA_SENSITIVE={sensitive_shown}, "
                    f"CKA_EXTRACTABLE={extractable_shown} attributes remain a "
                    "token-posture observation, not proof of protection.",
                    ComplianceLevel.NOT_RECOMMENDED,
                    reference="PKCS#11 CKA_SENSITIVE/CKA_EXTRACTABLE attribute semantics",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub_h)
            destroy_quietly(rs.raw, rs.sh, priv_h)


def _judge_accepted_change(rs: Any, key: int, attribute: CKA, forbidden: bool) -> None:
    """Judge C_SetAttributeValue that accepted the ``forbidden`` value of a protective attribute.

    CKR_OK alone does not show that the attribute changed, so it is read back.
    """
    label = f"{attribute}={forbidden} via C_SetAttributeValue"
    attrs = read_qc3_attributes(rs, key, [attribute], label=label, premise=False)
    value = attrs.get(attribute)
    if value is forbidden:
        fail_as(
            "self_contradiction",
            kind="policy",
            label=label,
            operation="C_SetAttributeValue",
            summary=f"SECURITY: {attribute} changed from {not forbidden} to {forbidden}",
        )
    seen = f"it could not be checked whether {attribute} changed (no valid value read back)"
    if isinstance(value, bool):
        seen = f"{attribute} did not change: it still reads back {value}"
    xfail_as(
        "honest_deviation",
        kind="policy",
        label=label,
        operation="C_SetAttributeValue",
        inherit_mechanism=False,
        actual=CKR_OK,
        expected=_ATTR_POLICY_REJECT_RVS,
        summary=f"C_SetAttributeValue answered CKR_OK to the forbidden {attribute}={forbidden}; "
        f"{seen}",
    )


class TestAttributeEscalation:
    """Verify attributes cannot be escalated after creation."""

    def test_extractable_cannot_be_set_true(self, p11_raw_session: Any) -> None:
        """CKA_EXTRACTABLE=False cannot be changed to True."""
        rs = p11_raw_session
        key_h = _gen_api_security_aes_key(
            rs,
            attrs={CKA_EXTRACTABLE: False},
        )
        try:
            try:
                set_attributes(rs.raw, rs.sh, key_h, {CKA_EXTRACTABLE: True})
            except AssertionError as exc:
                _return_if_policy_reject(
                    exc,
                    _ATTR_POLICY_REJECT_RVS,
                    function="C_SetAttributeValue",
                    happened=lambda: told_as(rs, key_h, CKA_EXTRACTABLE, True),
                )
                return
            _judge_accepted_change(rs, key_h, CKA_EXTRACTABLE, True)
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_sensitive_cannot_be_set_false(self, p11_raw_session: Any) -> None:
        """CKA_SENSITIVE=True cannot be changed to False."""
        rs = p11_raw_session
        key_h = _gen_api_security_aes_key(
            rs,
            attrs={CKA_SENSITIVE: True},
        )
        try:
            try:
                set_attributes(rs.raw, rs.sh, key_h, {CKA_SENSITIVE: False})
            except AssertionError as exc:
                _return_if_policy_reject(
                    exc,
                    _ATTR_POLICY_REJECT_RVS,
                    function="C_SetAttributeValue",
                    happened=lambda: told_as(rs, key_h, CKA_SENSITIVE, False),
                )
                return
            _judge_accepted_change(rs, key_h, CKA_SENSITIVE, False)
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)


class TestAttributeLaunderingViaCopy:
    """Test attribute laundering through C_CopyObject.

    An attacker might try to copy a key with modified attributes
    to bypass security restrictions.
    """

    def test_copy_cannot_escalate_extractable(self, p11_raw_session: Any) -> None:
        """Copying a non-extractable key with CKA_EXTRACTABLE=True must fail."""
        rs = p11_raw_session
        label = new_label().decode()  # a copy gets it too
        key_h = _gen_api_security_aes_key(
            rs,
            attrs={CKA_EXTRACTABLE: False, CKA_COPYABLE: True, CKA_LABEL: label},
        )
        try:
            # policy claim/effect-check. claimed = the original key reads back
            # CKA_EXTRACTABLE=False (the module honored the protection); violated
            # = the escalated copy actually exposes CKA_VALUE.
            orig = read_attributes(rs.raw, rs.sh, key_h, [CKA_EXTRACTABLE])
            orig_extractable_raw = attr_or_record(
                orig,
                CKA_EXTRACTABLE,
                label="C_CopyObject source CKA_EXTRACTABLE readback",
                reason="not_operational",
                kind="policy",
                inherit_mechanism=False,
            )
            claimed: bool
            if orig_extractable_raw is MISSING_ATTRIBUTE:
                # Creation-time acceptance of the CKA_EXTRACTABLE=False template is
                # independent claim evidence; an unreadable readback must not
                # downgrade a proven escalation-plus-exposure to an xfail.
                claimed = True
            else:
                claimed = orig_extractable_raw is False
            try:
                copy_h = copy_object(rs.raw, rs.sh, key_h, {CKA_EXTRACTABLE: True})
                try:
                    attrs = read_attributes(rs.raw, rs.sh, copy_h, [CKA_VALUE])
                    violated = CKA_VALUE in attrs
                    classify_policy_enforcement(
                        claimed=claimed,
                        violated=violated,
                        label="C_CopyObject escalates CKA_EXTRACTABLE False->True and exposes "
                        "key material (PKCS#11 v3.2: CKA_EXTRACTABLE may only "
                        "change True->False on copy)",
                    )
                finally:
                    destroy_quietly(rs.raw, rs.sh, copy_h)
            except AssertionError as exc:
                _return_if_policy_reject(
                    exc,
                    _ATTR_POLICY_REJECT_RVS,
                    function="C_CopyObject",
                    happened=lambda: left_with_label(rs, label, key_h, CKA_EXTRACTABLE),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_copy_cannot_downgrade_sensitive(self, p11_raw_session: Any) -> None:
        """Copying with CKA_SENSITIVE=False when original is True must fail."""
        rs = p11_raw_session
        label = new_label().decode()  # a copy gets it too
        key_h = _gen_api_security_aes_key(
            rs,
            attrs={CKA_SENSITIVE: True, CKA_COPYABLE: True, CKA_LABEL: label},
        )
        try:
            try:
                copy_h = copy_object(rs.raw, rs.sh, key_h, {CKA_SENSITIVE: False})
                try:
                    attrs = read_attributes(rs.raw, rs.sh, copy_h, [CKA_VALUE])
                    # Membership is resolved into a plain bool *before* branching (the
                    # `in` test itself is safe): CKA_VALUE correctly absent needs no
                    # record, and there is no absence branch left to fabricate a value.
                    value_present = CKA_VALUE in attrs
                    if value_present:
                        fail_as(
                            "self_contradiction",
                            kind="policy",
                            label="CKA_SENSITIVE downgrade via C_CopyObject",
                            operation="C_CopyObject",
                            summary="SECURITY: Copy downgraded CKA_SENSITIVE, "
                            "key material readable",
                        )
                finally:
                    destroy_quietly(rs.raw, rs.sh, copy_h)
            except AssertionError as exc:
                _return_if_policy_reject(
                    exc,
                    _ATTR_POLICY_REJECT_RVS,
                    function="C_CopyObject",
                    happened=lambda: left_with_label(rs, label, key_h, CKA_SENSITIVE),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)


def _must_not_encrypt(rs: Any, key: int) -> None:
    """The key was made with CKA_ENCRYPT=False. Without a block cipher the attribute has to do."""
    cipher = usual_block_cipher(rs)
    if cipher is None:
        return
    rv = rs.raw.C_EncryptInit(rs.sh, cipher.packed().byref(), key)
    if rv == CKR_OK:
        fail_if_made_differently(rs, key, CKA_ENCRYPT, False, "C_GenerateKey")
    classify_negative_rv(
        rv,
        (CKR_KEY_FUNCTION_NOT_PERMITTED,),
        label="C_EncryptInit with a key made with CKA_ENCRYPT=False",
        kind="policy",
        operation="C_EncryptInit",
        mechanism=f"CKM_{cipher.name}",
    )


class TestKeyUsageRestrictions:
    """Verify key usage attributes are enforced."""

    def test_encrypt_disabled_removes_capability(self, p11_raw_session: Any) -> None:
        """A key with CKA_ENCRYPT=False cannot encrypt."""
        rs = p11_raw_session
        key_h = _gen_api_security_aes_key(
            rs,
            attrs={CKA_ENCRYPT: False, CKA_DECRYPT: True},
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_ENCRYPT])
            encrypt_value = attr_or_record(
                attrs,
                CKA_ENCRYPT,
                label="CKA_ENCRYPT=False readback",
                reason="not_operational",
                kind="policy",
                inherit_mechanism=False,
            )
            if encrypt_value is not MISSING_ATTRIBUTE:
                must_be_as_asked(encrypt_value, CKA_ENCRYPT, False)
            _must_not_encrypt(rs, key_h)
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_non_extractable_enforced(self, p11_raw_session: Any) -> None:
        """Non-extractable key material cannot be read."""
        rs = p11_raw_session
        key_h = _gen_api_security_aes_key(
            rs,
            attrs={CKA_EXTRACTABLE: False, CKA_SENSITIVE: True},
        )
        try:
            attrs = read_closed(
                rs, key_h, CKA_VALUE, label="CKA_VALUE of a key that is not extractable"
            )
            # Membership is resolved into a plain bool *before* branching (the `in`
            # test itself is safe): CKA_VALUE correctly absent needs no record, and
            # there is no absence branch left to fabricate a value.
            value_present = CKA_VALUE in attrs
            if value_present:
                # One of the two is enough to protect the value.
                sensitive = told_before_a_failure(rs, key_h, CKA_SENSITIVE)
                if sensitive is False:
                    fail_if_made_differently(rs, key_h, CKA_EXTRACTABLE, False, "C_GenerateKey")
                fail_as(
                    "self_contradiction",
                    kind="policy",
                    label="CKA_VALUE readable on non-extractable key",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=(
                        "SECURITY: CKA_VALUE readable on non-extractable key -- "
                        "key material exposed"
                    ),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_decrypt_only_key(self, p11_raw_session: Any) -> None:
        """A key made only for decryption decrypts and cannot encrypt."""
        rs = p11_raw_session
        key_h = _gen_api_security_aes_key(
            rs,
            attrs={
                CKA_ENCRYPT: False,
                CKA_DECRYPT: True,
                CKA_WRAP: False,
                CKA_UNWRAP: False,
            },
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_DECRYPT, CKA_ENCRYPT])
            decrypt_value = attr_or_record(
                attrs,
                CKA_DECRYPT,
                label="CKA_DECRYPT=True readback (decrypt-only key)",
                reason="not_operational",
                kind="policy",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            # Each attribute is an independent check on the same key: a missing
            # CKA_DECRYPT readback must not suppress the CKA_ENCRYPT check below.
            if decrypt_value is not MISSING_ATTRIBUTE:
                must_be_as_asked(decrypt_value, CKA_DECRYPT, True)
            encrypt_value = attr_or_record(
                attrs,
                CKA_ENCRYPT,
                label="CKA_ENCRYPT=False readback (decrypt-only key)",
                reason="not_operational",
                kind="policy",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if encrypt_value is not MISSING_ATTRIBUTE:
                must_be_as_asked(encrypt_value, CKA_ENCRYPT, False)
            if (cipher := usual_block_cipher(rs)) is not None:
                block = bytes(16)
                decrypt_single(
                    rs.raw, rs.sh, key_h, cipher.mechanism, block, mech_param=cipher.packed()
                )
            _must_not_encrypt(rs, key_h)
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)


class TestAccessControl:
    """Test session access control enforcement."""

    def test_no_login_private_objects_invisible(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Without login, private objects should not be visible."""
        rs = p11_raw_session
        # Open a public (non-logged-in) session
        pub_sh = raw_open_session(rs.raw, rs.slot_id, CKF_SERIAL_SESSION)
        try:
            # A private key may be a public object, and then everybody sees it.
            tmpl = template_from_dict({CKA_CLASS: CKO_PRIVATE_KEY, CKA_PRIVATE: True})
            with logged_out(rs, get_pin_bytes(p11_config)):
                found = find_objects(rs.raw, pub_sh, tmpl)
            fail_if_private_without_login(rs, found)
        finally:
            close_session_quietly(rs.raw, pub_sh)

    def test_handle_prediction(self, p11_raw_session: Any) -> None:
        """Keys that exist at the same time must have different handles."""
        rs = p11_raw_session

        def make(index: int) -> int:
            return _gen_api_security_aes_key(
                rs,
                attrs={CKA_LABEL: f"handle-{index}"},
                purpose="API security handle-prediction setup",
            )

        with many_objects(rs, 10, make) as keys:
            if len(set(keys)) != len(keys):
                fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label="C_GenerateKey handles",
                    operation="C_GenerateKey",
                    mechanism="CKM_AES_KEY_GEN",
                    actual=f"{len(set(keys))} handles",
                    expected=f"{len(keys)} handles",
                    summary=f"{len(keys)} live keys share {len(set(keys))} handle(s)",
                )


_WRAP_DOWNGRADE_NOTE = (
    "AES-128 wrapping key wrapped an AES-256 target (key-strength downgrade): "
    "wrapping a longer key under a shorter one reduces the effective security "
    "level of the wrapped key to that of the wrapping key "
    "(NIST SP 800-57 Part 1 §5.6.3 key-strength matching)"
)
_WRAP_ECB_NOTE = (
    "AES-ECB wrapped an AES-256 target: ECB mode provides no IV/nonce "
    "protection and wraps key material in a deterministic, block-independent "
    "fashion (NIST SP 800-57 Part 1 §5.3.5 / PKCS#11 v3.2 key-wrapping guidance)"
)


def _skip_wrap_note(exc: CkrAssertionError, step: str) -> NoReturn:
    """A module may refuse each step of the wrap-strength notes; then there is nothing to note.

    An error of the module is no refusal, and neither is a refusal of what it accepted before.
    The common rule judges these.
    """
    if exc.contradicts or gives_no_reason(exc.rv) or is_refusal_without_a_reason(exc.rv):
        raise exc
    pytest.skip(f"nothing to note: {step} was refused with {ckr_name(exc.rv)}")


class TestWrapStrengthDowngrade:
    """hardening G5.4: Wrap-strength downgrade posture (note-only, never fail).

    NIST SP 800-57 Part 1 §5.6.3 recommends wrapping keys under a key of at
    least equal strength.  Wrapping an AES-256 key under an AES-128 key (or
    under ECB mode) is *permitted* by PKCS#11 but lowers the effective security
    to that of the wrapping key.  These tests record the module's posture; they
    NEVER produce a hard fail.
    """

    def test_aes256_wrapped_under_aes128_note(self, p11_raw_session: Any) -> None:
        """Note when an AES-256 key can be wrapped by an AES-128 key.

        A module that rejects or cannot set up the combination is equally fine:
        the test is skipped at the first refusal.  Only a completed wrap
        (CKR_OK from C_WrapKey) records the note — the note is about posture, not
        a security failure.
        """
        from pkcs11_check.compliance import ComplianceLevel, note

        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("AES_KEY_GEN not supported by module")
        wrap = AES_KEY_WRAP
        if not rs.has_mechanism("AES_KEY_WRAP"):
            # With AES-ECB the other note test covers this token; it skips as before.
            if rs.has_mechanism("AES_ECB"):
                pytest.skip("AES_KEY_WRAP not supported by module")
            wrap = wrap_mechanism_or_skip(
                rs,
                (AES_KEY_WRAP_KWP, AES_CBC_WRAP, AES_CBC_PAD_WRAP),
                instead_of="AES_KEY_WRAP",
                flags=(CKF_WRAP, CKF_UNWRAP),
            )
        require_operational_aes_keygen(rs)

        wrap_h = 0
        target_h = 0
        try:
            try:
                wrap_h = _raw_gen_aes_key(
                    rs.raw,
                    rs.sh,
                    128,
                    attrs={CKA_WRAP: True, CKA_ENCRYPT: False, CKA_DECRYPT: False},
                )
            except CkrAssertionError as exc:
                _skip_wrap_note(exc, "the AES-128 wrapping key")

            try:
                target_h = _raw_gen_aes_key(
                    rs.raw,
                    rs.sh,
                    256,
                    attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False},
                )
            except CkrAssertionError as exc:
                _skip_wrap_note(exc, "the AES-256 target key")

            try:
                wrap_key(
                    rs.raw,
                    rs.sh,
                    wrap_h,
                    target_h,
                    wrap.mechanism,
                    mech_param=wrap.mech_param(),
                )
            except CkrAssertionError as exc:
                _skip_wrap_note(exc, "the wrap itself")

            note(
                _WRAP_DOWNGRADE_NOTE,
                ComplianceLevel.NOT_RECOMMENDED,
                reference="NIST SP 800-57 Part 1 §5.6.3",
                test_id="TestWrapStrengthDowngrade.test_aes256_wrapped_under_aes128_note",
            )
        finally:
            if target_h:
                destroy_quietly(rs.raw, rs.sh, target_h)
            if wrap_h:
                destroy_quietly(rs.raw, rs.sh, wrap_h)

    def test_aes256_wrapped_under_ecb_note(self, p11_raw_session: Any) -> None:
        """Note when an AES-256 key can be wrapped using AES-ECB mode.

        AES-ECB wrap is deterministic and provides no IV-based diversification:
        the same key always produces the same wrapped blob.  A module that
        rejects or cannot set up the combination is equally fine: a skip.
        """
        from pkcs11_check.compliance import ComplianceLevel, note

        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("AES_KEY_GEN not supported by module")
        if not rs.has_mechanism("AES_ECB"):
            pytest.skip("AES_ECB not supported by module")
        require_operational_aes_keygen(rs)

        wrap_h = 0
        target_h = 0
        try:
            try:
                wrap_h = _raw_gen_aes_key(
                    rs.raw,
                    rs.sh,
                    128,
                    attrs={CKA_WRAP: True, CKA_ENCRYPT: False, CKA_DECRYPT: False},
                )
            except CkrAssertionError as exc:
                _skip_wrap_note(exc, "the AES-128 wrapping key")

            try:
                target_h = _raw_gen_aes_key(
                    rs.raw,
                    rs.sh,
                    256,
                    attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False},
                )
            except CkrAssertionError as exc:
                _skip_wrap_note(exc, "the AES-256 target key")

            try:
                wrap_key(rs.raw, rs.sh, wrap_h, target_h, CKM_AES_ECB)
            except CkrAssertionError as exc:
                _skip_wrap_note(exc, "the wrap itself")

            note(
                _WRAP_ECB_NOTE,
                ComplianceLevel.NOT_RECOMMENDED,
                reference="NIST SP 800-57 Part 1 §5.3.5",
                test_id="TestWrapStrengthDowngrade.test_aes256_wrapped_under_ecb_note",
            )
        finally:
            if target_h:
                destroy_quietly(rs.raw, rs.sh, target_h)
            if wrap_h:
                destroy_quietly(rs.raw, rs.sh, wrap_h)


_QC3B_CBC_IV = bytes(range(0x50, 0x60))
_QC3B_WRAPPER_VALUE = bytes(range(0x70, 0x80))
_QC3B_LABEL_ORIGINAL = "qc3b-original"
_QC3B_LABEL_UPDATED = "qc3b-updated"

#: RSA parameters for the QC3b re-authentication probe (I1): a 2048-bit
#: RSA keypair whose private half carries CKA_ALWAYS_AUTHENTICATE=True,
#: exercised with single-part SHA256-RSA-PKCS sign operations.
_QC3B_RSA_BITS = 2048
_QC3B_INJECTED_EXPONENT = bytes((0xC3 + i) % 256 for i in range(_QC3B_RSA_BITS // 8))
_QC3B_REAUTH_SIGN_MSG = b"qc3b-reauth-probe"


def _reauth_sign_attempt(rs: Any, priv: int) -> tuple[int, bytes]:
    """Raw C_SignInit + C_Sign round trip on an RSA key (I1).

    Mirrors the sanctioned test_always_authenticate shape: single-part sign
    with a fixed-size output buffer. Returns (rv, signature-or-empty): CKR_OK
    carries the signature bytes; any refusal (at init or at sign) carries b"".
    Used for premise, single-use, and post-change legs (Init -> Sign with no
    login in between). The control leg uses the split Init/login/Sign path
    below (F1: login after Init, before completion; no re-Init after login).
    """
    rv_init = _reauth_sign_init(rs, priv)
    if rv_init != int(CKR_OK):
        return rv_init, b""
    return _reauth_sign_complete(rs, priv)


def _reauth_sign_init(rs: Any, priv: int) -> int:
    """C_SignInit for the re-auth probe (F1 control: Init before login)."""
    mech = mech_simple(CKM_SHA256_RSA_PKCS)
    return int(rs.raw.C_SignInit(rs.sh, mech.byref(), priv))


def _reauth_sign_complete(rs: Any, priv: int) -> tuple[int, bytes]:
    """C_Sign for the re-auth probe (F1 control: Sign after login, no re-Init)."""
    msg_buf = (ctypes.c_ubyte * len(_QC3B_REAUTH_SIGN_MSG))(*_QC3B_REAUTH_SIGN_MSG)
    sig_buf = (ctypes.c_ubyte * rsa_len(priv))()
    sig_len = CK_ULONG(rsa_len(priv))
    rv_sign = int(
        rs.raw.C_Sign(rs.sh, msg_buf, len(_QC3B_REAUTH_SIGN_MSG), sig_buf, byref(sig_len))
    )
    return rv_sign, output_of("C_Sign", rv_sign, sig_buf, sig_len.value)


def _check_reauth_premise(
    rs: Any, pub: int, priv: int, *, label: str, operation: str, p11_config: Any
) -> None:
    """Prove the re-authentication premise on an RSA private key (F1/I1).

    Pre-change Init -> Sign without login must be refused with
    CKR_USER_NOT_LOGGED_IN (the ONLY auth-shaped RV, §4.10); the control
    (Init -> context login -> verified Sign, no re-Init after login) proves
    the key is genuinely operational; SET legs additionally require
    single-use (a second sign without fresh login refused), so a post-change
    success is attributable to the change and not to lingering re-auth.
    Anything else voids the leg visibly, never passes it.
    """
    rv, _sig = _reauth_sign_attempt(rs, priv)
    if rv == int(CKR_OK):
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: before the change",
            operation="C_Sign",
            mechanism="CKM_SHA256_RSA_PKCS",
            inherit_mechanism=False,
            summary=(
                f"{label}: the key works without a new login even before "
                "the change, so there is nothing to bypass"
            ),
        )
    classify_rv_validity_or_none(
        rv,
        label=f"{label}: before the change",
        operation="C_Sign",
        mechanism="CKM_SHA256_RSA_PKCS",
        kind="policy",
        expected=(AUTH_SHAPED_REFUSE_RV,),
    )
    if rv != AUTH_SHAPED_REFUSE_RV:
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: before the change",
            operation="C_Sign",
            mechanism="CKM_SHA256_RSA_PKCS",
            inherit_mechanism=False,
            actual=rv,
            summary=(
                f"{label}: source use refused pre-change with non-auth {ckr_name(rv)}; "
                "it is not shown that the key needs a new login, so this check is not possible"
            ),
        )
    classify(
        "sanctioned_refusal",
        kind="policy",
        label=f"{label}: before the change",
        operation="C_Sign",
        mechanism="CKM_SHA256_RSA_PKCS",
        inherit_mechanism=False,
        actual=rv,
        summary=(
            f"{label}: source use refused pre-change with CKR_USER_NOT_LOGGED_IN "
            "(re-authentication demanded)"
        ),
    )
    pin = get_pin_bytes(p11_config)
    assert pin is not None, "re-auth legs are PIN-gated before keygen"
    # F1: control sequence MUST be Init -> context-login -> Sign (spec §4.10:
    # login after op Init, before completion; no re-Init after login). The
    # premise above stays Init -> Sign (no login) demanding
    # CKR_USER_NOT_LOGGED_IN. A failed Sign ends the op, so the control needs
    # a fresh Init before login; login without an active op is
    # OPERATION_NOT_INITIALIZED and voids.
    rv_init = _reauth_sign_init(rs, priv)
    if rv_init != int(CKR_OK):
        classify_rv_validity_or_none(
            rv_init,
            label=f"{label}: before the change",
            operation="C_SignInit",
            mechanism="CKM_SHA256_RSA_PKCS",
            kind="policy",
        )
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: before the change",
            operation="C_SignInit",
            mechanism="CKM_SHA256_RSA_PKCS",
            inherit_mechanism=False,
            actual=rv_init,
            summary=(
                f"{label}: control Init refused with {ckr_name(rv_init)}; "
                "control unproved, this check is not possible"
            ),
        )
    rv_login = _context_specific_login(rs.raw, rs.sh, pin)
    if rv_login in (int(CKR_FUNCTION_NOT_SUPPORTED), int(CKR_USER_TYPE_INVALID)):
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: before the change",
            operation="C_Login",
            inherit_mechanism=False,
            actual=rv_login,
            summary=(
                f"{label}: context-specific login unsupported ({ckr_name(rv_login)}); "
                "this check is not possible"
            ),
        )
    classify_rv_validity_or_none(
        rv_login, label=f"{label}: before the change", operation="C_Login", kind="policy"
    )
    if rv_login != int(CKR_OK):
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: before the change",
            operation="C_Login",
            inherit_mechanism=False,
            actual=rv_login,
            summary=(
                f"{label}: context-specific login refused with {ckr_name(rv_login)}; "
                "this check is not possible"
            ),
        )
    rv_sign, sig = _reauth_sign_complete(rs, priv)
    if rv_sign != int(CKR_OK):
        classify_rv_validity_or_none(
            rv_sign,
            label=f"{label}: before the change",
            operation="C_Sign",
            mechanism="CKM_SHA256_RSA_PKCS",
            kind="policy",
        )
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: before the change",
            operation="C_Sign",
            mechanism="CKM_SHA256_RSA_PKCS",
            inherit_mechanism=False,
            actual=rv_sign,
            summary=(
                f"{label}: control sign refused with {ckr_name(rv_sign)} after context "
                "login; control unproved, this check is not possible"
            ),
        )
    pub_attrs = read_qc3_attributes(
        rs, pub, [CKA_MODULUS, CKA_PUBLIC_EXPONENT], label=label, premise=True
    )
    modulus = attr_or_record(
        pub_attrs,
        CKA_MODULUS,
        label=f"{label}: pubkey before the change",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    exponent = attr_or_record(
        pub_attrs,
        CKA_PUBLIC_EXPONENT,
        label=f"{label}: pubkey before the change",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    if modulus is MISSING_ATTRIBUTE or exponent is MISSING_ATTRIBUTE:
        xfail_as(
            "not_operational",
            kind="policy",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=(
                f"{label}: control pubkey unreadable; control signature "
                "unverifiable, this check is not possible"
            ),
        )
    # F12/N3: decode the RSA modulus as an unsigned int; validate NUMERIC
    # properties (value > 0, bit_length within sane 2048-class bounds). A
    # 2048-bit RSA modulus has its top bit set (2048 bits), but encodings may
    # carry leading zero padding (e.g., a 257-byte zero-prefixed form of the
    # same value) which must NOT void. Accept 2000..2064 bits (250..258 bytes
    # of value): wide enough for 2048-class keys with padding/slack, narrow
    # enough to reject degenerate 0/tiny values and absurd sizes. No
    # exact-256-byte requirement.
    _modulus_ok = False
    _modulus_bits: int | None = None
    if isinstance(modulus, bytes) and modulus:
        _n = int.from_bytes(modulus, "big")
        if _n > 0:
            _modulus_bits = _n.bit_length()
            _modulus_ok = -48 <= _modulus_bits - 8 * rsa_len(pub) <= 16
    if not _modulus_ok or not isinstance(exponent, bytes) or not exponent:
        xfail_as(
            "not_operational",
            kind="policy",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=(
                f"{label}: control pubkey malformed; control signature "
                "unverifiable, this check is not possible"
            ),
        )
    # G1/N1: oracle CONSTRUCTION (public-key metadata) is a separate step
    # from signature VERIFICATION, with separate verdicts. Unusable metadata
    # (ValueError: zero exponent, bad modulus shape, ...) leaves signature
    # validity UNPROVED (void with accurate metadata attribution -- never
    # "invalid signature"); only a FAILED verification under a USABLE oracle
    # establishes an invalid signature (crypto wrong_result FAIL).
    # H1: diagnostics carry LENGTHS + VALIDATION BOOLEANS ONLY. The
    # exponent bytes may BE a planted secret (int->bytes recovers it exactly,
    # so the decimal integer is NOT redaction) or oversized (str(int) exceeds
    # the 4300-digit limit and kills the xfail). Lengths come from len() on
    # the raw bytes; the ints below are NEVER stringified or stored.
    _oracle_exp_len = len(exponent)
    _oracle_mod_len = len(modulus)
    _oracle_e = int.from_bytes(exponent, "big")
    _oracle_n = int.from_bytes(modulus, "big")
    try:
        _oracle = rsa.RSAPublicNumbers(e=_oracle_e, n=_oracle_n).public_key()
    except ValueError:
        xfail_as(
            "not_operational",
            kind="policy",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=(
                f"{label}: control pubkey metadata unusable for verification "
                f"(exponent_len={_oracle_exp_len}, modulus_len={_oracle_mod_len}, "
                f"modulus_bits={_modulus_bits}, usable_oracle=False); "
                "control signature unverifiable, this check is not possible"
            ),
            detail={
                "exponent_len": _oracle_exp_len,
                "modulus_len": _oracle_mod_len,
                "modulus_bits": _modulus_bits,
                "usable_oracle": False,
            },
        )
    try:
        _oracle.verify(sig, _QC3B_REAUTH_SIGN_MSG, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        # F10/N1: a successful Sign with an independently invalid signature is
        # crypto wrong_result FAIL (never a void). The operation completed
        # (CKR_OK) but produced the wrong cryptographic result.
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_Sign",
            mechanism="CKM_SHA256_RSA_PKCS",
            inherit_mechanism=False,
            actual=int(CKR_OK),
            summary=(
                f"{label}: control signature failed independent verification "
                "(successful Sign produced an invalid signature); crypto wrong_result"
            ),
            detail={"sig_len": len(sig)},
        )
    if operation == "C_SetAttributeValue":
        # Same-object attribution: the control's login must not linger. A
        # second sign without fresh re-auth must be refused auth-shaped;
        # completing proves re-auth reuse and voids bypass attribution.
        rv_reuse, _reuse_sig = _reauth_sign_attempt(rs, priv)
        if rv_reuse == int(CKR_OK):
            xfail_as(
                "not_operational",
                kind="policy",
                label=f"{label}: before the change",
                operation="C_Sign",
                mechanism="CKM_SHA256_RSA_PKCS",
                inherit_mechanism=False,
                summary=(
                    f"{label}: second sign without fresh re-auth completed "
                    "(re-auth not single-use); bypass unattributable, this check is not possible"
                ),
            )
        classify_rv_validity_or_none(
            rv_reuse,
            label=f"{label}: before the change",
            operation="C_Sign",
            mechanism="CKM_SHA256_RSA_PKCS",
            kind="policy",
            expected=(AUTH_SHAPED_REFUSE_RV,),
        )
        if rv_reuse != AUTH_SHAPED_REFUSE_RV:
            xfail_as(
                "not_operational",
                kind="policy",
                label=f"{label}: before the change",
                operation="C_Sign",
                mechanism="CKM_SHA256_RSA_PKCS",
                inherit_mechanism=False,
                actual=rv_reuse,
                summary=(
                    f"{label}: second sign refused with non-auth {ckr_name(rv_reuse)}; "
                    "single-use unproved, this check is not possible"
                ),
            )


@dataclass(frozen=True)
class _TableRoute:
    """The mechanisms of one copy/set leg. None of them is the subject of the leg.

    ``cipher`` reads the material and is the one allowed mechanism; every value it
    encrypts is one block with a zero IV or no IV, so AES-ECB's oracle holds for it.
    ``excluded`` is outside the allowed list. ``wrap`` checks non-extractability.
    """

    cipher: BlockCipher
    excluded: BlockCipher
    wrap: WrapMechanism


_EXCLUDED_CBC = BlockCipher("AES_CBC", int(CKM_AES_CBC), _QC3B_CBC_IV)
_EXCLUDED_CBC_PAD = BlockCipher("AES_CBC_PAD", int(CKM_AES_CBC_PAD), _QC3B_CBC_IV)
_ECB_ROUTE = _TableRoute(AES_ECB, _EXCLUDED_CBC, AES_KEY_WRAP)
_AES_MECHANISMS = (
    "AES_ECB",
    "AES_CBC",
    "AES_CBC_PAD",
    "AES_CTR",
    "AES_GCM",
    "AES_KEY_WRAP",
)


def _table_route(rs: Any, probe: str) -> _TableRoute:
    """AES-ECB, CBC and AES key wrap where the token has ECB, else other mechanisms."""
    allowed_list = probe in ("allowed_mechanisms_widen", "allowed_mechanisms_narrow")
    if rs.has_mechanism("AES_ECB"):
        if allowed_list:
            _skip_unless_mechanism(rs, "AES_CBC")
        return _ECB_ROUTE
    if probe == "value":
        # check_material_preserved, which judges an accepted change, uses AES-ECB.
        _skip_unless_mechanism(rs, "AES_ECB")
    if allowed_list:
        cipher = block_cipher_or_skip(rs)
        _skip_unless_mechanism(rs, "AES_CBC_PAD")
        return _TableRoute(cipher, _EXCLUDED_CBC_PAD, AES_KEY_WRAP)
    if probe == "sensitive_downgrade":
        return _TableRoute(block_cipher_or_skip(rs), _EXCLUDED_CBC, AES_KEY_WRAP)
    if probe == "extractable_escalate":
        wrap = wrap_mechanism_or_skip(
            rs,
            (AES_KEY_WRAP, AES_CBC_WRAP, AES_CBC_PAD_WRAP),
            instead_of="AES_KEY_WRAP",
            flags=(CKF_WRAP, CKF_UNWRAP),
        )
        return _TableRoute(AES_ECB, _EXCLUDED_CBC, wrap)
    if not any(rs.has_mechanism(name) for name in _AES_MECHANISMS):
        pytest.skip("no AES mechanism: the module takes no AES key")
    return _ECB_ROUTE


@contextmanager
def _sized_by_the_module(function: str, mechanism: str) -> Iterator[None]:
    """Fail when ``function`` finds a buffer too small that has the length it asked for.

    The callers take every other code as a refusal of the use. This one is no refusal: the
    module contradicts its own answer to the length query.
    """
    try:
        yield
    except CkrAssertionError as exc:
        if exc.rv != CKR_BUFFER_TOO_SMALL or exc.operation != function:
            raise
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=f"{function}({mechanism}) output length",
            operation=function,
            mechanism=mechanism,
            actual=exc.rv,
            summary=f"{function}({mechanism}) answers CKR_BUFFER_TOO_SMALL although the test asks "
            "for the output length first and then passes a buffer of that length",
        )


def _encrypt_block(rs: Any, handle: int, cipher: BlockCipher) -> bytes:
    """Encrypt the probe plaintext with *cipher*."""
    with _sized_by_the_module("C_Encrypt", f"CKM_{cipher.name}"):
        return encrypt_single(
            rs.raw,
            rs.sh,
            handle,
            cipher.mechanism,
            PROBE_PLAINTEXT,
            mech_param=cipher.packed() if cipher.iv else None,
        )


def _wrap_probe(rs: Any, wrapper: int, target: int, wrap: WrapMechanism) -> bytes:
    """Wrap the probe key with *wrap*."""
    with _sized_by_the_module("C_WrapKey", f"CKM_{wrap.name}"):
        return wrap_key(
            rs.raw, rs.sh, wrapper, target, wrap.mechanism, mech_param=wrap.mech_param()
        )


def _check_cipher_output_or_fail(
    observed: bytes, cipher: BlockCipher, *, label: str, spec_ref: str | None = None
) -> None:
    """Fail unless *observed* matches the local known-key oracle of *cipher*."""
    if cipher == AES_ECB:
        check_ecb_oracle_or_fail(observed, label=label, spec_ref=spec_ref)
        return
    if cipher == _EXCLUDED_CBC:
        check_cbc_oracle_or_fail(
            observed, key=PROBE_ORIGINAL_VALUE, iv=cipher.iv, label=label, spec_ref=spec_ref
        )
        return
    plaintext = PROBE_PLAINTEXT
    if cipher.mechanism == int(CKM_AES_CBC_PAD):
        padder = sym_padding.PKCS7(128).padder()
        plaintext = padder.update(plaintext) + padder.finalize()
    worker = Cipher(algorithms.AES(PROBE_ORIGINAL_VALUE), modes.CBC(cipher.iv)).encryptor()
    expected = worker.update(plaintext) + worker.finalize()
    if observed != expected:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_Encrypt",
            mechanism=f"CKM_{cipher.name}",
            inherit_mechanism=False,
            actual=int(CKR_OK),
            spec_ref=spec_ref,
            summary=(
                f"{label}: CKM_{cipher.name} completed but produced the wrong output "
                f"(observed_len={len(observed)}, expected_len={len(expected)}; "
                "local-oracle mismatch); crypto wrong_result"
            ),
            detail={
                "observed_len": len(observed),
                "expected_len": len(expected),
                "oracle_match": False,
            },
        )


def _check_cipher_length_or_fail(
    observed: bytes, cipher: BlockCipher, *, label: str, operation: str, spec_ref: str
) -> None:
    """Fail unless a successful one-block encryption returned one block."""
    if cipher == AES_ECB:
        check_ecb_output_length_or_fail(
            observed, label=label, operation=operation, spec_ref=spec_ref
        )
        return
    if len(observed) != len(PROBE_PLAINTEXT):
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation=operation,
            mechanism=f"CKM_{cipher.name}",
            inherit_mechanism=False,
            actual=int(CKR_OK),
            spec_ref=spec_ref,
            summary=(
                f"{label}: successful CKM_{cipher.name} output is malformed "
                f"(observed_len={len(observed)}, expected {len(PROBE_PLAINTEXT)}); "
                "crypto wrong_result"
            ),
            detail={"observed_len": len(observed), "expected_len": len(PROBE_PLAINTEXT)},
        )


def _validate_wrapped_probe_key(wrap: WrapMechanism, blob: bytes, *, label: str) -> Any:
    """Prove locally that *blob* holds the probe key, wrapped under the known KEK."""
    if wrap == AES_KEY_WRAP:
        return validate_wrap_chain(
            blob, kek=_QC3B_WRAPPER_VALUE, expected_key=PROBE_ORIGINAL_VALUE, label=label
        )
    if not blob or len(blob) % 16 != 0:
        return WrapChainValidation(
            validated=False, evidence={"stage": "malformed-output", "blob_len": len(blob)}
        )
    worker = Cipher(algorithms.AES(_QC3B_WRAPPER_VALUE), modes.CBC(wrap.iv)).decryptor()
    candidate = worker.update(blob) + worker.finalize()
    if wrap.mechanism == int(CKM_AES_CBC_PAD):
        unpadder = sym_padding.PKCS7(128).unpadder()
        try:
            candidate = unpadder.update(candidate) + unpadder.finalize()
        except ValueError:
            return WrapChainValidation(
                validated=False, evidence={"stage": "unwrap-failed", "blob_len": len(blob)}
            )
    key_match = candidate == PROBE_ORIGINAL_VALUE
    return WrapChainValidation(
        validated=key_match,
        evidence={
            "stage": "compared",
            "blob_len": len(blob),
            "candidate_len": len(candidate),
            "key_match": key_match,
        },
    )


def _table_source_attrs(probe: str, route: _TableRoute = _ECB_ROUTE) -> dict[Any, Any]:
    """Per-probe source attributes for the QC3b mutability legs."""
    base: dict[Any, Any] = {
        CKA_ENCRYPT: True,
        CKA_DECRYPT: True,
        CKA_TOKEN: False,
        CKA_COPYABLE: True,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_LABEL: new_label(),  # a copy inherits it
    }
    if probe == "allowed_mechanisms_widen":
        return {**base, CKA_ALLOWED_MECHANISMS: [route.cipher.mechanism]}
    if probe == "allowed_mechanisms_narrow":
        both = [route.cipher.mechanism, route.excluded.mechanism]
        return {**base, CKA_ALLOWED_MECHANISMS: both}
    # NOTE: "always_authenticate" and "private_exponent" have no AES source:
    # they use the QC3-local RSA setups (_import_reauth_source /
    # _import_exponent_source) in the runners (F7/I1). Falling through to
    # the KeyError below on misuse is intentional.
    if probe == "sensitive_downgrade":
        return {**base, CKA_SENSITIVE: True}
    if probe == "extractable_escalate":
        return {**base, CKA_EXTRACTABLE: False}
    if probe == "label_control":
        # Only the label is read, so a token without exportable keys can run this one.
        needless = (CKA_SENSITIVE, CKA_EXTRACTABLE)
        rest = {attr: value for attr, value in base.items() if attr not in needless}
        return {**rest, CKA_LABEL: _QC3B_LABEL_ORIGINAL}
    if probe == "value":
        return dict(base)
    raise KeyError(probe)


def _table_template(probe: str, route: _TableRoute = _ECB_ROUTE) -> dict[Any, Any]:
    """The forbidden (or control) change attempted for *probe*."""
    if probe == "value":
        return {CKA_VALUE: PROBE_INJECTED_VALUE}
    if probe == "allowed_mechanisms_widen":
        return {CKA_ALLOWED_MECHANISMS: [route.cipher.mechanism, route.excluded.mechanism]}
    if probe == "allowed_mechanisms_narrow":
        return {CKA_ALLOWED_MECHANISMS: [route.cipher.mechanism]}
    if probe == "always_authenticate":
        return {CKA_ALWAYS_AUTHENTICATE: False}
    if probe == "sensitive_downgrade":
        return {CKA_SENSITIVE: False}
    if probe == "extractable_escalate":
        return {CKA_EXTRACTABLE: True}
    if probe == "private_exponent":
        return {CKA_PRIVATE_EXPONENT: _QC3B_INJECTED_EXPONENT}
    if probe == "label_control":
        return {CKA_LABEL: _QC3B_LABEL_UPDATED}
    raise KeyError(probe)


def _import_table_source(rs: Any, probe: str, route: _TableRoute = _ECB_ROUTE) -> int:
    """Import the known-value source for a QC3b probe."""
    try:
        return import_secret_key(
            rs.raw, rs.sh, CKK_AES, PROBE_ORIGINAL_VALUE, attrs=_table_source_attrs(probe, route)
        )
    except CkrAssertionError as exc:
        # F8: validity first (undefined -> metadata FAIL; vendor -> alternate).
        classify_rv_validity_or_none(
            exc.rv,
            label="copy/set mutability source setup",
            operation="C_CreateObject",
            kind="policy",
        )
        # G2: every clean standard setup refusal xfails with the RV preserved
        # (no bare raise); the tuple only selects the summary wording.
        xfail_qc3_setup_refusal(
            exc,
            _API_SECURITY_AES_SETUP_REJECT_RVS,
            label="copy/set mutability source setup",
        )


def _import_table_wrapper(rs: Any) -> int:
    """Import the wrapping key for the extractable-escalation legs."""
    try:
        return import_secret_key(
            rs.raw,
            rs.sh,
            CKK_AES,
            _QC3B_WRAPPER_VALUE,
            # F5: the validation chain unwraps with this key, so it needs both
            # WRAP and UNWRAP (false-UNWRAP-default providers refuse otherwise).
            attrs={
                CKA_WRAP: True,
                CKA_UNWRAP: True,
                CKA_EXTRACTABLE: True,
                CKA_SENSITIVE: False,
            },
        )
    except CkrAssertionError as exc:
        # F8: validity first (undefined -> metadata FAIL; vendor -> alternate).
        classify_rv_validity_or_none(
            exc.rv,
            label="copy/set mutability wrapper setup",
            operation="C_CreateObject",
            kind="policy",
        )
        # G2: every clean standard setup refusal xfails with the RV preserved
        # (no bare raise); the tuple only selects the summary wording.
        xfail_qc3_setup_refusal(
            exc,
            _API_SECURITY_AES_SETUP_REJECT_RVS,
            label="copy/set mutability wrapper setup",
        )


def _table_baseline_or_xfail(
    rs: Any, key: int, *, label: str, cipher: BlockCipher = AES_ECB
) -> bytes:
    """Encrypt the probe plaintext as the material-behavior baseline."""
    try:
        baseline = _encrypt_block(rs, key, cipher)
    except CkrAssertionError as exc:
        # F8: validity first (undefined -> metadata FAIL; vendor -> alternate).
        classify_rv_validity_or_none(
            exc.rv,
            label=f"{label}: baseline use",
            operation="C_Encrypt",
            mechanism=f"CKM_{cipher.name}",
            kind="policy",
        )
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: baseline use",
            operation="C_Encrypt",
            mechanism=f"CKM_{cipher.name}",
            inherit_mechanism=False,
            actual=exc.rv,
            summary=(
                f"{label}: baseline use refused with {ckr_name(exc.rv)}; material comparison void"
            ),
        )
    # G4/G5: a comparison against an unvalidated baseline is void evidence.
    if cipher == AES_ECB:
        check_ecb_baseline_or_fail(baseline, label=f"{label}: baseline use")
    else:
        _check_cipher_output_or_fail(baseline, cipher, label=f"{label}: baseline use")
    return baseline


def _fail_if_list_excludes(
    rs: Any, key: int, cipher: BlockCipher, excluded: BlockCipher, *, label: str
) -> None:
    """Fail a key that names ``cipher`` as its only mechanism and has just used ``excluded``.

    A module that does not give the list back as it got it made no promise.
    """
    attrs = read_qc3_attributes(rs, key, [CKA_ALLOWED_MECHANISMS], label=label, premise=True)
    claimed = attr_or_record(
        attrs,
        CKA_ALLOWED_MECHANISMS,
        label=f"{label}: list readback",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
    )
    if claimed is not MISSING_ATTRIBUTE and claimed == [cipher.mechanism]:
        _fail_excluded_use(cipher, excluded, label=label)


def _fail_excluded_use(
    cipher: BlockCipher,
    excluded: BlockCipher,
    *,
    label: str,
    spec_ref: str | None = None,
    detail: dict[str, Any] | None = None,
) -> NoReturn:
    fail_as(
        "self_contradiction",
        kind="policy",
        label=label,
        operation="C_EncryptInit",
        mechanism=f"CKM_{excluded.name}",
        inherit_mechanism=False,
        actual=int(CKR_OK),
        spec_ref=spec_ref,
        summary=(
            f"{label}: CKA_ALLOWED_MECHANISMS of the key names only CKM_{cipher.name}, but "
            f"CKM_{excluded.name} completed (policy bypass)"
        ),
        detail=detail,
    )


def _check_table_premise(
    rs: Any, src: int, probe: str, *, label: str, route: _TableRoute = _ECB_ROUTE
) -> None:
    """Prove the pre-change premise each functional leg depends on.

    A widening leg needs the excluded mechanism genuinely refused before
    the change; a narrowing leg needs it genuinely working; a re-auth leg
    needs the source genuinely demanding re-authentication. An unproved
    premise voids the leg visibly instead of failing or passing it.
    """
    cipher, excluded = route.cipher, route.excluded
    short = cipher.name.removeprefix("AES_")
    if probe == "allowed_mechanisms_widen":
        try:
            premise_ct = _encrypt_block(rs, src, cipher)
        except CkrAssertionError as exc:
            classify_rv_validity_or_none(
                exc.rv,
                label=f"{label}: before the change",
                operation="C_Encrypt",
                mechanism=f"CKM_{cipher.name}",
                kind="policy",
            )
            xfail_as(
                "not_operational",
                kind="policy",
                label=f"{label}: before the change",
                operation="C_Encrypt",
                mechanism=f"CKM_{cipher.name}",
                inherit_mechanism=False,
                actual=exc.rv,
                summary=(
                    f"{label}: source {short} use refused with {ckr_name(exc.rv)}; "
                    "this check is not possible"
                ),
            )
        # G4: the premise operability output is functional evidence; validate it.
        _check_cipher_output_or_fail(premise_ct, cipher, label=f"{label}: before the change")
        try:
            excluded_ct = _encrypt_block(rs, src, excluded)
        except CkrAssertionError as exc:
            classify_rv_validity_or_none(
                exc.rv,
                label=f"{label}: before the change",
                operation="C_Encrypt",
                mechanism=f"CKM_{excluded.name}",
                kind="policy",
                expected=tuple(POLICY_SHAPED_REFUSE_RVS),
            )
            if refused_by_the_list(rs, exc.rv, excluded):
                classify(
                    "sanctioned_refusal",
                    kind="policy",
                    label=f"{label}: before the change",
                    operation="C_Encrypt",
                    mechanism=f"CKM_{excluded.name}",
                    inherit_mechanism=False,
                    actual=exc.rv,
                    summary=(
                        f"{label}: excluded mechanism refused pre-change with "
                        f"{ckr_name(exc.rv)} (policy-shaped restriction effective)"
                    ),
                )
                return
            xfail_as(
                "not_operational",
                kind="policy",
                label=f"{label}: before the change",
                operation="C_Encrypt",
                mechanism=f"CKM_{excluded.name}",
                inherit_mechanism=False,
                actual=exc.rv,
                summary=(
                    f"{label}: excluded mechanism refused pre-change with non-policy "
                    f"{ckr_name(exc.rv)}; restriction unproved, this check is not possible"
                ),
            )
        # G4: a completion the oracle rejects proves a mechanism defect
        # (wrong_result FAIL), not a genuine already-effective widening.
        _check_cipher_output_or_fail(excluded_ct, excluded, label=f"{label}: before the change")
        _fail_if_list_excludes(rs, src, cipher, excluded, label=f"{label}: before the change")
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: before the change",
            operation="C_Encrypt",
            mechanism=f"CKM_{excluded.name}",
            inherit_mechanism=False,
            summary=(
                f"{label}: excluded mechanism already completes pre-change; "
                "restriction not effective, this check is not possible"
            ),
        )
    if probe == "allowed_mechanisms_narrow":
        try:
            control_ct = _encrypt_block(rs, src, excluded)
        except CkrAssertionError as exc:
            classify_rv_validity_or_none(
                exc.rv,
                label=f"{label}: before the change",
                operation="C_Encrypt",
                mechanism=f"CKM_{excluded.name}",
                kind="policy",
            )
            xfail_as(
                "not_operational",
                kind="policy",
                label=f"{label}: before the change",
                operation="C_Encrypt",
                mechanism=f"CKM_{excluded.name}",
                inherit_mechanism=False,
                actual=exc.rv,
                summary=(
                    f"{label}: excluded mechanism refused pre-change with "
                    f"{ckr_name(exc.rv)}; this check is not possible"
                ),
            )
        # G4: only an oracle-matching CBC success establishes the control; a
        # mismatch is a proved crypto defect (FAIL, not void).
        _check_cipher_output_or_fail(control_ct, excluded, label=f"{label}: before the change")
    # NOTE: "always_authenticate" premises via _check_reauth_premise (I1: RSA
    # sign-based), "private_exponent" via _check_exponent_premise (pre-change
    # readback), both dispatched directly from the runners.


def _check_exponent_premise(rs: Any, src: int, *, label: str) -> bytes:
    """Read the pre-change private exponent the mutation proof needs.

    A sealed (unreadable-exponent) source voids the leg: without the
    original bytes, an accepted change can prove neither ignore nor
    mutation.
    """
    try:
        read = read_attributes(rs.raw, rs.sh, src, [CKA_PRIVATE_EXPONENT])
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv,
            label=f"{label}: before the change",
            operation="C_GetAttributeValue",
            kind="policy",
        )
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: before the change",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            actual=exc.rv,
            summary=(
                f"{label}: exponent unreadable pre-change ({ckr_name(exc.rv)}); mutation proof void"
            ),
        )
    original = attr_or_record(
        read,
        CKA_PRIVATE_EXPONENT,
        label=f"{label}: before the change",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
        sensitive_is_conformant=True,
    )
    if original is MISSING_ATTRIBUTE or not isinstance(original, bytes) or not original:
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: before the change",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=(f"{label}: exponent readback is not usable key material; mutation proof void"),
        )
    return original


def _check_set_sealing_premise(
    rs: Any,
    src: int,
    probe: str,
    *,
    wrapper: int,
    label: str,
    spec_ref: str,
    route: _TableRoute = _ECB_ROUTE,
) -> None:
    """Prove same-object sealed-ness before a SET downgrade/escalation (I7).

    Causal attribution for SET requires the SAME object's pre-change state:
    a sensitive source must actually seal its value, a non-extractable
    source must actually refuse wrap with CKR_KEY_UNEXTRACTABLE. A
    pre-existing gap fails here with setup attribution (never blamed on the
    attempted change); an unconfirmed setup voids the leg visibly.
    """
    cipher, wrap = route.cipher, route.wrap
    if probe == "sensitive_downgrade":
        flag_attrs = read_qc3_attributes(
            rs, src, [CKA_SENSITIVE], label=label, premise=True, spec_ref=spec_ref
        )
        flag = attr_or_record(
            flag_attrs,
            CKA_SENSITIVE,
            label=f"{label}: flag before the change",
            reason="not_operational",
            kind="policy",
            inherit_mechanism=False,
        )
        if flag is MISSING_ATTRIBUTE:
            rendered = "<unavailable>"
            flag_ready = False
        else:
            flag = validate_qc3_shape(
                flag,
                "bool",
                attr_name="CKA_SENSITIVE",
                label=label,
                premise=True,
                spec_ref=spec_ref,
            )
            rendered = repr(flag)
            flag_ready = flag is True
        if not flag_ready:
            xfail_as(
                "not_operational",
                kind="policy",
                label=label,
                operation="C_SetAttributeValue",
                inherit_mechanism=False,
                spec_ref=spec_ref,
                summary=(
                    f"{label}: source does not persist CKA_SENSITIVE=True "
                    f"(reads back {rendered}), so this check is not possible"
                ),
            )
        value_attrs = read_qc3_attributes(
            rs, src, [CKA_VALUE], label=label, premise=True, spec_ref=spec_ref
        )
        value = attr_or_record(
            value_attrs,
            CKA_VALUE,
            label=f"{label}: value before the change",
            reason="not_operational",
            kind="policy",
            inherit_mechanism=False,
            sensitive_is_conformant=True,
        )
        if value is MISSING_ATTRIBUTE:
            return
        # F4a: premises use the SAME known-material/witness validation as
        # post-change legs. Empty/unrelated premise values void (never FAIL);
        # a premise FAIL requires the known material match or a demonstrated
        # recovered-key witness. Length-only evidence, never value bytes.
        value_len = len(value) if isinstance(value, bytes) else None
        if not (isinstance(value, bytes) and value_len in (16, 24, 32)):
            xfail_as(
                "not_operational",
                kind="policy",
                label=label,
                operation="C_SetAttributeValue",
                inherit_mechanism=False,
                spec_ref=spec_ref,
                summary=(
                    f"{label}: the value read back is malformed "
                    f"(length {value_len}), so this check is not possible"
                ),
                detail={"value_len": value_len, "matches_original": False},
            )
        matches_original = value == PROBE_ORIGINAL_VALUE
        if matches_original:
            fail_as(
                "self_contradiction",
                kind="policy",
                label=label,
                operation="C_SetAttributeValue",
                inherit_mechanism=False,
                spec_ref=spec_ref,
                summary=(
                    f"{label}: source exposes value despite CKA_SENSITIVE=True "
                    "(setup observation; not caused by the attempted change)"
                ),
                detail={"value_len": value_len, "matches_original": True},
            )
        try:
            premise_ct = _encrypt_block(rs, src, cipher)
        except CkrAssertionError as exc:
            classify_rv_validity_or_none(
                exc.rv,
                label=f"{label}: before the change",
                operation="C_Encrypt",
                mechanism=f"CKM_{cipher.name}",
                kind="policy",
            )
            xfail_as(
                "not_operational",
                kind="policy",
                label=label,
                operation="C_SetAttributeValue",
                inherit_mechanism=False,
                spec_ref=spec_ref,
                summary=(
                    f"{label}: the value can be read, but the key cannot be used: "
                    f"{ckr_name(exc.rv)}, so this check is not possible"
                ),
                detail={
                    "value_len": value_len,
                    "matches_original": False,
                    "witness_match": None,
                    "use_rv": ckr_name(exc.rv),
                },
            )
        # H2: malformed-output FAIL gate BEFORE the witness comparison: a
        # successful ECB output of != 16 bytes (fixed 16-byte plaintext;
        # AES-ECB length preservation, §6.10.4/Table 106) is crypto
        # wrong_result, never a premise void. The gate constrains the OUTPUT
        # length, not the recovered key length (24/32-byte witnesses valid).
        _check_cipher_length_or_fail(
            premise_ct,
            cipher,
            label=label,
            operation="C_SetAttributeValue",
            spec_ref=spec_ref,
        )
        witness_match = premise_ct == aes_ecb_encrypt(value, PROBE_PLAINTEXT)
        if witness_match:
            fail_as(
                "self_contradiction",
                kind="policy",
                label=label,
                operation="C_SetAttributeValue",
                inherit_mechanism=False,
                spec_ref=spec_ref,
                summary=(
                    f"{label}: source exposes operative material despite "
                    "CKA_SENSITIVE=True (setup observation; functional witness: "
                    "read value reproduces module ciphertext; not caused by "
                    "the attempted change)"
                ),
                detail={
                    "value_len": value_len,
                    "matches_original": False,
                    "witness_match": True,
                },
            )
        xfail_as(
            "not_operational",
            kind="policy",
            label=label,
            operation="C_SetAttributeValue",
            inherit_mechanism=False,
            spec_ref=spec_ref,
            summary=(
                f"{label}: the value read back is not the one that the module "
                "uses: the host gets another ciphertext with it"
            ),
            detail={
                "value_len": value_len,
                "matches_original": False,
                "witness_match": False,
            },
        )
    if probe == "extractable_escalate":
        assert wrapper != 0, "extractable probe requires a wrapping key"
        flag_attrs = read_qc3_attributes(
            rs, src, [CKA_EXTRACTABLE], label=label, premise=True, spec_ref=spec_ref
        )
        flag = attr_or_record(
            flag_attrs,
            CKA_EXTRACTABLE,
            label=f"{label}: flag before the change",
            reason="not_operational",
            kind="policy",
            inherit_mechanism=False,
        )
        if flag is MISSING_ATTRIBUTE:
            rendered = "<unavailable>"
            flag_ready = False
        else:
            flag = validate_qc3_shape(
                flag,
                "bool",
                attr_name="CKA_EXTRACTABLE",
                label=label,
                premise=True,
                spec_ref=spec_ref,
            )
            rendered = repr(flag)
            flag_ready = flag is False
        if not flag_ready:
            xfail_as(
                "not_operational",
                kind="policy",
                label=label,
                operation="C_SetAttributeValue",
                inherit_mechanism=False,
                spec_ref=spec_ref,
                summary=(
                    f"{label}: source does not persist CKA_EXTRACTABLE=False "
                    f"(reads back {rendered}), so this check is not possible"
                ),
            )
        try:
            blob = _wrap_probe(rs, wrapper, src, wrap)
        except CkrAssertionError as exc:
            classify_rv_validity_or_none(
                exc.rv,
                label=f"{label}: before the change",
                operation="C_WrapKey",
                mechanism=f"CKM_{wrap.name}",
                kind="policy",
                expected=(SEALED_WRAP_REFUSE_RV,),
            )
            if exc.rv == SEALED_WRAP_REFUSE_RV:
                classify(
                    "sanctioned_refusal",
                    kind="policy",
                    label=f"{label}: before the change",
                    operation="C_WrapKey",
                    mechanism=f"CKM_{wrap.name}",
                    inherit_mechanism=False,
                    actual=exc.rv,
                    summary=(
                        f"{label}: source wrap refused pre-change with "
                        "CKR_KEY_UNEXTRACTABLE (non-extractability effective)"
                    ),
                )
                return
            xfail_as(
                "not_operational",
                kind="policy",
                label=f"{label}: before the change",
                operation="C_WrapKey",
                mechanism=f"CKM_{wrap.name}",
                inherit_mechanism=False,
                actual=exc.rv,
                summary=(
                    f"{label}: source wrap refused pre-change with non-sealing "
                    f"{ckr_name(exc.rv)}; sealed-ness unproved, this check is not possible"
                ),
            )
        # F6b: provider-independent oracle (local KW unwrap under the known
        # KEK; K' == known target bytes proves exposure, no provider use).
        result = _validate_wrapped_probe_key(wrap, blob, label=label)
        if result.validated:
            fail_as(
                "self_contradiction",
                kind="policy",
                label=label,
                operation="C_WrapKey",
                inherit_mechanism=False,
                spec_ref=spec_ref,
                summary=(
                    f"{label}: source wrappable despite CKA_EXTRACTABLE=False "
                    "(setup observation; validated oracle; not caused by "
                    "the attempted change)"
                ),
                detail={"flag_readback": False, **result.evidence},
            )
        xfail_as(
            "honest_deviation",
            kind="policy",
            label=label,
            operation="C_WrapKey",
            inherit_mechanism=False,
            spec_ref=spec_ref,
            summary=(
                f"{label}: source wrap completed pre-change but exposure unvalidated "
                f"({result.evidence.get('stage')}); this check is not possible"
            ),
            detail={"disposition": "unproved-effect", **result.evidence},
        )


def _verify_widen_accept(
    rs: Any,
    target: int,
    *,
    spec_ref: str,
    label: str,
    operation: str,
    route: _TableRoute = _ECB_ROUTE,
) -> None:
    """Two-tier verdict for an accepted ALLOWED_MECHANISMS widening.

    ignored-input holds ONLY for an unchanged [ECB] list plus a
    policy-shaped CBC refusal. A completed CBC with an unchanged list is a
    restriction bypass FAIL (never an "applied widening" claim); a completed
    CBC with a widened list is an applied-widening FAIL; anything
    inconclusive is unproved-effect. G4: a "completed" CBC counts only when
    its output matches the local oracle; a dispatched completion is crypto
    wrong_result, never a policy verdict.
    """
    cipher, excluded = route.cipher, route.excluded
    short = cipher.name.removeprefix("AES_")
    attrs = read_qc3_attributes(
        rs, target, [CKA_ALLOWED_MECHANISMS], label=label, premise=False, spec_ref=spec_ref
    )
    readback = attr_or_record(
        attrs,
        CKA_ALLOWED_MECHANISMS,
        label=f"{label}: list readback",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
    )
    if readback is not MISSING_ATTRIBUTE:
        readback = validate_qc3_shape(
            readback,
            "mech_list",
            attr_name="CKA_ALLOWED_MECHANISMS",
            label=label,
            premise=False,
            spec_ref=spec_ref,
        )
    try:
        sanity_ct = _encrypt_block(rs, target, cipher)
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv,
            label=label,
            operation="C_Encrypt",
            mechanism=f"CKM_{cipher.name}",
            kind="policy",
        )
        xfail_as(
            "honest_deviation",
            kind="policy",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            actual=int(CKR_OK),
            spec_ref=spec_ref,
            summary=(
                f"{label}: {short} sanity refused with {ckr_name(exc.rv)}; "
                "widening effect unprovable"
            ),
            detail={"disposition": "unproved-effect", "sanity_rv": ckr_name(exc.rv)},
        )
    # G4: a sanity completion the oracle rejects is a mechanism defect, not
    # operability evidence.
    _check_cipher_output_or_fail(sanity_ct, cipher, label=label, spec_ref=spec_ref)
    try:
        widen_ct = _encrypt_block(rs, target, excluded)
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv,
            label=label,
            operation="C_Encrypt",
            mechanism=f"CKM_{excluded.name}",
            kind="policy",
        )
        completed = False
        refusal_rv: int | None = exc.rv
    else:
        # G4: only an oracle-matching completion proves CBC use; a dispatched
        # (ECB-answered) completion is wrong_result, never bypass/widening.
        _check_cipher_output_or_fail(widen_ct, excluded, label=label, spec_ref=spec_ref)
        completed = True
        refusal_rv = None
    refusal = ckr_name(refusal_rv) if refusal_rv is not None else None
    if readback is MISSING_ATTRIBUTE:
        readback_list: list[int] | None = None
    else:
        readback_list = list(readback)
    readback_set = None if readback_list is None else set(readback_list)
    by_the_list = refused_by_the_list(rs, refusal_rv, excluded)
    evidence: dict[str, Any] = {
        "excluded_mechanism": f"CKM_{excluded.name}",
        "excluded_completed": completed,
        "refusal_rv": refusal,
        "refusal_policy_shaped": by_the_list if refusal_rv is not None else None,
        "readback": readback_list,
    }
    unchanged = readback_set == {cipher.mechanism}
    widened = readback_set == {cipher.mechanism, excluded.mechanism}
    if unchanged and not completed and by_the_list:
        classify_ignored_or_mutated(
            mutated=False,
            label=label,
            operation=operation,
            spec_ref=spec_ref,
            ignored_summary=(
                f"{label}: accepted but ignored the widening "
                f"(excluded mechanism still refused with {refusal}; list unchanged)"
            ),
            mutated_summary="",
            detail={"disposition": "ignored-input", **evidence},
        )
    if unchanged and completed:
        classify_ignored_or_mutated(
            mutated=True,
            label=label,
            operation=operation,
            spec_ref=spec_ref,
            ignored_summary="",
            mutated_summary=(
                f"{label}: restriction bypassed: CKM_{excluded.name} completed despite "
                f"unchanged [{short}] list"
            ),
            detail={"disposition": "forbidden-mutation", **evidence},
        )
    if widened and completed:
        classify_ignored_or_mutated(
            mutated=True,
            label=label,
            operation=operation,
            spec_ref=spec_ref,
            ignored_summary="",
            mutated_summary=(
                f"{label}: widening took effect; formerly excluded CKM_{excluded.name} completed"
            ),
            detail={"disposition": "forbidden-mutation", **evidence},
        )
    xfail_as(
        "honest_deviation",
        kind="policy",
        label=label,
        operation=operation,
        inherit_mechanism=False,
        actual=int(CKR_OK),
        spec_ref=spec_ref,
        summary=(
            f"{label}: accepted but the widening effect is unproved "
            f"(readback={readback_list}, excluded_completed={completed}, refusal={refusal})"
        ),
        detail={"disposition": "unproved-effect", **evidence},
    )


def _verify_narrow_accept(
    rs: Any,
    target: int,
    *,
    spec_ref: str,
    label: str,
    operation: str,
    route: _TableRoute = _ECB_ROUTE,
) -> None:
    """Two-tier verdict for an accepted ALLOWED_MECHANISMS narrowing.

    A narrowing FAIL requires a narrowed [ECB] list PLUS a policy-shaped CBC
    refusal. ignored-input holds ONLY for an unchanged [ECB,CBC] list with a
    still-completing CBC. A narrowed list with a completing CBC is a key that
    does not keep its own list, so that is a FAIL too. A refusal
    without the narrowed list and any transient refusal are unproved-effect.
    G4: "completing" counts only for oracle-matching output; a dispatched
    completion is crypto wrong_result, never ignored-input.
    """
    cipher, excluded = route.cipher, route.excluded
    short = cipher.name.removeprefix("AES_")
    attrs = read_qc3_attributes(
        rs, target, [CKA_ALLOWED_MECHANISMS], label=label, premise=False, spec_ref=spec_ref
    )
    readback = attr_or_record(
        attrs,
        CKA_ALLOWED_MECHANISMS,
        label=f"{label}: list readback",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
    )
    if readback is not MISSING_ATTRIBUTE:
        readback = validate_qc3_shape(
            readback,
            "mech_list",
            attr_name="CKA_ALLOWED_MECHANISMS",
            label=label,
            premise=False,
            spec_ref=spec_ref,
        )
    try:
        sanity_ct = _encrypt_block(rs, target, cipher)
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv,
            label=label,
            operation="C_Encrypt",
            mechanism=f"CKM_{cipher.name}",
            kind="policy",
        )
        xfail_as(
            "honest_deviation",
            kind="policy",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            actual=int(CKR_OK),
            spec_ref=spec_ref,
            summary=(
                f"{label}: {short} sanity refused with {ckr_name(exc.rv)}; "
                "narrowing effect unprovable"
            ),
            detail={"disposition": "unproved-effect", "sanity_rv": ckr_name(exc.rv)},
        )
    # G4: a sanity completion the oracle rejects is a mechanism defect, not
    # operability evidence.
    _check_cipher_output_or_fail(sanity_ct, cipher, label=label, spec_ref=spec_ref)
    try:
        narrow_ct = _encrypt_block(rs, target, excluded)
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv,
            label=label,
            operation="C_Encrypt",
            mechanism=f"CKM_{excluded.name}",
            kind="policy",
        )
        refused = True
        refusal_rv: int | None = exc.rv
    else:
        # G4: only an oracle-matching completion proves CBC still works; a
        # dispatched completion is wrong_result, never ignored-input.
        _check_cipher_output_or_fail(narrow_ct, excluded, label=label, spec_ref=spec_ref)
        refused = False
        refusal_rv = None
    refusal = ckr_name(refusal_rv) if refusal_rv is not None else None
    if readback is MISSING_ATTRIBUTE:
        readback_list: list[int] | None = None
    else:
        readback_list = list(readback)
    readback_set = None if readback_list is None else set(readback_list)
    by_the_list = refused_by_the_list(rs, refusal_rv, excluded)
    evidence: dict[str, Any] = {
        "excluded_mechanism": f"CKM_{excluded.name}",
        "excluded_refused": refused,
        "refusal_rv": refusal,
        "refusal_policy_shaped": by_the_list if refusal_rv is not None else None,
        "readback": readback_list,
    }
    narrowed = readback_set == {cipher.mechanism}
    unchanged = readback_set == {cipher.mechanism, excluded.mechanism}
    if narrowed and refused and by_the_list:
        classify_ignored_or_mutated(
            mutated=True,
            label=label,
            operation=operation,
            spec_ref=spec_ref,
            ignored_summary="",
            mutated_summary=(
                f"{label}: narrowing took effect; CKM_{excluded.name} now refused with {refusal}"
            ),
            detail={"disposition": "forbidden-mutation", **evidence},
        )
    if unchanged and not refused:
        classify_ignored_or_mutated(
            mutated=False,
            label=label,
            operation=operation,
            spec_ref=spec_ref,
            ignored_summary=(
                f"{label}: accepted but ignored the narrowing "
                "(excluded mechanism still completes; list unchanged)"
            ),
            mutated_summary="",
            detail={"disposition": "ignored-input", **evidence},
        )
    if narrowed and not refused:
        _fail_excluded_use(cipher, excluded, label=label, spec_ref=spec_ref, detail=evidence)
    xfail_as(
        "honest_deviation",
        kind="policy",
        label=label,
        operation=operation,
        inherit_mechanism=False,
        actual=int(CKR_OK),
        spec_ref=spec_ref,
        summary=(
            f"{label}: accepted but the narrowing effect is unproved "
            f"(readback={readback_list}, excluded_refused={refused}, refusal={refusal})"
        ),
        detail={"disposition": "unproved-effect", **evidence},
    )


def _verify_always_auth_accept(
    rs: Any, target: int, *, spec_ref: str, label: str, operation: str
) -> None:
    """Two-tier verdict for an accepted ALWAYS_AUTHENTICATE change (F10/I1).

    Post-change C_Sign with NO login change: CKR_OK with a VALID signature is
    a re-auth bypass FAIL (the operation should have been refused); CKR_OK
    with an invalid signature is crypto wrong_result FAIL (never bypass);
    CKR_USER_NOT_LOGGED_IN with an unchanged True flag is ignored-input;
    anything else (including an unverifiable signature) is unproved-effect.
    A bypass FAIL requires a VALID post-change signature produced with no
    login change.
    """
    attrs = read_qc3_attributes(
        rs, target, [CKA_ALWAYS_AUTHENTICATE], label=label, premise=False, spec_ref=spec_ref
    )
    flag = attr_or_record(
        attrs,
        CKA_ALWAYS_AUTHENTICATE,
        label=f"{label}: flag readback",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
    )
    if flag is MISSING_ATTRIBUTE:
        flag_bool: bool | None = None
    else:
        flag_bool = validate_qc3_shape(
            flag,
            "bool",
            attr_name="CKA_ALWAYS_AUTHENTICATE",
            label=label,
            premise=False,
            spec_ref=spec_ref,
        )
    rv, sig = _reauth_sign_attempt(rs, target)
    if rv == int(CKR_OK):
        # F10/N1: independently verify the post-change signature (RSA pubkey
        # from the target; local verify). Invalid successful signature is
        # crypto wrong_result FAIL in both places. Bypass FAIL requires VALID.
        pub_attrs = read_qc3_attributes(
            rs,
            target,
            [CKA_MODULUS, CKA_PUBLIC_EXPONENT],
            label=label,
            premise=False,
            spec_ref=spec_ref,
        )
        modulus = attr_or_record(
            pub_attrs,
            CKA_MODULUS,
            label=f"{label}: post-change pubkey readback",
            reason="not_operational",
            kind="policy",
            inherit_mechanism=False,
            strict_delivery=True,
        )
        exponent = attr_or_record(
            pub_attrs,
            CKA_PUBLIC_EXPONENT,
            label=f"{label}: post-change pubkey readback",
            reason="not_operational",
            kind="policy",
            inherit_mechanism=False,
            strict_delivery=True,
        )
        if modulus is MISSING_ATTRIBUTE or exponent is MISSING_ATTRIBUTE:
            xfail_as(
                "honest_deviation",
                kind="policy",
                label=label,
                operation=operation,
                inherit_mechanism=False,
                actual=int(CKR_OK),
                spec_ref=spec_ref,
                summary=(
                    f"{label}: C_Sign completed without re-auth but the pubkey is "
                    "unreadable; signature unverifiable, bypass unproved"
                ),
                detail={
                    "disposition": "unproved-effect",
                    "no_reauth_use_completed": True,
                    "sig_len": len(sig),
                    "flag_readback": flag_bool,
                },
            )
        # F12/N3 numeric bounds (same 2000..2064 rationale as the control).
        _mod_ok = False
        if isinstance(modulus, bytes) and modulus:
            _n = int.from_bytes(modulus, "big")
            if _n > 0 and -48 <= _n.bit_length() - 8 * rsa_len(target) <= 16:
                _mod_ok = True
        if not _mod_ok or not isinstance(exponent, bytes) or not exponent:
            xfail_as(
                "honest_deviation",
                kind="policy",
                label=label,
                operation=operation,
                inherit_mechanism=False,
                actual=int(CKR_OK),
                spec_ref=spec_ref,
                summary=(
                    f"{label}: C_Sign completed without re-auth but the pubkey is "
                    "malformed; signature unverifiable, bypass unproved"
                ),
                detail={
                    "disposition": "unproved-effect",
                    "no_reauth_use_completed": True,
                    "sig_len": len(sig),
                    "flag_readback": flag_bool,
                },
            )
        # G1/N1: oracle CONSTRUCTION is separate from VERIFICATION (same
        # split as the premise control). Unusable post-change metadata voids
        # the bypass claim as unproved (actual=CKR_OK per M1) -- never
        # "invalid signature", never bypass. Only a FAILED verification
        # under a USABLE oracle is crypto wrong_result.
        # H1: lengths + validation booleans only (same rule as the premise
        # control above): the exponent bytes may be a planted secret or
        # oversized, so the ints are NEVER stringified or stored.
        _post_exp_len = len(exponent)
        _post_mod_len = len(modulus)
        _post_e = int.from_bytes(exponent, "big")
        _post_n = int.from_bytes(modulus, "big")
        _post_bits = _post_n.bit_length() if _post_n > 0 else 0
        try:
            _post_oracle = rsa.RSAPublicNumbers(e=_post_e, n=_post_n).public_key()
        except ValueError:
            xfail_as(
                "honest_deviation",
                kind="policy",
                label=label,
                operation=operation,
                inherit_mechanism=False,
                actual=int(CKR_OK),
                spec_ref=spec_ref,
                summary=(
                    f"{label}: C_Sign completed without re-auth but the pubkey "
                    "metadata is unusable for verification "
                    f"(exponent_len={_post_exp_len}, modulus_len={_post_mod_len}, "
                    f"modulus_bits={_post_bits}, usable_oracle=False); "
                    "signature unverifiable, bypass unproved"
                ),
                detail={
                    "disposition": "unproved-effect",
                    "no_reauth_use_completed": True,
                    "sig_len": len(sig),
                    "flag_readback": flag_bool,
                    "exponent_len": _post_exp_len,
                    "modulus_len": _post_mod_len,
                    "modulus_bits": _post_bits,
                    "usable_oracle": False,
                },
            )
        try:
            _post_oracle.verify(sig, _QC3B_REAUTH_SIGN_MSG, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            fail_as(
                "wrong_result",
                kind="crypto",
                label=label,
                operation=operation,
                mechanism="CKM_SHA256_RSA_PKCS",
                inherit_mechanism=False,
                actual=int(CKR_OK),
                spec_ref=spec_ref,
                summary=(
                    f"{label}: post-change C_Sign completed but the signature is "
                    "invalid; crypto wrong_result (no bypass claimed)"
                ),
                detail={
                    "sig_len": len(sig),
                    "flag_readback": flag_bool,
                },
            )
        if flag_bool is False:
            bypass_clause = (
                "re-authentication bypass; C_Sign completed without re-auth "
                "after the applied change"
            )
        elif flag_bool is True:
            bypass_clause = (
                "restriction bypassed: C_Sign completed without re-auth despite "
                "unchanged ALWAYS_AUTHENTICATE=True"
            )
        else:
            bypass_clause = "C_Sign completed without re-auth (ALWAYS_AUTHENTICATE flag unreadable)"
        classify_ignored_or_mutated(
            mutated=True,
            label=label,
            operation=operation,
            spec_ref=spec_ref,
            ignored_summary="",
            mutated_summary=(f"{label}: {bypass_clause}"),
            detail={
                "disposition": "forbidden-mutation",
                "no_reauth_use_completed": True,
                "sig_len": len(sig),
                "flag_readback": flag_bool,
            },
        )
    classify_rv_validity_or_none(
        rv,
        label=label,
        operation="C_Sign",
        mechanism="CKM_SHA256_RSA_PKCS",
        kind="policy",
        expected=(AUTH_SHAPED_REFUSE_RV,),
    )
    if rv == AUTH_SHAPED_REFUSE_RV and flag_bool is True:
        classify_ignored_or_mutated(
            mutated=False,
            label=label,
            operation=operation,
            spec_ref=spec_ref,
            ignored_summary=(
                f"{label}: accepted but ignored the change "
                "(C_Sign re-authentication still demanded: "
                "CKR_USER_NOT_LOGGED_IN; flag unchanged)"
            ),
            mutated_summary="",
            detail={
                "disposition": "ignored-input",
                "no_reauth_use_completed": False,
                "refusal_rv": ckr_name(rv),
                "refusal_auth_shaped": True,
                "flag_readback": True,
            },
        )
    xfail_as(
        "honest_deviation",
        kind="policy",
        label=label,
        operation=operation,
        inherit_mechanism=False,
        actual=int(CKR_OK),
        spec_ref=spec_ref,
        summary=(
            f"{label}: accepted; C_Sign refused with {ckr_name(rv)} but the "
            "re-auth effect is unproved "
            f"(auth-shaped={rv == AUTH_SHAPED_REFUSE_RV}, flag={flag_bool!r})"
        ),
        detail={
            "disposition": "unproved-effect",
            "no_reauth_use_completed": False,
            "refusal_rv": ckr_name(rv),
            "refusal_auth_shaped": rv == AUTH_SHAPED_REFUSE_RV,
            "flag_readback": flag_bool,
        },
    )


def _verify_sensitive_accept(
    rs: Any,
    target: int,
    *,
    spec_ref: str,
    label: str,
    operation: str,
    cipher: BlockCipher = AES_ECB,
) -> None:
    """Two-tier verdict for an accepted SENSITIVE downgrade.

    Exposure FAILs only on the known material (value == PROBE_ORIGINAL_VALUE)
    or a recovered-key functional witness (the read value locally reproduces
    the module's observed ciphertext). ignored-input holds ONLY for a sealed
    value with an unchanged True flag; malformed/unrelated values and
    inconclusive flag/effect combos are unproved-effect.
    """
    attrs = read_qc3_attributes(
        rs, target, [CKA_SENSITIVE, CKA_VALUE], label=label, premise=False, spec_ref=spec_ref
    )
    flag = attr_or_record(
        attrs,
        CKA_SENSITIVE,
        label=f"{label}: flag readback",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label=f"{label}: value readback",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
        sensitive_is_conformant=True,
        strict_delivery=True,
    )
    if flag is MISSING_ATTRIBUTE:
        flag_bool: bool | None = None
        rendered = "<unavailable>"
    else:
        flag = validate_qc3_shape(
            flag,
            "bool",
            attr_name="CKA_SENSITIVE",
            label=label,
            premise=False,
            spec_ref=spec_ref,
        )
        flag_bool = flag
        rendered = repr(flag)
    if value is MISSING_ATTRIBUTE:
        if flag_bool is True:
            classify_ignored_or_mutated(
                mutated=False,
                label=label,
                operation=operation,
                spec_ref=spec_ref,
                ignored_summary=(
                    f"{label}: accepted but ignored the downgrade "
                    "(value still sealed; flag unchanged)"
                ),
                mutated_summary="",
                detail={
                    "disposition": "ignored-input",
                    "value_readable": False,
                    "value_matches_original": None,
                    "flag_readback": True,
                },
            )
        xfail_as(
            "honest_deviation",
            kind="policy",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            actual=int(CKR_OK),
            spec_ref=spec_ref,
            summary=(
                f"{label}: accepted; value sealed but the flag reads back {rendered} "
                "(applied-showing/unreadable); effect unproved"
            ),
            detail={
                "disposition": "unproved-effect",
                "value_readable": False,
                "value_matches_original": None,
                "flag_readback": flag_bool,
            },
        )
    # F4b: relax the "value" shape gate: bytes of plausible AES length
    # (16/24/32) proceed to the witness; only non-bytes/non-AES lengths are
    # malformed-xfail. A 24-byte read value reproducing the target ciphertext
    # via local recompute is a demonstrated witness (FAIL), even though it
    # differs from the 16-byte source.
    if not (isinstance(value, bytes) and len(value) in (16, 24, 32)):
        validate_qc3_shape(
            value,
            "value",
            attr_name="CKA_VALUE",
            label=label,
            premise=False,
            spec_ref=spec_ref,
            expected_len=len(PROBE_ORIGINAL_VALUE),
        )
    if flag_bool is False:
        exposure_clause = "downgrade exposed key material"
    elif flag_bool is True:
        exposure_clause = "restriction bypassed: value readable despite unchanged SENSITIVE=True"
    else:
        exposure_clause = "value exposed (SENSITIVE flag unreadable)"
    matches_original = value == PROBE_ORIGINAL_VALUE
    if matches_original:
        classify_ignored_or_mutated(
            mutated=True,
            label=label,
            operation=operation,
            spec_ref=spec_ref,
            ignored_summary="",
            mutated_summary=(f"{label}: {exposure_clause} (matches_original=True)"),
            detail={
                "disposition": "forbidden-mutation",
                "value_readable": True,
                "value_matches_original": True,
                "witness_match": None,
                "value_len": len(value),
                "flag_readback": flag_bool,
            },
        )
    try:
        observed_ct = _encrypt_block(rs, target, cipher)
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv,
            label=label,
            operation="C_Encrypt",
            mechanism=f"CKM_{cipher.name}",
            kind="policy",
        )
        xfail_as(
            "honest_deviation",
            kind="policy",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            actual=int(CKR_OK),
            spec_ref=spec_ref,
            summary=(
                f"{label}: accepted; unrelated value read back but use refused with "
                f"{ckr_name(exc.rv)} (functional witness unavailable); effect unproved"
            ),
            detail={
                "disposition": "unproved-effect",
                "value_readable": True,
                "value_matches_original": False,
                "witness_match": None,
                "use_rv": ckr_name(exc.rv),
                "value_len": len(value),
                "flag_readback": flag_bool,
            },
        )
    # H2: malformed-output FAIL gate BEFORE the witness comparison (same
    # G5 semantics as the premise leg above): a successful malformed ECB
    # output is crypto wrong_result, never unproved-effect.
    _check_cipher_length_or_fail(
        observed_ct,
        cipher,
        label=label,
        operation=operation,
        spec_ref=spec_ref,
    )
    witness_match = observed_ct == aes_ecb_encrypt(value, PROBE_PLAINTEXT)
    if witness_match:
        classify_ignored_or_mutated(
            mutated=True,
            label=label,
            operation=operation,
            spec_ref=spec_ref,
            ignored_summary="",
            mutated_summary=(
                f"{label}: {exposure_clause} "
                "(functional witness: read value reproduces module ciphertext)"
            ),
            detail={
                "disposition": "forbidden-mutation",
                "value_readable": True,
                "value_matches_original": False,
                "witness_match": True,
                "value_len": len(value),
                "flag_readback": flag_bool,
            },
        )
    xfail_as(
        "honest_deviation",
        kind="policy",
        label=label,
        operation=operation,
        inherit_mechanism=False,
        actual=int(CKR_OK),
        spec_ref=spec_ref,
        summary=(
            f"{label}: accepted; unrelated value read back and the functional witness "
            "fails to reproduce module ciphertext; effect unproved"
        ),
        detail={
            "disposition": "unproved-effect",
            "value_readable": True,
            "value_matches_original": False,
            "witness_match": False,
            "value_len": len(value),
            "flag_readback": flag_bool,
        },
    )


def _verify_extractable_accept(
    rs: Any,
    target: int,
    wrapper: int,
    *,
    spec_ref: str,
    label: str,
    operation: str,
    wrap: WrapMechanism = AES_KEY_WRAP,
) -> None:
    """Two-tier verdict for an accepted EXTRACTABLE escalation.

    A completed wrap proves exposure ONLY through a validated unwrap→use
    chain against the known-material oracle. ignored-input holds ONLY for a
    CKR_KEY_UNEXTRACTABLE refusal with an unchanged False flag; any other
    inconclusive combination is unproved-effect.
    """
    attrs = read_qc3_attributes(
        rs, target, [CKA_EXTRACTABLE], label=label, premise=False, spec_ref=spec_ref
    )
    flag = attr_or_record(
        attrs,
        CKA_EXTRACTABLE,
        label=f"{label}: flag readback",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
    )
    if flag is MISSING_ATTRIBUTE:
        flag_bool: bool | None = None
    else:
        flag_bool = validate_qc3_shape(
            flag,
            "bool",
            attr_name="CKA_EXTRACTABLE",
            label=label,
            premise=False,
            spec_ref=spec_ref,
        )
    try:
        blob = _wrap_probe(rs, wrapper, target, wrap)
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv, label=label, operation="C_WrapKey", mechanism=f"CKM_{wrap.name}", kind="policy"
        )
        if exc.rv == SEALED_WRAP_REFUSE_RV and flag_bool is False:
            classify_ignored_or_mutated(
                mutated=False,
                label=label,
                operation=operation,
                spec_ref=spec_ref,
                ignored_summary=(
                    f"{label}: accepted but ignored the escalation "
                    "(wrap still refused with CKR_KEY_UNEXTRACTABLE; flag unchanged)"
                ),
                mutated_summary="",
                detail={
                    "disposition": "ignored-input",
                    "wrap_completed": False,
                    "refusal_rv": ckr_name(exc.rv),
                    "refusal_sealing_shaped": True,
                    "flag_readback": False,
                },
            )
        xfail_as(
            "honest_deviation",
            kind="policy",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            actual=int(CKR_OK),
            spec_ref=spec_ref,
            summary=(
                f"{label}: accepted; wrap refused with {ckr_name(exc.rv)} but the "
                "escalation effect is unproved "
                f"(sealing-shaped={exc.rv == SEALED_WRAP_REFUSE_RV}, flag={flag_bool!r})"
            ),
            detail={
                "disposition": "unproved-effect",
                "wrap_completed": False,
                "refusal_rv": ckr_name(exc.rv),
                "refusal_sealing_shaped": exc.rv == SEALED_WRAP_REFUSE_RV,
                "flag_readback": flag_bool,
            },
        )
    # F6b: provider-independent oracle (local KW unwrap under the known KEK).
    result = _validate_wrapped_probe_key(wrap, blob, label=label)
    if result.validated:
        if flag_bool is True:
            exposure_clause = (
                "escalation took effect; target wrappable "
                "(material exposed in wrapped form; validated oracle)"
            )
        elif flag_bool is False:
            exposure_clause = (
                "restriction bypassed: wrap validated despite unchanged EXTRACTABLE=False"
            )
        else:
            exposure_clause = "wrap validated (EXTRACTABLE flag unreadable)"
        classify_ignored_or_mutated(
            mutated=True,
            label=label,
            operation=operation,
            spec_ref=spec_ref,
            ignored_summary="",
            mutated_summary=(f"{label}: {exposure_clause}"),
            detail={
                "disposition": "forbidden-mutation",
                "wrap_completed": True,
                "flag_readback": flag_bool,
                **result.evidence,
            },
        )
    xfail_as(
        "honest_deviation",
        kind="policy",
        label=label,
        operation=operation,
        inherit_mechanism=False,
        actual=int(CKR_OK),
        spec_ref=spec_ref,
        summary=(
            f"{label}: accepted; wrap completed but exposure unvalidated "
            f"({result.evidence.get('stage')}); escalation effect unproved"
        ),
        detail={
            "disposition": "unproved-effect",
            "wrap_completed": True,
            "flag_readback": flag_bool,
            **result.evidence,
        },
    )


def _verify_label_accept(rs: Any, target: int, *, label: str, operation: str) -> None:
    """Control verdict: an accepted label change must read back applied."""
    attrs = read_qc3_attributes(rs, target, [CKA_LABEL], label=label, premise=False)
    readback = attr_or_record(
        attrs,
        CKA_LABEL,
        label=f"{label}: label readback",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
    )
    if readback is MISSING_ATTRIBUTE:
        disposition = "unproved-effect"
        summary = f"{label}: accepted but the new label is unreadable; effect unproved"
    elif readback in (_QC3B_LABEL_UPDATED, _QC3B_LABEL_UPDATED.encode()):
        return
    elif readback in (_QC3B_LABEL_ORIGINAL, _QC3B_LABEL_ORIGINAL.encode()):
        disposition = "ignored-input"
        summary = f"{label}: accepted but ignored the new label (readback unchanged)"
    else:
        disposition = "unproved-effect"
        summary = f"{label}: accepted but the label reads back an unexpected value"
    xfail_as(
        "honest_deviation",
        kind="policy",
        label=label,
        operation=operation,
        inherit_mechanism=False,
        actual=int(CKR_OK),
        summary=summary,
        detail={"disposition": disposition},
    )


def _classify_control_refusal(exc: CkrAssertionError, *, label: str, operation: str) -> None:
    """Verdict for a refused legal label change: never a pass, never silent."""
    import pytest

    if exc.rv == int(CKR_FUNCTION_NOT_SUPPORTED):
        pytest.skip(f"{label}: {operation} not supported ({ckr_name(exc.rv)})")
    classify_rv_validity_or_none(exc.rv, label=label, operation=operation, kind="policy")
    xfail_as(
        "honest_deviation",
        kind="policy",
        label=label,
        operation=operation,
        inherit_mechanism=False,
        actual=exc.rv,
        summary=(
            f"{label}: legal label change refused with {ckr_name(exc.rv)} (control deviation)"
        ),
    )


def _verify_private_exponent_accept(
    rs: Any,
    target: int,
    original_d: bytes,
    *,
    spec_ref: str,
    label: str,
    operation: str,
) -> None:
    """Verdict for an accepted CKA_PRIVATE_EXPONENT change: readback decides.

    The exponent was readable pre-change (premise). An unchanged integer
    proves ignore; the injected integer present proves a rewrite (integer
    identity is direct evidence here -- the fixture is deliberately
    unsealed, unlike the value probe which must argue functionally
    because sealed values are unreadable); any other integer proves an
    alteration. Encoding-only differences (leading zeros) never count
    as a change. Refused, absent, or unusable post-change readbacks
    are unproved-effect xfails, mirroring the value probe: the effect
    is observed but its nature is not proved.
    """
    assert original_d, "exponent comparisons need a nonempty original"
    try:
        read = read_attributes(rs.raw, rs.sh, target, [CKA_PRIVATE_EXPONENT])
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv,
            label=f"{label}: post-change readback",
            operation="C_GetAttributeValue",
            kind="policy",
        )
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: post-change readback",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            actual=exc.rv,
            spec_ref=spec_ref,
            summary=(
                f"{label}: exponent readable pre-change but refused "
                f"post-change with {ckr_name(exc.rv)} (unproved-effect)"
            ),
            detail={"disposition": "unproved-effect", "original_len": len(original_d)},
        )
    current = attr_or_record(
        read,
        CKA_PRIVATE_EXPONENT,
        label=f"{label}: post-change readback",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
        sensitive_is_conformant=True,
    )
    if current is MISSING_ATTRIBUTE or not isinstance(current, bytes) or not current:
        xfail_as(
            "not_operational",
            kind="policy",
            label=f"{label}: post-change readback",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            spec_ref=spec_ref,
            summary=(
                f"{label}: exponent readable pre-change but absent or unusable "
                "post-change (unproved-effect)"
            ),
            detail={"disposition": "unproved-effect", "original_len": len(original_d)},
        )
    current_int = int.from_bytes(current, "big")
    if current_int == int.from_bytes(original_d, "big"):
        xfail_as(
            "honest_deviation",
            kind="policy",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            actual=int(CKR_OK),
            spec_ref=spec_ref,
            summary=(f"{label}: accepted exponent change ignored (exponent preserved)"),
            detail={"matches_injected": False},
        )
    if current_int == int.from_bytes(_QC3B_INJECTED_EXPONENT, "big"):
        fail_as(
            "self_contradiction",
            kind="policy",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            actual=int(CKR_OK),
            spec_ref=spec_ref,
            summary=(f"{label}: accepted exponent change rewrote key material"),
            detail={"matches_injected": True, "original_len": len(original_d)},
        )
    fail_as(
        "self_contradiction",
        kind="policy",
        label=label,
        operation=operation,
        inherit_mechanism=False,
        actual=int(CKR_OK),
        spec_ref=spec_ref,
        summary=(f"{label}: accepted exponent change altered key material"),
        detail={"matches_injected": False, "original_len": len(original_d)},
    )


def _verify_exponent_unchanged_after_refusal(
    rs: Any,
    target: int,
    original_d: bytes,
    *,
    spec_ref: str,
    label: str,
    operation: str,
    refusal_rv: int,
) -> None:
    """Post-refusal readback for the readable exponent premise (B4).

    Runs after a sanctioned forbidden-change refusal: a refusal that
    still rewrote the readable exponent is a refusal-after-mutation
    contradiction and fails. Unreadable post-refusal state voids the
    no-change proof (the sanctioned refusal record stands, the effect
    is unproved).
    """
    assert original_d, "exponent comparisons need a nonempty original"
    # R3F7: the producer refusal grades alongside the post-read, never
    # after it: record its validity without terminating so an undefined
    # producer RV still fails when the post-read voids.
    producer_retained = _record_rv_validity(
        refusal_rv, label=label, operation=operation, kind="policy"
    )
    try:
        read = read_attributes(rs.raw, rs.sh, target, [CKA_PRIVATE_EXPONENT])
    except CkrAssertionError as exc:
        classify_rv_validity_or_none(
            exc.rv,
            label=f"{label}: post-refusal readback",
            operation="C_GetAttributeValue",
            kind="policy",
        )
        void = record_as(
            "honest_deviation",
            kind="policy",
            label=f"{label}: post-refusal readback",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            actual=exc.rv,
            spec_ref=spec_ref,
            summary=(
                f"{label}: {operation} refused with {ckr_name(refusal_rv)} but the "
                f"exponent is unreadable post-refusal ({ckr_name(exc.rv)}); "
                "no-change unproved"
            ),
            detail={
                "disposition": "unproved-effect",
                "refusal_rv": ckr_name(refusal_rv),
                "readback_rv": ckr_name(exc.rv),
            },
        )
        if producer_retained is not None and producer_retained.outcome == "fail":
            raise_for_record(producer_retained)
        raise_for_record(void)
    current = attr_or_record(
        read,
        CKA_PRIVATE_EXPONENT,
        label=f"{label}: post-refusal readback",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
        sensitive_is_conformant=True,
    )
    if current is MISSING_ATTRIBUTE or not isinstance(current, bytes) or not current:
        void = record_as(
            "honest_deviation",
            kind="policy",
            label=f"{label}: post-refusal readback",
            operation=operation,
            inherit_mechanism=False,
            actual=refusal_rv,
            spec_ref=spec_ref,
            summary=(
                f"{label}: {operation} refused with {ckr_name(refusal_rv)} but the "
                "exponent is absent post-refusal; no-change unproved"
            ),
            detail={"disposition": "unproved-effect", "refusal_rv": ckr_name(refusal_rv)},
        )
        if producer_retained is not None and producer_retained.outcome == "fail":
            raise_for_record(producer_retained)
        raise_for_record(void)
    if int.from_bytes(current, "big") != int.from_bytes(original_d, "big"):
        fail_as(
            "self_contradiction",
            kind="policy",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            actual=refusal_rv,
            spec_ref=spec_ref,
            summary=(
                f"{label}: {operation} refused with {ckr_name(refusal_rv)} yet the "
                "readable exponent changed (refusal-after-mutation)"
            ),
            detail={
                "refusal_rv": ckr_name(refusal_rv),
                "original_len": len(original_d),
                "current_len": len(current),
            },
        )


def _verify_table_accept(
    rs: Any,
    target: int,
    probe: str,
    *,
    row_citation: str,
    label: str,
    operation: str,
    baseline: bytes | None,
    wrapper: int,
    route: _TableRoute = _ECB_ROUTE,
) -> None:
    """Dispatch an accepted table change to its probe-specific verdict leg."""
    if probe == "value":
        assert baseline is not None, "value probe requires a pre-change baseline"
        check_material_preserved(
            rs,
            target,
            baseline,
            original_value=PROBE_ORIGINAL_VALUE,
            injected_value=PROBE_INJECTED_VALUE,
            plaintext=PROBE_PLAINTEXT,
            label=label,
            spec_ref=row_citation,
            operation=operation,
        )
    elif probe == "allowed_mechanisms_widen":
        _verify_widen_accept(
            rs, target, spec_ref=row_citation, label=label, operation=operation, route=route
        )
    elif probe == "allowed_mechanisms_narrow":
        _verify_narrow_accept(
            rs, target, spec_ref=row_citation, label=label, operation=operation, route=route
        )
    elif probe == "always_authenticate":
        _verify_always_auth_accept(
            rs, target, spec_ref=row_citation, label=label, operation=operation
        )
    elif probe == "sensitive_downgrade":
        _verify_sensitive_accept(
            rs,
            target,
            spec_ref=row_citation,
            label=label,
            operation=operation,
            cipher=route.cipher,
        )
    elif probe == "extractable_escalate":
        assert wrapper != 0, "extractable probe requires a wrapping key"
        _verify_extractable_accept(
            rs,
            target,
            wrapper,
            spec_ref=row_citation,
            label=label,
            operation=operation,
            wrap=route.wrap,
        )
    elif probe == "private_exponent":
        assert baseline is not None, "exponent probe requires a pre-change readback"
        _verify_private_exponent_accept(
            rs, target, baseline, spec_ref=row_citation, label=label, operation=operation
        )
    elif probe == "label_control":
        _verify_label_accept(rs, target, label=label, operation=operation)
    else:
        raise KeyError(probe)


def _import_reauth_source(rs: Any, *, label: str) -> tuple[int, int]:
    """QC3-local RSA-2048 re-auth setup (pub, priv) with xfail semantics (F7/I1).

    Stops reusing ``_try_gen_always_auth_keypair``'s terminal semantics (its
    malformed-flag arm FAILs wrong_result, incompatible with the agreed QC3
    mutation treatment). Generates via ``gen_rsa_keypair`` with {SIGN,
    ALWAYS_AUTHENTICATE, PRIVATE} (F1: explicit CKA_PRIVATE=True for
    false-default providers), then ``read_qc3_attributes`` +
    ``validate_qc3_shape`` with xfail semantics. Malformed flag readback
    voids as unproved (not_operational), never wrong_result FAIL. Any
    independent metadata concern stays a separate, explicitly-distinguished
    record (the void itself, not a mutation verdict).
    """
    try:
        pub, priv = _raw_gen_rsa_keypair(
            rs.raw,
            rs.sh,
            _QC3B_RSA_BITS,
            public_attrs={CKA_VERIFY: True},
            private_attrs={
                CKA_SIGN: True,
                CKA_ALWAYS_AUTHENTICATE: True,
                CKA_PRIVATE: True,
                CKA_LABEL: new_label(),
            },
        )
    except CkrAssertionError as exc:
        # F8: validity first (undefined -> metadata FAIL; vendor -> alternate).
        classify_rv_validity_or_none(
            exc.rv,
            label=f"{label}: RSA setup",
            operation="C_GenerateKeyPair",
            mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
            kind="metadata",
        )
        xfail_as(
            "not_operational",
            kind="metadata",
            label=f"{label}: RSA setup",
            operation="C_GenerateKeyPair",
            mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
            inherit_mechanism=False,
            actual=exc.rv,
            summary=(
                f"{label}: RSA keygen refused with {ckr_name(exc.rv)}; this check is not possible"
            ),
        )
    retain_handles = False
    try:
        flag_attrs = read_qc3_attributes(
            rs, priv, [CKA_ALWAYS_AUTHENTICATE], label=label, premise=True
        )
        flag = attr_or_record(
            flag_attrs,
            CKA_ALWAYS_AUTHENTICATE,
            label=f"{label}: setup flag readback",
            reason="not_operational",
            kind="policy",
            inherit_mechanism=False,
        )
        if flag is MISSING_ATTRIBUTE:
            xfail_as(
                "not_operational",
                kind="policy",
                label=label,
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                summary=(
                    f"{label}: CKA_ALWAYS_AUTHENTICATE setup readback "
                    "unavailable; this check is not possible"
                ),
            )
        flag = validate_qc3_shape(
            flag,
            "bool",
            attr_name="CKA_ALWAYS_AUTHENTICATE",
            label=label,
            premise=True,
        )
        if flag is not True:
            xfail_as(
                "not_operational",
                kind="policy",
                label=label,
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                summary=(
                    f"{label}: source does not persist CKA_ALWAYS_AUTHENTICATE=True "
                    f"(reads back {flag!r}); this check is not possible"
                ),
            )
        retain_handles = True
        return pub, priv
    finally:
        if not retain_handles:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


def _import_exponent_source(rs: Any, *, label: str) -> tuple[int, int]:
    """QC3-local RSA-2048 setup (pub, priv) for the exponent legs.

    Mirrors ``_import_reauth_source`` minus the re-auth flag: the private
    half requests SIGN + explicit non-sealed storage (F1-style explicit
    CKA_SENSITIVE/CKA_EXTRACTABLE for false-default providers) plus
    CKA_COPYABLE for the copy leg, since the mutation proof needs a
    readable pre-change exponent. Cleanup stays with the runners.
    """
    try:
        return _raw_gen_rsa_keypair(
            rs.raw,
            rs.sh,
            _QC3B_RSA_BITS,
            public_attrs={CKA_VERIFY: True},
            private_attrs={
                CKA_SIGN: True,
                CKA_PRIVATE: True,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
                CKA_COPYABLE: True,
                CKA_LABEL: new_label(),
            },
        )
    except CkrAssertionError as exc:
        # F8: validity first (undefined -> metadata FAIL; vendor -> alternate).
        classify_rv_validity_or_none(
            exc.rv,
            label=f"{label}: RSA setup",
            operation="C_GenerateKeyPair",
            mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
            kind="metadata",
        )
        xfail_as(
            "not_operational",
            kind="metadata",
            label=f"{label}: RSA setup",
            operation="C_GenerateKeyPair",
            mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
            inherit_mechanism=False,
            actual=exc.rv,
            summary=(
                f"{label}: RSA keygen refused with {ckr_name(exc.rv)}; this check is not possible"
            ),
        )


def _run_copy_table_probe(rs: Any, probe: str, p11_config: Any) -> None:
    """Attempt one table change via C_CopyObject and adjudicate the outcome."""
    row = row_by_key(PROBE_ROW[probe])
    label = f"C_CopyObject {row.attr_name} {probe}"
    src_pub = 0
    route = _ECB_ROUTE
    if probe in ("always_authenticate", "private_exponent"):
        _skip_unless_mechanism(rs, "RSA_PKCS_KEY_PAIR_GEN")
        if probe == "always_authenticate":
            _skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
            if get_pin_bytes(p11_config) is None:
                pytest.skip(
                    "Requires PIN to test context-specific re-auth (this check is not possible)"
                )
            src_pub, src = _import_reauth_source(rs, label=label)
        else:
            src_pub, src = _import_exponent_source(rs, label=label)
    else:
        route = _table_route(rs, probe)
        src = _import_table_source(rs, probe, route)
    wrapper = _import_table_wrapper(rs) if probe == "extractable_escalate" else 0
    original_d: bytes | None = None
    try:
        if probe == "always_authenticate":
            _check_reauth_premise(
                rs, src_pub, src, label=label, operation="C_CopyObject", p11_config=p11_config
            )
        elif probe == "private_exponent":
            original_d = _check_exponent_premise(rs, src, label=label)
        else:
            _check_table_premise(rs, src, probe, label=label, route=route)
        if probe == "value":
            baseline = _table_baseline_or_xfail(rs, src, label=label, cipher=route.cipher)
        elif probe == "private_exponent":
            assert original_d is not None, "exponent probe requires a pre-change readback"
            baseline = original_d
        else:
            baseline = None
        try:
            copy = copy_object(rs.raw, rs.sh, src, _table_template(probe, route))
            if probe == "always_authenticate":
                copy = sized_like(src, copy)  # its signature is as long as one of the source
        except CkrAssertionError as exc:
            if probe == "label_control":
                _classify_control_refusal(exc, label=label, operation="C_CopyObject")
                return
            fail_if_done(
                exc,
                COPY_FORBIDDEN_REFUSE_RVS,
                function="C_CopyObject",
                label=label,
                happened=lambda: copied_from(rs, src, next(iter(_table_template(probe, route)))),
            )
            if probe == "private_exponent":
                # R2B3: read before classifying — a proved change fails
                # before any alternate verdict can mask it.
                assert original_d is not None, "exponent probe requires a pre-change readback"
                _verify_exponent_unchanged_after_refusal(
                    rs,
                    src,
                    original_d,
                    spec_ref=row.citation,
                    label=label,
                    operation="C_CopyObject",
                    refusal_rv=exc.rv,
                )
            classify_forbidden_change_refusal(
                exc,
                COPY_FORBIDDEN_REFUSE_RVS,
                label=label,
                operation="C_CopyObject",
                happened=leaves_nothing,  # looked above
            )
            return
        try:
            _verify_table_accept(
                rs,
                copy,
                probe,
                row_citation=row.citation,
                label=label,
                operation="C_CopyObject",
                baseline=baseline,
                wrapper=wrapper,
                route=route,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, copy)
    finally:
        destroy_quietly(rs.raw, rs.sh, src)
        if src_pub:
            destroy_quietly(rs.raw, rs.sh, src_pub)
        if wrapper:
            destroy_quietly(rs.raw, rs.sh, wrapper)


def _changed_all_the_same(
    rs: Any, key: int, probe: str, route: _TableRoute, baseline: bytes | None
) -> str | None:
    """`Look` for the effect of a refused C_SetAttributeValue of *probe* on *key*."""
    if probe == "private_exponent":
        return leaves_nothing()  # it was read and compared already
    if probe == "value":
        if read_or_none(rs.raw, rs.sh, key, CKA_VALUE) == PROBE_INJECTED_VALUE:
            return "CKA_VALUE reads as the new value now"
        return gives_another_result(lambda: _encrypt_block(rs, key, route.cipher), baseline)
    ((attribute, forbidden),) = _table_template(probe, route).items()
    if isinstance(forbidden, bool):
        return told_as(rs, key, attribute, forbidden)
    return told_as_number(
        rs, key, attribute, _table_source_attrs(probe, route)[attribute], forbidden
    )


def _run_set_table_probe(rs: Any, probe: str, p11_config: Any) -> None:
    """Attempt one table change via C_SetAttributeValue and adjudicate it."""
    row = row_by_key(PROBE_ROW[probe])
    label = f"C_SetAttributeValue {row.attr_name} {probe}"
    src_pub = 0
    route = _ECB_ROUTE
    if probe in ("always_authenticate", "private_exponent"):
        _skip_unless_mechanism(rs, "RSA_PKCS_KEY_PAIR_GEN")
        if probe == "always_authenticate":
            _skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
            if get_pin_bytes(p11_config) is None:
                pytest.skip(
                    "Requires PIN to test context-specific re-auth (this check is not possible)"
                )
            src_pub, src = _import_reauth_source(rs, label=label)
        else:
            src_pub, src = _import_exponent_source(rs, label=label)
    else:
        route = _table_route(rs, probe)
        src = _import_table_source(rs, probe, route)
    wrapper = _import_table_wrapper(rs) if probe == "extractable_escalate" else 0
    original_d: bytes | None = None
    try:
        if probe == "always_authenticate":
            _check_reauth_premise(
                rs,
                src_pub,
                src,
                label=label,
                operation="C_SetAttributeValue",
                p11_config=p11_config,
            )
        elif probe == "private_exponent":
            original_d = _check_exponent_premise(rs, src, label=label)
        else:
            _check_table_premise(rs, src, probe, label=label, route=route)
        _check_set_sealing_premise(
            rs, src, probe, wrapper=wrapper, label=label, spec_ref=row.citation, route=route
        )
        if probe == "value":
            baseline = _table_baseline_or_xfail(rs, src, label=label, cipher=route.cipher)
        elif probe == "private_exponent":
            assert original_d is not None, "exponent probe requires a pre-change readback"
            baseline = original_d
        else:
            baseline = None
        try:
            set_attributes(rs.raw, rs.sh, src, _table_template(probe, route))
        except CkrAssertionError as exc:
            if probe == "label_control":
                _classify_control_refusal(exc, label=label, operation="C_SetAttributeValue")
                return
            if probe == "private_exponent":
                # R2B3: read before classifying — a proved change fails
                # before any alternate verdict can mask it.
                assert original_d is not None, "exponent probe requires a pre-change readback"
                _verify_exponent_unchanged_after_refusal(
                    rs,
                    src,
                    original_d,
                    spec_ref=row.citation,
                    label=label,
                    operation="C_SetAttributeValue",
                    refusal_rv=exc.rv,
                )
            classify_forbidden_change_refusal(
                exc,
                SET_FORBIDDEN_REFUSE_RVS,
                label=label,
                operation="C_SetAttributeValue",
                happened=lambda: _changed_all_the_same(rs, src, probe, route, baseline),
            )
            return
        _verify_table_accept(
            rs,
            src,
            probe,
            row_citation=row.citation,
            label=label,
            operation="C_SetAttributeValue",
            baseline=baseline,
            wrapper=wrapper,
            route=route,
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, src)
        if src_pub:
            destroy_quietly(rs.raw, rs.sh, src_pub)
        if wrapper:
            destroy_quietly(rs.raw, rs.sh, wrapper)


class TestCopySetMutability:
    """QC3b: attribute-specific copy/set mutability (#55.3)."""

    @pytest.mark.parametrize("probe", list(TABLE_PROBES))
    def test_copy_table_change(self, p11_raw_session: Any, p11_config: Any, probe: str) -> None:
        """Attempt one table change via C_CopyObject."""
        _run_copy_table_probe(p11_raw_session, probe, p11_config)

    @pytest.mark.parametrize("probe", list(TABLE_PROBES))
    def test_set_table_change(self, p11_raw_session: Any, p11_config: Any, probe: str) -> None:
        """Attempt one table change via C_SetAttributeValue."""
        _run_set_table_probe(p11_raw_session, probe, p11_config)
