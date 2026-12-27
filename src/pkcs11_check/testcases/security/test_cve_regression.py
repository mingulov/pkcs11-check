"""CVE and known-issue regression tests.

Each test references a specific CVE or GitHub issue and tests the
specific condition that was fixed.
"""

from __future__ import annotations

import ctypes
import hashlib
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import classify, fail_as
from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.raw.bootstrap import (
    login_user,
)
from pkcs11_check.raw.pack import attr_bytes, template
from pkcs11_check.raw.recipes import (
    RSAUsage,
    create_object,
    decrypt_single,
    destroy_labeled,
    destroy_quietly,
    encrypt_single,
    find_objects,
    gen_ec_keypair,
    gen_secret_key,
    read_attributes,
    sign_single,
    unwrap_key,
)
from pkcs11_check.raw.recipes import (
    wrap_key as wrap_key_recipe,
)
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_TRUSTED,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VERIFY,
    CKA_WRAP,
    CKF_ENCRYPT,
    CKK_AES,
    CKK_EC,
    CKM_AES_ECB,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP,
    CKM_DES3_KEY_GEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDSA,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256_RSA_PKCS,
    CKO_DATA,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ACTION_PROHIBITED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_PUBLIC_KEY_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid, valid_key_inside
from pkcs11_check.testcases._key_on_no_curve import use_key_on_no_curve
from pkcs11_check.testcases._key_pairs import KeyUse, gen_rsa_keypair, with_usable_curve
from pkcs11_check.testcases._login_state import judge_logout, skip_if_open_to_all
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._usable_sizes import gen_aes_key, rsa_len
from pkcs11_check.testcases._well_formed import (
    DATA_OBJECT,
    EC_PUBLIC_KEY,
    remembered_request,
    require_import,
)
from pkcs11_check.testcases._wrong_refusal import fail_if_done, made_with_label
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    CIPHER_OP_RUNTIME_REJECT_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    TRUSTED_USER_SET_REJECT_RVS,
    assert_correct,
    gen_aes_key_or_xfail,
    get_pin_bytes,
    is_known_error,
    reject_or_classify,
    skip_if_start_not_offered,
    skip_unless_create_object_supported,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.security.conftest import (
    assert_subprocess_no_crash,
    handle_child_provider_finding,
)
from pkcs11_check.testcases.test_session_state_machine import (
    _assert_explicit_lifetime_attrs,
    _assert_old_private_handle_invalid,
    _assert_post_relogin_presence,
)

pytestmark = pytest.mark.security

# Expected rejection codes for importing an EC public key with an invalid /
# unknown curve OID (CVE-2021-3798). A spec-correct module rejects the bogus
# curve; another clean reject code is a non-spec deviation (xfail); acceptance
# is a crypto-correctness break (fail).
_INVALID_EC_CURVE_REJECT_RVS = (
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_PUBLIC_KEY_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)

# fw#124: TRUSTED boundary codes come from the shared conftest core (single
# owner with the access-levels sibling); the CreateObject path additionally
# accepts its historical generic fallbacks.
_TRUSTED_TEMPLATE_REJECT_RVS = frozenset(TRUSTED_USER_SET_REJECT_RVS) | {
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_FAILED,
}

# CKR codes for data length / crypto errors
_DATA_ERROR_RVS = {
    CKR_DATA_LEN_RANGE,
    CKR_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_DEVICE_ERROR,
}

# CKR codes for mechanism errors during wrap
_MECHANISM_ERROR_RVS = {
    CKR_MECHANISM_INVALID,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
}

_SENSITIVE_WRAP_INAPPLICABLE_RVS = {
    CKR_ACTION_PROHIBITED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_NOT_WRAPPABLE,
}

_SENSITIVE_WRAP_RUNTIME_REJECT_RVS = {
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
}

_SENSITIVE_UNWRAP_POLICY_REJECT_RVS = (
    CKR_TEMPLATE_INCONSISTENT,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ACTION_PROHIBITED,
)


def _gen_cve_aes_key_or_xfail(
    rs: Any,
    bits: int,
    *,
    attrs: dict[Any, Any] | None = None,
    purpose: str,
) -> int:
    """Generate AES setup keys for CVE tests without hiding provider findings."""
    skip_unless_mechanism(rs, "AES_KEY_GEN")
    try:
        with remembered_request(rs.sh, int(CKM_AES_KEY_GEN), bits, templates=(attrs,)):
            return gen_aes_key(rs.raw, rs.sh, bits, attrs=attrs)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(
            exc,
            AES_KEYGEN_RUNTIME_REJECT_RVS,
            f"AES_KEY_GEN advertised but {purpose} key generation is not operational",
        )
    raise


def _gen_cve_rsa_keypair_or_xfail(rs: Any, bits: int, needs: KeyUse) -> tuple[int, int]:
    """Generate RSA setup keys for CVE tests without hiding provider findings."""
    skip_unless_mechanism(rs, "RSA_PKCS_KEY_PAIR_GEN")
    try:
        usage = RSAUsage.SIGN | RSAUsage.DECRYPT  # what the recipe asks for without a wish
        with remembered_request(
            rs.sh,
            int(CKM_RSA_PKCS_KEY_PAIR_GEN),
            bits,
            needs.name,
            usage.value,
            templates=(None, None),
        ):
            return gen_rsa_keypair(rs.raw, rs.sh, bits, needs)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(
            exc,
            KEYPAIR_RUNTIME_REJECT_RVS,
            "RSA_PKCS_KEY_PAIR_GEN advertised but CVE setup keypair generation is not operational",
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


def _abort_encrypt_operation(raw: Any, session: int) -> None:
    """Abort an expected encrypt error; clean teardown errors are best-effort."""
    try:
        out_buf = (ctypes.c_ubyte * 64)()
        out_len = CK_ULONG(64)
        raw.C_EncryptFinal(session, out_buf, byref(out_len))
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
    except (AttributeError, ctypes.ArgumentError):
        pass


class TestCKATrusted:
    """CKA_TRUSTED certificate handling (task 7.19).

    RedHat bug: CKA_TRUSTED cert writes fail on some modules.
    """

    def test_create_trusted_data_object(self, p11_raw_session: Any) -> None:
        """CKA_TRUSTED on data object - accept or reject, not crash."""
        rs = p11_raw_session
        skip_unless_create_object_supported(rs)
        refused = int(CKR_OK)
        try:
            obj = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: (own := new_label()),
                    CKA_VALUE: b"trusted-data",
                    CKA_TOKEN: False,
                    CKA_TRUSTED: True,
                },
            )
            assert obj != 0
            destroy_quietly(rs.raw, rs.sh, obj)
        except CkrAssertionError as exc:
            fail_if_done(
                exc,
                _TRUSTED_TEMPLATE_REJECT_RVS,
                function="C_CreateObject",
                label="C_CreateObject CKA_TRUSTED=True data object on a user session",
                happened=lambda: made_with_label(rs, own, CKA_TRUSTED),
            )
            reject_or_classify(
                exc,
                _TRUSTED_TEMPLATE_REJECT_RVS,
                kind="policy",
                label="C_CreateObject CKA_TRUSTED=True data object on a user session",
            )
            refused = exc.rv
        if refused != CKR_OK:
            require_import(rs, refused, DATA_OBJECT, "data object")
            return
        reject_or_classify(
            None,
            _TRUSTED_TEMPLATE_REJECT_RVS,
            kind="policy",
            label="C_CreateObject CKA_TRUSTED=True data object on a user session",
        )


class TestCKADeriveOnEC:
    """CKA_DERIVE on EC keygen (task 7.20).

    Some modules fail EC P-256 keygen with CKR_ATTRIBUTE_VALUE_INVALID
    when CKA_DERIVE=True (a hardware-backed limitation). Software tokens should accept it.
    """

    def test_ec_keygen_with_derive(self, p11_raw_session: Any) -> None:
        """EC keygen with CKA_DERIVE=True."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("EC key gen not supported")

        try:
            derive = {CKA_DERIVE: True}

            def generate(curve_oid: bytes) -> tuple[int, int]:
                with remembered_request(
                    rs.sh, int(CKM_EC_KEY_PAIR_GEN), curve_oid.hex(), None, templates=(None, derive)
                ):
                    return gen_ec_keypair(rs.raw, rs.sh, curve_oid, private_attrs=derive)

            pub, priv = with_usable_curve(rs.raw, rs.sh, generate, "derive")
            assert priv != 0
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
        except CkrAssertionError as e:
            xfail_if_known_ckr(
                e,
                (CKR_ATTRIBUTE_VALUE_INVALID,),
                "EC keygen with CKA_DERIVE is not operational",
            )
            raise


class TestTookanUnwrapAttrs:
    """Tookan/Cryptosense wrap/unwrap key-separation posture (task 7.23).

    The unbound C_UnwrapKey flow is a posture observation because the caller
    controls the output template. The explicit CKA_UNWRAP_TEMPLATE binding
    oracle lives in ``security/test_unwrap_reimport.py``.
    """

    def test_unwrapped_key_preserves_extractable(
        self,
        p11_raw_session: Any,
    ) -> None:
        """Unwrapped key should not be more extractable than the template says."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("AES_KEY_WRAP not supported")

        wrap_h = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_WRAP: True, CKA_UNWRAP: True},
        )
        target = gen_aes_key(
            rs.raw,
            rs.sh,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False},
        )

        try:
            wrapped = wrap_key_recipe(
                rs.raw,
                rs.sh,
                wrap_h,
                target,
                CKM_AES_KEY_WRAP,
            )

            # Unwrap with EXTRACTABLE=False - must stay non-extractable
            with valid_key_inside("Tookan unwrap with a protective template"):
                unwrapped = unwrap_key(
                    rs.raw,
                    rs.sh,
                    wrap_h,
                    wrapped,
                    CKM_AES_KEY_WRAP,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_AES,
                        CKA_EXTRACTABLE: False,
                        CKA_SENSITIVE: True,
                    },
                )
            try:
                attrs = read_attributes(
                    rs.raw,
                    rs.sh,
                    unwrapped,
                    [CKA_EXTRACTABLE, CKA_SENSITIVE],
                )
                extractable_after_raw = attr_or_record(
                    attrs,
                    CKA_EXTRACTABLE,
                    label="Tookan unwrapped key CKA_EXTRACTABLE readback",
                    reason="not_operational",
                    kind="policy",
                    inherit_mechanism=False,
                    strict_delivery=True,
                )
                extractable_after: Any
                if extractable_after_raw is MISSING_ATTRIBUTE:
                    extractable_after = None
                else:
                    extractable_after = extractable_after_raw
                sensitive_after_raw = attr_or_record(
                    attrs,
                    CKA_SENSITIVE,
                    label="Tookan unwrapped key CKA_SENSITIVE readback",
                    reason="not_operational",
                    kind="policy",
                    inherit_mechanism=False,
                    strict_delivery=True,
                )
                sensitive_after: Any
                if sensitive_after_raw is MISSING_ATTRIBUTE:
                    sensitive_after = None
                else:
                    sensitive_after = sensitive_after_raw
                if extractable_after is True or sensitive_after is False:
                    classify(
                        "self_contradiction",
                        kind="policy",
                        label="Tookan unwrapped key contradicts requested protection",
                        operation="C_GetAttributeValue",
                        inherit_mechanism=False,
                        summary=(
                            "SECURITY: C_UnwrapKey returned a result contradicting its "
                            "requested protection template: "
                            f"CKA_EXTRACTABLE={_readback_repr(extractable_after_raw)}, "
                            f"CKA_SENSITIVE={_readback_repr(sensitive_after_raw)}"
                        ),
                    )
                # Absence is already an emitted observation (the attr_or_record()
                # calls above); only a PRESENT-but-malformed value is recorded again
                # here, so one provider omission yields exactly one record.
                if (
                    extractable_after_raw is not MISSING_ATTRIBUTE
                    and type(extractable_after) is not bool
                ) or (
                    sensitive_after_raw is not MISSING_ATTRIBUTE
                    and type(sensitive_after) is not bool
                ):
                    classify(
                        "honest_deviation",
                        kind="metadata",
                        label="Tookan unwrapped key protection readback",
                        operation="C_GetAttributeValue",
                        inherit_mechanism=False,
                        summary=(
                            "Tookan C_UnwrapKey result protection readback is malformed: "
                            f"CKA_EXTRACTABLE={_readback_repr(extractable_after_raw)}, "
                            f"CKA_SENSITIVE={_readback_repr(sensitive_after_raw)}"
                        ),
                    )
            finally:
                destroy_quietly(rs.raw, rs.sh, unwrapped)
        finally:
            destroy_quietly(rs.raw, rs.sh, wrap_h)
            destroy_quietly(rs.raw, rs.sh, target)

    def test_unwrapped_key_cannot_unset_sensitive(
        self,
        p11_raw_session: Any,
    ) -> None:
        """Probe unbound re-import of a sensitive/extractable source key.

        The source protection and resulting value readability are recorded as
        a Tookan/Cryptosense posture observation. Caller control of the
        unbound C_UnwrapKey output template is specification-permitted because
        this wrapping key has no CKA_UNWRAP_TEMPLATE binding. A provider that
        advertises the unwrap path but cleanly refuses this template is not
        spec-correctly operational, so the exact policy refusals are visible
        xfails; unexpected errors remain hard failures.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("AES_KEY_WRAP not supported")

        wrap_h = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_WRAP: True, CKA_UNWRAP: True},
        )
        # Source key is SENSITIVE=True (and EXTRACTABLE=True so wrap is
        # permitted). The attacker controls the unwrap template, not the
        # source key.
        target = gen_aes_key(
            rs.raw,
            rs.sh,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: True},
        )
        try:
            source_attrs = read_attributes(
                rs.raw,
                rs.sh,
                target,
                [CKA_SENSITIVE, CKA_EXTRACTABLE],
            )
            source_sensitive_raw = attr_or_record(
                source_attrs,
                CKA_SENSITIVE,
                label="Tookan unbound unwrap source key CKA_SENSITIVE readback",
                reason="honest_deviation",
                kind="metadata",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            source_extractable_raw = attr_or_record(
                source_attrs,
                CKA_EXTRACTABLE,
                label="Tookan unbound unwrap source key CKA_EXTRACTABLE readback",
                reason="honest_deviation",
                kind="metadata",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            try:
                wrapped = wrap_key_recipe(
                    rs.raw,
                    rs.sh,
                    wrap_h,
                    target,
                    CKM_AES_KEY_WRAP,
                )
            except CkrAssertionError as exc:
                if is_known_error(exc, _SENSITIVE_WRAP_INAPPLICABLE_RVS):
                    pytest.skip(f"Module cannot wrap SENSITIVE=True key: {exc}")
                xfail_if_known_ckr(
                    exc,
                    _SENSITIVE_WRAP_RUNTIME_REJECT_RVS,
                    "Tookan sensitive-key wrap rejected before unwrap check",
                )
                raise

            try:
                unwrapped = unwrap_key(
                    rs.raw,
                    rs.sh,
                    wrap_h,
                    wrapped,
                    CKM_AES_KEY_WRAP,
                    attrs={
                        CKA_CLASS: CKO_SECRET_KEY,
                        CKA_KEY_TYPE: CKK_AES,
                        CKA_SENSITIVE: False,  # attacker-controlled
                        CKA_EXTRACTABLE: True,
                    },
                )
            except CkrAssertionError as exc:
                fail_if_called_invalid(exc, label="Tookan unbound unwrap", holds_valid_key=True)
                if exc.rv in _SENSITIVE_UNWRAP_POLICY_REJECT_RVS:
                    classify(
                        "not_operational",
                        label="Tookan unbound unwrap rejected attacker output template",
                        operation="C_UnwrapKey",
                        expected=_SENSITIVE_UNWRAP_POLICY_REJECT_RVS,
                        actual=exc.rv,
                        summary=(
                            "Tookan unbound C_UnwrapKey cleanly rejected the advertised "
                            "output-template path with "
                            f"{exc.rv!r}; this is not operational"
                        ),
                    )
                raise

            try:
                attrs = read_attributes(
                    rs.raw,
                    rs.sh,
                    unwrapped,
                    [CKA_SENSITIVE, CKA_EXTRACTABLE, CKA_VALUE],
                )
                sensitive_after_raw = attr_or_record(
                    attrs,
                    CKA_SENSITIVE,
                    label="Tookan unbound unwrap result CKA_SENSITIVE readback",
                    reason="not_operational",
                    kind="policy",
                    inherit_mechanism=False,
                    strict_delivery=True,
                )
                sensitive_after: Any
                if sensitive_after_raw is MISSING_ATTRIBUTE:
                    sensitive_after = None
                else:
                    sensitive_after = sensitive_after_raw
                extractable_after_raw = attr_or_record(
                    attrs,
                    CKA_EXTRACTABLE,
                    label="Tookan unbound unwrap result CKA_EXTRACTABLE readback",
                    reason="not_operational",
                    kind="policy",
                    inherit_mechanism=False,
                    strict_delivery=True,
                )
                extractable_after: Any
                if extractable_after_raw is MISSING_ATTRIBUTE:
                    extractable_after = None
                else:
                    extractable_after = extractable_after_raw
                # CKA_VALUE is the protected secret this oracle probes for exposure.
                # It legitimately CAN be sensitive (that is the point of the
                # protection this test probes), so a clean CKR_ATTRIBUTE_SENSITIVE
                # refusal is conformant, not a deviation -- sensitive_is_conformant=True
                # records it as such. A missing CKR (silent omission) or
                # CKR_ATTRIBUTE_TYPE_INVALID is still a deviation via `reason`. The
                # CKA_SENSITIVE/CKA_EXTRACTABLE attr_or_record() calls above read
                # DIFFERENT attributes and record nothing about CKA_VALUE itself --
                # recording it here, unconditionally, is what makes a refusal vs. a
                # silent omission vs. a refusal-with-leaked-data visible per provider.
                value_raw = attr_or_record(
                    attrs,
                    CKA_VALUE,
                    label="Tookan unbound unwrap result CKA_VALUE readback",
                    reason="honest_deviation",
                    kind="metadata",
                    inherit_mechanism=False,
                    sensitive_is_conformant=True,
                    strict_delivery=True,
                )
                value: Any
                if value_raw is MISSING_ATTRIBUTE:
                    value = None
                else:
                    value = value_raw
                policy_readback_malformed = (
                    sensitive_after_raw is not MISSING_ATTRIBUTE
                    and type(sensitive_after) is not bool
                ) or (
                    extractable_after_raw is not MISSING_ATTRIBUTE
                    and type(extractable_after) is not bool
                )
                value_readable = type(value) is bytes and bool(value)
                protected = sensitive_after is True or extractable_after is False
                # Deliberately NOT gated on the readback being complete: an
                # observed protective attribute plus readable CKA_VALUE is a hard
                # self-contradiction on its own, and a missing sibling must never
                # mask it.
                if value_readable and protected:
                    classify(
                        "self_contradiction",
                        kind="policy",
                        label="Tookan unbound unwrap result exposes protected key material",
                        operation="C_GetAttributeValue",
                        inherit_mechanism=False,
                        summary=(
                            "SECURITY: unbound C_UnwrapKey result contains nonempty "
                            "CKA_VALUE while the same result key reports protective "
                            "attributes (CKA_SENSITIVE="
                            f"{_readback_repr(sensitive_after_raw)}, "
                            f"CKA_EXTRACTABLE={_readback_repr(extractable_after_raw)})"
                        ),
                    )
                if policy_readback_malformed:
                    classify(
                        "honest_deviation",
                        kind="metadata",
                        label="Tookan unbound unwrap result-key protection readback",
                        operation="C_GetAttributeValue",
                        inherit_mechanism=False,
                        summary=(
                            "Tookan unbound unwrap result-key protection readback is "
                            "malformed: "
                            f"CKA_SENSITIVE={_readback_repr(sensitive_after_raw)}, "
                            f"CKA_EXTRACTABLE={_readback_repr(extractable_after_raw)}"
                        ),
                    )

                # The template-honouring oracle is evaluated only over the halves the
                # module actually returned: an omitted attribute disables its own half
                # (already recorded above) without suppressing a deviation observed on
                # the other half, and without recording the same omission twice.
                template_deviation_observed = (
                    sensitive_after_raw is not MISSING_ATTRIBUTE and sensitive_after is not False
                ) or (
                    extractable_after_raw is not MISSING_ATTRIBUTE and extractable_after is not True
                )
                if template_deviation_observed:
                    classify(
                        "honest_deviation",
                        kind="metadata",
                        label="Tookan unbound unwrap result did not honor output template",
                        operation="C_UnwrapKey",
                        summary=(
                            "Tookan unbound C_UnwrapKey result did not honor the requested "
                            "output template (CKA_SENSITIVE=False, CKA_EXTRACTABLE=True): "
                            f"CKA_SENSITIVE={_readback_repr(sensitive_after_raw)}, "
                            f"CKA_EXTRACTABLE={_readback_repr(extractable_after_raw)}"
                        ),
                    )

                if sensitive_after is False and extractable_after is True:
                    from pkcs11_check.compliance import ComplianceLevel, note

                    note(
                        "Tookan/Cryptosense unbound wrap/unwrap posture: source key "
                        "reported "
                        f"CKA_SENSITIVE={_readback_repr(source_sensitive_raw)}, "
                        f"CKA_EXTRACTABLE={_readback_repr(source_extractable_raw)}; the "
                        "caller requested CKA_SENSITIVE=False and CKA_EXTRACTABLE=True, "
                        f"yielding CKA_SENSITIVE={_readback_repr(sensitive_after_raw)}, "
                        f"CKA_EXTRACTABLE={_readback_repr(extractable_after_raw)}, "
                        "and CKA_VALUE readable="
                        f"{value_readable!r}. This is a posture observation, not a "
                        "provider contradiction: the caller requested a sensitivity "
                        "downgrade on an unbound C_UnwrapKey output. Only "
                        "CKA_UNWRAP_TEMPLATE on the wrapping key binds output "
                        "attributes; CKA_WRAP_WITH_TRUSTED on the wrapped key and "
                        "CKA_TRUSTED on the wrapping key govern trusted wrapping, but "
                        "do not bind output sensitivity.",
                        ComplianceLevel.NOT_RECOMMENDED,
                        reference=(
                            "PKCS#11 C_UnwrapKey caller-controlled output template; "
                            "Tookan/Cryptosense key-separation attack class"
                        ),
                    )
            finally:
                destroy_quietly(rs.raw, rs.sh, unwrapped)
        finally:
            destroy_quietly(rs.raw, rs.sh, wrap_h)
            destroy_quietly(rs.raw, rs.sh, target)


class TestSessionObjectsAfterLogout:
    """Explicit private session objects destroyed by logout (task 7.25).

    A successful C_Logout destroys the application's private session
    objects and invalidates every old private handle; public session
    objects legitimately remain (PKCS#11 v3.0 section 5.6.10). The
    explicit-privacy oracle below fails a surviving explicitly private
    session object.

    R9 preservation map (old node ID -> retained/new node IDs): the BASE
    ``TestSessionObjectsAfterLogout::test_session_objects_after_logout``
    ran the omitted-attribute stimulus (label-only template, survival
    noted). Its explicit-premise repair keeps that node ID in
    ``test_session_objects_after_logout``; the byte-identical legacy
    stimulus (label-only template, survival noted with repaired wording)
    is retained as the independently selectable
    ``test_default_visibility_after_logout`` below, so an explicit-oracle
    xfail/failure can never gate the old detector.
    """

    def test_session_objects_after_logout(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Explicit private session object destroyed by logout."""
        rs = p11_raw_session
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured - can't test logout")
        login_user(rs.raw, rs.sh, 1, pin_bytes)

        private_label = f"logout-explicit-private-{id(self)}".encode()

        # Explicit stimulus: request private + session attributes, then read
        # them back to prove the oracle's premise before logout.
        private_key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_LABEL: private_label, CKA_TOKEN: False, CKA_PRIVATE: True},
            purpose="explicit private session object after logout",
        )
        _assert_explicit_lifetime_attrs(
            rs.raw,
            rs.sh,
            private_key,
            label="explicit private session object",
            want_private=True,
            want_token=False,
        )

        # Verify it exists while logged in.
        tmpl = template(attr_bytes(CKA_LABEL, private_label))
        assert len(find_objects(rs.raw, rs.sh, tmpl)) >= 1

        # Logout (not close)
        rv = rs.raw.C_Logout(rs.sh)
        if rv != CKR_OK:
            destroy_quietly(rs.raw, rs.sh, private_key)
            expect_rv(rv, CKR_OK, operation="C_Logout")
        judge_logout(rs, rs.sh, int(rv))

        skip_if_open_to_all(rs, "a logout need not end anything")

        # Successful logout invalidates all old private handles: probe
        # immediately after logout ...
        _assert_old_private_handle_invalid(
            rs.raw,
            rs.sh,
            private_key,
            label="explicit private session object",
            phase="immediately after C_Logout",
        )

        # Re-login and check
        login_user(rs.raw, rs.sh, 1, pin_bytes)

        # ... and again after relogin BEFORE reacquisition: relogin must not
        # resurrect the invalidated handle.
        _assert_old_private_handle_invalid(
            rs.raw,
            rs.sh,
            private_key,
            label="explicit private session object",
            phase="after relogin before reacquisition",
        )

        # The explicitly private session object must be destroyed, not
        # merely hidden: it must not reappear once logged back in.
        tmpl2 = template(attr_bytes(CKA_LABEL, private_label))
        found_after = find_objects(rs.raw, rs.sh, tmpl2)
        if len(found_after) > 0:
            destroy_labeled(rs.raw, rs.sh, found_after, private_label)
        _assert_post_relogin_presence(
            found=len(found_after) > 0,
            must_exist=False,
            label="explicit private session object destroyed by C_Logout",
        )

    def test_default_visibility_after_logout(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """R9-retained default/visibility observation after logout.

        The BASE ``test_session_objects_after_logout`` stimulus, kept as an
        independently selectable node: an omitted-attribute (label-only)
        object whose post-relogin visibility is recorded as an observation,
        never a verdict (it was never proven private).
        """
        rs = p11_raw_session
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured - can't test logout")
        login_user(rs.raw, rs.sh, 1, pin_bytes)

        default_label = f"logout-default-{id(self)}".encode()

        # Legacy stimulus, byte-identical to BASE: no explicit
        # CKA_PRIVATE/CKA_TOKEN requested.
        default_key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_LABEL: default_label},
            purpose="default-attribute session object after logout",
        )

        # Verify it exists while logged in.
        tmpl = template(attr_bytes(CKA_LABEL, default_label))
        assert len(find_objects(rs.raw, rs.sh, tmpl)) >= 1

        # Logout (not close)
        rv = rs.raw.C_Logout(rs.sh)
        if rv != CKR_OK:
            destroy_quietly(rs.raw, rs.sh, default_key)
            expect_rv(rv, CKR_OK, operation="C_Logout")
        judge_logout(rs, rs.sh, int(rv))

        # Re-login and check
        login_user(rs.raw, rs.sh, 1, pin_bytes)

        # Default/visibility observation (preserved old stimulus): the
        # omitted-attribute object was never proven private, so its
        # survival is recorded as an observation, never a verdict.
        tmpl2 = template(attr_bytes(CKA_LABEL, default_label))
        found_default = find_objects(rs.raw, rs.sh, tmpl2)
        if len(found_default) > 0:
            from pkcs11_check.compliance import ComplianceLevel, note

            note(
                "Default-attribute session object visible after C_Logout and "
                "relogin (created without explicit CKA_PRIVATE/CKA_TOKEN; "
                "visibility observation only -- the destruction oracle applies "
                "to the explicitly private object)",
                ComplianceLevel.NOT_RECOMMENDED,
                reference="PKCS#11 v3.0 section 5.6.10: only private session "
                "objects must be destroyed on logout; public session objects "
                "legitimately remain",
            )
            # Cleanup surviving objects
            destroy_labeled(rs.raw, rs.sh, found_default, default_label)


#: The primes that divide M for every key size of the flawed generator, without 2.
_ROCA_PRIMES = tuple(p for p in range(3, 168) if all(p % q for q in range(2, p)))
#: For each of them the remainders that a power of 65537 can have.
_ROCA_REMAINDERS = {p: frozenset(pow(65537, i, p) for i in range(p - 1)) for p in _ROCA_PRIMES}


def has_roca_fingerprint(modulus: int) -> bool:
    """Return True for the modulus of an RSA key of the ROCA generator.

    Its primes are ``k * M + (65537 ** a mod M)`` with M the product of the first 39 or more
    primes. So each prime, and the modulus too, is a power of 65537 modulo every prime of M. An
    ordinary modulus fits all 38 odd primes up to 167 by chance once in 240 million keys.
    """
    return all(modulus % p in remainders for p, remainders in _ROCA_REMAINDERS.items())


class TestROCAFingerprint:
    """ROCA, CVE-2017-15361: RSA keys whose primes have a structure that others can use."""

    def test_rsa_modulus_not_roca(self, p11_raw_session: Any) -> None:
        """A generated RSA-2048 modulus does not have the ROCA fingerprint."""
        rs = p11_raw_session
        pub, priv = _gen_cve_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            attrs = read_attributes(rs.raw, rs.sh, pub, [CKA_MODULUS])
            modulus = attr_or_record(
                attrs,
                CKA_MODULUS,
                label="RSA public key CKA_MODULUS readback (ROCA fingerprint check)",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if modulus is MISSING_ATTRIBUTE:
                return
            assert isinstance(modulus, bytes)
            n = int.from_bytes(modulus, "big")

            if has_roca_fingerprint(n):
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label="RSA key generation: ROCA fingerprint (CVE-2017-15361)",
                    summary=(
                        "the modulus of a generated RSA-2048 key has the ROCA structure: modulo "
                        "each prime from 3 to 167 it is a power of 65537, so finding the "
                        "private key from the public key takes far less work than it should"
                    ),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestECDSATimingBasic:
    """Basic ECDSA timing variance check (CVE-2023-6135 Minerva, task 7b.14).

    Full Minerva attack needs thousands of signatures + statistical analysis.
    This is a basic sanity check that signing times don't vary wildly.
    """

    def test_ecdsa_timing_variance(
        self,
        p11_raw_session: Any,
    ) -> None:
        """ECDSA P-256 signing should have low timing variance.

        Compares the middle half of the times with their median. A busy machine takes the
        processor away for milliseconds in some calls, here in more than a tenth of them,
        and mean and standard deviation then blame a correct module. Times that are far
        off in fewer than a quarter of the calls are therefore not reported.
        """
        import time

        rs = p11_raw_session
        if not rs.has_mechanism("ECDSA"):
            pytest.skip("ECDSA not supported")

        def generate(curve_oid: bytes) -> tuple[int, int]:
            with remembered_request(
                rs.sh, int(CKM_EC_KEY_PAIR_GEN), curve_oid.hex(), None, templates=(None, None)
            ):
                return gen_ec_keypair(rs.raw, rs.sh, curve_oid)

        try:
            pub, priv = with_usable_curve(rs.raw, rs.sh, generate, "sign")
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                KEYPAIR_RUNTIME_REJECT_RVS,
                "ECDSA key generation is not operational",
            )
            raise

        try:
            # Sign 100 messages and measure times
            times = []
            for i in range(100):
                data = hashlib.sha256(f"timing-test-{i}".encode()).digest()
                start = time.perf_counter()
                sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, data)
                elapsed = time.perf_counter() - start
                times.append(elapsed)

            import statistics

            lower, usual, upper = statistics.quantiles(times, n=4)
            spread = (upper - lower) / usual if usual > 0 else 0

            # This 100-sample heuristic is *informational only* -- a real Minerva-class
            # leak (CVE-2019-13627, CVE-2023-6135) needs thousands of signatures +
            # bimodal-distribution analysis. A wide spread here is a flag for further
            # investigation, not proof of a leak, so it must not gate the suite
            # (catalog §F Timing tests).
            if spread >= 1.0:
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    f"ECDSA P-256 100-sample timing spread {spread:.3f} of the median "
                    f"(quartiles {lower * 1000:.2f}ms, {usual * 1000:.2f}ms, "
                    f"{upper * 1000:.2f}ms) "
                    "-- review with a full Minerva-style multi-thousand-sample "
                    "analysis to confirm or rule out a timing leak",
                    ComplianceLevel.NOT_RECOMMENDED,
                    reference="CVE-2019-13627 / CVE-2023-6135 (Minerva). The spread of "
                    "100 samples also depends on the environment.",
                )
                classify(
                    "honest_deviation",
                    kind="metadata",
                    label="ECDSA timing variance (Minerva sanity)",
                    operation="C_Sign",
                    mechanism="CKM_ECDSA",
                    summary=f"ECDSA timing spread {spread:.3f} of the median -- informational, "
                    "varies with machine load; needs deeper Minerva analysis to confirm a leak",
                    detail={"channel": "timing", "spread": round(spread, 3), "samples": 100},
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestBoundaryLengthCrypto:
    """CVE-2019-17006 - missing input length checks (task 7b.3).

    Test encrypt/decrypt with boundary-length data.
    """

    def test_aes_ecb_boundary_lengths(self, p11_raw_session: Any) -> None:
        """AES-ECB with 0, 1, 15, 16, 17, 31, 32 bytes."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "AES_ECB")
        key = _gen_cve_aes_key_or_xfail(
            rs,
            256,
            purpose="AES-ECB boundary-length regression",
        )
        try:
            for size in [0, 1, 15, 16, 17, 31, 32]:
                data = b"\xaa" * size
                if size % 16 == 0 and size > 0:
                    # Block-aligned - should work
                    ct = encrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, data)
                    pt = decrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, ct)
                    assert_correct(
                        actual=pt,
                        expected=data,
                        label="AES_ECB:block-aligned decrypt(encrypt(pt)) roundtrip",
                        operation="C_Decrypt",
                        mechanism="CKM_AES_ECB",
                    )
                else:
                    # Non-aligned - should fail with proper CKR
                    try:
                        encrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, data)
                    except CkrAssertionError as exc:
                        _abort_encrypt_operation(rs.raw, rs.sh)
                        reject_or_classify(
                            exc,
                            _DATA_ERROR_RVS,
                            label="AES-ECB non-block-aligned plaintext",
                            kind="crypto",
                        )
                    else:
                        if size > 0:
                            classify(
                                "accepted_invalid",
                                kind="crypto",
                                label="AES-ECB non-block-aligned plaintext",
                                operation="C_Encrypt",
                                mechanism="CKM_AES_ECB",
                                actual="CKR_OK",
                                expected=_DATA_ERROR_RVS,
                                summary="AES-ECB accepted non-block-aligned plaintext "
                                f"length {size}",
                            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_rsa_encrypt_boundary(self, p11_raw_session: Any) -> None:
        """RSA-PKCS encrypt with empty and max-length data."""
        rs = p11_raw_session
        # CKM_RSA_PKCS covers signature AND encryption, and the two are separately
        # gated: PKCS#1 v1.5 *signature* is FIPS-approved while v1.5 *encryption* is
        # not, so a FIPS-strict module advertises the mechanism for signing only (GH
        # #7). Gate on the operation flag, not mere presence -- a module that does
        # advertise CKF_ENCRYPT and then rejects the operation is still a finding.
        skip_unless_mechanism_flag(rs, "RSA_PKCS", CKF_ENCRYPT)
        pub, priv = _gen_cve_rsa_keypair_or_xfail(rs, 2048, KeyUse.DECRYPT)
        try:
            # Empty data - some modules reject
            try:
                encrypt_single(rs.raw, rs.sh, pub, CKM_RSA_PKCS, b"")
            except CkrAssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    (*CIPHER_OP_RUNTIME_REJECT_RVS, CKR_DATA_INVALID),
                    "RSA-PKCS encrypt of empty data rejected",
                )

            # Max data for PKCS#1 v1.5: 11 bytes less than the modulus, 245 for RSA-2048
            most = rsa_len(pub) - 11
            try:
                ct = encrypt_single(rs.raw, rs.sh, pub, CKM_RSA_PKCS, b"\x42" * most)
            except CkrAssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    CIPHER_OP_RUNTIME_REJECT_RVS,
                    f"RSA PKCS#1 encrypt of max-length ({most}B) data rejected",
                )
            else:
                if len(ct) != rsa_len(pub):
                    fail_as(
                        "wrong_result",
                        kind="crypto",
                        label="RSA PKCS#1 encrypt output length",
                        actual=f"{len(ct)} bytes",
                        expected=f"{rsa_len(pub)} bytes",
                        summary=f"RSA ciphertext is not {rsa_len(pub)} bytes",
                    )

            # Over max - must reject. One byte more is over-max and acceptance is a
            # crypto-correctness break (accepted_invalid), not a silent pass.
            try:
                encrypt_single(rs.raw, rs.sh, pub, CKM_RSA_PKCS, b"\x42" * (most + 1))
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    (CKR_DATA_LEN_RANGE, CKR_ARGUMENTS_BAD, CKR_ENCRYPTED_DATA_LEN_RANGE),
                    label=f"RSA-PKCS over-max encrypt ({most + 1} bytes)",
                    kind="crypto",
                )
            else:
                fail_as(
                    "accepted_invalid",
                    kind="crypto",
                    label=f"RSA-PKCS over-max encrypt ({most + 1} bytes)",
                    summary=f"RSA-PKCS accepted {most + 1}-byte plaintext (max {most})",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestInvalidECCurve:
    """CVE-2021-3798 - missing EC curve validation (task 7b.15).

    Import EC public key with invalid/unknown curve OID.
    """

    def test_import_ec_key_with_bad_oid(self, p11_raw_session: Any) -> None:
        """EC key with invalid curve OID must be rejected, not accepted."""
        rs = p11_raw_session
        skip_unless_create_object_supported(rs)
        bad_oid = bytes([0x06, 0x05, 0xDE, 0xAD, 0xBE, 0xEF, 0x00])
        fake_point = b"\x04" + b"\x01" * 64  # Fake uncompressed point

        # crypto-correctness: importing an EC public key with an invalid /
        # unknown curve OID and a bogus point is a cryptographic correctness break
        # (CVE-2021-3798 pattern). Acceptance -> fail; expected curve/param reject ->
        # pass; another clean reject code -> xfail. No claim-check (crypto).
        reject_exc: CkrAssertionError | None = None
        try:
            obj = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_PUBLIC_KEY,
                    CKA_KEY_TYPE: CKK_EC,
                    CKA_EC_PARAMS: bad_oid,
                    CKA_EC_POINT: fake_point,
                    CKA_VERIFY: True,
                    CKA_TOKEN: False,
                },
            )
        except CkrAssertionError as exc:
            reject_exc = exc
        else:
            try:  # a module that did not look at the curve may crash only here
                use_key_on_no_curve(rs, obj, label="EC public key with invalid curve OID")
            finally:
                destroy_quietly(rs.raw, rs.sh, obj)

        reject_or_classify(
            reject_exc,
            _INVALID_EC_CURVE_REJECT_RVS,
            label="import EC public key with invalid curve OID",
            kind="crypto",
        )
        assert reject_exc is not None  # acceptance failed above
        well_formed = {**EC_PUBLIC_KEY, CKA_VERIFY: True, CKA_TOKEN: False}
        require_import(rs, reject_exc.rv, well_formed, "EC public key")


class TestWrapUnsupportedMechanismRegression:
    """3DES key wrap mechanism error regression (task 7b.6).

    Wrapping a 3DES key with AES-KW should work (or return a specific
    mechanism error), not CKR_GENERAL_ERROR.
    """

    def test_wrap_3des_key(self, p11_raw_session: Any) -> None:
        """Wrap a 3DES key - verify proper CKR code."""
        rs = p11_raw_session
        if not rs.has_mechanism("DES3_KEY_GEN"):
            pytest.skip("3DES not supported")
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("AES_KEY_WRAP not supported")

        wrap_h = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_WRAP: True, CKA_UNWRAP: True},
        )
        # 3DES keygen uses CKM_DES3_KEY_GEN with no CKA_VALUE_LEN
        des3_key = gen_secret_key(
            rs.raw, rs.sh, CKM_DES3_KEY_GEN, {CKA_EXTRACTABLE: True, CKA_SENSITIVE: False}
        )

        try:
            try:
                wrapped = wrap_key_recipe(
                    rs.raw,
                    rs.sh,
                    wrap_h,
                    des3_key,
                    CKM_AES_KEY_WRAP,
                )
            except CkrAssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    (CKR_KEY_SIZE_RANGE, CKR_WRAPPED_KEY_LEN_RANGE, CKR_KEY_HANDLE_INVALID),
                    "3DES key wrap under AES-KEY-WRAP rejected",
                )
            else:
                if len(wrapped) == 0:
                    fail_as(
                        "wrong_result",
                        kind="crypto",
                        label="AES-KEY-WRAP of 3DES key",
                        summary="wrap returned empty ciphertext",
                    )
        finally:
            destroy_quietly(rs.raw, rs.sh, wrap_h)
            destroy_quietly(rs.raw, rs.sh, des3_key)


class TestDecryptCrashRegression:
    """RSA decrypt crash regression (task 7b.9).

    RSA keygen + encrypt + decrypt cycle via subprocess.
    Must not segfault.
    """

    def test_rsa_encrypt_decrypt_no_crash(
        self, request: pytest.FixtureRequest, p11_config: Any
    ) -> None:
        """RSA encrypt/decrypt cycle in subprocess - must not crash."""
        result = run_probe(
            "cve_regression",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "rsa_encrypt_decrypt",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, out, err = result.returncode, result.stdout, result.stderr
        if handle_child_provider_finding(
            rc,
            out,
            err,
            context="RSA encrypt/decrypt roundtrip",
            expected_reason="wrong_result",
            expected_kind="crypto",
            operation="C_Decrypt",
            mechanism="CKM_RSA_PKCS",
        ):
            return
        try:
            assert_subprocess_no_crash(rc, out, err, context="RSA encrypt/decrypt roundtrip")
        except CkrAssertionError as exc:
            if exc.rv == CKR_MECHANISM_INVALID:
                # CKM_RSA_PKCS may be there for signatures only: the flags tell.
                rs = request.getfixturevalue("p11_raw_session")
                skip_if_start_not_offered(rs, exc, int(CKM_RSA_PKCS))
            raise
        assert "OK:" in out, f"the probe did not finish the roundtrip: {out[-300:]}"


class TestMutexDeadlockRegression:
    """Mutex deadlock on rapid sign operations regression (task 7b.12).

    Rapid sequential sign operations - must not deadlock.
    """

    def test_rapid_sign_no_deadlock(self, p11_raw_session: Any) -> None:
        """100 rapid RSA sign operations - must not deadlock."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
        pub, priv = _gen_cve_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)

        try:
            for i in range(100):
                data = f"rapid-sign-{i}".encode()
                sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, data)
                assert len(sig) == rsa_len(pub)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
