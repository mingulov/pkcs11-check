"""CKR compliance tests for C_GenerateKey and C_GenerateKeyPair.

Source: PKCS#11 v3.2 (C_GenerateKey, C_GenerateKeyPair).
"""

from __future__ import annotations

from ctypes import byref, sizeof
from dataclasses import replace
from typing import Any

import pytest

from pkcs11_check.classification import classify, fail_as, xfail_as
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import (
    attr_bool,
    attr_bytes,
    attr_ulong,
    mech_simple,
    template,
)
from pkcs11_check.raw.recipes import destroy_quietly, read_attributes
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.same_object import truth
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_ALWAYS_SENSITIVE,
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_DECRYPT,
    CKA_EC_PARAMS,
    CKA_ENCAPSULATE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_MODULUS_BITS,
    CKA_NEVER_EXTRACTABLE,
    CKA_PARAMETER_SET,
    CKA_PRIVATE,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKK_DES,
    CKK_DES2,
    CKK_DES3,
    CKM_AES_ECB,
    CKM_AES_KEY_GEN,
    CKM_DES2_KEY_GEN,
    CKM_DES3_KEY_GEN,
    CKM_DES_KEY_GEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256,
    CKO_SECRET_KEY,
    CKP_ML_DSA_65,
    CKP_ML_KEM_768,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._error_tuples import TEMPLATE_ERRORS, ZERO_SIZE_RVS
from pkcs11_check.testcases._invalid_key_size import judge_accepted_aes_size
from pkcs11_check.testcases._side_question import read_or_none
from pkcs11_check.testcases._usable_sizes import AES, EC, gen_aes_key, normal_size
from pkcs11_check.testcases.ckr._ckr_spec import CKR_KEYGEN, assert_ckr
from pkcs11_check.testcases.ckr._malformed_attrs import (
    make_bool_attr_overlong,
    make_ulong_attr_with_length,
)
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_negative_rv,
    classify_refusal,
    gen_aes_key_or_xfail,
    skip_unless_mechanism,
)

pytestmark = pytest.mark.access

_FIXED_LENGTH_SECRET_KEYGEN_CASES: tuple[tuple[str, int, int], ...] = (
    ("DES_KEY_GEN", CKM_DES_KEY_GEN, CKK_DES),
    ("DES2_KEY_GEN", CKM_DES2_KEY_GEN, CKK_DES2),
    ("DES3_KEY_GEN", CKM_DES3_KEY_GEN, CKK_DES3),
)


def _rsa_public(bits: int) -> Any:
    """A public template with the exponent: before v2.40 a module may want it, and says so first."""
    return template(
        attr_ulong(CKA_MODULUS_BITS, bits), attr_bytes(CKA_PUBLIC_EXPONENT, b"\x01\x00\x01")
    )


# In the private template the standard forbids the attribute whatever its length is.
_PARAMETER_SET_REFUSALS = {
    "public": TEMPLATE_ERRORS,
    "private": (*TEMPLATE_ERRORS, CKR_ATTRIBUTE_READ_ONLY),
}


class TestGenerateKeyErrors:
    """Error conditions for C_GenerateKey (Sec.5.14.1)."""

    def test_fixed_length_generate_key_accepts_null_empty_template(
        self, p11_raw_session: Any
    ) -> None:
        """Fixed-length C_GenerateKey may use pTemplate=NULL when ulCount is zero."""
        rs = p11_raw_session
        selected = next(
            (
                (name, mechanism, expected_key_type)
                for name, mechanism, expected_key_type in _FIXED_LENGTH_SECRET_KEYGEN_CASES
                if rs.has_mechanism(name)
            ),
            None,
        )
        if selected is None:
            pytest.skip("No fixed-length secret key generation mechanism supported")

        name, mechanism, expected_key_type = selected
        mech = mech_simple(mechanism)
        key = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(rs.sh, mech.byref(), None, 0, byref(key))
        if rv != CKR_OK:
            # Advertised fixed-length keygen cleanly errored on the spec-permitted
            # NULL/empty template -> advertised but not operational -> xfail.
            xfail_as(
                "not_operational",
                label=f"{name}:generate-key-null-template",
                operation="C_GenerateKey",
                mechanism=f"CKM_{name}",
                actual=rv,
                summary=f"{name} advertised but C_GenerateKey(NULL, 0) returned {ckr_name(rv)}",
            )

        try:
            if not key.value:
                # C_GenerateKey claimed CKR_OK yet returned no key handle:
                # claimed success not honored -> lifecycle contradiction.
                fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label=f"{name}:generate-key-null-template",
                    operation="C_GenerateKey",
                    actual=rv,
                    summary="C_GenerateKey(NULL, 0) returned CKR_OK without a key handle",
                )
            attrs = read_attributes(rs.raw, rs.sh, key.value, [CKA_CLASS, CKA_KEY_TYPE])
            actual_class = attr_or_record(
                attrs,
                CKA_CLASS,
                label=f"{name}:generate-key-null-template:CKA_CLASS",
                reason="not_operational",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if actual_class is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=actual_class,
                    expected=CKO_SECRET_KEY,
                    label=f"{name}:generate-key-null-template:CKA_CLASS",
                    operation="C_GenerateKey",
                    mechanism=f"CKM_{name}",
                    kind="metadata",
                )
            actual_key_type = attr_or_record(
                attrs,
                CKA_KEY_TYPE,
                label=f"{name}:generate-key-null-template:CKA_KEY_TYPE",
                reason="not_operational",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if actual_key_type is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=actual_key_type,
                    expected=expected_key_type,
                    label=f"{name}:generate-key-null-template:CKA_KEY_TYPE",
                    operation="C_GenerateKey",
                    mechanism=f"CKM_{name}",
                    kind="metadata",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key.value)

    def test_mechanism_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Using hash mechanism for keygen -> CKR_MECHANISM_INVALID."""
        rs = p11_raw_session
        mech = mech_simple(CKM_SHA256)
        tmpl = template(attr_ulong(CKA_VALUE_LEN, 32))
        key = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(
            rs.sh,
            mech.byref(),
            tmpl.ptr,
            tmpl.count,
            byref(key),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, key.value)
            classify(
                "accepted_invalid",
                kind="policy",
                label="C_GenerateKey:digest-mechanism",
                operation="C_GenerateKey",
                actual=rv,
                summary="Should have rejected SHA256 as key generation mechanism",
            )
        assert_ckr(CKR_KEYGEN["genkey_mechanism_invalid"], rv, ckr_strict)

    def test_bad_key_size_zero(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """AES key size 0 -> CKR_ATTRIBUTE_VALUE_INVALID."""
        rs = p11_raw_session
        mech = mech_simple(CKM_AES_KEY_GEN)
        tmpl = template(attr_ulong(CKA_VALUE_LEN, 0), attr_bool(CKA_ENCRYPT, True))
        key = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(
            rs.sh,
            mech.byref(),
            tmpl.ptr,
            tmpl.count,
            byref(key),
        )
        if rv == CKR_OK:
            try:
                judge_accepted_aes_size(rs, key.value, 0)
            finally:
                destroy_quietly(rs.raw, rs.sh, key.value)
        zero = replace(CKR_KEYGEN["genkey_bad_size"], spec_ckr=ZERO_SIZE_RVS)
        assert_ckr(zero, rv, ckr_strict)

    def test_bad_key_size_non_standard(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """AES key size 100 bits (not 128/192/256) -> CKR_ATTRIBUTE_VALUE_INVALID."""
        rs = p11_raw_session
        mech = mech_simple(CKM_AES_KEY_GEN)
        # AES CKA_VALUE_LEN is in bytes; 100 bits ~= 12.5 bytes, use 13
        tmpl = template(attr_ulong(CKA_VALUE_LEN, 13), attr_bool(CKA_ENCRYPT, True))
        key = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(
            rs.sh,
            mech.byref(),
            tmpl.ptr,
            tmpl.count,
            byref(key),
        )
        if rv == CKR_OK:
            try:
                judge_accepted_aes_size(rs, key.value, 13)
            finally:
                destroy_quietly(rs.raw, rs.sh, key.value)
        assert_ckr(CKR_KEYGEN["genkey_bad_size"], rv, ckr_strict)

    def test_template_inconsistent(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """SENSITIVE=False + EXTRACTABLE=False -> CKR_TEMPLATE_INCONSISTENT.

        A key that is both non-sensitive and non-extractable is contradictory
        in some modules. Others may accept it.
        """
        rs = p11_raw_session
        exp = CKR_KEYGEN["genkey_template_inconsistent"]
        mech = mech_simple(CKM_AES_KEY_GEN)
        tmpl = template(
            attr_ulong(CKA_VALUE_LEN, normal_size(rs, AES) // 8),
            attr_bool(CKA_SENSITIVE, False),
            attr_bool(CKA_EXTRACTABLE, False),
            attr_bool(CKA_PRIVATE, True),
        )
        key = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(
            rs.sh,
            mech.byref(),
            tmpl.ptr,
            tmpl.count,
            byref(key),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, key.value)
            # Some modules accept this - it's a spec grey area
        else:
            assert_ckr(exp, rv, ckr_strict)

    @pytest.mark.parametrize(
        ("history", "now", "value"),
        [
            pytest.param(CKA_ALWAYS_SENSITIVE, CKA_SENSITIVE, False, id="always-sensitive"),
            pytest.param(CKA_NEVER_EXTRACTABLE, CKA_EXTRACTABLE, True, id="never-extractable"),
        ],
    )
    def test_history_attribute_in_template(
        self, p11_raw_session: Any, history: int, now: int, value: bool
    ) -> None:
        """The template claims a history that the new key does not have.

        Table 13, footnote 4: "MUST not be specified when object is generated". A module that
        ignores the claim deviates, and one that repeats it makes a key that contradicts itself.
        """
        rs = p11_raw_session
        skip_unless_mechanism(rs, "AES_KEY_GEN")
        plain = {CKA_TOKEN: False, now: value}
        # The same request without the claim: a refusal of this one would prove nothing.
        destroy_quietly(rs.raw, rs.sh, gen_aes_key_or_xfail(rs, 128, attrs=plain))
        name = ATTR_NAMES[int(history)]
        label = f"C_GenerateKey with {name}=TRUE in the template"
        try:
            key = gen_aes_key(rs.raw, rs.sh, 128, attrs={**plain, history: True})
        except CkrAssertionError as exc:
            classify_refusal(exc.rv, label=label, operation="C_GenerateKey")
            return
        try:
            claimed = read_or_none(rs.raw, rs.sh, key, history)
            true_now = read_or_none(rs.raw, rs.sh, key, now)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        contradicts = truth(claimed) is True and truth(true_now) is value
        classify(
            "self_contradiction" if contradicts else "honest_deviation",
            kind="metadata",
            label=label,
            operation="C_GenerateKey",
            mechanism="CKM_AES_KEY_GEN",
            expected=CKR_ATTRIBUTE_READ_ONLY,
            actual=CKR_OK,
            summary=f"{label} returned CKR_OK, and the key says {name}=TRUE although it has "
            f"{ATTR_NAMES[int(now)]}={str(value).upper()}"
            if contradicts
            else f"{label} returned CKR_OK, but the template must not have this attribute",
        )

    def test_token_bool_overlong_length(self, p11_raw_session: Any) -> None:
        """C_GenerateKey must reject CK_ULONG-sized CKA_TOKEN template value."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("AES_KEY_GEN not supported")

        mech = mech_simple(CKM_AES_KEY_GEN)
        tmpl = template(
            attr_ulong(CKA_VALUE_LEN, normal_size(rs, AES, 128) // 8),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_ENCRYPT, True),
            attr_bool(CKA_DECRYPT, True),
        )
        _storage = make_bool_attr_overlong(tmpl, 1)
        key = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(
            rs.sh,
            mech.byref(),
            tmpl.ptr,
            tmpl.count,
            byref(key),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, key.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_GenerateKey with CK_ULONG-sized CKA_TOKEN boolean attribute",
            kind="metadata",
        )

    @pytest.mark.parametrize(
        ("attr_len", "case_name"),
        [
            pytest.param(1, "underlong", id="underlong"),
            pytest.param(sizeof(CK_ULONG) + 1, "overlong", id="overlong"),
        ],
    )
    def test_value_len_ulong_malformed_length(
        self,
        p11_raw_session: Any,
        attr_len: int,
        case_name: str,
    ) -> None:
        """C_GenerateKey must reject non-CK_ULONG-sized CKA_VALUE_LEN."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("AES_KEY_GEN not supported")

        length = normal_size(rs, AES, 128) // 8
        mech = mech_simple(CKM_AES_KEY_GEN)
        tmpl = template(
            attr_ulong(CKA_VALUE_LEN, length),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_ENCRYPT, True),
            attr_bool(CKA_DECRYPT, True),
        )
        _storage = make_ulong_attr_with_length(tmpl, 0, length, attr_len)
        key = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(
            rs.sh,
            mech.byref(),
            tmpl.ptr,
            tmpl.count,
            byref(key),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, key.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=f"C_GenerateKey with {case_name} CKA_VALUE_LEN CK_ULONG attribute",
        )


class TestGenerateKeyPairErrors:
    """Error conditions for C_GenerateKeyPair (Sec.5.14.2)."""

    def test_bad_rsa_size_zero(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """RSA key size 0 -> CKR_ATTRIBUTE_VALUE_INVALID."""
        rs = p11_raw_session
        mech = mech_simple(CKM_RSA_PKCS_KEY_PAIR_GEN)
        pub_tmpl = _rsa_public(0)
        priv_tmpl = template()
        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
            classify(
                "accepted_invalid",
                kind="policy",
                label="C_GenerateKeyPair:RSA-size-zero",
                operation="C_GenerateKeyPair",
                mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                actual=rv,
                summary="Should have rejected RSA key size 0",
            )
        zero = replace(CKR_KEYGEN["genkeypair_bad_size"], spec_ckr=ZERO_SIZE_RVS)
        assert_ckr(zero, rv, ckr_strict)

    def test_bad_rsa_size_tiny(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """RSA key size 64 (too small) -> reject."""
        rs = p11_raw_session
        mech = mech_simple(CKM_RSA_PKCS_KEY_PAIR_GEN)
        pub_tmpl = _rsa_public(64)
        priv_tmpl = template()
        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
            classify(
                "accepted_invalid",
                kind="policy",
                label="C_GenerateKeyPair:RSA-size-tiny",
                operation="C_GenerateKeyPair",
                mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                actual=rv,
                summary="Should have rejected RSA key size 64",
            )
        assert_ckr(CKR_KEYGEN["genkeypair_bad_size"], rv, ckr_strict)

    def test_mechanism_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Using AES mechanism for keypair gen -> CKR_MECHANISM_INVALID."""
        rs = p11_raw_session
        mech = mech_simple(CKM_AES_ECB)
        pub_tmpl = _rsa_public(2048)
        priv_tmpl = template()
        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
            classify(
                "accepted_invalid",
                kind="policy",
                label="C_GenerateKeyPair:AES-mechanism",
                operation="C_GenerateKeyPair",
                actual=rv,
                summary="Should have rejected AES_ECB for RSA keypair generation",
            )
        assert_ckr(CKR_KEYGEN["genkeypair_mechanism_invalid"], rv, ckr_strict)

    def test_ec_curve_not_supported(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """EC keygen with unsupported/invalid curve -> CKR_CURVE_NOT_SUPPORTED."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("EC key gen not supported")
        # Use a bogus OID that no module should support
        bogus_oid = bytes([0x06, 0x05, 0xDE, 0xAD, 0xBE, 0xEF, 0x00])
        mech = mech_simple(CKM_EC_KEY_PAIR_GEN)
        pub_tmpl = template(attr_bytes(CKA_EC_PARAMS, bogus_oid))
        priv_tmpl = template()
        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
            classify(
                "accepted_invalid",
                kind="policy",
                label="C_GenerateKeyPair:bogus-EC-curve",
                operation="C_GenerateKeyPair",
                mechanism="CKM_EC_KEY_PAIR_GEN",
                actual=rv,
                summary="Should have rejected bogus EC curve OID",
            )
        assert_ckr(CKR_KEYGEN["genkeypair_curve_not_supported"], rv, ckr_strict)

    def test_attribute_type_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Keygen with bogus attribute type -> CKR_ATTRIBUTE_TYPE_INVALID."""
        rs = p11_raw_session
        exp = CKR_KEYGEN["genkey_attribute_type_invalid"]
        mech = mech_simple(CKM_AES_KEY_GEN)
        tmpl = template(
            attr_ulong(CKA_VALUE_LEN, normal_size(rs, AES) // 8),
            attr_bool(0xFFFFFFFF, True),  # Bogus attribute type
        )
        key = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(
            rs.sh,
            mech.byref(),
            tmpl.ptr,
            tmpl.count,
            byref(key),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, key.value)
            if not exp.allow_success:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_GenerateKey:bogus-attribute-type",
                    operation="C_GenerateKey",
                    actual=rv,
                    summary="Should have rejected bogus attribute type",
                )
        else:
            assert_ckr(exp, rv, ckr_strict)

    def test_domain_params_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """EC keygen with malformed EC params -> CKR_DOMAIN_PARAMS_INVALID."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("EC key gen not supported")
        # An object identifier of 5 bytes, of which only 2 are there. A right encoding of an
        # unknown curve is another case, with the code CKR_CURVE_NOT_SUPPORTED (v3.2, 6.3).
        bad_params = bytes([0x06, 0x05, 0x2B, 0x81])
        mech = mech_simple(CKM_EC_KEY_PAIR_GEN)
        pub_tmpl = template(attr_bytes(CKA_EC_PARAMS, bad_params))
        priv_tmpl = template()
        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
            classify(
                "accepted_invalid",
                kind="policy",
                label="C_GenerateKeyPair:malformed-EC-params",
                operation="C_GenerateKeyPair",
                mechanism="CKM_EC_KEY_PAIR_GEN",
                actual=rv,
                summary="Should have rejected malformed EC params",
            )
        assert_ckr(CKR_KEYGEN["genkeypair_domain_params_invalid"], rv, ckr_strict)

    def test_public_token_bool_overlong_length(self, p11_raw_session: Any) -> None:
        """C_GenerateKeyPair must reject CK_ULONG-sized public CKA_TOKEN."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA_PKCS_KEY_PAIR_GEN not supported")

        mech = mech_simple(CKM_RSA_PKCS_KEY_PAIR_GEN)
        pub_tmpl = template(
            attr_ulong(CKA_MODULUS_BITS, 2048),
            attr_bytes(CKA_PUBLIC_EXPONENT, b"\x01\x00\x01"),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_VERIFY, True),
            attr_bool(CKA_ENCRYPT, True),
        )
        priv_tmpl = template(
            attr_bool(CKA_SIGN, True),
            attr_bool(CKA_DECRYPT, True),
        )
        _storage = make_bool_attr_overlong(pub_tmpl, 2)
        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_GenerateKeyPair with CK_ULONG-sized public CKA_TOKEN boolean attribute",
        )

    def test_private_token_bool_overlong_length(self, p11_raw_session: Any) -> None:
        """C_GenerateKeyPair must reject CK_ULONG-sized private CKA_TOKEN."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA_PKCS_KEY_PAIR_GEN not supported")

        mech = mech_simple(CKM_RSA_PKCS_KEY_PAIR_GEN)
        pub_tmpl = template(
            attr_ulong(CKA_MODULUS_BITS, 2048),
            attr_bytes(CKA_PUBLIC_EXPONENT, b"\x01\x00\x01"),
            attr_bool(CKA_VERIFY, True),
            attr_bool(CKA_ENCRYPT, True),
        )
        priv_tmpl = template(
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_SIGN, True),
            attr_bool(CKA_DECRYPT, True),
        )
        _storage = make_bool_attr_overlong(priv_tmpl, 0)
        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_GenerateKeyPair with CK_ULONG-sized private CKA_TOKEN boolean attribute",
        )

    @pytest.mark.parametrize(
        "malformed_template",
        ["public", "private"],
        ids=["public-template", "private-template"],
    )
    def test_ec_token_bool_overlong_length(
        self, p11_raw_session: Any, malformed_template: str
    ) -> None:
        """EC C_GenerateKeyPair must reject CK_ULONG-sized CKA_TOKEN."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("EC_KEY_PAIR_GEN not supported")

        curve_oid = encode_named_curve_parameters(normal_size(rs, EC))
        mech = mech_simple(CKM_EC_KEY_PAIR_GEN)
        control_pub_tmpl = template(
            attr_bytes(CKA_EC_PARAMS, curve_oid),
            attr_bool(CKA_VERIFY, True),
        )
        control_priv_tmpl = template(attr_bool(CKA_SIGN, True))
        control_pub = CK_OBJECT_HANDLE(0)
        control_priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            control_pub_tmpl.ptr,
            control_pub_tmpl.count,
            control_priv_tmpl.ptr,
            control_priv_tmpl.count,
            byref(control_pub),
            byref(control_priv),
        )
        if rv != CKR_OK:
            xfail_as(
                "not_operational",
                label="EC_KEY_PAIR_GEN:P-256-control",
                operation="C_GenerateKeyPair",
                mechanism="CKM_EC_KEY_PAIR_GEN",
                actual=rv,
                summary=f"EC P-256 keypair generation is not operational: {ckr_name(rv)}",
            )
        destroy_quietly(rs.raw, rs.sh, control_pub.value)
        destroy_quietly(rs.raw, rs.sh, control_priv.value)

        if malformed_template == "public":
            pub_tmpl = template(
                attr_bytes(CKA_EC_PARAMS, curve_oid),
                attr_bool(CKA_TOKEN, False),
                attr_bool(CKA_VERIFY, True),
            )
            priv_tmpl = template(attr_bool(CKA_SIGN, True))
            _storage = make_bool_attr_overlong(pub_tmpl, 1)
        else:
            pub_tmpl = template(
                attr_bytes(CKA_EC_PARAMS, curve_oid),
                attr_bool(CKA_VERIFY, True),
            )
            priv_tmpl = template(
                attr_bool(CKA_TOKEN, False),
                attr_bool(CKA_SIGN, True),
            )
            _storage = make_bool_attr_overlong(priv_tmpl, 0)
        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=(
                f"EC C_GenerateKeyPair with CK_ULONG-sized {malformed_template} "
                "CKA_TOKEN boolean attribute"
            ),
        )

    @pytest.mark.pqc
    @pytest.mark.parametrize(
        ("malformed_template", "attr_len", "case_name"),
        [
            pytest.param("public", 1, "underlong", id="public-underlong"),
            pytest.param("public", sizeof(CK_ULONG) + 1, "overlong", id="public-overlong"),
            pytest.param("private", 1, "underlong", id="private-underlong"),
            pytest.param("private", sizeof(CK_ULONG) + 1, "overlong", id="private-overlong"),
        ],
    )
    def test_ml_kem_parameter_set_ulong_malformed_length(
        self,
        p11_raw_session: Any,
        malformed_template: str,
        attr_len: int,
        case_name: str,
    ) -> None:
        """ML-KEM CKA_PARAMETER_SET with non-CK_ULONG-sized storage must be rejected."""
        rs = p11_raw_session
        if not rs.has_mechanism("ML_KEM_KEY_PAIR_GEN"):
            pytest.skip("ML_KEM_KEY_PAIR_GEN not supported")

        mech = mech_simple(CKM_ML_KEM_KEY_PAIR_GEN)
        control_pub_tmpl = template(
            attr_bool(CKA_ENCAPSULATE, True),
            attr_ulong(CKA_PARAMETER_SET, CKP_ML_KEM_768),
            attr_bool(CKA_TOKEN, False),
        )
        # NOTE (fw#117): no CKA_SENSITIVE request -- the keys are only
        # destroyed, never read, so the token chooses sensitivity. Asking
        # FALSE fails on always-sensitive modules (cf. fe177ee8).
        # The standard forbids CKA_PARAMETER_SET in the private template (footnote 4).
        control_priv_tmpl = template(
            attr_bool(CKA_DECAPSULATE, True),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_EXTRACTABLE, False),
        )
        control_pub = CK_OBJECT_HANDLE(0)
        control_priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            control_pub_tmpl.ptr,
            control_pub_tmpl.count,
            control_priv_tmpl.ptr,
            control_priv_tmpl.count,
            byref(control_pub),
            byref(control_priv),
        )
        if rv != CKR_OK:
            xfail_as(
                "not_operational",
                label="ML_KEM_KEY_PAIR_GEN:768-control",
                operation="C_GenerateKeyPair",
                mechanism="CKM_ML_KEM_KEY_PAIR_GEN",
                actual=rv,
                summary=f"ML-KEM-768 keypair generation is not operational: {ckr_name(rv)}",
            )
        destroy_quietly(rs.raw, rs.sh, control_pub.value)
        destroy_quietly(rs.raw, rs.sh, control_priv.value)

        pub_tmpl = template(
            attr_bool(CKA_ENCAPSULATE, True),
            attr_ulong(CKA_PARAMETER_SET, CKP_ML_KEM_768),
            attr_bool(CKA_TOKEN, False),
        )
        private = [
            attr_bool(CKA_DECAPSULATE, True),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_EXTRACTABLE, False),
        ]
        if malformed_template == "public":
            priv_tmpl = template(*private)
            _storage = make_ulong_attr_with_length(pub_tmpl, 1, CKP_ML_KEM_768, attr_len)
        else:
            priv_tmpl = template(attr_ulong(CKA_PARAMETER_SET, CKP_ML_KEM_768), *private)
            _storage = make_ulong_attr_with_length(priv_tmpl, 0, CKP_ML_KEM_768, attr_len)

        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
        classify_negative_rv(
            rv,
            _PARAMETER_SET_REFUSALS[malformed_template],
            label=(
                f"ML-KEM C_GenerateKeyPair with {case_name} {malformed_template} "
                "CKA_PARAMETER_SET CK_ULONG attribute"
            ),
        )

    @pytest.mark.pqc
    @pytest.mark.parametrize(
        ("malformed_template", "attr_len", "case_name"),
        [
            pytest.param("public", 1, "underlong", id="public-underlong"),
            pytest.param("public", sizeof(CK_ULONG) + 1, "overlong", id="public-overlong"),
            pytest.param("private", 1, "underlong", id="private-underlong"),
            pytest.param("private", sizeof(CK_ULONG) + 1, "overlong", id="private-overlong"),
        ],
    )
    def test_ml_dsa_parameter_set_ulong_malformed_length(
        self,
        p11_raw_session: Any,
        malformed_template: str,
        attr_len: int,
        case_name: str,
    ) -> None:
        """ML-DSA CKA_PARAMETER_SET with non-CK_ULONG-sized storage must be rejected."""
        rs = p11_raw_session
        if not rs.has_mechanism("ML_DSA_KEY_PAIR_GEN"):
            pytest.skip("ML_DSA_KEY_PAIR_GEN not supported")

        mech = mech_simple(CKM_ML_DSA_KEY_PAIR_GEN)
        control_pub_tmpl = template(
            attr_bool(CKA_VERIFY, True),
            attr_ulong(CKA_PARAMETER_SET, CKP_ML_DSA_65),
            attr_bool(CKA_TOKEN, False),
        )
        # NOTE (fw#117): no CKA_SENSITIVE request -- the keys are only
        # destroyed, never read, so the token chooses sensitivity. Asking
        # FALSE fails on always-sensitive modules (cf. fe177ee8).
        # The standard forbids CKA_PARAMETER_SET in the private template (footnote 4).
        control_priv_tmpl = template(
            attr_bool(CKA_SIGN, True),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_EXTRACTABLE, False),
        )
        control_pub = CK_OBJECT_HANDLE(0)
        control_priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            control_pub_tmpl.ptr,
            control_pub_tmpl.count,
            control_priv_tmpl.ptr,
            control_priv_tmpl.count,
            byref(control_pub),
            byref(control_priv),
        )
        if rv != CKR_OK:
            xfail_as(
                "not_operational",
                label="ML_DSA_KEY_PAIR_GEN:65-control",
                operation="C_GenerateKeyPair",
                mechanism="CKM_ML_DSA_KEY_PAIR_GEN",
                actual=rv,
                summary=f"ML-DSA-65 keypair generation is not operational: {ckr_name(rv)}",
            )
        destroy_quietly(rs.raw, rs.sh, control_pub.value)
        destroy_quietly(rs.raw, rs.sh, control_priv.value)

        pub_tmpl = template(
            attr_bool(CKA_VERIFY, True),
            attr_ulong(CKA_PARAMETER_SET, CKP_ML_DSA_65),
            attr_bool(CKA_TOKEN, False),
        )
        private = [
            attr_bool(CKA_SIGN, True),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_EXTRACTABLE, False),
        ]
        if malformed_template == "public":
            priv_tmpl = template(*private)
            _storage = make_ulong_attr_with_length(pub_tmpl, 1, CKP_ML_DSA_65, attr_len)
        else:
            priv_tmpl = template(attr_ulong(CKA_PARAMETER_SET, CKP_ML_DSA_65), *private)
            _storage = make_ulong_attr_with_length(priv_tmpl, 0, CKP_ML_DSA_65, attr_len)

        pub = CK_OBJECT_HANDLE(0)
        priv = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub),
            byref(priv),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub.value)
            destroy_quietly(rs.raw, rs.sh, priv.value)
        classify_negative_rv(
            rv,
            _PARAMETER_SET_REFUSALS[malformed_template],
            label=(
                f"ML-DSA C_GenerateKeyPair with {case_name} {malformed_template} "
                "CKA_PARAMETER_SET CK_ULONG attribute"
            ),
        )
