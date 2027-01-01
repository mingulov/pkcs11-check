"""CKR compliance tests for object management functions.

Covers C_CreateObject, C_CopyObject, C_DestroyObject, C_GetObjectSize,
C_GetAttributeValue, C_SetAttributeValue, C_FindObjects*.

Source: PKCS#11 v3.2-5.7.9.
"""

from __future__ import annotations

from ctypes import byref, c_ubyte, sizeof
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pkcs11_check.classification import classify, fail_as, record_as, xfail_as
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import (
    attr_array,
    attr_bool,
    attr_bytes,
    attr_ulong,
    mech_simple,
    mech_ulong,
    template,
)
from pkcs11_check.raw.pack_mechanisms import mech_hkdf
from pkcs11_check.raw.recipes import (
    create_object,
    derive_key,
    destroy_quietly,
    find_objects,
    gen_ec_keypair,
    import_secret_key,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.same_object import with_known_handles
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_OBJECT_HANDLE,
    CK_SESSION_INFO,
    CK_ULONG,
    CKA_ALLOWED_MECHANISMS,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_PRIVATE_EXPONENT,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKF_DERIVE,
    CKF_HKDF_SALT_KEY,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_RSA,
    CKM_AES_ECB,
    CKM_CONCATENATE_BASE_AND_KEY,
    CKM_DH_PKCS_KEY_PAIR_GEN,
    CKM_HKDF_DERIVE,
    CKM_SHA256,
    CKO_DATA,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._closed_value import read_closed
from pkcs11_check.testcases._error_tuples import TEMPLATE_ERRORS
from pkcs11_check.testcases._find_pages import read_find_pages
from pkcs11_check.testcases._key_pairs import gen_rsa_keypair
from pkcs11_check.testcases._own_objects import is_free_or_ours, new_label
from pkcs11_check.testcases._well_formed import DATA_OBJECT, RSA_PUBLIC_KEY, aes_key, require_import
from pkcs11_check.testcases._wrong_refusal import (
    fail_if_done,
    fail_if_left_over,
    made_with_label,
    told_as_number,
)
from pkcs11_check.testcases.ckr import _object_policy as _qc4
from pkcs11_check.testcases.ckr._malformed_attrs import (
    make_attr_null_pointer,
    make_bool_attr_overlong,
    make_ulong_attr_with_length,
)
from pkcs11_check.testcases.conftest import (
    assert_correct,
    assert_no_module_fault,
    classify_lifecycle_effect,
    classify_negative_rv,
    classify_policy_enforcement,
    classify_refusal,
    gen_aes_key_or_xfail,
    gen_ec_keypair_or_xfail,
    gen_rsa_keypair_or_xfail,
    skip_unless_create_object_supported,
    skip_unless_mechanism_flag,
)

pytestmark = pytest.mark.access

_RSA_SECRET_PARTS = (CKA_PRIVATE_EXPONENT, CKA_PRIME_1, CKA_PRIME_2)


class TestCreateObjectErrors:
    """Error conditions for C_CreateObject (Sec.5.7.1)."""

    @pytest.fixture(autouse=True)
    def _skip_if_no_create_object(self, p11_raw_session: Any) -> None:
        skip_unless_create_object_supported(p11_raw_session)

    def test_missing_class(self, p11_raw_session: Any) -> None:
        """Missing CKA_CLASS -> CKR_TEMPLATE_INCOMPLETE."""
        rs = p11_raw_session
        tmpl = template(
            attr_bytes(CKA_LABEL, own := new_label()),
            attr_bool(CKA_TOKEN, False),
        )
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
            classify(
                "accepted_invalid",
                kind="policy",
                label="C_CreateObject:missing-class",
                operation="C_CreateObject",
                actual=rv,
                summary="Should have rejected template without CKA_CLASS",
            )
        fail_if_left_over(rs, rv, own, asked="C_CreateObject without CKA_CLASS")
        assert_no_module_fault(rv, "C_CreateObject:missing-class", of_bad_request=True)
        classify_negative_rv(
            rv, TEMPLATE_ERRORS, label="C_CreateObject:missing-class", operation="C_CreateObject"
        )
        require_import(rs, rv, DATA_OBJECT, "data object")

    def test_missing_key_type(self, p11_raw_session: Any) -> None:
        """A secret key without CKA_KEY_TYPE, which has no default -> CKR_TEMPLATE_INCOMPLETE."""
        rs = p11_raw_session
        attrs: dict[int, Any] = {k: v for k, v in aes_key(rs).items() if k != CKA_KEY_TYPE}
        attrs[CKA_LABEL] = own = new_label()
        label = "C_CreateObject: secret key without CKA_KEY_TYPE"
        try:
            handle = create_object(rs.raw, rs.sh, attrs)
        except CkrAssertionError as exc:
            rv = exc.rv
        else:
            destroy_quietly(rs.raw, rs.sh, handle)
            rv = int(CKR_OK)
        fail_if_left_over(rs, rv, own, asked="C_CreateObject of a secret key without CKA_KEY_TYPE")
        classify_negative_rv(rv, TEMPLATE_ERRORS, label=label, operation="C_CreateObject")
        require_import(rs, rv, aes_key(rs), "AES key")

    def test_public_key_without_key_type(self, p11_raw_session: Any) -> None:
        """The same of an RSA public key: "MUST be specified", also if CKA_MODULUS hints at it."""
        rs = p11_raw_session
        good: dict[int, Any] = {**RSA_PUBLIC_KEY, CKA_TOKEN: False}
        asked = "C_CreateObject of an RSA public key without CKA_KEY_TYPE"
        attrs = {kind: value for kind, value in good.items() if kind != CKA_KEY_TYPE}
        attrs[CKA_LABEL] = own = new_label()
        try:
            destroy_quietly(rs.raw, rs.sh, create_object(rs.raw, rs.sh, attrs))
            rv = int(CKR_OK)
        except CkrAssertionError as exc:
            rv = exc.rv
        fail_if_left_over(rs, rv, own, asked=asked)
        classify_negative_rv(rv, TEMPLATE_ERRORS, label=asked, operation="C_CreateObject")
        require_import(rs, rv, good, "RSA public key")

    def test_invalid_class_value(self, p11_raw_session: Any) -> None:
        """CKA_CLASS=0x7EADBEEF -> CKR_ATTRIBUTE_VALUE_INVALID."""
        rs = p11_raw_session
        tmpl = template(
            attr_ulong(CKA_CLASS, 0x7EADBEEF),  # below the numbers of the vendors
            attr_bool(CKA_TOKEN, False),
            attr_bytes(CKA_LABEL, own := new_label()),
        )
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
            classify(
                "accepted_invalid",
                kind="policy",
                label="C_CreateObject:invalid-class-value",
                operation="C_CreateObject",
                actual=rv,
                summary="Should have rejected invalid CKA_CLASS value",
            )
        fail_if_left_over(rs, rv, own, asked="C_CreateObject with CKA_CLASS 0x7eadbeef")
        assert_no_module_fault(rv, "C_CreateObject:invalid-class-value", of_bad_request=True)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_CreateObject:invalid-class-value",
            operation="C_CreateObject",
        )
        require_import(rs, rv, DATA_OBJECT, "data object")

    def test_conflicting_class_keytype(self, p11_raw_session: Any) -> None:
        """DATA object with KEY_TYPE -> reject or ignore."""
        rs = p11_raw_session
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_DATA),
            attr_ulong(CKA_KEY_TYPE, CKK_AES),
            attr_bytes(CKA_VALUE, b"conflict"),
            attr_bool(CKA_TOKEN, False),
            attr_bytes(CKA_LABEL, own := new_label()),
        )
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            # Some modules ignore KEY_TYPE on DATA - acceptable
            destroy_quietly(rs.raw, rs.sh, handle.value)
        else:
            fail_if_left_over(
                rs, rv, own, asked="C_CreateObject of a data object with CKA_KEY_TYPE"
            )
            assert_no_module_fault(
                rv, "C_CreateObject:conflicting-class-key-type", of_bad_request=True
            )
            classify_negative_rv(
                rv,
                TEMPLATE_ERRORS,
                label="C_CreateObject:conflicting-class-key-type",
                operation="C_CreateObject",
            )
            require_import(rs, rv, DATA_OBJECT, "data object")

    def test_token_bool_overlong_length(self, p11_raw_session: Any) -> None:
        """CKA_TOKEN with CK_ULONG-sized value storage must be rejected."""
        rs = p11_raw_session
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_DATA),
            attr_bytes(CKA_LABEL, own := new_label()),
            attr_bytes(CKA_VALUE, b"value"),
            attr_bool(CKA_TOKEN, False),
        )
        _storage = make_bool_attr_overlong(tmpl, 3)
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(rs, rv, own, asked="C_CreateObject with a CKA_TOKEN of CK_ULONG size")
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_CreateObject with CK_ULONG-sized CKA_TOKEN boolean attribute",
        )
        require_import(rs, rv, DATA_OBJECT, "data object")

    @pytest.mark.parametrize(
        ("attr_len", "case_name"),
        [
            pytest.param(1, "underlong", id="underlong"),
            pytest.param(sizeof(CK_ULONG) + 1, "overlong", id="overlong"),
        ],
    )
    def test_class_ulong_malformed_length(
        self,
        p11_raw_session: Any,
        attr_len: int,
        case_name: str,
    ) -> None:
        """CKA_CLASS with non-CK_ULONG-sized storage must be rejected."""
        rs = p11_raw_session
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_DATA),
            attr_bytes(CKA_LABEL, own := new_label()),
            attr_bytes(CKA_VALUE, b"value"),
            attr_bool(CKA_TOKEN, False),
        )
        _storage = make_ulong_attr_with_length(tmpl, 0, CKO_DATA, attr_len)
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs, rv, own, asked=f"C_CreateObject with a CKA_CLASS of a wrong length ({case_name})"
        )
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=f"C_CreateObject with {case_name} CKA_CLASS CK_ULONG attribute",
        )
        require_import(rs, rv, DATA_OBJECT, "data object")

    @pytest.mark.parametrize(
        ("attr_len", "case_name"),
        [
            pytest.param(1, "underlong", id="underlong"),
            pytest.param(sizeof(CK_ULONG) + 1, "overlong", id="overlong"),
        ],
    )
    def test_key_type_ulong_malformed_length(
        self,
        p11_raw_session: Any,
        attr_len: int,
        case_name: str,
    ) -> None:
        """CKA_KEY_TYPE with non-CK_ULONG-sized storage must be rejected."""
        rs = p11_raw_session
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_AES),
            attr_bytes(CKA_VALUE, b"\x01" * 16),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_SENSITIVE, False),
            attr_bytes(CKA_LABEL, own := new_label()),
        )
        _storage = make_ulong_attr_with_length(tmpl, 1, CKK_AES, attr_len)
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs, rv, own, asked=f"C_CreateObject with a CKA_KEY_TYPE of a wrong length ({case_name})"
        )
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=f"C_CreateObject with {case_name} CKA_KEY_TYPE CK_ULONG attribute",
        )
        require_import(rs, rv, {**aes_key(rs), CKA_SENSITIVE: False}, "AES key")

    def test_allowed_mechanisms_null_pointer_nonzero_length(
        self,
        p11_raw_session: Any,
    ) -> None:
        """CKA_ALLOWED_MECHANISMS must reject NULL_PTR with nonzero length."""
        rs = p11_raw_session
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_AES),
            attr_bytes(CKA_VALUE, aes_key(rs)[CKA_VALUE]),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_SENSITIVE, False),
            attr_bool(CKA_ENCRYPT, True),
            attr_array(CKA_ALLOWED_MECHANISMS, [CKM_AES_ECB]),
            attr_bytes(CKA_LABEL, own := new_label()),
        )
        make_attr_null_pointer(tmpl, 6, sizeof(CK_ULONG))
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs, rv, own, asked="C_CreateObject with a length but no data for CKA_ALLOWED_MECHANISMS"
        )
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label=("C_CreateObject with CKA_ALLOWED_MECHANISMS NULL_PTR and nonzero ulValueLen"),
        )
        require_import(rs, rv, {**aes_key(rs), CKA_SENSITIVE: False}, "AES key")

    def test_allowed_mechanisms_empty_null_pointer_enforced(
        self,
        p11_raw_session: Any,
    ) -> None:
        """Accepted empty CKA_ALLOWED_MECHANISMS arrays must block mechanism use."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_ECB"):
            pytest.skip("CKM_AES_ECB not supported")
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_AES),
            attr_bytes(CKA_VALUE, aes_key(rs)[CKA_VALUE]),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_SENSITIVE, False),
            attr_bool(CKA_ENCRYPT, True),
            attr_array(CKA_ALLOWED_MECHANISMS, [CKM_AES_ECB]),
            attr_bytes(CKA_LABEL, own := new_label()),
        )
        make_attr_null_pointer(tmpl, 6, 0)
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv != CKR_OK:
            fail_if_left_over(
                rs, rv, own, asked="C_CreateObject with an empty CKA_ALLOWED_MECHANISMS"
            )
            classify_negative_rv(
                rv,
                TEMPLATE_ERRORS,
                label=("C_CreateObject with empty CKA_ALLOWED_MECHANISMS NULL_PTR array"),
            )
            require_import(rs, rv, {**aes_key(rs), CKA_SENSITIVE: False}, "AES key")
            return

        try:
            attrs = read_attributes(rs.raw, rs.sh, handle.value, [CKA_ALLOWED_MECHANISMS])
            allowed_mechanisms = attr_or_record(
                attrs,
                CKA_ALLOWED_MECHANISMS,
                label=(
                    "CKA_ALLOWED_MECHANISMS empty-array enforcement readback "
                    "for C_EncryptInit/C_Encrypt"
                ),
                reason="not_operational",
                inherit_mechanism=False,
            )
            # rv == CKR_OK above already proves the module accepted the empty
            # (NULL_PTR/0-length) CKA_ALLOWED_MECHANISMS template at creation --
            # independent claim evidence a missing readback must not downgrade.
            if allowed_mechanisms is MISSING_ATTRIBUTE:
                claimed = True
            else:
                claimed = allowed_mechanisms == []
            mech = mech_simple(CKM_AES_ECB)
            answer = int(rs.raw.C_EncryptInit(rs.sh, mech.byref(), handle.value))
            step = "C_EncryptInit"
            if answer == CKR_OK:
                plaintext = (c_ubyte * 16)(*range(16))
                ciphertext = (c_ubyte * 32)()
                ciphertext_len = CK_ULONG(32)
                answer = int(
                    rs.raw.C_Encrypt(rs.sh, plaintext, 16, ciphertext, byref(ciphertext_len))
                )
                step = "C_Encrypt"
            label = "CKA_ALLOWED_MECHANISMS empty-array enforcement for C_EncryptInit/C_Encrypt"
            encrypted = answer == CKR_OK
            classify_policy_enforcement(claimed=claimed, violated=encrypted, label=label)
            if not encrypted:
                classify_refusal(
                    answer,
                    (CKR_KEY_FUNCTION_NOT_PERMITTED, CKR_MECHANISM_INVALID),
                    label=label,
                    operation=step,
                    mechanism="CKM_AES_ECB",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, handle.value)

    def test_rsa_public_key_import_missing_modulus(self, p11_raw_session: Any) -> None:
        """Raw RSA public-key import without CKA_MODULUS must be rejected.

        A minimal RSA public-key template (CKA_CLASS + CKA_KEY_TYPE +
        CKA_PUBLIC_EXPONENT) omits the mandatory CKA_MODULUS attribute.
        The module must reject the incomplete template; accepting it would create
        a malformed key object (PKCS#11 v3.2 §C_CreateObject mandatory attributes).
        """
        rs = p11_raw_session
        # Three-byte exponent 65537 (0x010001)
        exponent = b"\x01\x00\x01"
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_RSA),
            attr_bytes(CKA_PUBLIC_EXPONENT, exponent),
            attr_bool(CKA_TOKEN, False),
            attr_bytes(CKA_LABEL, own := new_label()),
        )
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs, rv, own, asked="C_CreateObject of an RSA public key without CKA_MODULUS"
        )
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_CreateObject:rsa-public-missing-modulus",
        )
        require_import(rs, rv, {**RSA_PUBLIC_KEY, CKA_TOKEN: False}, "RSA public key")

    def test_rsa_public_key_import_missing_exponent(self, p11_raw_session: Any) -> None:
        """Raw RSA public-key import without CKA_PUBLIC_EXPONENT must be rejected.

        A minimal RSA public-key template (CKA_CLASS + CKA_KEY_TYPE +
        CKA_MODULUS) omits the mandatory CKA_PUBLIC_EXPONENT attribute.
        The module must reject the incomplete template; accepting it would create
        a malformed key object (PKCS#11 v3.2 §C_CreateObject mandatory attributes).
        """
        rs = p11_raw_session
        # 2048-bit RSA modulus placeholder; arbitrary bytes — conformant modules
        # must reject at template validation, before inspecting the key material.
        modulus = b"\x00" * 256
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_RSA),
            attr_bytes(CKA_MODULUS, modulus),
            attr_bool(CKA_TOKEN, False),
            attr_bytes(CKA_LABEL, own := new_label()),
        )
        handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle.value)
        fail_if_left_over(
            rs, rv, own, asked="C_CreateObject of an RSA public key without CKA_PUBLIC_EXPONENT"
        )
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_CreateObject:rsa-public-missing-exponent",
        )
        require_import(rs, rv, {**RSA_PUBLIC_KEY, CKA_TOKEN: False}, "RSA public key")


class TestGenerateKeyPairErrors:
    """Error conditions for C_GenerateKeyPair (Sec.5.16.1)."""

    def test_dh_keygen_missing_prime_and_base(self, p11_raw_session: Any) -> None:
        """C_GenerateKeyPair(CKM_DH_PKCS_KEY_PAIR_GEN) without CKA_PRIME/CKA_BASE must reject.

        DH key generation requires CKA_PRIME and CKA_BASE in the public-key
        template to define the domain parameters. Omitting both leaves the template
        incomplete; a conformant module must return CKR_TEMPLATE_INCOMPLETE (or an
        equivalent error) and must never NULL-deref the missing parameters
        (PKCS#11 v3.2 §C_GenerateKeyPair mandatory template attributes).
        """
        rs = p11_raw_session
        if not rs.has_mechanism("DH_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_DH_PKCS_KEY_PAIR_GEN not supported")
        # Public-key template: CKA_TOKEN only — intentionally omit CKA_PRIME and
        # CKA_BASE so the domain parameters are absent.
        pub_tmpl = template(attr_bool(CKA_TOKEN, False))
        priv_tmpl = template(attr_bool(CKA_TOKEN, False))
        mech = mech_simple(CKM_DH_PKCS_KEY_PAIR_GEN)
        pub_h = CK_OBJECT_HANDLE(0)
        priv_h = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKeyPair(
            rs.sh,
            mech.byref(),
            pub_tmpl.ptr,
            pub_tmpl.count,
            priv_tmpl.ptr,
            priv_tmpl.count,
            byref(pub_h),
            byref(priv_h),
        )
        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, pub_h.value)
            destroy_quietly(rs.raw, rs.sh, priv_h.value)
        classify_negative_rv(
            rv,
            TEMPLATE_ERRORS,
            label="C_GenerateKeyPair:dh-missing-prime-base",
        )


class TestGetAttributeErrors:
    """Error conditions for C_GetAttributeValue (Sec.5.7.5)."""

    def test_sensitive_value(self, p11_raw_session: Any) -> None:
        """Reading VALUE on SENSITIVE key -> CKR_ATTRIBUTE_SENSITIVE."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256, attrs={CKA_SENSITIVE: True})
        try:
            # policy claim/effect-check: claimed = the key reports
            # CKA_SENSITIVE=True back; violated = the protected CKA_VALUE is
            # actually readable (read_attributes omits unavailable attributes).
            sens_attrs = read_attributes(rs.raw, rs.sh, key, [CKA_SENSITIVE])
            sensitive_readback = attr_or_record(
                sens_attrs,
                CKA_SENSITIVE,
                label="CKA_SENSITIVE readback on a CKA_SENSITIVE=True key",
                reason="not_operational",
                kind="policy",
                inherit_mechanism=False,
            )
            # gen_aes_key_or_xfail() above raises/xfails unless the module
            # accepted the CKA_SENSITIVE=True template, so reaching this point
            # already proves creation-time acceptance -- independent claim
            # evidence a missing readback must not downgrade.
            if sensitive_readback is MISSING_ATTRIBUTE:
                claimed = True
            else:
                claimed = sensitive_readback is True
            val_attrs = read_closed(rs, key, CKA_VALUE, label="CKA_VALUE of a sensitive key")
            violated = CKA_VALUE in val_attrs
            classify_policy_enforcement(
                claimed=claimed,
                violated=violated,
                label="read CKA_VALUE on a CKA_SENSITIVE=True key "
                "(PKCS#11 v3.2 requires CKR_ATTRIBUTE_SENSITIVE)",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_destroyed_handle(self, p11_raw_session: Any) -> None:
        """Using a destroyed object's handle -> CKR_OBJECT_HANDLE_INVALID."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 128)
        destroy_rv = rs.raw.C_DestroyObject(rs.sh, key)
        if destroy_rv != CKR_OK:
            # F-004: destruction not established -- the handle may still be
            # live (e.g. a stale-handle factory collision), so no
            # use-after-destroy probe ran.
            xfail_as(
                "honest_deviation",
                kind="lifecycle",
                label="C_GetAttributeValue via a destroyed object handle (use-after-destroy)",
                actual=destroy_rv,
                summary=(
                    f"C_DestroyObject returned {ckr_name(destroy_rv)}; destruction not established"
                ),
            )
        info = CK_SESSION_INFO()
        if rs.raw.C_GetSessionInfo(rs.sh, byref(info)) != CKR_OK:
            # F-004: session liveness unproven -- a later
            # CKR_SESSION_HANDLE_INVALID would be unverifiable.
            xfail_as(
                "honest_deviation",
                kind="lifecycle",
                label="C_GetAttributeValue via a destroyed object handle (use-after-destroy)",
                summary="session not live after C_DestroyObject; cannot probe use-after-destroy",
            )
        # Negative op on a destroyed handle. Issue C_GetAttributeValue *directly*
        # (not via read_attributes, which would re-raise the correct
        # CKR_OBJECT_HANDLE_INVALID rejection as a setup error). Sizing call only.
        tmpl = (CK_ATTRIBUTE * 1)()
        tmpl[0].type = CKA_LABEL
        tmpl[0].pValue = None
        tmpl[0].ulValueLen = 0
        rv = rs.raw.C_GetAttributeValue(rs.sh, key, tmpl, 1)
        # CKR_OK -> the read succeeded on a destroyed handle (use-after-destroy)
        # -> fail. A handle-invalid rejection is spec-correct -> pass. Any other
        # clean reject code (including CKR_SESSION_HANDLE_INVALID, whose session
        # premise is unverifiable here) -> xfail (honest non-spec deviation).
        classify_negative_rv(
            rv,
            (CKR_OBJECT_HANDLE_INVALID,),
            label="C_GetAttributeValue via a destroyed object handle (use-after-destroy)",
        )


class TestSetAttributeErrors:
    """Error conditions for C_SetAttributeValue (Sec.5.7.6)."""

    def test_set_readonly_class(self, p11_raw_session: Any) -> None:
        """Setting CKA_CLASS -> CKR_ATTRIBUTE_READ_ONLY."""
        rs = p11_raw_session
        handle = create_object(
            rs.raw,
            rs.sh,
            {
                CKA_CLASS: CKO_DATA,
                CKA_LABEL: "readonly-test",
                CKA_VALUE: b"test",
                CKA_TOKEN: False,
            },
        )
        try:
            # Try to change CKA_CLASS (read-only). lifecycle effect-check:
            # claimed_success = C_SetAttributeValue returned CKR_OK; the
            # contradiction is only real if the read-only value *actually*
            # changed. A CKR_OK no-op (value unchanged) is a wrong code with no
            # harm -> xfail; an honest rejection -> pass.
            tmpl = template(attr_ulong(CKA_CLASS, CKO_SECRET_KEY))
            rv = rs.raw.C_SetAttributeValue(rs.sh, handle, tmpl.ptr, tmpl.count)
            if rv != CKR_OK:
                fail_if_done(
                    rv,
                    (CKR_ATTRIBUTE_READ_ONLY,),
                    function="C_SetAttributeValue",
                    label="C_SetAttributeValue of CKA_CLASS",
                    happened=lambda: told_as_number(
                        rs, handle, CKA_CLASS, CKO_DATA, CKO_SECRET_KEY
                    ),
                )
                # Rejected a write to a read-only attribute -- correct.
                classify_refusal(
                    rv,
                    (CKR_ATTRIBUTE_READ_ONLY,),
                    label="C_SetAttributeValue of CKA_CLASS",
                    operation="C_SetAttributeValue",
                )
                return
            class_attrs = read_attributes(rs.raw, rs.sh, handle, [CKA_CLASS])
            actual_class = attr_or_record(
                class_attrs,
                CKA_CLASS,
                label="C_SetAttributeValue:read-only-class readback",
                reason="not_operational",
                inherit_mechanism=False,
            )
            if actual_class is MISSING_ATTRIBUTE:
                # Cannot tell whether the write took effect or was a no-op;
                # neither the fail nor the xfail branch below is safe to claim.
                return
            if actual_class == CKO_SECRET_KEY:
                # policy: claimed read-only protection on CKA_CLASS yet the write
                # took effect -> self-contradiction.
                fail_as(
                    "self_contradiction",
                    kind="policy",
                    label="C_SetAttributeValue:read-only-class",
                    operation="C_SetAttributeValue",
                    spec_ref="PKCS#11 v3.2",
                    summary=(
                        "C_SetAttributeValue claimed success and the read-only CKA_CLASS "
                        "actually changed (self-contradiction) "
                        "[PKCS#11 v3.2: CKA_CLASS is read-only]"
                    ),
                )
            # CKR_OK no-op: wrong code with no harm (value unchanged) -> xfail.
            xfail_as(
                "honest_deviation",
                label="C_SetAttributeValue:read-only-class",
                operation="C_SetAttributeValue",
                spec_ref="PKCS#11 v3.2",
                summary=(
                    "C_SetAttributeValue returned CKR_OK for a read-only CKA_CLASS write "
                    "but the value was unchanged (no-op; spec prefers CKR_ATTRIBUTE_READ_ONLY)"
                ),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, handle)


class TestCopyObjectErrors:
    """Error conditions for C_CopyObject (Sec.5.7.2)."""

    def test_copy_destroyed_handle(self, p11_raw_session: Any) -> None:
        """Copy destroyed object -> CKR_OBJECT_HANDLE_INVALID."""
        rs = p11_raw_session
        label = new_label()
        key = gen_aes_key_or_xfail(rs, 128, attrs={CKA_LABEL: label})
        destroy_rv = rs.raw.C_DestroyObject(rs.sh, key)
        if destroy_rv == CKR_OK and not is_free_or_ours(
            rs.raw, rs.sh, key, (label,), "a destroyed key"
        ):
            return
        tmpl = template(attr_bytes(CKA_LABEL, own := new_label()))
        new_handle = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CopyObject(
            rs.sh,
            key,
            tmpl.ptr,
            tmpl.count,
            byref(new_handle),
        )
        # lifecycle use-after-destroy effect-check: claimed_success = destroy
        # reported CKR_OK; effect_observed = the copy of the destroyed object
        # produced a live new object handle (the object was usable after
        # destroy).
        produced = rv == CKR_OK and new_handle.value != 0
        if produced:
            destroy_quietly(rs.raw, rs.sh, new_handle.value)
        classify_lifecycle_effect(
            claimed_success=destroy_rv == CKR_OK,
            effect_observed=produced,
            label="copy an object via its destroyed handle (use-after-destroy)",
        )
        fail_if_done(
            rv,
            (CKR_OBJECT_HANDLE_INVALID,),
            function="C_CopyObject",
            label="C_CopyObject with a destroyed handle",
            happened=lambda: made_with_label(rs, own),
        )
        classify_refusal(
            rv,
            (CKR_OBJECT_HANDLE_INVALID,),
            label="C_CopyObject with a destroyed handle",
            allow_ok=True,
            operation="C_CopyObject",
        )

    def test_copy_token_bool_overlong_length(self, p11_raw_session: Any) -> None:
        """C_CopyObject must reject CK_ULONG-sized CKA_TOKEN template value."""
        rs = p11_raw_session
        source = create_object(
            rs.raw,
            rs.sh,
            {
                CKA_CLASS: CKO_DATA,
                CKA_LABEL: "bad-bbool-copy-source",
                CKA_VALUE: b"value",
                CKA_TOKEN: False,
            },
        )
        try:
            tmpl = template(attr_bool(CKA_TOKEN, False), attr_bytes(CKA_LABEL, own := new_label()))
            _storage = make_bool_attr_overlong(tmpl, 0)
            new_handle = CK_OBJECT_HANDLE(0)
            rv = rs.raw.C_CopyObject(
                rs.sh,
                source,
                tmpl.ptr,
                tmpl.count,
                byref(new_handle),
            )
            if rv == CKR_OK:
                destroy_quietly(rs.raw, rs.sh, new_handle.value)
            fail_if_left_over(
                rs,
                rv,
                own,
                asked="C_CopyObject with a CKA_TOKEN of CK_ULONG size",
                function="C_CopyObject",
            )
            classify_negative_rv(
                rv,
                TEMPLATE_ERRORS,
                label="C_CopyObject with CK_ULONG-sized CKA_TOKEN boolean attribute",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, source)


class TestFindObjectsErrors:
    """Error conditions for C_FindObjects* (Sec.5.7.7-5.7.9)."""

    def test_find_with_empty_result(self, p11_raw_session: Any) -> None:
        """FindObjects with template matching nothing -> returns empty list."""
        rs = p11_raw_session
        tmpl = template(attr_bytes(CKA_LABEL, b"nonexistent_ckr_label_xyz"))
        rv = rs.raw.C_FindObjectsInit(rs.sh, tmpl.ptr, tmpl.count)
        expect_rv(rv, CKR_OK, operation="C_FindObjectsInit")
        handles = (CK_OBJECT_HANDLE * 10)()
        count = CK_ULONG(0)
        rv = rs.raw.C_FindObjects(rs.sh, handles, 10, byref(count))
        assert rv == CKR_OK
        rs.raw.C_FindObjectsFinal(rs.sh)
        assert count.value == 0  # Empty is valid - not an error

    def test_find_objects_null_template_zero_count_matches_all(
        self,
        p11_raw_session: Any,
    ) -> None:
        """C_FindObjectsInit(NULL_PTR, 0) is a valid match-all search."""
        rs = p11_raw_session
        handle = create_object(
            rs.raw,
            rs.sh,
            {
                CKA_CLASS: CKO_DATA,
                CKA_LABEL: "ckr-find-null-template",
                CKA_VALUE: b"test",
                CKA_TOKEN: False,
            },
        )
        search_started = False
        try:
            rv = rs.raw.C_FindObjectsInit(rs.sh, None, 0)
            if rv != CKR_OK:
                xfail_as(
                    "not_operational",
                    label="C_FindObjectsInit:null-template-match-all",
                    operation="C_FindObjectsInit",
                    actual=rv,
                    summary=(
                        "C_FindObjectsInit(NULL_PTR, 0) rejected a valid match-all search: "
                        f"{ckr_name(rv)}"
                    ),
                )
            search_started = True

            pages = read_find_pages(rs.raw, rs.sh)
            if pages.end == "refused":
                xfail_as(
                    "not_operational",
                    label="C_FindObjects:null-template-match-all",
                    operation="C_FindObjects",
                    actual=pages.rv,
                    summary=(
                        "C_FindObjects after C_FindObjectsInit(NULL_PTR, 0) rejected "
                        f"a valid search: {ckr_name(pages.rv)}"
                    ),
                )
            assert not pages.excess, (
                "C_FindObjects returned more handles than the caller's ulMaxObjectCount"
            )
            if pages.end != "empty":
                # The match-all search never reported the terminating empty page
                # within a sane bound: a non-terminating operation -> fail.
                fail_as(
                    "crash",
                    label="C_FindObjects:null-template-match-all",
                    operation="C_FindObjects",
                    summary=(
                        "C_FindObjects(NULL_PTR, 0) did not end the search after "
                        f"{len(pages.handles)} handles"
                    ),
                )
            found = pages.handles

            rv = rs.raw.C_FindObjectsFinal(rs.sh)
            search_started = False
            if rv != CKR_OK:
                xfail_as(
                    "not_operational",
                    label="C_FindObjectsFinal:null-template-match-all",
                    operation="C_FindObjectsFinal",
                    actual=rv,
                    summary=(
                        "C_FindObjectsFinal after C_FindObjectsInit(NULL_PTR, 0) rejected "
                        f"a valid search: {ckr_name(rv)}"
                    ),
                )

            assert handle in with_known_handles(rs.raw, rs.sh, found, (handle,)), (
                "C_FindObjectsInit(NULL_PTR, 0) did not match a session object "
                "created before the search"
            )
        finally:
            if search_started:
                rs.raw.C_FindObjectsFinal(rs.sh)
            destroy_quietly(rs.raw, rs.sh, handle)

    def test_find_by_class(self, p11_raw_session: Any) -> None:
        """FindObjects with CKA_CLASS filter works correctly."""
        rs = p11_raw_session
        handle = create_object(
            rs.raw,
            rs.sh,
            {
                CKA_CLASS: CKO_DATA,
                CKA_LABEL: "ckr-find-test",
                CKA_VALUE: b"test",
                CKA_TOKEN: False,
            },
        )
        try:
            search = template(attr_bytes(CKA_LABEL, b"ckr-find-test"))
            rv = rs.raw.C_FindObjectsInit(rs.sh, search.ptr, search.count)
            expect_rv(rv, CKR_OK, operation="C_FindObjectsInit")
            handles = (CK_OBJECT_HANDLE * 10)()
            count = CK_ULONG(0)
            rv = rs.raw.C_FindObjects(rs.sh, handles, 10, byref(count))
            assert rv == CKR_OK
            rs.raw.C_FindObjectsFinal(rs.sh)
            assert count.value >= 1
        finally:
            destroy_quietly(rs.raw, rs.sh, handle)


class TestDestroyObjectErrors:
    """Error conditions for C_DestroyObject (Sec.5.7.3)."""

    def test_destroy_already_destroyed(self, p11_raw_session: Any) -> None:
        """Double destroy -> CKR_OBJECT_HANDLE_INVALID."""
        rs = p11_raw_session
        # lifecycle use-after-destroy effect-check. Tag the object so survival is
        # distinguishable from handle reuse. claimed_success = the first destroy
        # reported CKR_OK; effect_observed = the tagged object is still findable
        # afterwards (the destroy was claimed but did not take effect). The
        # second-destroy return code alone is not the effect.
        tag = new_label()
        key = gen_aes_key_or_xfail(rs, 128, attrs={CKA_LABEL: tag})
        first_rv = rs.raw.C_DestroyObject(rs.sh, key)
        if first_rv == CKR_FUNCTION_NOT_SUPPORTED:
            expect_rv(first_rv, CKR_OK, operation="C_DestroyObject")
        find_tmpl = template(attr_bytes(CKA_LABEL, tag))
        survivors = find_objects(rs.raw, rs.sh, find_tmpl)
        classify_lifecycle_effect(
            claimed_success=first_rv == CKR_OK,
            effect_observed=len(survivors) > 0,
            label="destroy an object then find its tagged content (use-after-destroy)",
        )


_MESSAGE_USE = pytest.param("message", marks=pytest.mark.needs_function("C_MessageEncryptInit"))


class TestAllowedMechanismsDerive:
    """QC4a (#56.1): ALLOWED_MECHANISMS enforcement on the C_DeriveKey base key."""

    @pytest.mark.parametrize("leg", ["included", "excluded"])
    @pytest.mark.parametrize("use", ["classic", _MESSAGE_USE])
    def test_derive_policy_leg(self, p11_raw_session: Any, leg: str, use: str) -> None:
        """Included must complete with a verified effect; excluded must refuse."""
        _qc4._run_derive_policy_leg(p11_raw_session, leg, use)


class TestAllowedMechanismsDeriveAux:
    """QC4a (#56.1): ALLOWED_MECHANISMS enforcement on the C_DeriveKey auxiliary key.

    Single classic path (no message-use variant): the derived generic
    secret is oracle-verified, not round-tripped.
    """

    @pytest.mark.parametrize("leg", ["included", "excluded"])
    def test_derive_aux_policy_leg(self, p11_raw_session: Any, leg: str) -> None:
        """Included must complete verified; excluded must refuse and create nothing."""
        _qc4._run_derive_aux_policy_leg(p11_raw_session, leg)


def _read_back(rs: Any, handle: int, attribute: int, label: str) -> Any:
    """Read one attribute; a refused read is recorded and never taken for the derivation."""
    try:
        attrs = read_attributes(rs.raw, rs.sh, handle, [attribute])
    except CkrAssertionError as exc:
        record_as(
            "not_operational",
            label=f"{label}: readback refused",
            operation="C_GetAttributeValue",
            actual=exc.rv,
            mechanism=None,
            inherit_mechanism=False,
        )
        return MISSING_ATTRIBUTE
    return attr_or_record(
        attrs, attribute, label=label, reason="not_operational", inherit_mechanism=False
    )


class TestDerivePermission:
    """C_DeriveKey must not use a key that says CKA_DERIVE=FALSE."""

    @pytest.mark.parametrize("use", ["hkdf-base-key", "concatenated-key", "hkdf-salt-key"])
    def test_key_without_derive_is_refused(self, p11_raw_session: Any, use: str) -> None:
        """Derive with one key whose CKA_DERIVE is false, after a control where it is true.

        PKCS#11 v3.2 section 4.8.2: "The CKA_DERIVE attribute has the value CK_TRUE if and only
        if it is possible to derive other keys from the key." This binds the base key, and both
        keys of CKM_CONCATENATE_BASE_AND_KEY, which derives "from the concatenation of two
        existing secret keys" (6.43.3): a completed derivation is a failure. No sentence binds
        the salt key of HKDF, which 6.62.3 does not call a key that is derived from, so there a
        completed derivation is only a deviation.
        """
        rs = p11_raw_session
        base_value, other_value = bytes(range(32)), bytes(range(0x80, 0xA0))
        if use == "concatenated-key":
            mechanism = CKM_CONCATENATE_BASE_AND_KEY
            expected = base_value + other_value
        else:
            mechanism = CKM_HKDF_DERIVE
            expected = HKDF(hashes.SHA256(), 32, salt=other_value, info=b"info").derive(base_value)
        name = str(mechanism)
        label = f"{name}: {use} with CKA_DERIVE=FALSE"
        skip_unless_mechanism_flag(rs, int(mechanism), int(CKF_DERIVE))
        handles: list[int] = []

        def secret(value: bytes, derive: bool) -> int:
            attrs = {
                CKA_DERIVE: derive,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
            }
            try:
                handle = import_secret_key(rs.raw, rs.sh, CKK_GENERIC_SECRET, value, attrs)
            except CkrAssertionError as exc:
                xfail_as(
                    "not_operational",
                    label=f"{label}: key import",
                    operation="C_CreateObject",
                    actual=exc.rv,
                )
            handles.append(handle)
            return handle

        def derive(base: int, other: int) -> int:
            """Derive from the two keys; only C_DeriveKey can raise."""
            if use == "concatenated-key":
                param = mech_ulong(mechanism, other)
            elif use == "hkdf-salt-key":
                param = mech_hkdf(
                    mechanism,
                    hash_mech=CKM_SHA256,
                    salt_type=int(CKF_HKDF_SALT_KEY),
                    salt_key=other,
                    info=b"info",
                )
            else:
                param = mech_hkdf(mechanism, hash_mech=CKM_SHA256, salt=other_value, info=b"info")
            attrs = {
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                CKA_VALUE_LEN: len(expected),
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
            }
            handle = derive_key(rs.raw, rs.sh, base, mechanism, attrs, mech_param=param)
            handles.append(handle)
            return handle

        try:
            base, other = secret(base_value, True), secret(other_value, True)
            is_base = use == "hkdf-base-key"
            forbidden = secret(base_value if is_base else other_value, False)
            claim = _read_back(rs, forbidden, CKA_DERIVE, f"{label}: CKA_DERIVE readback")
            if claim is MISSING_ATTRIBUTE:
                return
            if claim is not False:
                xfail_as(
                    "honest_deviation",
                    kind="metadata",
                    label=f"{label}: key does not report CKA_DERIVE=FALSE",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                )

            # Control: the same derivation works when every key permits it.
            try:
                derived = derive(base, other)
            except CkrAssertionError as exc:
                if use == "hkdf-salt-key" and exc.rv == CKR_MECHANISM_PARAM_INVALID:
                    pytest.skip(
                        f"{name} does not support a salt key (CKF_HKDF_SALT_KEY): "
                        "CKR_MECHANISM_PARAM_INVALID for a key with CKA_DERIVE=TRUE"
                    )
                xfail_as(
                    "not_operational",
                    label=f"{label}: control with CKA_DERIVE=TRUE",
                    operation="C_DeriveKey",
                    mechanism=name,
                    actual=exc.rv,
                )
            value = _read_back(rs, derived, CKA_VALUE, f"{label}: derived value")
            if value is MISSING_ATTRIBUTE:
                return
            assert_correct(
                actual=value,
                expected=expected,
                label=f"{label}: control value",
                operation="C_DeriveKey",
                mechanism=name,
            )

            refusals = [CKR_KEY_FUNCTION_NOT_PERMITTED]
            if not is_base:  # The refused key is a mechanism parameter.
                refusals.append(CKR_MECHANISM_PARAM_INVALID)
            try:
                derived = derive(forbidden, other) if is_base else derive(base, forbidden)
            except CkrAssertionError as exc:
                classify_negative_rv(
                    exc.rv,
                    tuple(refusals),
                    label=label,
                    kind="policy",
                    operation="C_DeriveKey",
                    mechanism=name,
                )
                return
            # CKR_OK is the finding; the value only says whether the key was really used.
            value = _read_back(rs, derived, CKA_VALUE, f"{label}: derived value")
            if value is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=value,
                    expected=expected,
                    label=f"{label}: derived value",
                    operation="C_DeriveKey",
                    mechanism=name,
                )
            if use == "hkdf-salt-key":
                xfail_as(
                    "honest_deviation",
                    kind="policy",
                    label=label,
                    operation="C_DeriveKey",
                    mechanism=name,
                    actual=CKR_OK,
                    summary=(
                        f"{label}: C_DeriveKey used the salt key; the standard requires "
                        "CKA_DERIVE for the base key and does not name the salt key"
                    ),
                )
            fail_as(
                "self_contradiction",
                kind="policy",
                label=label,
                operation="C_DeriveKey",
                mechanism=name,
                expected=CKR_KEY_FUNCTION_NOT_PERMITTED,
                actual=CKR_OK,
                summary=(
                    f"{label}: C_DeriveKey derived a key from it, although CKA_DERIVE "
                    "is CK_TRUE if and only if other keys can be derived from the key"
                ),
            )
        finally:
            for handle in handles:
                destroy_quietly(rs.raw, rs.sh, handle)


class TestConcatenateSecondKeyClass:
    """CKM_CONCATENATE_BASE_AND_KEY takes two secret keys, never a private key."""

    @pytest.mark.parametrize("family", ["ec", "rsa"])
    def test_private_key_as_second_key_is_refused(self, p11_raw_session: Any, family: str) -> None:
        """Concatenate a secret key with a private key, after a control with a secret key.

        PKCS#11 v3.2 section 6.43.3: the mechanism "derives a secret key from the
        concatenation of two existing secret keys". A completed derivation fails, and more so
        when the new secret key holds the private key's values.
        """
        rs = p11_raw_session
        mechanism = CKM_CONCATENATE_BASE_AND_KEY
        name = str(mechanism)
        label = f"{name}: {family.upper()} private key as the second key"
        skip_unless_mechanism_flag(rs, int(mechanism), int(CKF_DERIVE))
        base_value, other_value = bytes(range(32)), bytes(range(0x80, 0xA0))
        readable = {CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
        handles: list[int] = []

        def secret(value: bytes) -> int:
            try:
                handle = import_secret_key(
                    rs.raw, rs.sh, CKK_GENERIC_SECRET, value, {CKA_DERIVE: True, **readable}
                )
            except CkrAssertionError as exc:
                xfail_as(
                    "not_operational",
                    label=f"{label}: key import",
                    operation="C_CreateObject",
                    actual=exc.rv,
                )
            handles.append(handle)
            return handle

        def derive(base: int, other: int) -> int:
            # PKCS#11 v3.2 section 6.43.3: without a type and a length the result is a generic
            # secret with both values; a generic secret type without a length is an error.
            attrs = {CKA_CLASS: CKO_SECRET_KEY, **readable}
            param = mech_ulong(mechanism, other)
            handle = derive_key(rs.raw, rs.sh, base, mechanism, attrs, mech_param=param)
            handles.append(handle)
            return handle

        def private_key() -> int:
            """A readable private key, with CKA_DERIVE where the module allows it."""
            wanted = {CKA_DERIVE: True, **readable}
            try:
                if family == "ec":
                    curve = encode_named_curve_parameters("secp256r1")
                    pair = gen_ec_keypair(
                        rs.raw, rs.sh, curve, {CKA_TOKEN: False}, private_attrs=wanted
                    )
                else:
                    pair = gen_rsa_keypair(
                        rs.raw,
                        rs.sh,
                        2048,
                        public_attrs={CKA_TOKEN: False},
                        private_attrs=wanted,
                    )
            except CkrAssertionError:
                if family == "ec":
                    curve = encode_named_curve_parameters("secp256r1")
                    pair = gen_ec_keypair_or_xfail(
                        rs, curve, {CKA_TOKEN: False}, private_attrs=readable
                    )
                else:
                    pair = gen_rsa_keypair_or_xfail(
                        rs, public_attrs={CKA_TOKEN: False}, private_attrs=readable
                    )
            handles.extend(pair)
            return pair[1]

        try:
            base, other = secret(base_value), secret(other_value)
            try:
                derived = derive(base, other)
            except CkrAssertionError as exc:
                xfail_as(
                    "not_operational",
                    label=f"{label}: control with a secret second key",
                    operation="C_DeriveKey",
                    mechanism=name,
                    actual=exc.rv,
                )
            value = _read_back(rs, derived, CKA_VALUE, f"{label}: derived value")
            if value is MISSING_ATTRIBUTE:
                return
            assert_correct(
                actual=value,
                expected=base_value + other_value,
                label=f"{label}: control value",
                operation="C_DeriveKey",
                mechanism=name,
            )

            private = private_key()
            try:
                derived = derive(base, private)
            except CkrAssertionError as exc:
                classify_negative_rv(
                    exc.rv,
                    (
                        CKR_KEY_TYPE_INCONSISTENT,
                        CKR_KEY_HANDLE_INVALID,
                        CKR_KEY_FUNCTION_NOT_PERMITTED,
                        CKR_MECHANISM_PARAM_INVALID,
                    ),
                    label=label,
                    kind="policy",
                    operation="C_DeriveKey",
                    mechanism=name,
                )
                return
            value = _read_back(rs, derived, CKA_VALUE, f"{label}: derived value")
            leaked = False
            if value is not MISSING_ATTRIBUTE:
                for part in (CKA_VALUE,) if family == "ec" else _RSA_SECRET_PARTS:
                    held = _read_back(rs, private, part, f"{label}: private key value")
                    if held is not MISSING_ATTRIBUTE and len(held) >= 16:
                        leaked = leaked or held in value
            fail_as(
                "accepted_invalid",
                kind="crypto" if leaked else "policy",
                label=f"{label}: derived a secret key"
                + (" that holds the private key value" if leaked else ""),
                operation="C_DeriveKey",
                mechanism=name,
                actual=CKR_OK,
            )
        finally:
            for handle in handles:
                destroy_quietly(rs.raw, rs.sh, handle)


class TestAllowedMechanismsDirectUse:
    """CKA_ALLOWED_MECHANISMS on the key of C_EncryptInit and C_SignInit."""

    @pytest.mark.parametrize("leg", ["included", "excluded"])
    @pytest.mark.parametrize("operation", ["encrypt", "sign"])
    def test_direct_use_policy_leg(self, p11_raw_session: Any, operation: str, leg: str) -> None:
        """A mechanism in the list completes with the right output; another one is refused."""
        _qc4._run_direct_use_policy_leg(p11_raw_session, operation, leg)


class TestAllowedMechanismsWrap:
    """QC4a (#56.1): ALLOWED_MECHANISMS enforcement on the C_WrapKey wrapping key."""

    @pytest.mark.parametrize("leg", ["included", "excluded"])
    @pytest.mark.parametrize("use", ["classic", _MESSAGE_USE])
    def test_wrap_policy_leg(self, p11_raw_session: Any, leg: str, use: str) -> None:
        """Included must complete with a verified effect; excluded must refuse."""
        _qc4._run_wrap_policy_leg(p11_raw_session, leg, use)


class TestAllowedMechanismsUnwrap:
    """QC4a (#56.1): ALLOWED_MECHANISMS enforcement on the C_UnwrapKey unwrapping key."""

    @pytest.mark.parametrize("leg", ["included", "excluded"])
    @pytest.mark.parametrize("use", ["classic", _MESSAGE_USE])
    def test_unwrap_policy_leg(self, p11_raw_session: Any, leg: str, use: str) -> None:
        """Included must complete with a verified effect; excluded must refuse."""
        _qc4._run_unwrap_policy_leg(p11_raw_session, leg, use)


class TestMalformedObjectCreate:
    """QC4b (#56.2): malformed class/type C_CreateObject templates."""

    @pytest.mark.parametrize(
        ("family", "malformation"),
        [
            ("rsa", "swap_secret_class_asym_type"),
            ("rsa", "swap_asym_class_secret_type"),
            ("rsa", "missing_modulus"),
            ("rsa", "missing_exponent"),
            ("ec", "swap_secret_class_asym_type"),
            ("ec", "swap_asym_class_secret_type"),
            ("ec", "missing_params"),
            ("ec", "missing_point"),
            ("pqc", "swap_secret_class_asym_type"),
            ("pqc", "swap_asym_class_secret_type"),
            ("pqc", "missing_params"),
        ],
    )
    def test_create_malformed_template(
        self, p11_raw_session: Any, family: str, malformation: str
    ) -> None:
        """Refusal proves zero delta; acceptance is inspected and used."""
        _qc4._run_create_malformed_cell(p11_raw_session, family, malformation)


class TestMalformedObjectUnwrap:
    """QC4b (#56.2): malformed class/type C_UnwrapKey templates."""

    @pytest.mark.parametrize(
        ("family", "malformation"),
        [
            ("rsa", "swap_secret_class_asym_type"),
            ("rsa", "swap_asym_class_secret_type"),
            ("ec", "swap_secret_class_asym_type"),
            ("ec", "swap_asym_class_secret_type"),
            ("pqc", "swap_secret_class_asym_type"),
            ("pqc", "swap_asym_class_secret_type"),
        ],
    )
    def test_unwrap_malformed_template(
        self, p11_raw_session: Any, family: str, malformation: str
    ) -> None:
        """Refusal proves zero delta; acceptance is inspected and used."""
        _qc4._run_unwrap_malformed_cell(p11_raw_session, family, malformation)


class TestMalformedObjectGenerate:
    """QC4b (#56.2): malformed class/type C_GenerateKeyPair templates."""

    @pytest.mark.parametrize(
        ("family", "malformation"),
        [
            ("rsa", "swap_secret_class_asym_type"),
            ("rsa", "swap_asym_class_secret_type"),
            ("rsa", "missing_modulus_bits"),
            ("ec", "swap_secret_class_asym_type"),
            ("ec", "swap_asym_class_secret_type"),
            ("ec", "missing_params"),
            ("pqc", "swap_secret_class_asym_type"),
            ("pqc", "swap_asym_class_secret_type"),
            ("pqc", "missing_params"),
        ],
    )
    def test_generate_malformed_template(
        self, p11_raw_session: Any, family: str, malformation: str
    ) -> None:
        """Refusal proves zero delta; acceptance is inspected and used."""
        _qc4._run_generate_malformed_cell(p11_raw_session, family, malformation)


class TestMalformedObjectGenerateKey:
    """QC4b (#56.2): malformed class/type C_GenerateKey templates."""

    @pytest.mark.parametrize(
        ("family", "malformation"),
        [
            ("rsa", "swap_secret_class_asym_type"),
            ("ec", "swap_secret_class_asym_type"),
            ("pqc", "swap_secret_class_asym_type"),
        ],
    )
    def test_genkey_malformed_template(
        self, p11_raw_session: Any, family: str, malformation: str
    ) -> None:
        """Refusal proves zero delta; acceptance is inspected and used."""
        _qc4._run_genkey_malformed_cell(p11_raw_session, family, malformation)
