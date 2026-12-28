"""End-to-end key lifecycle tests.

Tests the full lifecycle of cryptographic keys:
generate -> use -> export/wrap -> import/unwrap -> verify -> destroy.
Catches integration bugs that unit tests miss.

Uses the raw PKCS#11 API via pkcs11_check.raw.
"""

from __future__ import annotations

import hashlib
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import attr_bytes, mech_simple, template
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_object,
    destroy_quietly,
    find_objects,
    read_attributes,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.recipes import (
    wrap_key as wrap_key_recipe,
)
from pkcs11_check.raw.rv import ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VERIFY,
    CKA_WRAP,
    CKK_AES,
    CKK_EC,
    CKK_RSA,
    CKM_AES_KEY_WRAP,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDSA,
    CKM_SHA256_RSA_PKCS,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._key_use import use_of_imported_key
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._usable_sizes import EC, gen_aes_key, normal_size, rsa_len
from pkcs11_check.testcases.conftest import (
    gen_rsa_keypair_or_xfail,
    require_operational_aes_keygen,
    skip_refused,
    unwrap_key_for_mechanism_roundtrip,
)

_CURVE_UNSUPPORTED_RVS = {
    CKR_CURVE_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_DEVICE_ERROR,
    CKR_GENERAL_ERROR,
}

pytestmark = pytest.mark.keymgmt


class TestRSAKeyLifecycle:
    """Full RSA key lifecycle: generate -> sign -> export -> import -> verify."""

    def test_rsa_export_import_verify(self, p11_raw_session: Any) -> None:
        """Generate RSA, sign, export pub components, import, verify signature."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA not supported")

        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.SIGN,
            public_attrs={CKA_VERIFY: True, CKA_TOKEN: False},
            private_attrs={CKA_SIGN: True, CKA_TOKEN: False},
        )
        imported = 0
        try:
            # Sign
            data = b"RSA lifecycle test data"
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, data)
            assert len(sig) == rsa_len(pub)

            # Export public key components
            attrs = read_attributes(rs.raw, rs.sh, pub, [CKA_MODULUS, CKA_PUBLIC_EXPONENT])
            modulus = attr_or_record(
                attrs,
                CKA_MODULUS,
                label="RSA lifecycle: exported public modulus",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            exponent = attr_or_record(
                attrs,
                CKA_PUBLIC_EXPONENT,
                label="RSA lifecycle: exported public exponent",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if modulus is MISSING_ATTRIBUTE or exponent is MISSING_ATTRIBUTE:
                # Missing evidence disables only the dependent import/verify
                # oracle below; the independent sign step above already ran.
                return
            assert isinstance(modulus, bytes)
            assert isinstance(exponent, bytes)

            # Import as new public key
            imported = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_PUBLIC_KEY,
                    CKA_KEY_TYPE: CKK_RSA,
                    CKA_MODULUS: modulus,
                    CKA_PUBLIC_EXPONENT: exponent,
                    CKA_VERIFY: True,
                    CKA_TOKEN: False,
                },
            )

            # Verify with imported key
            with use_of_imported_key("RSA public key"):
                require_verified(
                    verify_single(rs.raw, rs.sh, imported, CKM_SHA256_RSA_PKCS, data, sig),
                    mechanism=CKM_SHA256_RSA_PKCS,
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if imported:
                destroy_quietly(rs.raw, rs.sh, imported)


class TestAESKeyWrapLifecycle:
    """Full AES key wrap lifecycle: generate wrapping key, wrap target, unwrap, verify."""

    def test_aes_wrap_unwrap_roundtrip(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Wrap AES key with another AES key, unwrap, verify material matches."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("CKM_AES_KEY_WRAP not supported")
        require_operational_aes_keygen(rs)

        wrap_h = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={
                CKA_WRAP: True,
                CKA_UNWRAP: True,
                CKA_EXTRACTABLE: True,
                CKA_SENSITIVE: False,
            },
        )
        target = gen_aes_key(
            rs.raw,
            rs.sh,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False},
        )
        unwrapped = 0
        try:
            # Read original value
            original_attrs = read_attributes(rs.raw, rs.sh, target, [CKA_VALUE])
            original_value = attr_or_record(
                original_attrs,
                CKA_VALUE,
                label="AES-KEY-WRAP lifecycle: original key value",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )

            # Wrap -- independent of whether the readback above succeeded.
            wrapped = wrap_key_recipe(rs.raw, rs.sh, wrap_h, target, CKM_AES_KEY_WRAP)
            if original_value is not MISSING_ATTRIBUTE:
                assert wrapped != original_value

            # Unwrap -- independent of whether the readback above succeeded.
            unwrapped = unwrap_key_for_mechanism_roundtrip(
                rs,
                p11_config,
                unwrapping_key=wrap_h,
                wrapped_key=wrapped,
                mechanism=CKM_AES_KEY_WRAP,
                attrs={
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_EXTRACTABLE: True,
                    CKA_SENSITIVE: False,
                },
                purpose="AES-KEY-WRAP lifecycle roundtrip",
            )

            # Verify material matches -- only when both legs are readable.
            unwrapped_attrs = read_attributes(rs.raw, rs.sh, unwrapped, [CKA_VALUE])
            unwrapped_value = attr_or_record(
                unwrapped_attrs,
                CKA_VALUE,
                label="AES-KEY-WRAP lifecycle: unwrapped key value",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if original_value is not MISSING_ATTRIBUTE and unwrapped_value is not MISSING_ATTRIBUTE:
                assert unwrapped_value == original_value
        finally:
            destroy_quietly(rs.raw, rs.sh, wrap_h)
            destroy_quietly(rs.raw, rs.sh, target)
            if unwrapped:
                destroy_quietly(rs.raw, rs.sh, unwrapped)

    def test_aes_wrapped_key_functional(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Unwrapped AES key can encrypt/decrypt correctly."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("CKM_AES_KEY_WRAP not supported")
        cipher = block_cipher_or_skip(rs)
        require_operational_aes_keygen(rs)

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
            attrs={
                CKA_EXTRACTABLE: True,
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
            },
        )
        unwrapped = 0
        try:
            # Encrypt with original key
            plaintext = b"lifecycle test!!" * 2  # 32 bytes
            ct = cipher.encrypt(rs, target, plaintext)

            # Wrap and unwrap
            wrapped = wrap_key_recipe(rs.raw, rs.sh, wrap_h, target, CKM_AES_KEY_WRAP)
            unwrapped = unwrap_key_for_mechanism_roundtrip(
                rs,
                p11_config,
                unwrapping_key=wrap_h,
                wrapped_key=wrapped,
                mechanism=CKM_AES_KEY_WRAP,
                attrs={
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_ENCRYPT: True,
                    CKA_DECRYPT: True,
                    CKA_EXTRACTABLE: True,
                    CKA_SENSITIVE: False,
                },
                purpose="AES-KEY-WRAP unwrapped-key functional roundtrip",
            )

            # Decrypt with unwrapped key
            pt = cipher.decrypt(rs, unwrapped, ct)
            assert pt == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, wrap_h)
            destroy_quietly(rs.raw, rs.sh, target)
            if unwrapped:
                destroy_quietly(rs.raw, rs.sh, unwrapped)


class TestECKeyLifecycle:
    """Full EC key lifecycle: generate -> sign -> export -> import -> verify."""

    def test_ec_export_import_verify(self, p11_raw_session: Any) -> None:
        """Generate EC, sign, export point, import, verify signature."""
        rs = p11_raw_session
        if not rs.has_mechanism("ECDSA"):
            pytest.skip("ECDSA not supported")

        curve = normal_size(rs, EC, "secp256r1")
        curve_oid = encode_named_curve_parameters(curve)
        pub_tmpl = template(
            attr_bytes(CKA_EC_PARAMS, curve_oid),
            attr_bytes(CKA_VERIFY, b"\x01"),
            attr_bytes(CKA_TOKEN, b"\x00"),
        )
        priv_tmpl = template(
            attr_bytes(CKA_SIGN, b"\x01"),
            attr_bytes(CKA_TOKEN, b"\x00"),
        )
        mech = mech_simple(CKM_EC_KEY_PAIR_GEN)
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
        if rv in _CURVE_UNSUPPORTED_RVS:
            skip_refused(
                rv,
                f"{curve} not supported: {ckr_name(rv)}",
                label=f"generation of a {curve} key pair",
                operation="C_GenerateKeyPair",
                mechanism="CKM_EC_KEY_PAIR_GEN",
            )
        expect_rv(rv, CKR_OK, operation="C_GenerateKeyPair")
        pub = pub_h.value
        priv = priv_h.value

        imported = 0
        try:
            # Sign
            # CKM_ECDSA signs a digest; a token may refuse input that has no digest length.
            data = hashlib.sha256(b"EC lifecycle test").digest()
            sig = sign_single(rs.raw, rs.sh, priv, CKM_ECDSA, data)

            # Export
            attrs = read_attributes(rs.raw, rs.sh, pub, [CKA_EC_POINT, CKA_EC_PARAMS])
            ec_point = attr_or_record(
                attrs,
                CKA_EC_POINT,
                label="EC lifecycle: exported public point",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            ec_params = attr_or_record(
                attrs,
                CKA_EC_PARAMS,
                label="EC lifecycle: exported public params",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if ec_point is MISSING_ATTRIBUTE or ec_params is MISSING_ATTRIBUTE:
                # Missing evidence disables only the dependent import/verify
                # oracle below; the independent sign step above already ran.
                return
            assert isinstance(ec_point, bytes)
            assert isinstance(ec_params, bytes)

            # Import
            imported = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_PUBLIC_KEY,
                    CKA_KEY_TYPE: CKK_EC,
                    CKA_EC_PARAMS: ec_params,
                    CKA_EC_POINT: ec_point,
                    CKA_VERIFY: True,
                    CKA_TOKEN: False,
                },
            )

            # Verify
            with use_of_imported_key("EC public key"):
                require_verified(
                    verify_single(rs.raw, rs.sh, imported, CKM_ECDSA, data, sig),
                    mechanism=CKM_ECDSA,
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            if imported:
                destroy_quietly(rs.raw, rs.sh, imported)


class TestKeyDestroyVerification:
    """Verify that destroyed keys are truly gone."""

    def test_destroyed_key_not_findable(self, p11_raw_session: Any) -> None:
        """After destroy, key cannot be found by any search."""
        rs = p11_raw_session
        require_operational_aes_keygen(rs)
        label = new_object_label().encode()
        key = gen_aes_key(rs.raw, rs.sh, 256, attrs={CKA_LABEL: label})
        destroy_object(rs.raw, rs.sh, key)

        # Search by label
        by_label = find_objects(rs.raw, rs.sh, template(attr_bytes(CKA_LABEL, label)))
        assert len(by_label) == 0

    def test_destroy_does_not_affect_other_keys(self, p11_raw_session: Any) -> None:
        """Destroying one key doesn't affect other keys."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        require_operational_aes_keygen(rs)
        k1 = gen_aes_key(
            rs.raw,
            rs.sh,
            128,
            attrs={
                CKA_LABEL: b"keep-me",
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
            },
        )
        k2 = gen_aes_key(rs.raw, rs.sh, 128, attrs={CKA_LABEL: b"destroy-me"})
        try:
            destroy_quietly(rs.raw, rs.sh, k2)

            # k1 should still work
            ct = cipher.encrypt(rs, k1, b"\x00" * 16)
            assert len(ct) == 16
        finally:
            destroy_quietly(rs.raw, rs.sh, k1)
