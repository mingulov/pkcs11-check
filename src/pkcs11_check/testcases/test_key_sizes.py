"""Parametrized tests across key sizes for AES and RSA.

Verifies that all standard key sizes work correctly for generation,
encrypt/decrypt, and sign/verify operations.

Uses the raw PKCS#11 API via pkcs11_check.raw.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    import_secret_key,
    observe_keys,
    read_attributes,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_MODULUS,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKK_AES,
    CKM_AES_ECB,
    CKM_SHA256_RSA_PKCS,
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._key_strength import KeyStrength
from pkcs11_check.testcases._oaep import oaep_decrypt, oaep_encrypt
from pkcs11_check.testcases._signature_policy import xfail_if_op_not_operational
from pkcs11_check.testcases._unwrapped_key import unwrapped_aes_key
from pkcs11_check.testcases._usable_sizes import aes_len
from pkcs11_check.testcases.conftest import (
    assert_correct,
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.keymgmt, pytest.mark.key_is_a_means]


@pytest.fixture(autouse=True)
def _each_key_is_checked() -> Iterator[None]:
    """Elsewhere a size that was right once is not read again. Here the size is the subject."""
    with observe_keys(KeyStrength()):
        yield


_SIGN_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)


def _require_mechanism(rs: Any, name: str) -> None:
    if not rs.has_mechanism(name):
        pytest.skip(f"{name} not supported")


def _sign_or_xfail(rs: Any, private_key: int, data: bytes) -> bytes:
    try:
        return sign_single(rs.raw, rs.sh, private_key, CKM_SHA256_RSA_PKCS, data)
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _SIGN_RUNTIME_REJECT_RVS, "SHA256_RSA_PKCS sign rejected")
    raise


def _verify_or_xfail(rs: Any, public_key: int, data: bytes, signature: bytes) -> bool:
    try:
        return verify_single(rs.raw, rs.sh, public_key, CKM_SHA256_RSA_PKCS, data, signature)
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _SIGN_RUNTIME_REJECT_RVS, "SHA256_RSA_PKCS verify rejected")
    raise


class TestAESKeySizes:
    """Test AES operations across all standard key sizes."""

    @pytest.mark.parametrize("key_bits", [128, 192, 256])
    def test_aes_generate(self, p11_raw_session: Any, key_bits: int) -> None:
        """Generate AES key at each standard size."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, key_bits, purpose="key-size coverage", exact=True)
        try:
            assert key != 0
            attrs = read_attributes(rs.raw, rs.sh, key, [CKA_KEY_TYPE])
            key_type = attr_or_record(
                attrs,
                CKA_KEY_TYPE,
                label="AES key-size coverage: CKA_KEY_TYPE readback",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if key_type is not MISSING_ATTRIBUTE:
                assert key_type == CKK_AES
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize("key_bits", [128, 192, 256])
    def test_aes_ecb_roundtrip(self, p11_raw_session: Any, key_bits: int) -> None:
        """AES-ECB encrypt/decrypt roundtrip at each key size."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(
            rs,
            key_bits,
            attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True},
            purpose="AES-ECB key-size roundtrip",
            exact=True,
        )
        plaintext = b"key size test!!!"  # 16 bytes
        try:
            ct = encrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, plaintext)
            pt = decrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, ct)
            assert pt == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize("key_bits", [128, 192, 256])
    def test_aes_import_export(self, p11_raw_session: Any, key_bits: int) -> None:
        """Import and export AES key at each size."""
        rs = p11_raw_session
        key_bytes = bytes(key_bits // 8)
        key = import_secret_key(
            rs.raw,
            rs.sh,
            CKK_AES,
            key_bytes,
            attrs={
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
            },
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key, [CKA_VALUE])
            exported = attr_or_record(
                attrs,
                CKA_VALUE,
                label="AES import/export key-size coverage: CKA_VALUE readback",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if exported is not MISSING_ATTRIBUTE:
                assert exported == key_bytes
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestUnwrappedKeySize:
    """The size of a key that C_UnwrapKey made."""

    def test_unwrapped_key_tells_its_length(self, p11_raw_session: Any) -> None:
        """CKA_VALUE_LEN is the "length in bytes of key value", however the key was made."""
        rs = p11_raw_session
        key = unwrapped_aes_key(rs, {CKA_TOKEN: False, CKA_ENCRYPT: True})
        label = "CKA_VALUE_LEN of an unwrapped AES key"
        try:
            read = read_attributes(rs.raw, rs.sh, key, [CKA_VALUE_LEN])
            length = attr_or_record(
                read, CKA_VALUE_LEN, label=label, inherit_mechanism=False, strict_delivery=True
            )
            if length is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=length,
                    expected=aes_len(key),
                    label=label,
                    operation="C_UnwrapKey",
                    kind="metadata",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestRSAKeySizes:
    """Test RSA operations across key sizes."""

    @pytest.mark.parametrize("key_bits", [2048, 3072, pytest.param(4096, marks=pytest.mark.slow)])
    def test_rsa_generate(self, p11_raw_session: Any, key_bits: int) -> None:
        """Generate RSA key pair at each size."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(rs, key_bits, KeyUse.ANY, exact=True)
        try:
            attrs = read_attributes(rs.raw, rs.sh, pub, [CKA_MODULUS])
            modulus = attr_or_record(
                attrs,
                CKA_MODULUS,
                label="RSA key-size coverage: CKA_MODULUS readback",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if modulus is not MISSING_ATTRIBUTE:
                assert len(modulus) == key_bits // 8
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize("key_bits", [2048, 3072, pytest.param(4096, marks=pytest.mark.slow)])
    def test_rsa_sign_verify(self, p11_raw_session: Any, key_bits: int) -> None:
        """RSA sign/verify at each key size."""
        rs = p11_raw_session
        _require_mechanism(rs, "SHA256_RSA_PKCS")
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            key_bits,
            KeyUse.SIGN,
            exact=True,
            public_attrs={CKA_VERIFY: True},
            private_attrs={CKA_SIGN: True},
        )
        try:
            data = f"RSA-{key_bits} sign test".encode()
            sig = _sign_or_xfail(rs, priv, data)
            assert len(sig) == key_bits // 8
            require_verified(_verify_or_xfail(rs, pub, data, sig), mechanism=CKM_SHA256_RSA_PKCS)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize("key_bits", [2048, 4096])
    def test_rsa_oaep_roundtrip(self, p11_raw_session: Any, key_bits: int) -> None:
        """RSA-OAEP encrypt/decrypt at each key size."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_OAEP"):
            pytest.skip("CKM_RSA_PKCS_OAEP not supported")
        skip_unless_mechanism_flag(rs, "RSA_PKCS_OAEP", CKF_ENCRYPT)
        skip_unless_mechanism_flag(rs, "RSA_PKCS_OAEP", CKF_DECRYPT)
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            key_bits,
            KeyUse.DECRYPT,
            exact=True,
            public_attrs={CKA_ENCRYPT: True},
            private_attrs={CKA_DECRYPT: True},
        )
        try:
            plaintext = f"OAEP-{key_bits}".encode()
            try:
                oaep, ct = oaep_encrypt(rs, pub, plaintext)
                pt = oaep_decrypt(rs, priv, ct, oaep)
            except AssertionError as exc:
                xfail_if_op_not_operational(exc, "CKM_RSA_PKCS_OAEP")
            assert pt == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
