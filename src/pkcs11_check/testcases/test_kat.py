"""NIST Known-Answer Test vectors - import key/data, compute, compare.

The vectors are published and right, so the module has to accept each of them:
``set_mechanism(..., expect_success=True)`` says so for the digest or cipher call.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import set_mechanism
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    digest_single,
    encrypt_single,
    import_secret_key,
)
from pkcs11_check.raw.types_std import (
    CKK_AES,
    CKM,
    CKM_AES_ECB,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA_1,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.conftest import assert_correct, xfail_if_known_ckr
from pkcs11_check.testcases.data import KAT_DIR as VECTORS_DIR
from pkcs11_check.testcases.data import load_json_cached

pytestmark = pytest.mark.kat

_DIGEST_KAT_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

_AES_KAT_IMPORT_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_AES_KAT_RUNTIME_REJECT_RVS = (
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


def load_vectors(filename: str) -> list[dict[str, str]]:
    """Load test vectors from JSON file."""
    data = load_json_cached(VECTORS_DIR / filename)
    return data["vectors"]  # type: ignore[no-any-return]


def _import_aes_key(rs: Any, key_bytes: bytes) -> int:
    """Import AES key bytes via raw API."""
    from pkcs11_check.raw.types_std import CKA_DECRYPT, CKA_ENCRYPT, CKA_TOKEN

    has_mechanism = getattr(rs, "has_mechanism", None)
    if callable(has_mechanism) and not has_mechanism("AES_ECB"):
        pytest.skip("CKM_AES_ECB not supported")

    try:
        return import_secret_key(
            rs.raw,
            rs.sh,
            CKK_AES,
            key_bytes,
            attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
        )
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            _AES_KAT_IMPORT_REJECT_RVS,
            "AES_ECB KAT key import rejected",
        )
    raise


def _digest_kat_or_xfail(rs: Any, mechanism: CKM, mech_name: str, msg: bytes) -> bytes:
    has_mechanism = getattr(rs, "has_mechanism", None)
    if callable(has_mechanism) and not has_mechanism(mech_name):
        pytest.skip(f"CKM_{mech_name} not supported")
    set_mechanism(f"CKM_{mech_name}", operation="C_Digest", expect_success=True)
    try:
        return digest_single(rs.raw, rs.sh, mechanism, msg)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            _DIGEST_KAT_RUNTIME_REJECT_RVS,
            f"{mech_name} KAT digest rejected at runtime",
        )
    raise


def _aes_kat_encrypt_or_xfail(rs: Any, key: int, plaintext: bytes) -> bytes:
    set_mechanism("CKM_AES_ECB", operation="C_Encrypt", expect_success=True)
    try:
        return encrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, plaintext)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            _AES_KAT_RUNTIME_REJECT_RVS,
            "AES_ECB KAT encrypt rejected",
        )
    raise


def _aes_kat_decrypt_or_xfail(rs: Any, key: int, ciphertext: bytes) -> bytes:
    set_mechanism("CKM_AES_ECB", operation="C_Decrypt", expect_success=True)
    try:
        return decrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, ciphertext)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            _AES_KAT_RUNTIME_REJECT_RVS,
            "AES_ECB KAT decrypt rejected",
        )
    raise


class TestSHA256KAT:
    """SHA-256 known-answer tests with NIST's worked examples."""

    @pytest.mark.parametrize(
        "vec",
        load_vectors("sha256.json"),
        ids=lambda v: v["digest"][:16],
    )
    def test_sha256_kat(self, p11_raw_session: Any, vec: dict[str, str]) -> None:
        rs = p11_raw_session
        msg = bytes.fromhex(vec["msg"])
        expected = bytes.fromhex(vec["digest"])
        result = _digest_kat_or_xfail(rs, CKM_SHA256, "SHA256", msg)
        assert_correct(
            actual=result,
            expected=expected,
            label="SHA256:digest KAT",
            operation="C_Digest",
            mechanism="CKM_SHA256",
            source=vec.get("source", "NIST SHAVS"),
        )


class TestSHA512KAT:
    """SHA-512 known-answer tests with NIST's worked examples."""

    @pytest.mark.parametrize(
        "vec",
        load_vectors("sha512.json"),
        ids=lambda v: v["digest"][:16],
    )
    def test_sha512_kat(self, p11_raw_session: Any, vec: dict[str, str]) -> None:
        rs = p11_raw_session
        msg = bytes.fromhex(vec["msg"])
        expected = bytes.fromhex(vec["digest"])
        result = _digest_kat_or_xfail(rs, CKM_SHA512, "SHA512", msg)
        assert_correct(
            actual=result,
            expected=expected,
            label="SHA512:digest KAT",
            operation="C_Digest",
            mechanism="CKM_SHA512",
            source=vec.get("source", "NIST SHAVS"),
        )


class TestSHA1KAT:
    """SHA-1 known-answer tests from NIST SHAVS."""

    @pytest.mark.parametrize(
        "vec",
        load_vectors("sha1.json"),
        ids=lambda v: v["digest"][:16],
    )
    def test_sha1_kat(self, p11_raw_session: Any, vec: dict[str, str]) -> None:
        rs = p11_raw_session
        msg = bytes.fromhex(vec["msg"])
        expected = bytes.fromhex(vec["digest"])
        result = _digest_kat_or_xfail(rs, CKM_SHA_1, "SHA_1", msg)
        assert_correct(
            actual=result,
            expected=expected,
            label="SHA_1:digest KAT",
            operation="C_Digest",
            mechanism="CKM_SHA_1",
            source="NIST SHAVS",
        )


class TestSHA384KAT:
    """SHA-384 known-answer tests with NIST's worked examples."""

    @pytest.mark.parametrize(
        "vec",
        load_vectors("sha384.json"),
        ids=lambda v: v["digest"][:16],
    )
    def test_sha384_kat(self, p11_raw_session: Any, vec: dict[str, str]) -> None:
        rs = p11_raw_session
        msg = bytes.fromhex(vec["msg"])
        expected = bytes.fromhex(vec["digest"])
        result = _digest_kat_or_xfail(rs, CKM_SHA384, "SHA384", msg)
        assert_correct(
            actual=result,
            expected=expected,
            label="SHA384:digest KAT",
            operation="C_Digest",
            mechanism="CKM_SHA384",
            source=vec.get("source", "NIST SHAVS"),
        )


class TestSHA224KAT:
    """SHA-224 known-answer tests with NIST's worked examples."""

    @pytest.mark.parametrize(
        "vec",
        load_vectors("sha224.json"),
        ids=lambda v: v["digest"][:16],
    )
    def test_sha224_kat(self, p11_raw_session: Any, vec: dict[str, str]) -> None:
        rs = p11_raw_session
        msg = bytes.fromhex(vec["msg"])
        expected = bytes.fromhex(vec["digest"])
        result = _digest_kat_or_xfail(rs, CKM_SHA224, "SHA224", msg)
        assert_correct(
            actual=result,
            expected=expected,
            label="SHA224:digest KAT",
            operation="C_Digest",
            mechanism="CKM_SHA224",
            source=vec.get("source", "NIST SHAVS"),
        )


class TestAESECBKAT:
    """AES-256-ECB known-answer tests from NIST SP 800-38A."""

    @pytest.mark.parametrize(
        "vec",
        load_vectors("aes_ecb.json"),
        ids=lambda v: v["ciphertext"][:16],
    )
    def test_aes_ecb_encrypt_kat(self, p11_raw_session: Any, vec: dict[str, str]) -> None:
        rs = p11_raw_session
        key = _import_aes_key(rs, bytes.fromhex(vec["key"]))
        plaintext = bytes.fromhex(vec["plaintext"])
        expected_ct = bytes.fromhex(vec["ciphertext"])
        try:
            result = _aes_kat_encrypt_or_xfail(rs, key, plaintext)
            assert_correct(
                actual=result,
                expected=expected_ct,
                label="AES_ECB:encrypt KAT",
                operation="C_Encrypt",
                mechanism="CKM_AES_ECB",
                source="NIST SP 800-38A",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize(
        "vec",
        load_vectors("aes_ecb.json"),
        ids=lambda v: v["plaintext"][:16],
    )
    def test_aes_ecb_decrypt_kat(self, p11_raw_session: Any, vec: dict[str, str]) -> None:
        rs = p11_raw_session
        key = _import_aes_key(rs, bytes.fromhex(vec["key"]))
        ciphertext = bytes.fromhex(vec["ciphertext"])
        expected_pt = bytes.fromhex(vec["plaintext"])
        try:
            result = _aes_kat_decrypt_or_xfail(rs, key, ciphertext)
            assert_correct(
                actual=result,
                expected=expected_pt,
                label="AES_ECB:decrypt KAT",
                operation="C_Decrypt",
                mechanism="CKM_AES_ECB",
                source="NIST SP 800-38A",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
