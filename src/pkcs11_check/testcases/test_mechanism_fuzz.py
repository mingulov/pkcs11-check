"""Mechanism parameter fuzzing tests.

Passes random/invalid bytes as mechanism_param to various operations.
The module must not crash (segfault) - it should return an error code.
These tests verify robustness against malformed parameters.
"""

from __future__ import annotations

import ctypes
import os
from ctypes import byref
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.pack import mech_bytes, mech_simple
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    output_bytes,
    read_attributes,
)
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_KEY_TYPE,
    CKK_AES,
    CKM_AES_CBC,
    CKM_AES_ECB,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKR_DATA_LEN_RANGE,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._block_cipher import AES_ECB, block_cipher_or_skip
from pkcs11_check.testcases._host_digest import require_digest
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._local_verify import rsa_pkcs15_local
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases._usable_sizes import AES, normal_size
from pkcs11_check.testcases._well_formed import judge_valid_request, require_mechanism
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_refusal,
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
)

pytestmark = [pytest.mark.security, pytest.mark.key_is_a_means]


class TestAESParameterFuzz:
    """Fuzz AES mechanism parameters."""

    @pytest.mark.parametrize(
        "bad_param",
        [
            b"",
            b"\x00",
            b"\xff" * 8,
            b"\xff" * 15,  # Wrong IV length (not 16)
            b"\xff" * 17,  # Wrong IV length
            b"\xff" * 256,  # Way too long
            os.urandom(7),  # Random short
        ],
        ids=["empty", "one-byte", "8-bytes", "15-bytes", "17-bytes", "256-bytes", "random-7"],
    )
    def test_aes_cbc_bad_iv(self, p11_raw_session: Any, bad_param: bytes) -> None:
        """AES-CBC with wrong-sized IV must fail, not crash."""
        rs = p11_raw_session
        key_h = gen_aes_key_or_xfail(rs, 256, purpose="AES-CBC parameter-fuzz setup")
        data_buf = (ctypes.c_ubyte * 16)(*b"\x00" * 16)

        try:
            mech = mech_bytes(CKM_AES_CBC, bad_param)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key_h)
            if rv == CKR_OK:
                out_len = CK_ULONG(0)
                rs.raw.C_Encrypt(rs.sh, data_buf, 16, None, byref(out_len))
            # Any non-crash result is acceptable
            good = mech_bytes(CKM_AES_CBC, bytes(16))
            require_mechanism(
                rs,
                rv,
                "C_EncryptInit",
                CKM_AES_CBC,
                lambda: rs.raw.C_EncryptInit(rs.sh, good.byref(), key_h),
            )
            classify_refusal(
                rv,
                label="C_EncryptInit with a bad parameter",
                allow_ok=True,
                operation="C_EncryptInit",
                mechanism="CKM_AES_CBC",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_aes_ecb_with_param_should_fail_or_ignore(self, p11_raw_session: Any) -> None:
        """AES-ECB doesn't take a parameter - passing one should fail or be ignored."""
        rs = p11_raw_session
        key_h = gen_aes_key_or_xfail(rs, 256, purpose="AES-ECB parameter-fuzz setup")
        data_buf = (ctypes.c_ubyte * 16)(*b"\x00" * 16)

        try:
            mech = mech_bytes(CKM_AES_ECB, b"\xff" * 16)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key_h)
            if rv == CKR_OK:
                # Some modules silently ignore extra params
                out_len = CK_ULONG(256)
                out_buf = (ctypes.c_ubyte * 256)()
                rv2 = rs.raw.C_Encrypt(rs.sh, data_buf, 16, out_buf, byref(out_len))
                classify_refusal(
                    rv2,
                    label="C_Encrypt with a needless parameter",
                    allow_ok=True,
                    operation="C_Encrypt",
                    mechanism="CKM_AES_ECB",
                )
                if rv2 == CKR_OK:
                    # Ignored means: the same as without a parameter.
                    assert_correct(
                        actual=output_bytes("C_Encrypt", out_buf, out_len.value),
                        expected=AES_ECB.encrypt(rs, key_h, bytes(16)),
                        label="C_Encrypt with a needless parameter",
                        operation="C_Encrypt",
                        mechanism="CKM_AES_ECB",
                    )
            # Any non-crash result is acceptable
            good = mech_simple(CKM_AES_ECB)
            require_mechanism(
                rs,
                rv,
                "C_EncryptInit",
                CKM_AES_ECB,
                lambda: rs.raw.C_EncryptInit(rs.sh, good.byref(), key_h),
            )
            classify_refusal(
                rv,
                label="C_EncryptInit with a bad parameter",
                allow_ok=True,
                operation="C_EncryptInit",
                mechanism="CKM_AES_ECB",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)


class TestDigestParameterFuzz:
    """Fuzz digest mechanism parameters."""

    @pytest.mark.parametrize(
        "bad_param",
        [b"", b"\x00" * 32, b"\xff" * 256, os.urandom(64)],
        ids=["empty", "32-zeros", "256-ff", "random-64"],
    )
    def test_sha256_with_param(self, p11_raw_session: Any, bad_param: bytes) -> None:
        """SHA-256 doesn't take parameters - extra params should fail or be ignored."""
        rs = p11_raw_session
        data_buf = (ctypes.c_ubyte * 9)(*b"test data")
        mech = mech_bytes(CKM_SHA256, bad_param)
        rv = rs.raw.C_DigestInit(rs.sh, mech.byref())
        if rv == CKR_OK:
            out_len = CK_ULONG(64)
            out_buf = (ctypes.c_ubyte * 64)()
            rv2 = rs.raw.C_Digest(rs.sh, data_buf, 9, out_buf, byref(out_len))
            classify_refusal(
                rv2,
                label="C_Digest with a needless parameter",
                allow_ok=True,
                operation="C_Digest",
                mechanism="CKM_SHA256",
            )
            if rv2 == CKR_OK:
                require_digest(output_bytes("C_Digest", out_buf, out_len.value), b"test data")
        # Any non-crash result is acceptable
        good = mech_simple(CKM_SHA256)
        require_mechanism(
            rs,
            rv,
            "C_DigestInit",
            CKM_SHA256,
            lambda: rs.raw.C_DigestInit(rs.sh, good.byref()),
        )
        classify_refusal(
            rv,
            label="C_DigestInit with a bad parameter",
            allow_ok=True,
            operation="C_DigestInit",
            mechanism="CKM_SHA256",
        )


def _judge_rsa_signature(rs: Any, public: int, signature: bytes) -> None:
    """The signature of ``b"fuzz test data"`` has to be valid: the parameter was ignored."""
    label = "C_Sign with a needless parameter"
    key = read_rsa_public_key_or_xfail(rs, public, label=label)
    if not rsa_pkcs15_local(key, b"fuzz test data", signature, hashes.SHA256()):
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_Sign",
            mechanism="CKM_SHA256_RSA_PKCS",
            actual=signature.hex(),
            summary=f"{label} gave a signature that the public key does not verify",
        )


class TestSignParameterFuzz:
    """Fuzz signature mechanism parameters."""

    def test_rsa_pkcs_sign_with_random_param(self, p11_raw_session: Any) -> None:
        """RSA-PKCS sign with random mechanism_param should fail or be ignored."""
        rs = p11_raw_session
        pub_h, priv_h = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        data_buf = (ctypes.c_ubyte * 14)(*b"fuzz test data")

        try:
            mech = mech_bytes(CKM_SHA256_RSA_PKCS, os.urandom(32))
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), priv_h)
            if rv == CKR_OK:
                out_len = CK_ULONG(512)
                out_buf = (ctypes.c_ubyte * 512)()
                rv2 = rs.raw.C_Sign(rs.sh, data_buf, 14, out_buf, byref(out_len))
                classify_refusal(
                    rv2,
                    label="C_Sign with a needless parameter",
                    allow_ok=True,
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS",
                )
                if rv2 == CKR_OK:
                    _judge_rsa_signature(rs, pub_h, output_bytes("C_Sign", out_buf, out_len.value))
            # Any non-crash result is acceptable
            good = mech_simple(CKM_SHA256_RSA_PKCS)
            require_mechanism(
                rs,
                rv,
                "C_SignInit",
                CKM_SHA256_RSA_PKCS,
                lambda: rs.raw.C_SignInit(rs.sh, good.byref(), priv_h),
            )
            classify_refusal(
                rv,
                label="C_SignInit with a bad parameter",
                allow_ok=True,
                operation="C_SignInit",
                mechanism="CKM_SHA256_RSA_PKCS",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub_h)
            destroy_quietly(rs.raw, rs.sh, priv_h)


class TestKeyGenParameterFuzz:
    """Fuzz key generation parameters."""

    @pytest.mark.parametrize(
        "bad_param",
        [b"\x00", b"\xff" * 32, os.urandom(128)],
        ids=["one-zero", "32-ff", "random-128"],
    )
    def test_aes_keygen_with_random_param(self, p11_raw_session: Any, bad_param: bytes) -> None:
        """AES key generation with random mechanism_param should fail or be ignored."""
        from pkcs11_check.raw.pack import attr_ulong, template
        from pkcs11_check.raw.types_std import (
            CK_OBJECT_HANDLE,
            CKA_VALUE_LEN,
            CKM_AES_KEY_GEN,
        )

        rs = p11_raw_session
        mech = mech_bytes(CKM_AES_KEY_GEN, bad_param)
        tmpl = template(attr_ulong(CKA_VALUE_LEN, normal_size(rs, AES) // 8))
        key_h = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(rs.sh, mech.byref(), tmpl.ptr, tmpl.count, byref(key_h))
        if rv == CKR_OK:
            # If it works, key should still be valid
            attrs = read_attributes(rs.raw, rs.sh, key_h.value, [CKA_KEY_TYPE])
            key_type = attr_or_record(
                attrs,
                CKA_KEY_TYPE,
                label="CKA_KEY_TYPE:AES-keygen-random-param",
                reason="not_operational",
                inherit_mechanism=False,
            )
            if key_type is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=key_type,
                    expected=int(CKK_AES),
                    label="CKA_KEY_TYPE:AES-keygen-random-param",
                    operation="C_GenerateKey",
                    mechanism="CKM_AES_KEY_GEN",
                    kind="metadata",
                )
            destroy_quietly(rs.raw, rs.sh, key_h.value)
        # Any non-crash result is acceptable

        def generate() -> int:
            good, key = mech_simple(CKM_AES_KEY_GEN), CK_OBJECT_HANDLE(0)
            code = rs.raw.C_GenerateKey(rs.sh, good.byref(), tmpl.ptr, tmpl.count, byref(key))
            if code == CKR_OK:
                destroy_quietly(rs.raw, rs.sh, key.value)
            return int(code)

        require_mechanism(rs, rv, "C_GenerateKey", CKM_AES_KEY_GEN, generate)
        classify_refusal(
            rv,
            label="C_GenerateKey with a bad parameter",
            allow_ok=True,
            operation="C_GenerateKey",
            mechanism="CKM_AES_KEY_GEN",
        )


class TestEncryptDataFuzz:
    """Fuzz data inputs to encryption."""

    def test_encrypt_empty_data(self, p11_raw_session: Any) -> None:
        """Encrypting empty data - module must handle gracefully."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key_h = gen_aes_key_or_xfail(rs, 256, purpose="empty-encrypt fuzz setup")
        try:
            mech = cipher.packed()
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key_h)
            if rv == CKR_OK:
                out_len = CK_ULONG(256)
                out_buf = (ctypes.c_ubyte * 256)()
                rv2 = rs.raw.C_Encrypt(rs.sh, None, 0, out_buf, byref(out_len))
                classify_refusal(
                    rv2,
                    label="C_Encrypt of no data",
                    allow_ok=True,
                    operation="C_Encrypt",
                    mechanism=f"CKM_{cipher.name}",
                )
                if rv2 == CKR_OK:
                    assert_correct(
                        actual=output_bytes("C_Encrypt", out_buf, out_len.value),
                        expected=b"",
                        label="C_Encrypt of no data without padding",
                        operation="C_Encrypt",
                        mechanism=f"CKM_{cipher.name}",
                    )
            else:
                judge_valid_request(rv, f"C_EncryptInit({cipher.name})", "C_EncryptInit")
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_encrypt_non_block_aligned(self, p11_raw_session: Any) -> None:
        """A mode without padding must refuse data that is not block-aligned."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key_h = gen_aes_key_or_xfail(rs, 256, purpose="non-aligned encrypt fuzz setup")
        try:
            mech = cipher.packed()
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key_h)
            if rv == CKR_OK:
                data_buf = (ctypes.c_ubyte * 15)(*b"\x00" * 15)  # 15, not 16
                out_len = CK_ULONG(256)
                out_buf = (ctypes.c_ubyte * 256)()
                rv2 = rs.raw.C_Encrypt(rs.sh, data_buf, 15, out_buf, byref(out_len))
                classify_refusal(
                    rv2,
                    (CKR_DATA_LEN_RANGE,),
                    label=f"C_Encrypt of 15 bytes with {cipher.name}",
                    operation="C_Encrypt",
                    mechanism=f"CKM_{cipher.name}",
                )
            else:
                judge_valid_request(rv, f"C_EncryptInit({cipher.name})", "C_EncryptInit")
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)
