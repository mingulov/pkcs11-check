"""Tests for AES stream/feedback cipher modes and MAC variants.

Covers AES-CTR, AES-CTS, AES-CFB (8/64/128-bit), AES-OFB,
AES-MAC-GENERAL, AES-XCBC-MAC, and AES-KEY-WRAP-PKCS7.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.classification import classify
from pkcs11_check.raw import recipes
from pkcs11_check.raw.pack import mech_bytes, mech_ctr, mech_ulong
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    input_random_bytes,
    read_attributes,
    sign_single,
    verify_single,
    wrap_key,
)
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VERIFY,
    CKA_WRAP,
    CKK_AES,
    CKM_AES_CFB8,
    CKM_AES_CFB64,
    CKM_AES_CFB128,
    CKM_AES_CTR,
    CKM_AES_CTS,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP_PKCS7,
    CKM_AES_MAC,
    CKM_AES_MAC_GENERAL,
    CKM_AES_OFB,
    CKM_AES_XCBC_MAC,
    CKM_AES_XCBC_MAC_96,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._signature_policy import require_rejected, vendor_code_xfails
from pkcs11_check.testcases._usable_sizes import gen_aes_key as _raw_gen_aes_key
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    CIPHER_OP_RUNTIME_REJECT_RVS,
    assert_correct,
    classify_negative_rv,
    import_secret_key_negotiated,
    is_known_error,
    require_operational_aes_keygen,
    unwrap_key_for_mechanism_roundtrip,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.encrypt, pytest.mark.key_is_a_means]

_AES_MODE_SETUP_KEY_BITS = 128


def gen_aes_key(
    raw: Any,
    sh: int,
    bits: int = _AES_MODE_SETUP_KEY_BITS,
    attrs: Mapping[Any, Any] | None = None,
    mechanism: int = CKM_AES_KEY_GEN,
) -> int:
    """Generate an AES setup key for mode smoke tests.

    These tests exercise mode behavior, not AES-256 key-size support.  Keep
    legacy 256-bit call sites compatible but use the same 128-bit setup size
    as the operational keygen probe.
    """
    setup_bits = _AES_MODE_SETUP_KEY_BITS if bits == 256 else bits
    try:
        return _raw_gen_aes_key(raw, sh, setup_bits, attrs=attrs, mechanism=mechanism)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            AES_KEYGEN_RUNTIME_REJECT_RVS,
            f"AES_KEY_GEN advertised but AES-{setup_bits} mode setup key generation "
            "is not operational",
        )
        raise


def _read_attribute(
    attrs: Mapping[Any, Any],
    attr: Any,
    *,
    label: str,
    mechanism: str,
) -> Any:
    """Read one provider attribute while retaining unavailable-value evidence."""
    return attr_or_record(
        attrs,
        attr,
        label=f"{label} (producer_mechanism={mechanism})",
        reason="not_operational",
        kind="metadata",
        inherit_mechanism=False,
    )


def _record_attribute_mismatch(
    *,
    label: str,
    expected: Any,
    actual: Any,
    mechanism: str,
    operation: str = "C_GetAttributeValue",
) -> C.Classification:
    """Record a malformed or incorrect CKA_VALUE without raising before cleanup."""
    if actual is MISSING_ATTRIBUTE:
        return C.record_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=f"{label}: provider did not return the requested attribute",
            detail={"attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)}},
        )
    return C.record_as(
        "wrong_result",
        kind="crypto",
        label=label,
        operation=operation,
        mechanism=mechanism,
        summary=f"{label}: provider returned {actual!r}; expected {expected!r}",
        detail={
            "attribute": {
                "name": "CKA_VALUE",
                "id": int(CKA_VALUE),
                "expected": repr(expected),
                "actual": repr(actual),
            }
        },
    )


def _validate_value(
    value: Any,
    *,
    expected: bytes,
    expected_len: int,
    label: str,
    mechanism: str,
) -> C.Classification | None:
    """Return a hard finding for a present malformed or mismatched CKA_VALUE."""
    if value is MISSING_ATTRIBUTE:
        return None
    if not isinstance(value, bytes) or len(value) != expected_len:
        return _record_attribute_mismatch(
            label=label,
            expected=f"{expected_len}-byte bytes",
            actual=value,
            mechanism=mechanism,
        )
    if value != expected:
        return _record_attribute_mismatch(
            label=label,
            expected=expected,
            actual=value,
            mechanism=mechanism,
            operation="C_UnwrapKey",
        )
    return None


@pytest.fixture(autouse=True)
def _require_operational_aes_keygen(p11_module_session: Any) -> None:
    require_operational_aes_keygen(p11_module_session)


class TestAESCTR:
    """AES-CTR (Counter mode) encrypt/decrypt tests."""

    def test_aes_ctr_roundtrip(self, p11_module_session: Any) -> None:
        """AES-CTR encrypt/decrypt roundtrip."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_CTR"):
            pytest.skip("CKM_AES_CTR not supported")
        require_operational_aes_keygen(rs)
        key = gen_aes_key(rs.raw, rs.sh, 256)
        plaintext = b"AES-CTR test data, any length ok"
        try:
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CTR,
                plaintext,
                mech_param=mech_ctr(CKM_AES_CTR),
            )
            if ct == plaintext:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_AES_CTR:encrypt confidentiality",
                    operation="C_Encrypt",
                    mechanism="CKM_AES_CTR",
                    summary="ciphertext equals plaintext -- encryption was a no-op",
                )
            assert len(ct) == len(plaintext)
            pt = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CTR,
                ct,
                mech_param=mech_ctr(CKM_AES_CTR),
            )
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="CKM_AES_CTR:decrypt roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_AES_CTR",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_aes_ctr_different_keys(self, p11_module_session: Any) -> None:
        """Same plaintext encrypted with different CTR keys should differ."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_CTR"):
            pytest.skip("CKM_AES_CTR not supported")
        key1 = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
        )
        key2 = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
        )
        plaintext = b"key independence test data here!!"  # 32 bytes
        try:
            try:
                ct1 = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key1,
                    CKM_AES_CTR,
                    plaintext,
                    mech_param=mech_ctr(CKM_AES_CTR),
                )
                ct2 = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key2,
                    CKM_AES_CTR,
                    plaintext,
                    mech_param=mech_ctr(CKM_AES_CTR),
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    CIPHER_OP_RUNTIME_REJECT_RVS,
                    "CKM_AES_CTR advertised but encrypt is not operational",
                )
                raise
            if ct1 == ct2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_AES_CTR:encrypt key independence",
                    operation="C_Encrypt",
                    mechanism="CKM_AES_CTR",
                    summary="different keys (same counter) produced identical CTR "
                    "ciphertext -- key not used",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key1)
            destroy_quietly(rs.raw, rs.sh, key2)

    def test_aes_ctr_non_block_aligned(self, p11_module_session: Any) -> None:
        """AES-CTR MUST handle non-block-aligned plaintext (stream cipher).

        Per OASIS spec (NIST SP 800-38A): CTR mode encrypts individual bytes
        using the encrypted counter block. Non-block-aligned data is valid.
        Modules that reject it have a bug.
        """
        rs = p11_module_session
        if not rs.has_mechanism("AES_CTR"):
            pytest.skip("CKM_AES_CTR not supported")
        key = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
            },
        )
        # 17 bytes - deliberately NOT block-aligned
        plaintext = b"seventeen chars!!"[:17]
        try:
            try:
                ct = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_CTR,
                    plaintext,
                    mech_param=mech_ctr(CKM_AES_CTR),
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    CIPHER_OP_RUNTIME_REJECT_RVS,
                    "CKM_AES_CTR advertised but non-block-aligned encrypt is not "
                    "operational (stream-cipher requirement, NIST SP 800-38A)",
                )
                raise
            assert len(ct) == 17, f"CTR output must match input length, got {len(ct)}"
            pt = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CTR,
                ct,
                mech_param=mech_ctr(CKM_AES_CTR),
            )
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="CKM_AES_CTR:decrypt non-block-aligned roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_AES_CTR",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_aes_ctr_counter_bits_zero_rejected(self, p11_module_session: Any) -> None:
        """ulCounterBits=0 must be rejected per OASIS spec (valid range: 1-128)."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_CTR"):
            pytest.skip("CKM_AES_CTR not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256)
        try:
            mech = mech_ctr(CKM_AES_CTR, bits=0)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            classify_negative_rv(
                rv,
                (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD),
                label="C_EncryptInit with ulCounterBits=0 (spec range 1-128)",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_aes_ctr_counter_bits_129_rejected(self, p11_module_session: Any) -> None:
        """ulCounterBits=129 must be rejected per OASIS spec (valid range: 1-128)."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_CTR"):
            pytest.skip("CKM_AES_CTR not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256)
        try:
            mech = mech_ctr(CKM_AES_CTR, bits=129)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            classify_negative_rv(
                rv,
                (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD),
                label="C_EncryptInit with ulCounterBits=129 (spec range 1-128)",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestAESCTS:
    """AES-CTS (CBC with Ciphertext Stealing) encrypt/decrypt tests."""

    def test_aes_cts_roundtrip(self, p11_module_session: Any) -> None:
        """AES-CTS encrypt/decrypt roundtrip with non-block-aligned data."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_CTS"):
            pytest.skip("CKM_AES_CTS not supported")
        key = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
            },
        )
        iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)
        # CTS requires at least one full block; use non-block-aligned length
        plaintext = b"CTS handles non-block-aligned!" + b"\x00" * 3  # 33 bytes
        try:
            try:
                ct = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_CTS,
                    plaintext,
                    mech_param=mech_bytes(CKM_AES_CTS, iv),
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    CIPHER_OP_RUNTIME_REJECT_RVS,
                    "CKM_AES_CTS advertised but encrypt is not operational",
                )
                raise
            if ct == plaintext:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_AES_CTS:encrypt confidentiality",
                    operation="C_Encrypt",
                    mechanism="CKM_AES_CTS",
                    summary="ciphertext equals plaintext -- encryption was a no-op",
                )
            pt = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CTS,
                ct,
                mech_param=mech_bytes(CKM_AES_CTS, iv),
            )
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="CKM_AES_CTS:decrypt roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_AES_CTS",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_aes_cts_different_keys(self, p11_module_session: Any) -> None:
        """Same plaintext encrypted with different CTS keys should differ."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_CTS"):
            pytest.skip("CKM_AES_CTS not supported")
        key1 = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
        )
        key2 = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
        )
        iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)
        plaintext = b"CTS key independence test!!" + b"\x00" * 6  # 32 bytes
        try:
            try:
                ct1 = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key1,
                    CKM_AES_CTS,
                    plaintext,
                    mech_param=mech_bytes(CKM_AES_CTS, iv),
                )
                ct2 = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key2,
                    CKM_AES_CTS,
                    plaintext,
                    mech_param=mech_bytes(CKM_AES_CTS, iv),
                )
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    CIPHER_OP_RUNTIME_REJECT_RVS,
                    "CKM_AES_CTS advertised but encrypt is not operational",
                )
                raise
            if ct1 == ct2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_AES_CTS:encrypt key independence",
                    operation="C_Encrypt",
                    mechanism="CKM_AES_CTS",
                    summary="different keys (same IV) produced identical CTS "
                    "ciphertext -- key not used",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key1)
            destroy_quietly(rs.raw, rs.sh, key2)


_CFB_MODES = [
    pytest.param("AES_CFB8", CKM_AES_CFB8, id="CFB8"),
    pytest.param("AES_CFB64", CKM_AES_CFB64, id="CFB64"),
    pytest.param("AES_CFB128", CKM_AES_CFB128, id="CFB128"),
]


class TestAESCFB:
    """AES-CFB (Cipher Feedback) encrypt/decrypt tests for 8/64/128-bit modes."""

    @pytest.mark.parametrize("mech_name_str,mech", _CFB_MODES)
    def test_aes_cfb_roundtrip(
        self, p11_module_session: Any, mech_name_str: str, mech: Any
    ) -> None:
        """AES-CFB encrypt/decrypt roundtrip."""
        rs = p11_module_session
        if not rs.has_mechanism(mech_name_str):
            pytest.skip(f"CKM_{mech_name_str} not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256)
        iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)
        plaintext = b"CFB mode test data block!!" + b"\x00" * 6  # 32 bytes
        try:
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                mech,
                plaintext,
                mech_param=mech_bytes(mech, iv),
            )
            if ct == plaintext:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="AES-CFB:encrypt confidentiality",
                    operation="C_Encrypt",
                    mechanism=f"CKM_{mech_name_str}",
                    summary="ciphertext equals plaintext -- encryption was a no-op",
                )
            pt = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                mech,
                ct,
                mech_param=mech_bytes(mech, iv),
            )
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="AES-CFB:decrypt roundtrip",
                operation="C_Decrypt",
                mechanism=f"CKM_{mech_name_str}",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize("mech_name_str,mech", _CFB_MODES)
    def test_aes_cfb_different_keys(
        self, p11_module_session: Any, mech_name_str: str, mech: Any
    ) -> None:
        """Same plaintext encrypted with different CFB keys should differ."""
        rs = p11_module_session
        if not rs.has_mechanism(mech_name_str):
            pytest.skip(f"CKM_{mech_name_str} not supported")
        key1 = gen_aes_key(rs.raw, rs.sh, 256)
        key2 = gen_aes_key(rs.raw, rs.sh, 256)
        iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)
        plaintext = b"CFB key independence!" + b"\x00" * 11  # 32 bytes
        try:
            ct1 = encrypt_single(
                rs.raw,
                rs.sh,
                key1,
                mech,
                plaintext,
                mech_param=mech_bytes(mech, iv),
            )
            ct2 = encrypt_single(
                rs.raw,
                rs.sh,
                key2,
                mech,
                plaintext,
                mech_param=mech_bytes(mech, iv),
            )
            if ct1 == ct2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="AES-CFB:encrypt key independence",
                    operation="C_Encrypt",
                    mechanism=f"CKM_{mech_name_str}",
                    summary="different keys (same IV) produced identical CFB "
                    "ciphertext -- key not used",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key1)
            destroy_quietly(rs.raw, rs.sh, key2)


class TestAESOFB:
    """AES-OFB (Output Feedback) encrypt/decrypt tests."""

    def test_aes_ofb_roundtrip(self, p11_module_session: Any) -> None:
        """AES-OFB encrypt/decrypt roundtrip."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_OFB"):
            pytest.skip("CKM_AES_OFB not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256)
        iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)
        plaintext = b"OFB mode test data!!" + b"\x00" * 12  # 32 bytes
        try:
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_OFB,
                plaintext,
                mech_param=mech_bytes(CKM_AES_OFB, iv),
            )
            if ct == plaintext:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_AES_OFB:encrypt confidentiality",
                    operation="C_Encrypt",
                    mechanism="CKM_AES_OFB",
                    summary="ciphertext equals plaintext -- encryption was a no-op",
                )
            pt = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_OFB,
                ct,
                mech_param=mech_bytes(CKM_AES_OFB, iv),
            )
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="CKM_AES_OFB:decrypt roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_AES_OFB",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_aes_ofb_different_keys(self, p11_module_session: Any) -> None:
        """Same plaintext encrypted with different OFB keys should differ."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_OFB"):
            pytest.skip("CKM_AES_OFB not supported")
        key1 = gen_aes_key(rs.raw, rs.sh, 256)
        key2 = gen_aes_key(rs.raw, rs.sh, 256)
        iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)
        plaintext = b"OFB key independence!" + b"\x00" * 11  # 32 bytes
        try:
            ct1 = encrypt_single(
                rs.raw,
                rs.sh,
                key1,
                CKM_AES_OFB,
                plaintext,
                mech_param=mech_bytes(CKM_AES_OFB, iv),
            )
            ct2 = encrypt_single(
                rs.raw,
                rs.sh,
                key2,
                CKM_AES_OFB,
                plaintext,
                mech_param=mech_bytes(CKM_AES_OFB, iv),
            )
            if ct1 == ct2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_AES_OFB:encrypt key independence",
                    operation="C_Encrypt",
                    mechanism="CKM_AES_OFB",
                    summary="different keys (same IV) produced identical OFB "
                    "ciphertext -- key not used",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key1)
            destroy_quietly(rs.raw, rs.sh, key2)


class TestAESMACGeneral:
    """AES-MAC-GENERAL (parameterized MAC length) sign/verify tests."""

    def test_aes_mac_general_sign_verify(self, p11_module_session: Any) -> None:
        """AES-MAC-GENERAL sign and verify roundtrip."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_MAC_GENERAL"):
            pytest.skip("CKM_AES_MAC_GENERAL not supported")
        key = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
            },
        )
        data = b"MAC general test data for signing"
        mac_len = 8  # request 8-byte MAC
        try:
            mac = sign_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_MAC_GENERAL,
                data,
                mech_param=mech_ulong(CKM_AES_MAC_GENERAL, mac_len),
            )
            assert len(mac) == mac_len
            require_verified(
                verify_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_MAC_GENERAL,
                    data,
                    mac,
                    mech_param=mech_ulong(CKM_AES_MAC_GENERAL, mac_len),
                ),
                mechanism=CKM_AES_MAC_GENERAL,
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_aes_mac_general_different_keys(self, p11_module_session: Any) -> None:
        """Different keys produce different MACs."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_MAC_GENERAL"):
            pytest.skip("CKM_AES_MAC_GENERAL not supported")
        key1 = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
            },
        )
        key2 = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
            },
        )
        data = b"MAC key independence test"
        mac_len = 8
        try:
            mac1 = sign_single(
                rs.raw,
                rs.sh,
                key1,
                CKM_AES_MAC_GENERAL,
                data,
                mech_param=mech_ulong(CKM_AES_MAC_GENERAL, mac_len),
            )
            mac2 = sign_single(
                rs.raw,
                rs.sh,
                key2,
                CKM_AES_MAC_GENERAL,
                data,
                mech_param=mech_ulong(CKM_AES_MAC_GENERAL, mac_len),
            )
            if mac1 == mac2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_AES_MAC_GENERAL:sign key independence",
                    operation="C_Sign",
                    mechanism="CKM_AES_MAC_GENERAL",
                    summary="different keys produced identical MAC -- key not used",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key1)
            destroy_quietly(rs.raw, rs.sh, key2)

    @pytest.mark.parametrize("mac_len", [1, 4, 8, 12, 16])
    def test_aes_mac_general_variable_lengths(self, p11_module_session: Any, mac_len: int) -> None:
        """AES-MAC-GENERAL with variable output lengths (1 to 16 bytes)."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_MAC_GENERAL"):
            pytest.skip("CKM_AES_MAC_GENERAL not supported")
        key = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False},
        )
        try:
            data = b"Variable MAC length test data!"
            mac = sign_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_MAC_GENERAL,
                data,
                mech_param=mech_ulong(CKM_AES_MAC_GENERAL, mac_len),
            )
            assert len(mac) == mac_len, f"Requested {mac_len}-byte MAC, got {len(mac)} bytes"
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


def _xcbc_verify_refused(mechanism: str) -> str:
    return (
        f"Module returns CKR_KEY_TYPE_INCONSISTENT for {mechanism} C_VerifyInit; "
        "the advertised XCBC-MAC verify path rejects CKK_AES keys even when CKA_VERIFY=True "
        "(sign works but verify is broken)"
    )


class TestAESMAC:
    """CKM_AES_MAC -- fixed 8-byte (half-block) CBC-MAC."""

    def test_sign_verify_roundtrip(self, p11_module_session: Any) -> None:
        """Sign and verify with CKM_AES_MAC."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_MAC"):
            pytest.skip("AES_MAC not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256, attrs={CKA_SIGN: True, CKA_VERIFY: True})
        try:
            data = b"AES-MAC test data for roundtrip verification"
            sig = sign_single(rs.raw, rs.sh, key, CKM_AES_MAC, data)
            assert len(sig) == 8, f"AES-MAC output must be 8 bytes, got {len(sig)}"
            ok = verify_single(rs.raw, rs.sh, key, CKM_AES_MAC, data, sig)
            require_verified(ok, mechanism=CKM_AES_MAC)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_tamper_detection(self, p11_module_session: Any) -> None:
        """Modified data must fail verification."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_MAC"):
            pytest.skip("AES_MAC not supported")
        key = gen_aes_key(rs.raw, rs.sh, 256, attrs={CKA_SIGN: True, CKA_VERIFY: True})
        try:
            sig = sign_single(rs.raw, rs.sh, key, CKM_AES_MAC, b"original")
            with vendor_code_xfails("a MAC over changed data", mechanism="CKM_AES_MAC"):
                ok = verify_single(rs.raw, rs.sh, key, CKM_AES_MAC, b"tampered", sig)
            require_rejected(
                ok,
                what="a MAC over changed data",
                mechanism="CKM_AES_MAC",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_different_keys(self, p11_module_session: Any) -> None:
        """Different keys produce different MACs."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_MAC"):
            pytest.skip("AES_MAC not supported")
        k1 = gen_aes_key(rs.raw, rs.sh, 256, attrs={CKA_SIGN: True, CKA_VERIFY: True})
        k2 = gen_aes_key(rs.raw, rs.sh, 256, attrs={CKA_SIGN: True, CKA_VERIFY: True})
        try:
            data = b"same data different keys"
            sig1 = sign_single(rs.raw, rs.sh, k1, CKM_AES_MAC, data)
            sig2 = sign_single(rs.raw, rs.sh, k2, CKM_AES_MAC, data)
            if sig1 == sig2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_AES_MAC:sign key independence",
                    operation="C_Sign",
                    mechanism="CKM_AES_MAC",
                    summary="different keys produced identical MAC -- key not used",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, k1)
            destroy_quietly(rs.raw, rs.sh, k2)


class TestAESXCBCMAC:
    """AES-XCBC-MAC and AES-XCBC-MAC-96 sign/verify tests. They have 128-bit keys only."""

    def test_aes_xcbc_mac_sign_verify(self, p11_module_session: Any) -> None:
        """AES-XCBC-MAC sign and verify roundtrip."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_XCBC_MAC"):
            pytest.skip("CKM_AES_XCBC_MAC not supported")
        key = recipes.gen_aes_key(
            rs.raw,
            rs.sh,
            128,  # XCBC-MAC is defined for 128-bit keys
            attrs={
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
            },
        )
        data = b"XCBC-MAC test data for signing"
        try:
            mac = sign_single(rs.raw, rs.sh, key, CKM_AES_XCBC_MAC, data)
            assert len(mac) > 0
            try:
                require_verified(
                    verify_single(rs.raw, rs.sh, key, CKM_AES_XCBC_MAC, data, mac),
                    mechanism=CKM_AES_XCBC_MAC,
                )
            except AssertionError as exc:
                if is_known_error(exc, {CKR_KEY_TYPE_INCONSISTENT}):
                    classify(
                        "not_operational",
                        label="CKM_AES_XCBC_MAC:verify",
                        operation="C_Verify",
                        mechanism="CKM_AES_XCBC_MAC",
                        summary=_xcbc_verify_refused("CKM_AES_XCBC_MAC"),
                    )
                raise
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_aes_xcbc_mac_96_sign_verify(self, p11_module_session: Any) -> None:
        """AES-XCBC-MAC-96 sign and verify roundtrip (truncated to 12 bytes)."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_XCBC_MAC_96"):
            pytest.skip("CKM_AES_XCBC_MAC_96 not supported")
        key = recipes.gen_aes_key(
            rs.raw,
            rs.sh,
            128,  # XCBC-MAC-96 is defined for 128-bit keys
            attrs={
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
            },
        )
        data = b"XCBC-MAC-96 test data for signing"
        try:
            mac = sign_single(rs.raw, rs.sh, key, CKM_AES_XCBC_MAC_96, data)
            assert len(mac) == 12  # truncated to 96 bits
            try:
                require_verified(
                    verify_single(rs.raw, rs.sh, key, CKM_AES_XCBC_MAC_96, data, mac),
                    mechanism=CKM_AES_XCBC_MAC_96,
                )
            except AssertionError as exc:
                if is_known_error(exc, {CKR_KEY_TYPE_INCONSISTENT}):
                    classify(
                        "not_operational",
                        label="CKM_AES_XCBC_MAC_96:verify",
                        operation="C_Verify",
                        mechanism="CKM_AES_XCBC_MAC_96",
                        summary=_xcbc_verify_refused("CKM_AES_XCBC_MAC_96"),
                    )
                raise
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_aes_xcbc_mac_different_keys(self, p11_module_session: Any) -> None:
        """Different keys produce different XCBC-MAC values."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_XCBC_MAC"):
            pytest.skip("CKM_AES_XCBC_MAC not supported")
        key1 = recipes.gen_aes_key(
            rs.raw,
            rs.sh,
            128,
            attrs={
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
            },
        )
        key2 = recipes.gen_aes_key(
            rs.raw,
            rs.sh,
            128,
            attrs={
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
            },
        )
        data = b"XCBC key independence test"
        try:
            mac1 = sign_single(rs.raw, rs.sh, key1, CKM_AES_XCBC_MAC, data)
            mac2 = sign_single(rs.raw, rs.sh, key2, CKM_AES_XCBC_MAC, data)
            if mac1 == mac2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_AES_XCBC_MAC:sign key independence",
                    operation="C_Sign",
                    mechanism="CKM_AES_XCBC_MAC",
                    summary="different keys produced identical XCBC-MAC -- key not used",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key1)
            destroy_quietly(rs.raw, rs.sh, key2)


class TestAESKeyWrapPKCS7:
    """AES-KEY-WRAP-PKCS7 wrap/unwrap tests."""

    def test_aes_key_wrap_pkcs7_roundtrip(self, p11_module_session: Any, p11_config: Any) -> None:
        """Wrap and unwrap an AES key with AES-KEY-WRAP-PKCS7, verify material matches."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_KEY_WRAP_PKCS7"):
            pytest.skip("CKM_AES_KEY_WRAP_PKCS7 not supported")

        # Create a target key with known material (non-block-aligned size to test PKCS7 padding)
        import os

        key_bytes = os.urandom(24)  # 192-bit key
        wrap_key_h = target = 0
        hard_results: list[C.Classification] = []
        try:
            wrap_key_h = gen_aes_key(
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
            target = import_secret_key_negotiated(
                rs,
                CKK_AES,
                key_bytes,
                attrs={
                    CKA_TOKEN: False,
                    CKA_EXTRACTABLE: True,
                    CKA_SENSITIVE: False,
                },
                preserve_policy_attrs=True,
            )
            wrapped = wrap_key(
                rs.raw,
                rs.sh,
                wrap_key_h,
                target,
                CKM_AES_KEY_WRAP_PKCS7,
            )
            if wrapped == key_bytes:
                hard_results.append(
                    C.record_as(
                        "wrong_result",
                        kind="crypto",
                        label="CKM_AES_KEY_WRAP_PKCS7:wrap confidentiality",
                        operation="C_WrapKey",
                        mechanism="CKM_AES_KEY_WRAP_PKCS7",
                        summary=(
                            "wrapped blob equals the raw key value -- key transport leaked the key"
                        ),
                        detail={
                            "output": {
                                "expected": "wrapped blob differs from raw key value",
                                "actual": repr(wrapped),
                            }
                        },
                    )
                )

            unwrapped = unwrap_key_for_mechanism_roundtrip(
                rs,
                p11_config,
                unwrapping_key=wrap_key_h,
                wrapped_key=wrapped,
                mechanism=CKM_AES_KEY_WRAP_PKCS7,
                attrs={
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_EXTRACTABLE: True,
                    CKA_SENSITIVE: False,
                },
                purpose="AES-KEY-WRAP-PKCS7 roundtrip",
            )
            try:
                okm = _read_attribute(
                    read_attributes(rs.raw, rs.sh, unwrapped, [CKA_VALUE]),
                    CKA_VALUE,
                    label="CKM_AES_KEY_WRAP_PKCS7:unwrap roundtrip",
                    mechanism="CKM_AES_KEY_WRAP_PKCS7",
                )
                mismatch = _validate_value(
                    okm,
                    expected=key_bytes,
                    expected_len=len(key_bytes),
                    label="CKM_AES_KEY_WRAP_PKCS7:unwrap roundtrip",
                    mechanism="CKM_AES_KEY_WRAP_PKCS7",
                )
                if mismatch is not None:
                    hard_results.append(mismatch)
            finally:
                destroy_quietly(rs.raw, rs.sh, unwrapped)
        finally:
            if target:
                destroy_quietly(rs.raw, rs.sh, target)
            if wrap_key_h:
                destroy_quietly(rs.raw, rs.sh, wrap_key_h)
        C.raise_strongest(hard_results)

    def test_aes_key_wrap_pkcs7_different_wrapping_keys(self, p11_module_session: Any) -> None:
        """Different wrapping keys produce different wrapped outputs."""
        rs = p11_module_session
        if not rs.has_mechanism("AES_KEY_WRAP_PKCS7"):
            pytest.skip("CKM_AES_KEY_WRAP_PKCS7 not supported")

        wrap_key1 = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_WRAP: True, CKA_UNWRAP: True},
        )
        wrap_key2 = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_WRAP: True, CKA_UNWRAP: True},
        )

        import os

        key_bytes = os.urandom(16)
        target = import_secret_key_negotiated(
            rs,
            CKK_AES,
            key_bytes,
            attrs={
                CKA_TOKEN: False,
                CKA_EXTRACTABLE: True,
                CKA_SENSITIVE: False,
            },
            preserve_policy_attrs=True,
        )

        try:
            wrapped1 = wrap_key(
                rs.raw,
                rs.sh,
                wrap_key1,
                target,
                CKM_AES_KEY_WRAP_PKCS7,
            )
            wrapped2 = wrap_key(
                rs.raw,
                rs.sh,
                wrap_key2,
                target,
                CKM_AES_KEY_WRAP_PKCS7,
            )
            if wrapped1 == wrapped2:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label="CKM_AES_KEY_WRAP_PKCS7:wrap key independence",
                    operation="C_WrapKey",
                    mechanism="CKM_AES_KEY_WRAP_PKCS7",
                    summary="different wrapping keys produced identical wrap -- key not used",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, target)
            destroy_quietly(rs.raw, rs.sh, wrap_key1)
            destroy_quietly(rs.raw, rs.sh, wrap_key2)
