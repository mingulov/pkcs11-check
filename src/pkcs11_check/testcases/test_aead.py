"""Tests for AEAD (Authenticated Encryption) - AES-GCM cross-verification.

Verifies AES-GCM encrypt/decrypt via PKCS#11 against Python cryptography.
"""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check.classification import Classification, raise_strongest, record_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import mech_ccm, mech_gcm, mech_gcm_generated_iv
from pkcs11_check.raw.recipes import (
    decrypt_multipart,
    decrypt_single,
    destroy_quietly,
    encrypt_multipart,
    encrypt_single,
    input_random_bytes,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_TOKEN,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKK_AES,
    CKM_AES_CCM,
    CKM_AES_GCM,
    CKR_ARGUMENTS_BAD,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._error_tuples import MECH_PARAM_UNSUPPORTED_ERRORS
from pkcs11_check.testcases._generated_key import (
    secret_key_or_generate,
    secret_key_with_known_value,
)
from pkcs11_check.testcases._unverified_plaintext import note_unverified_plaintext
from pkcs11_check.testcases._well_formed import judge_valid_request
from pkcs11_check.testcases.conftest import (
    AEAD_CHANGED_DATA_RVS,
    assert_correct,
    gen_aes_key_or_xfail,
    import_secret_key_negotiated,
    negative_rv_record,
    reject_or_classify,
    skip_if_mech_param_unsupported,
    skip_unless_mechanism_flag,
)

pytestmark = [pytest.mark.crossverify, pytest.mark.key_is_a_means]


def _import_aes(rs: Any, key_bytes: bytes) -> int:
    """Import an AES key with encrypt/decrypt for the raw session."""
    return import_secret_key_negotiated(
        rs,
        CKK_AES,
        key_bytes,
        attrs={
            CKA_ENCRYPT: True,
            CKA_DECRYPT: True,
            CKA_TOKEN: False,
        },
    )


def _import_aes_or_generate(rs: Any, key_bytes: bytes) -> int:
    """`_import_aes` for a test that takes any AES key: nothing is compared with its value."""
    return secret_key_or_generate(
        rs,
        lambda: _import_aes(rs, key_bytes),
        key_type=CKK_AES,
        size=len(key_bytes),
        attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
    )


def _require_valid_gcm(rs: Any, key: int, valid: bytes, nonce: bytes, aad: bytes) -> None:
    """After a changed message was refused: the key must decrypt the unchanged one.

    Whatever the code, a module that refuses every message refused the changed one too.
    """
    rv, function = int(CKR_OK), "C_Decrypt"
    try:
        decrypt_single(
            rs.raw,
            rs.sh,
            key,
            CKM_AES_GCM,
            valid,
            mech_param=mech_gcm(CKM_AES_GCM, nonce, aad=aad, tag_bits=128),
        )
    except CkrAssertionError as exc:
        rv, function = exc.rv, exc.operation or function
    judge_valid_request(rv, "CKM_AES_GCM decryption of the unchanged message", function)


def _encrypt_gcm_generated_iv(
    rs: Any,
    key: int,
    mech: Any,
    plaintext: bytes,
    *,
    convention: str,
) -> bytes:
    """Encrypt via the standard recipe, skipping cleanly on unsupported-CKR rejections.

    Wraps ``encrypt_single`` so the generated-IV convention probes share their
    two-call buffer logic (including the CKR_BUFFER_TOO_SMALL retry) with every
    other AEAD path instead of reimplementing it.

    The "strict" convention is not in the standard, so a refusal is right. A code that does
    not name the parameter is an expected failure for the code alone.
    """
    try:
        return encrypt_single(
            rs.raw,
            rs.sh,
            key,
            CKM_AES_GCM,
            plaintext,
            mech_param=mech,
            output_overhead=16,
            retry_on_buffer_too_small=True,
        )
    except CkrAssertionError as exc:
        context = f"CKM_AES_GCM provider-generated IV convention {convention!r}"
        if convention == "strict":
            reject_or_classify(
                exc,
                MECH_PARAM_UNSUPPORTED_ERRORS,
                label=context,
                operation=exc.called or exc.operation,
                mechanism="CKM_AES_GCM",
            )
        skip_if_mech_param_unsupported(exc, context)
        return b""  # unreachable — helper either skips or re-raises


class TestAESGCMCrossVerify:
    """Cross-verify AES-GCM against Python cryptography."""

    def test_gcm_256_encrypt_crossverify(self, p11_raw_session: Any) -> None:
        """AES-256-GCM: encrypt via PKCS#11, verify with cryptography."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")
        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes(rs, key_bytes),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
        )
        nonce = bytes(12)  # 96-bit recommended IV
        plaintext = b"GCM cross-verify test data!!"
        aad = b"additional authenticated data"

        try:
            p11_ct = encrypt_single(
                rs.raw,
                rs.sh,
                p11_key,
                CKM_AES_GCM,
                plaintext,
                mech_param=mech_gcm(CKM_AES_GCM, nonce, aad=aad, tag_bits=128),
                output_overhead=16,  # GCM appends a 128-bit (16-byte) authentication tag
            )

            # p11 returns ciphertext + tag concatenated
            # cryptography returns the same format
            aesgcm = AESGCM(key_bytes)
            crypto_ct = aesgcm.encrypt(nonce, plaintext, aad)

            assert p11_ct == crypto_ct
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)

    def test_gcm_128_encrypt_crossverify(self, p11_raw_session: Any) -> None:
        """AES-128-GCM cross-verify."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")
        key_bytes = bytes(16)
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes(rs, key_bytes),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
        )
        nonce = bytes(range(12))
        plaintext = b"GCM-128 test!!"

        try:
            p11_ct = encrypt_single(
                rs.raw,
                rs.sh,
                p11_key,
                CKM_AES_GCM,
                plaintext,
                mech_param=mech_gcm(CKM_AES_GCM, nonce, tag_bits=128),
                output_overhead=16,  # GCM appends a 128-bit (16-byte) authentication tag
            )

            aesgcm = AESGCM(key_bytes)
            crypto_ct = aesgcm.encrypt(nonce, plaintext, None)

            assert p11_ct == crypto_ct
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)

    def test_gcm_decrypt_crossverify(self, p11_raw_session: Any) -> None:
        """Encrypt with cryptography, decrypt with PKCS#11."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")
        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes(rs, key_bytes),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
        )
        nonce = bytes(12)
        plaintext = b"decrypt cross-verify"
        aad = b"aad data"

        aesgcm = AESGCM(key_bytes)
        crypto_ct = aesgcm.encrypt(nonce, plaintext, aad)

        try:
            p11_pt = decrypt_single(
                rs.raw,
                rs.sh,
                p11_key,
                CKM_AES_GCM,
                crypto_ct,
                mech_param=mech_gcm(CKM_AES_GCM, nonce, aad=aad, tag_bits=128),
            )

            assert p11_pt == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)

    def test_gcm_tampered_tag_rejected(self, p11_raw_session: Any) -> None:
        """Tampered GCM ciphertext must be rejected by PKCS#11."""
        rs = p11_raw_session
        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes(rs, key_bytes),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
        )
        nonce = bytes(12)
        plaintext = b"tamper detection"
        aad = b"auth data"

        aesgcm = AESGCM(key_bytes)
        crypto_ct = aesgcm.encrypt(nonce, plaintext, aad)

        # Tamper with the tag (last 16 bytes)
        tampered = bytearray(crypto_ct)
        tampered[-1] ^= 0xFF

        try:
            refused: AssertionError | None = None
            try:
                decrypt_single(
                    rs.raw,
                    rs.sh,
                    p11_key,
                    CKM_AES_GCM,
                    bytes(tampered),
                    mech_param=mech_gcm(CKM_AES_GCM, nonce, aad=aad, tag_bits=128),
                )
            except AssertionError as exc:
                refused = exc
            note_unverified_plaintext(
                refused, plaintext, mechanism="CKM_AES_GCM", function="C_Decrypt"
            )
            reject_or_classify(
                refused,
                AEAD_CHANGED_DATA_RVS,
                label="AES-GCM decryption of a message with a changed tag",
                kind="crypto",
                operation="C_Decrypt",
                mechanism="CKM_AES_GCM",
            )
            _require_valid_gcm(rs, p11_key, crypto_ct, nonce, aad)
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)

    def test_gcm_wrong_aad_rejected(self, p11_raw_session: Any) -> None:
        """Wrong AAD must cause decryption failure."""
        rs = p11_raw_session
        key_bytes = bytes(range(32))
        p11_key, key_bytes = secret_key_with_known_value(
            rs,
            lambda: _import_aes(rs, key_bytes),
            key_type=CKK_AES,
            value=key_bytes,
            attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
        )
        nonce = bytes(12)
        plaintext = b"aad integrity"

        aesgcm = AESGCM(key_bytes)
        crypto_ct = aesgcm.encrypt(nonce, plaintext, b"correct aad")

        try:
            refused: AssertionError | None = None
            try:
                decrypt_single(
                    rs.raw,
                    rs.sh,
                    p11_key,
                    CKM_AES_GCM,
                    crypto_ct,
                    mech_param=mech_gcm(CKM_AES_GCM, nonce, aad=b"wrong aad", tag_bits=128),
                )
            except AssertionError as exc:
                refused = exc
            note_unverified_plaintext(
                refused, plaintext, mechanism="CKM_AES_GCM", function="C_Decrypt"
            )
            reject_or_classify(
                refused,
                AEAD_CHANGED_DATA_RVS,
                label="AES-GCM decryption of a message with a changed AAD",
                kind="crypto",
                operation="C_Decrypt",
                mechanism="CKM_AES_GCM",
            )
            _require_valid_gcm(rs, p11_key, crypto_ct, nonce, b"correct aad")
        finally:
            destroy_quietly(rs.raw, rs.sh, p11_key)


class TestAESGCMProperties:
    """Test AES-GCM AEAD properties."""

    def test_gcm_different_nonces_different_ct(self, p11_raw_session: Any) -> None:
        """Same key+plaintext with different nonces must produce different ciphertext."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256)
        plaintext = b"nonce uniqueness"

        # S5: fixed distinct values (deterministic attribution;
        # a ciphertext match then proves IV-insensitivity, never a provider-RNG collision).
        nonce1 = b"\x00" * 12
        nonce2 = b"\x01" * 12

        try:
            ct1 = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_GCM,
                plaintext,
                mech_param=mech_gcm(CKM_AES_GCM, nonce1, tag_bits=128),
                output_overhead=16,  # GCM appends a 128-bit (16-byte) authentication tag
            )
            ct2 = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_GCM,
                plaintext,
                mech_param=mech_gcm(CKM_AES_GCM, nonce2, tag_bits=128),
                output_overhead=16,
            )

            assert ct1 != ct2
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_gcm_roundtrip(self, p11_raw_session: Any) -> None:
        """GCM encrypt then decrypt must return original plaintext."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256)
        nonce, _ = input_random_bytes(rs.raw, rs.sh, 12, context=rs)
        plaintext = b"GCM roundtrip test data"
        aad = b"authenticated but not encrypted"

        try:
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_GCM,
                plaintext,
                mech_param=mech_gcm(CKM_AES_GCM, nonce, aad=aad, tag_bits=128),
                output_overhead=16,  # GCM appends a 128-bit (16-byte) authentication tag
            )

            pt = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_GCM,
                ct,
                mech_param=mech_gcm(CKM_AES_GCM, nonce, aad=aad, tag_bits=128),
            )

            assert pt == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.vendor
class TestAESGCMProviderGeneratedIV:
    """Provider-generated IV workflows exposed by HSM/vendor behavior."""

    def test_gcm_generated_iv_strict_writeback_two_call(self, p11_raw_session: Any) -> None:
        """CKM_AES_GCM strict generated-IV convention writes IV back to pIv.

        This covers the provider-generated-IV class of workflows where the caller
        supplies a writable pIv buffer but requests provider IV generation via
        ulIvLen=0 and ulIvBits=96. Unsupported modules may reject the parameter;
        accepting it but not writing an IV back is a behavioral finding.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")
        note(
            "CKM_AES_GCM provider-generated IV via ulIvLen=0/ulIvBits=N",
            ComplianceLevel.VENDOR,
            reference="provider-generated-IV writeback behavior",
        )

        key_bytes = bytes(range(32))
        plaintext = b"classic GCM generated IV strict"
        aad = b"generated-iv-aad"
        key = _import_aes_or_generate(rs, key_bytes)
        try:
            mech = mech_gcm_generated_iv(
                CKM_AES_GCM,
                iv_len=12,
                aad=aad,
                tag_bits=128,
                convention="strict",
            )
            ciphertext = _encrypt_gcm_generated_iv(
                rs,
                key,
                mech,
                plaintext,
                convention="strict",
            )
            iv = mech.buffer_bytes("iv")
            if not any(iv):
                pytest.skip(
                    "module accepted strict generated-IV-shaped parameters, but no "
                    "provider-generated IV writeback was observed"
                )

            decrypted = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_GCM,
                ciphertext,
                mech_param=mech_gcm(CKM_AES_GCM, iv, aad=aad, tag_bits=128),
                retry_on_buffer_too_small=True,
            )
            assert decrypted == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_gcm_generated_iv_zeroed_piv_writeback_two_call(self, p11_raw_session: Any) -> None:
        """Zeroed-pIv CKM_AES_GCM generated IV writes IV back to pIv.

        Such callers use a zeroized pIv with ulIvLen=12 and ulIvBits=0.
        Standard software modules may reasonably treat that as a caller-supplied
        all-zero IV; those are skipped because no generated-IV writeback occurred.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")
        note(
            "CKM_AES_GCM provider-generated IV via zeroized pIv convention",
            ComplianceLevel.VENDOR,
            reference="CK_GCM_PARAMS pIV writeback convention",
        )

        key_bytes = bytes(range(32))
        plaintext = b"classic GCM generated IV zeroed"
        aad = b"generated-iv-aad"
        key = _import_aes_or_generate(rs, key_bytes)
        try:
            mech = mech_gcm_generated_iv(
                CKM_AES_GCM,
                iv_len=12,
                aad=aad,
                tag_bits=128,
                convention="zeroed",
            )
            ciphertext = _encrypt_gcm_generated_iv(
                rs,
                key,
                mech,
                plaintext,
                convention="zeroed",
            )
            iv = mech.buffer_bytes("iv")
            if not any(iv):
                pytest.skip(
                    "module treated zeroed-pIv parameters as caller-supplied zero IV; "
                    "no provider-generated IV writeback observed"
                )

            decrypted = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_GCM,
                ciphertext,
                mech_param=mech_gcm(CKM_AES_GCM, iv, aad=aad, tag_bits=128),
                retry_on_buffer_too_small=True,
            )
            assert decrypted == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.parametrize(
    ("name", "length"),
    [
        # CCM has a two-byte form for the length, and a six-byte form from 0xFF00 on.
        pytest.param("AES_CCM", 0xFEFF, id="ccm-0xfeff"),
        pytest.param("AES_CCM", 0xFF00, id="ccm-0xff00"),
        pytest.param("AES_GCM", 0xFF00, id="gcm-0xff00"),
    ],
)
def test_long_associated_data(p11_raw_session: Any, name: str, length: int) -> None:
    """Associated data around the length where the encoding of CCM changes."""
    rs = p11_raw_session
    skip_unless_mechanism_flag(rs, name, CKF_ENCRYPT)
    value = bytes(range(32))
    key, value = secret_key_with_known_value(
        rs,
        lambda: _import_aes(rs, value),
        key_type=CKK_AES,
        value=value,
        attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
    )
    nonce, text = bytes(range(12)), b"long associated data"
    aad = bytes(range(256)) * (length // 256) + bytes(length % 256)
    try:
        if name == "AES_CCM":
            mechanism = CKM_AES_CCM
            param = mech_ccm(mechanism, nonce, data_len=len(text), aad=aad, mac_len=16)
            expected = AESCCM(value).encrypt(nonce, text, aad)
        else:
            mechanism = CKM_AES_GCM
            param = mech_gcm(mechanism, nonce, aad=aad, tag_bits=128)
            expected = AESGCM(value).encrypt(nonce, text, aad)
        try:
            sealed = encrypt_single(
                rs.raw, rs.sh, key, mechanism, text, mech_param=param, output_overhead=16
            )
        except CkrAssertionError as exc:
            judge_valid_request(exc.rv, f"{name} with {length} bytes of AAD", "C_Encrypt")
            raise
        assert_correct(
            actual=sealed,
            expected=expected,
            label=f"{name} with {length} bytes of associated data",
            operation="C_Encrypt",
            mechanism=f"CKM_{name}",
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


_CCM_NONCE, _CCM_AAD = bytes(range(12)), b"associated data"
_CCM_TEXT = bytes(range(32))


def _ccm(rs: Any, key: int, data: bytes, told: int, *, encrypt: bool, parts: bool) -> bytes:
    """Encrypt or decrypt ``data`` as a CCM message whose ulDataLen is ``told``."""
    param = mech_ccm(CKM_AES_CCM, _CCM_NONCE, data_len=told, aad=_CCM_AAD, mac_len=16)
    given = (rs.raw, rs.sh, key, CKM_AES_CCM)
    if parts:
        run = encrypt_multipart if encrypt else decrypt_multipart
        return run(*given, [data[:16], data[16:]], mech_param=param)
    if encrypt:
        return encrypt_single(*given, data, mech_param=param, output_overhead=16)
    return decrypt_single(*given, data, mech_param=param)


def _judge_ccm_length(
    answer: bytes | CkrAssertionError, right: bytes, what: str, function: str
) -> Classification | None:
    """Record what is wrong with the answer to data that is not as long as ulDataLen says."""
    label = f"CKM_AES_CCM: {function} with {what}"
    if isinstance(answer, CkrAssertionError):
        return negative_rv_record(
            answer.rv,
            (
                CKR_DATA_LEN_RANGE,
                CKR_DATA_INVALID,
                CKR_ARGUMENTS_BAD,
                CKR_MECHANISM_PARAM_INVALID,
                *(AEAD_CHANGED_DATA_RVS if "Decrypt" in function else ()),
            ),
            label=label,
            kind="crypto",
            operation=answer.operation or function,
            mechanism="CKM_AES_CCM",
        )
    ignored = answer == right
    return record_as(
        "honest_deviation" if ignored else "wrong_result",
        kind="crypto",
        label=label,
        operation=function,
        mechanism="CKM_AES_CCM",
        expected=CKR_DATA_LEN_RANGE,
        actual=CKR_OK,
        spec_ref="PKCS#11 v3.2 section 6.13.4",
        summary=f"{label} answered CKR_OK"
        + (
            ". The result is right for the data, so the module ignores ulDataLen"
            if ignored
            else f", with {len(answer)} bytes that are not the result for the data"
        ),
    )


@pytest.mark.parametrize("parts", [False, True], ids=["whole", "in-parts"])
@pytest.mark.parametrize("encrypt", [True, False], ids=["encrypt", "decrypt"])
def test_ccm_data_of_another_length(p11_raw_session: Any, encrypt: bool, parts: bool) -> None:
    """CCM gets the length of the data before the data: "The total length of data processed must
    be ulDataLen", and with the MAC for a decryption. One byte more or less is refused.
    """
    rs = p11_raw_session
    skip_unless_mechanism_flag(rs, "AES_CCM", CKF_ENCRYPT if encrypt else CKF_DECRYPT)
    key, value = secret_key_with_known_value(
        rs,
        lambda: _import_aes(rs, bytes(range(32))),
        key_type=CKK_AES,
        value=bytes(range(32)),
        attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
    )
    function = ("C_Encrypt" if encrypt else "C_Decrypt") + ("Final" if parts else "")
    sealed = AESCCM(value).encrypt(_CCM_NONCE, _CCM_TEXT, _CCM_AAD)
    data, right = (_CCM_TEXT, sealed) if encrypt else (sealed, _CCM_TEXT)
    size = len(_CCM_TEXT)
    records = []
    try:
        try:
            output = _ccm(rs, key, data, size, encrypt=encrypt, parts=parts)
        except CkrAssertionError as exc:
            if parts and exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                pytest.skip("the module does not take the data of CKM_AES_CCM in parts")
            judge_valid_request(exc.rv, f"CKM_AES_CCM with {size} bytes", exc.operation or function)
            raise
        assert_correct(
            actual=output,
            expected=right,
            label=f"CKM_AES_CCM: {function} with data of the right length",
            operation=function,
            mechanism="CKM_AES_CCM",
        )
        for told, what in ((size + 1, "one byte less"), (size - 1, "one byte more")):
            answer: bytes | CkrAssertionError
            try:
                answer = _ccm(rs, key, data, told, encrypt=encrypt, parts=parts)
            except CkrAssertionError as exc:
                answer = exc
            records.append(_judge_ccm_length(answer, right, f"{what} than ulDataLen", function))
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    raise_strongest([record for record in records if record is not None])
