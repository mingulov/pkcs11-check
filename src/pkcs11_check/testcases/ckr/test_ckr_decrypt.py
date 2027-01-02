"""CKR compliance tests for C_DecryptInit and C_Decrypt.

Each test triggers a specific error condition and validates the CKR code
against the OASIS PKCS#11 spec.

Source: PKCS#11 v3.2 (C_DecryptInit, C_Decrypt).
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import classify, xfail_as
from pkcs11_check.raw.pack import mech_bytes, mech_simple
from pkcs11_check.raw.recipes import (
    cut_short,
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKF_DECRYPT,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_ECB,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA256,
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._asked_attributes import fail_if_made_differently
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._genuine_data import record_replaced
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._oaep import Oaep, with_usable_oaep
from pkcs11_check.testcases._rsa_range import above_every_modulus
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases._well_formed import fail_if_start_contradicts, judge_valid_start
from pkcs11_check.testcases.ckr._ckr_spec import CKR_DECRYPT, assert_ckr
from pkcs11_check.testcases.conftest import (
    classify_lifecycle_effect,
    classify_refusal,
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
    skip_if_start_not_offered,
    skip_if_start_refused,
    skip_unless_mechanism_flag,
)

pytestmark = [pytest.mark.access, pytest.mark.key_is_a_means]

_RSA_OAEP_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)


class TestDecryptInitErrors:
    """Per-parameter error conditions for C_DecryptInit (Sec.5.9.1)."""

    def test_mechanism_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Using digest mechanism for decrypt -> CKR_MECHANISM_INVALID."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR decrypt-init setup")
        try:
            mech = mech_simple(CKM_SHA256)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_DecryptInit:digest-mechanism",
                    operation="C_DecryptInit",
                    actual=rv,
                    summary="Should have rejected SHA256 as decryption mechanism",
                )
            assert_ckr(CKR_DECRYPT["init_mechanism_invalid"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_key_type_inconsistent(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """AES key with RSA mechanism -> CKR_KEY_TYPE_INCONSISTENT."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR decrypt key-type setup")
        try:
            mech = mech_simple(CKM_RSA_PKCS)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_DecryptInit:key-type-inconsistent",
                    operation="C_DecryptInit",
                    actual=rv,
                    summary="Should have rejected AES key with RSA mechanism",
                )
            if rv == CKR_MECHANISM_INVALID:
                # Without CKF_DECRYPT, or the mechanism, this says nothing about the key.
                skip_if_start_refused(rs, rv, "C_DecryptInit", int(CKM_RSA_PKCS))
            assert_ckr(CKR_DECRYPT["init_key_type_inconsistent"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_mechanism_param_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """AES-CBC with wrong-length IV -> CKR_MECHANISM_PARAM_INVALID."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC"):
            pytest.skip("AES_CBC not supported")
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR AES-CBC decrypt-param setup")
        try:
            # AES-CBC needs 16-byte IV, provide 8 bytes
            mech = mech_bytes(CKM_AES_CBC, b"\x00" * 8)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_DecryptInit:AES-CBC-IV-length",
                    operation="C_DecryptInit",
                    mechanism="CKM_AES_CBC",
                    actual=rv,
                    summary="Should have rejected 8-byte IV for AES-CBC",
                )
            assert_ckr(CKR_DECRYPT["init_mechanism_param_invalid"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestDecryptDataErrors:
    """Data-level error conditions for C_Decrypt (Sec.5.9.2)."""

    @pytest.mark.parametrize("size", [1, 7, 15, 17, 31])
    def test_ecb_ciphertext_not_aligned(
        self, p11_raw_session: Any, ckr_strict: bool, size: int
    ) -> None:
        """AES-ECB with non-block-aligned ciphertext -> CKR_ENCRYPTED_DATA_LEN_RANGE."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_AES_ECB, int(CKF_DECRYPT))
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR AES-ECB decrypt-length setup")
        try:
            mech = mech_simple(CKM_AES_ECB)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            judge_valid_start(rs, rv, "C_DecryptInit", CKM_AES_ECB)
            data = (ctypes.c_ubyte * size)(*([0xBB] * size))
            out_len = CK_ULONG(size + 16)
            out_buf = (ctypes.c_ubyte * (size + 16))()
            rv = rs.raw.C_Decrypt(rs.sh, data, size, out_buf, byref(out_len))
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="crypto",
                    label="C_Decrypt:AES-ECB-unaligned-ciphertext",
                    operation="C_Decrypt",
                    mechanism="CKM_AES_ECB",
                    actual=rv,
                    summary=f"Should have rejected {size}-byte ECB ciphertext",
                )
            assert_ckr(CKR_DECRYPT["encrypted_data_len_range"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_ecb_garbage_ciphertext(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """AES-ECB decrypt of garbage (block-aligned) - may return data or error."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_AES_ECB, int(CKF_DECRYPT))
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR AES-ECB garbage setup")
        try:
            exp = CKR_DECRYPT["encrypted_data_invalid"]
            mech = mech_simple(CKM_AES_ECB)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            judge_valid_start(rs, rv, "C_DecryptInit", CKM_AES_ECB)
            data = (ctypes.c_ubyte * 16)(*([0xCC] * 16))
            out_len = CK_ULONG(16)
            out_buf = (ctypes.c_ubyte * 16)()
            rv = rs.raw.C_Decrypt(rs.sh, data, 16, out_buf, byref(out_len))
            if rv == CKR_OK:
                # ECB decrypts anything block-aligned - not an error
                assert out_len.value == 16
            else:
                assert_ckr(exp, rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_rsa_ciphertext_wrong_length(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """RSA-PKCS decrypt with wrong ciphertext length -> CKR_ENCRYPTED_DATA_LEN_RANGE."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_RSA_PKCS, int(CKF_DECRYPT))
        _pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.DECRYPT)
        try:
            exp = CKR_DECRYPT["rsa_ciphertext_wrong_length"]
            try:
                genuine = encrypt_single(rs.raw, rs.sh, _pub, CKM_RSA_PKCS, b"genuine")
            except CkrAssertionError as refused:  # C_Encrypt has its own tests
                record_replaced(rs, refused, "a genuine ciphertext to cut short", "zeros")
                genuine = b""
            if len(genuine) != rsa_len(priv):
                genuine = bytes(rsa_len(priv))
            mech = mech_simple(CKM_RSA_PKCS)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), priv)
            judge_valid_start(rs, rv, "C_DecryptInit", CKM_RSA_PKCS)
            # No modulus of the possible sizes has only 128 bytes
            short = cut_short(genuine, 128)
            out_len = CK_ULONG(rsa_len(priv))
            out_buf = (ctypes.c_ubyte * rsa_len(priv))()
            rv = rs.raw.C_Decrypt(rs.sh, to_ubyte_buf(short), len(short), out_buf, byref(out_len))
            # crypto-correctness: accepting a wrong-length RSA ciphertext
            # (CKR_OK) is a break for any provider -> fail; an expected reject ->
            # pass; another clean reject code -> xfail (3-way assert_ckr).
            assert_ckr(exp, rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, _pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_cbc_pad_bad_padding(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """A last byte of zero, which is no padding of PKCS #7 -> CKR_ENCRYPTED_DATA_INVALID.

        In CBC mode the IV changes the same bits of the first block. So the second block of a
        genuine ciphertext, 16 bytes of padding, gets any end with the right IV.
        """
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_AES_CBC_PAD, int(CKF_DECRYPT))
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR AES-CBC-PAD decrypt setup")
        try:
            iv, block, certain = bytes(16), b"\xdd" * 16, False
            try:
                mech = mech_bytes(CKM_AES_CBC_PAD, iv)
                sealed = encrypt_single(
                    rs.raw, rs.sh, key, CKM_AES_CBC_PAD, bytes(16), mech_param=mech
                )
            except CkrAssertionError as refused:  # C_Encrypt has its own tests
                record_replaced(
                    rs, refused, "a ciphertext with a padding of zero", "a random block"
                )
            else:
                if len(sealed) == 32:
                    iv = sealed[:15] + bytes([sealed[15] ^ 16])
                    block, certain = sealed[16:], True
            mech = mech_bytes(CKM_AES_CBC_PAD, iv)
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            judge_valid_start(rs, rv, "C_DecryptInit", CKM_AES_CBC_PAD)
            out_len = CK_ULONG(16)
            out_buf = (ctypes.c_ubyte * 16)()
            rv = rs.raw.C_Decrypt(rs.sh, to_ubyte_buf(block), 16, out_buf, byref(out_len))
            # One random block in 256 has a valid padding, so its acceptance shows nothing.
            if certain or rv != CKR_OK:
                assert_ckr(CKR_DECRYPT["encrypted_data_cbc_wrong_padding"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_cbc_pad_nothing(self, p11_raw_session: Any) -> None:
        """No ciphertext at all: PKCS padding always adds a byte, so there is at least one block."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_AES_CBC_PAD, int(CKF_DECRYPT))
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR AES-CBC-PAD decrypt setup")
        iv = mech_bytes(CKM_AES_CBC_PAD, bytes(range(16)))
        try:
            rv = rs.raw.C_DecryptInit(rs.sh, iv.byref(), key)
            judge_valid_start(rs, rv, "C_DecryptInit", CKM_AES_CBC_PAD)
            out_buf = (ctypes.c_ubyte * 16)()
            out_len = CK_ULONG(16)
            rv = rs.raw.C_Decrypt(rs.sh, to_ubyte_buf(b""), 0, out_buf, byref(out_len))
            classify_refusal(
                rv,
                (CKR_ENCRYPTED_DATA_LEN_RANGE, CKR_ENCRYPTED_DATA_INVALID),
                label="C_Decrypt(CKM_AES_CBC_PAD) of no ciphertext",
                kind="crypto",
                operation="C_Decrypt",
                mechanism="CKM_AES_CBC_PAD",
            )
            # The refusal counts only if the module decrypts the padding of an empty message.
            try:
                block = encrypt_single(rs.raw, rs.sh, key, CKM_AES_CBC_PAD, b"", mech_param=iv)
                decrypt_single(rs.raw, rs.sh, key, CKM_AES_CBC_PAD, block, mech_param=iv)
            except CkrAssertionError as exc:
                function = "C_EncryptInit" if "Encrypt" in str(exc.operation) else "C_DecryptInit"
                judge_valid_start(rs, exc.rv, function, CKM_AES_CBC_PAD)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_rsa_oaep_garbage(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """A number below the modulus that has no OAEP padding -> CKR_ENCRYPTED_DATA_INVALID."""
        self._judge_oaep_garbage(
            p11_raw_session, lambda size: b"\x00" + b"\xee" * (size - 1), "garbage", ckr_strict
        )

    def test_rsa_oaep_ciphertext_above_modulus(
        self, p11_raw_session: Any, ckr_strict: bool
    ) -> None:
        """A number that is no ciphertext of the key (RFC 8017, 5.1.2) must be refused."""
        self._judge_oaep_garbage(p11_raw_session, above_every_modulus, "above-modulus", ckr_strict)

    def _judge_oaep_garbage(
        self, rs: Any, garbage: Callable[[int], bytes], name: str, ckr_strict: bool
    ) -> None:
        if not rs.has_mechanism("RSA_PKCS_OAEP"):
            pytest.skip("RSA_PKCS_OAEP not supported")
        _pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.DECRYPT)
        try:

            def start(oaep: Oaep) -> None:
                rv = rs.raw.C_DecryptInit(rs.sh, oaep.packed.byref(), priv)
                if rv != CKR_OK:
                    label = "C_DecryptInit(CKM_RSA_PKCS_OAEP)"
                    fail_if_start_contradicts(rv, "C_DecryptInit", "CKM_RSA_PKCS_OAEP", label=label)
                expect_rv(rv, CKR_OK, operation="C_DecryptInit")

            rv = int(CKR_OK)
            try:
                with_usable_oaep(start, asked="decryption", confirm=False)
            except CkrAssertionError as exc:
                skip_if_start_not_offered(rs, exc, int(CKM_RSA_PKCS_OAEP))
                rv = exc.rv
            if rv != CKR_OK:
                # RSA_PKCS_OAEP is advertised but C_DecryptInit cleanly errored:
                # advertised positive op not operational -> xfail (whether or not
                # the code is in the known runtime-reject set).
                operational = rv in _RSA_OAEP_RUNTIME_REJECT_RVS
                detail = (
                    "SHA-1 OAEP params are not operational"
                    if operational
                    else "C_DecryptInit(RSA_OAEP) failed unexpectedly"
                )
                xfail_as(
                    "not_operational",
                    label="RSA_PKCS_OAEP:decrypt-init",
                    operation="C_DecryptInit",
                    mechanism="CKM_RSA_PKCS_OAEP",
                    actual=rv,
                    summary=f"RSA_PKCS_OAEP advertised but {detail}: {ckr_name(rv)}",
                )
            size = rsa_len(priv)
            data = (ctypes.c_ubyte * size)(*garbage(size))
            out_len = CK_ULONG(size)
            out_buf = (ctypes.c_ubyte * size)()
            rv = rs.raw.C_Decrypt(rs.sh, data, size, out_buf, byref(out_len))
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="crypto",
                    label=f"C_Decrypt:RSA-OAEP-{name}",
                    operation="C_Decrypt",
                    mechanism="CKM_RSA_PKCS_OAEP",
                    actual=rv,
                    summary=f"C_Decrypt accepted an RSA-OAEP ciphertext that is {name}",
                )
            assert_ckr(CKR_DECRYPT["rsa_oaep_garbage"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, _pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_key_handle_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Decrypt with destroyed key handle -> CKR_KEY_HANDLE_INVALID."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR destroyed-key setup")
        cipher.encrypt(rs, key, b"\x00" * 16)
        destroy_rv = rs.raw.C_DestroyObject(rs.sh, key)
        mech = cipher.packed()
        rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
        if rv == CKR_OK:
            # lifecycle use-after-destroy: the destroy claimed success yet
            # C_DecryptInit on the same handle still succeeded -> contradiction.
            classify_lifecycle_effect(
                claimed_success=destroy_rv == CKR_OK,
                effect_observed=True,
                label="C_DecryptInit on a destroyed key handle (use-after-destroy)",
            )
        else:
            assert_ckr(CKR_DECRYPT["init_key_handle_invalid"], rv, ckr_strict)

    def test_key_function_not_permitted(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Key with CKA_DECRYPT=False -> CKR_KEY_FUNCTION_NOT_PERMITTED."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key = gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_DECRYPT: False, CKA_ENCRYPT: True},
            purpose="CKR decrypt key-usage setup",
        )
        try:
            exp = CKR_DECRYPT["init_key_function_not_permitted"]
            mech = cipher.packed()
            rv = rs.raw.C_DecryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                if not exp.allow_success:
                    fail_if_made_differently(rs, key, CKA_DECRYPT, False, "C_GenerateKey")
                    classify(
                        "accepted_invalid",
                        kind="policy",
                        label="C_DecryptInit:CKA_DECRYPT-false",
                        operation="C_DecryptInit",
                        actual=rv,
                        summary="Should have rejected key without CKA_DECRYPT",
                    )
            else:
                assert_ckr(exp, rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
