"""CKR compliance tests for C_EncryptInit and C_Encrypt.

Each test triggers a specific error condition and validates the CKR code
against the OASIS PKCS#11 spec. In compat mode (default), acceptable
alternatives are logged as compliance notes. In strict mode (--ckr-strict),
only the spec-mandated CKR is accepted.

Source: PKCS#11 v3.2 (C_EncryptInit, C_Encrypt).
"""

from __future__ import annotations

import ctypes
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.raw.pack import mech_bytes, mech_ctr, mech_simple
from pkcs11_check.raw.recipes import (
    destroy_quietly,
)
from pkcs11_check.raw.rv import ckr_name, expect_rv, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_ENCRYPT,
    CKA_SIGN,
    CKF_ENCRYPT,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_CTR,
    CKM_AES_ECB,
    CKM_RSA_PKCS,
    CKM_SHA256,
    CKR_OK,
)
from pkcs11_check.testcases._asked_attributes import fail_if_made_differently
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases._well_formed import judge_valid_start, remembered_request
from pkcs11_check.testcases.ckr._ckr_spec import CKR_ENCRYPT, assert_ckr
from pkcs11_check.testcases.conftest import (
    CIPHER_INIT_RUNTIME_REJECT_RVS,
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.access


def _xfail_on_valid_input_reject(
    rv: int, *, label: str, operation: str, mechanism: str, input_desc: str
) -> None:
    """Classify a clean refusal of well-defined valid input as xfail.

    Mirrors testcases/test_errors.py::_xfail_on_empty_input_reject (H-2):
    empty ECB plaintext and non-aligned CBC_PAD input are valid, so CKR_OK
    with the correct output length is the only correct outcome. A clean
    refusal deviates (xfail) -- no reject code passes here. An undefined
    CK_RV is a return-value-contract violation (fail).
    """
    if not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
        classify(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation=operation,
            mechanism=mechanism,
            actual=rv,
            expected=("CKR_OK",),
            summary=f"{label}: rejected with undefined CK_RV {ckr_name(rv)}, expected CKR_OK",
        )
        return  # classify() raises; defensive
    classify(
        "nonspec_reject",
        label=label,
        operation=operation,
        mechanism=mechanism,
        actual=rv,
        expected=("CKR_OK",),
        summary=f"{label}: rejected well-defined {input_desc} with {ckr_name(rv)}, expected CKR_OK",
    )


class TestEncryptInitErrors:
    """Per-parameter error conditions for C_EncryptInit (Sec.5.8.1)."""

    def test_mechanism_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Using digest mechanism for encrypt -> CKR_MECHANISM_INVALID."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR encrypt-init setup")
        try:
            mech = mech_simple(CKM_SHA256)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_EncryptInit:digest-mechanism",
                    operation="C_EncryptInit",
                    actual=rv,
                    summary="Should have rejected SHA256 as encryption mechanism",
                )
            assert_ckr(CKR_ENCRYPT["init_mechanism_invalid"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_key_function_not_permitted(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Key with CKA_ENCRYPT=False -> CKR_KEY_FUNCTION_NOT_PERMITTED."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key = gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_ENCRYPT: False, CKA_SIGN: True},
            purpose="CKR encrypt key-usage setup",
        )
        try:
            exp = CKR_ENCRYPT["init_key_function_not_permitted"]
            mech = cipher.packed()
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                if not exp.allow_success:
                    fail_if_made_differently(rs, key, CKA_ENCRYPT, False, "C_GenerateKey")
                    classify(
                        "accepted_invalid",
                        kind="policy",
                        label="C_EncryptInit:CKA_ENCRYPT-false",
                        operation="C_EncryptInit",
                        actual=rv,
                        summary="Should have rejected key without CKA_ENCRYPT",
                    )
            else:
                assert_ckr(exp, rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_key_type_inconsistent(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """RSA public key with AES mechanism -> CKR_KEY_TYPE_INCONSISTENT."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        pub, _priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.DECRYPT)
        try:
            mech = cipher.packed()
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), pub)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_EncryptInit:key-type-inconsistent",
                    operation="C_EncryptInit",
                    actual=rv,
                    summary="Should have rejected RSA key with AES mechanism",
                )
            assert_ckr(CKR_ENCRYPT["init_key_type_inconsistent"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, _priv)

    def test_mechanism_param_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """AES-CBC with wrong-length IV -> CKR_MECHANISM_PARAM_INVALID."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC"):
            pytest.skip("AES_CBC not supported")
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR AES-CBC parameter setup")
        try:
            # AES-CBC needs 16-byte IV, provide 8 bytes
            mech = mech_bytes(CKM_AES_CBC, b"\x00" * 8)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_EncryptInit:AES-CBC-IV-length",
                    operation="C_EncryptInit",
                    mechanism="CKM_AES_CBC",
                    actual=rv,
                    summary="Should have rejected 8-byte IV for AES-CBC",
                )
            assert_ckr(CKR_ENCRYPT["init_mechanism_param_invalid"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestEncryptDataErrors:
    """Data-level error conditions for C_Encrypt (Sec.5.8.2)."""

    @pytest.mark.parametrize("size", [1, 7, 15, 17, 31, 33])
    def test_ecb_non_aligned(self, p11_raw_session: Any, ckr_strict: bool, size: int) -> None:
        """AES-ECB with non-block-aligned data -> CKR_DATA_LEN_RANGE."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_AES_ECB, int(CKF_ENCRYPT))
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR AES-ECB data-length setup")
        try:
            mech = mech_simple(CKM_AES_ECB)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            judge_valid_start(rs, rv, "C_EncryptInit", CKM_AES_ECB)
            data = (ctypes.c_ubyte * size)(*([0xAA] * size))
            out_len = CK_ULONG(size + 16)
            out_buf = (ctypes.c_ubyte * (size + 16))()
            rv = rs.raw.C_Encrypt(rs.sh, data, size, out_buf, byref(out_len))
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="crypto",
                    label="C_Encrypt:AES-ECB-unaligned-data",
                    operation="C_Encrypt",
                    mechanism="CKM_AES_ECB",
                    actual=rv,
                    summary=f"Should have rejected {size}-byte ECB data",
                )
            assert_ckr(CKR_ENCRYPT["data_len_range"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_ctr_counter_overflow(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """AES-CTR whose counter would wrap -> CKR_DATA_LEN_RANGE."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CTR"):
            pytest.skip("AES_CTR not supported")
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR AES-CTR overflow setup")
        try:
            # Counter at max with two blocks of data: every increment
            # convention wraps, so refusal is unambiguous.
            mech = mech_ctr(CKM_AES_CTR, 128, cb=b"\xff" * 16)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            # R2-4: a broken advertised AES-CTR must not vanish as a skip.
            # The Init-staging set xfails known-clean setup refusals with
            # the RV recorded (the or_xfail shape); anything else -- notably
            # a length verdict with no data staged yet -- propagates as a
            # loud failure, forcing length adjudication to the oracle below.
            try:
                with remembered_request(rs.sh, "C_EncryptInit", "AES-CTR", "largest counter"):
                    expect_rv(rv, CKR_OK)
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    CIPHER_INIT_RUNTIME_REJECT_RVS,
                    "AES_CTR advertised but max-counter C_EncryptInit refused",
                )
            data = (ctypes.c_ubyte * 32)(*([0xAA] * 32))
            out_len = CK_ULONG(48)
            out_buf = (ctypes.c_ubyte * 48)()
            rv = rs.raw.C_Encrypt(rs.sh, data, 32, out_buf, byref(out_len))
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="crypto",
                    label="C_Encrypt:AES-CTR-counter-overflow",
                    operation="C_Encrypt",
                    mechanism="CKM_AES_CTR",
                    actual=rv,
                    summary="Should have refused data past counter max",
                )
            assert_ckr(CKR_ENCRYPT["ctr_counter_overflow"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_empty_data(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """A block mode of AES with empty data must return empty ciphertext (positive test).

        H-2: 0 bytes are block-aligned, so empty plaintext is valid input and
        CKR_OK with 0-byte output is the only correct outcome. A clean
        refusal is a deviation (xfail); nonzero output is wrong output (fail).
        """
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR AES-ECB empty-data setup")
        try:
            mech = cipher.packed()
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            judge_valid_start(rs, rv, "C_EncryptInit", cipher.mechanism)
            out_len = CK_ULONG(16)
            out_buf = (ctypes.c_ubyte * 16)()
            rv = rs.raw.C_Encrypt(rs.sh, None, 0, out_buf, byref(out_len))
            if rv == CKR_OK:
                if out_len.value != 0:
                    classify(
                        "wrong_result",
                        kind="crypto",
                        label=f"C_Encrypt of empty data under {cipher.name.replace('_', '-')}",
                        operation="C_Encrypt",
                        mechanism=cipher.name,
                        actual=f"{out_len.value} bytes",
                        summary=f"{cipher.name[4:]} encryption of empty input must yield empty "
                        f"ciphertext, got {out_len.value} bytes",
                    )
            else:
                _xfail_on_valid_input_reject(
                    rv,
                    label=f"C_Encrypt of empty data under {cipher.name.replace('_', '-')}",
                    operation="C_Encrypt",
                    mechanism=cipher.name,
                    input_desc="empty input",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_rsa_pkcs_too_long(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """RSA-PKCS data > k-11 bytes -> CKR_DATA_LEN_RANGE."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, "RSA_PKCS", CKF_ENCRYPT)
        pub, _priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.DECRYPT)
        try:
            mech = mech_simple(CKM_RSA_PKCS)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), pub)
            if rv != CKR_OK:
                _xfail_on_valid_input_reject(
                    rv,
                    label="C_EncryptInit:RSA-PKCS",
                    operation="C_EncryptInit",
                    mechanism="CKM_RSA_PKCS",
                    input_desc="an RSA public key",
                )
            # PKCS#1 v1.5 needs 11 bytes, so this is one byte too many.
            too_long = rsa_len(pub) - 10
            data = (ctypes.c_ubyte * too_long)(*([0x42] * too_long))
            out_len = CK_ULONG(rsa_len(pub))
            out_buf = (ctypes.c_ubyte * rsa_len(pub))()
            rv = rs.raw.C_Encrypt(rs.sh, data, too_long, out_buf, byref(out_len))
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="crypto",
                    label="C_Encrypt:RSA-PKCS-data-too-long",
                    operation="C_Encrypt",
                    mechanism="CKM_RSA_PKCS",
                    actual=rv,
                    summary=f"Should have rejected {too_long} bytes for RSA PKCS #1 v1.5",
                )
            assert_ckr(CKR_ENCRYPT["data_too_long_rsa"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, _priv)

    def test_cbc_pad_non_aligned(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """AES-CBC-PAD with 15 bytes must yield one 16-byte block (positive test).

        H-2: padding handles non-aligned input by design, so 15 bytes are
        valid input and CKR_OK with 16-byte output is the only correct
        outcome. A clean refusal is a deviation (xfail); any other length
        is wrong output (fail).
        """
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_AES_CBC_PAD, int(CKF_ENCRYPT))
        key = gen_aes_key_or_xfail(rs, 256, purpose="CKR AES-CBC-PAD setup")
        try:
            mech = mech_bytes(CKM_AES_CBC_PAD, b"\x00" * 16)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            judge_valid_start(rs, rv, "C_EncryptInit", CKM_AES_CBC_PAD)
            data = (ctypes.c_ubyte * 15)(*([0xAA] * 15))
            out_len = CK_ULONG(32)
            out_buf = (ctypes.c_ubyte * 32)()
            rv = rs.raw.C_Encrypt(rs.sh, data, 15, out_buf, byref(out_len))
            if rv == CKR_OK:
                if out_len.value != 16:
                    classify(
                        "wrong_result",
                        kind="crypto",
                        label="C_Encrypt of 15-byte data under AES-CBC-PAD",
                        operation="C_Encrypt",
                        mechanism="AES_CBC_PAD",
                        actual=f"{out_len.value} bytes",
                        summary="CBC_PAD encryption of 15-byte input must yield one "
                        f"16-byte block, got {out_len.value} bytes",
                    )
            else:
                _xfail_on_valid_input_reject(
                    rv,
                    label="C_Encrypt of 15-byte data under AES-CBC-PAD",
                    operation="C_Encrypt",
                    mechanism="AES_CBC_PAD",
                    input_desc="15-byte input",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_key_size_range(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Wrong-type key with AES mechanism -> CKR_KEY_SIZE_RANGE or KEY_TYPE_INCONSISTENT.

        Generate a DES3 key (wrong type for AES) and try AES encrypt.
        Modules may reject via key type or key size - both are spec-compliant.
        """
        from pkcs11_check.raw.types_std import (
            CKM_DES3_KEY_GEN,
            CKR_KEY_SIZE_RANGE,
            CKR_KEY_TYPE_INCONSISTENT,
        )

        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        if not rs.has_mechanism("DES3_ECB"):
            pytest.skip("DES3 not supported - can't create wrong-type key")
        skip_unless_mechanism(rs, "DES3_KEY_GEN")
        # Generate DES3 key
        from pkcs11_check.raw.pack import template as tmpl_fn
        from pkcs11_check.raw.types_std import CK_OBJECT_HANDLE

        mech = mech_simple(CKM_DES3_KEY_GEN)
        t = tmpl_fn()  # empty template, module uses defaults
        des_key = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(rs.sh, mech.byref(), t.ptr, t.count, byref(des_key))
        judge_valid_start(rs, rv, "C_GenerateKey", CKM_DES3_KEY_GEN, templates=({},))
        try:
            mech_aes = cipher.packed()
            rv = rs.raw.C_EncryptInit(rs.sh, mech_aes.byref(), des_key.value)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_EncryptInit:DES3-key-AES-mechanism",
                    operation="C_EncryptInit",
                    mechanism=f"CKM_{cipher.name}",
                    actual=rv,
                    summary="Should have rejected DES3 key with AES mechanism",
                )
            if rv in (CKR_KEY_TYPE_INCONSISTENT, CKR_KEY_SIZE_RANGE):
                pass  # Both are correct per spec
            else:
                assert_ckr(CKR_ENCRYPT["init_key_size_range"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, des_key.value)
