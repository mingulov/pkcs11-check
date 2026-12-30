"""CKR compliance tests for C_SignInit and C_Sign.

Source: PKCS#11 v3.2 (C_SignInit, C_Sign).
"""

from __future__ import annotations

import ctypes
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.raw.pack import mech_bytes, mech_simple
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKF_SIGN,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA256_RSA_PKCS_PSS,
    CKR_OK,
)
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.ckr._ckr_spec import CKR_SIGN, assert_ckr
from pkcs11_check.testcases.conftest import (
    classify_lifecycle_effect,
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
    skip_unless_mechanism_flag,
)

pytestmark = [pytest.mark.access, pytest.mark.key_is_a_means]


class TestSignInitErrors:
    """Per-parameter error conditions for C_SignInit (Sec.5.10.1)."""

    def test_mechanism_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Using the mechanism that made the key for sign -> CKR_MECHANISM_INVALID.

        It fits the key, so a module that looks at the key type first has nothing to refuse.
        """
        rs = p11_raw_session
        _pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            mech = mech_simple(CKM_RSA_PKCS_KEY_PAIR_GEN)
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), priv)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_SignInit:key-generation-mechanism",
                    operation="C_SignInit",
                    actual=rv,
                    summary="Should have rejected RSA_PKCS_KEY_PAIR_GEN as signing mechanism",
                )
            assert_ckr(CKR_SIGN["init_mechanism_invalid"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, _pub)

    def test_key_type_inconsistent(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """AES key with RSA signing mechanism -> CKR_KEY_TYPE_INCONSISTENT."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256)
        try:
            mech = mech_simple(CKM_SHA256_RSA_PKCS)
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), key)
            # crypto-correctness: accepting an AES key under an RSA signing
            # mechanism (CKR_OK) is key-type confusion -> fail; an expected reject
            # -> pass; another clean reject -> xfail (3-way assert_ckr).
            given = "an AES key with CKM_SHA256_RSA_PKCS"
            assert_ckr(CKR_SIGN["init_key_type_inconsistent"], rv, ckr_strict, given=given)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_mechanism_param_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """RSA-PSS with invalid salt length param -> CKR_MECHANISM_PARAM_INVALID."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_RSA_PKCS_PSS"):
            pytest.skip("RSA-PSS not supported")
        _pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            # RSA-PSS needs CK_RSA_PKCS_PSS_PARAMS - provide 3 garbage bytes
            mech = mech_bytes(CKM_SHA256_RSA_PKCS_PSS, b"\x00" * 3)
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), priv)
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="policy",
                    label="C_SignInit:PSS-params",
                    operation="C_SignInit",
                    mechanism="CKM_SHA256_RSA_PKCS_PSS",
                    actual=rv,
                    summary="Should have rejected garbage PSS params",
                )
            assert_ckr(CKR_SIGN["init_mechanism_param_invalid"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, _pub)

    def test_key_handle_invalid(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """Sign with destroyed key handle -> CKR_KEY_HANDLE_INVALID."""
        rs = p11_raw_session
        _pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        destroy_quietly(rs.raw, rs.sh, _pub)
        destroy_rv = rs.raw.C_DestroyObject(rs.sh, priv)
        mech = mech_simple(CKM_SHA256_RSA_PKCS)
        rv = rs.raw.C_SignInit(rs.sh, mech.byref(), priv)
        if rv == CKR_OK:
            # lifecycle use-after-destroy: destroy claimed CKR_OK yet C_SignInit on
            # the same handle still succeeded -> contradiction.
            classify_lifecycle_effect(
                claimed_success=destroy_rv == CKR_OK,
                effect_observed=True,
                label="C_SignInit on a destroyed key handle (use-after-destroy)",
            )
        else:
            assert_ckr(CKR_SIGN["init_key_handle_invalid"], rv, ckr_strict)


class TestSignDataErrors:
    """Data-level error conditions for C_Sign (Sec.5.10.2)."""

    def test_rsa_pkcs_data_too_long(self, p11_raw_session: Any, ckr_strict: bool) -> None:
        """RSA-PKCS sign with data > max allowed -> CKR_DATA_LEN_RANGE.

        RSA-PKCS v1.5 signing: max data = k - 11 bytes = 245 for RSA-2048.
        """
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_RSA_PKCS, int(CKF_SIGN))
        _pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            mech = mech_simple(CKM_RSA_PKCS)
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), priv)
            judge_valid_start(rs, rv, "C_SignInit", CKM_RSA_PKCS)
            too_long = rsa_len(priv) - 10
            data = (ctypes.c_ubyte * too_long)(*([0x42] * too_long))
            sig_len = CK_ULONG(rsa_len(priv))
            sig_buf = (ctypes.c_ubyte * rsa_len(priv))()
            rv = rs.raw.C_Sign(rs.sh, data, too_long, sig_buf, byref(sig_len))
            if rv == CKR_OK:
                classify(
                    "accepted_invalid",
                    kind="crypto",
                    label="C_Sign:RSA-PKCS-data-too-long",
                    operation="C_Sign",
                    mechanism="CKM_RSA_PKCS",
                    actual=rv,
                    summary=f"Should have rejected {too_long}-byte data for raw RSA-PKCS sign",
                )
            assert_ckr(CKR_SIGN["data_len_range"], rv, ckr_strict)
        finally:
            destroy_quietly(rs.raw, rs.sh, priv)
            destroy_quietly(rs.raw, rs.sh, _pub)
