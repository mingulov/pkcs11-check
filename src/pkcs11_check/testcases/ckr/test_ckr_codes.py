"""CKR return code coverage tests.

Verifies that common PKCS#11 error codes are properly reported.
Each test intentionally triggers a specific error condition and
verifies the module returns the expected CKR code (or a close one).
"""

from __future__ import annotations

import ctypes
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import destroy_object, destroy_quietly, read_attributes
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_LABEL,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKF_ENCRYPT,
    CKM_AES_ECB,
    CKM_SHA256,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._closed_value import read_closed
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_policy_enforcement,
    classify_refusal,
    gen_aes_key_or_xfail,
    skip_unless_mechanism_flag,
)

pytestmark = pytest.mark.security


class TestCKRMechanismErrors:
    """Test mechanism-related CKR codes."""

    def test_ckr_mechanism_invalid(self, p11_raw_session: Any) -> None:
        """Using a non-existent mechanism triggers CKR_MECHANISM_INVALID."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        key = gen_aes_key_or_xfail(rs, 256)
        try:
            # Use SHA256 (digest mech) for encrypt - should fail
            mech = mech_simple(CKM_SHA256)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            classify_refusal(
                rv,
                (CKR_MECHANISM_INVALID,),
                label="C_EncryptInit with a digest mechanism",
                operation="C_EncryptInit",
                mechanism="CKM_SHA256",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestCKRDataErrors:
    """Test data-related CKR codes."""

    def test_ckr_data_len_range_ecb(self, p11_raw_session: Any) -> None:
        """Non-block-aligned data in AES-ECB triggers CKR_DATA_LEN_RANGE."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_AES_ECB, int(CKF_ENCRYPT))
        key = gen_aes_key_or_xfail(rs, 256)
        try:
            mech = mech_simple(CKM_AES_ECB)
            rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
            judge_valid_start(rs, rv, "C_EncryptInit", CKM_AES_ECB)
            data = (ctypes.c_ubyte * 15)(*([0] * 15))
            out_len = CK_ULONG(32)
            out_buf = (ctypes.c_ubyte * 32)()
            rv = rs.raw.C_Encrypt(rs.sh, data, 15, out_buf, byref(out_len))
            classify_refusal(
                rv,
                (CKR_DATA_LEN_RANGE,),
                label="C_Encrypt of 15 bytes with AES-ECB",
                operation="C_Encrypt",
                mechanism="CKM_AES_ECB",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestCKRAttributeErrors:
    """Test attribute-related CKR codes."""

    def test_ckr_attribute_sensitive(self, p11_raw_session: Any) -> None:
        """Reading CKA_VALUE on sensitive key triggers CKR_ATTRIBUTE_SENSITIVE.

        PKCS#11 v3.2: CKA_VALUE on a CKA_SENSITIVE=True key MUST return
        CKR_ATTRIBUTE_SENSITIVE.
        """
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

    def test_ckr_attribute_type_invalid(self, p11_raw_session: Any) -> None:
        """Reading a nonsense attribute ID triggers CKR_ATTRIBUTE_TYPE_INVALID or similar."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256)
        try:
            tmpl = (CK_ATTRIBUTE * 1)()
            tmpl[0].type = 0xFFFFFFFF
            tmpl[0].pValue = None
            tmpl[0].ulValueLen = 0
            rv = rs.raw.C_GetAttributeValue(rs.sh, key, tmpl, 1)
            # Module should reject nonsense attribute type
            unavailable = CK_ULONG(CK_UNAVAILABLE_INFORMATION).value
            assert rv != CKR_OK or tmpl[0].ulValueLen == unavailable
            classify_refusal(
                rv,
                (CKR_ATTRIBUTE_TYPE_INVALID,),
                label="C_GetAttributeValue of an unknown attribute",
                allow_ok=True,
                operation="C_GetAttributeValue",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestCKRObjectErrors:
    """Test object-related CKR codes."""

    def test_ckr_object_handle_invalid_after_destroy(
        self,
        p11_raw_session: Any,
    ) -> None:
        """Using a destroyed object's handle -> CKR_OBJECT_HANDLE_INVALID."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256)
        destroy_object(rs.raw, rs.sh, key)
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
        # clean reject code -> xfail (honest non-spec deviation).
        classify_negative_rv(
            rv,
            (CKR_OBJECT_HANDLE_INVALID, CKR_SESSION_HANDLE_INVALID),
            label="C_GetAttributeValue via a destroyed object handle (use-after-destroy)",
        )
