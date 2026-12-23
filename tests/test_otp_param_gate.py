"""fw#40: what is sent for the OTP mechanisms must agree with what the registry claims.

CKM_SECURID, CKM_HOTP and CKM_ACTI take a CK_OTP_PARAMS, which may hold no entries. That
empty structure is what the valid requests send. PKCS#11 does not say that a missing
parameter must be refused, so the test that omits it skips these mechanisms.
"""

from __future__ import annotations

import ctypes

import pytest

from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.types_std import (
    CK_OTP_PARAMS,
    CKM_ACTI,
    CKM_HOTP,
    CKM_SECURID,
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases.conftest import classify_negative_rv
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    build_test_params,
    make_mech_param,
    make_mech_param_or_skip,
)
from pkcs11_check.testcases.mechanism_registry import get_config
from pkcs11_check.testcases.test_mech_negative import (
    _MALFORMED_REQUIRED_PARAM_RVS,
    _skip_if_null_param_is_not_refusable,
)
from tests._skip_assert import assert_skips

_OTP_OP_MECHS: tuple[tuple[int, str], ...] = (
    (int(CKM_SECURID), "CKM_SECURID"),
    (int(CKM_HOTP), "CKM_HOTP"),
    (int(CKM_ACTI), "CKM_ACTI"),
)


def _otp_entry(mech_id: int, mech_name: str) -> MechEntry:
    config = get_config(mech_id)
    assert config is not None
    return MechEntry(
        mech_id=mech_id,
        mech_name=mech_name,
        flags=0,
        min_key_size=0,
        max_key_size=0,
        config=config,
    )


@pytest.mark.parametrize(("mech_id", "mech_name"), _OTP_OP_MECHS)
def test_otp_flag_agrees_with_the_recipe(mech_id: int, mech_name: str) -> None:
    config = get_config(mech_id)
    assert config is not None
    assert config.param_recipe.style == "otp", mech_name
    assert config.param_required is True, mech_name


@pytest.mark.parametrize(("mech_id", "mech_name"), _OTP_OP_MECHS)
def test_valid_requests_send_an_empty_otp_structure(mech_id: int, mech_name: str) -> None:
    entry = _otp_entry(mech_id, mech_name)
    assert entry.config is not None
    for packed in (
        build_test_params(entry.mech_id, entry.config.param_recipe),
        make_mech_param(entry),
        make_mech_param_or_skip(entry),
    ):
        assert packed.ck.ulParameterLen == ctypes.sizeof(CK_OTP_PARAMS)
        sent = CK_OTP_PARAMS.from_buffer_copy(
            ctypes.string_at(packed.ck.pParameter, packed.ck.ulParameterLen)
        )
        assert not sent.pParams
        assert sent.ulCount == 0


@pytest.mark.parametrize(("mech_id", "mech_name"), _OTP_OP_MECHS)
def test_a_missing_otp_parameter_is_not_judged(mech_id: int, mech_name: str) -> None:
    assert_skips(
        _skip_if_null_param_is_not_refusable,
        _otp_entry(mech_id, mech_name),
        match="refusal of a NULL OTP parameter is not specified",
    )


@pytest.mark.parametrize(("mech_id", "mech_name"), _OTP_OP_MECHS)
def test_otp_explicit_param_rejection_classifies(mech_id: int, mech_name: str) -> None:
    """Explicit non-NULL params on OTP mechs must classify as a spec rejection."""
    explicit = mech_bytes(mech_id, b"\x00")
    assert explicit.ck.mechanism == mech_id
    assert explicit.ck.pParameter is not None
    assert explicit.ck.ulParameterLen == 1

    assert CKR_MECHANISM_PARAM_INVALID in _MALFORMED_REQUIRED_PARAM_RVS
    assert CKR_ARGUMENTS_BAD in _MALFORMED_REQUIRED_PARAM_RVS
    classify_negative_rv(
        CKR_MECHANISM_PARAM_INVALID,
        _MALFORMED_REQUIRED_PARAM_RVS,
        label=f"{mech_name} C_SignInit with explicit non-NULL params",
    )
    classify_negative_rv(
        CKR_ARGUMENTS_BAD,
        _MALFORMED_REQUIRED_PARAM_RVS,
        label=f"{mech_name} C_VerifyInit with explicit non-NULL params",
    )
