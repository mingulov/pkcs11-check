"""fw#40: what is sent for the OTP mechanisms must agree with what the registry claims.

CKM_SECURID, CKM_HOTP and CKM_ACTI take a CK_OTP_PARAMS, which may hold no entries. For HOTP
the valid requests give the counter. PKCS#11 does not say that a missing
parameter must be refused, so the test that omits it skips these mechanisms.
"""

from __future__ import annotations

import ctypes
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_OTP_COUNTER,
    CK_OTP_PARAM,
    CK_OTP_PARAM_MANDATORY,
    CK_OTP_PARAMS,
    CK_OTP_TIME,
    CKA_CLASS,
    CKA_OTP_COUNTER_REQUIREMENT,
    CKA_OTP_TIME_REQUIREMENT,
    CKA_VALUE_LEN,
    CKK_ACTI,
    CKK_HOTP,
    CKK_SECURID,
    CKM_ACTI,
    CKM_ACTI_KEY_GEN,
    CKM_HOTP,
    CKM_HOTP_KEY_GEN,
    CKM_SECURID,
    CKM_SECURID_KEY_GEN,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases import test_otp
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
from pkcs11_check.testcases.test_mech_sign import TestMechSignRoundtrip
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
def test_valid_requests_send_only_the_counter_that_hotp_needs(mech_id: int, mech_name: str) -> None:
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
        if mech_id != int(CKM_HOTP):
            assert not sent.pParams
            assert sent.ulCount == 0
            continue
        assert sent.ulCount == 1
        counter = ctypes.cast(sent.pParams, ctypes.POINTER(CK_OTP_PARAM))[0]
        assert (counter.type, counter.ulValueLen) == (CK_OTP_COUNTER, 8)
        assert ctypes.string_at(counter.pValue, 8) == bytes(8)


def test_a_one_time_password_is_no_signature_of_data() -> None:
    assert_skips(
        TestMechSignRoundtrip().test_roundtrip,
        None,
        _otp_entry(int(CKM_HOTP), "HOTP"),
        match="one-time passwords have their own tests",
    )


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


class _OtpRaw:
    """A token that makes OTP keys; ``refuses`` answers a request with these attributes."""

    def __init__(self, refuses: dict[bool, int], sizes: tuple[int, int] = (16, 64)) -> None:
        self.refuses = refuses
        self.sizes = sizes
        self.asked: list[dict[int, bytes]] = []

    def C_GetMechanismInfo(self, _slot: int, _mech: int, info: Any) -> int:  # noqa: N802
        info._obj.ulMinKeySize, info._obj.ulMaxKeySize = self.sizes
        info._obj.flags = 0
        return int(CKR_OK)

    def C_GenerateKey(  # noqa: N802
        self, _session: int, _mech: Any, sent: Any, count: int, handle: Any
    ) -> int:
        asked = {
            int(sent[i].type): ctypes.string_at(sent[i].pValue, sent[i].ulValueLen)
            for i in range(count)
        }
        self.asked.append(asked)
        rv = self.refuses.get(int(CKA_VALUE_LEN) in asked, int(CKR_OK))
        handle._obj.value = 5 if rv == int(CKR_OK) else 0
        return rv


@pytest.mark.parametrize(
    ("sizes", "length"), [((16, 64), 20), ((0, 0), 20), ((32, 64), 32), ((1, 8), 8)]
)
def test_an_otp_key_is_asked_for_with_a_length_that_the_token_offers(
    sizes: tuple[int, int], length: int
) -> None:
    raw = _OtpRaw({}, sizes)
    rs = SimpleNamespace(raw=raw, sh=1, slot_id=0)
    assert test_otp.gen_otp_key(rs, CKK_HOTP, CKM_HOTP_KEY_GEN) == 5
    (asked,) = raw.asked
    assert int.from_bytes(asked[int(CKA_VALUE_LEN)], sys.byteorder) == length
    assert int(CKA_CLASS) not in asked  # the mechanism contributes it


def test_a_token_that_sets_the_length_itself_is_asked_again_without_one() -> None:
    raw = _OtpRaw({True: int(CKR_ATTRIBUTE_VALUE_INVALID)})
    rs = SimpleNamespace(raw=raw, sh=1, slot_id=0)
    assert test_otp.gen_otp_key(rs, CKK_ACTI, CKM_ACTI_KEY_GEN) == 5
    assert [int(CKA_VALUE_LEN) in asked for asked in raw.asked] == [True, False]


def test_the_first_refusal_of_an_otp_key_is_the_one_that_counts() -> None:
    raw = _OtpRaw({True: int(CKR_KEY_SIZE_RANGE), False: int(CKR_TEMPLATE_INCOMPLETE)})
    rs = SimpleNamespace(raw=raw, sh=1, slot_id=0)
    with pytest.raises(CkrAssertionError) as refused:
        test_otp.gen_otp_key(rs, CKK_SECURID, CKM_SECURID_KEY_GEN)
    assert refused.value.rv == CKR_KEY_SIZE_RANGE


@pytest.mark.parametrize(
    ("mechanism", "told", "kinds"),
    [
        (CKM_HOTP, {}, [CK_OTP_COUNTER]),
        (CKM_SECURID, {}, []),
        (CKM_SECURID, {CKA_OTP_TIME_REQUIREMENT: CK_OTP_PARAM_MANDATORY}, [CK_OTP_TIME]),
        (
            CKM_ACTI,
            {
                CKA_OTP_COUNTER_REQUIREMENT: CK_OTP_PARAM_MANDATORY,
                CKA_OTP_TIME_REQUIREMENT: CK_OTP_PARAM_MANDATORY,
            },
            [CK_OTP_COUNTER, CK_OTP_TIME],
        ),
    ],
)
def test_an_otp_request_gives_what_the_key_asks_for(
    monkeypatch: pytest.MonkeyPatch, mechanism: int, told: dict[int, int], kinds: list[int]
) -> None:
    monkeypatch.setattr(test_otp, "read_attributes", lambda *_args: told)
    rs = SimpleNamespace(raw=None, sh=1)
    packed = test_otp._mech_otp(rs, 5, mechanism, 7)
    assert packed.ck.ulParameterLen == ctypes.sizeof(CK_OTP_PARAMS)
    sent = CK_OTP_PARAMS.from_address(packed.ck.pParameter)
    entries = (CK_OTP_PARAM * sent.ulCount).from_address(sent.pParams) if kinds else ()
    given = {int(one.type): ctypes.string_at(one.pValue, one.ulValueLen) for one in entries}
    assert list(given) == [int(kind) for kind in kinds]
    assert given.get(int(CK_OTP_COUNTER), bytes(7) + b"\7") == bytes(7) + b"\7"
    assert len(given.get(int(CK_OTP_TIME), b"YYYYMMDDhhmmss")) == 14


def test_bare_digits_are_not_the_structure_that_c_sign_returns() -> None:
    test_otp._judge_otp_structure(bytes(100), int(CKM_HOTP))
    with pytest.raises(pytest.fail.Exception, match="CKM_HOTP: C_Sign returned 6 bytes"):
        test_otp._judge_otp_structure(b"755224", int(CKM_HOTP))
