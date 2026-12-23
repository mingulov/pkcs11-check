"""A mechanism that requires a parameter gets one."""

from __future__ import annotations

import ctypes

import pytest

from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.types_std import CK_OTP_PARAMS
from pkcs11_check.testcases import mechanism_helpers as helpers
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY

_BY_NAME = {name.removeprefix("CKM_"): mech for mech, name in MECHANISM_NAMES.items()}


def _entry(mech_id: int) -> MechEntry:
    return MechEntry(
        mech_id=int(mech_id),
        mech_name=MECHANISM_NAMES[int(mech_id)].removeprefix("CKM_"),
        flags=0,
        min_key_size=None,
        max_key_size=None,
        config=MECHANISM_REGISTRY[int(mech_id)],
    )


# Mechanism name -> size in bytes of the parameter the specification requires.
_ULONG = ctypes.sizeof(ctypes.c_ulong)
_REQUIRED_PARAMS = {
    "SSL3_MD5_MAC": _ULONG,
    "SSL3_SHA1_MAC": _ULONG,
    "SHA512_T_HMAC": _ULONG,
    "SSL3_PRE_MASTER_KEY_GEN": 2,
    "TLS_PRE_MASTER_KEY_GEN": 2,
    "WTLS_PRE_MASTER_KEY_GEN": 1,
    "SECURID": ctypes.sizeof(CK_OTP_PARAMS),
    "HOTP": ctypes.sizeof(CK_OTP_PARAMS),
    "ACTI": ctypes.sizeof(CK_OTP_PARAMS),
    "SKIPJACK_ECB64": 24,
    "BATON_ECB128": 24,
    "BATON_ECB96": 24,
    "BATON_COUNTER": 24,
    "BATON_SHUFFLE": 24,
    "JUNIPER_ECB128": 24,
    "JUNIPER_COUNTER": 24,
    "JUNIPER_SHUFFLE": 24,
}


@pytest.mark.parametrize("name", sorted(_REQUIRED_PARAMS))
def test_required_parameter_is_sent(name: str) -> None:
    packed = helpers.make_mech_param(_entry(_BY_NAME[name]))
    assert packed not in (None, "SKIP")
    assert int(packed.ck.ulParameterLen) == _REQUIRED_PARAMS[name]


@pytest.mark.parametrize(
    "name",
    ["TLS_MAC", "TLS12_MAC", "PBE_SHA1_DES3_EDE_CBC", "PBE_SHA1_DES2_EDE_CBC"]
    + ["PBA_SHA1_WITH_SHA1_HMAC"],
)
def test_required_parameter_structure_is_sent(name: str) -> None:
    packed = helpers.make_mech_param(_entry(_BY_NAME[name]))
    assert packed not in (None, "SKIP")
    assert int(packed.ck.ulParameterLen) > 0


@pytest.mark.parametrize(
    "name",
    ["AES", "ARIA", "CAMELLIA", "DES", "DES3", "SEED"],
)
def test_ecb_encrypt_data_parameter_is_declared_required(name: str) -> None:
    assert MECHANISM_REGISTRY[_BY_NAME[f"{name}_ECB_ENCRYPT_DATA"]].param_required


@pytest.mark.parametrize("case", ["sign", "verify"])
def test_null_otp_parameter_is_not_judged(case: str) -> None:
    from pkcs11_check.testcases import test_mech_negative as negative

    test = getattr(negative.TestBadParameters, f"test_registry_{case}_missing_required_param")
    with pytest.raises(pytest.skip.Exception, match="NULL OTP parameter"):
        test(None, None, _entry(_BY_NAME["HOTP"]))


@pytest.mark.parametrize("name", ["AES", "ARIA", "CAMELLIA", "DES", "DES3", "SEED"])
def test_ecb_encrypt_data_derive_negative_has_a_valid_parameter(name: str) -> None:
    from pkcs11_check.testcases import test_mech_negative as negative

    entry = _entry(_BY_NAME[f"{name}_ECB_ENCRYPT_DATA"])
    param, handles = negative._derive_negative_param_or_skip(None, entry)  # type: ignore[arg-type]
    assert param is not None
    assert handles == []
