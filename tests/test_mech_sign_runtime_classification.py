"""Regression tests for mechanism sign runtime-result classification."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_SIGN,
    CKF_VERIFY,
    CKK_AES,
    CKK_EC,
    CKM_AES_CMAC_GENERAL,
    CKM_ECDSA_SHA224,
    CKM_HASH_ML_DSA,
    CKM_ML_DSA,
    CKM_ML_DSA_EXTERNAL_MU,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases import mechanism_vectors
from pkcs11_check.testcases import test_mech_sign as mech_sign
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import (
    KeygenRecipe,
    MechConfig,
    ParamRecipe,
    get_config,
)
from tests._skip_assert import assert_skips


def _aes_entry() -> MechEntry:
    return MechEntry(
        mech_id=int(CKM_AES_CMAC_GENERAL),
        mech_name="AES_CMAC_GENERAL",
        flags=0,
        min_key_size=16,
        max_key_size=32,
        config=MechConfig(
            key_type=int(CKK_AES),
            key_sizes=(128,),
            param_required=True,
            param_recipe=ParamRecipe("mac_general", {"mac_len": 8}),
            keygen_recipe=KeygenRecipe("symmetric"),
            vector_file="dummy.json",
        ),
    )


def _ec_entry() -> MechEntry:
    return MechEntry(
        mech_id=int(CKM_ECDSA_SHA224),
        mech_name="ECDSA_SHA224",
        flags=int(CKF_SIGN | CKF_VERIFY),
        min_key_size=0,
        max_key_size=0,
        config=MechConfig(
            key_type=int(CKK_EC),
            is_keypair=True,
            keygen_recipe=KeygenRecipe("ec"),
            param_recipe=ParamRecipe("none"),
            vector_file="dummy.json",
        ),
    )


def _session() -> Any:
    return SimpleNamespace(raw=object(), sh=1)


def test_roundtrip_sign_runtime_reject_is_xfail(monkeypatch: pytest.MonkeyPatch) -> None:
    def _sign_reject(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_MECHANISM_PARAM_INVALID",
            int(CKR_MECHANISM_PARAM_INVALID),
        )

    monkeypatch.setattr(mech_sign, "generate_key_for_sign", lambda *_args: (1, None))
    monkeypatch.setattr(mech_sign, "make_mech_param_or_skip", lambda _entry: None)
    monkeypatch.setattr(mech_sign, "sign_single", _sign_reject)
    monkeypatch.setattr(mech_sign, "destroy_quietly", lambda *_args: None)

    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        mech_sign.TestMechSignRoundtrip().test_roundtrip(_session(), _aes_entry())


def test_roundtrip_verify_runtime_reject_is_xfail(monkeypatch: pytest.MonkeyPatch) -> None:
    def _verify_reject(*_args: Any, **_kwargs: Any) -> bool:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_MECHANISM_INVALID",
            int(CKR_MECHANISM_INVALID),
        )

    monkeypatch.setattr(mech_sign, "generate_key_for_sign", lambda *_args: (1, None))
    monkeypatch.setattr(mech_sign, "make_mech_param_or_skip", lambda _entry: None)
    monkeypatch.setattr(mech_sign, "sign_single", lambda *_args, **_kwargs: b"sigbytes")
    monkeypatch.setattr(mech_sign, "verify_single", _verify_reject)
    monkeypatch.setattr(mech_sign, "destroy_quietly", lambda *_args: None)

    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        mech_sign.TestMechSignRoundtrip().test_roundtrip(_session(), _aes_entry())


def test_mac_general_roundtrip_rejects_wrong_output_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mech_sign, "generate_key_for_sign", lambda *_args: (1, None))
    monkeypatch.setattr(mech_sign, "make_mech_param_or_skip", lambda _entry: None)
    monkeypatch.setattr(mech_sign, "sign_single", lambda *_args, **_kwargs: b"short")
    monkeypatch.setattr(mech_sign, "verify_single", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(mech_sign, "destroy_quietly", lambda *_args: None)

    with pytest.raises(AssertionError, match="MAC length mismatch"):
        mech_sign.TestMechSignRoundtrip().test_roundtrip(_session(), _aes_entry())


def test_tampered_verify_non_clean_reject_is_xfail(monkeypatch: pytest.MonkeyPatch) -> None:
    def _verify_reject(*_args: Any, **_kwargs: Any) -> bool:
        raise CkrAssertionError("Unexpected CK_RV CKR_DEVICE_ERROR", int(CKR_DEVICE_ERROR))

    monkeypatch.setattr(mech_sign, "generate_key_for_sign", lambda *_args: (1, None))
    monkeypatch.setattr(mech_sign, "make_mech_param_or_skip", lambda _entry: None)
    monkeypatch.setattr(mech_sign, "sign_single", lambda *_args, **_kwargs: b"sigbytes")
    monkeypatch.setattr(mech_sign, "verify_single", _verify_reject)
    monkeypatch.setattr(mech_sign, "destroy_quietly", lambda *_args: None)

    with pytest.raises(
        pytest.xfail.Exception, match="C_Verify refused a signature with CKR_DEVICE_ERROR"
    ):
        mech_sign.TestMechSignRoundtrip().test_tampered_data_fails_verify(
            _session(),
            _aes_entry(),
        )


def test_kat_mac_runtime_reject_is_xfail(monkeypatch: pytest.MonkeyPatch) -> None:
    from dataclasses import replace

    from pkcs11_check import classification
    from tests._skip_assert import assert_xfails

    calls: list[str] = []

    class Raw:
        def C_SignInit(self, session: int, mech: Any, key: int) -> int:  # noqa: N802
            assert session == 1 and key == 1 and mech._obj.mechanism == CKM_AES_CMAC_GENERAL
            assert mech._obj.ulParameterLen > 0
            calls.append("C_SignInit")
            return int(CKR_MECHANISM_PARAM_INVALID)

        def C_DestroyObject(self, session: int, key: int) -> int:  # noqa: N802
            assert session == 1 and key == 1
            calls.append("C_DestroyObject")
            return 0

    monkeypatch.setattr(
        mechanism_vectors,
        "load_positive_vectors",
        lambda _path: [
            {
                "id": "kat-1",
                "key_hex": "00" * 16,
                "input_hex": "11" * 16,
                "mac_hex": "22" * 8,
            }
        ],
    )
    monkeypatch.setattr(mech_sign, "import_secret_key_negotiated", lambda *_a, **_kw: 1)
    entry = replace(_aes_entry(), flags=int(CKF_SIGN))
    assert_xfails(
        mech_sign.TestMechSignKAT().test_kat_vector,
        SimpleNamespace(raw=Raw(), sh=1),
        entry,
        None,
        match="advertised but not operational",
    )
    assert calls == ["C_SignInit", "C_DestroyObject"]
    (record,) = classification.get_records()
    assert (record.operation, record.actual_ckr, record.source, record.vector_id) == (
        "C_SignInit",
        "CKR_MECHANISM_PARAM_INVALID",
        "dummy.json",
        "kat-1",
    )


def _patch_ec_kat_vector(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mechanism_vectors,
        "load_positive_vectors",
        lambda _path: [
            {
                "id": "ec-kat-1",
                "key_type": "asymmetric",
                "ec_params_hex": "06082a8648ce3d030107",
                "ec_private_scalar_hex": "01" * 32,
                "input_hex": "22" * 32,
            }
        ],
    )


def test_kat_ec_private_import_broad_reject_xfails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Batch 3b: a broad EC-private import CKR -> xfail (advertised but not operational).

    Reconciles the prior ``..._capability_reject_skips`` pin: after the A9 EC-leg
    split the broad import-failure CKR is no longer a capability skip.
    """

    def _import_reject(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_ATTRIBUTE_VALUE_INVALID",
            int(CKR_ATTRIBUTE_VALUE_INVALID),
        )

    _patch_ec_kat_vector(monkeypatch)
    monkeypatch.setattr(mech_sign, "provision_ec_private_key", _import_reject)
    monkeypatch.setattr(pytest, "skip", lambda message: pytest.fail(f"unexpected skip: {message}"))

    with pytest.raises(pytest.xfail.Exception, match="ECDSA_SHA224:key-import"):
        mech_sign.TestMechSignKAT().test_kat_vector(_session(), _ec_entry(), None)


def test_kat_ec_private_import_curve_unsupported_skips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Batch 3b: a curve-absence EC-private import CKR keeps the genuine-absence skip."""

    def _import_reject(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_DOMAIN_PARAMS_INVALID",
            int(CKR_DOMAIN_PARAMS_INVALID),
        )

    _patch_ec_kat_vector(monkeypatch)
    monkeypatch.setattr(mech_sign, "provision_ec_private_key", _import_reject)

    assert_skips(
        mech_sign.TestMechSignKAT().test_kat_vector,
        _session(),
        _ec_entry(),
        None,
        match="cannot import EC private key",
    )


@pytest.mark.parametrize("body", ["test_roundtrip", "test_tampered_data_fails_verify"])
@pytest.mark.parametrize("mechanism", [CKM_ML_DSA_EXTERNAL_MU, CKM_HASH_ML_DSA, CKM_ML_DSA])
def test_the_data_has_the_length_that_the_mechanism_takes(
    monkeypatch: pytest.MonkeyPatch, mechanism: int, body: str
) -> None:
    """A module that refuses a mu of another length than 64 bytes is a correct one."""
    config = get_config(int(mechanism))
    entry = MechEntry(
        mech_id=int(mechanism),
        mech_name=ckm_name(mechanism).removeprefix("CKM_"),
        flags=0,
        min_key_size=0,
        max_key_size=0,
        config=config,
    )
    length = {CKM_ML_DSA_EXTERNAL_MU: 64, CKM_HASH_ML_DSA: 32}.get(mechanism)

    def _sign(_raw: Any, _sh: int, _key: int, _mech: int, data: bytes, **_: Any) -> bytes:
        if length not in (None, len(data)):
            raise CkrAssertionError("C_Sign", int(CKR_GENERAL_ERROR))
        return data

    def _verify(
        _raw: Any, _sh: int, _key: int, _mech: int, data: bytes, sig: bytes, **_: Any
    ) -> bool:
        return data == sig

    monkeypatch.setattr(mech_sign, "generate_key_for_sign", lambda *_args: (1, 2))
    monkeypatch.setattr(mech_sign, "make_mech_param_or_skip", lambda _entry: None)
    monkeypatch.setattr(mech_sign, "sign_single", _sign)
    monkeypatch.setattr(mech_sign, "verify_single", _verify)
    monkeypatch.setattr(mech_sign, "destroy_quietly", lambda *_args: None)
    getattr(mech_sign.TestMechSignRoundtrip(), body)(_session(), entry)
