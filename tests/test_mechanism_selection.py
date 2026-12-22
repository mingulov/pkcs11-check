from __future__ import annotations

from typing import cast

import pytest

from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKF_UNWRAP,
    CKF_VERIFY,
    CKF_WRAP,
    CKM_EDDSA,
    CKM_RSA_PKCS_OAEP,
    CKM_XEDDSA,
)
from pkcs11_check.testcases import mechanism_selection as selection
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog, MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY, MechConfig

_UNSET = object()


def _entry(
    *,
    flags: int = 0,
    multi_part_supported: bool = True,
    config: MechConfig | None | object = _UNSET,
) -> MechEntry:
    resolved_config = (
        MechConfig(multi_part_supported=multi_part_supported) if config is _UNSET else config
    )
    return MechEntry(
        mech_id=1,
        mech_name="DUMMY",
        flags=flags,
        min_key_size=0,
        max_key_size=0,
        config=cast(MechConfig | None, resolved_config),
    )


def test_wrap_roundtrip_rejects_wrap_only_mechanism() -> None:
    decision = selection.wrap_roundtrip(_entry(flags=int(CKF_WRAP)))

    assert not decision.selected
    assert decision.reasons[0].code == "missing_flags"
    assert decision.reasons[0].field == "flags"
    assert decision.reasons[0].expected == ("CKF_WRAP", "CKF_UNWRAP")
    assert decision.reasons[0].actual == ("CKF_WRAP",)
    assert decision.reasons[0].missing == ("CKF_UNWRAP",)


def test_wrap_roundtrip_accepts_wrap_and_unwrap_mechanism() -> None:
    decision = selection.wrap_roundtrip(_entry(flags=int(CKF_WRAP) | int(CKF_UNWRAP)))

    assert decision.selected
    assert decision.reasons == ()


def test_encrypt_roundtrip_rejects_encrypt_only_mechanism() -> None:
    decision = selection.encrypt_roundtrip(_entry(flags=int(CKF_ENCRYPT)))

    assert not decision.selected
    assert decision.reasons[0].code == "missing_flags"
    assert decision.reasons[0].expected == ("CKF_ENCRYPT", "CKF_DECRYPT")
    assert decision.reasons[0].actual == ("CKF_ENCRYPT",)


def test_encrypt_roundtrip_accepts_encrypt_and_decrypt_mechanism() -> None:
    decision = selection.encrypt_roundtrip(_entry(flags=int(CKF_ENCRYPT) | int(CKF_DECRYPT)))

    assert decision.selected
    assert decision.reasons == ()


def test_encrypt_roundtrip_rejects_input_constraint_none_mechanism() -> None:
    decision = selection.encrypt_roundtrip(
        _entry(
            flags=int(CKF_ENCRYPT) | int(CKF_DECRYPT),
            config=MechConfig(input_constraint="none"),
        )
    )

    assert not decision.selected
    assert decision.reasons[0].code == "unsupported_input_constraint"
    assert decision.reasons[0].field == "input_constraint"
    assert decision.reasons[0].expected == "data-capable"
    assert decision.reasons[0].actual == "none"


def test_sign_verify_roundtrip_accepts_sign_and_verify_mechanism() -> None:
    decision = selection.sign_verify_roundtrip(_entry(flags=int(CKF_SIGN) | int(CKF_VERIFY)))

    assert decision.selected
    assert decision.reasons == ()


def test_multipart_encrypt_rejects_disabled_multi_part_support() -> None:
    decision = selection.multipart_encrypt_roundtrip(
        _entry(flags=int(CKF_ENCRYPT) | int(CKF_DECRYPT), multi_part_supported=False)
    )

    assert not decision.selected
    assert decision.reasons[0].code == "unsupported_multi_part"
    assert decision.reasons[0].field == "multi_part_supported"
    assert decision.reasons[0].expected is True
    assert decision.reasons[0].actual is False


def test_multipart_encrypt_roundtrip_accepts_multi_part_supported_mechanism() -> None:
    decision = selection.multipart_encrypt_roundtrip(
        _entry(flags=int(CKF_ENCRYPT) | int(CKF_DECRYPT), multi_part_supported=True)
    )

    assert decision.selected
    assert decision.reasons == ()


def test_multipart_sign_verify_rejects_disabled_multi_part_support() -> None:
    decision = selection.select_for_scenario(
        _entry(flags=int(CKF_SIGN) | int(CKF_VERIFY), multi_part_supported=False),
        selection.MULTIPART_SIGN_VERIFY_ROUNDTRIP,
    )

    assert decision.scenario == selection.MULTIPART_SIGN_VERIFY_ROUNDTRIP
    assert not decision.selected
    assert decision.reasons[0].code == "unsupported_multi_part"
    assert decision.reasons[0].field == "multi_part_supported"
    assert decision.reasons[0].expected is True
    assert decision.reasons[0].actual is False


def test_multipart_sign_verify_roundtrip_accepts_multi_part_supported_mechanism() -> None:
    decision = selection.select_for_scenario(
        _entry(flags=int(CKF_SIGN) | int(CKF_VERIFY), multi_part_supported=True),
        selection.MULTIPART_SIGN_VERIFY_ROUNDTRIP,
    )

    assert decision.selected
    assert decision.reasons == ()


def test_multipart_sign_verify_uses_real_eddsa_and_xeddsa_registry_config() -> None:
    eddsa_config = MECHANISM_REGISTRY[CKM_EDDSA]
    xeddsa_config = MECHANISM_REGISTRY[CKM_XEDDSA]
    assert eddsa_config.multi_part_supported is True
    assert xeddsa_config.multi_part_supported is False

    eddsa = selection.select_for_scenario(
        _entry(
            flags=int(CKF_SIGN) | int(CKF_VERIFY),
            config=eddsa_config,
        ),
        selection.MULTIPART_SIGN_VERIFY_ROUNDTRIP,
    )
    xeddsa = selection.select_for_scenario(
        _entry(
            flags=int(CKF_SIGN) | int(CKF_VERIFY),
            config=xeddsa_config,
        ),
        selection.MULTIPART_SIGN_VERIFY_ROUNDTRIP,
    )

    assert eddsa.selected
    assert xeddsa.rejected
    assert xeddsa.reasons[0].code == "unsupported_multi_part"


def test_rsa_oaep_mechanism_smoke_uses_sha1_compatibility_params() -> None:
    """The broad OAEP smoke path should not assume SHA-256 OAEP support."""
    config = MECHANISM_REGISTRY[CKM_RSA_PKCS_OAEP]

    assert config.param_recipe.style == "oaep"
    assert config.param_recipe.defaults["hash_mech"] == "CKM_SHA_1"
    assert config.param_recipe.defaults["mgf"] == "CKG_MGF1_SHA1"


def test_select_for_scenario_returns_machine_readable_reasons() -> None:
    decision = selection.select_for_scenario(
        _entry(flags=int(CKF_WRAP)),
        selection.WRAP_ROUNDTRIP,
    )

    assert decision.scenario == selection.WRAP_ROUNDTRIP
    assert decision.reasons
    assert decision.reasons[0].code == "missing_flags"
    assert isinstance(decision.reasons[0].expected, tuple)
    assert isinstance(decision.reasons[0].actual, tuple)


def test_missing_registry_config_is_reported_as_rejection() -> None:
    decision = selection.encrypt_roundtrip(
        _entry(flags=int(CKF_ENCRYPT) | int(CKF_DECRYPT), config=None),
    )

    assert not decision.selected
    assert decision.reasons[0].code == "missing_registry_config"
    assert decision.reasons[0].field == "config"


def test_select_for_scenario_rejects_unknown_scenario() -> None:
    with pytest.raises(ValueError, match="unknown scenario"):
        selection.select_for_scenario(
            _entry(flags=int(CKF_WRAP) | int(CKF_UNWRAP)),
            "nope",
        )


def test_filter_for_scenario_keeps_only_matching_entries() -> None:
    wrap_ok = _entry(flags=int(CKF_WRAP) | int(CKF_UNWRAP))
    wrap_only = _entry(flags=int(CKF_WRAP))
    encrypt_ok = _entry(flags=int(CKF_ENCRYPT) | int(CKF_DECRYPT))
    catalog = MechanismCatalog(
        {
            1: wrap_ok,
            2: wrap_only,
            3: encrypt_ok,
        }
    )

    selected = catalog.filter_for_scenario(selection.WRAP_ROUNDTRIP)

    assert selected == [wrap_ok]


def test_refused_info_entry_selects_as_info_refused_not_missing_flags() -> None:
    """S72/F7: a refused C_GetMechanismInfo entry (placeholder flags=0)
    selects with the sole ``info_refused`` reason -- never serialized
    as ``missing_flags`` like a measured zero. The measured-zero
    control keeps ``missing_flags``."""
    refused = MechEntry(
        mech_id=1,
        mech_name="DUMMY",
        flags=0,
        min_key_size=0,
        max_key_size=0,
        config=MechConfig(multi_part_supported=True),
        info_error="CKR_FUNCTION_FAILED",
    )
    decision = selection.wrap_roundtrip(refused)
    assert not decision.selected
    assert [reason.code for reason in decision.reasons] == ["info_refused"]
    assert decision.reasons[0].actual == "CKR_FUNCTION_FAILED"

    measured_zero = _entry(flags=0)
    zero_decision = selection.wrap_roundtrip(measured_zero)
    assert not zero_decision.selected
    assert [reason.code for reason in zero_decision.reasons] == ["missing_flags"]


def test_refused_info_is_sole_reason_in_every_scenario() -> None:
    """F7: refusal is terminal across selectors -- no input-constraint,
    multi-part, or vector reasons may append on top of it, including
    real registry configs (AES key wrap: input constraint ``none``;
    AES-GCM: no multi-part support)."""
    from pkcs11_check.raw.types_std import CKM_AES_GCM, CKM_AES_KEY_WRAP

    selectors = [
        selection.wrap_roundtrip,
        selection.encrypt_roundtrip,
        selection.sign_verify_roundtrip,
        selection.multipart_encrypt_roundtrip,
        selection.multipart_sign_verify_roundtrip,
        selection.mac_kat,
    ]
    for mech in (CKM_AES_KEY_WRAP, CKM_AES_GCM):
        entry = MechEntry(
            mech_id=int(mech),
            mech_name=str(mech),
            flags=0,
            min_key_size=0,
            max_key_size=0,
            config=MECHANISM_REGISTRY[int(mech)],
            info_error="CKR_FUNCTION_FAILED",
        )
        for select in selectors:
            decision = select(entry)
            assert not decision.selected, (mech, select.__name__)
            assert [r.code for r in decision.reasons] == ["info_refused"], (
                mech,
                select.__name__,
                decision.reasons,
            )


@pytest.mark.parametrize(
    ("ckrs", "expected"), [([0, 0], "info_unconfirmed"), ([0, 6], "info_refused")]
)
def test_missing_flags_never_invent_selection_reasons(ckrs, expected):
    from types import SimpleNamespace

    row = {"error": "incomplete or changing output", "ckrs": ckrs}
    catalog = MechanismCatalog.from_manifest(SimpleNamespace(mechanism_info={"CKM_AES_GCM": row}))
    [entry] = catalog.all_entries()
    for select in (
        selection.wrap_roundtrip,
        selection.encrypt_roundtrip,
        selection.encrypt_kat,
        selection.sign_verify_roundtrip,
        selection.multipart_encrypt_roundtrip,
        selection.multipart_sign_verify_roundtrip,
        selection.mac_kat,
    ):
        decision = select(entry)
        assert not decision.selected
        assert [reason.code for reason in decision.reasons] == [expected]
