"""``wrap_mech`` chooses the mechanism, and a wrapping key that nobody can use is no silent skip."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from pkcs11_check.config import P11TestConfig
from pkcs11_check.raw.types_std import CKK_AES
from pkcs11_check.testcases import _provisioning
from tests.test_provision_ec_private_key import _make_rs, _reset_cache


def _config(**settings: Any) -> P11TestConfig:
    return P11TestConfig(module=Path("/stub.so"), key_inject="force-unwrap", **settings)


@pytest.mark.parametrize(
    "settings",
    [
        {"wrap_mech": "CKM_NOPE"},
        {"wrap_mech": "CKM_AES_CBC"},
        {"wrap_key_source": "configured", "wrap_key_label": ""},
    ],
)
def test_a_setting_that_cannot_work_is_refused(settings: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _config(**settings)


@pytest.mark.parametrize(
    ("chosen", "tried"),
    [
        (None, ["rsa_aes_key_wrap", "rsa_oaep", "aes_kwp"]),
        ("CKM_RSA_PKCS_OAEP", ["rsa_oaep"]),
        ("CKM_AES_KEY_WRAP_KWP", ["aes_kwp"]),
        ("CKM_RSA_AES_KEY_WRAP", ["rsa_aes_key_wrap"]),
    ],
)
@pytest.mark.parametrize("source", ["bootstrap", "configured"])
def test_only_the_chosen_mechanism_is_tried(
    monkeypatch: pytest.MonkeyPatch, chosen: str | None, tried: list[str], source: str
) -> None:
    _reset_cache()
    asked: list[int] = []
    monkeypatch.setattr(
        _provisioning.ProvisioningProfile,
        "supports_unwrap_mech",
        lambda _self, mechanism: bool(asked.append(int(mechanism))),
    )
    cfg = _config(wrap_mech=chosen)
    if source == "bootstrap":
        assert _provisioning._build_bootstrap_wrap_context(_make_rs(sh=701), cfg, []) is None
    else:
        material = dict.fromkeys(("rsa_pub_der", "rsa_unwrap_handle", "aes_kek_handle", "sym_kek"))
        _provisioning._configured_strategy_trial(
            _make_rs(sh=701), cfg, **material, _fail=lambda _reason: None
        )
    names = {int(each.unwrap_mech): each.name for each in _provisioning.DEFAULT_STRATEGIES}
    assert [names[mechanism] for mechanism in asked] == tried


def test_the_skip_says_that_the_wrapping_key_was_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    _reset_cache()
    monkeypatch.setattr("pkcs11_check.raw.recipes.find_objects", lambda *_a, **_k: [])
    with pytest.raises(pytest.skip.Exception) as skipped:
        _provisioning.provision_secret_key(
            _make_rs(sh=702),
            _config(wrap_key_source="configured", wrap_key_label="nokey"),
            key_type=CKK_AES,
            value=bytes(16),
            attrs={},
            label="known answer",
        )
    assert "no wrapping path" in str(skipped.value)
    assert "wrap_key_label matched 0 token objects" in str(skipped.value)


def test_a_module_without_a_way_has_no_reason_of_the_user() -> None:
    _reset_cache()
    assert _provisioning._no_wrapping_path(SimpleNamespace(sh=703, raw=None)) == "no wrapping path"
