"""Selector identity only: stop before packing, key import or provider use."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import fixtures, plugin
from pkcs11_check.raw import extensions, recipes
from pkcs11_check.testcases import _operability
from pkcs11_check.testcases.acvp import acvp_loader
from pkcs11_check.testcases.acvp.aes import base_loader


class _SelectedError(Exception):
    pass


def _selected(selector: Any, *_a: Any, **_kw: Any) -> None:
    raise _SelectedError(int(selector))


def _forbidden(*_a: Any, **_kw: Any) -> None:
    pytest.fail("selector observation crossed the metadata boundary")


def _module(patch: pytest.MonkeyPatch) -> Any:
    patch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    for loader in (acvp_loader, base_loader):
        patch.setattr(loader, "load_acvp_vectors", lambda *_a, **_kw: [])
    listing = Path(base_loader.__file__).with_name("test_gcm.py")
    spec = importlib.util.spec_from_file_location("unit_gcm_selector", listing)
    assert spec and spec.loader
    target = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(target)
    patch.setattr(target, "mech_gcm", _selected)
    patch.setattr(target, "set_params", lambda *_a, **_kw: None)
    for name in ("_import_aes_key", "encrypt_single", "decrypt_single", "destroy_quietly"):
        patch.setattr(target, name, _forbidden)
    return target


@pytest.mark.parametrize("route", ["encrypt", "decrypt", "reference"])
@pytest.mark.parametrize(
    ("name", "supplied"),
    [
        pytest.param("AES_GCM_SIV", 0x80000100, id="equal"),
        pytest.param("AES_GCM_SIV", 0x80000452, id="other"),
        pytest.param("CKM_AES_GCM_SIV", 0x80000453, id="prefixed"),
    ],
)
def test_initial_selector_matches_supplied_id(
    monkeypatch: pytest.MonkeyPatch, name: str, supplied: int, route: str
) -> None:
    monkeypatch.setattr(extensions, "_EXTENSIONS", {})
    monkeypatch.setattr(fixtures, "_MECHANISM_CACHE", None)
    monkeypatch.setattr(fixtures, "_MECHANISM_ID_CACHE", None)
    monkeypatch.setattr(_operability, "_CACHE", {})
    monkeypatch.setattr(recipes, "get_mechanism_list", lambda _raw, _slot: [supplied])
    assert plugin.register_cli_vendor_mechanisms([f"{name}={hex(supplied)}"]) == {
        supplied: "CKM_AES_GCM_SIV"
    }
    assert extensions.lookup_mechanism_id("AES_GCM_SIV") == supplied
    session = fixtures.RawSession(raw=object(), sh=1, slot_id=0)  # type: ignore[arg-type]
    assert session.has_mechanism("AES_GCM_SIV")
    assert session.has_mechanism("CKM_AES_GCM_SIV")
    target = _module(monkeypatch)
    row: dict[str, Any] = {"iv": object(), "test_passed": True}
    with pytest.raises(_SelectedError) as selected:
        if route == "reference":
            monkeypatch.setattr(target, "_GCM_SIV_DECRYPT_VECTORS", [("metadata", row)])
            target._gcm_siv_operability(session)
        elif route == "encrypt":
            target.test_acvp_aes_gcm_siv_encrypt(session, "metadata", row)
        else:
            target.test_acvp_aes_gcm_siv_decrypt(session, "metadata", row)
    assert selected.value.args == (supplied,), "selected ID differs from the declared one"
