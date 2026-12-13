"""Stop at the packer boundary. No native XOF call or module is needed."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import fixtures, plugin
from pkcs11_check.raw import extensions, recipes
from pkcs11_check.raw.types_std import CKM_SHAKE_128_KEY_DERIVATION
from pkcs11_check.testcases import test_extended_mechanisms as ext
from pkcs11_check.testcases.acvp import acvp_loader


class _AtPackerError(Exception):
    pass


def _capture(selector: int) -> None:
    raise _AtPackerError(int(selector))


def _acvp(patch: pytest.MonkeyPatch, name: str) -> Any:
    # Construct one ordinary byte-aligned reference, independent of fetch-data.
    msg = b"abc"
    xof = hashlib.shake_128 if name == "SHAKE_128" else hashlib.shake_256
    alg = name.replace("_", "-") + "-1.0"
    row = {
        "input": {"tcId": 1, "len": 24, "msg": msg.hex(), "outLen": 256},
        "expected": {"md": xof(msg).hexdigest(32)},
    }
    patch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    patch.setattr(acvp_loader, "load_acvp_vectors", lambda code: [row] if code == alg else [])
    spec = importlib.util.spec_from_file_location(
        "unit_xof", Path(acvp_loader.__file__).with_name("test_acvp_hash.py")
    )
    assert spec and spec.loader
    target = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(target)
    return target


def _exercise(
    patch: pytest.MonkeyPatch,
    lane: str,
    name: str,
    advertised: int,
    mapped: int | None,
    *,
    functions: bool = True,
) -> None:
    patch.setattr(extensions, "_EXTENSIONS", {})
    patch.setattr(fixtures, "_MECHANISM_CACHE", None)
    patch.setattr(fixtures, "_MECHANISM_ID_CACHE", None)
    patch.setattr(recipes, "get_mechanism_list", lambda raw, slot: [advertised])
    if mapped is not None:
        assert plugin.register_cli_vendor_mechanisms([f"{name}={hex(mapped)}"]) == {
            mapped: f"CKM_{name}"
        }
        assert extensions.lookup_mechanism_id(name) == mapped
    api = SimpleNamespace()
    if functions:
        for suffix in ("", "Init", "Update", "Extract", "Final"):
            setattr(api, "C_DigestXof" + suffix, object())  # intentionally not callable
    rs = fixtures.RawSession(raw=api, sh=1, slot_id=0)  # type: ignore[arg-type]
    assert rs.has_mechanism(name) == (mapped == advertised)
    if lane == "acvp":
        mod = _acvp(patch, name)
        patch.setattr(mod, "mech_simple", _capture)
        (pair,) = mod._SHAKE_VECTORS
        mod.test_acvp_shake(rs, *pair)
    else:
        patch.setattr(ext, "mech_simple", _capture)
        case = next(x for x in ext._SHAKE_XOF_CASES if x.name == name)
        body = ext.TestSHAKEDigest()
        if lane == "single":
            body.test_single_shot_matches_hashlib(rs, case)
        else:
            body.test_multipart_matches_hashlib(rs, case)


@pytest.mark.parametrize("lane", ["single", "multipart", "acvp"])
@pytest.mark.parametrize(
    ("name", "mid"),
    [
        pytest.param("SHAKE_128", 0x80000072, id="128"),
        pytest.param("SHAKE_256", 0x80000073, id="256"),
    ],
)
def test_xof_declared_selector(
    name: str, mid: int, lane: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(_AtPackerError) as selected:
        _exercise(monkeypatch, lane, name, mid, mid)
    assert selected.value.args == (mid,), "XOF would pack another mechanism ID"


@pytest.mark.parametrize("lane", ["single", "multipart", "acvp"])
def test_xof_kdf_does_not_count(lane: str, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.skip.Exception, match="SHAKE_128"):
        _exercise(monkeypatch, lane, "SHAKE_128", int(CKM_SHAKE_128_KEY_DERIVATION), 0x80000072)


def test_xof_unregistered(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.skip.Exception, match="SHAKE_128"):
        _exercise(monkeypatch, "single", "SHAKE_128", 0x80000072, None)


def test_xof_missing_functions(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.skip.Exception, match="C_DigestXofInit"):
        _exercise(monkeypatch, "acvp", "SHAKE_128", 0x80000072, 0x80000072, functions=False)
