"""OS v3.2 sections 6.3.15-16: positive XEdDSA inputs, no provider calls."""

from __future__ import annotations

import ctypes as ct
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import mech_ulong
from pkcs11_check.testcases import mechanism_helpers as helper
from pkcs11_check.testcases import test_ecdh_extended as direct
from pkcs11_check.testcases import test_mech_sign as generic
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog

_HASHES = {
    ck.CKM_SHA256,
    ck.CKM_SHA512,
    ck.CKM_SHA3_256,
    ck.CKM_SHA3_512,
    ck.CKM_BLAKE2B_256,
    ck.CKM_BLAKE2B_512,
}


def _read(param: Any) -> int | None:
    if param is None or not param.ck.pParameter:
        return None
    assert param.ck.mechanism == ck.CKM_XEDDSA
    assert param.ck.ulParameterLen == ct.sizeof(ck.CK_XEDDSA_PARAMS)
    buf = ct.string_at(param.ck.pParameter, param.ck.ulParameterLen)
    return int(ck.CK_XEDDSA_PARAMS.from_buffer_copy(buf).hash)


def _capture(
    monkeypatch: pytest.MonkeyPatch, lane: str, *, edwards: bool = True
) -> tuple[list[tuple[int, bytes]], list[int | None]]:
    calls: list[tuple[int, bytes]] = []
    hashes: list[int | None] = []
    available = {"XEDDSA", "EC_MONTGOMERY_KEY_PAIR_GEN", "SHA512"}
    if edwards:
        available.add("EC_EDWARDS_KEY_PAIR_GEN")
    if lane == "eddsa":
        available.add("EDDSA")

    def gen(_raw: Any, _sh: int, mech: int, pub_base: Any, *_a: Any, **_k: Any) -> tuple[int, int]:
        (attr,) = [v.attribute for v in pub_base if v.attribute.type == ck.CKA_EC_PARAMS]
        calls.append((int(mech), ct.string_at(attr.pValue, attr.ulValueLen)))
        return 81, 82

    def sign(_raw: Any, sh: int, key: int, mech: int, msg: bytes, *, mech_param: Any) -> bytes:
        assert (sh, key, mech) == (5, 82, expected) and msg
        hashes.append(_read(mech_param))
        return bytes(64)

    def verify(
        _raw: Any, sh: int, key: int, mech: int, msg: bytes, sig: bytes, *, mech_param: Any
    ) -> bool:
        assert (sh, key, mech) == (5, 81, expected) and msg and len(sig) == 64
        hashes.append(_read(mech_param))
        return True

    for source in (direct, helper):
        monkeypatch.setattr(source, "gen_keypair", gen)
    for source in (direct, generic):
        monkeypatch.setattr(source, "sign_single", sign)
        monkeypatch.setattr(source, "verify_single", verify)
        monkeypatch.setattr(source, "destroy_quietly", lambda *a: None)

    rs = SimpleNamespace(
        raw=object(), sh=5, has_mechanism=lambda n: n.removeprefix("CKM_") in available
    )
    expected = ck.CKM_EDDSA if lane == "eddsa" else ck.CKM_XEDDSA
    name = "EDDSA" if lane == "eddsa" else "XEDDSA"
    if lane == "direct":
        direct.TestXEdDSA().test_xeddsa_sign_verify(rs)
    else:
        info = {name: {"flags": int(ck.CKF_SIGN | ck.CKF_VERIFY)}}
        (entry,) = MechanismCatalog.from_manifest(
            SimpleNamespace(mechanism_info=info)
        ).all_entries()
        generic.TestMechSignRoundtrip().test_roundtrip(rs, entry)
    return calls, hashes


@pytest.mark.parametrize("lane", ["direct", "generic"])
def test_xeddsa_key_family(monkeypatch: pytest.MonkeyPatch, lane: str) -> None:
    calls, _ = _capture(monkeypatch, lane)
    assert calls == [
        (ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN, encode_named_curve_parameters("x25519"))
    ], "expected Montgomery setup for X25519"


@pytest.mark.parametrize("lane", ["direct", "generic"])
def test_xeddsa_hash_pair(monkeypatch: pytest.MonkeyPatch, lane: str) -> None:
    _, hashes = _capture(monkeypatch, lane)
    assert len(hashes) == 2 and hashes[0] == hashes[1]
    assert hashes[0] in _HASHES, f"need a defined XEdDSA hash identifier: {hashes}"


@pytest.mark.parametrize("lane", ["direct", "generic"])
def test_xeddsa_no_edwards_requirement(monkeypatch: pytest.MonkeyPatch, lane: str) -> None:
    try:
        calls, hashes = _capture(monkeypatch, lane, edwards=False)
    except pytest.skip.Exception as exc:
        pytest.fail(f"XEdDSA did not reach setup with Montgomery available: {exc}")
    assert len(calls) == 1 and len(hashes) == 2


def test_pure_eddsa_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    calls, hashes = _capture(monkeypatch, "eddsa")
    assert calls == [(ck.CKM_EC_EDWARDS_KEY_PAIR_GEN, encode_named_curve_parameters("ed25519"))]
    assert hashes == [None, None]


def test_width_control() -> None:
    assert _read(mech_ulong(ck.CKM_XEDDSA, int(ck.CKM_SHA512))) == 0x270
