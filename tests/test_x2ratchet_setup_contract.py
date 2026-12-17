"""Check X2RATCHET setup/selector agreement without a provider."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_X2RATCHET_INITIALIZE_PARAMS,
    CK_X2RATCHET_RESPOND_PARAMS,
    CKA_EC_PARAMS,
    CKA_VALUE,
    CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
    CKM_X2RATCHET_INITIALIZE,
    CKM_X2RATCHET_RESPOND,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_MECHANISM_INVALID,
)
from pkcs11_check.testcases import test_double_ratchet as ratchet

# RFC 8410 IDs, not an inversion of the fixture's own lookup.
_CURVE = {bytes.fromhex("06032b656e"): 255, bytes.fromhex("06032b656f"): 448}


@pytest.fixture(autouse=True)
def _clear() -> Iterator[None]:
    C.clear()
    try:
        yield
    finally:
        C.clear()


def _session() -> SimpleNamespace:
    return SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _: True)


@pytest.mark.parametrize(
    ("route", "pairs"),
    [
        ("initialize_derive_generic_secret", 3),
        ("initialize_two_runs_differ", 4),
        ("respond_derive_generic_secret", 3),
        ("respond_derives_x2ratchet_key_type", 3),
    ],
)
@pytest.mark.parametrize(
    ("supported", "reject_second", "selector"),
    [({255}, False, 255), ({448}, False, 448), ({255, 448}, False, 255), ({255, 448}, True, 448)],
)
def test_one_curve_per_derive_case(
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
    route: str,
    pairs: int,
    supported: set[int],
    reject_second: bool,
    selector: int,
) -> None:
    calls: list[int] = []
    derived: list[int] = []
    live: dict[int, int] = {}

    def generate(_raw: Any, _sh: int, mechanism: int, **kwargs: Any) -> tuple[int, int]:
        assert mechanism == CKM_EC_MONTGOMERY_KEY_PAIR_GEN
        (attr,) = kwargs["pub_base"]
        a = attr.attribute
        assert a.type == CKA_EC_PARAMS and a.ulValueLen == 5 and a.pValue
        curve = _CURVE[ctypes.string_at(a.pValue, a.ulValueLen)]
        calls.append(curve)
        if curve not in supported or (reject_second and len(calls) == 2):
            raise CkrAssertionError("CKR_CURVE_NOT_SUPPORTED", int(CKR_CURVE_NOT_SUPPORTED))
        assert all(c == curve for c in live.values()), "previous setup was not discarded"
        pub = 10 * len(calls)
        live[pub] = live[pub + 1] = curve
        return pub, pub + 1

    def derive(
        _raw: Any, _sh: int, base: int, mechanism: int, *, attrs: Any, mech_param: Any
    ) -> int:
        assert len(live) == 2 * pairs
        assert set(live.values()) == {selector}
        ck = mech_param.ck
        assert ck.mechanism == mechanism and ck.pParameter
        if route.startswith("initialize"):
            assert mechanism == CKM_X2RATCHET_INITIALIZE
            assert ck.ulParameterLen == ctypes.sizeof(CK_X2RATCHET_INITIALIZE_PARAMS)
            init = ctypes.cast(
                ck.pParameter, ctypes.POINTER(CK_X2RATCHET_INITIALIZE_PARAMS)
            ).contents
            assert init.eCurve == selector
            used = {
                base,
                init.own_public_identity,
                init.peer_public_identity,
                init.peer_public_prekey,
            }
        else:
            assert mechanism == CKM_X2RATCHET_RESPOND
            assert ck.ulParameterLen == ctypes.sizeof(CK_X2RATCHET_RESPOND_PARAMS)
            resp = ctypes.cast(ck.pParameter, ctypes.POINTER(CK_X2RATCHET_RESPOND_PARAMS)).contents
            assert resp.eCurve == selector
            assert base == resp.own_prekey
            used = {base, resp.own_public_identity, resp.initiator_identity}
        assert used <= live.keys()
        derived.append(base)
        result = 800 + len(derived)
        live[result] = selector
        return result

    def read(_raw: Any, _sh: int, handle: int, _attrs: Any) -> dict[int, bytes]:
        assert handle in live
        return {CKA_VALUE: handle.to_bytes(32, "big")}

    monkeypatch.setattr(ratchet, "gen_keypair", generate)
    monkeypatch.setattr(ratchet, "derive_key", derive)
    monkeypatch.setattr(ratchet, "read_attributes", read)
    monkeypatch.setattr(ratchet, "destroy_quietly", lambda _raw, _sh, h: live.pop(h))
    invoke = getattr(ratchet.TestX2RatchetDerive(), "test_x2ratchet_" + route)
    initial = len(request.node.user_properties)
    invoke(_session(), request)
    assert request.node.user_properties[initial:] == [
        (
            "pkcs11_x2ratchet_setup",
            {"eCurve": selector, "curve": "X448" if selector == 448 else "X25519", "pairs": pairs},
        )
    ]

    assert (
        calls
        == ([255] * (2 if reject_second else 1) if selector == 448 else []) + [selector] * pairs
    )
    assert len(set(derived)) == len(derived) == (2 if pairs == 4 else 1)
    assert not live
    assert not C.get_records()


@pytest.mark.parametrize(
    "cause", ["unavailable", "exception", "incomplete", "reused", "error", "refused"]
)
def test_partial_setup_is_not_a_derive_result(monkeypatch: pytest.MonkeyPatch, cause: str) -> None:
    released: list[int] = []
    attempts = 0

    def generate(*_args: Any, **_kwargs: Any) -> tuple[int, int]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return 1, 2
        if cause == "exception":
            raise ValueError("setup bug")
        if cause == "incomplete":
            return 3, 0
        if cause == "reused":
            return 3, 2
        if cause == "error":
            raise CkrAssertionError("CKR_DEVICE_ERROR", int(CKR_DEVICE_ERROR))
        if cause == "refused":
            raise CkrAssertionError("CKR_MECHANISM_INVALID", int(CKR_MECHANISM_INVALID))
        raise CkrAssertionError("CKR_CURVE_NOT_SUPPORTED", int(CKR_CURVE_NOT_SUPPORTED))

    def unexpected(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("unexpected derive")

    monkeypatch.setattr(ratchet, "gen_keypair", generate)
    monkeypatch.setattr(ratchet, "destroy_quietly", lambda _raw, _sh, h: released.append(h))
    monkeypatch.setattr(ratchet, "derive_key", unexpected)
    invoke = ratchet.TestX2RatchetDerive().test_x2ratchet_initialize_derive_generic_secret
    props: list[tuple[str, Any]] = []
    recorder = SimpleNamespace(node=SimpleNamespace(user_properties=props))
    if cause in {"exception", "error"}:
        error = ValueError if cause == "exception" else CkrAssertionError
        with pytest.raises(
            error, match="setup bug" if cause == "exception" else "CKR_DEVICE_ERROR"
        ):
            invoke(_session(), recorder)
        assert not C.get_records()
    else:
        unavailable = cause in {"unavailable", "refused"}
        with pytest.raises(pytest.xfail.Exception if unavailable else pytest.fail.Exception):
            invoke(_session(), recorder)
        (record,) = C.get_records()
        assert record.reason == ("not_operational" if unavailable else "self_contradiction")
        assert record.mechanism == "CKM_EC_MONTGOMERY_KEY_PAIR_GEN"
        assert record.operation == "C_GenerateKeyPair"
    assert attempts == (3 if cause == "unavailable" else 2)
    assert sorted(released) == ([1, 2, 3] if cause in {"incomplete", "reused"} else [1, 2])
    assert not props
