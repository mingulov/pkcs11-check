"""Recheck metadata used for skip decisions when discovery context changes."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import fixtures
from pkcs11_check.core.loader import P11Module
from pkcs11_check.raw import recipes
from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_DERIVE,
    CKF_ENCRYPT,
    CKM_AES_CBC,
    CKM_HKDF_DATA,
    CKM_SHA256,
    CKR_OK,
)
from pkcs11_check.testcases.conftest import skip_unless_mechanism, skip_unless_mechanism_flag


@pytest.fixture(autouse=True)
def _cold_start(monkeypatch: pytest.MonkeyPatch) -> None:
    # Initial isolation only. No reset in the action under test.
    monkeypatch.setattr(fixtures, "_MECHANISM_CACHE", None, raising=False)
    monkeypatch.setattr(fixtures, "_MECHANISM_ID_CACHE", None, raising=False)
    monkeypatch.setattr(fixtures, "_MECH_INFO_CACHE", {}, raising=False)


def _eligible(module: P11Module, slot: int, check: str) -> bool:
    session = fixtures.RawSession(raw=module.raw, sh=17, slot_id=slot)
    try:
        if check == "name":
            skip_unless_mechanism(session, "HKDF_DATA")
        elif check == "id":
            skip_unless_mechanism_flag(session, int(CKM_HKDF_DATA), int(CKF_DERIVE))
        elif check == "flag":
            skip_unless_mechanism_flag(session, "AES_CBC", int(CKF_ENCRYPT))
        else:
            raise AssertionError(check)
    except pytest.skip.Exception:
        return False
    return True


@pytest.mark.parametrize(
    ("check", "transition", "before", "after"),
    [
        pytest.param("name", "reload", False, True, id="added"),
        pytest.param("name", "reload", True, False, id="removed"),
        pytest.param("id", "reload", False, True, id="id-added"),
        pytest.param("flag", "reload", False, True, id="flag-on"),
        pytest.param("flag", "reload", True, False, id="flag-off"),
        pytest.param("name", "slot", False, True, id="new-slot"),
        pytest.param("flag", "slot", True, False, id="slot-info-control"),
        pytest.param("name", "reload", True, True, id="stable-list"),
        pytest.param("flag", "reload", False, False, id="stable-info"),
    ],
)
def test_current_advertisement_controls_selection(
    monkeypatch: pytest.MonkeyPatch, check: str, transition: str, before: bool, after: bool
) -> None:
    raw = SimpleNamespace(C_Finalize=lambda _x: CKR_OK, C_Initialize=lambda _x: CKR_OK)
    module = P11Module(Path("synthetic"), raw)

    def supports(slot: int) -> bool:
        return after if module.reinit_count or slot == 4 else before

    def mechanisms(_raw: Any, slot: int) -> list[int]:
        if check == "flag":
            return [int(CKM_AES_CBC)]
        return [int(CKM_AES_CBC)] + ([int(CKM_HKDF_DATA)] if supports(slot) else [])

    def info(_raw: Any, slot: int, mechanism: int) -> dict[str, int]:
        if mechanism == CKM_HKDF_DATA:
            assert supports(slot)
            return {"flags": int(CKF_DERIVE)}
        assert mechanism == CKM_AES_CBC
        return {"flags": int(CKF_DECRYPT) | (int(CKF_ENCRYPT) if supports(slot) else 0)}

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)
    monkeypatch.setattr(recipes, "get_mechanism_info", info)
    assert _eligible(module, 3, check) is before
    if transition == "reload":
        module.reinitialize()
        assert module.reinit_count == 1
    slot = 4 if transition == "slot" else 3
    assert _eligible(module, slot, check) is after, "selection reused stale metadata"


def test_stable_context_reuses_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    module = P11Module(Path("synthetic"), SimpleNamespace())
    observed: list[str] = []

    def mechanisms(_raw: Any, slot: int) -> list[int]:
        observed.append("list")
        return [int(CKM_AES_CBC)]

    def info(_raw: Any, slot: int, mechanism: int) -> dict[str, int]:
        observed.append("info")
        return {"flags": int(CKF_ENCRYPT)}

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)
    monkeypatch.setattr(recipes, "get_mechanism_info", info)
    for _ in range(3):
        assert _eligible(module, 3, "flag")
    assert observed == ["list", "info"]


def test_paused_mechanism_fetch_does_not_publish_under_other_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_a = SimpleNamespace()
    raw_b = SimpleNamespace()
    session_a = fixtures.RawSession(raw=raw_a, sh=1, slot_id=3)
    session_b = fixtures.RawSession(raw=raw_b, sh=1, slot_id=4)
    paused = {"done": False}

    def mechanisms(_raw: Any, slot: int) -> list[int]:
        if slot == 3 and not paused["done"]:
            paused["done"] = True
            _ = session_b.mechanisms  # B switches the shared context mid-fetch
            return [int(CKM_AES_CBC)]
        return [int(CKM_SHA256)]

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)
    assert "AES_CBC" in session_a.mechanisms
    assert "SHA256" not in session_a.mechanisms
    fresh_b = fixtures.RawSession(raw=raw_b, sh=2, slot_id=4)
    assert "SHA256" in fresh_b.mechanisms
    assert "AES_CBC" not in fresh_b.mechanisms


def test_paused_info_fetch_does_not_publish_under_other_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_a = SimpleNamespace()
    raw_b = SimpleNamespace()
    session_a = fixtures.RawSession(raw=raw_a, sh=1, slot_id=3)
    session_b = fixtures.RawSession(raw=raw_b, sh=1, slot_id=3)
    paused = {"done": False}
    seen_b: dict[str, bool] = {}

    def mechanisms(_raw: Any, _slot: int) -> list[int]:
        return [int(CKM_AES_CBC)]

    def info(raw: Any, _slot: int, mechanism: int) -> dict[str, int]:
        assert mechanism == CKM_AES_CBC
        if raw is raw_a and not paused["done"]:
            paused["done"] = True
            seen_b["value"] = session_b.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT))
            return {"flags": int(CKF_ENCRYPT)}
        assert raw is raw_b
        return {"flags": 0}

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)
    monkeypatch.setattr(recipes, "get_mechanism_info", info)
    assert session_a.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT)) is True
    assert seen_b["value"] is False
    fresh_b = fixtures.RawSession(raw=raw_b, sh=2, slot_id=3)
    assert fresh_b.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT)) is False
