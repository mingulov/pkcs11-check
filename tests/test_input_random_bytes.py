"""Tests for the RNG-less-token input helper (fw#126).

``input_random_bytes`` serves tests that only need random input (IVs,
nonces, payloads): on a token without ``CKF_RNG`` it returns host bytes
plus a run note instead of failing setup; a ``CKR_RANDOM_NO_RNG`` from a
token that advertises ``CKF_RNG`` stays a finding (no fallback).
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKF_RNG,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
)


@pytest.fixture(autouse=True)
def _isolate_notes() -> Any:
    clear_notes()
    yield
    clear_notes()


class _ScriptedRaw:
    """Fake module with a scripted RNG refusal and token flags."""

    def __init__(
        self,
        *,
        flags: int | None,
        rng_rv: int,
        fill: bytes = b"",
        token_info_rv: int = int(CKR_OK),
    ) -> None:
        self.flags = flags
        self.rng_rv = rng_rv
        self.token_info_rv = token_info_rv
        self.fill = fill
        self.generate_calls = 0
        self.token_info_calls = 0
        self.token_info_slot: int | None = None

    def C_GetTokenInfo(self, slot_id: int, info: Any) -> int:  # noqa: N802
        self.token_info_calls += 1
        self.token_info_slot = slot_id
        if self.flags is not None:
            info._obj.flags = self.flags
        return self.token_info_rv

    def C_GenerateRandom(self, _sh: int, buf: Any, length: int) -> int:  # noqa: N802
        self.generate_calls += 1
        if self.rng_rv == int(CKR_OK):
            pattern = self.fill or bytes(range(256))
            for i in range(length):
                buf[i] = pattern[i % len(pattern)]
        return self.rng_rv


def _context(slot_id: int = 7) -> SimpleNamespace:
    return SimpleNamespace(slot_id=slot_id)


def test_no_rng_token_returns_host_bytes_with_note() -> None:
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_RANDOM_NO_RNG))
    data, from_host = recipes.input_random_bytes(raw, 1, 32, context=_context())
    assert from_host is True
    assert len(data) == 32
    assert raw.token_info_slot == 7
    notes = get_notes()
    assert len(notes) == 1
    assert "os.urandom" in notes[0].description
    assert "CKF_RNG" in notes[0].description
    assert notes[0].level.value == "standard"
    assert notes[0].reference == "pkcs11-check#126"


@pytest.mark.parametrize("refusal", [CKR_RANDOM_NO_RNG, CKR_FUNCTION_NOT_SUPPORTED])
def test_unwritten_flag_preserves_uncertainty_and_exact_rng_refusal(refusal: int) -> None:
    raw = _ScriptedRaw(flags=None, rng_rv=int(refusal))
    data, from_host = recipes.input_random_bytes(raw, 1, 16, context=_context())
    assert from_host and len(data) == 16
    (notice,) = get_notes()
    assert "CKF_RNG could not be established" in notice.description
    assert ckr_name(refusal) in notice.description
    assert raw.token_info_calls == 2
    assert get_records() == []


def test_host_bytes_come_from_os_urandom(monkeypatch: pytest.MonkeyPatch) -> None:
    sentinel = bytes((i * 31 + 7) % 256 for i in range(32))
    monkeypatch.setattr(recipes.os, "urandom", lambda n: sentinel[:n])
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_RANDOM_NO_RNG))
    data, from_host = recipes.input_random_bytes(raw, 1, 32, context=_context())
    assert from_host is True
    assert data == sentinel


def test_host_note_recorded_once_per_test() -> None:
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_RANDOM_NO_RNG))
    ctx = _context()
    recipes.input_random_bytes(raw, 1, 16, context=ctx)
    recipes.input_random_bytes(raw, 1, 16, context=ctx)
    assert len(get_notes()) == 1


def test_no_rng_function_not_supported_falls_back() -> None:
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_FUNCTION_NOT_SUPPORTED))
    data, from_host = recipes.input_random_bytes(raw, 1, 16, context=_context())
    assert from_host is True
    assert len(data) == 16
    assert len(get_notes()) == 1


def test_advertised_but_refusing_is_finding_without_fallback() -> None:
    raw = _ScriptedRaw(flags=int(CKF_RNG), rng_rv=int(CKR_RANDOM_NO_RNG))
    with pytest.raises(pytest.xfail.Exception, match="CKF_RNG is set"):
        recipes.input_random_bytes(raw, 1, 32, context=_context())
    assert get_notes() == []
    records = get_records()
    assert len(records) == 1
    assert records[0].reason == "not_operational"
    assert records[0].label == "CKF_RNG"
    assert records[0].operation == "C_GenerateRandom"
    assert records[0].actual_ckr == "CKR_RANDOM_NO_RNG"


def test_advertised_fns_refusal_is_finding() -> None:
    raw = _ScriptedRaw(flags=int(CKF_RNG), rng_rv=int(CKR_FUNCTION_NOT_SUPPORTED))
    with pytest.raises(pytest.xfail.Exception, match="CKF_RNG is set"):
        recipes.input_random_bytes(raw, 1, 32, context=_context())
    assert get_notes() == []


def test_capable_token_delegates_byte_identically() -> None:
    fill = bytes((i * 7 + 3) % 256 for i in range(64))
    direct = _ScriptedRaw(flags=int(CKF_RNG), rng_rv=int(CKR_OK), fill=fill)
    via_helper = _ScriptedRaw(flags=int(CKF_RNG), rng_rv=int(CKR_OK), fill=fill)
    expected = recipes.generate_random(direct, 1, 64)
    data, from_host = recipes.input_random_bytes(via_helper, 1, 64, context=_context())
    assert from_host is False
    assert data == expected
    assert via_helper.token_info_calls == 0
    assert via_helper.generate_calls == 1
    assert get_notes() == []
    assert get_records() == []


def test_other_errors_raise_without_flag_query_or_note() -> None:
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_DEVICE_ERROR))
    with pytest.raises(CkrAssertionError, match="CKR_DEVICE_ERROR"):
        recipes.input_random_bytes(raw, 1, 16, context=_context())
    assert raw.token_info_calls == 0
    assert get_notes() == []
    assert get_records() == []


def test_failed_token_info_raises_without_fallback_note_or_finding() -> None:
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_RANDOM_NO_RNG), token_info_rv=int(CKR_DEVICE_ERROR))
    with pytest.raises(CkrAssertionError, match="CKR_DEVICE_ERROR"):
        recipes.input_random_bytes(raw, 1, 32, context=_context())
    assert raw.token_info_calls == 1
    assert get_notes() == []
    assert get_records() == []


def test_success_without_flag_uses_token_bytes() -> None:
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_OK), fill=b"\xab")
    data, from_host = recipes.input_random_bytes(raw, 1, 8, context=_context())
    assert from_host is False
    assert data == b"\xab" * 8
    assert raw.token_info_calls == 0
    assert get_notes() == []


def test_helper_signature_pins_keyword_only_context() -> None:
    assert callable(recipes.input_random_bytes)
    assert "input_random_bytes" in recipes.__all__
    params = inspect.signature(recipes.input_random_bytes).parameters
    assert list(params) == ["raw", "session", "length", "context"]
    assert params["context"].kind is inspect.Parameter.KEYWORD_ONLY
