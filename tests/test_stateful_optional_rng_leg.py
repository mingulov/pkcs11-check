"""A lifecycle regression is not a requirement that a token implement RNG."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_TOKEN_INFO,
    CKA_KEY_TYPE,
    CKF_RNG,
    CKK_AES,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
)
from pkcs11_check.testcases import test_stateful as stateful


class _Ledger:
    """Only inert test data and a deterministic sequence of lifecycle observations."""

    def __init__(self, rv: int, flags: int, info_rv: int) -> None:
        self.rv, self.flags, self.info_rv = rv, flags, info_rv
        self.seen: list[object] = []

    def draw(self, session: int, buffer: Any, length: int) -> int:
        self.seen.append(("draw", session, length))
        if self.rv == int(CKR_OK):
            for i in range(length):
                buffer[i] = i % 256
        return self.rv

    def token_info(self, slot: int, out: Any) -> int:
        self.seen.append(("flags", slot))
        if self.info_rv == int(CKR_OK):
            ctypes.cast(out, ctypes.POINTER(CK_TOKEN_INFO)).contents.flags = self.flags
        return self.info_rv


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    clear_notes()
    yield
    clear_notes()


@pytest.mark.parametrize(
    ("mode", "rv", "flags", "info_rv", "expected_error", "needs_flags", "diagnostic"),
    [
        ("available", CKR_OK, CKF_RNG, CKR_OK, None, False, None),
        ("absent", CKR_RANDOM_NO_RNG, 0, CKR_OK, None, True, "CKR_RANDOM_NO_RNG"),
        (
            "unsupported",
            CKR_FUNCTION_NOT_SUPPORTED,
            0,
            CKR_OK,
            None,
            True,
            "CKR_FUNCTION_NOT_SUPPORTED",
        ),
        ("contradiction", CKR_RANDOM_NO_RNG, CKF_RNG, CKR_OK, CKR_RANDOM_NO_RNG, True, None),
        ("broken", CKR_DEVICE_ERROR, 0, CKR_OK, CKR_DEVICE_ERROR, False, None),
        ("unknown", CKR_RANDOM_NO_RNG, 0, CKR_DEVICE_ERROR, CKR_DEVICE_ERROR, True, None),
    ],
    ids=[
        "available",
        "clean-absence",
        "unsupported",
        "advertised-refusal",
        "device-error",
        "no-metadata",
    ],
)
def test_stateful_keeps_digest_after_only_proven_optional_rng_absence(
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    rv: int,
    flags: int,
    info_rv: int,
    expected_error: int | None,
    needs_flags: bool,
    diagnostic: str | None,
) -> None:
    ledger = _Ledger(int(rv), int(flags), int(info_rv))
    raw = SimpleNamespace(C_GenerateRandom=ledger.draw, C_GetTokenInfo=ledger.token_info)
    rs = SimpleNamespace(raw=raw, sh=29, slot_id=7, has_mechanism=lambda name: name == "SHA256")
    keys = iter(range(31, 36))
    events: list[tuple[str, int]] = []
    monkeypatch.setattr(stateful, "require_operational_aes_keygen", lambda _rs: None)
    monkeypatch.setattr(stateful, "_gen_stateful_aes_key", lambda _rs, attrs: next(keys))
    monkeypatch.setattr(stateful, "encrypt_single", lambda _raw, _sh, _key, _m, b: b[::-1])
    monkeypatch.setattr(stateful, "decrypt_single", lambda _raw, _sh, _key, _m, b: b[::-1])
    monkeypatch.setattr(stateful, "read_attributes", lambda *_args: {CKA_KEY_TYPE: CKK_AES})
    monkeypatch.setattr(
        stateful, "destroy_quietly", lambda _raw, _sh, key: events.append(("destroy", key))
    )

    def digest(_raw: Any, session: int, _mechanism: int, data: bytes) -> bytes:
        assert data == b"stateful test"
        events.append(("digest", session))
        return bytes(32)

    monkeypatch.setattr(stateful, "digest_single", digest)
    if expected_error is None:
        stateful.test_generate_use_destroy_cycle(rs)
        assert events.count(("digest", 29)) == 1, mode
    else:
        with pytest.raises(CkrAssertionError) as err:
            stateful.test_generate_use_destroy_cycle(rs)
        assert err.value.rv == int(expected_error), mode
        assert ("digest", 29) not in events, mode
    assert [k for kind, k in events if kind == "destroy"] == list(range(31, 36)), mode
    assert ledger.seen == [("draw", 29, 32)] + ([("flags", 7)] if needs_flags else []), mode
    notes = get_notes()
    assert len(notes) == int(diagnostic is not None), mode
    if diagnostic is not None:
        assert diagnostic in notes[0].description and "not applicable" in notes[0].description
