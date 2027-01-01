"""The Wycheproof cases about the end of the ChaCha20 counter, against stand-ins of a module."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases.wycheproof import test_wycheproof_chacha_counter as counter
from tests._note_assert import notes_of

_TEXT = bytes(range(100)) + bytes(28)


def _answer(text: bytes, *counters: str) -> bytes:
    """``text`` with the key stream of these counter values, IETF variant, key and nonce zero."""
    stream = b"".join(
        Cipher(algorithms.ChaCha20(bytes(32), bytes.fromhex(counter_value) + bytes(12)), None)
        .encryptor()
        .update(bytes(64))
        for counter_value in counters
    )
    return bytes(a ^ b for a, b in zip(text, stream, strict=False))


_BEFORE, _LAST, _FIRST = "feffffff", "ffffffff", "00000000"
VALID = {
    "tcId": 1,
    "key": bytes(32).hex(),
    "iv": bytes(12).hex(),
    "initialCounter": _BEFORE,
    "msg": _TEXT.hex(),
    "ct": _answer(_TEXT, _BEFORE, _LAST).hex(),
    "result": "valid",
}
# As in the file: no "ct".
INVALID = {
    **{name: value for name, value in VALID.items() if name != "ct"},
    "tcId": 2,
    "msg": bytes(129).hex(),
    "result": "invalid",
}


class _Session:
    raw = object()
    sh = 1
    offered = True

    def has_mechanism(self, name: str) -> bool:
        return self.offered and name == "CHACHA20"


def _run(monkeypatch: pytest.MonkeyPatch, case: dict[str, Any], answer: Any) -> None:
    def call(*_args: Any, **_kwargs: Any) -> bytes:
        if isinstance(answer, int):
            raise CkrAssertionError("C_Encrypt", answer)
        return bytes(answer(_args[4]))

    monkeypatch.setattr(counter, "import_secret_key_negotiated", lambda *_a, **_k: 1)
    monkeypatch.setattr(counter, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(counter, "encrypt_single", call)
    monkeypatch.setattr(counter, "decrypt_single", call)
    counter.test_chacha20_counter(_Session(), case)


def _right(data: bytes) -> bytes:
    return _answer(data, _BEFORE, _LAST, _FIRST)


def test_right_answers_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    _run(monkeypatch, VALID, _right)


def test_a_key_stream_used_twice_is_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, VALID, lambda data: _answer(data, _BEFORE, _BEFORE))


def test_a_refused_last_block_is_an_expected_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """The standard does not say that a module must take it."""
    with pytest.raises(pytest.xfail.Exception):
        _run(monkeypatch, VALID, int(CKR_DATA_LEN_RANGE))


def test_a_refusal_after_the_last_block_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run(monkeypatch, INVALID, int(CKR_DATA_LEN_RANGE))


@pytest.mark.parametrize("case", [VALID, INVALID], ids=["valid", "invalid"])
def test_a_variant_that_the_module_does_not_have_is_no_pass(
    monkeypatch: pytest.MonkeyPatch, case: dict[str, Any]
) -> None:
    """Such a refusal says nothing about the end of the counter."""
    with pytest.raises(pytest.xfail.Exception):
        _run(monkeypatch, case, int(CKR_MECHANISM_PARAM_INVALID))


def test_a_module_that_goes_on_after_the_last_block_is_noted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No deviation: PKCS#11 has the rule for AES-CTR only."""
    (text,) = notes_of(_run, monkeypatch, INVALID, _right)
    assert "after the last value" in text


@pytest.mark.parametrize("case", [VALID, INVALID], ids=["valid", "invalid"])
def test_a_device_error_is_no_refusal(
    monkeypatch: pytest.MonkeyPatch, case: dict[str, Any]
) -> None:
    with pytest.raises((pytest.fail.Exception, CkrAssertionError)):
        _run(monkeypatch, case, int(CKR_DEVICE_ERROR))


def test_a_module_without_the_mechanism_is_a_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_Session, "offered", False)
    with pytest.raises(pytest.skip.Exception):
        _run(monkeypatch, VALID, _right)


def test_every_case_of_the_file_is_a_test() -> None:
    if not counter.VECTOR_FILE.exists():
        pytest.skip("no Wycheproof data (run `pkcs11-check fetch-data wycheproof`)")
    assert len(counter.CASES) == 42
    assert {len(bytes.fromhex(case["iv"])) for case in counter.CASES} == {12, 24}
