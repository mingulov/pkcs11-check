"""A probe that says "not supported" and then crashes is a crash, not a skipped test."""

from __future__ import annotations

import signal
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from pkcs11_check import classification
from pkcs11_check.testcases import _changed_pin
from pkcs11_check.testcases.security import test_ffi_null_pointer as null_pointer
from pkcs11_check.testcases.security import test_recover_length_boundary as recover
from tests.test_unnamed_refusals import outcome

_CONFIG = SimpleNamespace(
    module="module.so",
    slot=0,
    pin=SecretStr("1234"),
    so_pin=SecretStr("5678"),
    interface="auto",
)
_SESSION = SimpleNamespace(
    has_mechanism=lambda _name: True,
    has_function=lambda _name: False,
    mechanism_flags=lambda _name: 0,
)


def _recover(name: str, **values: Any) -> Callable[[], None]:
    cases = {**vars(recover.TestRecoverInputLengthBoundary)}
    cases |= vars(recover.TestRecoverOutputLengthBoundary)
    return lambda: cases[name](None, _SESSION, _CONFIG, **values)


_CASES = {
    "sign_recover_length": _recover(
        "test_sign_recover_huge_data_len_does_not_crash", data_len=1 << 63
    ),
    "verify_recover_length": _recover(
        "test_verify_recover_huge_signature_len_does_not_crash", sig_len=1 << 63
    ),
    "verify_recover_inflated": _recover("test_verify_recover_inflated_pul_data_len_does_not_crash"),
    "verify_recover_guard": _recover("test_verify_recover_one_byte_output_preserves_guard"),
    "sign_recover_guard": _recover("test_sign_recover_one_byte_output_preserves_guard"),
    "encrypt_message": lambda: (
        null_pointer.TestNullMessageApi().test_encrypt_message_null_plaintext(_SESSION, _CONFIG)
    ),
    "decrypt_message": lambda: (
        null_pointer.TestNullMessageApi().test_decrypt_message_null_ciphertext(_SESSION, _CONFIG)
    ),
    "decapsulate": lambda: null_pointer.TestNullKemApi().test_decapsulate_key_null_ciphertext(
        _CONFIG
    ),
}


def _answer(monkeypatch: pytest.MonkeyPatch, returncode: int) -> None:
    result = SimpleNamespace(
        returncode=returncode,
        stdout="SKIP:setup: CKR_FUNCTION_NOT_SUPPORTED\nnot_supported\n",
        stderr="",
        observation=None,
    )
    for module in (recover, null_pointer):
        monkeypatch.setattr(module, "run_probe", lambda *_a, **_k: result)
    monkeypatch.setattr(null_pointer, "_preflight_aes_key", lambda *_a, **_k: None)

    def skipped(*_args: Any, **_kwargs: Any) -> None:
        pytest.skip("not supported")

    monkeypatch.setattr(recover, "skip_without_function", skipped)


@pytest.mark.parametrize("name", _CASES)
def test_the_crash_counts(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _answer(monkeypatch, -signal.SIGSEGV)
    assert outcome(_CASES[name]) == "fail"
    assert [record.reason for record in classification.get_records()] == ["crash"]


@pytest.mark.parametrize("name", _CASES)
def test_an_orderly_end_is_still_a_skip(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _answer(monkeypatch, 0)
    assert outcome(_CASES[name]) == "skip"


def test_few_tries_left_do_not_hide_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    lines = "flags_rv=0\nlogins_done=1\n"
    result = SimpleNamespace(returncode=-signal.SIGSEGV, stdout=lines, stderr="", observation=None)
    monkeypatch.setattr(_changed_pin, "run_probe", lambda *_a, **_k: result)
    assert _changed_pin.run_null_pin_probe("login_null_pin", _CONFIG, so=False) is result
