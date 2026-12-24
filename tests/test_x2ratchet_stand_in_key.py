"""A generic secret is no X2RATCHET key: refusing it is the correct answer."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_double_ratchet as tdr


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


def _run(
    monkeypatch: pytest.MonkeyPatch, name: str, rv: int, decrypt_rv: int | None = None
) -> None:
    """Run ``name`` on a module that answers C_EncryptInit and C_DecryptInit so."""

    def operation(function: str, answer: int) -> Any:
        def call(*_args: Any, **_kwargs: Any) -> bytes:
            if answer != ck.CKR_OK:
                raise CkrAssertionError("refused", answer, function)
            return b"something else"

        return call

    monkeypatch.setattr(tdr, "encrypt_single", operation("C_EncryptInit", rv))
    second = rv if decrypt_rv is None else decrypt_rv
    monkeypatch.setattr(tdr, "decrypt_single", operation("C_DecryptInit", second))
    monkeypatch.setattr(tdr, "_create_generic_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(tdr, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    getattr(tdr.TestX2RatchetEncrypt(), name)(rs)


STAND_IN_TESTS = [
    "test_x2ratchet_encrypt_basic",
    "test_x2ratchet_encrypt_ciphertext_not_plaintext",
    "test_x2ratchet_decrypt_basic",
    "test_x2ratchet_encrypt_decrypt_roundtrip",
]


@pytest.mark.parametrize("name", STAND_IN_TESTS)
def test_a_refused_key_passes(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _run(monkeypatch, name, ck.CKR_KEY_TYPE_INCONSISTENT)
    assert not classification.get_records()


@pytest.mark.parametrize("name", STAND_IN_TESTS)
def test_a_key_with_the_right_is_not_refused_as_unpermitted(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    with pytest.raises(CkrAssertionError):
        _run(monkeypatch, name, ck.CKR_KEY_FUNCTION_NOT_PERMITTED)


@pytest.mark.parametrize(
    "refusal",
    [ck.CKR_KEY_TYPE_INCONSISTENT, ck.CKR_KEY_FUNCTION_NOT_PERMITTED, ck.CKR_DATA_INVALID],
)
def test_a_key_taken_for_encryption_is_not_refused_for_decryption(
    monkeypatch: pytest.MonkeyPatch, refusal: int
) -> None:
    with pytest.raises(CkrAssertionError):
        _run(monkeypatch, "test_x2ratchet_encrypt_decrypt_roundtrip", ck.CKR_OK, refusal)


def test_a_decrypted_stub_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, "test_x2ratchet_decrypt_basic", ck.CKR_OK)
    (record,) = classification.get_records()
    assert (record.reason, record.mechanism) == ("accepted_invalid", "CKM_X2RATCHET_DECRYPT")


def test_another_clean_refusal_of_the_stub_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(monkeypatch, "test_x2ratchet_decrypt_basic", ck.CKR_FUNCTION_FAILED)
