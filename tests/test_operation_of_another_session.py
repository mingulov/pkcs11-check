"""What the tests of an operation in another session say about each answer of a module."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mech_state as tested

_CASES = [("C_DigestUpdate", "digest"), ("C_EncryptUpdate", "encrypt")]


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _run(monkeypatch: pytest.MonkeyPatch, function: str, kind: str, answer: int) -> None:
    """The module starts everything, and gives ``answer`` to ``function`` in a session without."""
    ok = {
        name: lambda *_a: int(ck.CKR_OK)
        for name in ("C_DigestInit", "C_EncryptInit", "C_DigestFinal", "C_EncryptFinal")
    }
    cipher = SimpleNamespace(
        mechanism=ck.CKM_AES_ECB,
        packed=lambda: SimpleNamespace(byref=lambda: None),
    )
    monkeypatch.setattr(tested, "open_alongside", lambda *_a, **_k: 2)
    monkeypatch.setattr(tested, "block_cipher_or_skip", lambda *_a: cipher)
    monkeypatch.setattr(tested, "gen_aes_key_or_xfail", lambda *_a: 7)
    monkeypatch.setattr(tested, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr("pkcs11_check.raw.bootstrap.close_session_quietly", lambda *_a: None)
    raw = SimpleNamespace(**ok, **{function: lambda *_a: int(answer)})
    rs: Any = SimpleNamespace(raw=raw, sh=1, slot_id=0, has_mechanism=lambda _name: True)
    getattr(tested.TestMultiPartCrossSession(), f"test_{kind}_update_from_other_session")(rs)


@pytest.mark.parametrize(("function", "kind"), _CASES)
def test_a_session_without_the_operation_passes(
    monkeypatch: pytest.MonkeyPatch, function: str, kind: str
) -> None:
    _run(monkeypatch, function, kind, ck.CKR_OPERATION_NOT_INITIALIZED)
    assert not classification.get_records()


@pytest.mark.parametrize(("function", "kind"), _CASES)
def test_a_module_without_the_function_is_a_skip(
    monkeypatch: pytest.MonkeyPatch, function: str, kind: str
) -> None:
    with pytest.raises(pytest.skip.Exception, match=f"{function} is not supported by the module"):
        _run(monkeypatch, function, kind, ck.CKR_FUNCTION_NOT_SUPPORTED)


@pytest.mark.parametrize(("function", "kind"), _CASES)
def test_other_answers_fail(monkeypatch: pytest.MonkeyPatch, function: str, kind: str) -> None:
    for answer in (ck.CKR_OK, ck.CKR_FUNCTION_FAILED, ck.CKR_GENERAL_ERROR):
        with pytest.raises((AssertionError, pytest.fail.Exception)):
            _run(monkeypatch, function, kind, answer)
    monkeypatch.setitem(rv.worked_in, function, "a test")
    with pytest.raises(AssertionError):
        _run(monkeypatch, function, kind, ck.CKR_FUNCTION_NOT_SUPPORTED)
