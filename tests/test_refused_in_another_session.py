"""A refused request in one session and the operation of another one."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_KEY_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import test_concurrent_sessions as tested
from pkcs11_check.testcases._block_cipher import AES_ECB

KEY = 7
OWN, OTHER = 1, 2


@pytest.fixture(autouse=True)
def _no_records() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


class _Token:
    """Two sessions and one key. ``fault`` runs at every refused request."""

    def __init__(self, fault: Callable[[_Token], None] = lambda _token: None) -> None:
        self.active: dict[int, int] = {}
        self.fault = fault
        self.mask = 0x5A
        self.accepts_everything = False
        self.multipart = True

    def _refuse(self, rv: int) -> int:
        if self.accepts_everything:
            return int(CKR_OK)
        self.fault(self)
        return int(rv)

    def C_EncryptInit(self, session: int, _mechanism: Any, key: int) -> int:  # noqa: N802
        if key != KEY:
            return self._refuse(CKR_KEY_HANDLE_INVALID)
        self.active[session] = 0
        return int(CKR_OK)

    def C_DecryptInit(self, session: int, _mechanism: Any, _key: int) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_Decrypt(self, *_args: Any) -> int:  # noqa: N802
        return self._refuse(CKR_ENCRYPTED_DATA_LEN_RANGE)

    def C_EncryptUpdate(  # noqa: N802
        self, session: int, data: Any, size: int, out: Any, out_size: Any
    ) -> int:
        if session not in self.active or not self.multipart:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        for at in range(size):
            out[at] = data[at] ^ self.mask
        out_size._obj.value = size
        return int(CKR_OK)

    def C_EncryptFinal(self, session: int, _out: Any, out_size: Any) -> int:  # noqa: N802
        if self.active.pop(session, None) is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        out_size._obj.value = 0
        return int(CKR_OK)


def _run(monkeypatch: pytest.MonkeyPatch, token: _Token) -> None:
    rs = SimpleNamespace(raw=token, sh=OWN, slot_id=0, has_mechanism=lambda _name: True)
    monkeypatch.setattr(tested, "block_cipher_or_skip", lambda _rs: AES_ECB)
    monkeypatch.setattr(tested, "gen_aes_key_or_xfail", lambda *_args, **_more: KEY)
    monkeypatch.setattr(tested, "_open_second_session", lambda _rs, **_more: OTHER)
    monkeypatch.setattr(tested, "close_session_quietly", lambda *_args: None)
    monkeypatch.setattr(tested, "destroy_quietly", lambda *_args: None)
    tested.TestRefusedRequestElsewhere().test_an_operation_goes_on_after_a_refused_request(rs)


def test_a_module_with_separate_sessions_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run(monkeypatch, _Token())


def test_a_refusal_that_ends_every_operation(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception, match="ended .*CKR_OPERATION_NOT_INITIALIZED"):
        _run(monkeypatch, _Token(lambda token: token.active.clear()))
    assert classification.get_records()[-1].reason == "self_contradiction"


def test_a_refusal_that_changes_the_result(monkeypatch: pytest.MonkeyPatch) -> None:
    def other_mask(token: _Token) -> None:
        token.mask = 0x33

    with pytest.raises(pytest.fail.Exception, match="another result"):
        _run(monkeypatch, _Token(other_mask))
    assert classification.get_records()[-1].reason == "wrong_result"


@pytest.mark.parametrize("what", ["multipart", "accepts_everything"])
def test_nothing_is_said_without_a_control(monkeypatch: pytest.MonkeyPatch, what: str) -> None:
    """No operation in two parts, or no request that is refused: other tests judge that."""
    token = _Token(lambda token: token.active.clear())
    setattr(token, what, what == "accepts_everything")
    with pytest.raises(pytest.skip.Exception):
        _run(monkeypatch, token)


def test_an_undefined_code_of_the_control_is_no_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token()
    monkeypatch.setattr(token, "C_EncryptUpdate", lambda *_args: 0x7777)
    with pytest.raises(pytest.fail.Exception, match="0x00007777"):
        _run(monkeypatch, token)
