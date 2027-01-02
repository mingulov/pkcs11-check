"""A file that keeps its keys gives them back to a token that has no room for one more."""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import (
    _kept_keys,
    _signature_schemes,
    test_async_sessions,
    test_mech_attribute,
    test_message_misuse,
    test_misused_keys,
    test_signature_families,
    test_signature_key_sizes,
)
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._kept import kept_fixture
from pkcs11_check.testcases._kept_keys import KeptKeys
from pkcs11_check.testcases._signature_schemes import FAMILIES, SigningKey


class _Token:
    """Has room for ``room`` objects. A key pair needs two."""

    def __init__(self, room: int, code: int = ck.CKR_DEVICE_MEMORY) -> None:
        self.room, self.code = room, code
        self.objects: set[int] = set()
        self.made = self.asked = 0
        self.signed_with: list[int] = []

    def pair(self) -> tuple[int, int]:
        self.asked += 1
        if len(self.objects) + 2 > self.room:
            raise CkrAssertionError("no room", self.code, "C_GenerateKeyPair")
        self.made += 2
        self.objects |= {self.made, self.made + 1}
        return self.made, self.made + 1

    def destroy(self, _raw: Any, _sh: int, handle: int) -> None:
        self.objects.remove(handle)

    def sign(self, _raw: Any, _sh: int, key: int, *_args: Any, **_kwargs: Any) -> bytes:
        assert key in self.objects
        self.signed_with.append(key)
        return bytes([key])


class _Holder:
    """What opens the session of a test file, and opens it again after a test closed it."""

    reopen_count = 1


@pytest.fixture
def keys(monkeypatch: pytest.MonkeyPatch) -> Callable[[_Token], KeptKeys]:
    def of(token: _Token) -> KeptKeys:
        def make(_rs: Any, _family: str, _scheme: Any) -> SigningKey:
            return SigningKey(*token.pair(), 1, lambda *_args: None)

        monkeypatch.setattr(_signature_schemes, "_make_key", make)
        monkeypatch.setattr(
            _signature_schemes, "_pair_that_must_not_sign", lambda *_args: token.pair()
        )
        monkeypatch.setattr(_signature_schemes, "sign_single", token.sign)
        monkeypatch.setattr(_kept_keys, "destroy_quietly", token.destroy)
        kept = KeptKeys()
        _next_test(kept)
        return kept

    return of


def _next_test(kept: KeptKeys, session: int = 1) -> None:
    kept.use(SimpleNamespace(raw=None, sh=session), lambda: session)


_ECDSA, _EDDSA, _ML_DSA = (FAMILIES[name][0] for name in ("ECDSA", "EDDSA", "ML_DSA"))


def test_a_token_with_room_keeps_all(keys: Any) -> None:
    token = _Token(100)
    kept = keys(token)
    first = kept.key(_ECDSA)
    for scheme in (_EDDSA, _ML_DSA, _ECDSA):
        _next_test(kept)
        kept.key(scheme)
    assert kept.key(_ECDSA) is first
    assert token.asked == 3
    assert len(token.objects) == 6


@pytest.mark.parametrize("code", NO_ROOM_RVS)
def test_the_keys_of_earlier_tests_are_given_back(keys: Any, code: int) -> None:
    token = _Token(4, code)
    kept = keys(token)
    for scheme in (_ECDSA, _EDDSA, _ML_DSA, _ECDSA):
        _next_test(kept)
        assert kept.key(scheme).sign in token.objects
    _next_test(kept)
    assert set(kept.pair_that_must_not_sign("RSA")) <= token.objects
    _next_test(kept)
    kept.key(_ECDSA)
    _next_test(kept)
    assert set(kept.pair_that_must_not_sign("ECDSA")) <= token.objects


def test_the_keys_of_this_test_stay(keys: Any) -> None:
    token = _Token(4)
    kept = keys(token)
    kept.key(_ECDSA)
    kept.key(_EDDSA)
    with pytest.raises(CkrAssertionError, match="no room"):
        kept.key(_ML_DSA)
    assert len(token.objects) == 4
    assert token.asked == 3


def test_a_new_key_makes_its_own_signatures(keys: Any) -> None:
    token = _Token(2)
    kept = keys(token)
    old = kept.signature(_ECDSA, b"data")
    assert kept.signature(_ECDSA, b"data") == old
    _next_test(kept)
    kept.key(_EDDSA)
    _next_test(kept)
    assert kept.signature(_ECDSA, b"data") != old
    assert len(token.signed_with) == 2


def test_another_refusal_costs_no_key(keys: Any) -> None:
    token = _Token(2, ck.CKR_FUNCTION_FAILED)
    kept = keys(token)
    kept.key(_ECDSA)
    _next_test(kept)
    with pytest.raises(CkrAssertionError):
        kept.key(_EDDSA)
    assert len(token.objects) == 2
    assert token.asked == 2


def test_handles_of_a_closed_session_are_not_destroyed(keys: Any) -> None:
    token = _Token(2)
    kept = keys(token)
    kept.key(_ECDSA)
    _next_test(kept, session=2)
    assert not kept.give_back()
    assert len(token.objects) == 2


def test_the_keys_of_the_asynchronous_tests() -> None:
    """The value of a secret key is kept beside its handle."""
    assert _kept_keys._handles((7, b"value")) == {7}
    assert _kept_keys._handles((7, None)) == {7}
    assert issubclass(test_async_sessions.Kit, KeptKeys)


def test_each_file_has_its_own_keys_and_each_test_its_session() -> None:
    """A later file of the same run may get the same handles again."""
    fixture = kept_fixture(KeptKeys).__wrapped__
    rs = SimpleNamespace(sh=1)
    first, second = _Holder(), _Holder()
    kept = fixture(rs, first)
    assert kept._once("key", lambda: (7,)) == (7,)
    assert fixture(rs, first) is kept
    assert kept._once("key", lambda: (8,)) == (7,)
    first.reopen_count += 1
    assert kept._once("key", lambda: (8,)) == (8,)
    assert fixture(rs, second)._once("key", lambda: (9,)) == (9,)


@pytest.mark.parametrize(
    ("module", "name"),
    [
        (test_async_sessions, "any_kit"),
        (test_mech_attribute, "parameters"),
        (test_message_misuse, "signer"),
        (test_misused_keys, "keys"),
        (test_signature_families, "signer"),
        (test_signature_key_sizes, "pairs"),
    ],
)
def test_all_files_keep_their_keys_in_the_same_way(module: Any, name: str) -> None:
    assert getattr(module, name).__wrapped__.__qualname__.startswith("kept_fixture.")
