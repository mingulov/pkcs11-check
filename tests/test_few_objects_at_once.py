"""Tests that keep about ten keys use the ones that fit on a small token."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.classification import get_records
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_DEVICE_ERROR, CKR_DEVICE_MEMORY
from pkcs11_check.testcases import _many_objects, test_errors
from pkcs11_check.testcases.security import test_api_security


class _Token:
    def __init__(self, room: int, code: int = int(CKR_DEVICE_MEMORY), same: bool = False) -> None:
        self.room, self.code, self.same = room, code, same
        self.live: list[int] = []
        self.made = 0

    def _make(self, count: int) -> tuple[int, ...]:
        if len(self.live) + count > self.room:
            raise CkrAssertionError("refused", self.code, "C_GenerateKey")
        self.made += count
        handles = tuple(7 if self.same else 100 + self.made - i for i in range(count))
        self.live.extend(handles)
        return handles

    def key(self, *_a: Any, **_k: Any) -> int:
        return self._make(1)[0]

    def pair(self, *_a: Any, **_k: Any) -> tuple[int, ...]:
        return self._make(2)

    def destroy(self, _raw: Any, _sh: int, handle: int) -> None:
        self.live.remove(handle)


_TESTS = pytest.mark.parametrize(
    "test",
    [
        test_errors.TestKeyLifecycle().test_bulk_key_generation,
        test_errors.TestSessionEdgeCases().test_concurrent_keypair_generation,
        test_api_security.TestAccessControl().test_handle_prediction,
    ],
    ids=["bulk", "pairs", "handles"],
)


def _use(monkeypatch: pytest.MonkeyPatch, token: _Token) -> Any:
    for module in (_many_objects, test_errors, test_api_security):
        monkeypatch.setattr(module, "destroy_quietly", token.destroy)
    monkeypatch.setattr(test_errors, "skip_unless_mechanism", lambda *_a: None)
    monkeypatch.setattr(test_api_security, "_skip_unless_mechanism", lambda *_a: None)
    monkeypatch.setattr(test_api_security, "require_operational_aes_keygen", lambda *_a: None)
    monkeypatch.setattr(test_errors, "gen_aes_key", token.key)
    monkeypatch.setattr(test_errors, "gen_rsa_keypair", token.pair)
    monkeypatch.setattr(test_api_security, "_raw_gen_aes_key", token.key)
    compliance.clear_notes()
    return SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _n: True)


@_TESTS
@pytest.mark.parametrize(("room", "notes"), [(100, 0), (5, 1)])
def test_the_keys_that_fit_are_enough(
    monkeypatch: pytest.MonkeyPatch, test: Any, room: int, notes: int
) -> None:
    token = _Token(room)
    test(_use(monkeypatch, token))
    assert len(compliance.get_notes()) == notes
    assert not token.live


@_TESTS
def test_no_room_for_two_is_said(monkeypatch: pytest.MonkeyPatch, test: Any) -> None:
    token = _Token(1)
    with pytest.raises(pytest.xfail.Exception, match="CKR_DEVICE_MEMORY"):
        test(_use(monkeypatch, token))
    assert not token.live


@_TESTS
def test_another_error_is_not_a_limit(monkeypatch: pytest.MonkeyPatch, test: Any) -> None:
    token = _Token(5, int(CKR_DEVICE_ERROR))
    with pytest.raises((CkrAssertionError, pytest.fail.Exception, pytest.xfail.Exception)) as info:
        test(_use(monkeypatch, token))
    assert "room for" not in str(info.value)
    assert not token.live


def test_two_live_keys_with_one_handle_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    run = test_api_security.TestAccessControl().test_handle_prediction
    with pytest.raises(pytest.fail.Exception, match="handle"):
        run(_use(monkeypatch, _Token(100, same=True)))
    (record,) = get_records()
    assert record.actual_ckr == "1 handles"
