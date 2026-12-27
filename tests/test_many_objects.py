"""Tests with many objects on a token that has room for only some of them."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_LABEL,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_HOST_MEMORY,
    CKR_TOKEN_RESOURCE_EXCEEDED,
)
from pkcs11_check.testcases import _many_objects, test_resource, test_search


class _Token:
    """Holds ``room`` keys. ``hidden`` is the label a search leaves out."""

    def __init__(self, room: int, *, code: int = int(CKR_DEVICE_MEMORY), hidden: str = "") -> None:
        self.room, self.code, self.hidden = room, code, hidden
        self.keys: dict[int, str] = {}
        self.rs = SimpleNamespace(raw=self, sh=1)

    def generate(self, _rs: Any, _bits: int, *, attrs: dict[Any, Any], **_kwargs: Any) -> int:
        if len(self.keys) >= self.room:
            raise CkrAssertionError("refused", self.code, "C_GenerateKey")
        handle = 100 + len(self.keys)
        self.keys[handle] = attrs[CKA_LABEL]
        return handle

    def destroy(self, _raw: Any, _sh: int, handle: int) -> None:
        del self.keys[handle]

    def find(self, *_args: Any, **_kwargs: Any) -> list[int]:
        end = self.hidden or "none"
        return [handle for handle, label in self.keys.items() if not label.endswith(end)]

    def read(self, _raw: Any, _sh: int, handle: int, _attrs: Any) -> dict[Any, Any]:
        return {CKA_LABEL: self.keys[handle]}


def _use(monkeypatch: pytest.MonkeyPatch, token: _Token) -> Any:
    monkeypatch.setattr(_many_objects, "destroy_quietly", token.destroy)
    for module in (test_search, test_resource):
        monkeypatch.setattr(module, "gen_aes_key_or_xfail", token.generate)
        monkeypatch.setattr(module, "find_objects", token.find)
    monkeypatch.setattr(test_search, "find_object_witnesses", token.find)
    monkeypatch.setattr(test_search, "read_attributes", token.read)
    compliance.clear_notes()
    return token.rs


_TESTS = pytest.mark.parametrize(
    "test",
    [
        test_search.TestObjectSearch().test_find_many_objects,
        test_resource.TestBulkOperations().test_100_keys_coexist,
    ],
    ids=["search", "coexist"],
)


@_TESTS
@pytest.mark.parametrize("code", [CKR_DEVICE_MEMORY, CKR_HOST_MEMORY, CKR_TOKEN_RESOURCE_EXCEEDED])
@pytest.mark.parametrize(("room", "notes"), [(1000, 0), (20, 1), (2, 1)])
def test_the_objects_that_fit_are_enough(
    monkeypatch: pytest.MonkeyPatch, test: Any, room: int, notes: int, code: int
) -> None:
    token = _Token(room, code=int(code))
    test(_use(monkeypatch, token))
    texts = [item.description for item in compliance.get_notes()]
    assert len(texts) == notes
    assert all(f"room for {room} of" in text for text in texts)
    assert not token.keys


@_TESTS
@pytest.mark.parametrize("room", [0, 1])
def test_too_few_objects_xfail(monkeypatch: pytest.MonkeyPatch, test: Any, room: int) -> None:
    token = _Token(room)
    with pytest.raises(pytest.xfail.Exception, match=f"room for {room} of"):
        test(_use(monkeypatch, token))
    assert not token.keys


@_TESTS
def test_another_error_stays_a_failure(monkeypatch: pytest.MonkeyPatch, test: Any) -> None:
    token = _Token(20, code=int(CKR_DEVICE_ERROR))
    with pytest.raises(CkrAssertionError):
        test(_use(monkeypatch, token))
    assert not token.keys


@pytest.mark.parametrize(
    ("test", "hidden"),
    [
        (test_search.TestObjectSearch().test_find_many_objects, "bulk-003"),
        (test_resource.TestBulkOperations().test_100_keys_coexist, "-003"),
    ],
    ids=["search", "coexist"],
)
def test_a_missing_object_still_fails(
    monkeypatch: pytest.MonkeyPatch, test: Any, hidden: str
) -> None:
    token = _Token(20, hidden=hidden)
    with pytest.raises(AssertionError):
        test(_use(monkeypatch, token))
    assert not token.keys
