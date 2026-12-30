"""Tests with many objects on a token that has room for only some of them."""

from __future__ import annotations

import itertools
from types import MethodType, SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_LABEL,
    CKO_SECRET_KEY,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_HOST_MEMORY,
    CKR_TOKEN_RESOURCE_EXCEEDED,
)
from pkcs11_check.testcases import _many_objects, test_resource, test_search
from tests._scripted_objects import ObjectStore, session, ulong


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
    names = map("bulk-{:03d}".format, itertools.count())
    monkeypatch.setattr(test_search, "new_object_label", lambda: next(names))
    token = _Token(20, hidden=hidden)
    with pytest.raises(AssertionError):
        test(_use(monkeypatch, token))
    assert not token.keys


class _Store(ObjectStore):
    """Has an old secret key. A search for a class leaves out the key named ``lost``."""

    def __init__(self, lost: str = "none", *, renumbers: bool = False) -> None:
        super().__init__()
        self.lost, self.renumbers = lost, renumbers
        self.objects[7] = self._secret_key("an old key")

    @staticmethod
    def _secret_key(label: str) -> dict[int, bytes]:
        return {int(CKA_CLASS): ulong(CKO_SECRET_KEY), int(CKA_LABEL): label.encode()}

    def make(self, label: str) -> int:
        self._next_handle += 1
        self.objects[self._next_handle] = self._secret_key(label)
        return self._next_handle

    def matches(self, wanted: dict[int, bytes]) -> list[int]:
        if int(CKA_LABEL) in wanted:
            return super().matches(wanted)
        if self.renumbers:
            self.objects |= {number + 5000: each for number, each in self.objects.items()}
            return [number for number in super().matches(wanted) if number > 5000]
        end = self.lost.encode()
        return [
            number
            for number in super().matches(wanted)
            if not self.objects[number][int(CKA_LABEL)].endswith(end)
        ]


def _coexist(monkeypatch: pytest.MonkeyPatch, store: _Store) -> None:
    monkeypatch.setattr(
        test_resource, "_aes_resource_key", lambda _rs, attrs: store.make(attrs[CKA_LABEL])
    )
    test_resource.TestBulkOperations().test_100_keys_coexist(session(store))


def test_an_old_key_does_not_stand_for_a_lost_one(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(AssertionError, match="-003"):
        _coexist(monkeypatch, _Store("-003"))
    store = _Store()
    _coexist(monkeypatch, store)
    assert list(store.objects) == [7]


def test_a_key_may_have_another_handle_in_a_search(monkeypatch: pytest.MonkeyPatch) -> None:
    store = _Store(renumbers=True)
    gone = MethodType(lambda self, _sh, handle: self.objects.pop(handle + 5000, 0) and 0, store)
    monkeypatch.setattr(
        _many_objects,
        "destroy_quietly",
        lambda raw, sh, handle: (gone(sh, handle), recipes.destroy_quietly(raw, sh, handle)),
    )
    _coexist(monkeypatch, store)
