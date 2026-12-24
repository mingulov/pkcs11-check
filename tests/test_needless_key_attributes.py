"""Tests that do not read or export a key run on a token that only makes sealed keys."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_ro_session_restrictions as ro
from pkcs11_check.testcases.security import test_api_security as api
from tests._scripted_objects import Attributes, ObjectStore, parse, session

_READER = 2


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


class _Sealed(ObjectStore):
    """Never makes a key that can be read or exported, and has a read-only session."""

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        wrong = attributes.get(int(ck.CKA_SENSITIVE)) == b"\0"
        if wrong or attributes.get(int(ck.CKA_EXTRACTABLE)) == b"\1":
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        return super().add(attributes, out, operation)

    def _in(self, sh: int, attributes: Attributes) -> bool:
        return sh == _READER and attributes.get(int(ck.CKA_TOKEN)) == b"\1"

    def C_CreateObject(self, sh: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        attributes = parse(template, count)
        wrong = self.add(dict(attributes), SimpleNamespace(_obj=out._obj), "check")
        if wrong:
            return wrong
        self.objects.popitem()
        if self._in(sh, attributes) and self.fault != "writes":
            return int(ck.CKR_SESSION_READ_ONLY)
        return self.add(attributes, out, "C_CreateObject")

    def C_CopyObject(  # noqa: N802
        self, sh: int, handle: int, template: Any, count: int, out: Any
    ) -> int:
        if self._in(sh, parse(template, count)) and self.fault != "writes":
            return int(ck.CKR_SESSION_READ_ONLY)
        return super().C_CopyObject(sh, handle, template, count, out)

    def C_SetAttributeValue(  # noqa: N802
        self, sh: int, handle: int, template: Any, count: int
    ) -> int:
        if self._in(sh, self.objects[handle]) and self.fault != "writes":
            return int(ck.CKR_SESSION_READ_ONLY)
        return super().C_SetAttributeValue(sh, handle, template, count)


def _read_only_test(monkeypatch: pytest.MonkeyPatch, cls: type, name: str, fault: str) -> None:
    monkeypatch.setattr(ro, "raw_open_session", lambda *_a: _READER)
    monkeypatch.setattr(ro, "close_session_quietly", lambda *_a: None)
    monkeypatch.setattr(ro, "_login_ro", lambda *_a: None)
    monkeypatch.setattr(ro, "get_pin_bytes", lambda _config: b"1234")
    test = getattr(cls(), name)
    rs = session(_Sealed(fault))
    test(rs, *[None] * (test.__code__.co_argcount - 2))


_READ_ONLY = [
    (ro.TestROTokenObjectCreation, "test_create_token_object_in_ro_fails"),
    (ro.TestROExactCKR, "test_create_token_object_returns_session_read_only"),
    (ro.TestROSessionObjectsAllowed, "test_create_session_object_in_ro_succeeds"),
    (ro.TestROTokenObjectMutation, "test_set_attribute_token_object_in_ro_fails"),
    (ro.TestROTokenObjectMutation, "test_copy_token_object_in_ro_as_token_fails"),
]


@pytest.mark.parametrize(("cls", "name"), _READ_ONLY)
def test_a_token_without_exportable_keys_runs_the_read_only_tests(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    _read_only_test(monkeypatch, cls, name, "")
    assert not C.get_records()


@pytest.mark.parametrize(
    ("cls", "name"), [each for each in _READ_ONLY if "succeeds" not in each[1]]
)
def test_a_token_that_writes_in_a_read_only_session_still_fails(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    with pytest.raises((AssertionError, pytest.fail.Exception)) as failed:
        _read_only_test(monkeypatch, cls, name, "writes")
    assert not isinstance(failed.value, pytest.xfail.Exception)


def test_the_label_control_needs_no_exportable_key() -> None:
    assert api._import_table_source(session(_Sealed()), "label_control")
    with pytest.raises(pytest.xfail.Exception):
        api._import_table_source(session(_Sealed()), "value")
