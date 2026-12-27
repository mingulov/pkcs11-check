"""Copies that no module may make, and that are accepted."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_access_control, test_ro_session_restrictions
from tests._scripted_objects import Attributes, ObjectStore, parse, session, ulong

_COPYABLE, _TOKEN = int(ck.CKA_COPYABLE), int(ck.CKA_TOKEN)
_RO = 7


class _Module(ObjectStore):
    """``hides`` CKA_COPYABLE, ``takes`` a forbidden copy, or makes it a ``session`` object."""

    copy_rv = int(ck.CKR_ACTION_PROHIBITED)

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        attributes = {int(ck.CKA_CLASS): ulong(ck.CKO_SECRET_KEY)} | attributes
        return super().add(attributes, out, operation)

    def C_OpenSession(self, _slot: int, _flags: int, _app: Any, _note: Any, out: Any) -> int:  # noqa: N802
        out._obj.value = _RO
        return int(ck.CKR_OK)

    def C_CloseSession(self, _session: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_GetAttributeValue(self, sh: int, handle: int, template: Any, count: int) -> int:  # noqa: N802
        kept = self.objects[handle]
        if "hides" in self.fault:
            self.objects[handle] = {k: v for k, v in kept.items() if k != _COPYABLE}
        try:
            return super().C_GetAttributeValue(sh, handle, template, count)
        finally:
            self.objects[handle] = kept

    def C_CopyObject(self, sh: int, handle: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        wanted = self.objects[handle] | parse(template, count)
        if self.objects[handle].get(_COPYABLE) == b"\0" and "takes" not in self.fault:
            return self.copy_rv
        if sh == _RO and wanted.get(_TOKEN) == b"\1":
            if "session" in self.fault:
                wanted[_TOKEN] = b"\0"
            elif "takes" not in self.fault:
                return int(ck.CKR_SESSION_READ_ONLY)
        return self.add(wanted, out, "C_CopyObject")


@pytest.fixture(autouse=True)
def _fresh(usual_sizes: None, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for module in (test_access_control, test_ro_session_restrictions):
        monkeypatch.setattr(module, "require_operational_aes_keygen", lambda *_a, **_k: None)
    classification.clear()
    yield
    classification.clear()


def _not_copyable(module: _Module) -> None:
    test_access_control.TestCopyObject().test_non_copyable_key_rejected(session(module))


def _read_only(module: _Module) -> None:
    tests = test_ro_session_restrictions.TestROTokenObjectMutation()
    tests.test_copy_token_object_in_ro_without_token_fails(session(module))


@pytest.mark.parametrize("test", [_not_copyable, _read_only])
def test_a_refusal_passes(test: Any) -> None:
    module = _Module()
    test(module)
    assert classification.get_records() == [] and module.objects == {}


@pytest.mark.parametrize(
    ("test", "fault", "reason"),
    [
        (_not_copyable, "takes", "self_contradiction"),
        (_not_copyable, "hides takes", "self_contradiction"),
        (_read_only, "takes", "accepted_invalid"),
    ],
)
def test_a_copy_that_works_is_a_failure(test: Any, fault: str, reason: str) -> None:
    module = _Module(fault)
    with pytest.raises(pytest.fail.Exception, match="copied|succeeded"):
        test(module)
    assert classification.get_records()[-1].reason == reason
    assert module.objects == {}


def test_a_session_object_instead_is_a_deviation() -> None:
    module = _Module("session")
    with pytest.raises(pytest.xfail.Exception, match="reads as False"):
        _read_only(module)
    assert module.objects == {}


@pytest.mark.parametrize("code", [ck.CKR_ACTION_PROHIBITED, ck.CKR_FUNCTION_NOT_SUPPORTED])
def test_only_the_hidden_attribute_is_told(code: int) -> None:
    module = _Module("hides")
    module.copy_rv = int(code)
    _not_copyable(module)
    (record,) = classification.get_records()
    assert record.operation == "C_GetAttributeValue"
