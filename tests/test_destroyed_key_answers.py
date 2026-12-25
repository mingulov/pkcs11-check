"""What a module may answer when a test destroys, reads or logs in against its rules."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.testcases import test_pin, test_resource

OK = ck.CKR_OK


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    classification.clear()
    monkeypatch.setattr(test_resource, "_aes_resource_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_resource, "destroy_quietly", lambda *_a: None)


def _destroy(first: int, second: int) -> None:
    answers = iter((first, second))
    raw = SimpleNamespace(
        C_DestroyObject=lambda *_a: next(answers),
        C_GetAttributeValue=lambda *_a: ck.CKR_OBJECT_HANDLE_INVALID,
    )
    rs: Any = SimpleNamespace(raw=raw, sh=1)
    test_resource.TestUseAfterDestroy().test_double_destroy(rs)


def _read(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    def read(*_args: Any) -> Any:
        expect_rv(rv, OK, operation="C_GetAttributeValue")

    monkeypatch.setattr("pkcs11_check.raw.recipes.read_attributes", read)
    rs: Any = SimpleNamespace(raw=SimpleNamespace(C_DestroyObject=lambda *_a: OK), sh=1)
    test_resource.TestUseAfterDestroy().test_read_attribute_after_destroy(rs)


FAULTS = [ck.CKR_GENERAL_ERROR, ck.CKR_DEVICE_ERROR, 0x12345]


def test_the_expected_code_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _destroy(OK, ck.CKR_OBJECT_HANDLE_INVALID)
    _read(monkeypatch, ck.CKR_OBJECT_HANDLE_INVALID)
    assert classification.get_records() == []


@pytest.mark.parametrize("rv", FAULTS)
def test_a_fault_is_no_answer(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    with pytest.raises((AssertionError, pytest.fail.Exception)):
        _destroy(OK, rv)
    with pytest.raises((AssertionError, pytest.fail.Exception)):
        _read(monkeypatch, rv)


def test_an_object_that_is_destroyed_twice_fails() -> None:
    with pytest.raises(pytest.fail.Exception):
        _destroy(OK, OK)


def test_a_refused_first_destroy_is_an_expected_failure() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _destroy(ck.CKR_ACTION_PROHIBITED, OK)
    with pytest.raises(AssertionError):
        _destroy(ck.CKR_DEVICE_ERROR, OK)


@pytest.mark.parametrize("group", [test_pin.TestWrongPIN, test_pin.TestPINEdgeCases])
def test_every_wrong_pin_test_spares_the_last_try(group: type) -> None:
    (mark,) = [each for each in group.pytestmark if each.name == "usefixtures"]  # type: ignore[attr-defined]
    assert mark.args == ("spared_pin",)
