"""Attributes that only the module sets: in the template of a new key, and in a change of it."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_set_attribute
from pkcs11_check.testcases.ckr import test_ckr_keygen
from tests._scripted_objects import Attributes, ObjectStore, parse, session

_NO, _YES = b"\0", b"\1"
_HISTORY = (int(ck.CKA_ALWAYS_SENSITIVE), int(ck.CKA_NEVER_EXTRACTABLE))
_CASES = [(_HISTORY[0], ck.CKA_SENSITIVE, False), (_HISTORY[1], ck.CKA_EXTRACTABLE, True)]


class _Module(ObjectStore):
    """Refuses with ``code``. "ignores": it says CKR_OK and does nothing. "obeys": it does it."""

    def __init__(self, fault: str = "", code: int = int(ck.CKR_ATTRIBUTE_READ_ONLY)) -> None:
        super().__init__(fault)
        self.code = code

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        given = [kind for kind in _HISTORY if kind in attributes]
        if self.fault == "no_keys" or (given and not self.fault):
            return self.code
        if self.fault != "obeys":
            attributes = attributes | dict.fromkeys(given, _NO)
        return super().add({int(ck.CKA_MODIFIABLE): _YES} | attributes, out, operation)

    def C_SetAttributeValue(self, sh: int, handle: int, template: Any, count: int) -> int:  # noqa: N802
        assert set(parse(template, count)) == {int(ck.CKA_MODIFIABLE)}
        if self.fault == "obeys":
            return super().C_SetAttributeValue(sh, handle, template, count)
        return int(ck.CKR_OK) if self.fault == "ignores" else self.code


@pytest.fixture(autouse=True)
def _fresh(usual_sizes: None) -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _generate(module: _Module, case: tuple[Any, ...]) -> None:
    test_ckr_keygen.TestGenerateKeyErrors().test_history_attribute_in_template(
        session(module), *case
    )


def _change(module: _Module, before: bool) -> None:
    test_set_attribute.TestSetAttributeNegative().test_cannot_change_modifiable(
        session(module), before
    )


_WAYS = [(_generate, _CASES[0]), (_generate, _CASES[1]), (_change, True), (_change, False)]


@pytest.mark.parametrize(("test", "case"), _WAYS)
def test_a_refusal_passes(test: Any, case: Any) -> None:
    module = _Module()
    test(module, case)
    assert classification.get_records() == [] and module.objects == {}


@pytest.mark.parametrize(("test", "case"), _WAYS)
def test_a_module_that_ignores_it_deviates(test: Any, case: Any) -> None:
    module = _Module("ignores")
    with pytest.raises(pytest.xfail.Exception):
        test(module, case)
    assert module.objects == {}


@pytest.mark.parametrize(("test", "case"), _WAYS)
def test_a_module_that_obeys_fails(test: Any, case: Any) -> None:
    module = _Module("obeys")
    with pytest.raises(pytest.fail.Exception) as caught:
        test(module, case)
    assert not isinstance(caught.value, pytest.xfail.Exception)
    assert classification.get_records()[-1].reason == "self_contradiction"
    assert module.objects == {}


@pytest.mark.parametrize("case", _CASES)
def test_another_true_value_contradicts_too(monkeypatch: pytest.MonkeyPatch, case: Any) -> None:
    read = test_ckr_keygen.read_or_none
    true_is_255 = {b"\1": b"\xff"}
    monkeypatch.setattr(
        test_ckr_keygen,
        "read_or_none",
        lambda *args: true_is_255.get(told := read(*args), told),
    )
    with pytest.raises(pytest.fail.Exception):
        _generate(_Module("obeys"), case)
    assert classification.get_records()[-1].reason == "self_contradiction"


@pytest.mark.parametrize(("test", "case"), _WAYS)
def test_a_module_that_makes_no_such_key_is_not_called_right(test: Any, case: Any) -> None:
    with pytest.raises(pytest.xfail.Exception):
        test(_Module("no_keys", int(ck.CKR_FUNCTION_FAILED)), case)


@pytest.mark.parametrize("case", _CASES)
def test_an_error_of_the_module_is_no_refusal(case: Any) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _generate(_Module(code=int(ck.CKR_DEVICE_ERROR)), case)
