"""Verdicts of the test for the attributes of KEM output keys, with a scripted module."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CKA_ALWAYS_SENSITIVE,
    CKA_EXTRACTABLE,
    CKA_LOCAL,
    CKA_NEVER_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_FAILED,
)
from pkcs11_check.testcases.test_kem import TestMLKEMDecapsulation as KemTests
from tests._scripted_objects import Attributes, ObjectStore, parse, session

NO_SKIP_OR_XFAIL = True

_YES, _NO = b"\1", b"\0"
_SIDES = ["C_EncapsulateKey", "C_DecapsulateKey"]
_WRONG = {
    "always_sensitive": {int(CKA_ALWAYS_SENSITIVE): _YES},
    "never_extractable": {int(CKA_NEVER_EXTRACTABLE): _YES},
    "local": {int(CKA_LOCAL): _YES},
    "not_extractable": {int(CKA_EXTRACTABLE): _NO},
    "extractable": {int(CKA_EXTRACTABLE): _YES},
}


class _Module(ObjectStore):
    """``fault`` applies to the key of *side* only."""

    def __init__(self, fault: str, side: str) -> None:
        super().__init__(fault)
        self.side = side

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        if operation in _SIDES:
            attributes = {int(CKA_EXTRACTABLE): _YES, int(CKA_SENSITIVE): _NO} | attributes
            attributes[int(CKA_VALUE)] = bytes(range(32))
            for kind in (CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE, CKA_LOCAL):
                attributes[int(kind)] = _NO
        if operation == self.side:
            if self.fault == "refused":
                return int(CKR_FUNCTION_FAILED)
            attributes |= _WRONG.get(self.fault, {})
            if self.fault == "attribute_missing":
                del attributes[int(CKA_LOCAL)]
        return super().add(attributes, out, operation)

    def readable(self, attributes: Attributes) -> bool:
        return self.fault == "value_readable" or super().readable(attributes)

    def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802
        self.add({}, args[6], "C_GenerateKeyPair")
        return self.add({}, args[7], "C_GenerateKeyPair")

    def C_EncapsulateKey(self, *args: Any) -> int:  # noqa: N802
        args[6]._obj.value = 1088
        if args[5] is None:
            return int(CKR_BUFFER_TOO_SMALL)
        return self.add(parse(args[3], args[4]), args[7], "C_EncapsulateKey")

    def C_DecapsulateKey(self, *args: Any) -> int:  # noqa: N802
        return self.add(parse(args[3], args[4]), args[7], "C_DecapsulateKey")


def _deviations() -> list[C.Classification]:
    """Return the records without those of the correct refusal to deliver CKA_VALUE."""
    return [record for record in C.get_records() if record.outcome != "pass"]


def _run(fault: str, side: str, sealed: bool) -> None:
    C.clear()
    module = _Module(fault, side)
    try:
        KemTests().test_output_key_attributes(session(module), side, sealed)
    finally:
        assert not module.objects


@pytest.mark.parametrize("side", _SIDES)
@pytest.mark.parametrize("sealed", [True, False])
def test_correct_module_passes(side: str, sealed: bool) -> None:
    _run("", side, sealed)
    assert not _deviations()


@pytest.mark.parametrize("side", _SIDES)
@pytest.mark.parametrize(
    ("fault", "sealed", "outcome", "attribute"),
    [
        ("always_sensitive", True, "fail", "CKA_ALWAYS_SENSITIVE"),
        ("never_extractable", True, "fail", "CKA_NEVER_EXTRACTABLE"),
        ("local", False, "fail", "CKA_LOCAL"),
        ("not_extractable", False, "fail", "CKA_EXTRACTABLE"),
        ("value_readable", True, "fail", "CKA_VALUE"),
        ("refused", True, "xfail", ""),
    ],
)
def test_one_fault(side: str, fault: str, sealed: bool, outcome: str, attribute: str) -> None:
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        _run(fault, side, sealed)
    (record,) = _deviations()
    assert record.outcome == outcome
    assert record.label is not None and attribute in record.label


def test_flags_of_a_sealed_decapsulated_key_are_reported_by_the_older_test_only() -> None:
    with pytest.raises(pytest.fail.Exception):
        _run("extractable", "C_EncapsulateKey", True)
    _run("extractable", "C_DecapsulateKey", True)
    assert not _deviations()


@pytest.mark.parametrize("side", _SIDES)
def test_missing_attribute_is_recorded(side: str) -> None:
    _run("attribute_missing", side, True)
    (record,) = _deviations()
    assert record.outcome == "xfail"
