"""Two reads in a row that give two different values of one attribute are a contradiction."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.recipes import _PATTERN_BLOCK, read_attributes
from pkcs11_check.raw.types_std import CKA_LABEL, CKA_VALUE, CKR_OK
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record

#: Its second byte is that of the fill, so the first read does not prove it.
_VALUE = b"\x01" + _PATTERN_BLOCK[1:2] + b"value of a key"


def _module(*answers: bytes, claimed: int = len(_VALUE)) -> Any:
    """Each read of CKA_VALUE writes the next answer and claims ``claimed`` bytes."""
    left = list(answers)

    def get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        for each in attrs[:count]:
            if int(each.type) == int(CKA_LABEL):
                if each.pValue:
                    ctypes.memmove(each.pValue, b"label", 5)
                each.ulValueLen = 5
                continue
            if each.pValue:
                answer = left.pop(0) if len(left) > 1 else left[0]
                ctypes.memmove(each.pValue, answer, len(answer))
            each.ulValueLen = claimed
        return int(CKR_OK)

    return SimpleNamespace(C_GetAttributeValue=get)


def _judged(raw: Any, attributes: list[int], *, strict: bool) -> tuple[object, list[str]]:
    C.clear()
    read = read_attributes(raw, 1, 1, attributes, verify_delivery=True)
    value = attr_or_record(
        read, CKA_VALUE, label="key", reason="honest_deviation", strict_delivery=strict
    )
    return value, [record.reason for record in C.get_records()]


@pytest.mark.parametrize("strict", [True, False])
def test_another_value_is_a_contradiction(strict: bool) -> None:
    other = _VALUE[:-1] + bytes([_VALUE[-1] ^ 1])
    value, reasons = _judged(_module(_VALUE, other), [int(CKA_VALUE)], strict=strict)
    assert value is MISSING_ATTRIBUTE
    assert reasons == ["self_contradiction"]
    record = C.get_records()[0]
    assert (record.outcome, record.kind) == ("fail", "metadata")
    assert "two different values of CKA_VALUE" in (record.summary or "")


def test_another_value_after_a_read_of_several_attributes() -> None:
    other = _VALUE[:-1] + bytes([_VALUE[-1] ^ 1])
    raw = _module(_VALUE, _VALUE, other)
    value, reasons = _judged(raw, [int(CKA_VALUE), int(CKA_LABEL)], strict=True)
    assert (value, reasons) == (MISSING_ATTRIBUTE, ["self_contradiction"])


def test_the_same_value_twice_is_right() -> None:
    assert _judged(_module(_VALUE), [int(CKA_VALUE)], strict=True) == (_VALUE, [])


@pytest.mark.parametrize("answers", [(b"\x01", b"\x01"), (b"", b""), (b"\x01\x02", b"\x01")])
def test_what_was_not_written_is_no_other_value(answers: tuple[bytes, ...]) -> None:
    value, reasons = _judged(_module(*answers), [int(CKA_VALUE)], strict=True)
    assert (value, reasons) == (MISSING_ATTRIBUTE, ["honest_deviation"])
