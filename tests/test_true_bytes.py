"""v3.2, CK_BBOOL: "A zero value means false, and a nonzero value means true." """

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKA_SIGN_RECOVER, CKR_OK
from pkcs11_check.testcases import test_attribute_defaults as defaults


def _read(byte: int | None, length: int = 1) -> tuple[bool | None, int]:
    """What the check says of an attribute with ``byte``, or with nothing written."""

    def answer(_: int, _handle: int, template: Any, _count: int) -> int:
        if byte is not None:
            ctypes.memset(template[0].pValue, byte, length)
        template[0].ulValueLen = length
        return int(CKR_OK)

    module = SimpleNamespace(raw=SimpleNamespace(C_GetAttributeValue=answer), sh=1)
    value, records = defaults._check_bbool(module, 2, CKA_SIGN_RECOVER, label="flag")
    return value, len(records)


@pytest.mark.parametrize("byte", range(256))
def test_every_byte_is_true_or_false(byte: int) -> None:
    assert _read(byte) == (byte != 0, 0)


def test_a_byte_that_was_not_written_is_no_value() -> None:
    assert _read(None) == (None, 1)


@pytest.mark.parametrize("byte", [0, 1])
def test_more_than_one_byte_is_no_flag(byte: int) -> None:
    assert _read(byte, length=4) == (None, 1)
