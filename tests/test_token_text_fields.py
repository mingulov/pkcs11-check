"""Text in the structures of the module is filled up with blanks, and not with zero bytes."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import CK_INFO, CK_SLOT_INFO, CK_TOKEN_INFO, CKR_OK
from pkcs11_check.testcases import test_token_flags as flags
from tests.test_unnamed_refusals import outcome

TOKEN = {
    "label": flags.TestTokenInfo.test_token_has_label,
    "manufacturerID": flags.TestTokenInfo.test_token_has_manufacturer,
    "model": flags.TestTokenInfo.test_token_has_model,
    "serialNumber": flags.TestTokenInfo.test_token_has_serial,
}
OTHERS = {
    (CK_SLOT_INFO, "slotDescription"): flags.TestSlotInfo.test_slot_text_is_padded_with_blanks,
    (CK_SLOT_INFO, "manufacturerID"): flags.TestSlotInfo.test_slot_text_is_padded_with_blanks,
    (CK_INFO, "manufacturerID"): flags.TestLibraryInfo.test_library_text_is_padded_with_blanks,
    (CK_INFO, "libraryDescription"): flags.TestLibraryInfo.test_library_text_is_padded_with_blanks,
}


def _module(structure: type, field: str, text: bytes) -> Any:
    """All text fields are blank, and ``field`` of ``structure`` begins with ``text``."""

    def fill(pointer: Any, wanted: type) -> int:
        info = pointer._obj
        assert isinstance(info, wanted)
        for name, kind in wanted._fields_:  # type: ignore[attr-defined]
            if isinstance(getattr(info, name), ctypes.Array):
                size = ctypes.sizeof(kind)
                own = text if (wanted, name) == (structure, field) else b""
                ctypes.memmove(
                    ctypes.addressof(info) + getattr(wanted, name).offset, own.ljust(size), size
                )
        return int(CKR_OK)

    def slots(_present: int, array: Any, count: Any) -> int:
        if array is not None:
            array[0] = 5
        count._obj.value = 1
        return int(CKR_OK)

    return SimpleNamespace(
        slot_id=5,
        raw=SimpleNamespace(
            C_GetInfo=lambda pointer: fill(pointer, CK_INFO),
            C_GetSlotInfo=lambda _slot, pointer: fill(pointer, CK_SLOT_INFO),
            C_GetTokenInfo=lambda _slot, pointer: fill(pointer, CK_TOKEN_INFO),
            C_GetSlotList=slots,
        ),
    )


@pytest.mark.parametrize("field", TOKEN)
@pytest.mark.parametrize(
    ("text", "right"),
    [(b"name", True), (b"", True), (b"name\0", False), (b"n".ljust(64, b"\0"), False)],
)
def test_a_field_of_the_token(field: str, text: bytes, right: bool) -> None:
    """The standard says for these: MUST be padded with the blank, MUST NOT be null-terminated."""
    size = ctypes.sizeof(dict(CK_TOKEN_INFO._fields_)[field])  # type: ignore[arg-type]
    rs = _module(CK_TOKEN_INFO, field, text[:size])
    assert outcome(lambda: TOKEN[field](flags.TestTokenInfo(), rs)) == ("pass" if right else "fail")
    records = classification.get_records()
    assert [(r.reason, r.kind, r.operation) for r in records] == (
        [] if right else [("wrong_result", "metadata", "C_GetTokenInfo")]
    )
    assert right or f"CK_TOKEN_INFO.{field}" in str(records[0].summary)


@pytest.mark.parametrize(("structure", "field"), OTHERS)
@pytest.mark.parametrize(
    ("text", "ends"),
    [
        (b"name", "pass"),
        (b"name\0", "pass"),
        (b"n".ljust(64, b"\0"), "fail"),
        ("full", "pass"),
    ],
)
def test_a_field_of_the_slot_or_the_library(
    structure: type, field: str, text: bytes | str, ends: str
) -> None:
    """Here the standard says only: should not be null-terminated. The blanks are a must too."""
    size = ctypes.sizeof(dict(structure._fields_)[field])  # type: ignore[attr-defined]
    if isinstance(text, str):  # blanks up to the end, and there the zero byte of snprintf
        text = b"name".ljust(size - 1) + b"\0"
    rs = _module(structure, field, text[:size])
    assert outcome(lambda: OTHERS[structure, field](None, rs)) == ends


def test_a_label_may_have_letters_of_every_language() -> None:
    rs = _module(CK_TOKEN_INFO, "label", "Schlüssel ключ".encode())
    assert outcome(lambda: TOKEN["label"](flags.TestTokenInfo(), rs)) == "pass"
