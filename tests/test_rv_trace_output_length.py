"""Meta-tests: the trace records the output length of every call that has one.

The class of functions comes from the declared signatures; the calls are synthetic and go
through the real recording path. See docs/rv-trace-design.md.
"""

from __future__ import annotations

import json
from ctypes import byref
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.raw.api import _OUTPUT_LEN_POINTER_ARG, read_crash_journal
from pkcs11_check.raw.metadata_std import FUNCTION_SIGNATURES
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_FAILED,
    CKR_OK,
)
from tests.test_rv_trace import _stub_raw

# Functions with a CK_ULONG_PTR that is no byte length of an output.
_NOT_AN_OUTPUT_LENGTH = {
    "C_GetSlotList": "number of slots in the list",
    "C_GetMechanismList": "number of mechanisms in the list",
    "C_GetInterfaceList": "number of interfaces in the list",
    "C_FindObjects": "number of object handles returned",
    "C_GetObjectSize": "size of an object; no output is written",
    "C_AsyncGetID": "identifier of an asynchronous operation",
}
_WITH_ULONG_PTR = {
    name: signature
    for name, signature in FUNCTION_SIGNATURES.items()
    if "CK_ULONG_PTR" in signature
}
_OUTPUT_FUNCTIONS = sorted(set(_WITH_ULONG_PTR) - set(_NOT_AN_OUTPUT_LENGTH))
_LENGTH, _HANDLE = 37, 91
_BASE_KEYS = {"i", "fn", "mech", "rv", "rv_name"}


def _arguments(name: str, length: int = _LENGTH) -> list[Any]:
    """One argument per declared parameter; every other pointed-to value is distinct."""
    by_type = {
        "CK_ULONG_PTR": lambda: byref(CK_ULONG(length)),
        "CK_OBJECT_HANDLE_PTR": lambda: byref(CK_ULONG(_HANDLE)),
    }
    return [by_type.get(kind, lambda: _HANDLE)() for kind in FUNCTION_SIGNATURES[name]]


def _record(name: str, args: list[Any], rv: int = CKR_OK) -> dict[str, Any]:
    calls: list[str] = []

    def module(*_: Any) -> int:
        calls.append(name)
        return int(rv)

    raw = _stub_raw({name: module})
    raw.enable_rv_trace()
    assert getattr(raw, name)(*args) == rv
    assert calls == [name], "reading the length must not call the module again"
    (entry,) = raw.rv_trace
    assert set(entry) <= _BASE_KEYS | {"in_len", "out_len"}
    assert all(isinstance(value, int | str | None) for value in entry.values())
    return entry


def test_every_length_pointer_is_in_the_table_or_a_named_exception() -> None:
    assert set(_NOT_AN_OUTPUT_LENGTH) <= set(_WITH_ULONG_PTR), "exception for no function"
    assert all(_NOT_AN_OUTPUT_LENGTH.values())
    assert set(_OUTPUT_LEN_POINTER_ARG) == set(_OUTPUT_FUNCTIONS)


@pytest.mark.parametrize("name", _OUTPUT_FUNCTIONS)
def test_table_position_is_the_declared_length_pointer(name: str) -> None:
    signature = FUNCTION_SIGNATURES[name]
    assert signature.count("CK_ULONG_PTR") == 1
    assert _OUTPUT_LEN_POINTER_ARG[name] == signature.index("CK_ULONG_PTR")


@pytest.mark.parametrize("name", _OUTPUT_FUNCTIONS)
@pytest.mark.parametrize("length", [_LENGTH, 0], ids=["some", "empty"])
@pytest.mark.parametrize("rv", [CKR_OK, CKR_BUFFER_TOO_SMALL], ids=["ok", "small"])
def test_output_length_is_recorded(name: str, length: int, rv: int) -> None:
    assert _record(name, _arguments(name, length), rv)["out_len"] == length


@pytest.mark.parametrize("name", _OUTPUT_FUNCTIONS)
def test_error_records_no_length(name: str) -> None:
    assert "out_len" not in _record(name, _arguments(name), CKR_FUNCTION_FAILED)


@pytest.mark.parametrize("name", _OUTPUT_FUNCTIONS)
def test_null_length_pointer_records_no_length(name: str) -> None:
    args = _arguments(name)
    args[FUNCTION_SIGNATURES[name].index("CK_ULONG_PTR")] = None
    assert "out_len" not in _record(name, args)


@pytest.mark.parametrize("name", sorted(_NOT_AN_OUTPUT_LENGTH))
def test_count_size_and_identifier_are_not_recorded(name: str) -> None:
    assert "out_len" not in _record(name, _arguments(name))


def test_journal_reads_returns_with_and_without_a_length(tmp_path: Path) -> None:
    """A journal written before a function had the field still reads."""
    path = tmp_path / "journal.jsonl"
    records = [
        {"ev": "call", "i": 0, "fn": "C_EncryptUpdate", "mech": None},
        {"ev": "ret", "i": 0, "rv": 0, "rv_name": "CKR_OK"},
        {"ev": "call", "i": 1, "fn": "C_EncryptUpdate", "mech": None},
        {"ev": "ret", "i": 1, "rv": 0, "rv_name": "CKR_OK", "out_len": 16},
    ]
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    completed, incomplete = read_crash_journal(path)
    assert incomplete is None
    assert [call.get("out_len") for call in completed] == [None, 16]
