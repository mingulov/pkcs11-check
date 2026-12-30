"""Meta-tests: the trace records the output length of every call that has one.

It also records what the caller offered for the output: no buffer, or one of a given size.
The class of functions comes from the declared signatures; the calls are synthetic and go
through the real recording path. See docs/rv-trace-design.md.
"""

from __future__ import annotations

import json
from ctypes import POINTER, addressof, byref, c_void_p, cast, pointer
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.raw.api import (
    _OUTPUT_LEN_POINTER_ARG,
    _RvTraceJournal,
    read_crash_journal,
)
from pkcs11_check.raw.list_trace import LISTS
from pkcs11_check.raw.metadata_std import FUNCTION_SIGNATURES
from pkcs11_check.raw.types_std import (
    CK_BYTE,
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
    "C_FindObjectsAtomic": "number of object handles returned",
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
    assert ("list" in entry) == (name in LISTS)
    entry.pop("list", None)  # see test_rv_trace_lists.py
    assert set(entry) <= _BASE_KEYS | {"in_len", "out_len", "out_form", "out_cap"}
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


_NOT_NULL = cast(addressof(_BYTES := (CK_BYTE * 4)()), POINTER(CK_BYTE))


def _offered(name: str, buffer: Any, length: Any, rv: int = CKR_OK) -> dict[str, Any]:
    """What the trace says about the output that this call asked for."""
    args = _arguments(name)
    place = FUNCTION_SIGNATURES[name].index("CK_ULONG_PTR")
    args[place - 1], args[place] = buffer, length
    entry = _record(name, args, rv)
    return {key: entry[key] for key in ("out_form", "out_cap") if key in entry}


@pytest.mark.parametrize("name", _OUTPUT_FUNCTIONS)
def test_the_buffer_stands_before_its_length(name: str) -> None:
    assert FUNCTION_SIGNATURES[name][_OUTPUT_LEN_POINTER_ARG[name] - 1] == "CK_BYTE_PTR"


@pytest.mark.parametrize("name", _OUTPUT_FUNCTIONS)
@pytest.mark.parametrize("rv", [CKR_OK, CKR_BUFFER_TOO_SMALL, CKR_FUNCTION_FAILED])
def test_a_size_query_and_a_buffer_differ(name: str, rv: int) -> None:
    """Whatever the module answers: these are facts about the request."""
    assert _offered(name, None, byref(CK_ULONG(99)), rv) == {"out_form": "query"}
    offered = _offered(name, (CK_BYTE * 31)(), byref(CK_ULONG(31)), rv)
    assert offered == {"out_form": "buffer", "out_cap": 31}


@pytest.mark.parametrize(
    "buffer, length, expected",
    [
        # Not NULL, but no byte of it may be written.
        ((CK_BYTE * 4)(), byref(CK_ULONG(0)), {"out_form": "buffer", "out_cap": 0}),
        ((CK_BYTE * 0)(), byref(CK_ULONG(0)), {"out_form": "buffer", "out_cap": 0}),
        # The declared size counts, not the size of the memory: a test may lie about it.
        ((CK_BYTE * 4)(), byref(CK_ULONG(900)), {"out_form": "buffer", "out_cap": 900}),
        (_NOT_NULL, byref(CK_ULONG(4)), {"out_form": "buffer", "out_cap": 4}),
        (c_void_p(addressof(_BYTES)), byref(CK_ULONG(4)), {"out_form": "buffer", "out_cap": 4}),
        (byref(_BYTES), byref(CK_ULONG(4)), {"out_form": "buffer", "out_cap": 4}),
        (POINTER(CK_BYTE)(), byref(CK_ULONG(4)), {"out_form": "query"}),
        (c_void_p(), byref(CK_ULONG(4)), {"out_form": "query"}),
        (0, byref(CK_ULONG(4)), {"out_form": "query"}),
        ((CK_BYTE * 4)(), pointer(CK_ULONG(4)), {"out_form": "buffer", "out_cap": 4}),
        # No length pointer at all.
        ((CK_BYTE * 4)(), None, {"out_form": "buffer", "out_cap": None}),
        (None, None, {"out_form": "query", "out_cap": None}),
        # A length pointer that is not safe to follow: the size stays unknown.
        ((CK_BYTE * 4)(), cast(1, POINTER(CK_ULONG)), {"out_form": "buffer"}),
        # An unknown kind of argument says nothing about a buffer.
        (object(), byref(CK_ULONG(4)), {}),
    ],
)
def test_every_form_of_the_output_arguments(
    buffer: Any, length: Any, expected: dict[str, Any]
) -> None:
    assert _offered("C_DigestFinal", buffer, length) == expected


def test_the_size_is_read_before_the_module_changes_it() -> None:
    """The three pairs of calls that gave the same row before."""

    def recorded(capacity: int | None, rv: int) -> list[dict[str, Any]]:
        size = CK_ULONG(capacity or 0)
        buffer = None if capacity is None else (CK_BYTE * capacity)()

        def module(*_: Any) -> int:
            size.value = 32
            return int(rv)

        raw = _stub_raw({"C_DigestFinal": module})
        raw.enable_rv_trace()
        raw.C_DigestFinal(7, buffer, byref(size))
        return raw.rv_trace

    assert recorded(None, CKR_OK) != recorded(32, CKR_OK)
    assert recorded(None, CKR_BUFFER_TOO_SMALL) != recorded(31, CKR_BUFFER_TOO_SMALL)
    (short,) = recorded(15, CKR_BUFFER_TOO_SMALL)
    assert (short["out_cap"], short["out_len"]) == (15, 32)


@pytest.mark.parametrize("name", [*sorted(_NOT_AN_OUTPUT_LENGTH), "C_DigestXofFinal", "C_Logout"])
def test_other_functions_have_no_output_form(name: str) -> None:
    entry = _record(name, _arguments(name))
    assert "out_form" not in entry and "out_cap" not in entry


def test_the_journal_has_the_form_before_the_call(tmp_path: Path) -> None:
    """So it is also known for a call that never came back."""
    path = tmp_path / "journal.jsonl"
    before: list[dict[str, Any]] = []

    def module(*_: Any) -> int:
        _, open_call = read_crash_journal(path)
        assert open_call is not None
        before.append(open_call)
        return int(CKR_OK)

    raw = _stub_raw({"C_DigestFinal": module})
    raw._journal = _RvTraceJournal(str(path))
    raw.C_DigestFinal(7, (CK_BYTE * 20)(), byref(CK_ULONG(20)))
    raw.C_DigestFinal(7, None, byref(CK_ULONG(20)))
    completed, incomplete = read_crash_journal(path)
    assert incomplete is None
    for calls in (before, completed):
        assert [(call["out_form"], call.get("out_cap")) for call in calls] == [
            ("buffer", 20),
            ("query", None),
        ]
