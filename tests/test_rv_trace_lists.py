"""The slot and mechanism lists in the trace of return values: what an offline reader can tell."""

from __future__ import annotations

from collections import Counter
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.raw import list_trace
from pkcs11_check.raw.bootstrap import UnconfirmedSlotListError, get_slot_ids
from pkcs11_check.raw.mechanism_evidence import observe_mechanism_list
from pkcs11_check.raw.types_std import (
    CK_MECHANISM_TYPE,
    CK_SLOT_ID,
    CK_ULONG,
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
)
from tests.test_rv_trace import _stub_raw
from tests.test_target_evidence import SlotList

_BIG = 0x7654_3210  # a value that must not be in a trace


def _slots(second: list[int | None]) -> tuple[list[int] | None, list[dict[str, Any]]]:
    script = SlotList([[4, 0], second], count=2)
    raw = _stub_raw({"C_GetSlotList": script.C_GetSlotList})
    raw.enable_rv_trace()
    try:
        answer = get_slot_ids(raw)
    except UnconfirmedSlotListError:
        answer = None
    return answer, [row["list"] for row in raw.rv_trace]


def _mechanisms(*fills: list[int | None]) -> tuple[bool, list[dict[str, Any]]]:
    script = SlotList(fills, count=4)
    raw = _stub_raw({"C_GetMechanismList": script.C_GetSlotList})
    raw.enable_rv_trace()
    return observe_mechanism_list(raw, 0).is_delivered, [row["list"] for row in raw.rv_trace]


def _is_confirmed(rows: list[dict[str, Any]]) -> tuple[bool, bool]:
    """What a reader of the trace can tell: the same list, and the same members."""
    _, first, second = rows
    is_whole = None not in first["entries"] and None not in second["entries"]
    same = Counter(first["entries"]) == Counter(second["entries"])
    return is_whole and first["entries"] == second["entries"], is_whole and same


def test_two_slot_lists_in_another_order_are_told_apart() -> None:
    (right, same), (wrong, other) = _slots([4, 0]), _slots([0, 4])
    assert (right, wrong) == ([4, 0], None)
    assert same == [
        {"form": "query", "count": 2},
        {"form": "fill", "room": 2, "count": 2, "entries": [0, 1]},
        {"form": "fill", "room": 2, "count": 2, "entries": [0, 1]},
    ]
    assert other[:2] == same[:2] and other[2]["entries"] == [1, 0]
    assert (_is_confirmed(same), _is_confirmed(other)) == ((True, True), (False, True))


def test_a_partial_mechanism_list_that_is_delivered_and_one_that_is_not() -> None:
    (delivered, same), (refused, other) = _mechanisms([5, 7], [7, 5]), _mechanisms([5, 7], [7, 8])
    assert (delivered, refused) == (True, False)
    assert [row["count"] for row in same] == [row["count"] for row in other] == [4, 2, 2]
    assert [row.get("room") for row in same] == [None, 4, 4]
    assert (_is_confirmed(same), _is_confirmed(other)) == ((False, True), (False, False))
    assert other[2]["entries"] == [1, 2]


def test_an_entry_that_the_module_did_not_write_is_null() -> None:
    answer, rows = _slots([4, None])
    assert answer is None and rows[2]["entries"] == [0, None]


def _ask(
    write: tuple[int, ...],
    count: int,
    rv: int,
    *,
    room: int | None = 3,
    name: str = "C_GetSlotList",
) -> dict[str, Any]:
    """The row of one call of a module that writes ``write`` and says ``count`` and ``rv``."""

    def module(_first: Any, out: Any, told: Any) -> int:
        for at, value in enumerate(write):
            out[at] = value
        if told is not None:
            told._obj.value = count
        return rv

    raw = _stub_raw({name: module})
    raw.enable_rv_trace()
    out = None if room is None else (CK_SLOT_ID * room)(*range(100, 100 + room))
    getattr(raw, name)(0, out, byref(CK_ULONG(room or 0)))
    [row] = raw.rv_trace
    assert "out_form" not in row and "out_len" not in row  # these are for lengths in bytes
    return row


@pytest.mark.parametrize(
    ("write", "count", "rv", "room", "wanted"),
    [
        # More than there is room for: only what is in the buffer is read.
        ((1, 2, 3), 9, CKR_OK, 3, {"form": "fill", "room": 3, "count": 9, "entries": [0, 1, 2]}),
        ((1, 1), 2, CKR_OK, 3, {"form": "fill", "room": 3, "count": 2, "entries": [0, 0]}),
        ((), 0, CKR_OK, 3, {"form": "fill", "room": 3, "count": 0, "entries": []}),
        ((), 5, CKR_BUFFER_TOO_SMALL, 3, {"form": "fill", "room": 3, "count": 5}),
        ((1,), 5, CKR_ARGUMENTS_BAD, 3, {"form": "fill", "room": 3}),
        ((), 5, CKR_OK, None, {"form": "query", "count": 5}),
        ((), 5, CKR_ARGUMENTS_BAD, None, {"form": "query"}),
    ],
)
def test_what_a_row_says(
    write: tuple[int, ...], count: int, rv: int, room: int | None, wanted: dict[str, Any]
) -> None:
    assert _ask(write, count, int(rv), room=room)["list"] == wanted


def test_a_caller_without_a_count() -> None:
    raw = _stub_raw({"C_GetSlotList": lambda *_: int(CKR_ARGUMENTS_BAD)})
    raw.enable_rv_trace()
    raw.C_GetSlotList(0, (CK_SLOT_ID * 2)(), None)
    assert raw.rv_trace[0]["list"] == {"form": "fill", "room": None}


def test_the_values_themselves_are_not_in_the_trace() -> None:
    row = _ask((_BIG, _BIG + 1), 2, int(CKR_OK), name="C_GetMechanismList")
    assert row["list"]["entries"] == [0, 1] and str(_BIG) not in str(row)


def test_a_label_means_the_same_value_until_the_trace_starts_again() -> None:
    answers = iter(([30, 20], [20, 10], [10]))

    def module(_slot: Any, out: Any, count: Any) -> int:
        values = next(answers)
        count._obj.value = len(values)
        out[0 : len(values)] = values
        return int(CKR_OK)

    raw = _stub_raw({"C_GetMechanismList": module})
    raw.enable_rv_trace()

    def entries() -> list[int | None]:
        raw.C_GetMechanismList(0, (CK_MECHANISM_TYPE * 2)(), byref(CK_ULONG(2)))
        return list(raw.rv_trace[-1]["list"]["entries"])

    assert (entries(), entries()) == ([0, 1], [1, 2])
    raw.reset_rv_trace()
    assert entries() == [0]


def test_a_slot_and_a_mechanism_have_labels_of_their_own() -> None:
    labels = list_trace.Labels()
    assert labels.of("C_GetSlotList", [7, 8]) == labels.of("C_GetMechanismList", [9, 7]) == [0, 1]


def test_a_long_list_is_cut_and_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(list_trace, "MOST_ENTRIES", 2)
    assert _ask((1, 2, 3), 3, int(CKR_OK))["list"] == {
        "form": "fill",
        "room": 3,
        "count": 3,
        "entries": [0, 1],
        "not_shown": 1,
    }


def test_nothing_is_read_without_a_trace(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(list_trace, "before", lambda *_: pytest.fail("the trace is off"))
    raw = _stub_raw({"C_GetSlotList": SlotList([[4, 0], [4, 0]]).C_GetSlotList})
    assert get_slot_ids(raw) == [4, 0]


def test_a_buffer_that_cannot_be_read_has_no_entries() -> None:
    """An address without its memory. The row says how it was called, and nothing about entries."""
    raw = _stub_raw({"C_GetSlotList": lambda *_: int(CKR_OK)})
    raw.enable_rv_trace()
    raw.C_GetSlotList(0, 0x1000, byref(CK_ULONG(2)))
    assert raw.rv_trace[0]["list"] == {"form": "fill", "room": 2, "count": 2}
