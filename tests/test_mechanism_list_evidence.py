"""Harmless native-shaped replies for bounded mechanism inventory evidence."""

from __future__ import annotations

from ctypes import sizeof
from types import SimpleNamespace
from typing import Any, cast

import pytest

from pkcs11_check.core.loader import RawSlot
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
)


class RawInventory:
    def __init__(
        self,
        count: int | None,
        *fills: tuple[int | None, tuple[int | None, ...], int],
        count_rv: int = CKR_OK,
    ) -> None:
        self.count = count
        self.fills = iter(fills)
        self.count_rv = count_rv
        self.calls = 0

    def C_GetMechanismList(self, slot: int, arr: Any, count: Any) -> int:  # noqa: N802
        assert slot == 7
        self.calls += 1
        if arr is None:
            if self.count is not None:
                count._obj.value = self.count
            return self.count_rv
        returned, values, rv = next(self.fills)
        if returned is not None:
            count._obj.value = returned
        for i, value in enumerate(values):
            if value is not None:
                arr[i] = value
        return rv


def _read(raw: RawInventory) -> Any:
    from pkcs11_check.raw.mechanism_evidence import observe_mechanism_list

    return observe_mechanism_list(raw, 7)


@pytest.mark.parametrize("count", [None, 1_000_000])
def test_ambiguous_or_unbounded_count_is_not_an_empty_inventory(count: int | None) -> None:
    raw = RawInventory(count)
    observed = _read(raw)
    assert observed.status == "unconfirmed_count"
    assert observed.announced_count == count
    assert observed.ckrs == (CKR_OK,)
    assert observed.returned_counts == () and observed.entries == ()
    assert raw.calls == 1


def test_empty_written_count_and_zero_mechanism_id_are_distinct() -> None:
    empty = _read(RawInventory(0, (0, (), CKR_OK), (0, (), CKR_OK)))
    assert empty.announced_count == 0 and empty.status == "returned" and empty.entries == ()
    written = _read(RawInventory(1, (1, (0,), CKR_OK), (1, (0,), CKR_OK)))
    assert written.status == "returned" and written.entries == (0,)


def test_partial_list_keeps_only_written_ids() -> None:
    raw = RawInventory(2, (2, (0, None), CKR_OK), (2, (0, None), CKR_OK))
    observed = _read(raw)
    assert observed.status == "partial"
    assert observed.entries == (0, None)
    assert observed.samples == ((0, None), (0, None))
    assert observed.ckrs == (CKR_OK, CKR_OK, CKR_OK)
    assert observed.returned_counts == (2, 2)


def test_normal_reordering_and_duplicate_ids_retain_first_samples_order() -> None:
    observed = _read(RawInventory(3, (3, (5, 0, 5), CKR_OK), (3, (5, 5, 0), CKR_OK)))
    assert observed.status == "returned"
    assert observed.entries == (5, 0, 5)
    assert observed.samples == ((5, 0, 5), (5, 5, 0))


def test_another_order_with_a_byte_equal_to_the_filling_is_the_same_list() -> None:
    """The second filling is the complement of the first list, so 5 stands where a 5 comes."""
    not_five = 5 ^ int(CK_UNAVAILABLE_INFORMATION)
    ids = (5, 0x250, not_five, 0x1081)
    other = (not_five, 0x1081, 5, 0x250)
    observed = _read(RawInventory(4, (4, ids, CKR_OK), (4, other, CKR_OK)))
    assert observed.status == "returned" and observed.entries == ids
    fills = ((4, ids, CKR_OK), (4, other, CKR_OK))
    assert RawSlot(7, cast(Any, RawInventory(4, *fills))).get_mechanisms() == list(ids)


def test_another_order_does_not_hide_an_entry_that_was_not_written() -> None:
    observed = _read(RawInventory(3, (3, (5, 7, None), CKR_OK), (3, (7, 5, None), CKR_OK)))
    assert observed.status == "partial"


def test_one_complete_fill_confirms_a_legitimate_prefill_collision() -> None:
    collision = int.from_bytes(b"\xa5" * sizeof(CK_ULONG), "little")
    observed = _read(RawInventory(1, (1, (collision,), CKR_OK), (1, (collision,), CKR_OK)))
    assert observed.status == "returned"
    assert observed.entries == (collision,)


@pytest.mark.parametrize("bad_return", [1, 3])
def test_count_drift_does_not_invent_full_inventory(bad_return: int) -> None:
    observed = _read(RawInventory(2, (2, (5, 7), CKR_OK), (bad_return, (5,), CKR_OK)))
    assert observed.status != "returned"
    assert observed.entries == (5, 7)
    assert observed.returned_counts == (2, bad_return)


def test_refusal_retains_earlier_sample_without_claiming_completeness() -> None:
    observed = _read(RawInventory(2, (2, (5, 7), CKR_OK), (None, (), CKR_DEVICE_ERROR)))
    assert observed.status == "fill_refused"
    assert observed.returned_counts == (2,)
    assert observed.entries == (5, 7)
    assert observed.ckrs == (CKR_OK, CKR_OK, CKR_DEVICE_ERROR)


def test_count_refusal_cannot_be_a_successful_empty_list() -> None:
    observed = _read(RawInventory(None, count_rv=CKR_DEVICE_ERROR))
    assert observed.status == "count_refused"
    assert observed.announced_count is None
    assert observed.ckrs == (CKR_DEVICE_ERROR,)


# A client that passes the calls on leaves out what it cannot pass on, but only from the list
# itself: it announces the number of the module behind it.
_SHORTER = ((2, (5, 7), CKR_OK), (2, (7, 5), CKR_OK))


def test_the_same_shorter_list_twice_is_a_delivered_list() -> None:
    observed = _read(RawInventory(4, *_SHORTER))
    assert observed.status == "partial" and observed.announced_count == 4
    assert observed.is_delivered
    assert RawSlot(7, cast(Any, RawInventory(4, *_SHORTER))).get_mechanisms() == [5, 7]


@pytest.mark.parametrize(
    "fills",
    [
        ((2, (5, 7), CKR_OK), (1, (5,), CKR_OK)),
        ((2, (5, 7), CKR_OK), (2, (5, 8), CKR_OK)),
        ((2, (5, None), CKR_OK), (2, (5, None), CKR_OK)),
        ((0, (), CKR_OK), (0, (), CKR_OK)),
        ((5, (1, 2, 3, 4), CKR_OK), (5, (1, 2, 3, 4), CKR_OK)),
        ((2, (5, 7), CKR_OK), (None, (), CKR_DEVICE_ERROR)),
    ],
    ids=["another-count", "another-entry", "not-written", "nothing", "too-many", "refused"],
)
def test_any_other_answer_is_no_delivered_list(fills: Any) -> None:
    assert not _read(RawInventory(4, *fills)).is_delivered
    with pytest.raises((ValueError, CkrAssertionError)):
        RawSlot(7, cast(Any, RawInventory(4, *fills))).get_mechanisms()


def test_a_list_as_announced_is_delivered() -> None:
    assert _read(RawInventory(2, *_SHORTER)).is_delivered
    assert _read(RawInventory(0, (0, (), CKR_OK), (0, (), CKR_OK))).is_delivered


@pytest.mark.parametrize(
    ("answer", "stops"), [(CKR_FUNCTION_NOT_SUPPORTED, False), (CKR_DEVICE_ERROR, True)]
)
def test_a_module_without_the_function_lists_nothing(answer: int, stops: bool) -> None:
    """An error leaves the list unknown and stops the run, a missing function does not."""
    from pkcs11_check.fixtures import RawSession

    raw: Any = SimpleNamespace(C_GetMechanismList=lambda *_args: int(answer))
    for read in (RawSlot(4, raw).get_mechanisms, lambda: RawSession(raw, 3, 4).mechanisms):
        if stops:
            with pytest.raises(CkrAssertionError):
                read()
        else:
            assert not read()
