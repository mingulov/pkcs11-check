"""Exact URI matching over one module's token-present inventory (synthetic data)."""

from __future__ import annotations

from itertools import product

import pytest

from pkcs11_check.core.pkcs11_uri import parse_pkcs11_uri
from pkcs11_check.core.target_selection import (
    SlotObservation,
    TargetSelectionError,
    copyable_uri,
    resolve_uri,
)


def row(raw_id: int, **fields: str) -> SlotObservation:
    return SlotObservation(raw_id, {key.replace("_", "-"): value for key, value in fields.items()})


INVENTORY = (
    row(42, token="Lab-1", serial="000731"),
    row(0, token="Lab-10", serial="000732"),
    row(9, token="Lab-1", serial="000733"),
)


def select(uri: str, rows: tuple[SlotObservation | None, ...] = INVENTORY) -> int:
    index = resolve_uri(parse_pkcs11_uri(uri), rows)
    chosen = rows[index]
    assert chosen is not None
    return chosen.raw_id


@pytest.mark.parametrize(
    ("uri", "raw_id"),
    [
        ("pkcs11:slot-id=0", 0),
        ("pkcs11:token=Lab-10", 0),
        ("pkcs11:token=Lab-1;serial=000733", 9),
    ],
)
def test_one_exact_match_is_selected(uri: str, raw_id: int) -> None:
    assert select(uri) == raw_id


@pytest.mark.parametrize(
    ("uri", "code"),
    [
        ("pkcs11:token=Lab-1", "ambiguous"),
        ("pkcs11:token=Lab", "no_match"),
        ("pkcs11:token=lab-10", "no_match"),
        ("pkcs11:token=Lab-10%20", "no_match"),
        ("pkcs11:token=Lab-1;serial=000732", "no_match"),
        ("pkcs11:serial=731", "no_match"),
        ("pkcs11:slot-id=1", "no_match"),
    ],
)
def test_substring_case_and_leading_zeros_never_match(uri: str, code: str) -> None:
    with pytest.raises(TargetSelectionError) as err:
        select(uri)
    assert err.value.code == code
    assert uri not in str(err.value)


def test_empty_attribute_matches_a_confirmed_empty_field_only() -> None:
    rows = (row(1, token="QA", serial=""), row(2, token="QA"))
    assert select("pkcs11:token=QA;serial=", rows[:1]) == 1
    with pytest.raises(TargetSelectionError) as err:
        select("pkcs11:token=QA;serial=", rows)
    assert err.value.code == "unconfirmed"


@pytest.mark.parametrize("unknown", [None, SlotObservation(7, {})])
def test_incomplete_data_that_could_hide_a_second_match_is_refused(
    unknown: SlotObservation | None,
) -> None:
    rows = (row(1, token="QA"), unknown)
    with pytest.raises(TargetSelectionError) as err:
        select("pkcs11:token=QA", rows)
    assert err.value.code == "unconfirmed"


def test_incomplete_inventory_flag_refuses_even_a_single_visible_match() -> None:
    with pytest.raises(TargetSelectionError) as err:
        resolve_uri(parse_pkcs11_uri("pkcs11:token=QA"), (row(1, token="QA"),), complete=False)
    assert err.value.code == "unconfirmed"


def test_a_confirmed_mismatch_excludes_a_partially_read_slot() -> None:
    rows = (row(1, token="QA", serial="1"), row(2, token="Other"))
    assert select("pkcs11:token=QA;serial=1", rows) == 1
    # The raw slot ID of a slot with unreadable token data is still known.
    assert select("pkcs11:slot-id=1", (row(1, token="QA"), SlotObservation(2, {}))) == 1


def test_printed_uri_uses_the_fewest_fields_that_stay_unique() -> None:
    printed = [copyable_uri(i, INVENTORY) for i in range(3)]
    assert [p.uri.attributes() for p in printed if p.uri is not None] == [
        {"token": "Lab-1", "serial": "000731"},
        {"token": "Lab-10"},
        {"token": "Lab-1", "serial": "000733"},
    ]
    assert not any(p.transient for p in printed)


def test_printed_uri_falls_back_to_a_marked_transient_slot_id() -> None:
    rows = (row(0, token="QA", serial="1"), row(71, token="QA", serial="1"))
    printed = copyable_uri(1, rows)
    assert printed.uri is not None and printed.uri.attributes() == {"slot-id": 71}
    assert printed.transient and printed.reason


@pytest.mark.parametrize(
    "rows",
    [
        (row(1, token="QA"), None),
        (SlotObservation(1, {}), row(2, token="QA")),
    ],
)
def test_printed_uri_is_withheld_when_it_cannot_be_proven_unique(
    rows: tuple[SlotObservation | None, ...],
) -> None:
    printed = copyable_uri(0, rows)
    assert printed.uri is None and printed.reason


def test_every_printed_uri_resolves_back_to_its_own_slot() -> None:
    labels = ("", "QA", "A B;%", "a\tb")
    for a, b, c in product(labels, repeat=3):
        rows = (row(3, token=a, serial="1"), row(4, token=b, serial="2"), row(5, token=c))
        for index in range(3):
            printed = copyable_uri(index, rows)
            if printed.uri is not None:
                assert resolve_uri(printed.uri, rows) == index
