"""Match a parsed token URI against observed slots. Pure: no provider calls, no I/O.

One URI must select exactly one token-present slot. Values are compared exactly;
a slot whose data is incomplete is excluded only by a confirmed mismatch, so
missing data can refuse a selection but can never widen it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from itertools import combinations
from typing import Literal

from pkcs11_check.core.pkcs11_uri import (
    Pkcs11URI,
    URIError,
    format_pkcs11_uri,
    uri_from_attributes,
)

type SelectionCode = Literal["ambiguous", "no_match", "unconfirmed"]

_STABLE_TOKEN_FIELDS = ("token", "manufacturer", "model", "serial")
_STABLE_SLOT_FIELDS = ("slot-description", "slot-manufacturer")


class TargetSelectionError(ValueError):
    """The URI does not prove one target. Messages never contain selector values."""

    def __init__(self, code: SelectionCode, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class SlotObservation:
    """One token-present slot. ``fields`` holds confirmed values under URI names.

    An absent name is unknown; an empty string is a confirmed empty field.
    """

    raw_id: int
    fields: Mapping[str, str] = field(repr=False)


@dataclass(frozen=True, slots=True)
class CopyableURI:
    """A URI proven to select one slot of one inventory, or the reason there is none."""

    uri: Pkcs11URI | None = field(repr=False)
    transient: bool = False
    reason: str | None = None


def resolve_uri(
    uri: Pkcs11URI, rows: Sequence[SlotObservation | None], *, complete: bool = True
) -> int:
    """Return the position of the single match.

    ``None`` rows are positions the module did not confirm; ``complete=False``
    says the extent of the list itself is unknown.
    """
    expected = uri.attributes()
    partial = not complete
    matches: list[int] = []
    for index, row in enumerate(rows):
        if row is None:
            partial = True
            continue
        actual: dict[str, str | int] = {**row.fields, "slot-id": row.raw_id}
        if any(actual[name] != value for name, value in expected.items() if name in actual):
            continue
        if not expected.keys() <= actual.keys():
            partial = True
            continue
        matches.append(index)
    if len(matches) > 1:
        raise TargetSelectionError("ambiguous", "The URI matches more than one token")
    if partial:
        raise TargetSelectionError(
            "unconfirmed",
            "The module returned incomplete slot or token data, so the URI cannot be "
            "proven to match exactly one token",
        )
    if not matches:
        raise TargetSelectionError("no_match", "No token matches the URI")
    return matches[0]


def copyable_uri(
    index: int, rows: Sequence[SlotObservation | None], *, complete: bool = True
) -> CopyableURI:
    """Choose the smallest URI of stable fields that selects ``rows[index]`` only."""
    row = rows[index]
    if row is None:
        return CopyableURI(None, reason="the slot position is unconfirmed")
    if "token" not in row.fields and "serial" not in row.fields:
        return CopyableURI(None, reason="the token identity is unconfirmed")

    def selects(attributes: dict[str, str | int]) -> Pkcs11URI | None:
        uri = uri_from_attributes(attributes)
        try:
            format_pkcs11_uri(uri)
            if resolve_uri(uri, rows, complete=complete) != index:
                return None
        except (URIError, TargetSelectionError):
            return None
        return uri

    for group in (_STABLE_TOKEN_FIELDS, _STABLE_SLOT_FIELDS):
        names = [name for name in group if row.fields.get(name)]
        choices = [c for n in range(1, len(names) + 1) for c in combinations(names, n)]
        # The label is what an operator recognizes: keep it whenever there is one.
        choices.sort(key=lambda c: ("token" in names and "token" not in c, len(c)))
        for choice in choices:
            if uri := selects({name: row.fields[name] for name in choice}):
                return CopyableURI(uri)
    if uri := selects({"slot-id": row.raw_id}):
        return CopyableURI(uri, transient=True, reason="no stable field is unique")
    return CopyableURI(None, reason="the inventory is ambiguous or incomplete")
