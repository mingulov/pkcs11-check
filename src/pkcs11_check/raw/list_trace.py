"""What a call for the list of slots or mechanisms gave, for the trace of return values.

The two functions return `CKR_OK` for a list that is complete, cut or in another order, so the
return values alone do not explain what a reader of the list decided. The values do not matter
for that: a label stands for each of them, the same one as long as the trace runs.
"""

from __future__ import annotations

from typing import Any

from . import red_zones
from .types_std import CKR_BUFFER_TOO_SMALL, CKR_OK

#: Function -> position of the list. The number of its entries comes right after it.
LISTS = {"C_GetSlotList": 1, "C_GetMechanismList": 1}
#: No module has so many. The rest is counted.
MOST_ENTRIES = 1024

_HAVE_A_COUNT = (int(CKR_OK), int(CKR_BUFFER_TOO_SMALL))


class Labels:
    """A number for each value that a function returned, in the order in which they came."""

    def __init__(self) -> None:
        self._known: dict[str, dict[int, int]] = {}

    def of(self, name: str, values: list[int]) -> list[int]:
        known = self._known.setdefault(name, {})
        return [known.setdefault(value, len(known)) for value in values]


def before(name: str, args: tuple[Any, ...]) -> tuple[dict[str, Any], list[int]] | None:
    """What the caller offers, and what is in its buffer. None: not known, or another function."""
    place = LISTS.get(name)
    if place is None or len(args) < place + 2:
        return None
    buffer, count = args[place : place + 2]
    is_query = red_zones.is_null(buffer)
    if is_query is None:
        return None
    if is_query:
        return {"form": "query"}, []
    room = None if red_zones.is_null(count) else red_zones.ulong_at(count)
    return {"form": "fill", "room": room}, red_zones.ulongs_at(buffer, room or 0)


def after(
    offer: tuple[dict[str, Any], list[int]],
    name: str,
    args: tuple[Any, ...],
    rv: int,
    labels: Labels,
) -> dict[str, Any]:
    """The field ``list`` of the row: the offer and what came back.

    An entry is None if the buffer has the value from before the call there.
    """
    row, old = offer
    place = LISTS[name]
    count = red_zones.ulong_at(args[place + 1]) if rv in _HAVE_A_COUNT else None
    if count is None:
        return row
    row = {**row, "count": count}
    if row["form"] == "query" or rv != CKR_OK or (count and not old):
        return row
    new = red_zones.ulongs_at(args[place], min(count, len(old)))
    written = iter(labels.of(name, [value for at, value in enumerate(new) if value != old[at]]))
    entries = [None if value == old[at] else next(written) for at, value in enumerate(new)]
    row["entries"] = entries[:MOST_ENTRIES]
    if len(entries) > MOST_ENTRIES:
        row["not_shown"] = len(entries) - MOST_ENTRIES
    return row
