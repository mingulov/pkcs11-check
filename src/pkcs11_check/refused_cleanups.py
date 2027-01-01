"""Record the clean-ups that the module refused.

A test destroys the objects that it made, and goes on after a refusal. That must not get lost,
because the object stays, and the module may refuse what it has to allow.
`raw.recipes.destroy_quietly` records each refusal here, without a call of the module. If the
refusal is wrong, a test that passed is a deviation. It never hides a failure.

The plugin moves the records of one phase of a test into its report as the property
``PROPERTY``, with one entry for each kind of refusal::

    {"v": 1, "refused": [{"operation": "C_DestroyObject", "rv": 27,
     "name": "CKR_ACTION_PROHIBITED", "known": true, "count": 1}]}

``rv`` and ``name`` are null if the call gave no return code. ``known`` says that the test
program made the object and that nothing had ended it since. ``asked_for`` is there, and true,
if the test itself had asked for an object that cannot be destroyed.

A report without the property says that no refusal was recorded. When the process dies during a
test, its records are lost. A probe process does not pass its records on.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

PROPERTY = "pkcs11_cleanup"
VERSION = 1
#: Where the detail of a unit keeps the entries, each with the ``nodeid`` of its test.
IN_DETAIL = "_refused_cleanups"

_FIELDS = ("operation", "rv", "name", "known", "asked_for")

_refused: Counter[tuple[int | None, bool, bool]] = Counter()


def note_refused_destroy(rv: int | None, *, known: bool, asked_for: bool = False) -> None:
    """``C_DestroyObject`` returned ``rv``, or nothing (None), for an object of a test."""
    from pkcs11_check.raw.types_std import CKR_OBJECT_HANDLE_INVALID

    if rv == CKR_OBJECT_HANDLE_INVALID and not known:
        return  # mostly destroyed before, or never made
    _refused[rv, known, asked_for] += 1


def take_refused_cleanups() -> dict[str, Any] | None:
    """Return the records since the last call and forget them; None without any."""
    if not _refused:
        return None
    from pkcs11_check.raw.rv import ckr_name

    found = [
        {
            "operation": "C_DestroyObject",
            "rv": rv,
            "name": None if rv is None else ckr_name(rv),
            "known": known,
        }
        | ({"asked_for": True} if asked_for else {})
        | {"count": count}
        for (rv, known, asked_for), count in _refused.items()
    ]
    _refused.clear()
    return {"v": VERSION, "refused": found}


def properties_of(user_properties: object) -> list[Any]:
    """The pairs of a saved report that hold these records."""
    if not isinstance(user_properties, list | tuple):
        return []
    return [
        pair
        for pair in user_properties
        if isinstance(pair, list | tuple) and len(pair) == 2 and pair[0] == PROPERTY
    ]


def refused_in(user_properties: object) -> Iterator[dict[str, Any]]:
    """The entries that a saved report has under ``PROPERTY``, without damaged ones."""
    for pair in properties_of(user_properties):
        entries = pair[1].get("refused") if isinstance(pair[1], Mapping) else None
        for entry in entries if isinstance(entries, list) else ():
            if isinstance(entry, Mapping) and type(entry.get("count")) is int:
                yield {name: entry[name] for name in _FIELDS if name in entry} | {
                    "count": entry["count"]
                }


def needs_a_look(entry: Mapping[str, Any]) -> bool:
    """Whether a refusal is a warning: it is not what the test had asked for.

    Without knowing the object, an ordinary refusal can be right. An undefined code and an
    error of the device never are.
    """
    from pkcs11_check.raw.rv import is_undefined_ckr
    from pkcs11_check.raw.types_std import (
        CKR_DEVICE_ERROR,
        CKR_DEVICE_MEMORY,
        CKR_DEVICE_REMOVED,
    )

    rv = entry.get("rv")
    if isinstance(rv, int):
        if rv in (CKR_DEVICE_ERROR, CKR_DEVICE_MEMORY, CKR_DEVICE_REMOVED) or is_undefined_ckr(rv):
            return True
    return entry.get("known") is True and not entry.get("asked_for")


def record_wrong_ones(refused: Iterable[Mapping[str, Any]]) -> None:
    """Record each answer of the module that `needs_a_look` as a deviation of this test."""
    from pkcs11_check.classification import record_wrong_step

    for entry in refused:
        if entry.get("rv") is not None and needs_a_look(entry):
            record_wrong_step(
                "honest_deviation",
                kind="lifecycle",
                label=f"clean-up: {entry['name']}",
                operation=entry["operation"],
                inherit_mechanism=False,
                expected="CKR_OK",
                actual=entry["rv"],
                summary=f"{describe(entry)} for an object that the test had made",
            )


def describe(entry: Mapping[str, Any]) -> str:
    """What was refused, for a reader."""
    from pkcs11_check.raw.types_std import CKR_OBJECT_HANDLE_INVALID

    operation = entry.get("operation")
    if entry.get("rv") is None:
        return f"{operation} gave no return code"
    if entry.get("rv") == CKR_OBJECT_HANDLE_INVALID and entry.get("known"):
        return f"{operation}: the module no longer knows an object it made ({entry.get('name')})"
    return f"{operation} returned {entry.get('name')}"


def warnings_for(refused: Iterable[Mapping[str, Any]]) -> list[str]:
    """One line for each kind of refusal that needs a look. Each entry names its ``nodeid``."""
    found: dict[str, list[Mapping[str, Any]]] = {}
    for entry in refused:
        if needs_a_look(entry):
            found.setdefault(describe(entry), []).append(entry)
    return [f"{text}: {_places(entries)}" for text, entries in found.items()]


def end_of_run_lines(details: Iterable[Mapping[str, Any]]) -> list[str]:
    """The number of refused clean-ups of a run, for its last lines; nothing without any."""
    refused = [entry for detail in details for entry in detail.get(IN_DETAIL, ())]
    look = [entry for entry in refused if needs_a_look(entry)]
    others = sum(entry["count"] for entry in refused) - sum(entry["count"] for entry in look)
    more = f"{others} more can be right: the test asked for it, or the object is not known"
    if look:
        text = f"Refused clean-ups: {_places(look)} ({describe(look[0])})"
        return [text + (f"; {more}" if others else "")]
    return [f"Refused clean-ups: 0 to look at; {more}"] if others else []


def saved_in(quality: Path) -> dict[str, Any]:
    """What `end_of_run_lines` needs, from the ``quality.json`` of the run."""
    try:
        saved = json.loads(quality.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}  # the run itself says that the report could not be written
    entries = saved.get("refused_cleanups") if isinstance(saved, dict) else None
    return {IN_DETAIL: entries} if isinstance(entries, list) else {}


def _places(entries: Sequence[Mapping[str, Any]]) -> str:
    tests = list(dict.fromkeys(entry["nodeid"] for entry in entries))
    count = sum(entry["count"] for entry in entries)
    return f"{count} in {len(tests)} test{'s' if len(tests) != 1 else ''}, first {tests[0]}"
