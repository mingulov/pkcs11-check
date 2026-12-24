"""Tell the reader of a run once which function the module does not implement.

A module may answer CKR_FUNCTION_NOT_SUPPORTED for a function that many tests need. Each of
them is only a skip then, so the run says it as a whole.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

#: The functions that tests need to get an object to work with, or to handle one.
ABOUT_OBJECTS = (
    "C_CopyObject",
    "C_CreateObject",
    "C_DestroyObject",
    "C_FindObjectsInit",
    "C_GenerateKey",
    "C_GenerateKeyPair",
    "C_SetAttributeValue",
)
_NAMES = "|".join(ABOUT_OBJECTS)
_SAID = re.compile(
    rf"(?:does not (?:implement|support)|\bno) ({_NAMES})\b"
    rf"|\b({_NAMES}) (?:is )?(?:not supported|capability unavailable)"
)


def describe_missing_functions(units: Iterable[Mapping[str, Any]]) -> str | None:
    """What a run skipped because of a missing function, from its skip reasons."""
    skipped: Counter[str] = Counter()
    for unit in units:
        for reason, count in (unit.get("skip_reasons") or {}).items():
            if said := _SAID.search(reason):
                skipped[said[1] or said[2]] += count
    if not skipped:
        return None
    counts = ", ".join(f"{function} ({count})" for function, count in skipped.most_common())
    return f"The module does not support these functions; skipped tests that need them: {counts}."


__all__ = ["ABOUT_OBJECTS", "describe_missing_functions"]
