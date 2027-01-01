"""The words for a deviation: a test that pytest and our files call ``xfailed``.

The module differs from the standard there, in a milder way than in a failure. Nobody expects
it, so a text for people says "deviation". Names in files for programs stay as they are.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

WORD = "deviation"
#: What each recorded reason means, in the order of a page.
KINDS = {
    "not_operational": "offered, but does not work",
    "nonspec_reject": "wrong error code",
    "honest_deviation": "differs from the standard",
    "undeclared_capability": "works, but is not announced",
}


def kind_of(reason: str) -> str:
    """The kind of a deviation in words. One without a known reason is different all the same."""
    return KINDS.get(reason, KINDS["honest_deviation"])


def outcome_word(outcome: str) -> str:
    """The outcome of a test for a person, also of several: ``xfailed or skipped``."""
    return outcome.replace("xfailed", WORD)


def deviations(number: int) -> str:
    """``1 deviation``, ``2 deviations``."""
    return f"{number} {WORD}" + ("" if number == 1 else "s")


def deviation_end_lines(summary: Mapping[str, Any], log: Path | None) -> list[str]:
    """That a run has deviations to look at, with their causes if its log is there."""
    if not summary.get("xfailed"):
        return []
    from pkcs11_check.report.at_the_end import deviation_lines

    return deviation_lines(summary["xfailed"], log)
