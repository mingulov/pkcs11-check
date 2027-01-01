"""The words for a deviation: a test that pytest and our files call ``xfailed``.

The module differs from the standard there, in a milder way than in a failure. Nobody expects
it, so a text for people says "deviation". Names in files for programs stay as they are.
"""

from __future__ import annotations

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
    """The outcome of a test for a person."""
    return WORD if outcome == "xfailed" else outcome
