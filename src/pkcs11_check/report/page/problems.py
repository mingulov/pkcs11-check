"""The problems of a run in the order in which somebody has to look at them."""

from __future__ import annotations

from collections.abc import Container, Mapping
from dataclasses import dataclass

from pkcs11_check.core.deviations import WORD, kind_of
from pkcs11_check.report.page.causes import Cause, causes
from pkcs11_check.report.page.run import BAD, Case, Run

#: What a test was before -> how the page says it. It ran then, so now it got worse.
RAN = {
    "passed": "passed before",
    "xpassed": "passed before",
    "xfailed": "a deviation before",
    "unknown": "did not fail before",
}
_OTHERS = {"skipped": "skipped before", "": "not there before"}
_DEVIATES = "xfailed"


@dataclass(frozen=True)
class Problem:
    """One cause. With an older run, tests that were different before are different problems."""

    cause: Cause
    state: str = ""
    """``regression``, ``new`` or ``old``; empty if there is no older run."""
    before: str = ""

    @property
    def mark(self) -> str:
        if not self.state:
            return ""
        if self.state == "old":
            return "failed before too"
        words = {**RAN, **_OTHERS}.get(self.before, "failed before")
        if self.cause.outcome == _DEVIATES:
            return f"**new**, {words}, now a {WORD}: {kind_of(self.cause.reason)}"
        return f"**new**, {words}, now {self.cause.outcome}"

    @property
    def place(self) -> tuple[bool, int, bool, tuple[int, int, int]]:
        """A crash first, then what got worse, what is new, the old ones, and new deviations."""
        order, outcome = ("regression", "new", "old", ""), self.cause.outcome
        at = order.index(self.state)
        if self.state == "new" and outcome == _DEVIATES:
            at = len(order)
        return not self.cause.ending, at, outcome not in BAD, self.cause.rank


def problems_of(
    run: Run,
    earlier: Mapping[str, str] | None = None,
    *,
    lost: Container[str] = (),
    known: Container[str] = (),
) -> list[Problem]:
    """The tests that did not pass, by cause and by what they were before.

    ``earlier`` has the results of an older run, without a test that it did not have. ``lost``
    are tests that do not run or are a deviation now and were better or unknown before: these are
    problems only because of that. ``known`` are failures that somebody has accepted.
    """
    groups: dict[tuple[str | None, bool], list[Case]] = {}
    for case in run.cases.values():
        if case.name not in known and (case.outcome in BAD or case.name in lost):
            was = None if earlier is None else earlier.get(case.name, "")
            key = "failed" if was in BAD else was, case.outcome == _DEVIATES
            groups.setdefault(key, []).append(case)
    found = [
        Problem(cause, _state(was, deviates=deviates), was or "")
        for (was, deviates), cases in groups.items()
        for cause in causes(cases, {case.outcome for case in cases})
    ]
    return sorted(found, key=lambda one: one.place)


def _state(was: str | None, *, deviates: bool) -> str:
    """A test that failed before and deviates now is a new deviation, and not an old failure."""
    if was is None:
        return ""
    return "regression" if was in RAN else "new" if was in _OTHERS or deviates else "old"
