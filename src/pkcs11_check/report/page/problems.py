"""The problems of a run in the order in which somebody has to look at them."""

from __future__ import annotations

from collections.abc import Container, Mapping
from dataclasses import dataclass

from pkcs11_check.report.page.causes import Cause, causes
from pkcs11_check.report.page.run import BAD, Case, Run

#: What a test was before -> how the page says it. It ran then, so now it got worse.
RAN = {
    "passed": "passed before",
    "xpassed": "passed before",
    "xfailed": "xfailed before",
    "unknown": "did not fail before",
}
_OTHERS = {"skipped": "skipped before", "": "not there before"}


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
        words = {**RAN, **_OTHERS}.get(self.before)
        return f"**new**, {words}, now {self.cause.outcome}" if words else "failed before too"

    @property
    def place(self) -> tuple[bool, int, bool, tuple[int, int, int]]:
        """A crash first, then what got worse, then what is new, then the old ones."""
        order, outcome = ("regression", "new", "old", ""), self.cause.outcome
        alive = outcome not in ("crashed", "timeout")
        return alive, order.index(self.state), outcome not in BAD, self.cause.rank


def problems_of(
    run: Run,
    earlier: Mapping[str, str] | None = None,
    *,
    lost: Container[str] = (),
    known: Container[str] = (),
) -> list[Problem]:
    """The tests that did not pass, by cause and by what they were before.

    ``earlier`` has the results of an older run, without a test that it did not have. ``lost``
    are tests that passed before and do not run or are xfailed now: these are problems only
    because of that. ``known`` are failures that somebody has accepted.
    """
    groups: dict[str | None, list[Case]] = {}
    for case in run.cases.values():
        if case.name not in known and (case.outcome in BAD or case.name in lost):
            was = None if earlier is None else earlier.get(case.name, "")
            groups.setdefault("failed" if was in BAD else was, []).append(case)
    found = [
        Problem(cause, _state(was), was or "")
        for was, cases in groups.items()
        for cause in causes(cases, {case.outcome for case in cases})
    ]
    return sorted(found, key=lambda one: one.place)


def _state(was: str | None) -> str:
    if was is None:
        return ""
    return "regression" if was in RAN else "new" if was in _OTHERS else "old"
