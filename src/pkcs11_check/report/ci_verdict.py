"""The result of a CI run, from what was found. The table of ``docs/ci.md`` is here; no file is."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal

from pkcs11_check.report.ci_request import FindingsPolicy
from pkcs11_check.report.page.text import count, short

Result = Literal["pass", "fail", "error"]
Level = Literal["fail", "review", "show", "note"]
EXIT_CODES: dict[Result, int] = {"pass": 0, "fail": 1, "error": 2}

_POLICIES: tuple[FindingsPolicy, ...] = ("auto", "true", "false")
#: What each thing means under ``auto``, ``true`` and ``false``, in the order of the page.
#: ``show`` is in the heading and does not block; ``note`` is only in the text below it.
_LEVELS: dict[str, tuple[Level, Level, Level]] = {
    "incomplete": ("fail", "fail", "fail"),
    "crash": ("fail", "fail", "fail"),
    "regression": ("fail", "fail", "show"),
    "mechanism-gone": ("fail", "fail", "show"),
    "known-failure-changed": ("fail", "fail", "show"),
    "list-not-applied": ("fail", "fail", "show"),
    "not-listed": ("fail", "fail", "show"),
    "baseline-required": ("fail", "fail", "fail"),
    "new-failure": ("review", "fail", "show"),
    "not-compared": ("review", "review", "review"),
    "tests-gone": ("review", "review", "show"),
    "nothing-tested": ("review", "review", "review"),
    "old-failure": ("review", "fail", "show"),
    "measurement": ("note", "note", "note"),
    "compared-partly": ("note", "note", "note"),
    "since-not-compared": ("note", "note", "note"),
}
_IN_HEADING = 3


@dataclass(frozen=True)
class Side:
    """An older report: how the page calls it, and why it was not compared, if so."""

    name: str
    reason: str = ""


@dataclass(frozen=True)
class Evidence:
    """What was found in one run. Known failures of the user's list are in no number."""

    #: Why there is no usable result at all.
    error: str = ""
    #: Each part of the run that has no result.
    missing: tuple[str, ...] = ()
    #: Tests that did run, with any result.
    ran: int = 0
    crashed: int = 0
    timeout: int = 0
    errors: int = 0
    #: Helper processes that crashed or hung while a test watched them.
    helpers: int = 0
    #: Measurements of the profile that crashed or got no answer.
    profile_crashes: int = 0
    regressions: int = 0
    gone: tuple[str, ...] = ()
    new_failures: int = 0
    #: Failures of the baseline too, or all failures if there is no comparison.
    old_failures: int = 0
    #: Tests of the baseline that the run does not have.
    vanished: int = 0
    #: Why something can be worse that the comparison does not show.
    limits: tuple[str, ...] = ()
    has_list: bool = False
    list_problem: str = ""
    changed: int = 0
    #: Measurements of the profile that ended with an unexpected code.
    measurements: int = 0
    baseline: Side | None = None
    since: Side | None = None

    @property
    def compared(self) -> bool:
        return self.baseline is not None and not self.baseline.reason


@dataclass(frozen=True)
class Point:
    """One thing that the reader has to know, and whether it blocks."""

    kind: str
    level: Level
    text: str


@dataclass(frozen=True)
class Verdict:
    result: Result
    headline: str
    incomplete: bool
    #: Whether it is green, and somebody should look at it.
    review: bool = False
    points: tuple[Point, ...] = ()


def _found(given: Evidence, *, require_baseline: bool) -> Iterator[tuple[str, str]]:
    """The kind and the words of each thing that was found."""
    for text in given.missing:
        yield "incomplete", text
    for number, one, many in (
        (given.crashed, "test crashed", "tests crashed"),
        (given.timeout, "test without an answer", "tests without an answer"),
        (given.errors, "error around a test", "errors around tests"),
        (given.helpers, "crash in a helper process", "crashes in helper processes"),
        (given.profile_crashes, "crash in the profile", "crashes in the profile"),
    ):
        if number:
            yield "crash", count(number, one, many)
    before = given.baseline.name if given.baseline else ""
    if given.regressions:
        yield "regression", f"{count(given.regressions, 'regression')} against {before}"
    if given.gone:
        names = ", ".join(short(name) for name in given.gone[:5])
        more = f" and {len(given.gone) - 5} more" if len(given.gone) > 5 else ""
        what = count(len(given.gone), "mechanism is", "mechanisms are")
        yield "mechanism-gone", f"{what} gone: {names}{more}"
    if given.changed:
        what = count(given.changed, "known failure is", "known failures are")
        yield "known-failure-changed", f"{what} not as listed"
    if given.list_problem:
        text = f"the list of known failures was not applied: {given.list_problem}"
        yield "list-not-applied", text
    if given.baseline is None:
        if require_baseline:
            yield "baseline-required", "NOT COMPARED: no baseline was given"
    elif given.baseline.reason:
        kind = "baseline-required" if require_baseline else "not-compared"
        yield kind, f"NOT COMPARED with {before}: {given.baseline.reason}"
    yield from _failures(given, before)
    # A baseline that is required has to cover each test that it has.
    if given.vanished:
        what = count(given.vanished, "test")
        kind = "baseline-required" if require_baseline else "tests-gone"
        yield kind, f"{what} of {before} {'is' if given.vanished == 1 else 'are'} gone"
    for text in given.limits:
        yield ("baseline-required" if require_baseline else "compared-partly"), text
    if not given.ran:
        yield "nothing-tested", "nothing was tested, every test was skipped"
    if given.measurements:
        what = count(given.measurements, "measurement")
        yield "measurement", f"{what} of the profile ended with an unexpected answer"
    if given.since and given.since.reason:
        text = f"NOT COMPARED with {given.since.name}: {given.since.reason}"
        yield "since-not-compared", text


def _failures(given: Evidence, before: str) -> Iterator[tuple[str, str]]:
    """The failed tests. With a list, one that nobody knew blocks, also with a baseline."""
    unknown = " not in the list of known failures" if given.has_list else ""
    if given.new_failures:
        kind = "not-listed" if given.has_list else "new-failure"
        yield kind, count(given.new_failures, "new failure") + unknown
    if given.old_failures:
        text = count(given.old_failures, "failure")
        if given.compared:
            text += f", {'all ' if given.old_failures > 1 else ''}in {before} too"
            yield "old-failure", text
        else:
            yield ("not-listed" if given.has_list else "old-failure"), text + unknown


def decide(given: Evidence, policy: FindingsPolicy, *, require_baseline: bool = False) -> Verdict:
    """The result under this ``--fail-on-findings``, with what has to be said, the worst first."""
    if given.error:
        return Verdict("error", f"SETUP ERROR · {given.error}", incomplete=True)
    column, order = _POLICIES.index(policy), list(_LEVELS)
    points = [
        Point(kind, _LEVELS[kind][column], text)
        for kind, text in _found(given, require_baseline=require_baseline)
    ]
    points.sort(key=lambda one: order.index(one.kind))
    told = [one for one in points if one.level != "note"]
    failed = any(one.level == "fail" for one in told)
    labels = ["CI FAIL" if failed else "CI PASS", *(["REVIEW"] if told and not failed else [])]
    if given.missing:
        labels.append("INCOMPLETE")
        if any(one.kind != "incomplete" for one in told):  # The reasons are below the heading.
            told = [one for one in told if one.kind != "incomplete"]
    elif not told and given.baseline:
        labels.append(f"no regression against {given.baseline.name}")
    words = [one.text + (" (not blocking)" if one.level == "show" else "") for one in told]
    more = [f"and {len(words) - _IN_HEADING} more"] if len(words) > _IN_HEADING else []
    return Verdict(
        "fail" if failed else "pass",
        " · ".join([*labels, *words[:_IN_HEADING], *more]),
        incomplete=bool(given.missing),
        review=bool(told) and not failed,
        points=tuple(points),
    )
