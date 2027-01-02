"""The result of a CI run, from what was found. The table of ``docs/ci.md`` is here; no file is."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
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
    "jobs": ("fail", "fail", "fail"),
    "build-incomplete": ("fail", "fail", "fail"),
    "build-failed": ("fail", "fail", "fail"),
    "build-result": ("fail", "fail", "fail"),
    "builds-not-compared": ("fail", "fail", "fail"),
    "crash": ("fail", "fail", "fail"),
    "regression": ("fail", "fail", "show"),
    "mechanism-gone": ("fail", "fail", "show"),
    "known-failure-changed": ("fail", "fail", "show"),
    "list-not-applied": ("fail", "fail", "show"),
    "not-listed": ("fail", "fail", "show"),
    "baseline-required": ("fail", "fail", "fail"),
    "new-failure": ("review", "fail", "show"),
    "not-compared": ("review", "review", "review"),
    "compared-partly": ("review", "review", "show"),
    "nothing-tested": ("review", "review", "review"),
    "old-failure": ("review", "fail", "show"),
    # A deviation is a difference from the standard, which somebody has to look at.
    "new-deviation": ("review", "review", "show"),
    "old-deviation": ("review", "review", "show"),
    # Each build has its own result under these choices, so here they do not block again.
    "build-failures": ("review", "review", "show"),
    "different": ("review", "review", "show"),
    "build-deviations": ("review", "review", "show"),
    "measurement": ("note", "note", "note"),
    "not-run": ("note", "note", "note"),
    "unknown": ("note", "note", "note"),
    "own-result": ("note", "note", "note"),
    "since-not-compared": ("note", "note", "note"),
    "other-conditions": ("note", "note", "note"),
}
_IN_HEADING = 3
#: These are in the heading also behind the first ones: else nobody would see the number.
_ALWAYS_IN_HEADING = {"new-deviation", "old-deviation", "build-deviations"}


@dataclass(frozen=True)
class Side:
    """An older report: how the page calls it, and why it was not compared, if so."""

    name: str
    reason: str = ""


@dataclass(frozen=True)
class Evidence:
    """What was found in one run. What the user's list of known failures has is in no number."""

    #: What was tested and the numbers, for a heading that has nothing else to say.
    scope: str = ""
    #: Why there is no usable result at all.
    error: str = ""
    #: Each part of the run that has no result.
    missing: tuple[str, ...] = ()
    #: That a saved report has only its numbers, and the result that it got when it was made.
    no_log: str = ""
    own: str = ""
    #: Tests that did run, with any result.
    ran: int = 0
    crashed: int = 0
    timeout: int = 0
    errors: int = 0
    #: Helper processes that crashed or hung while a test watched them.
    helpers: int = 0
    #: The failed tests that watched them and are in no other number.
    watchers: int = 0
    #: Measurements of the profile that crashed or got no answer.
    profile_crashes: int = 0
    regressions: int = 0
    gone: tuple[str, ...] = ()
    new_failures: int = 0
    #: Failures of the baseline too, or all failures if there is no comparison.
    old_failures: int = 0
    #: The same of the tests that are xfailed. One that passed before is a regression.
    new_deviations: int = 0
    old_deviations: int = 0
    #: How many causes each of these four numbers has, if each of its tests has a name.
    causes: Mapping[str, int] = field(default_factory=dict)
    #: Why only a part was compared, and what can be different without a sign of it.
    limits: tuple[str, ...] = ()
    unsure: tuple[str, ...] = ()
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
class BuildsEvidence:
    """What was found about several builds side by side."""

    #: How many builds there have to be, and how many of them have a complete report.
    wanted: int = 0
    complete: int = 0
    #: Whether nobody said which builds there are.
    unnamed: bool = False
    #: Why nobody knows all builds, and what is missing in a build that is there.
    gaps: tuple[str, ...] = ()
    #: How the jobs of the builds ended, if no report explains it.
    jobs: str = ""
    incomplete: tuple[str, ...] = ()
    #: The builds that do not pass on their own.
    failed: tuple[str, ...] = ()
    #: The result that each of them got when it was made, if that is the reason.
    own: tuple[str, ...] = ()
    #: The failed tests of all builds, and how many builds have one. ``accepted``: whether the
    #: list of known failures has others.
    failures: int = 0
    failing: int = 0
    accepted: bool = False
    #: The deviations of all builds, and how many builds have one.
    deviations: int = 0
    deviating: int = 0
    #: The tests with different results where they ran, and those that not each build ran.
    different: int = 0
    not_run: int = 0
    measurements: int = 0
    #: Why their tests were not compared, and whether somebody has named the builds.
    not_compared: str = ""
    must_compare: bool = False
    conditions: tuple[str, ...] = ()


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
    policy: FindingsPolicy = "auto"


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
    # A baseline that is required has to cover everything.
    if given.limits:
        kind = "baseline-required" if require_baseline else "compared-partly"
        first, *rest = given.limits
        more = f", and {count(len(rest), 'more reason')}" if rest else ""
        yield kind, f"compared in part with {before}: {first}{more}"
        for text in rest:
            yield "unknown", text
    for text in given.unsure:
        yield ("baseline-required" if require_baseline else "unknown"), text
    if given.no_log:
        yield "unknown", given.no_log
    if given.own:
        yield "own-result", f"when it was made, its result was: {given.own}"
    if not given.ran:
        yield "nothing-tested", "nothing was tested, every test was skipped"
    if given.measurements:
        what = count(given.measurements, "measurement")
        yield "measurement", f"{what} of the profile ended with an unexpected answer"
    if given.since and given.since.reason:
        text = f"NOT COMPARED with {given.since.name}: {given.since.reason}"
        yield "since-not-compared", text


def _failures(given: Evidence, before: str) -> Iterator[tuple[str, str]]:
    """The failures and the deviations, under one rule.

    With a list, a failure that nobody knew blocks, also with a baseline.
    """
    unknown = " not in the list of known failures" if given.has_list else ""
    for what, new, old, blocks in (
        ("failure", given.new_failures, given.old_failures, given.has_list),
        ("deviation", given.new_deviations, given.old_deviations, False),
    ):
        for state, number in (("new", new), ("old", old)):
            if not number:
                continue
            kind = f"{state}-{what}"
            causes = given.causes.get(kind, number)
            text = count(number, f"new {what}" if state == "new" else what)
            text += f" ({count(causes, 'cause')})" if causes != number else ""
            if state == "old" and given.compared:
                yield kind, text + f", {'all ' if number > 1 else ''}in {before} too"
            else:
                yield ("not-listed" if blocks else kind), text + unknown


def _points(found: Iterable[tuple[str, str]], policy: FindingsPolicy) -> list[Point]:
    """What each thing means under this ``--fail-on-findings``, the worst one first."""
    column, order = _POLICIES.index(policy), list(_LEVELS)
    points = [Point(kind, _LEVELS[kind][column], text) for kind, text in found]
    return sorted(points, key=lambda one: order.index(one.kind))


def _verdict(
    points: list[Point],
    told: list[Point],
    policy: FindingsPolicy,
    *,
    incomplete: bool,
    about: Sequence[str] = (),
) -> Verdict:
    """``told`` are the points for the heading, and ``about`` the words in front of them."""
    failed = any(one.level == "fail" for one in points)
    review = bool(told) and not failed
    labels = ["CI FAIL" if failed else "CI PASS", *(["REVIEW"] if review else [])]
    labels += ["INCOMPLETE"] if incomplete else []
    always = [one for one in told[_IN_HEADING:] if one.kind in _ALWAYS_IN_HEADING]
    shown = [*told[:_IN_HEADING], *always]
    words = [one.text + (" (not blocking)" if one.level == "show" else "") for one in shown]
    more = [f"and {len(told) - len(shown)} more"] if len(told) > len(shown) else []
    return Verdict(
        "fail" if failed else "pass",
        " · ".join([*labels, *about, *words, *more]),
        incomplete=incomplete,
        review=review,
        points=tuple(points),
        policy=policy,
    )


def decide(given: Evidence, policy: FindingsPolicy, *, require_baseline: bool = False) -> Verdict:
    """The result under this ``--fail-on-findings``, with what has to be said, the worst first."""
    if given.error:
        return Verdict("error", f"SETUP ERROR · {given.error}", incomplete=True, policy=policy)
    points = _points(_found(given, require_baseline=require_baseline), policy)
    told = [one for one in points if one.level != "note"]
    about = []
    if given.missing:
        if any(one.kind != "incomplete" for one in told):  # The reasons are below the heading.
            told = [one for one in told if one.kind != "incomplete"]
    elif not told:
        about += [f"no regression against {given.baseline.name}"] if given.baseline else []
        about += [given.scope] if given.scope else []
    return _verdict(points, told, policy, incomplete=bool(given.missing), about=about)


def decide_builds(given: BuildsEvidence, policy: FindingsPolicy) -> Verdict:
    """The same for several builds. A difference between them never blocks."""
    points = _points(_found_in_builds(given), policy)
    # These are the reasons why a build failed, and the heading has its name once.
    reasons = ("build-incomplete", "build-result")
    told = [one for one in points if one.level != "note" and one.kind not in reasons]
    incomplete = bool(given.gaps or given.jobs or given.incomplete)
    about = [f"{given.complete} of {given.wanted} builds complete"]
    if not incomplete and not given.failures and not given.failed:
        about.append("only known failures" if given.accepted else "no test failures")
    return _verdict(points, told, policy, incomplete=incomplete, about=about)


def _found_in_builds(given: BuildsEvidence) -> Iterator[tuple[str, str]]:
    for text in given.gaps:
        yield "incomplete", text
    if given.jobs:
        yield "jobs", given.jobs
    for text in given.incomplete:
        yield "build-incomplete", text
    if given.failed:
        what = f"{count(len(given.failed), 'build')} failed"
        yield "build-failed", f"{what}: {', '.join(given.failed)}"
    for text in given.own:
        yield "build-result", text
    if given.not_compared:
        kind = "builds-not-compared" if given.must_compare else "not-compared"
        yield kind, f"NOT COMPARED: {given.not_compared}"
    if given.failures:
        where = count(given.failing, "build")
        yield "build-failures", f"{count(given.failures, 'failure')} in {where}"
    if given.deviations:
        where = count(given.deviating, "build")
        yield "build-deviations", f"{count(given.deviations, 'deviation')} in {where}"
    if given.different:
        yield "different", count(given.different, "different result")
    if given.not_run:
        yield "not-run", f"{count(given.not_run, 'test')} that not each build ran"
    if given.measurements:
        yield "different", count(given.measurements, "different measurement")
    for text in given.conditions:
        yield "other-conditions", text
    if given.unnamed:
        text = "only the given reports were looked at, because nobody said which builds there are"
        yield "unknown", text
