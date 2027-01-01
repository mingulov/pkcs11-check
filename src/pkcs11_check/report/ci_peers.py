"""Several builds side by side. None of them is the older one, so a difference is no regression."""

from __future__ import annotations

import os
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.report.ci_bundle import COUNTS, Decision, finding_record, write_report
from pkcs11_check.report.ci_compare import NO_NAME, Report, conditions
from pkcs11_check.report.ci_evidence import Seen, look, unreadable
from pkcs11_check.report.ci_page import fits, point_lines, short, whole
from pkcs11_check.report.ci_request import CiRequest, FindingsPolicy, SummaryForm
from pkcs11_check.report.ci_verdict import BuildsEvidence, Verdict, decide_builds
from pkcs11_check.report.page.causes import Cause, causes
from pkcs11_check.report.page.compose import cause_line
from pkcs11_check.report.page.facts import Module, library_text, module_of
from pkcs11_check.report.page.peer_tables import (
    answers_of,
    builds_text,
    capabilities,
    common_section,
    difference_sections,
    fact_sections,
    first_differences,
    offers_section,
    only_section,
)
from pkcs11_check.report.page.peers import Answer, Comparison, Row, compare_runs
from pkcs11_check.report.page.text import (
    Section,
    code,
    count,
    joined,
    one_line,
    plain,
    slim_table,
    unmarked,
    without_folders,
)

#: How many reasons, and how many findings, are above the folded parts.
_REASONS = 20
_FIRST = 3
#: The numbers of a build in the list.
_NUMBERS = {"passed": "Passed", "failed": "Failed", "xfailed": "Deviations"}
#: How many causes are in the list of all problems.
_MOST = 200
#: What has to be the same, or the results of two builds do not belong together.
_SAME = {"pkcs11-check": "another pkcs11-check", "tests": "other tests"}
#: What can be the reason of a difference that is not in the build.
_AROUND = ("interface", "access", "tests that can spoil a token")
#: What to do about the first point of a kind.
_NEXT = {
    "incomplete": "Look at the jobs of the builds that are not here, and compare again.",
    "jobs": "Look at the log of the job that failed or did not run. No report here explains it.",
    "build-incomplete": "Look at the report of each build that is not complete.",
    "build-failed": "Look at the report of each failed build first.",
    "builds-not-compared": "Test all builds with the same pkcs11-check and the same tests.",
    "not-compared": "Test all builds with the same pkcs11-check and the same tests.",
    "build-failures": "Look at the problems, and then at the differences.",
    "build-deviations": "Look at the deviations in the report of each build.",
    "different": "Look at each difference: is one of the builds wrong, or may both answers be?",
}


@dataclass(frozen=True)
class Build:
    """One report. ``name`` is its ID, with a number if an earlier one has the same ID."""

    name: str
    id: str
    seen: Seen
    module: Module | None

    @property
    def gap(self) -> str:
        """Why it is not complete."""
        evidence = self.seen.evidence
        # Alone a report without its log can be used. Here nobody knows which of its tests passed.
        missing = (*evidence.missing, evidence.no_log)
        return evidence.error or ", ".join(one for one in missing if one)


def compare_builds(
    folders: Sequence[Path],
    output: Path,
    *,
    expected: Sequence[str] | None = None,
    jobs_result: str | None = None,
    fail_on_findings: FindingsPolicy = "auto",
    known_failures: Path | None = None,
    summary: SummaryForm = "folded",
) -> Decision:
    """Decide about each build on its own, then show in what they are different."""
    request = CiRequest(
        fail_on_findings=fail_on_findings, known_failures=known_failures, summary=summary
    )
    wanted = None if expected is None else [one_line(one) for one in expected]
    try:
        builds = _builds(folders, request)
        runs = {one.name: one.seen.run for one in builds if one.seen.run}
        compared = compare_runs(runs, same_tests=not _conditions(builds)[0])
        evidence = _evidence(builds, compared, wanted, jobs_result)
        verdict = decide_builds(evidence, fail_on_findings)
        return _write(output, builds, compared, verdict, wanted or [], summary)
    except Exception as exc:  # noqa: BLE001  # A job without any decision would be worse.
        return _write(output, [], Comparison(), unreadable(exc, request).verdict, [], summary)


def _builds(folders: Sequence[Path], request: CiRequest) -> list[Build]:
    """The reports in the order of their IDs. Without an ID the folder gives the name."""
    # Not where a link leads to: the name that somebody gave the folder is the better one.
    places = [Path(os.path.abspath(one)) for one in folders]
    places = sorted(one.parent if one.name == "results.json" else one for one in places)
    found = [(one, *_look(one, request)) for one in places]
    ids = [one_line(seen.facts["variant_id"]) for _, seen, _ in found]
    nameless = Counter(
        folder.name for (folder, *_), name in zip(found, ids, strict=True) if name == NO_NAME
    )
    builds: list[Build] = []
    for (folder, seen, module), given in zip(found, ids, strict=True):
        name = given
        if given == NO_NAME:
            alone = nameless[folder.name] == 1
            name = one_line(folder.name if alone else f"{folder.parent.name}/{folder.name}")
        number = sum(one.id == name for one in builds) + 1
        builds.append(Build(f"{name} ({number})" if number > 1 else name, name, seen, module))
    return sorted(builds, key=lambda one: (one.id, one.name))


def _look(folder: Path, request: CiRequest) -> tuple[Seen, Module | None]:
    """A report that is damaged in any way is the error of this build alone."""
    try:
        seen = look(folder, request)
        return seen, module_of(seen.run) if seen.run else None
    except Exception as exc:  # noqa: BLE001
        return unreadable(exc, request), None


def _gaps(ids: list[str], expected: list[str] | None) -> list[str]:
    """Why nobody knows whether these are all builds."""
    found = [] if ids or expected else ["no report was given"]
    if twice := _twice(ids):
        found.append(f"several reports have the ID {', '.join(twice)}")
    if expected is None:
        return found
    if absent := sorted({*expected} - {*ids}):
        found.append(f"no report of {', '.join(one or 'a build without an ID' for one in absent)}")
    if more := sorted({*ids} - {*expected}):
        found.append(f"nobody expected a report of {', '.join(more)}")
    if twice := _twice(expected):
        found.append(f"the list of builds has {', '.join(twice)} twice")
    return found


def _twice(names: list[str]) -> list[str]:
    return sorted(name for name, number in Counter(names).items() if number > 1)


def _evidence(
    builds: Sequence[Build],
    compared: Comparison,
    expected: list[str] | None,
    jobs_result: str | None,
) -> BuildsEvidence:
    """What the decision needs of the builds and of their comparison."""
    ids = Counter(one.id for one in builds)
    good = [one for one in builds if not one.gap and ids[one.id] == 1]
    other, around = _conditions(builds)
    given = [one.seen.evidence for one in builds]
    numbers = [one.old_failures + one.changed + one.watchers for one in given]
    failures = [number for number in numbers if number]
    deviations = [one.old_deviations for one in given if one.old_deviations]
    gaps = _gaps([*ids.elements()], expected)
    incomplete = [f"{one.name}: {one.gap}" for one in builds if one.gap]
    own = [
        f"{one.name}: when its report was made, the result was: {one.seen.evidence.own}"
        for one in builds
        if one.seen.evidence.own and not one.gap
    ]
    # A red report makes its job red. That explains it, if all reports are there and whole.
    explained = jobs_result == "failure" and expected is not None and not gaps + incomplete and own
    jobs = f"the jobs of the builds ended with {jobs_result or 'an unknown result'}"
    return BuildsEvidence(
        wanted=(Counter(expected or ()) | ids).total(),
        unnamed=expected is None,
        complete=sum(expected is None or one.id in expected for one in good),
        gaps=tuple(gaps),
        jobs="" if jobs_result in (None, "success") or explained else jobs,
        incomplete=tuple(incomplete),
        failed=tuple(
            one.name
            for one in builds
            if one.gap or one.seen.evidence.own or one.seen.verdict.result != "pass"
        ),
        own=tuple(own),
        failures=sum(failures),
        failing=len(failures),
        accepted=any(one.seen.run and one.seen.run.number("failed") for one in builds),
        deviations=sum(deviations),
        deviating=len(deviations),
        different=compared.contrary,
        not_run=compared.not_run,
        measurements=compared.measurements,
        not_compared=other,
        must_compare=expected is not None or jobs_result is not None,
        conditions=tuple(around),
    )


def _conditions(builds: Sequence[Build]) -> tuple[str, list[str]]:
    """Why the results do not belong together, and what else is not the same in all builds."""
    told: dict[str, dict[str, list[str]]] = {}
    for one in builds:
        if one.seen.run and one.module:
            facts = conditions(Report(one.seen.run, one.seen.facts))
            known = {what: facts[what] for what in (*_SAME, *_AROUND)}
            data = {f"revision of {name}": text or "none" for name, text in one.module.data.items()}
            for what, text in (known | data).items():
                if text:
                    told.setdefault(what, {}).setdefault(text, []).append(one.name)
    other = {
        what: ", ".join(
            f"{one_line(text, 60)} ({', '.join(ones)})" for text, ones in sorted(by.items())
        )
        for what, by in told.items()
        if len(by) > 1
    }
    reasons = [f"{words}: {other.pop(what)}" for what, words in _SAME.items() if what in other]
    return "; ".join(reasons), [f"another {what}: {text}" for what, text in other.items()]


# The files.


def _write(
    output: Path,
    builds: Sequence[Build],
    compared: Comparison,
    verdict: Verdict,
    expected: Sequence[str],
    form: SummaryForm,
) -> Decision:
    absent = sorted({*expected} - {one.id for one in builds})
    problems = _problems(builds)
    number = len(builds) + len(absent)
    lines = [*_lead(compared, verdict, number), *_first(problems, compared, number)]
    step = next((_NEXT[one.kind] for one in verdict.points if one.kind in _NEXT), "")
    lines += ["", f"**What to do:** {step}"] if step else []
    parts = [_list_of(builds, absent), *_sections(compared, problems, number)]
    versions = sorted({one.seen.run.version or "" for one in builds if one.seen.run})
    end = ["", f"<sub>pkcs11-check {plain(', '.join(versions))}</sub>", ""]
    page = whole(lines, parts, end)
    runs = [one.seen.run for one in builds if one.seen.run]
    return write_report(
        output,
        verdict,
        {key: sum(run.number(key) for run in runs) for key in COUNTS},
        page=page,
        summary=page if form == "full" and fits(page) else short(lines, parts, end),
        receipt={
            "builds": [_build_record(one) for one in builds],
            "comparison": _comparison_record(compared),
        },
        outputs={
            "regressions": None,
            "baseline-status": "none",
            "since-status": "none",
            "usable-as-baseline": False,
        },
    )


def _lead(compared: Comparison, verdict: Verdict, number: int) -> list[str]:
    """The result with its reasons, and in numbers what the builds have in common."""
    lines = [f"# {plain(verdict.headline)}", "", *point_lines(verdict.points[:_REASONS])]
    if (more := len(verdict.points) - _REASONS) > 0:
        lines.append(f"- … and {count(more, 'more reason')} in `ci.json`")

    def only(what: str, builds: Sequence[str]) -> str:
        return f"only {what} of {builds_text(builds)}" if len(builds) < number else ""

    facts = []
    if len(compared.listed) > 1:
        facts.append(
            joined(capabilities(compared, number), only("the mechanisms", compared.listed))
        )
    if compared.builds:
        same = compared.common - compared.different
        facts.append(
            joined(
                count(compared.common, "common test"),
                f"{same:,} with the same result",
                f"{compared.contrary:,} with different results",
                f"{compared.not_run:,} that not each build ran" if compared.not_run else "",
                only("the tests", compared.builds),
            )
        )
    if compared.measured:
        without = compared.without_profile
        facts.append(
            joined(
                f"Measured with a profile: {builds_text(compared.measured)}",
                f"without one: {builds_text(without)}" if without else "",
            )
        )
    return [*lines, "", "<br>\n".join(facts)] if facts else lines


@dataclass(frozen=True)
class Shared:
    """One problem, with the builds that have it and those in which it is a regression."""

    cause: Cause
    builds: list[str]
    got_worse: list[str]

    @property
    def place(self) -> tuple[bool, bool, tuple[int, int, int]]:
        """What made a build red comes first: a crash, and then a regression."""
        return not self.cause.ending, not self.got_worse, self.cause.rank


def _problems(builds: Sequence[Build]) -> list[Shared]:
    """The problems of all builds by their cause, in the order in which to look at them."""
    cases = [
        (one.name, case)
        for one in builds
        for problem in one.seen.problems
        for case in problem.cause.tests
    ]
    where = {id(case): name for name, case in cases}
    worse = {one.name: one.seen.got_worse for one in builds if one.seen.evidence.own}
    found = []
    for cause in causes((case for _, case in cases), {case.outcome for _, case in cases}):
        having = [(where[id(case)], case.name) for case in cause.tests]
        cause.tests = list({case.name: case for case in cause.tests}.values())
        names = list(dict.fromkeys(name for name, _ in having))
        bad = dict.fromkeys(name for name, test in having if test in worse.get(name, ()))
        found.append(Shared(cause, names, [*bad]))
    return sorted(found, key=lambda one: one.place)


def _problem_lines(problems: Sequence[Shared], number: int) -> list[str]:
    def mark(one: Shared) -> str:
        names, worse = one.builds, one.got_worse
        where = "in each build" if len(names) == number > 2 else f"in {builds_text(names)}"
        which = f" in {builds_text(worse)}" if len(worse) < len(names) else ""
        return joined(where, f"a regression{which}" if worse else "")

    return [cause_line(one.cause, mark=mark(one), repeat=True) for one in problems]


def _first(problems: Sequence[Shared], compared: Comparison, number: int) -> list[str]:
    """What somebody has to see without a click."""
    total, what = len(problems), "problems"
    lines = _problem_lines(problems[:_FIRST], number)
    if not problems:
        total, what = len(compared.differences), "differences"
        lines = first_differences(compared, _FIRST)
    title = f"First {_FIRST} of {total} {what}" if total > _FIRST else what.capitalize()
    return Section(title, lines).text()


def _list_of(builds: Sequence[Build], absent: Sequence[str]) -> Section:
    lines = []
    for one in builds:
        run, facts, module = one.seen.run, one.seen.facts, one.module
        numbers = [str(run.number(key)) if run else "" for key in _NUMBERS]
        lines.append(
            [
                joined(plain(one.name), plain(facts.get("build") or "")),
                plain(one.seen.verdict.headline),
                *numbers,
                "no" if one.gap else "yes",
                code(str(facts.get("sha") or "")[:7]),
                plain((module.library["version"] if module else "") or ""),
                plain(library_text(", ".join(module.crypto) if module else "", facts)),
            ]
        )
    lines += [
        [plain(name), "no report", *[""] * len(_NUMBERS), "no", "", "", ""] for name in absent
    ]
    # A narrow screen shows the first columns.
    head = ["Build", "Result", *_NUMBERS.values(), "Complete", "Revision", "Version"]
    table = slim_table([*head, "Crypto library"], lines) if lines else []
    return Section(f"Builds ({len(lines)})", table)


def _sections(compared: Comparison, problems: Sequence[Shared], number: int) -> Iterator[Section]:
    yield from difference_sections(compared)
    yield common_section(compared, number)
    yield offers_section(compared)
    yield from fact_sections(compared)
    yield only_section(compared.only_some, compared.builds)
    others = problems[_FIRST:]
    lines = _problem_lines(others[:_MOST], number)
    if len(others) > _MOST:
        lines.append(f"- … and {len(others) - _MOST} more")
    yield Section(f"Other problems: {count(len(others), 'cause')}", lines, closed=True)


def _build_record(build: Build) -> dict[str, Any]:
    run, verdict = build.seen.run, build.seen.verdict
    return {
        "id": build.name,
        "result": verdict.result,
        "headline": verdict.headline,
        "incomplete": bool(build.gap),
        "facts": dict(build.seen.facts),
        "counts": {key: run.number(key) for key in COUNTS} if run else {},
        "findings": [finding_record(one) for one in build.seen.problems],
    }


def _comparison_record(compared: Comparison) -> dict[str, Any]:
    """The comparison for a program. What nobody knows is null."""
    common, different = compared.common, compared.different
    return {
        "builds": list(compared.builds),
        "tests": {"common": common, "identical": common - different, "different": different}
        if compared.builds
        else None,
        "not_run_by_each": compared.not_run if compared.builds else None,
        "mechanisms": {
            "of": list(compared.listed),
            "advertised": [one.name for one in compared.shared],
            "exercised": compared.exercised,
        },
        "profiles": {
            "measured": list(compared.measured),
            "without": list(compared.without_profile),
        },
        "differences": [_row_record(one) for one in compared.differences],
        "only_some": [
            {"builds": list(builds), "tests": tests} for builds, tests in compared.only_some.items()
        ],
        "offered_by": [
            {"builds": list(builds), "mechanisms": names}
            for builds, names in compared.offered_by.items()
        ],
        "facts": [_row_record(one) for one in compared.facts],
    }


def _row_record(row: Row) -> dict[str, Any]:
    found: dict[str, Any] = {"source": row.source}
    if row.family:
        found |= {"family": row.family, "mechanisms": list(row.mechanisms)}
    return {
        **found,
        "what": row.what,
        **({"tests": list(row.tests)} if row.source == "tests" else {}),
        "answers": [
            {"builds": builds, **_answer_record(answer)} for answer, builds in answers_of(row)
        ],
    }


def _answer_record(answer: Answer) -> dict[str, Any]:
    found: dict[str, Any] = {"result": unmarked(answer.word)}
    if answer.cause is None:
        return {**found, "answers": list(answer.codes)} if answer.codes else found
    others = {"others": [_cause_record(one) for one in answer.others]} if answer.others else {}
    return found | _cause_record(answer.cause) | others


def _cause_record(cause: Cause) -> dict[str, str]:
    told = {
        "function": cause.function,
        "answer": cause.answer,
        "text": without_folders(cause.text),
    }
    return {key: text for key, text in told.items() if text}
