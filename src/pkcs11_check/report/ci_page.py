"""The page and the summary of a CI run: the result and its reasons, then the page of the run."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence

from pkcs11_check.core.replaced_libraries import REMEDY
from pkcs11_check.report.ci_compare import NO_NAME
from pkcs11_check.report.ci_evidence import Seen
from pkcs11_check.report.ci_request import SummaryForm
from pkcs11_check.report.ci_verdict import Level, Point
from pkcs11_check.report.page.compose import (
    cause_line,
    deviations_line,
    numbers,
    replaced_libraries,
    sections,
    since_section,
)
from pkcs11_check.report.page.facts import library_text, module_of, rows, selection_text
from pkcs11_check.report.page.run import Run, as_dict
from pkcs11_check.report.page.text import Section, code, count, joined, plain, table

#: GitHub refuses a summary of 1 MiB. The action adds a link to the report.
_FULL_LIMIT = (1 << 20) - 4096
_FOLDED_LIMIT = 48 << 10
_FIRST = 3
_WORD = re.compile(r"`([^`]+)`|[^\s`]+")
#: How many names of tests are in a list.
_NAMES = 100
_LEVELS: dict[Level, str] = {
    "fail": "**blocks**",
    "review": "to look at",
    "show": "does not block",
    "note": "note",
}
_REPEAT = "Repeat a test with its command: put in the path of the module and set `P11TEST_PIN`."
_ACCEPT = (
    "Each of them is to look at. One that you accept after that can be in the list of "
    "`--known-failures`, like a failed test."
)
_NOTICE = (
    "The run ended before its page was made. `pkcs11-check-report compare REPORT --output-dir NEW` "
    "makes it from the files in this folder."
)
#: What to do about the first point of a kind.
_NEXT = {
    "incomplete": "The run has to end first. `log.txt` has the output of each phase.",
    "baseline-required": "Make a report of the baseline with the same module, library, tests and "
    "version of pkcs11-check.",
    "list-not-applied": "Make a complete run, then the list of known failures can be used.",
    "known-failure-changed": "Look at the changed failures, and correct them or the list.",
    "new-failure": f"{_REPEAT} A failure that you accept belongs into the list of known failures.",
    "new-deviation": "Look at each new deviation: the module does not do there what the standard "
    "says.",
    "old-deviation": "Look at the deviations below: in each the module differs from the standard.",
    "not-compared": "Make a report of the baseline under the same conditions to see regressions.",
    "compared-partly": "Look whether what is missing is gone on purpose. A whole report of `ci` "
    "has all that a comparison needs.",
    "nothing-tested": "Look at the reasons below: most need a PIN, test vectors or a mechanism.",
}


def page_text(seen: Seen) -> str:
    """Everything, for somebody who works on the findings."""
    lines = [*_heading(seen), *_reasons(seen), *_deviations(seen), *_next_step(seen)]
    return whole(lines, _sections(seen), _end(seen))


def summary_text(seen: Seen, form: SummaryForm) -> str:
    """The same in short. All but the result, the first findings and the next step is folded."""
    if form == "full" and fits(page := page_text(seen)):
        return page
    lines = [*_heading(seen), *_reasons(seen), *_first(seen)]
    lines += [*_deviations(seen), *_next_step(seen)]
    return short(lines, _sections(seen, shown=_FIRST), _end(seen))


def notice_text(seen: Seen) -> str:
    """What stands in place of both until they are made."""
    lines = [*_heading(seen), *point_lines(seen.verdict.points), "", _NOTICE]
    return whole(lines, [], _end(seen))


def fits(page: str) -> bool:
    """Whether GitHub takes the whole page as a summary."""
    return len(page.encode()) < _FULL_LIMIT


def whole(lines: list[str], parts: Iterable[Section], end: list[str]) -> str:
    return "\n".join([*lines, *(line for part in parts for line in part.text()), *end])


def short(lines: list[str], parts: Iterable[Section], end: list[str]) -> str:
    """With each part folded, as far as there is room. Of a long one only the first line stays."""
    given = [part for part in parts if part.lines]
    cut = "The rest is in `page.md`."
    brief = [Section(one.title, [one.lines[0], "", cut]).text(closed=True) for one in given]
    # Each part gets its first line before one of them gets more, or a long one hides the next.
    room = _FOLDED_LIMIT - _size(lines) - sum(map(_size, brief))
    shown = []
    for part, first in zip(given, brief, strict=True):
        text = part.text(closed=True)
        more = _size(text) - _size(first)
        if more <= max(room, 0):
            room -= more
            first = text
        shown.append(first)
    while shown and room < 0:
        room += _size(shown.pop())
    return "\n".join([*lines, *(line for text in shown for line in text), *end])


def _size(lines: Sequence[str]) -> int:
    return sum(len(line.encode()) + 1 for line in lines)


def _end(seen: Seen) -> list[str]:
    version = seen.run.version if seen.run else seen.facts.get("checker")
    return ["", f"<sub>pkcs11-check {plain(version or '')}</sub>", ""]


def _time(seconds: float) -> str:
    return f"{seconds:.0f} s" if seconds < 100 else f"{seconds / 60:.0f} min"


def _heading(seen: Seen) -> list[str]:
    """The result, and what was compared and tested."""
    facts, older = seen.facts, [one for one in (seen.baseline, seen.since) if one]
    sha = str(facts.get("sha") or "")[:7]
    kind = f" ({plain(facts['ref_kind'])})" if facts.get("ref_kind") else ""
    name = facts["variant_id"]
    build = [
        f"**{plain(name)}**" if name != NO_NAME else "",
        f"{code(sha)}{kind}" if sha else "",
        *(f"compared with {plain(one.name)}" for one in older if not one.reason),
        plain(facts.get("build") or ""),
        "" if seen.baseline or seen.run is None else "without a baseline",
        "" if seen.run is None else f"`--fail-on-findings {seen.verdict.policy}`",
    ]
    if seen.run is None:
        build.append(code(facts.get("module") or ""))
    out = [f"# {plain(seen.verdict.headline)}", ""]
    if about := joined(*build):
        out += [about, ""]
    if seen.run is None:
        return out
    return [*out, *_scope(seen, seen.run), "", numbers(seen.run), ""]


def _scope(seen: Seen, run: Run) -> Iterator[str]:
    """Two lines: the module, and how it was tested."""
    facts, module = seen.facts, module_of(run)
    about = dict(rows(module))
    name = module.file.get("basename") or facts.get("module") or "MODULE"
    library = plain(library_text(", ".join(module.crypto), facts))
    yield joined(code(name), about.get("Library"), library, plain(module.system)) + "<br>"
    absent = [name for name, revision in module.data.items() if not revision]
    workers = as_dict(run.results["run"]).get("workers") or facts.get("workers")
    number = len(workers) if isinstance(workers, (list, dict)) else workers
    times = [f"{plain(one.name)} {_time(one.seconds)}" for one in seen.phases if one.seconds >= 1]
    yield joined(
        f"Tests: {plain(selection_text(run))}",
        "**without a PIN**" if facts.get("access") == "pinless" else "",
        f"without the test vectors {plain(', '.join(absent))}" if absent else "",
        f"interface {plain(module.interface)}" if module.interface else "",
        count(number, "worker") if isinstance(number, int) else "",
        f"pkcs11-check {plain(run.version or 'of an unknown version')}",
        ", ".join(times),
    )


def _reasons(seen: Seen) -> list[str]:
    """Each thing that the decision is made from."""
    if seen.run is None:
        states = [[plain(one.name), one.status, plain(one.message)] for one in seen.phases]
        return ["No test has a result.", "", *table(["Phase", "", ""], states)] if states else []
    return point_lines(seen.verdict.points)


def point_lines(points: Iterable[Point]) -> list[str]:
    return [f"- {_LEVELS[one.level]}: {plain(one.text)}" for one in points]


def _advice(hint: str) -> str:
    """The words of a hint. What stands between two backticks is a command."""
    return _WORD.sub(lambda one: code(one[1]) if one[1] else plain(one[0]), hint)


def _next_step(seen: Seen) -> list[str]:
    kinds = [one.kind for one in seen.verdict.points]
    first = next((kind for kind in kinds if kind in _NEXT or kind in _FAILED), "")
    step = _NEXT.get(first, _REPEAT if first else "")
    hint = next((one.hint for one in seen.phases if one.status != "passed" and one.hint), "")
    if seen.run and replaced_libraries(seen.run):
        hint = f"{REMEDY}."
    if hint and (seen.run is None or first == "incomplete"):
        step = _advice(hint)
    return ["", f"**What to do:** {step}"] if step else []


_FAILED = ("crash", "regression", "not-listed", "old-failure")


def _deviations(seen: Seen) -> list[str]:
    lines = deviations_line(seen.run) if seen.run else []
    return [*lines, "", _ACCEPT] if lines else []


def _first(seen: Seen) -> list[str]:
    """The findings that somebody has to see without a click."""
    lines = [cause_line(one.cause, mark=one.mark, repeat=True) for one in seen.problems[:_FIRST]]
    title = f"First {len(lines)} of {len(seen.problems)} findings"
    return Section(title if len(seen.problems) > _FIRST else "Findings", lines).text()


def _sections(seen: Seen, shown: int = 0) -> list[Section]:
    if seen.run is None:
        return []
    baseline, since = (
        one if one and one.report and not one.reason else None
        for one in (seen.baseline, seen.since)
    )
    before = baseline.report.run if baseline and baseline.report else None
    body = sections(seen.run, seen.problems, before, baseline.name if baseline else "", shown)
    extra = [_known(seen)]
    if baseline:
        vanished = [f"- {code(name)}" for name in baseline.worse.vanished[:_NAMES]]
        if (more := len(baseline.worse.vanished) - _NAMES) > 0:
            vanished.append(f"- … and {more} more")
        extra.append(Section(f"Gone since {baseline.name}", vanished, closed=True))
    if since and since.report:
        extra.append(since_section(seen.run, since.report.run, since.name))
    return [*body[:-1], *extra, body[-1]]


#: No failure and no deviation is expected, also if somebody has looked at it.
_AS_LISTED = {"expected": "as listed"}


def _known(seen: Seen) -> Section:
    """What became of each test in the list of the user."""
    groups: dict[str, list[str]] = {}
    for one in seen.known:
        groups.setdefault(str(one["decision"]), []).append(str(one["nodeid"]))
    lines = [
        f"- {plain(_AS_LISTED.get(decision, decision).replace('_', ' '))} ({len(names)}): "
        + ", ".join(code(name.removeprefix("testcases/")) for name in names[:_NAMES])
        + (f" and {len(names) - _NAMES} more" if len(names) > _NAMES else "")
        for decision, names in sorted(groups.items(), key=lambda one: one[0] == "expected")
    ]
    return Section(f"In the list of known failures ({len(seen.known)})", lines, closed=True)
