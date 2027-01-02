"""Put the page together: the result first, then what changed, then the problems and the module."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Sequence

from pkcs11_check.core.compare_results import missing_results
from pkcs11_check.core.deviations import KINDS, WORD, kind_of
from pkcs11_check.core.quality_audit import classify_skip_reason
from pkcs11_check.core.replaced_libraries import words
from pkcs11_check.core.run_metrics import only_a_time_limit_is_open, run_is_incomplete
from pkcs11_check.report.page.causes import DEAD, Cause, causes, without_names
from pkcs11_check.report.page.changes import Change, Changes, change_text, changes_of
from pkcs11_check.report.page.crash import places_text
from pkcs11_check.report.page.facts import Module, module_of, origin, rows
from pkcs11_check.report.page.families import by_family
from pkcs11_check.report.page.measured import OPERATIONS
from pkcs11_check.report.page.mechanisms import (
    LEGEND,
    TESTS_LEGEND,
    mechanism_lines,
    state_of,
    test_results,
    title_of,
)
from pkcs11_check.report.page.problems import Problem, problems_of
from pkcs11_check.report.page.run import BAD, Run, as_dict, as_list, files_of, with_skipped_files
from pkcs11_check.report.page.text import (
    Section,
    code,
    count,
    folded,
    joined,
    names,
    plain,
    repeat_command,
    said,
    short,
    table,
    test_name,
)

# The labels of the memory watch: `_MEMORY_VERDICTS` and the names of the places in `red_zones`.
_MEMORY = re.compile(
    r"C_\w+:(?: read next to | later use of |output-not-written$"
    r"| (?:data that )?argument \d| the buffer for | \w+ of \w+ in its template)"
)
#: How many causes are open on the page, and how many are in it at all.
_OPEN = 10
_MOST = 200
#: How many tests of one cause have their name on the page.
_TESTS = 5
#: How many groups of deviations are in their one line.
_LARGEST = 3
_DEVIATIONS = "Deviations from the standard"
_SKIPS = {
    "missing_capability": "not offered by the module",
    "test_data_missing": "no test data",
    "framework_constraint": "needs an option, a PIN or another set-up",
    "not_implemented": "not written yet",
    "unknown": "other reasons",
}


def numbers(run: Run) -> str:
    """The tests by outcome. Deviations are to look at, so they always have a number."""
    parts = [
        count(run.number(key), WORD) if key == "xfailed" else f"{run.number(key):,} {key}"
        for key in ("passed", "failed", "xfailed", "skipped", "crashed", "timeout", "error")
        if run.number(key) or key in ("passed", "failed", "xfailed")
    ]
    if unexpected := run.number("xpassed"):
        parts.append(f"{unexpected} xpassed")
    return joined(*parts)


def profile_gaps(run: Run) -> list[str]:
    """Why the profile does not have each measurement that was planned."""
    if run.ending is None:
        return []
    missing = count(run.ending.missing, "measurement")
    gap = f"{missing} of the profile without a result" if run.ending.missing else ""
    return [text for text in (gap, run.ending.problem) if text]


def replaced_libraries(run: Run) -> list[str]:
    """The libraries of the module that another one took the place of: it was tested with these."""
    told = as_list(as_dict(run.provenance.get("module")).get("replaced_libraries"))
    return [words(as_dict(one)) for one in told]


def tests_gaps(run: Run) -> list[str]:
    """Why a number of the tests can be too small, or is not about this module as it is."""
    found = replaced_libraries(run) + list(missing_results(run.results))
    for lost in run.lost_workers:
        files = files_of(lost)
        what = count(len(files), "file is", "files are")
        named = ", ".join(files[:_TESTS]) + (", …" if len(files) > _TESTS else "")
        text = f"worker {lost.get('id')}: {lost.get('reason') or 'its token is gone'}"
        found.append(f"{text}, {what} not confirmed ({named})" if files else text)
    # After a time limit alone each test has a result, and the page shows the one that hung.
    limit = only_a_time_limit_is_open(run.results)
    units = map(as_dict, run.results["units"])
    if run_is_incomplete(run.results["summary"], units) and not found and not limit:
        found.append("the run stopped before its end")
    return found + run.problems


def not_complete(run: Run) -> list[str]:
    """Why a number on the page can be too small."""
    return tests_gaps(run) + profile_gaps(run)


def call_text(cause: Cause) -> str:
    """The function and its answer, which is what a developer looks for."""
    if cause.ending:
        what = "the process died" if cause.ending == "crashed" else "no answer in time"
        if cause.outcome not in DEAD:
            how = "crashed" if cause.ending == "crashed" else "gave no answer"
            what = f"a helper process {how}"
        if cause.death and cause.death.killed:
            what = "the process was killed from outside"
        return f"{what} in {code(cause.function)}" if cause.function else what
    if cause.function and cause.answer and cause.answer != "CKR_OK":
        return f"{code(cause.function)} answered {code(cause.answer)}"
    if cause.function:
        return code(cause.function)
    return f"answer {code(cause.answer)}" if cause.answer not in (None, "CKR_OK") else ""


def cause_line(cause: Cause, *, mark: str = "", repeat: bool = False) -> str:
    """One point of a list. ``mark`` says what the tests were before."""
    severity = cause.severity.lower() if cause.outcome != "xfailed" else ""
    lead = joined(
        f"**{severity}**" if severity else "",
        mark,
        call_text(cause),
        count(len(cause.tests), "test"),
        names(cause.mechanisms, 6),
        names(cause.keys, 6),
    )
    others = len(cause.told) - 1
    parts = [f"- {lead}", said(cause.text)]
    if others > 0:
        parts[1] += f", and {count(others, 'other text')}"
    if cause.death and cause.death.places:
        parts.append(f"in {code(places_text(cause.death.places))}")
    if repeat and (command := repeat_command(cause.tests[0].name)):
        parts.append(code(command))
    # On one line: in a comment GitHub makes a line break of its own out of each new line.
    return "<br>".join(parts)


def _only_measured(module: Module, found: Sequence[Problem]) -> list[str]:
    """Wrong results of the profile for mechanisms that no failed test names."""
    known = {name for one in found for name in one.cause.mechanisms}
    return [
        f"{code(short(name))} {OPERATIONS.get(flag, short(flag))}"
        for name, one in module.mechanisms.items()
        for flag, operation in one.operations.items()
        if name not in known and state_of(operation) == "wrong"
    ]


def _problem_section(found: Sequence[Problem], measured: list[str], *, rest: bool) -> Section:
    tests = sum(len(one.cause.tests) for one in found)
    title = f": {count(len(found), 'cause')} for {count(tests, 'test')}" if found else ""
    out = [cause_line(one.cause, mark=one.mark, repeat=True) for one in found[:_OPEN]]
    if measured:
        more = f" and {len(measured) - _OPEN} more" if len(measured) > _OPEN else ""
        out.append(
            f"- **wrong result**, seen only by the profile: {', '.join(measured[:_OPEN])}{more}"
        )
    lines = [cause_line(one.cause, mark=one.mark) for one in found[_OPEN:_MOST]]
    if len(found) > _MOST:
        lines.append(f"- … and {count(len(found) - _MOST, 'more cause')}")
    out += folded(count(len(found) - _OPEN, "more cause"), lines)
    out += folded("The tests of each cause", _tests_of([one.cause for one in found]))
    return Section(f"{'Other problems' if rest else 'Problems'}{title}", out)


def _tests_of(found: list[Cause]) -> list[str]:
    out = []
    for cause in found[:_MOST]:
        if len(cause.tests) < 2:
            continue
        shown = ", ".join(code(test_name(case.name)) for case in cause.tests[:_TESTS])
        more = len(cause.tests) - _TESTS
        out.append(
            f"- {call_text(cause) or said(cause.text)}: {shown}"
            + (f" and {more} more" if more > 0 else "")
        )
    return out


def _totals(changes: Changes) -> str:
    parts = (
        (len(changes.worse), "worse"),
        (len(changes.better), "better"),
        (len(changes.new), f"new mechanism{'' if len(changes.new) == 1 else 's'}"),
        (len(changes.gone), "gone"),
    )
    return joined(*(f"**{number} {what}**" if number else f"0 {what}" for number, what in parts))


def since_section(run: Run, before: Run, since: str) -> Section:
    """What is different from an older run."""
    changes = changes_of(run, before, module_of(run), module_of(before))

    def listed(lines: Iterable[Change]) -> list[str]:
        texts = [f"- {change_text(line)}" for line in lines]
        more = [f"- … and {len(texts) - _MOST} more"] if len(texts) > _MOST else []
        return texts[:_MOST] + more

    def families(ones: list[str]) -> list[str]:
        return [
            f"- {family}: " + ", ".join(title_of(name) for name in some[:_MOST])
            for family, some in by_family(ones).items()
        ]

    out: list[str] = []
    if changes.around:
        out += [f"⚠️ Not only the module is different: {', '.join(changes.around)}. "]
        out[-1] += "A change can come from there."
    if changes.worse:
        out += ["", "**Worse**", "", *listed(changes.worse)]
    if changes.gone:
        out += ["", "**Gone**", "", *families(changes.gone)]
    out += folded(f"Better ({len(changes.better)})", listed(changes.better))
    out += folded(f"New mechanisms ({len(changes.new)})", families(changes.new))
    out += folded(f"Other differences ({len(changes.other)})", listed(changes.other))
    if changes.newly_tested or changes.no_longer_tested:
        moved = (
            f"{count(changes.newly_tested, 'test')} ran now and not before",
            f"{changes.no_longer_tested} ran only before",
        )
        out += ["", joined(*moved)]
    totals = _totals(changes).replace("**", "")
    return Section(f"Since {since}: {totals}", out or ["Nothing is different."])


def _module_section(now: Module, before: Module | None, since: str) -> Section:
    facts = {title: text for title, text in rows(now) if text}
    old = dict(rows(before)) if before else {}
    lead = joined(
        facts.get("Library"),
        f"PKCS#11 {plain(now.interface)}" if now.interface else "",
        count(len(now.mechanisms), "mechanism"),
        facts.get("Crypto library"),
    )
    lines, changed = [], 0
    for title, text in facts.items():
        was = old.get(title)
        if was and was != text and title != "File":  # Each build is another file.
            text += f"<br>{plain(since)}: {was}"
            changed += 1
        lines.append([title, text])
    title = "Slot, token, flags and limits" + (f", {changed} changed" if changed else "")
    return Section("Module and token", [lead, *folded(title, table(["", ""], lines))])


def _measured_lines(module: Module) -> list[str]:
    """What the profile found, in one line, and what a user has to know at once."""
    total: dict[str, int] = {}
    refused = []
    for name, one in module.mechanisms.items():
        states = [state_of(operation) for operation in one.operations.values()]
        for state in states:
            total[state] = total.get(state, 0) + 1
        if states and set(states) == {"refused"}:
            refused.append(name)
    if not total:
        return []
    out = [
        "Each mechanism with each of its functions: "
        + joined(
            f"**{total.get('wrong', 0)} wrong**",
            f"{total.get('right', 0)} right",
            f"{total.get('partly', 0)} right, but some requests refused",
            f"{total.get('refused', 0)} always refused",
        ),
        "",
    ]
    if refused:
        out += [f"**Offered, but each request was refused ({len(refused)}):** {names(refused)}", ""]
    return out


def _outside_lines(module: Module) -> list[str]:
    """Mechanisms that are not in the published standard, each group with its numbers."""
    groups: dict[str, list[str]] = {"draft": [], "vendor": [], "unknown": []}
    for name in module.mechanisms:
        if (where := origin(name)) in groups:
            groups[where].append(name)
    words = {"draft": "from the draft of 3.3", "vendor": "of the vendor", "unknown": "unknown"}
    parts = [
        f"{len(ones)} {words[where]} ({', '.join(code(one) for one in ones[:6])}"
        + (f" and {len(ones) - 6} more)" if len(ones) > 6 else ")")
        for where, ones in groups.items()
        if ones
    ]
    return [f"**Not in the standard:** {', '.join(parts)}", ""] if parts else []


def _not_tested(run: Run) -> Section:
    """Why tests did not run, and the functions that no test called."""
    found: dict[str, dict[str, int]] = {}
    # Thousands of tests have the same reason.
    skipped = Counter(case.text for case in run.cases.values() if case.outcome == "skipped")
    for reason, number in skipped.items():
        reasons = found.setdefault(classify_skip_reason(reason), {})
        text = said(without_names(reason))
        reasons[text] = reasons.get(text, 0) + number
    lines = []
    for category, title in _SKIPS.items():
        reasons = found.get(category, {})
        if reasons:
            most = sorted(reasons.items(), key=lambda one: -one[1])[:_TESTS]
            shown = ", ".join(f"{text} ({number})" for text, number in most)
            lines.append(f"- **{sum(reasons.values())} {title}**: {shown}")
            if len(reasons) > _TESTS:
                lines[-1] += f", and {count(len(reasons) - _TESTS, 'other reason')}"
    coverage = as_dict(as_dict(run.results.get("coverage")).get("function_coverage"))
    if never := coverage.get("uncalled_names"):
        lines.append(f"- **{count(len(never), 'function')} not called**: {names(never, 20)}")
    return Section(f"Not tested ({run.number('skipped')})", lines, closed=True)


def _crash_lines(run: Run) -> list[str]:
    summary = run.summary
    parts = [
        count(summary[key], one, many)
        for key, one, many in (
            ("child_crash", "crash in a helper process", "crashes in helper processes"),
            (
                "child_timeout",
                "helper process without an answer",
                "helper processes without an answer",
            ),
        )
        if summary.get(key)
    ]
    return ["", f"⚠️ {', '.join(parts)}"] if parts else []


def _memory_line(run: Run) -> str:
    """What of the memory was watched, and what was found, also when that is nothing."""
    version = re.match(r"v?(\d+)\.(\d+)", run.version or "")
    if version is None or (int(version[1]), int(version[2])) < (0, 5):
        return ""
    selection = as_dict(as_dict(run.results["run"]).get("selection"))
    system = as_dict(run.provenance.get("platform")).get("system")
    watch = selection.get("memory_watch") or ("writes" if system in ("Darwin", "Windows") else "")
    if watch == "off":
        return "Memory: reads and writes beside the buffers of a call were not watched."
    found = [
        case.name
        for case in run.cases.values()
        if any(_MEMORY.match(str(one.get("label"))) for one in case.findings)
    ]
    what = "writes beside the buffers of each call were watched, reads were not"
    if watch != "writes":
        what = "reads and writes beside the buffers of each call were watched"
    result = f"**{count(len(found), 'test')} found something**" if found else "nothing was found"
    return f"Memory: {what}, and {result}."


def short_page(run: Run, before: Run | None = None, *, name: str = "", since: str = "") -> str:
    """About ten lines without anything to open, for a README or the notes of a release."""
    run = with_skipped_files(run, before.cases) if before else run
    module = module_of(run)
    facts = dict(rows(module))
    found = causes(run.cases.values(), BAD)
    families = by_family(module.mechanisms)
    out = [f"**{plain(name or module.file.get('basename') or 'MODULE')}**: {numbers(run)}", ""]
    if missing := not_complete(run):
        out.append(f"- ⚠️ not complete: {', '.join(plain(one) for one in missing)}")
    if before is not None:
        changes = changes_of(run, before, module, module_of(before))
        out.append(f"- since {plain(since or 'the earlier run')}: {_totals(changes)}")
        out += [f"- worse: {change_text(line)}" for line in changes.worse[:3]]
    for cause in found[:3]:
        tests = count(len(cause.tests), "test")
        out.append(f"- {joined(call_text(cause), tests, said(cause.text))}")
    if len(found) > 3:
        out.append(f"- and {count(len(found) - 3, 'more cause', 'more causes')}")
    if library := joined(facts.get("Library"), facts.get("PKCS#11", "").partition(" · ")[0]):
        out.append(f"- module: {library}")
    if families:
        parts = ", ".join(f"{title} {len(ones)}" for title, ones in families.items())
        out.append(f"- {count(len(module.mechanisms), 'mechanism')}: {parts}")
    out += [f"- tested with pkcs11-check {plain(run.version or '')} on {facts['Tested on']}", ""]
    return "\n".join(out)


def _deviations(run: Run) -> list[Cause]:
    """The causes of the deviations, the one with the most tests first."""
    found = causes(run.cases.values(), {"xfailed"})
    return sorted(found, key=lambda one: -len(one.tests))


def _by_kind(found: Sequence[Cause]) -> dict[str, list[Cause]]:
    kinds: dict[str, list[Cause]] = {words: [] for words in KINDS.values()}
    for one in found:
        kinds[kind_of(one.reason)].append(one)
    return {words: ones for words, ones in kinds.items() if ones}


def _for_tests(found: Sequence[Cause]) -> str:
    tests = sum(len(one.tests) for one in found)
    return f"{count(len(found), 'cause')} for {count(tests, 'test')}"


def deviations_line(run: Run) -> list[str]:
    """The deviations in one line, for a reader who opens nothing."""
    found = _deviations(run)
    if not found:
        return []
    kinds = (f"{kind}: {_for_tests(ones)}" for kind, ones in _by_kind(found).items())
    most = (
        f"{call_text(one) or said(one.text)} ({count(len(one.tests), 'test')}"
        + (f" with {len(one.keys)} curves or key sizes)" if len(one.keys) > 1 else ")")
        for one in found[:_LARGEST]
    )
    lead = f"**{_DEVIATIONS}: {_for_tests(found)}**"
    return ["", f"{joined(lead, *kinds)}<br>The largest: {'; '.join(most)}"]


def _deviation_section(run: Run) -> Section:
    found = _deviations(run)
    lines: list[str] = []
    for kind, ones in _by_kind(found).items():
        lines += ["", f"**{kind.capitalize()}**: {_for_tests(ones)}", ""]
        lines += [cause_line(one) for one in ones[:_MOST]]
        lines += [f"- … and {len(ones) - _MOST} more"] if len(ones) > _MOST else []
    return Section(f"{_DEVIATIONS}: {_for_tests(found)}", lines[1:], closed=True)


def _mechanism_section(run: Run, module: Module, old: Module | None) -> Section:
    if not module.mechanisms:
        return Section("Mechanisms", [])
    offered = "• offered · empty: not offered"
    has_profile = any(one.operations for one in module.mechanisms.values())
    tests = test_results(run)
    lines = [*_measured_lines(module), *_outside_lines(module)]
    lines.append(joined(LEGEND if has_profile else offered, TESTS_LEGEND if tests else ""))
    lines += mechanism_lines(module.mechanisms, tests, old.mechanisms if old else None)
    return Section("Mechanisms", lines)


def sections(
    run: Run, found: Sequence[Problem], before: Run | None = None, since: str = "", shown: int = 0
) -> list[Section]:
    """Everything below the numbers. ``since`` is the name of the older run ``before``.

    The reader has already seen the first ``shown`` problems.
    """
    module = module_of(run)
    old = module_of(before) if before else None
    choices = as_dict((run.profile or {}).get("choices"))
    memory = _memory_line(run) if run.cases else ""
    return [
        *([since_section(run, before, since)] if before else []),
        _problem_section(found[shown:], _only_measured(module, found), rest=shown > 0),
        _module_section(module, old, since),
        _mechanism_section(run, module, old),
        _deviation_section(run),
        Section(
            "Choices where the standard permits several",
            [f"- {plain(what)}: {plain(value)}" for what, value in choices.items()],
            closed=True,
        ),
        _not_tested(run),
        Section("", [memory] if memory else []),
    ]


def page(run: Run, before: Run | None = None, *, name: str = "", since: str = "") -> str:
    """The whole page as Markdown."""
    run = with_skipped_files(run, before.cases) if before else run
    file_name = str(module_of(run).file.get("basename") or "MODULE")
    earlier = {one.name: one.outcome for one in before.cases.values()} if before else None
    out = [f"## {plain(name or file_name)}", "", numbers(run)]
    if missing := not_complete(run):
        out += ["", f"⚠️ **Not complete:** {', '.join(plain(one) for one in missing)}"]
    out += _crash_lines(run)
    found = problems_of(run, earlier)
    for section in sections(run, found, before, since or "the earlier run"):
        out += section.text()
    out += ["", f"<sub>pkcs11-check {plain(run.version or '')}</sub>", ""]
    return "\n".join(out)
