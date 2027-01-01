"""Put the page together: the result first, then what changed, then the problems and the module."""

from __future__ import annotations

import re
from collections.abc import Iterable

from pkcs11_check.core.compare_results import missing_results
from pkcs11_check.core.quality_audit import classify_skip_reason
from pkcs11_check.core.run_metrics import only_a_time_limit_is_open
from pkcs11_check.report.page.causes import Cause, causes
from pkcs11_check.report.page.changes import Change, Changes, change_text, changes_of
from pkcs11_check.report.page.crash import places_text
from pkcs11_check.report.page.facts import Module, module_of, origin, rows
from pkcs11_check.report.page.measured import OPERATIONS
from pkcs11_check.report.page.mechanisms import (
    LEGEND,
    TESTS_LEGEND,
    by_family,
    mechanism_lines,
    state_of,
    test_results,
    title_of,
)
from pkcs11_check.report.page.run import BAD, Run, as_dict, files_of
from pkcs11_check.report.page.text import (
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

_NAMES = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b")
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
_SKIPS = {
    "missing_capability": "not offered by the module",
    "test_data_missing": "no test data",
    "framework_constraint": "needs an option, a PIN or another set-up",
    "not_implemented": "not written yet",
    "unknown": "other reasons",
}


def _numbers(run: Run) -> str:
    """The tests by outcome. The expected failures are deviations, so they always have a number."""
    parts = [
        f"{run.number(key)} {key}"
        for key in ("passed", "failed", "xfailed", "skipped", "crashed", "timeout", "error")
        if run.number(key) or key in ("passed", "failed", "xfailed")
    ]
    if unexpected := run.number("xpassed"):
        parts.append(f"{unexpected} xpassed")
    return joined(*parts)


def not_complete(run: Run) -> list[str]:
    """Why a number on the page can be too small."""
    found = list(missing_results(run.results))
    for lost in run.lost_workers:
        files = files_of(lost)
        what = count(len(files), "file is", "files are")
        named = ", ".join(files[:_TESTS]) + (", …" if len(files) > _TESTS else "")
        text = f"worker {lost.get('id')}: {lost.get('reason') or 'its token is gone'}"
        found.append(f"{text}, {what} not confirmed ({named})" if files else text)
    if run.ending and run.ending.missing:
        found.append(f"{count(run.ending.missing, 'measurement')} of the profile without a result")
    # After a time limit alone each test has a result, and the page shows the one that hung.
    limit = only_a_time_limit_is_open(run.results)
    if run.results["summary"].get("incomplete") and not found and not limit:
        found.append("the run stopped before its end")
    return found + run.problems


def _call(cause: Cause) -> str:
    """The function and its answer, which is what a developer looks for."""
    if cause.outcome in ("crashed", "timeout"):
        what = "the process died" if cause.outcome == "crashed" else "no answer in time"
        if cause.death and cause.death.killed:
            what = "the process was killed from outside"
        return f"{what} in {code(cause.function)}" if cause.function else what
    if cause.function and cause.answer and cause.answer != "CKR_OK":
        return f"{code(cause.function)} answered {code(cause.answer)}"
    if cause.function:
        return code(cause.function)
    return f"answer {code(cause.answer)}" if cause.answer not in (None, "CKR_OK") else ""


def _cause_lines(cause: Cause, *, repeat: bool) -> list[str]:
    severity = cause.severity.lower() if cause.outcome != "xfailed" else ""
    lead = joined(
        f"**{severity}**" if severity else "",
        _call(cause),
        count(len(cause.tests), "test"),
        names(cause.mechanisms, 6),
    )
    parts = [f"- {lead}", said(cause.text)]
    if cause.death and cause.death.places:
        parts.append(f"in {code(places_text(cause.death.places))}")
    if repeat and (command := repeat_command(cause.tests[0].name)):
        parts.append(code(command))
    # On one line: in a comment GitHub makes a line break of its own out of each new line.
    return ["<br>".join(parts)]


def _only_measured(module: Module, found: list[Cause]) -> list[str]:
    """Wrong results of the profile for mechanisms that no failed test names."""
    known = {name for cause in found for name in cause.mechanisms}
    return [
        f"{code(short(name))} {OPERATIONS.get(flag, short(flag))}"
        for name, one in module.mechanisms.items()
        for flag, operation in one.operations.items()
        if name not in known and state_of(operation) == "wrong"
    ]


def _problem_lines(found: list[Cause], measured: list[str]) -> list[str]:
    tests = sum(len(one.tests) for one in found)
    title = f": {count(len(found), 'cause')} for {count(tests, 'test')}" if found else ""
    out = ["", f"### Problems{title}", ""]
    for cause in found[:_OPEN]:
        out += _cause_lines(cause, repeat=True)
    if measured:
        more = f" and {len(measured) - _OPEN} more" if len(measured) > _OPEN else ""
        out.append(
            f"- **wrong result**, seen only by the profile: {', '.join(measured[:_OPEN])}{more}"
        )
    rest = found[_OPEN:_MOST]
    lines = [line for cause in rest for line in _cause_lines(cause, repeat=False)]
    if len(found) > _MOST:
        lines.append(f"- … and {count(len(found) - _MOST, 'more cause')}")
    out += folded(count(len(found) - _OPEN, "more cause"), lines)
    return out + folded("The tests of each cause", _tests_of(found))


def _tests_of(found: list[Cause]) -> list[str]:
    out = []
    for cause in found[:_MOST]:
        if len(cause.tests) < 2:
            continue
        shown = ", ".join(code(test_name(case.name)) for case in cause.tests[:_TESTS])
        more = len(cause.tests) - _TESTS
        out.append(
            f"- {_call(cause) or said(cause.text)}: {shown}"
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


def _change_lines(changes: Changes, since: str) -> list[str]:
    def listed(lines: Iterable[Change]) -> list[str]:
        texts = [f"- {change_text(line)}" for line in lines]
        more = [f"- … and {len(texts) - _MOST} more"] if len(texts) > _MOST else []
        return texts[:_MOST] + more

    def families(ones: list[str]) -> list[str]:
        return [
            f"- {family}: " + ", ".join(title_of(name) for name in some[:_MOST])
            for family, some in by_family(ones).items()
        ]

    out = ["", f"### Since {plain(since)}", ""]
    out.append(_totals(changes))
    if changes.around:
        out += ["", f"⚠️ Not only the module is different: {', '.join(changes.around)}. "]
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
    return out


def _module_lines(now: Module, before: Module | None, since: str) -> list[str]:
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
    return ["", "### Module and token", "", lead, *folded(title, table(["", ""], lines))]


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


def _not_tested_lines(run: Run) -> list[str]:
    """Why tests did not run, and the functions that no test called."""
    found: dict[str, dict[str, int]] = {}
    for case in run.cases.values():
        if case.outcome == "skipped":
            reasons = found.setdefault(classify_skip_reason(case.text), {})
            text = said(_NAMES.sub("…", case.text))  # One reason for all mechanisms.
            reasons[text] = reasons.get(text, 0) + 1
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
    return folded(f"Not tested ({run.number('skipped')})", lines)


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
    module = module_of(run)
    facts = dict(rows(module))
    found = causes(run.cases.values(), BAD)
    families = by_family(module.mechanisms)
    out = [f"**{plain(name or module.file.get('basename') or 'MODULE')}**: {_numbers(run)}", ""]
    if missing := not_complete(run):
        out.append(f"- ⚠️ not complete: {', '.join(plain(one) for one in missing)}")
    if before is not None:
        changes = changes_of(run, before, module, module_of(before))
        out.append(f"- since {plain(since or 'the earlier run')}: {_totals(changes)}")
        out += [f"- worse: {change_text(line)}" for line in changes.worse[:3]]
    for cause in found[:3]:
        out.append(f"- {joined(_call(cause), count(len(cause.tests), 'test'), said(cause.text))}")
    if len(found) > 3:
        out.append(f"- and {count(len(found) - 3, 'more cause', 'more causes')}")
    if library := joined(facts.get("Library"), facts.get("PKCS#11", "").partition(" · ")[0]):
        out.append(f"- module: {library}")
    if families:
        parts = ", ".join(f"{title} {len(ones)}" for title, ones in families.items())
        out.append(f"- {count(len(module.mechanisms), 'mechanism')}: {parts}")
    out += [f"- tested with pkcs11-check {plain(run.version or '')} on {facts['Tested on']}", ""]
    return "\n".join(out)


def page(run: Run, before: Run | None = None, *, name: str = "", since: str = "") -> str:
    """The whole page as Markdown."""
    module = module_of(run)
    old = module_of(before) if before else None
    file_name = str(module.file.get("basename") or "MODULE")
    since = since or "the earlier run"
    found = causes(run.cases.values(), BAD)
    known = causes(run.cases.values(), {"xfailed"})
    out = [f"## {plain(name or file_name)}", "", _numbers(run)]
    if missing := not_complete(run):
        out += ["", f"⚠️ **Not complete:** {', '.join(plain(one) for one in missing)}"]
    out += _crash_lines(run)
    if before is not None and old is not None:
        out += _change_lines(changes_of(run, before, module, old), since)
    measured = _only_measured(module, found)
    if found or measured:
        out += _problem_lines(found, measured)
    out += _module_lines(module, old, since)
    if module.mechanisms:
        out += ["", "### Mechanisms", "", *_measured_lines(module), *_outside_lines(module)]
        offered = "• offered · empty: not offered"
        has_profile = any(one.operations for one in module.mechanisms.values())
        tests = test_results(run)
        out.append(joined(LEGEND if has_profile else offered, TESTS_LEGEND if tests else ""))
        out += mechanism_lines(module.mechanisms, tests, old.mechanisms if old else None)
    lines = [line for one in known[:_MOST] for line in _cause_lines(one, repeat=False)]
    if len(known) > _MOST:
        lines.append(f"- … and {len(known) - _MOST} more")
    title = f"Differences from the standard (xfailed): {count(len(known), 'cause')} for "
    out += folded(title + count(run.number("xfailed"), "test"), lines)
    choices = as_dict((run.profile or {}).get("choices"))
    out += folded(
        "Choices where the standard permits several",
        [f"- {plain(what)}: {plain(value)}" for what, value in choices.items()],
    )
    out += _not_tested_lines(run)
    if run.cases and (line := _memory_line(run)):
        out += ["", line]
    out += ["", f"<sub>pkcs11-check {plain(run.version or '')}</sub>", ""]
    return "\n".join(out)
