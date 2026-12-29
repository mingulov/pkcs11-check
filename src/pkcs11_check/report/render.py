"""Render grouped findings into the provider markdown report.

Layout (health-first, noise-reduced):

* header, then the health/coverage lines and an optional INCOMPLETE banner
* a "before you report" threat-model note
* a CRASH section (crashes summarized to the crashing C_* call, raw dump dropped)
* severity-ranked fail sections (``## CRITICAL`` -> ``## HIGH`` -> ...), grouped by
  ``kind/reason``; every line runs through the sanitizer (long hex truncated,
  want-lists capped), with the finding's routing/soft-token tags surfaced
* a capability-gap table (advertised-but-not-operational + not-supported counts)
* a ``## deviations (xfail)`` section: for each reason the most frequent functions, mechanisms
  and return codes; :func:`render_xfails` makes the file with all of them
* ``## appendix`` one-liners (sanctioned refusals, migration backlog)

Even with thousands of findings the report stays short: the xfails are counted and cut, the
migration-backlog count is one line, while unclassified detail stays in the severity
section; heavy detail still lives in the .jsonl.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pkcs11_check.classification import HARNESS_REASONS
from pkcs11_check.core.missing_functions import describe_missing_functions
from pkcs11_check.core.report_log import F11_CONTRACT_VERSION
from pkcs11_check.core.run_metrics import coverage_gap
from pkcs11_check.provenance import data_commit, versions_used
from pkcs11_check.raw.rv import is_vendor_defined_ckr
from pkcs11_check.raw.write_protection import describe_skips
from pkcs11_check.report import health
from pkcs11_check.report.capability import in_range_counts, render_capability_gaps
from pkcs11_check.report.sanitize import finding_text, truncate_ckr_list

# How many top targets/files to surface in the classification observability section.
_MAX_OBSERVABILITY_TOP_ITEMS = 5

# Parse a coverage.invoked_detail entry: ``CKM_X[k1=v1,k2=v2]`` -> mechanism, params.
_INVOKED_DETAIL_RE = re.compile(r"^(CKM_[A-Z0-9_]+)\[(.+)\]$")

_XFAIL_REASONS = ("not_operational", "nonspec_reject", "honest_deviation", "undeclared_capability")

# How many functions, mechanisms and codes each reason of an xfail shows in the main report.
_SHOWN_XFAILS = 15

# Stands after a text that is the first of several, which differ only in numbers.
_OTHER_NUMBERS = " (and other numbers)"

_LIST_NOTE = (
    "Every different text of a failure or a crash is here. Texts that differ only in numbers"
    " (sizes, handles, the number of a test vector) are one entry, which shows the first one"
    " with the words `and other numbers`."
    " An entry names one test of each test function that had it: `pkcs11-check test NAME` repeats"
    " this test, and NAME without the part in brackets repeats all cases of the function."
)

# How many texts of one group the main report shows.
_SHOWN_TEXTS = 5

# Severity sections in render order (real markdown headings, not box-drawing).
_FAIL_SECTIONS: list[str] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

# Routing values worth showing inline; the default fail routing carries no extra
# information beyond "this is a fail" and is omitted.
_HIDDEN_ROUTING = frozenset({"PROVIDER_REPORT"})

# What a reader does with a record, for each ``routing`` of the .jsonl file.
_NEXT_STEP = {
    "CAPABILITY_AUDIT": "the module advertises it, but it does not work",
    "DEVIATION_REVIEW": "compare with the specification",
    "DOCS_ONLY": "already known",
    "EVIDENCE_RERUN": "not decided, run it again",
    "HARNESS_FIX": "to fix in pkcs11-check",
    "INVESTIGATE": "find out if it is intended",
    "MANUAL_REVIEW": "read the message of the test",
    "METADATA_REVIEW": "it works, but the module does not advertise it",
    "SPEC_REVIEW": "refused, but with an unexpected return code",
}

_THREAT_NOTE = (
    "A PKCS#11 module runs in-process, inside the calling application's trust boundary,"
    " and is generally built assuming the application calls the API as documented."
    " This suite deliberately sends hostile input (oversized lengths, malformed templates,"
    " invalid parameters) that a correct caller never sends; a finding from such a probe is,"
    " on its own, usually a hardening opportunity rather than an exploitable vulnerability"
    " in the in-process model. It becomes security-relevant when the module is exposed"
    " across a trust boundary (a remote/network PKCS#11 service, a proxy, or a multi-tenant"
    " host), a different threat model. Treat each finding as a lead to assess against your"
    " deployment - not as a CVE, and not as something to forward to the module's authors"
    " without that assessment."
)

_AUTOMATION_NOTE = (
    "This report is produced by an automated suite and is not hand-verified: it can both"
    " MISS real issues (a probe that does not cover them, or a finding mis-bucketed as a"
    " benign deviation - false negatives) and OVER-REPORT (false positives, or harness"
    " artifacts that are not module defects). Also, a large fail/xfail count is usually one"
    " underlying behavior repeated across many test vectors, not that many distinct defects"
    " - read the per-finding count, the `by param` breakdown, and the reproducer before"
    " concluding. Treat every line as a lead to verify against the module's behavior and the"
    " PKCS#11 spec; investigate deeper before acting on or forwarding it."
)


def _provenance_line(provenance: dict[str, Any] | None) -> str:
    """One compact 'tested: <provider> | by pkcs11-check <ver> | data: ...' line, or ''."""
    if not provenance:
        return ""
    parts: list[str] = []
    prov = provenance.get("provider")
    if isinstance(prov, dict):
        ref = prov.get("ref") or ""
        version = prov.get("version") or ""
        commit = (prov.get("commit") or "")[:8]
        pin = ""
        if prov.get("matches_manifest_pin") is True:
            pin = " (matches pin)"
        elif prov.get("matches_manifest_pin") is False:
            pin = " (NOT pinned source)"
        identity = ref or version
        if commit:
            identity = f"{identity}@{commit}" if identity else commit
        head = f"{prov.get('name', '?')} {identity}".strip()
        parts.append(f"tested: {head}{pin}")
    if framework := _framework_text(provenance):
        parts.append(f"by pkcs11-check{framework}")
    data = provenance.get("test_data")
    if isinstance(data, list) and data:
        handles = ", ".join(
            _data_handle(d) for d in data if d.get("name") and d.get("present") is not False
        )
        if handles:
            parts.append(f"data: {handles}")
    else:
        parts.append("data: not recorded")
    return " | ".join(parts)


def _framework_text(provenance: Mapping[str, Any]) -> str:
    """The version that ran the tests, or why no single one did; '' if nothing is known."""
    if provenance.get("status") == "mixed":
        # The merge does not say whose results these are, so no version is named here.
        without = provenance.get("shards_without_provenance")
        known = provenance.get("shards_with_provenance")
        if type(without) is int and type(known) is int:
            return f": mixed (not recorded for {without} of {without + known} parts)"
        return ": mixed (not recorded for some results)"
    used = versions_used(provenance.get("framework"))
    names = list(dict.fromkeys(str(v["version"]) for v in used if v and v.get("version")))
    unknown = any(not v or not v.get("version") for v in used)
    if not names:
        return ": not recorded" if unknown else ""
    if len(names) == 1 and not unknown:
        return f" {names[0]}"
    return f": mixed ({', '.join(names + ['not recorded for some results'] * unknown)})"


def _data_handle(entry: dict[str, Any]) -> str:
    """Name one data set by the commit that was fetched, never by the pinned one."""
    name = entry["name"]
    used = entry.get("used_commits")
    commits = used if isinstance(used, list) else [data_commit(entry)]
    if not commits:
        return f"{name} (not used by this run)"
    known = [str(commit)[:8] for commit in commits if commit]
    if not known:
        return f"{name} (commit not recorded)"
    handle = f"{name} mixed ({', '.join(known)})" if len(known) > 1 else f"{name}@{known[0]}"
    if len(known) < len(commits):
        handle += " (commit not recorded for some results)"
    return handle


def _top_params(param_breakdown: dict[str, int], top: int = 5) -> str:
    """Format the highest-count param combos, e.g. ``curve=secp256k1 (1747), ...``."""
    items = sorted(param_breakdown.items(), key=lambda kv: (-kv[1], kv[0]))[:top]
    return ", ".join(f"{k} ({n})" for k, n in items)


def _kind_subheader(kind: str | None, reason: str) -> str:
    """``crypto · accepted_invalid`` - kind and reason keywords."""
    return f"{kind or 'other'} · {reason}"


def _reproducer_handle(g: dict[str, Any], max_ids: int = 3) -> str:
    """Format the reproducer handle (vector file + case ids) for a finding.

    Co-recorded ``reproducer_samples`` pairs render as observed
    (``repro A [tc80]; B [tc90]``). The independent ``sources`` /
    ``vector_ids`` samples are NOT a join -- displaying them side by
    side as one handle would invent pairings no occurrence proved --
    so legacy groups without samples are labeled unpaired hints.
    Returns ``""`` when no labels are present.
    """
    samples = g.get("reproducer_samples")
    if isinstance(samples, list) and samples:
        by_source: dict[str, list[str]] = {}
        order: list[str] = []
        for sample in samples:
            if not isinstance(sample, Mapping):
                continue
            source = sample.get("source")
            vector_id = sample.get("vector_id")
            if not isinstance(source, str) or not source:
                continue
            if not isinstance(vector_id, str) or not vector_id:
                continue
            if source not in by_source:
                by_source[source] = []
                order.append(source)
            if vector_id not in by_source[source]:
                by_source[source].append(vector_id)
        if order:
            segments = "; ".join(f"{s} [{' '.join(by_source[s][:max_ids])}]" for s in order)
            return f"repro {segments}"
    sources = [str(s) for s in (g.get("sources") or [])][:2]
    vector_ids = [str(v) for v in (g.get("vector_ids") or [])][:max_ids]
    if not sources and not vector_ids:
        return ""
    parts = ", ".join(sources)
    if vector_ids:
        ids = " ".join(vector_ids)
        parts = f"{parts} [{ids}]" if parts else ids
    return f"unpaired hints: {parts}"


def _texts(g: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every different text of a group. A group without them has one: its summary."""
    if texts := g.get("texts"):
        return list(texts)
    tests = [{"nodeid": nodeid, "cases": 1} for nodeid in g.get("nodeids") or ()]
    return [{"text": finding_text(g), "count": g.get("count", 0), "tests": tests}]


def _said(entry: Mapping[str, Any]) -> str:
    """The text of an entry, and whether it stands for others with other numbers."""
    return str(entry["text"]) + (_OTHER_NUMBERS if entry.get("other_numbers") else "")


def _tests_of(texts: list[dict[str, Any]]) -> str:
    """One test and how many others there are, or an empty string."""
    tests = [test for text in texts for test in text["tests"]]
    if not tests:
        return ""
    more = sum(int(test["cases"]) for test in tests) - 1
    return str(tests[0]["nodeid"]) + (
        f" (+{more} more test{'s' if more > 1 else ''})" if more > 0 else ""
    )


def _test_lines(text: Mapping[str, Any]) -> list[str]:
    """One test of each function that had this text, with the number of its cases."""
    return [
        str(test["nodeid"]) + (f" ({test['cases']} cases)" if test["cases"] > 1 else "")
        for test in text["tests"]
    ]


def _text_lines(texts: list[dict[str, Any]], shorten_for: str | None) -> list[str]:
    """List several texts of one group; with ``shorten_for`` only the most frequent ones."""
    complete = shorten_for is None or len(texts) <= _SHOWN_TEXTS + 1
    shown = texts if complete else texts[:_SHOWN_TEXTS]
    out = []
    for text in shown:
        tests = _test_lines(text) if shorten_for is None else [_tests_of([text])]
        inline = tests[0] if len(tests) == 1 else ""
        out.append(f"- {text['count']} x {_said(text)}" + (f" - {inline}" if inline else ""))
        if len(tests) > 1:
            out += [f"  - {test}" for test in tests]
    if rest := texts[len(shown) :]:
        left_out = health.records(sum(int(text["count"]) for text in rest))
        out.append(f"- {len(rest)} more texts with {left_out}: see {fail_file_name(shorten_for)}")
    return out


def _finding_lines(g: dict[str, Any], shorten_for: str | None = None) -> list[str]:
    """One finding group: a count-prefixed headline, the details, and its different texts."""
    call = " ".join(str(g[key]) for key in ("operation", "mechanism") if g.get(key))
    head = call or str(g.get("test_file") or "?").rsplit("/", 1)[-1]
    texts = _texts(g)
    said = _said(texts[0]) if len(texts) == 1 else f"{len(texts)} different texts"
    headline = f"[{g.get('count', 0)}] {head} - {said}"

    detail: list[str] = []
    expected = g.get("expected_ckr")
    if expected:
        detail.append(f"want {truncate_ckr_list([str(c) for c in expected])}")
    actual = g.get("actual_ckr")
    if actual:
        detail.append(f"got {actual}")
    spec_ref = g.get("spec_ref")
    if spec_ref:
        detail.append(str(spec_ref))
    routing = g.get("routing")
    if routing and routing not in _HIDDEN_ROUTING:
        detail.append(f"-> {_NEXT_STEP.get(str(routing), routing)}")
    if g.get("soft_token_caveat"):
        detail.append("(soft-token caveat)")
    if len(texts) == 1 and shorten_for is not None and (test := _tests_of(texts)):
        detail.append(test)
    repro = _reproducer_handle(g)
    if repro:
        detail.append(repro)
    param_breakdown = g.get("param_breakdown") or {}
    if param_breakdown:
        detail.append(f"params {_top_params(param_breakdown)}")

    lines = [headline]
    if detail:
        lines.append("  " + " · ".join(detail))
    if len(texts) > 1:
        lines += ["", *_text_lines(texts, shorten_for), ""]
    elif shorten_for is None:
        lines += ["", *(f"- {test}" for test in _test_lines(texts[0])), ""]
    return lines


def _crash_section(groups: list[dict[str, Any]], shorten_for: str | None) -> list[str]:
    """Render crashes first: descriptor + crashing C_* call, raw dump dropped."""
    crashes = [g for g in groups if g.get("reason") == "crash"]
    if not crashes:
        return []
    total = sum(int(g.get("count", 0)) for g in crashes)
    out = [f"## CRASH ({health.records(total)})", ""]
    for g in crashes:
        target = str(g.get("test_file") or g.get("summary") or "?")
        texts = _texts(g)
        summ = _said(texts[0]) if len(texts) == 1 else f"{len(texts)} different texts"
        # runner-side crash summaries are "<target>: ..." per-kind descriptions --
        # drop the leading target so it is not printed twice.
        if summ.startswith(target):
            summ = summ[len(target) :].lstrip(": ").strip() or "process crashed"
        detail_raw = g.get("detail")
        detail = detail_raw if isinstance(detail_raw, dict) else {}
        tag = detail.get("signal") or detail.get("mode")
        if tag and str(tag) not in summ:
            summ = f"{summ} ({tag})"
        line = f"[{g.get('count', 0)}] {target} - {summ}"
        if len(texts) > 1:
            out += [line, "", *_text_lines(texts, shorten_for), ""]
        elif shorten_for is None:
            out += [line, "", *(f"- {test}" for test in _test_lines(texts[0])), ""]
        else:
            test = _tests_of(texts)
            named = test.split("::", 1)[-1] in line
            out.append(line if named else f"{line} - {test}")
    out.append("")
    return out


def _render_fail_buckets(members: list[dict[str, Any]], shorten_for: str | None) -> list[str]:
    """Group fail members by kind/reason (count desc) into ``###`` sub-sections."""
    buckets: dict[tuple[str | None, str], list[dict[str, Any]]] = {}
    for g in members:
        buckets.setdefault((g.get("kind"), str(g.get("reason"))), []).append(g)
    out: list[str] = []
    for (kind, reason), grps in buckets.items():
        out.append(f"### {_kind_subheader(kind, reason)}")
        for g in sorted(grps, key=lambda x: -int(x.get("count", 0))):
            out.extend(_finding_lines(g, shorten_for))
        if out[-1]:
            out.append("")
    return out


def _is_scored_fail(g: dict[str, Any]) -> bool:
    """A provider-attributed fail that counts toward the header total.

    Harness errors are excluded too: they are pkcs11-check's own defects and must never
    be scored against the module under test. Crashes get their own section below, while
    unclassified remains provider evidence and renders in its severity section.
    """
    return (
        g.get("outcome") == "fail"
        and g.get("reason") != "crash"
        and g.get("reason") not in HARNESS_REASONS
    )


def _harness_error_section(groups: list[dict[str, Any]], shorten_for: str | None) -> list[str]:
    """Render pkcs11-check's own failures, explicitly NOT attributed to the provider.

    Kept separate and clearly labelled so a harness bug can never be read as a module
    finding (GH #9/#11), and never silently dropped either.
    """
    harness = [g for g in groups if g.get("reason") in HARNESS_REASONS]
    if not harness:
        return []
    total = sum(int(g.get("count", 0)) for g in harness)
    out = [
        f"## harness errors ({health.records(total)}) - NOT provider findings",
        "",
        "pkcs11-check itself failed here. These are defects in this tool, not in the",
        "module under test, and are excluded from every provider count above.",
        "",
    ]
    for g in sorted(harness, key=lambda x: -int(x.get("count", 0))):
        out.extend(_finding_lines(g, shorten_for))
    out.append("")
    return out


def _fail_section(
    severity: str, groups: list[dict[str, Any]], shorten_for: str | None
) -> list[str]:
    """Render one severity section, grouping its members by kind/reason (count desc)."""
    members = [g for g in groups if _is_scored_fail(g) and g.get("severity") == severity]
    if not members:
        return []
    total = sum(int(g.get("count", 0)) for g in members)
    return [
        f"## {severity} - fail ({health.records(total)})",
        "",
        *_render_fail_buckets(members, shorten_for),
    ]


def _uncategorized_fail_section(groups: list[dict[str, Any]], shorten_for: str | None) -> list[str]:
    """Catch-all so a scored fail is NEVER silently dropped.

    A fail whose severity is outside the four known sections is still counted by the
    header (``health.outcome_counts``); without this section the header total would
    exceed the rendered findings - a hidden finding. Render any such straggler under
    an explicit ``## other severity`` heading.
    """
    members = [g for g in groups if _is_scored_fail(g) and g.get("severity") not in _FAIL_SECTIONS]
    if not members:
        return []
    total = health.records(sum(int(g.get("count", 0)) for g in members))
    return [f"## other severity - fail ({total})", "", *_render_fail_buckets(members, shorten_for)]


def _failure_sections(groups: list[dict[str, Any]], shorten_for: str | None) -> list[str]:
    out = _crash_section(groups, shorten_for)
    for severity in _FAIL_SECTIONS:
        out += _fail_section(severity, groups, shorten_for)
    out += _uncategorized_fail_section(groups, shorten_for)
    return out + _harness_error_section(groups, shorten_for)


def fail_file_name(provider: str | None) -> str:
    """The file with every different text of the failures and crashes."""
    return f"{provider}.fail.md"


@dataclass(frozen=True)
class NotInLog:
    """Results of one kind that ``results.json`` has and the report log does not."""

    number: int = 0
    tests: tuple[str, ...] = ()
    """Their names, or none if ``results.json`` only counts them."""

    def section(self, what: str) -> list[str]:
        if not self.number:
            return []
        lines = [f"The report log has no record of {self.number} {what} of results.json."]
        return ["## not in the report log", "", *lines, "", *(f"- {test}" for test in self.tests)]


FAILED_TESTS, EXPECTED_FAILURES = "failed test(s)", "expected failure(s)"


def describe_not_in_log(failed: NotInLog, xfailed: NotInLog) -> str:
    """What an incomplete report log lacks, or an empty string."""
    parts = [
        f"{lost.number} {what}"
        for lost, what in ((failed, FAILED_TESTS), (xfailed, EXPECTED_FAILURES))
        if lost.number
    ]
    if not parts:
        return ""
    return (
        f"the report log is incomplete: it has no record of {' and '.join(parts)} of results.json"
    )


def render_failures(
    provider: str, groups: list[dict[str, Any]], not_in_log: NotInLog = NotInLog()
) -> str:
    """Render the complete list of the failures and crashes of one provider."""
    lines = _failure_sections(groups, None) + not_in_log.section(FAILED_TESTS)
    lines = lines or ["no failures and no crashes"]
    return "\n".join([f"# {provider} - failures and crashes", "", _LIST_NOTE, "", *lines]) + "\n"


def _xfail_rows(groups: list[dict[str, Any]]) -> list[tuple[int, str]]:
    """Count and text of each function, mechanism and return code, the most frequent first."""
    counts: Counter[str] = Counter()
    tests: dict[str, str] = {}
    differ: set[str] = set()
    for g in groups:
        call = " ".join(str(g[key]) for key in ("operation", "mechanism") if g.get(key))
        code = str(g.get("actual_ckr") or "")
        for entry in _texts(g):
            # The text says what the fields do not.
            said = "" if g.get("operation") and code else str(entry["text"])
            text = ": ".join(part for part in (call, said, "" if code in said else code) if part)
            counts[text] += int(entry["count"])
            if said and entry.get("other_numbers"):
                differ.add(text)
            if entry["tests"]:
                tests.setdefault(text, str(entry["tests"][0]["nodeid"]))
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [
        (
            n,
            text
            + (_OTHER_NUMBERS if text in differ else "")
            + (f" - {tests[text]}" if text in tests else ""),
        )
        for text, n in ordered
    ]


def _xfail_section(groups: list[dict[str, Any]], shorten_for: str | None) -> list[str]:
    """List the xfails by reason, then by function, mechanism and return code.

    With ``shorten_for``, the name of the provider, a long list names the file that has all.
    """
    xfails = [g for g in groups if g.get("outcome") == "xfail"]
    if not xfails:
        return []
    total = sum(int(g.get("count", 0)) for g in xfails)
    out = [f"## deviations (xfail) ({health.records(total)})", ""]
    # Render the known reasons in a stable order, then any leftover reason, so the per-reason
    # lines always sum to the heading total (a new xfail reason can never go uncounted).
    present = {str(g.get("reason") or "") for g in xfails}
    leftover = sorted(present - set(_XFAIL_REASONS))
    for reason in (*_XFAIL_REASONS, *leftover):
        members = [g for g in xfails if str(g.get("reason") or "") == reason]
        if not members:
            continue
        n = sum(int(g.get("count", 0)) for g in members)
        top = max(members, key=lambda g: int(g.get("count", 0)))
        routing = str(top.get("routing") or "")
        line = f"[{n}] {reason}" + (f" -> {_NEXT_STEP.get(routing, routing)}" if routing else "")
        agg: Counter[str] = Counter()
        for member in members:
            for key, value in (member.get("param_breakdown") or {}).items():
                agg[key] += int(value)
        if agg:
            line += f" | by param: {_top_params(dict(agg))}"
        rows = _xfail_rows(members)
        shown = rows if shorten_for is None else rows[:_SHOWN_XFAILS]
        out += [line, "", *(f"- {count} x {text}" for count, text in shown)]
        if rest := rows[len(shown) :]:
            left_out = health.records(sum(count for count, _text in rest))
            out.append(f"- {len(rest)} more with {left_out}: see {xfail_file_name(shorten_for)}")
        out.append("")
    return out


def xfail_file_name(provider: str | None) -> str:
    """The file with the complete list of the expected failures."""
    return f"{provider}.xfail.md"


def render_xfails(
    provider: str, groups: list[dict[str, Any]], not_in_log: NotInLog = NotInLog()
) -> str:
    """Render the complete list of the expected failures of one provider."""
    lines = _xfail_section(groups, None) + not_in_log.section(EXPECTED_FAILURES)
    lines = lines or ["no expected failures"]
    return "\n".join([f"# {provider} - expected failures", "", *lines]).rstrip() + "\n"


def _sanctioned_line(sanctioned_groups: list[dict[str, Any]], total: int) -> str:
    """One compliance line naming only observed refusal codes.

    A single observed code keeps the ``(CODE)`` shape; mixed or unrecorded
    codes get a per-code breakdown with an ``unrecorded`` bucket instead of
    imputing one code for the whole total.
    """
    by_code: Counter[str] = Counter()
    for group in sanctioned_groups:
        code = group.get("actual_ckr")
        by_code[str(code) if code else "unrecorded"] += int(group.get("count", 0))
    if len(by_code) == 1:
        (only, _n) = by_code.most_common(1)[0]
        return f"- compliance: {total} sanctioned refusals ({only})"
    breakdown = ", ".join(f"{code} x{n}" for code, n in sorted(by_code.items()))
    return f"- compliance: {total} sanctioned refusals (by observed code: {breakdown})"


def _vendor_code_line(groups: list[dict[str, Any]]) -> str | None:
    """How often each function answered with which vendor-defined code."""
    seen: Counter[tuple[str, str]] = Counter()
    for group in groups:
        code = str(group.get("actual_ckr") or "")
        if re.fullmatch(r"0x[0-9a-f]{8,16}", code) and is_vendor_defined_ckr(int(code, 16)):
            seen[str(group.get("operation") or "unrecorded function"), code] += int(
                group.get("count", 0)
            )
    if not seen:
        return None
    listed = ", ".join(f"{function} {code} x{n}" for (function, code), n in sorted(seen.items()))
    return f"- vendor codes, meaning unknown to this framework: {listed}"


def _appendix(groups: list[dict[str, Any]]) -> list[str]:
    """``## appendix``: sanctioned refusals, vendor codes and the migration backlog."""
    lines: list[str] = []
    sanctioned_groups = [g for g in groups if g.get("reason") == "sanctioned_refusal"]
    sanctioned = sum(int(g.get("count", 0)) for g in sanctioned_groups)
    unclassified = sum(int(g.get("count", 0)) for g in groups if g.get("reason") == "unclassified")
    if sanctioned:
        lines.append(_sanctioned_line(sanctioned_groups, sanctioned))
    vendor_codes = _vendor_code_line(groups)
    if vendor_codes is not None:
        lines.append(vendor_codes)
    if unclassified:
        lines.append(
            f"- {unclassified} failures and expected failures without a reason code (unclassified)"
        )
    lines.append("- full detail (raw stdout/stderr, full traces, full hex): see <provider>.jsonl")
    return ["## appendix", "", *lines]


def _invoked_params_section(coverage: dict[str, Any] | None) -> list[str]:
    """Surface the per-mechanism param variants the suite actually invoked.

    ``coverage.invoked_detail`` carries entries like ``CKM_AES_GCM[tagBits=0]`` /
    ``CKM_AES_CTR[counterBits=129]`` - evidence of which edge parameters were exercised,
    computed but never rendered. Bare mechanisms (no ``[params]``) are omitted; the list
    is capped with a ``(+N)`` overflow marker.
    """
    mc = (coverage or {}).get("mechanism_coverage") or {}
    detail = mc.get("invoked_detail") or []
    # group by mechanism, collapsing the value set per param key, so a 5x5 OAEP
    # hashAlg/mgf matrix is one line rather than 25, while edge values stay visible.
    grouped: dict[str, dict[str, set[str]]] = {}
    total = 0
    for entry in detail:
        match = _INVOKED_DETAIL_RE.match(str(entry))
        if not match:
            continue
        total += 1
        mech, params = match.group(1), match.group(2)
        keys = grouped.setdefault(mech, {})
        for kv in params.split(","):
            key, _, value = kv.partition("=")
            keys.setdefault(key.strip(), set()).add(value.strip())
    if not grouped:
        return []

    def _sort_key(value: str) -> tuple[int, int, str]:
        # numeric values first, in numeric order (tagBits 8 before 128), then strings
        return (0, int(value), "") if value.isdigit() else (1, 0, value)

    out = [f"## mechanism params exercised ({total})", ""]
    for mech in sorted(grouped):
        body = "; ".join(
            f"{key}={','.join(sorted(vals, key=_sort_key))}"
            for key, vals in sorted(grouped[mech].items())
        )
        out.append(f"- {mech}[{body}]")
    out.append("")
    return out


def _in_range_contradiction_line(groups: list[dict[str, Any]]) -> str:
    """Distinguish IN_RANGE tags from proof of an advertised size or curve."""
    recorded = unrecorded = legacy = 0
    mechanisms: set[str] = set()
    for group in groups:
        yes, no, prior = in_range_counts(group)
        recorded += yes
        unrecorded += no
        legacy += prior
        if (yes or no or prior) and group.get("mechanism"):
            mechanisms.add(str(group["mechanism"]))
    total = recorded + unrecorded
    if not (total or legacy):
        return ""
    labels = []
    if total:
        labels.append(f"{total} records (key size recorded {recorded}, not recorded {unrecorded})")
    if legacy:
        labels.append(f"about {legacy} records of an older version")
    examples = ", ".join(sorted(mechanisms)[:6]) or "see .jsonl"
    return (
        "- refused although the module lists the mechanism for the operation: "
        f"{'; '.join(labels)}: {examples}; the size or curve may still be unsupported"
    )


def _format_observability_count(value: Any, *, lower_bound: bool) -> str:
    """Render one observability count: exact ``N``, lower bound ``>=N``, or ``--``.

    Never a fabricated zero: a non-``int`` (missing/malformed) value renders ``--``, never
    ``0``. A genuine exact zero (``lower_bound`` False and ``value == 0``) still renders
    ``"0"`` -- that is a real, not fabricated, observation.
    """
    if not isinstance(value, int) or isinstance(value, bool):
        return "--"
    return f">={value}" if lower_bound else str(value)


def _top_count_items(counts: Any, *, lower_bound: bool, limit: int) -> str:
    """Format the highest-count ``name (count)`` entries from a raw counts mapping."""
    if not isinstance(counts, dict) or not counts:
        return ""
    pairs: list[tuple[str, int]] = [
        (str(name), n)
        for name, n in counts.items()
        if isinstance(n, int) and not isinstance(n, bool)
    ]
    pairs.sort(key=lambda kv: (-kv[1], kv[0]))
    shown = pairs[:limit]
    return ", ".join(
        f"{name} ({_format_observability_count(n, lower_bound=lower_bound)})" for name, n in shown
    )


def _classification_observability_section(quality: dict[str, Any] | None) -> list[str]:
    """Render the ``classification_observability`` block from ``quality.json``, if present.

    Absent/legacy ``quality`` (no ``classification_observability`` key, e.g. an older
    ``quality.json``) or an unsupported declared ``contract_version`` renders nothing beyond an
    explicit ``--`` marker -- never a fabricated zero, and never silently omitted once a caller
    opts in by passing ``quality``. A caller that never passes ``quality`` (e.g. group-only
    rendering) gets no section at all, matching every other ``quality``-derived section here.
    """
    block = (quality or {}).get("classification_observability")
    if not isinstance(block, dict):
        return []

    out = ["## records without a reason code", ""]
    contract_version = block.get("contract_version")
    status = block.get("status")
    if contract_version != F11_CONTRACT_VERSION or status not in {
        "complete",
        "partial",
        "unavailable",
    }:
        out.append(
            f"- status: -- (quality.json has an unsupported or legacy format {contract_version!r})"
        )
        out.append("")
        return out

    reasons = ", ".join(str(r) for r in (block.get("status_reasons") or []) if str(r))
    reasons_suffix = f" ({reasons})" if reasons else ""
    out.append(f"- source: {block.get('source_artifact', '--')} - status: {status}{reasons_suffix}")

    unclassified = block.get("unclassified")
    if status == "unavailable" or not isinstance(unclassified, dict):
        out.append("- unclassified records: --")
        out.append("")
        return out

    lower_bound = status == "partial"
    occ = _format_observability_count(unclassified.get("occurrences"), lower_bound=lower_bound)
    unique = _format_observability_count(
        unclassified.get("unique_testcases"), lower_bound=lower_bound
    )
    out.append(f"- unclassified records: {occ} in {unique} test(s)")

    phase_counts = unclassified.get("phase_counts")
    if isinstance(phase_counts, dict) and phase_counts:
        phases = ", ".join(
            f"{phase}={_format_observability_count(n, lower_bound=lower_bound)}"
            for phase, n in sorted(phase_counts.items())
        )
        out.append(f"- by phase: {phases}")

    dup = unclassified.get("exact_duplicate_occurrences")
    unattributed = unclassified.get("unattributed_occurrences")
    out.append(
        "- exact duplicates: "
        f"{_format_observability_count(dup, lower_bound=lower_bound)}"
        " · records that name no test process: "
        f"{_format_observability_count(unattributed, lower_bound=lower_bound)}"
    )

    top_targets = _top_count_items(
        unclassified.get("target_counts"),
        lower_bound=lower_bound,
        limit=_MAX_OBSERVABILITY_TOP_ITEMS,
    )
    if top_targets:
        out.append(f"- most of them in the runs of: {top_targets}")

    top_files = _top_count_items(
        unclassified.get("per_file_counts"),
        lower_bound=lower_bound,
        limit=_MAX_OBSERVABILITY_TOP_ITEMS,
    )
    if top_files:
        out.append(f"- most of them in the files: {top_files}")

    out.append("")
    return out


def render_provider(
    provider: str,
    groups: list[dict[str, Any]],
    *,
    summary: dict[str, Any] | None = None,
    coverage: dict[str, Any] | None = None,
    units: list[dict[str, Any]] | None = None,
    quality: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
    pair_warning: str | None = None,
    log_gap: str = "",
) -> str:
    """Render the noise-reduced markdown report for one provider.

    ``summary``/``coverage`` are the results.json blocks; ``units`` the results.json
    unit list (for the incomplete banner); ``quality`` the quality.json payload (for
    the not-supported skip counts and, when present, the ``classification_observability``
    section); ``provenance`` the results.json provenance block (for the compact header
    attribution line); ``pair_warning`` says that these files may be from different runs;
    ``log_gap`` which results the report log lacks.
    All are optional so callers can render from groups alone.
    """
    summary = summary or {}
    out: list[str] = [f"# {provider} - conformance report", ""]
    for line in health.health_lines(summary, coverage, groups):
        out += [line, ""]

    banner = health.incomplete_banner(summary, units or [])
    limits = (describe_skips(units or []), describe_missing_functions(units or [], coverage))
    notices = [
        *health.lost_target_banners(summary),
        *([banner] if banner else ()),
        *([f"NOT PROVEN: {pair_warning}"] if pair_warning else ()),
        *([f"INCOMPLETE: {log_gap}. The lists of failures below lack them."] if log_gap else ()),
        *(f"NOT EVERYTHING WAS TESTED: {limit}" for limit in limits if limit),
    ]
    for text in notices:
        out.append(f"> {text}")
        out.append("")

    dq_raw = (quality or {}).get("data_quality_warnings")
    dq_warnings = dq_raw if isinstance(dq_raw, list) else []
    for warning in dq_warnings:
        out.append(f"> data quality caveat: {warning}")
    if dq_warnings:
        out.append("")

    prov_line = _provenance_line(provenance)
    if prov_line:
        out.append(prov_line)
        out.append("")

    out.append("## before you report")
    out.append("")
    out.append(_THREAT_NOTE)
    out.append("")
    out.append(_AUTOMATION_NOTE)
    out.append("")

    out.extend(_failure_sections(groups, provider))

    mech_cov = (coverage or {}).get("mechanism_coverage")
    fsc = (quality or {}).get("framework_skip_candidates")
    mech_findings = (quality or {}).get("mechanism_findings")
    capability = render_capability_gaps(
        mech_cov, fsc, mech_findings, coverage_gap(coverage)
    ).rstrip()
    contradiction = _in_range_contradiction_line(groups)
    if contradiction:
        capability = f"{capability}\n{contradiction}"
    out.append(capability)
    out.append("")

    out.extend(_invoked_params_section(coverage))
    out.extend(_xfail_section(groups, provider))
    out.extend(_classification_observability_section(quality))
    out.extend(_appendix(groups))

    return "\n".join(out).rstrip() + "\n"
