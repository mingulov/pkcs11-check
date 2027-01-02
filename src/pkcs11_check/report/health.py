"""Header health and coverage summary lines for a provider report.

Pure functions over the results.json ``summary``/``coverage`` blocks, the
``units`` list, and the enriched finding groups. The renderer composes these into
the report header so the reader sees run quality (pass rate, severity of fails,
crashes, abandoned coverage) and mechanism coverage at a glance, instead of a bare
``passed N`` count. Nothing here reads raw logs or has side effects.
"""

from __future__ import annotations

import os
from typing import Any

from pkcs11_check.classification import HARNESS_REASONS
from pkcs11_check.core.run_metrics import coverage_gap, run_is_incomplete
from pkcs11_check.raw import types_std

_FAIL_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEP = " · "  # middle dot, matching the existing report separator


def fail_severity_counts(groups: list[dict[str, Any]]) -> dict[str, int]:
    """Sum ``count`` per severity for provider-attributed fails.

    ``unclassified`` is a provider-fail subset and remains separately counted as
    records without a reason code; only crashes and harness errors stay outside these totals.
    """
    out = {sev: 0 for sev in _FAIL_SEVERITIES}
    for g in groups:
        if g.get("outcome") != "fail":
            continue
        if g.get("reason") == "crash" or g.get("reason") in HARNESS_REASONS:
            continue
        sev = str(g.get("severity") or "")
        if sev in out:
            out[sev] += int(g.get("count", 0))
    return out


def outcome_counts(groups: list[dict[str, Any]]) -> dict[str, int]:
    """Partition finding ``count`` into fail / crash / xfail / unclassified buckets.

    ``unclassified`` is retained as a separate migration-backlog subset while also
    contributing to the provider fail total. Crashes and harness errors stay separate.
    """
    out = {"fail": 0, "crash": 0, "xfail": 0, "unclassified": 0, "harness_error": 0}
    for g in groups:
        n = int(g.get("count", 0))
        reason = g.get("reason")
        if reason in HARNESS_REASONS:
            # pkcs11-check's own defect: never counted against the module under test.
            out["harness_error"] += n
        elif reason == "crash":
            out["crash"] += n
        elif g.get("outcome") == "xfail":
            out["xfail"] += n
        elif g.get("outcome") == "fail":
            out["fail"] += n
        if reason == "unclassified":
            out["unclassified"] += n
    return out


def coverage_funnel(coverage: dict[str, Any] | None) -> str | None:
    """Render a one-line mechanism + function coverage funnel, or None if absent."""
    cov = coverage or {}
    mech = cov.get("mechanism_coverage") or {}
    func = cov.get("function_coverage") or {}
    parts: list[str] = []
    if mech:
        # The funnel is "of the advertised mechanisms": each stage is intersected with
        # advertised so it stays a true subset chain. invoked_names can include
        # mechanisms the harness probed but the module never advertised (so the raw
        # invoked count exceeded advertised); those extras are surfaced separately
        # rather than folded into the funnel.
        # Field presence, not a version guess: legacy writers emitted
        # only available_names; fall back to it only when
        # advertised_names is absent (an explicit empty list is a
        # measured zero). Mirrors the raw coverage reader.
        if "advertised_names" in mech:
            adv = set(mech.get("advertised_names") or [])
        else:
            adv = set(mech.get("available_names") or [])
        advertised = len(adv)
        inv_names = mech.get("invoked_names")
        if inv_names:
            inv_set = set(inv_names)
            invoked = len(adv & inv_set)
            extra = len(inv_set - adv)
        else:
            invoked = int(mech.get("invoked", 0))
            extra = 0
        # The names of one number are aliases: the token lists that mechanism once.
        numbers = len({getattr(types_std, str(name), name) for name in adv})
        names = "" if numbers == advertised else f" names for {numbers} mechanisms"
        line = f"mechanisms advertised {advertised}{names} -> invoked {invoked}"
        # Verdict buckets are additive fields: absent in legacy records,
        # where printing zeros would invent measurements that never
        # happened. Present-but-empty stays a measured zero. Each side
        # renders only when its own field was measured (tier-2 R1 F7).
        verdict_parts = []
        if "accepted_names" in mech:
            verdict_parts.append(f"accepted {len(adv & set(mech.get('accepted_names') or []))}")
        if "rejected_cleanly_names" in mech:
            count = len(adv & set(mech.get("rejected_cleanly_names") or []))
            verdict_parts.append(f"(rejected {count})" if verdict_parts else f"rejected {count}")
        if verdict_parts:
            line += " -> " + " ".join(verdict_parts)
        if extra:
            line += f"; +{extra} invoked not advertised"
        parts.append(line)
    if func:
        called = int(func.get("called", len(func.get("called_names", []))))
        available = int(func.get("available", 0))
        parts.append(f"functions {called}/{available}")
    if parts and (gap := coverage_gap(cov)):
        parts.append(f"lower bounds: {gap}")
    return _SEP.join(parts) if parts else None


# The other numbers of tests in results.json, how they are called, and if a zero is shown.
_TEST_COUNTS = (
    ("failed", "failed", True),
    ("crashed", "crashed", True),
    ("timeout", "timeout", False),
    ("error", "error", False),
    ("xfailed", "deviations", True),
    ("xpassed", "xpassed", False),
    ("skipped", "skipped", True),
    ("crash_limited", "not run after crashes", False),
    ("child_crash", "crashed child processes of tests", False),
    ("child_timeout", "child processes of tests that hung", False),
)


def _tests_line(summary: dict[str, Any]) -> str:
    """The numbers of tests; a number that the results do not have is not shown as zero."""
    passed, total = int(summary.get("passed", 0)), int(summary["total"])
    pct = f"{100 * passed / total:.0f}%" if total else "0%"
    parts = [f"passed {passed}/{total} ({pct})"]
    for key, text, zero in _TEST_COUNTS:
        if key in summary and (zero or summary[key]):
            parts.append(f"{text} {int(summary[key])}")
    return _SEP.join(parts)


def records(count: int) -> str:
    """A number of records, which is not a number of tests."""
    return f"{count} record" + ("" if count == 1 else "s")


def health_lines(
    summary: dict[str, Any], coverage: dict[str, Any] | None, groups: list[dict[str, Any]]
) -> list[str]:
    """Build the header: the tests as results.json counts them, the records, the coverage."""
    counts = outcome_counts(groups)
    sev = fail_severity_counts(groups)
    # Only results.json has the totals, and the crashes that ended a test process.
    measured = "total" in summary
    parts = [
        f"fail {counts['fail']} (CRITICAL {sev['CRITICAL']}{_SEP}HIGH {sev['HIGH']})",
        f"crash {counts['crash']}" + ("" if measured else " or more"),
        f"deviations {counts['xfail']}",
    ]
    if counts["unclassified"]:
        parts.append(f"unclassified {counts['unclassified']} (no reason code)")
    if counts["harness_error"]:
        # The computed subtotal is header-visible, explicitly outside
        # the provider fail total (see outcome_counts partition).
        parts.append(f"errors of pkcs11-check {counts['harness_error']} (not of the module)")

    lines = [
        _tests_line(summary) if measured else "passed unknown (give --results-json)",
        f"records, also in brackets below (a test can have several): {_SEP.join(parts)}",
    ]
    funnel = coverage_funnel(coverage)
    if funnel:
        lines.append(funnel)
    return lines


def _abandoned_tests(summary: dict[str, Any], units: list[dict[str, Any]]) -> bool:
    """Whether tests are missing for another reason than a lost token."""
    return run_is_incomplete({**summary, "incomplete": False}, units)


def lost_target_banners(summary: dict[str, Any]) -> list[str]:
    """Name each token that disappeared and the files whose results it can have changed."""
    return [
        f"RESULTS CAN BE WRONG: the token of worker {entry.get('id', '?')}"
        + (f" of shard {entry['shard']}" if "shard" in entry else "")
        + " was lost"
        f" ({entry.get('reason', 'no reason recorded')}). Findings in these files can come"
        " from that and not from the module: "
        + ", ".join(os.path.basename(str(unit)) for unit in entry.get("unconfirmed_units", ()))
        for entry in summary.get("lost_targets", ())
    ]


def incomplete_banner(summary: dict[str, Any], units: list[dict[str, Any]]) -> str | None:
    """Return an INCOMPLETE-COVERAGE banner naming the abandoned units, or None."""
    if not summary.get("incomplete"):
        return None
    cause = summary.get("incomplete_cause")
    if not cause and summary.get("lost_targets") and not _abandoned_tests(summary, units):
        return "INCOMPLETE: a token was lost, see above. Anything else missing is in results.json."
    if cause:
        return (
            f"INCOMPLETE COVERAGE: {cause}, so tests may be missing. "
            "This report covers only what was recorded."
        )

    abandoned: list[str] = []
    for unit in units:
        counts = unit.get("counts") or {}
        crash_limited = int(counts.get("crash_limited", 0) or 0)
        timed_out = unit.get("status") == "timeout" or int(counts.get("timeout", 0) or 0) > 0
        ended_early = unit.get("incomplete") is True and not timed_out and crash_limited <= 0
        if crash_limited <= 0 and not timed_out and not ended_early:
            continue
        name = os.path.basename(str(unit.get("target", ""))) or "?"
        causes: list[str] = []
        if crash_limited:
            causes.append(f"{crash_limited} crash-limited")
        if timed_out:
            causes.append("timed out")
        if ended_early:
            causes.append("ended early")
        duration = float(unit.get("duration_s", 0) or 0)
        abandoned.append(f"{name} ({', '.join(causes)}, {duration:.0f}s)")

    crash_limited_total = int(summary.get("crash_limited", 0) or 0)
    timeout_total = int(summary.get("timeout", 0) or 0)
    status_only_timed_out_units = sum(
        1
        for unit in units
        if unit.get("status") == "timeout"
        and int((unit.get("counts") or {}).get("timeout", 0) or 0) == 0
    )
    summary_causes: list[str] = []
    if crash_limited_total:
        summary_causes.append(f"{crash_limited_total} tests abandoned (crash limit)")
    if timeout_total:
        summary_causes.append(f"{timeout_total} timed out")
    if status_only_timed_out_units:
        noun = "unit" if status_only_timed_out_units == 1 else "units"
        summary_causes.append(f"{status_only_timed_out_units} {noun} timed out")
    unknown = "a test process ended early" if abandoned else "the run says that it is not complete"
    causes_text = " + ".join(summary_causes) or unknown
    detail = "; ".join(abandoned) if abandoned else "see results.json units"
    return (
        f"INCOMPLETE COVERAGE: {causes_text}. Affected: {detail}. "
        "Coverage is partial; re-run to probe them."
    )
