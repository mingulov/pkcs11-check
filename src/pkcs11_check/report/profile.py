"""Read-only Provider Behavior Profile from existing native artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from pkcs11_check.core.characterization.codec import (
    ProfileError,
    count,
    decode,
    open_regular,
    require,
)
from pkcs11_check.core.characterization.coverage import (
    comparison_index,
    coverage_summary,
    mechanism_matrix,
)
from pkcs11_check.core.characterization.native_counters import (
    format_call_counters,
    summarize_call_counters,
)
from pkcs11_check.core.characterization.native_profile import (
    compare_profiles,
    format_profile,
    profile_report,
)
from pkcs11_check.core.characterization.profile_selection import (
    SELECTION_FILE,
    compare_selections,
    read_bound_selection,
)
from pkcs11_check.core.nodeids import testcases_tail
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from pkcs11_check.report.profile_coverage import mechanism_lines, membership_lines, overview

_PROGRAM = "pkcs11-check-report profile"
_EXECUTION_LIMIT_LABELS = {
    "profile_budget": "budget",
    "profile_authentication": "authentication",
}
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def _paths(values: list[str], flag: str) -> dict[str, Path]:
    inputs: dict[str, Path] = {}
    for value in values:
        label, sep, path = value.partition("=")
        if not sep:
            label, path = "profile", value
        require(_LABEL.fullmatch(label) and path, f"Use {flag} PATH or LABEL=PATH.")
        require(label not in inputs, f"Repeated label in {flag}.")
        inputs[label] = Path(path)
    return inputs


def _execution_limit(payload: dict[str, Any], summary: dict[str, Any]) -> dict[str, Any] | None:
    if "execution_limit" not in payload:
        return None
    limit = payload["execution_limit"]
    reason = limit.get("reason") if isinstance(limit, dict) else None
    kind = _EXECUTION_LIMIT_LABELS.get(reason) if isinstance(reason, str) else None
    require(
        kind is not None
        and count(limit.get("unstarted_units"))
        and summary.get("incomplete") is True,
        f"Malformed native execution_limit {kind or 'budget'} diagnostic.",
    )
    return {"reason": reason, "unstarted_units": limit["unstarted_units"]}


def _results_summary(path: Path) -> tuple[dict[str, Any], list[str]]:
    """Project only whitelisted diagnostics from an explicitly supplied summary.

    This optional companion is parsed as one JSON document, but only selected
    diagnostic fields are retained. The independent raw report never depends on it.
    """
    with open_regular(path) as f:
        raw = f.read()
    payload = decode(raw)
    require(
        payload.get("tool") == "pkcs11-check" and payload.get("kind") == "test-run",
        "Expected a native results.json test-run document.",
    )
    summary = payload.get("summary")
    require(isinstance(summary, dict), "Native results.json lacks a summary.")
    assert isinstance(summary, dict)
    reported = {
        key: summary[key]
        for key in (*RESULT_OUTCOME_KEYS, "total", "child_crash", "child_timeout")
        if key in summary and count(summary[key])
    }
    if type(summary.get("incomplete")) is bool:
        reported["incomplete"] = summary["incomplete"]
    errors = []
    diagnostic = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "binding": "unverified",
        "reported_merged": isinstance(payload.get("shards"), dict),
        "reported_summary": reported,
    }
    try:
        diagnostic["call_counters"] = summarize_call_counters(payload)
    except ProfileError as exc:
        # A malformed optional block does not invalidate independently recorded data.
        diagnostic["call_counters"] = {"status": "malformed"}
        errors.append(str(exc))
    try:
        limit = _execution_limit(payload, summary)
    except ProfileError as exc:
        errors.append(str(exc))
    else:
        if limit is not None:
            diagnostic["execution_limit"] = limit
    return diagnostic, errors


def _cell(cell: dict[str, Any] | None, *, call_only: bool) -> str:
    if cell is None:
        return "not measured in supplied evidence (unknown)"
    summary = ", ".join(f"{key}={value}" for key, value in sorted(cell["recorded"].items()))
    if cell["partial"]:
        scope = "unbound call rows" if call_only else "non-passed collection"
        summary += f"; {cell['partial']} from {scope}"
    return summary


def _outcome(outcome: dict[str, Any]) -> str:
    behavior = outcome["behavior"]
    comparison = outcome["comparison"]
    if behavior == "returned" and comparison in {"match", "mismatch"}:
        label = f"measured {comparison}"
    else:
        label = {
            "returned": "recorded return",
            "refused": "recorded refusal",
            "rejected": "recorded rejection",
        }[behavior]
    facts = dict(outcome["observed_context"])
    advertised = facts.pop("advertised", None)
    stage = facts.pop("returned_stage", None)
    advertisement = {True: "yes", False: "no", None: "unknown"}[advertised]
    text = (
        f"{label} (count={outcome['count']}); CKR=0x{outcome['ckr']:x}; "
        f"stage={stage or 'unknown'}; oracle comparison={comparison or 'none'}; "
        f"advertised={advertisement}"
    )
    if facts:
        text += "; recorded facts=" + json.dumps(facts, sort_keys=True, ensure_ascii=True)
    return text


def _admission_line(admission: dict[str, Any]) -> str:
    mechanism = admission["mechanism"]
    if admission["reason"] == "mechanism_not_advertised":
        cause = "Not advertised by the selected slot. Inventory check completed."
    else:
        cause = (
            f"Advertised, but the module has no {admission['operation']} entry point. "
            "Inventory check completed."
        )
    operation = admission["operation"]
    return f"{mechanism} ({operation}): {cause} Digest not attempted. Runtime support unknown."


def _admission_summary(view: dict[str, Any]) -> Iterator[str]:
    claims = [a for a in view["attempts"] if a.get("admission")]
    for item in claims:
        claim = item["admission"]
        if "source" in claim:
            node = json.dumps(testcases_tail(item["node"]), ensure_ascii=True)
            mechanism = claim["mechanism"] or "mechanism unknown"
            prerequisite = " " + claim["prerequisite"] if claim["prerequisite"] else ""
            yield (
                f"  {node}  {mechanism} {claim['operation']} ({claim['call_shape']}) "
                f"not attempted  {claim['reason']}{prerequisite} ({claim['source']})"
            )
    attempts = [a for a in claims if "source" not in a["admission"]]
    if not attempts:
        return
    scope = "call row" if view["source"]["phase_binding"] == "call-only" else "case"
    yield "Digest not attempted (recorded before the native skip; not a measurement):"
    for attempt in attempts:
        node = json.dumps(testcases_tail(attempt["node"]), ensure_ascii=True)
        yield f"  {node}: {_admission_line(attempt['admission'])}"
    reasons = Counter(a["admission"]["reason"] for a in attempts)
    results = [
        obs
        for a in view["attempts"]
        for obs in a["observations"]
        if obs["operation"].startswith("C_Digest")
    ]
    matches = sum(
        1 for obs in results if obs["oracle"] is not None and obs["oracle"]["comparison"] == "match"
    )
    mechanisms = {a["admission"]["mechanism"] for a in attempts}
    scopes = {a["segment"] for a in attempts}
    breakdown = ", ".join(f"{k}={v}" for k, v in sorted(reasons.items()))
    # One session scope means one inventory. Across scopes the inventories are not
    # distinguished, so only the distinct mechanism names are counted (reasons stay
    # in the breakdown above).
    found = (
        f"{len(mechanisms)} distinct mechanism inventory finding(s)"
        if len(scopes) == 1
        else f"{len(mechanisms)} distinct mechanism(s) across {len(scopes)} session scopes"
    )
    yield (
        f"  {len(attempts)} explained non-attempt(s) ({breakdown}) by {scope}; "
        f"{len(results)} recorded digest result(s); {matches} match(es); {found}."
    )


def _completion_diagnostics(diagnostic: dict[str, Any]) -> Iterator[str]:
    """A results companion is diagnostic; it cannot bind or promote the raw phases."""
    if diagnostic["reported_summary"].get("incomplete") is True:
        yield "Native results summary reports incomplete (binding unverified)."
    if "execution_limit" in diagnostic:
        limit = diagnostic["execution_limit"]
        kind = _EXECUTION_LIMIT_LABELS[limit["reason"]]
        yield (
            f"Profile {kind} diagnostic (binding unverified): "
            f"{limit['unstarted_units']} execution unit(s) reported unstarted."
        )


def _render_text(
    profiles: dict[str, dict[str, Any] | None],
    matrix: list[dict[str, Any]],
    coverage: dict[str, Any] | None,
    mechanisms: list[dict[str, Any]],
    summary: dict[str, Any],
    comparisons: dict[str, list[int]],
    *,
    compact: bool,
) -> None:
    print("Provider Behavior Profile")
    print("Saved native evidence only. Collection status is not a behavior result.")
    if coverage is None:
        print(
            "Selection coverage, including held, excluded and unscheduled cases: unknown "
            "without a run-bound plan."
        )
    for line in overview(profiles, summary, comparisons, matrix, coverage, compact=compact):
        print(line)
    if compact:
        for label, view in profiles.items():
            if view is not None and (diagnostic := view.get("diagnostic_summary")) is not None:
                for line in _completion_diagnostics(diagnostic):
                    print(f"{label}  {line}")
        for line in membership_lines(mechanisms):
            print(line)
        return
    call_only = {
        label
        for label, view in profiles.items()
        if view is not None and view["source"]["phase_binding"] == "call-only"
    }
    for label, view in profiles.items():
        print(f"\n{label}:")
        if view is None:
            print("Native report unavailable; behavior unknown.")
            continue
        print(*format_profile(view), sep="\n")
        for line in _admission_summary(view):
            print(line)
        count_without = sum(not attempt["observations"] for attempt in view["attempts"])
        if count_without:
            missing = (
                "call row(s) without a receipt"
                if label in call_only
                else "attempt(s) without an observation"
            )
            print(f"{count_without} recorded {missing}; behavior unknown.")
        advertised = view["advertised_mechanisms"]
        if view.get("inventories"):
            for entry in view["inventories"]:
                snap = entry["snapshot"]
                table = snap["functions"]
                print(
                    f"  Inventory line {entry['line']}  slot index {snap['slot_index']}  "
                    f"requested {snap['requested_interface']}  selected {snap['interface']}  "
                    f"USER={snap['user_authenticated']}"
                )
                if snap["module_file"] is not None:
                    print(f"  Module file SHA-256 {snap['module_file']['sha256']}")
                print("  NULL table slots  " + (", ".join(table["null"]) or "none"))
                print("  Available entries  " + (", ".join(table["available"]) or "none"))
                if entry.get("pending") is not None:
                    print(
                        f"  Metadata pending for 0x{entry['pending']['id']:x}, no result recorded"
                    )
        elif advertised is None:
            print("Advertised mechanism inventory: unknown.")
        else:
            print(
                f"Advertised mechanism inventory: {len(advertised)} recorded names "
                "(not operation evidence)."
            )
        diagnostic = view.get("diagnostic_summary")
        if diagnostic is None:
            print("Native C-function counters: unknown (no usable results.json companion).")
        else:
            for line in _completion_diagnostics(diagnostic):
                print(line)
            for line in format_call_counters(diagnostic["call_counters"]):
                print(line)
    for line in mechanism_lines(mechanisms):
        print(line)
    print("\nExact observed parameter tuples (advertisement is not an observation):")
    for row in matrix:
        print(json.dumps(row["scope"], sort_keys=True, ensure_ascii=True))
        for label, cell in row["profiles"].items():
            print(f"  {label}: {_cell(cell, call_only=label in call_only)}")
            if cell is not None:
                for outcome in cell["outcomes"]:
                    print(f"    {_outcome(outcome)}")
    if coverage is not None:
        print(
            "\nPlanned case coverage (hash-bound selection; "
            "not measured does not mean unsupported):"
        )
        for row in coverage["rows"]:
            print(json.dumps(row["node"], ensure_ascii=True))
            for label, cell in row["profiles"].items():
                if cell is None:
                    print(f"  {label}: selection unknown")
                    continue
                state = cell["state"].replace("-", " ")
                evidence = ", ".join(cell["collections"])
                line = f"  {label}: {state}" + (f" (collection: {evidence})" if evidence else "")
                if "not_attempted_reason" in cell:
                    line += f"; not attempted: {cell['not_attempted_reason'].replace('_', ' ')}"
                elif cell.get("attribution") == "ambiguous-native-node":
                    line += "; ambiguous recorded source paths"
                elif cell["state"] == "not-measured" and not evidence:
                    line += "; no retained matching attempt"
                print(line)


def main(args: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog=_PROGRAM,
        description="Build a Provider Behavior Profile without loading a provider.",
        allow_abbrev=False,
    )
    parser.add_argument("--report", metavar="[LABEL=]PATH", action="append", required=True)
    parser.add_argument(
        "--results-json",
        metavar="[LABEL=]PATH",
        action="append",
        default=[],
        help="Show independent native outcome and C-function counter diagnostics",
    )
    parser.add_argument(
        "--selection",
        metavar="[LABEL=]PATH",
        action="append",
        default=[],
        help="Compare planned cases using a report-bound profile-selection.json and sibling roster",
    )
    parser.add_argument(
        "--merged",
        action="store_true",
        help="Treat all supplied reports as merged without verified shard offsets; calls only",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true", help="Emit complete machine-readable output")
    mode.add_argument(
        "--summary",
        action="store_true",
        help="Summarize coverage and show different or conflicting outcomes",
    )
    parsed = parser.parse_args(args)
    try:
        reports = _paths(parsed.report, "--report")
        companions = _paths(parsed.results_json, "--results-json")
        require(companions.keys() <= reports.keys(), "Every results label needs a report.")
        selections = _paths(parsed.selection, "--selection")
        require(selections.keys() <= reports.keys(), "Every selection label needs a report.")
    except ProfileError as exc:
        print(f"{_PROGRAM}: {exc}", file=sys.stderr)
        return 2

    profiles: dict[str, dict[str, Any] | None] = {}
    plans: dict[str, frozenset[str]] = {}
    input_errors: list[dict[str, str]] = []
    digests: set[str] = set()
    for label, report in reports.items():
        companion = None
        companion_failed = False
        if label in companions:
            try:
                companion, diagnostic_errors = _results_summary(companions[label])
            except ProfileError as exc:
                input_errors.append({"label": label, "artifact": "results.json", "error": str(exc)})
                companion_failed = True
            else:
                input_errors.extend(
                    {"label": label, "artifact": "results.json", "error": error}
                    for error in diagnostic_errors
                )
        try:
            profile = profile_report(
                report,
                merged_unbound=(
                    # If the companion cannot say whether it is a merge, fail
                    # closed on joining its phases, not on the raw call facts.
                    parsed.merged
                    or companion_failed
                    or bool(companion and companion["reported_merged"])
                ),
            )
        except ProfileError as exc:
            input_errors.append({"label": label, "artifact": "report.jsonl", "error": str(exc)})
            profiles[label] = None
            continue
        sha = profile["source"]["sha256"]
        if sha in digests:
            print(
                f"{_PROGRAM}: The same exact report bytes were supplied twice.",
                file=sys.stderr,
            )
            return 2
        digests.add(sha)
        if companion is not None:
            profile["diagnostic_summary"] = companion
        profiles[label] = profile
        if label in selections:
            try:
                plans[label] = read_bound_selection(selections[label], profile["source"])
            except ProfileError as exc:
                input_errors.append({"label": label, "artifact": SELECTION_FILE, "error": str(exc)})
    for issue in input_errors:
        print(f"{issue['label']} {issue['artifact']}: {issue['error']}", file=sys.stderr)
    matrix = compare_profiles(profiles)
    coverage = compare_selections(plans, profiles)
    mechanisms = mechanism_matrix(profiles)
    summary = coverage_summary(profiles, mechanisms)
    comparisons = comparison_index(matrix)
    if parsed.json:
        json.dump(
            {
                "schema": "pkcs11-check/native-comparison/1",
                "profiles": profiles,
                "matrix": matrix,
                "mechanism_matrix": mechanisms,
                "coverage": summary,
                "comparison": comparisons,
                "input_errors": input_errors,
                **({"selection_coverage": coverage} if coverage is not None else {}),
            },
            sys.stdout,
            ensure_ascii=True,
            separators=(",", ":"),
        )
        print()
    else:
        _render_text(
            profiles, matrix, coverage, mechanisms, summary, comparisons, compact=parsed.summary
        )
    return 2 if input_errors else 0
