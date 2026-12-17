"""Display exact native case observations without the draft profile/runtime stack."""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core.characterization.codec import (
    HEX,
    ProfileError,
    count,
    decode,
    mapping,
    open_regular,
    read_file,
    require,
)
from pkcs11_check.core.characterization.coverage_facts import (
    FIELDS,
    NAME,
    membership,
    project_mechanism_lists,
)
from pkcs11_check.core.characterization.native_outcomes import (
    RawFacts,
    assess_observation,
    read_observations,
)
from pkcs11_check.core.evidence import LedgerRow
from pkcs11_check.core.evidence.admit import _check_occurrence_preserved
from pkcs11_check.core.evidence.export import read_ledger_chunks
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from pkcs11_check.provenance import RESULTS_CONTRACT_VERSION

MAX_SELECTED_CASES = 12


@dataclass(frozen=True)
class Claim:
    label: str
    native_node_id: str


def _case_digest(node: str) -> str:
    try:
        return hashlib.sha256(node.encode("utf-8")).hexdigest()
    except UnicodeError:
        raise ProfileError("Invalid native case identity.") from None


def _case_passed(rows: list[LedgerRow]) -> bool:
    return (
        [r.phase for r in rows] == ["call", "setup", "teardown"]
        and len({r.shard_id for r in rows}) == 1
        and all(r.attempt == r.attempts_total == 1 and r.outcome == "passed" for r in rows)
    )


def _cleanup_facts(native_results: dict[str, Any], node: str) -> list[dict[str, Any]]:
    """Ordinary native result execution records; never infer or import diagnostic prose."""
    units = native_results.get("units")
    if not isinstance(units, list):
        return []
    found = []
    for unit in units:
        if not isinstance(unit, dict) or not isinstance(unit.get("executions"), list):
            continue
        for observation in unit["executions"]:
            if not isinstance(observation, dict) or observation.get("kind") != "fixture_cleanup":
                continue
            owner = observation.get("parent_nodeid")
            if not isinstance(owner, str) or normalize_nodeid(owner) != node:
                continue
            operation = observation.get("operation")
            if operation not in ("close_session", "logout"):
                continue
            rv = observation.get("rv")
            if type(rv) is not int or not 0 <= rv < 2**64:
                rv = None
            label = observation.get("outcome")
            owned = (
                observation.get("phase") == "teardown"
                and observation.get("orphaned", False) is False
            )
            found.append(
                {
                    "operation": operation,
                    "rv": rv,
                    "reported_outcome": label
                    if label in ("ok", "error", "crashed", "timeout")
                    else None,
                    "phase_ownership_confirmed_by_record": owned,
                }
            )
    return found


def assess(
    results: Path | None,
    ledger: Path | None,
    claims: Sequence[Claim],
    *,
    selected_run: bool = False,
    mechanism_questions: Sequence[str] = (),
    raw_report: Path | None = None,
) -> dict[str, Any]:
    """The native exporter/reader remains the source of occurrence semantics."""
    require(0 < len(claims) <= MAX_SELECTED_CASES, "Provide one to twelve characterization cases.")
    nodes = [normalize_nodeid(c.native_node_id) for c in claims]
    require(len(set(nodes)) == len(nodes) and all(0 < len(n) <= 8192 for n in nodes))
    require(results is not None or ledger is not None, "No native artifacts were retained.")
    report_identity: str | None = None
    original: dict[str, Any] = {}
    src: dict[str, Any] = {}
    if results is not None:
        raw = read_file(results, 64 * 1024**2)
        report_identity = hashlib.sha256(raw).hexdigest()
        src = decode(raw)
        require(src.get("tool") == "pkcs11-check" and src.get("kind") == "test-run")
        v = src.get("contract_version", 1)
        require(str(v) == str(RESULTS_CONTRACT_VERSION) and type(v) in (str, int))
        summary = src.get("summary")
        require(isinstance(summary, dict), "Missing native result summary.")
        assert isinstance(summary, dict)
        original = summary
    counters = {
        k: original[k]
        for k in (*RESULT_OUTCOME_KEYS, "total", "child_crash", "child_timeout")
        if k in original and count(original[k])
    }
    if type(original.get("incomplete")) is bool:
        counters["incomplete"] = original["incomplete"]
    selected: dict[str, list[LedgerRow]] = {n: [] for n in nodes}
    holds: list[str] = []
    ledger_view = None
    capture: dict[str, RawFacts] = {}
    finalized = False
    if ledger is not None:
        ledger_hash = hashlib.sha256()
        size = 0
        try:
            with open_regular(ledger) as file:

                def bounded_lines() -> Iterator[bytes]:
                    nonlocal size
                    while raw_line := file.readline(1024**2 + 1):
                        size += len(raw_line)
                        require(
                            len(raw_line) <= 1024**2 and size <= 16 * 1024**2,
                            "Ledger exceeds the selected-case review limit.",
                        )
                        ledger_hash.update(raw_line)
                        yield raw_line

                header, native_rows = read_ledger_chunks(bounded_lines(), ledger)
        except ProfileError:
            raise
        except (OSError, ValueError, RecursionError):
            raise ProfileError("Cannot load the native evidence ledger.") from None
        observed = Counter(row.outcome.value for row in native_rows)
        if header.counters.get("incomplete") != 0:
            holds.append("incomplete")
        if header.malformed_lines:
            holds.append("malformed records")
        if any(header.counters.get(k) != observed[k] for k in (*RESULT_OUTCOME_KEYS, "missing")):
            holds.append("counter mismatch")
        if _check_occurrence_preserved([r.to_record() for r in native_rows]):
            holds.append("inconsistent attempt group")
        outside = set()
        finalization: Counter[str] = Counter()
        for r in native_rows:
            if r.node_id in selected:
                selected[r.node_id].append(r)
            elif r.node_id == "C_Finalize::teardown" and r.phase == "teardown":
                finalization[r.outcome.value] += 1
            elif selected_run:
                outside.add(_case_digest(r.node_id))
        if outside:
            holds.append("unselected ledger observations")
        if selected_run and any(k != "passed" for k in finalization):
            holds.append("native finalization failure")
        if selected_run and raw_report is not None:
            try:
                capture, finalized = read_observations(
                    raw_report, header.raw_stream_sha256, header.raw_stream_bytes, set(nodes)
                )
            except ProfileError:
                holds.append("unverified native raw observations")
        ledger_view = {
            "sha256": ledger_hash.hexdigest(),
            "reported_raw_sha256": header.raw_stream_sha256
            if HEX.fullmatch(header.raw_stream_sha256)
            else None,
            "finalization_outcomes": dict(finalization),
            "observed": dict(observed),
            "holds": holds,
            "scope": "expected_exact_selected_cases" if selected_run else "historical_input",
            "unselected_case_count": len(outside),
            "unselected_case_examples": sorted(outside)[:8],
        }
    output = []
    for claim, node in zip(claims, nodes, strict=True):
        hits = selected[node]
        cleanup = _cleanup_facts(src, node)
        cleanup_alert = any(
            r["phase_ownership_confirmed_by_record"]
            and (
                r["reported_outcome"] in ("error", "crashed", "timeout")
                or (r["rv"] is not None and r["rv"] != 0)
            )
            for r in cleanup
        )
        state = (
            "case_evidence_not_supplied"
            if ledger is None
            else (
                "no_case_record_in_supplied_ledger"
                if not hits
                else (
                    "held_case_evidence"
                    if holds or (selected_run and cleanup_alert)
                    else (
                        "recorded_clean_triplet"
                        if _case_passed(hits)
                        else "recorded_other_outcomes"
                    )
                )
            )
        )
        measurement: dict[str, Any] = {}
        if selected_run:
            axes = assess_observation(
                node,
                hits,
                capture.get(node),
                held=bool(holds) or cleanup_alert,
                finalized=finalized,
            )
            measurement = {
                "collection_status": axes.collection,
                "feature_outcome": axes.feature,
                "reported_ckr": axes.ckr,
                "collection_detail": axes.detail,
            }
        output.append(
            {
                **measurement,
                "label": claim.label,
                "case_sha256": _case_digest(node),
                "state": state,
                "reported_teardown_diagnostics": cleanup,
                "reported_cleanup_alert": cleanup_alert,
                "occurrences": [
                    {
                        "phase": r.phase,
                        "attempt": r.attempt,
                        "attempts_total": r.attempts_total,
                        "outcome": r.outcome.value,
                    }
                    for r in hits
                ],
            }
        )
    list_fact: dict[str, Any] = {}
    if mechanism_questions:
        require(
            len(mechanism_questions) <= MAX_SELECTED_CASES
            and all(NAME.fullmatch(s) for s in mechanism_questions)
        )
        try:
            signals, omitted = project_mechanism_lists(mapping(src.get("coverage", {})))
        except ProfileError:
            list_fact["invalid"] = True
            signals, omitted = {}, {}
        list_fact["omitted"] = {f: n for f, n in omitted.items() if n}
        list_fact["memberships"] = {
            s: {f: membership(signals, omitted, s, f) for f in FIELDS} for s in mechanism_questions
        }
    return {
        "native_mechanism_lists": list_fact,
        "results": {
            "sha256": report_identity,
            "summary": counters,
            "invalid_known_fields": sorted(
                k
                for k in (
                    *RESULT_OUTCOME_KEYS,
                    "total",
                    "child_crash",
                    "child_timeout",
                    "incomplete",
                )
                if k in original and k not in counters
            ),
        },
        "ledger": ledger_view,
        "rows": output,
        "meaning": "Native case labels only; not provider support or shared source identity.",
    }


_PHASES = ("setup", "call", "teardown", "collect", "harness")
_STATES = {
    "case_evidence_not_supplied": "No case evidence supplied",
    "no_case_record_in_supplied_ledger": "No matching case recorded",
    "held_case_evidence": "Recorded evidence held",
    "recorded_clean_triplet": "Passed phase labels recorded",
    "recorded_other_outcomes": "Not demonstrated by this record",
}


def format_table(assessment: dict[str, Any]) -> list[str]:
    """Plain output; the JSON view preserves every attempt and exact source digest."""
    native = assessment["results"]
    counts = native["summary"]
    keys = (
        "passed",
        "failed",
        "skipped",
        "xfailed",
        "xpassed",
        "error",
        "crashed",
        "timeout",
        "crash_limited",
        "total",
    )
    core_counts = {"passed", "failed", "skipped", "total"}
    cells = [
        f"{name}={counts[name]}"
        for name in keys
        if name in counts and (name in core_counts or counts[name])
    ]
    lines = ["Native run summary: " + (", ".join(cells) if cells else "no reported counts")]
    nested = [
        f"{name}={counts[name]}" for name in ("child_crash", "child_timeout") if name in counts
    ]
    if nested:
        lines.append("Nested diagnostics: " + ", ".join(nested))
    important = [name for name in ("passed", "failed", "skipped") if name not in counts]
    if important:
        lines.append("Not reported: " + ", ".join(important))
    done = counts.get("incomplete")
    completeness = "not reported" if done is None else "yes" if done else "no"
    lines.append("Incomplete (reported by results): " + completeness)
    bad = native.get("invalid_known_fields", [])
    if bad:
        lines.append("Invalid reported result fields: " + ", ".join(bad))
    ledger = assessment["ledger"]
    if ledger is not None and ledger["holds"]:
        lines.append("Ledger held: " + ", ".join(ledger["holds"]))
    facts = assessment.get("native_mechanism_lists", {})
    if facts.get("invalid"):
        lines.append("Malformed native mechanism lists: membership unknown.")
    for symbol, values in facts.get("memberships", {}).items():
        memberships = (
            f"{f}={values[f]}"
            for f in ("advertised", "attempted", "invoked", "accepted", "rejected_cleanly")
        )
        lines.append(f"{symbol} (run-level lists only): " + "; ".join(memberships))
    if facts.get("omitted"):
        lines.append("Nonstandard mechanism labels were omitted from the native-list view.")
    lines.append("")
    for row in assessment["rows"]:
        lines.append(f"{row['label']}: {_STATES[row['state']]}")
        if "collection_status" in row:
            detail = f" ({row['reported_ckr']})" if row["reported_ckr"] else ""
            lines.append(
                f"  Collection: {row['collection_status']}; feature: {row['feature_outcome']}"
                + detail
            )
            if row["collection_detail"]:
                lines.append(f"  {row['collection_detail']}")
        if row.get("reported_cleanup_alert"):
            lines.append("  Native results separately report a cleanup problem.")
        if ledger is None:
            continue
        labels = []
        for phase in _PHASES:
            matching = [o for o in row["occurrences"] if o["phase"] == phase]
            if not matching and phase in ("collect", "harness"):
                continue
            if not matching:
                labels.append(phase + " not recorded")
                continue
            if len(matching) == 1 and matching[0]["attempt"] == matching[0]["attempts_total"] == 1:
                labels.append(phase + " " + matching[0]["outcome"])
                continue
            layout = ", ".join(
                f"{item['outcome']} ({item['attempt']}/{item['attempts_total']})"
                for item in matching[:4]
            )
            if len(matching) > 4:
                layout += f", +{len(matching) - 4} more"
            labels.append(f"{phase}: {layout}")
        lines.append("  " + "; ".join(labels))
    return [*lines, "", "Labels describe recorded phases; they do not prove provider support."]
