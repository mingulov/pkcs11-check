"""Pure analysis helpers for quality audit artifacts."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, MutableMapping
from typing import Any, Literal, cast

from pkcs11_check import refused_cleanups
from pkcs11_check.core.counted_tests import CLAIM_STATE
from pkcs11_check.core.hollow_coverage import assess_hollow_coverage
from pkcs11_check.core.nodeids import named_by
from pkcs11_check.core.report_log import (
    F11_CONTRACT_VERSION,
    F11_COUNT_SEMANTICS,
    ClassificationOccurrence,
    QualityReportEvidence,
    first_claimed_op,
    map_report_outcome,
)
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS, coverage_gap, unit_has_no_test

# A claimed operation (e.g. "C_Decrypt") is productively satisfied by any function in its
# family, so a multipart test that runs C_DecryptUpdate still counts. Ops not listed map to
# themselves.
_OP_FAMILY_MAP: dict[str, frozenset[str]] = {
    "C_Encrypt": frozenset({"C_Encrypt", "C_EncryptUpdate", "C_EncryptFinal"}),
    "C_Decrypt": frozenset({"C_Decrypt", "C_DecryptUpdate", "C_DecryptFinal"}),
    "C_Sign": frozenset({"C_Sign", "C_SignUpdate", "C_SignFinal"}),
    "C_Verify": frozenset({"C_Verify", "C_VerifyUpdate", "C_VerifyFinal"}),
    "C_Digest": frozenset({"C_Digest", "C_DigestUpdate", "C_DigestFinal"}),
}


def _collect_claim_results(records: list[Mapping[str, Any]]) -> dict[str, Any]:
    """What the call counters say about each passed test that claims a successful operation.

    Beside the totals of `_collect_hollow_coverage`, which cannot show a single empty test. A
    record without a state, for example of an older log, is unknown and never a warning.
    """
    states: Counter[str] = Counter({"result": 0, "result_or_length": 0, "unknown": 0})
    without: list[dict[str, str]] = []
    for record in records:
        if record.get("$report_type", "TestReport") != "TestReport":
            continue
        if record.get("when") != "call" or record.get("outcome") != "passed":
            continue
        operation = first_claimed_op(record)
        if operation is None:
            continue
        state = record.get(CLAIM_STATE)
        if state == "no_result":
            without.append({"nodeid": str(record["nodeid"]), "operation": operation})
        else:
            states[state if isinstance(state, str) and state in states else "unknown"] += 1
    return {**states, "without_result": without}


def _collect_hollow_coverage(
    records: list[Mapping[str, Any]], coverage_map: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """Flag operations whose passing tests did not productively invoke them.

    claimed_passes = count of PASSED test records grouped by their declared operation
    (pkcs11_claimed_op user_property); productive_ok = per-function CKR_OK counts from
    coverage. A large claimed population with a near-zero productive ratio is a hollow
    green (the kmsp11 pattern). Empty when claims are absent, and empty when the
    productivity domain itself was never measured -- absent telemetry is not a zero.
    Measured-ness is per session (F7): productive_ok is compared only against claims
    that were themselves measured (the extractor's per-operation
    ``ok_counts_measured_claims`` accounting). Unmeasured claims never count toward
    a finding and never dilute one earned by measured claims alone. Without that
    accounting (older artifacts), the per-operation measured-names domain (S70)
    gates instead; with neither, absent-field legacy artifacts keep the
    all-measured reading. Present-but-malformed fields fail closed to silence.
    The session accounting is authoritative when present and well-formed: it
    supersedes the aggregate ``ok_counts_measured`` flag, so one malformed or
    legacy shard cannot suppress a finding earned by measured claims alone.
    """
    claimed_passes: Counter[str] = Counter()
    for rec in records:
        if str(rec.get("$report_type", "TestReport")) != "TestReport":
            continue
        if str(rec.get("when", "")) != "call" or str(rec.get("outcome", "")) != "passed":
            continue
        claim = first_claimed_op(rec)
        if claim is not None:
            claimed_passes[claim] += 1
    func_cov = coverage_map.get("function_coverage", {})
    if not isinstance(func_cov, Mapping) or "ok_counts" not in func_cov:
        # No productivity domain measured: absent telemetry is not a zero.
        return []
    ok_raw = func_cov.get("ok_counts")
    if not isinstance(ok_raw, Mapping):
        # Present-but-malformed productivity map (JSON null, a list, ...): the
        # aggregate asserts nothing measurable, so stay silent (fail closed).
        return []
    if "ok_counts_measured" in func_cov and not isinstance(func_cov["ok_counts_measured"], bool):
        # Present-but-malformed aggregate flag (JSON null, 0/1, a string...):
        # fail closed like any other present-malformed field. Only a truly
        # ABSENT flag (with absent names/claims keys) keeps the legacy
        # all-measured reading below.
        return []
    if func_cov.get("ok_counts_measured") is False and "ok_counts_measured_claims" not in func_cov:
        # The merge marked this aggregate unmeasured (legacy shards), and no
        # session accounting supersedes it (older artifacts, see below).
        return []
    measured: set[str] | None
    if "ok_counts_measured_names" in func_cov:
        # Per-operation measured domain (S70): an operation whose own coverage
        # domain was never measured (e.g. its session died before emitting
        # while another session's row kept the aggregate flag True) stays
        # silent like the missing-domain control. Absent entirely (older
        # artifacts, single-session coverage) keeps the legacy all-measured
        # reading; present-but-malformed (None, non-list, mixed) fails closed
        # to silence. Key presence -- not None-ness -- marks legacy.
        measured_raw = func_cov["ok_counts_measured_names"]
        if not isinstance(measured_raw, list) or not all(isinstance(n, str) for n in measured_raw):
            return []
        measured = set(measured_raw)
    else:
        measured = None
    oracle_claims: dict[str, int]
    if "ok_counts_measured_claims" in func_cov:
        # Session-associated accounting (F7): the extractor counted, per
        # operation, only claims from sessions that measured them. It is
        # authoritative when present; malformed values fail closed to silence.
        claims_raw = func_cov["ok_counts_measured_claims"]
        if (
            not isinstance(claims_raw, Mapping)
            or not all(isinstance(k, str) for k in claims_raw)
            or not all(
                isinstance(v, int) and not isinstance(v, bool) and v >= 0
                for v in claims_raw.values()
            )
        ):
            return []
        oracle_claims = dict(claims_raw)
    elif measured is not None:
        oracle_claims = {
            op: count
            for op, count in claimed_passes.items()
            if _OP_FAMILY_MAP.get(op, frozenset({op})) & measured
        }
    else:
        oracle_claims = dict(claimed_passes)
    productive_ok: dict[str, int] = {}
    for key, value in ok_raw.items():
        if (
            not isinstance(key, str)
            or not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
        ):
            return []
        productive_ok[key] = value
    findings = assess_hollow_coverage(oracle_claims, productive_ok, family_map=_OP_FAMILY_MAP)
    return [
        {
            "operation": f.operation,
            "claimed_passes": f.claimed_passes,
            "productive_ok": f.productive_ok,
            "ratio": round(f.ratio, 6),
        }
        for f in findings
    ]


type SchemaVersion = str
type SkipReasonCategory = Literal[
    "missing_capability",
    "framework_constraint",
    "test_data_missing",
    "not_implemented",
    "unknown",
]

SCHEMA_VERSION: SchemaVersion = "1"

# Label for the declared raw source(s) backing `classification_observability` -- always the
# raw pytest-reportlog JSONL stream (single-run or merged), never a filesystem path (paths are
# a caller/deployment detail, not part of this artifact's stable contract).
_OBSERVABILITY_SOURCE_ARTIFACT = "report.jsonl"

_PASSING_OUTCOMES = {"passed", "xpassed"}
_KNOWN_OUTCOMES = set(RESULT_OUTCOME_KEYS)
_SELECTED_REASON_CATEGORY = {
    "missing_flags": "missing_capability",
    "missing_capability": "missing_capability",
    "missing_mechanism": "missing_capability",
    "missing_registry_config": "framework_constraint",
    "no_registry_config": "framework_constraint",
    "unsupported_multi_part": "framework_constraint",
    "unsupported_input_constraint": "framework_constraint",
    "missing_test_data": "test_data_missing",
    "not_implemented": "not_implemented",
}
_MECHANISM_STATE_ORDER = (
    "advertised",
    "selected",
    "selection_rejected",
    "attempted",
    "invoked",
    "accepted",
    "rejected_cleanly",
    "skipped_by_capability",
    "crashed",
    "timeout",
    "not_invoked",
)
_MECHANISM_COMPARISON_STATES = (
    "advertised",
    "accepted",
    "attempted",
    "rejected_cleanly",
    "skipped_by_capability",
    "crashed",
    "timeout",
    "selected",
    "selection_rejected",
    "invoked",
)
_MECHANISM_STATE_FIELDS = {
    "advertised": "advertised_names",
    "selected": "selected_names",
    "selection_rejected": "selection_rejected_names",
    "attempted": "attempted_names",
    "invoked": "invoked_names",
    "accepted": "accepted_names",
    "rejected_cleanly": "rejected_cleanly_names",
    "skipped_by_capability": "skipped_by_capability_names",
    "crashed": "crashed_names",
    "timeout": "timeout_names",
    "not_invoked": "not_invoked_names",
}


def classify_skip_reason(reason: str | None) -> SkipReasonCategory:
    """Classify a free-text skip reason into a conservative category."""
    text = _normalize_reason_text(reason)
    if not text:
        return "unknown"
    lower = text.lower()

    # The unmapped-name gate reason mentions "--p11-vendor-mechanism",
    # whose "mechanism " substring would otherwise misclassify this
    # framework-side unknown as missing module capability. Recognize
    # the exact gate phrasing first; genuine absence stays below.
    if "no code point known to pkcs11-check" in lower:
        return "framework_constraint"

    if any(
        needle in lower
        for needle in (
            "not implemented",
            "not yet operational",
            "unimplemented",
            "not yet covered",
            "not yet implemented",
            "future spec",
            "todo",
        )
    ):
        return "not_implemented"

    if any(
        needle in lower
        for needle in (
            "no --p11-module specified",
            "destructive test",
            "concurrent same-session test",
            "no mechanism catalog",
            "no registry config",
            "p11-kit not installed",
            "pkcs11-provider not installed",
            "no pin configured",
            "another user already logged in",
            "no token-present slots",
            "outside the selected function table",
            "not applicable: selected interface is not v2.40",
            "cts variant detection failed",
            "detection reporter is retained by the selected cts item",
            "skipping cs",
            # What a test needs or knows, not what the module has.
            "mechanism params are not required",
            "registered mechanism -- tested elsewhere",
            "needs a mechanism parameter, so",
            "follows from the mechanism parameter",
            "mechanism requires c_digestxof",
            "not in test map",
            "no ec params for curve",
            "no ec params mapping",
            "no hash mechanism mapping",
            "no generator of secret keys in the registry",
            "requires external domain parameters",
            "complex params, skipped here",
            "not covered",
            "covered in test_",
            ", see test_",
            "has a case here",
            "have their own tests",
            "no key_type in registry config",
            "cannot create test params generically",
            "rsa_aes hybrid wrap needs",
            "signing smoke operations executed",
            # What the computer does not have, or the user did not give.
            "this computer has no memory for the test",
            "no user pin is configured",
            "no so pin configured",
        )
    ):
        return "framework_constraint"

    if any(
        needle in lower
        for needle in (
            "not cloned",
            "missing test data",
            "missing vector",
            "vector file",
            "test vectors",
            "no kat vectors",
            "kat answers in",
            "no eligible positive vector rows",
            "no cko_",
            "no ckh_",
            "no cko_profile objects present",
            "no cko_domain_parameters objects present",
            "no cko_hw_feature objects present",
            "no ckh_clock hardware feature objects present",
            "no ckh_monotonic_counter objects present",
            "no such file or directory",
            "file not found",
        )
    ):
        return "test_data_missing"

    if lower.startswith(("cannot import", "cannot decode")):
        if any(
            needle in lower
            for needle in (
                "not supported",
                "not available",
                "does not support",
                "mechanism not available",
                "requires pkcs#11 v3",
                "module has v",
            )
        ):
            return "missing_capability"
        return "unknown"

    if any(
        needle in lower
        for needle in (
            "not supported",
            "unsupported",
            "not available",
            "does not support",
            "mechanism ",
            "requires pkcs#11 v3",
            "module has v",
            "cannot generate",
            "mechanism not available",
            "curve ",
            "key pair generation not supported",
            "not advertise",
            "is advertised",
            "in advertised list",
            "no vendor mechanisms",
            "none of the mechanisms",
            "does not implement",
            "not in function list",
            "not present in module",
            "did not negotiate v",
            "v2.40 module",
            "write-protected",
            "allows no further session",
            "refused by c_",
        )
    ) or re.search(
        r"\bthe (?:token|module) (?:lists no|does not \w+|makes no|announces no)\b", lower
    ):
        return "missing_capability"
    # An answer of the module, and not one that tells nothing about the reason.
    if re.search(r"\bc_\w+.*\b(?:refused|ckr_\w*(?:not_supported|_invalid|prohibited))\b", lower):
        return "missing_capability"

    return "unknown"


def _serialize_classification_occurrence(occurrence: ClassificationOccurrence) -> dict[str, Any]:
    """Serialize one bounded sample occurrence verbatim (see `UnclassifiedEvidence.samples`)."""
    return {
        "source_index": occurrence.source_index,
        "nodeid": occurrence.nodeid,
        "canonical_nodeid": occurrence.canonical_nodeid,
        "phase": occurrence.phase,
        "target": occurrence.target,
        "attempt": occurrence.attempt,
        "property_index": occurrence.property_index,
        "occurrence_index": occurrence.occurrence_index,
        "reason": occurrence.reason,
        "classification": dict(occurrence.classification),
    }


def _build_classification_observability(
    evidence: QualityReportEvidence | None,
) -> dict[str, Any]:
    """Build the separately-versioned `classification_observability` block.

    See `.superpowers/sdd/2026-09-08-v020-reporting-integrity-fixes/f11-shared-contract.md` for
    the binding status vocabulary/counting semantics this mirrors -- this function only
    serializes a :class:`QualityReportEvidence` (already computed from the raw, unrepaired
    report-log stream by the caller) into the quality-audit artifact shape. It never counts or
    re-derives anything itself: no evidence in means an honest ``"unavailable"`` block out
    (never a fabricated zero), and every count from a ``"partial"`` evidence object is passed
    through as the LOWER BOUND it is -- rendering is the report layer's job.
    """
    if evidence is None:
        return {
            "contract_version": F11_CONTRACT_VERSION,
            "source_artifact": _OBSERVABILITY_SOURCE_ARTIFACT,
            "status": "unavailable",
            "status_reasons": ["no raw source declared"],
            "expected_sources": 0,
            "readable_sources": 0,
            "missing_sources": 0,
            "malformed_records": 0,
            "malformed_markers": 0,
            "malformed_properties": 0,
            "malformed_entries": 0,
            "count_semantics": F11_COUNT_SEMANTICS,
            "unclassified": None,
        }

    unclassified = evidence.unclassified
    unclassified_block: dict[str, Any] | None = None
    if unclassified is not None:
        unclassified_block = {
            "occurrences": unclassified.occurrences,
            "lower_bound": unclassified.lower_bound,
            "unique_testcases": unclassified.unique_testcases,
            "exact_duplicate_occurrences": unclassified.exact_duplicate_occurrences,
            "phase_counts": dict(unclassified.phase_counts),
            "target_counts": dict(unclassified.target_counts),
            "attempt_counts": {str(k): v for k, v in unclassified.attempt_counts.items()},
            "unattributed_occurrences": unclassified.unattributed_occurrences,
            "per_file_counts": dict(unclassified.per_file_counts),
            "samples": [
                _serialize_classification_occurrence(sample) for sample in unclassified.samples
            ],
        }

    return {
        "contract_version": evidence.contract_version,
        "source_artifact": _OBSERVABILITY_SOURCE_ARTIFACT,
        "status": evidence.status,
        "status_reasons": list(evidence.status_reasons),
        "expected_sources": evidence.expected_sources,
        "readable_sources": evidence.readable_sources,
        "missing_sources": evidence.missing_sources,
        "malformed_records": evidence.malformed_records,
        "malformed_markers": evidence.malformed_markers,
        "malformed_properties": evidence.malformed_properties,
        "malformed_entries": evidence.malformed_entries,
        "count_semantics": evidence.count_semantics,
        "unclassified": unclassified_block,
    }


def build_quality_audit(
    *,
    results: Mapping[str, Any] | None = None,
    coverage: Mapping[str, Any] | None = None,
    report_log_records: Iterable[Mapping[str, Any]] | None = None,
    quality_report_evidence: QualityReportEvidence | None = None,
    owner_aliases: Any | None = None,
) -> dict[str, Any]:
    """Build a conservative quality audit from partial artifact data.

    ``quality_report_evidence`` is the raw classification-observability evidence (from
    ``core._report_records.extract_quality_report_evidence_from_jsonl``, computed by the caller
    over the declared authoritative raw report-log source(s) -- see
    ``classification_observability`` in the return value). It is entirely separate from
    ``report_log_records`` (the existing repaired/projected stream this function already reads
    for summary/skip/mechanism findings): the two must never be conflated. ``None`` (the
    default) renders an honest ``"unavailable"`` observability block, never a fabricated zero.
    """
    results_map = _mapping_or_empty(results)
    coverage_map = _mapping_or_empty(coverage)
    report_records = list(report_log_records or ())

    summary_counts = _build_summary_counts(results_map)
    seen_record_keys: set[tuple[str, str, str, str, str]] = set()
    seen_skip_keys: set[tuple[str, str, str, str, str]] = set()

    (
        explicit_outcomes,
        explicit_skip_buckets,
        explicit_skip_reasons,
        warnings,
        _explicit_test_events,
    ) = _collect_results_details(
        results_map,
        seen_record_keys=seen_record_keys,
        seen_skip_keys=seen_skip_keys,
        owner_aliases=owner_aliases,
    )
    (
        report_outcomes,
        report_skip_buckets,
        report_skip_reasons,
        _report_test_events,
        report_warnings,
    ) = _collect_report_log_details(
        report_records,
        explicit_outcomes,
        seen_record_keys=seen_record_keys,
        seen_skip_keys=seen_skip_keys,
        owner_aliases=owner_aliases,
    )
    warnings.extend(report_warnings)
    _merge_outcomes(explicit_outcomes, report_outcomes)
    _merge_report_skip_buckets(explicit_skip_buckets, report_skip_buckets)
    explicit_skip_reasons.update(report_skip_reasons)

    aggregated_skip_buckets, aggregated_warnings = _collect_results_skip_reasons(
        results_map,
        blocked_reasons=explicit_skip_reasons,
    )
    warnings.extend(aggregated_warnings)
    _merge_aggregate_skip_buckets(explicit_skip_buckets, aggregated_skip_buckets)

    selection_findings, selection_warning, selected_mechanisms = _collect_selection_findings(
        report_records, coverage_map
    )
    if selection_warning:
        warnings.append(selection_warning)

    mechanism_findings, mechanism_warning = _collect_mechanism_findings(
        coverage_map,
        selected_mechanisms,
    )
    if gap := coverage_gap(coverage_map):
        warnings.append(
            f"INCOMPLETE MECHANISM COVERAGE: {gap}; a mechanism or function without a recorded "
            "call can have been called"
        )
    if mechanism_warning:
        warnings.append(mechanism_warning)

    if not coverage_map:
        warnings.append("coverage.json not provided")
    if not report_records or not selection_findings:
        warnings.append("selection telemetry not provided")

    summary = {
        **summary_counts,
        "total": sum(summary_counts.values()),
        "units": _count_units(results_map),
        "test_records": len(explicit_outcomes),
        "selection_scenarios": len(selection_findings),
        "mechanisms_available": len(_mechanism_available_names(coverage_map)),
        "mechanisms_invoked": len(_mechanism_invoked_names(coverage_map)),
    }

    file_skipped = _collect_file_skipped_units(results_map)

    hollow_coverage = _collect_hollow_coverage(report_records, coverage_map)
    if hollow_coverage:
        ops = ", ".join(
            f"{h['operation']} ({h['productive_ok']}/{h['claimed_passes']} productive)"
            for h in hollow_coverage
        )
        warnings.append(f"HOLLOW COVERAGE: passing tests did not productively exercise {ops}")

    claim_results = _collect_claim_results(report_records)
    if without := claim_results["without_result"]:
        names = ", ".join(f"{each['nodeid']} ({each['operation']})" for each in without[:3])
        more = f" and {len(without) - 3} more" if len(without) > 3 else ""
        warnings.append(
            f"CLAIM WITHOUT A RESULT: passed, but no call that could give the claimed result "
            f"succeeded: {names}{more}"
        )

    refused = [
        {"nodeid": str(record.get("nodeid")), "when": record.get("when"), **entry}
        for record in report_records
        for entry in refused_cleanups.refused_in(record.get("user_properties"))
    ]
    warnings.extend(f"REFUSED CLEAN-UP: {text}" for text in refused_cleanups.warnings_for(refused))

    return {
        "schema_version": SCHEMA_VERSION,
        "summary": summary,
        "file_skipped_units": file_skipped,
        "never_passed_nodeids": _sorted_never_passed_nodeids(explicit_outcomes),
        "framework_skip_candidates": _serialize_skip_buckets(explicit_skip_buckets),
        "selection_findings": selection_findings,
        "mechanism_findings": mechanism_findings,
        "hollow_coverage": hollow_coverage,
        "claim_results": claim_results,
        "refused_cleanups": refused,
        "data_quality_warnings": _dedupe_preserve_order(warnings),
        "classification_observability": _build_classification_observability(
            quality_report_evidence
        ),
    }


def compare_mechanism_coverage_states(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare provider-local mechanism coverage states between two artifacts.

    Only states present in the baseline are compared. This keeps older
    artifacts usable while still detecting when a newer run silently stops
    reaching a mechanism state that the baseline reached. ValueError if a state is there
    but is no list of names: it would count as an empty one.
    """
    baseline_mechanisms = _mechanism_coverage_mapping(baseline)
    candidate_mechanisms = _mechanism_coverage_mapping(candidate)

    lost_by_state: dict[str, list[str]] = {}
    states_compared: list[str] = []
    for state in _MECHANISM_COMPARISON_STATES:
        field = _MECHANISM_STATE_FIELDS[state]
        if field not in baseline_mechanisms:
            continue
        states_compared.append(state)
        baseline_names = set(_string_list(baseline_mechanisms.get(field)))
        candidate_names = set(_string_list(candidate_mechanisms.get(field)))
        lost = sorted(baseline_names - candidate_names)
        if lost:
            lost_by_state[state] = lost

    gaps = {
        side: gap
        for side, coverage in (("baseline", baseline), ("candidate", candidate))
        if (gap := coverage_gap(coverage))
    }
    return {
        "has_loss": bool(lost_by_state),
        "states_compared": states_compared,
        "lost_by_state": lost_by_state,
        **({"incomplete": gaps} if gaps else {}),
    }


def _mechanism_coverage_mapping(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    mechanism_coverage = payload.get("mechanism_coverage")
    if mechanism_coverage is None:
        mechanism_coverage = payload
    if not isinstance(mechanism_coverage, Mapping):
        raise ValueError("'mechanism_coverage' is not an object")
    for state in _MECHANISM_COMPARISON_STATES:
        names = mechanism_coverage.get(field := _MECHANISM_STATE_FIELDS[state], [])
        if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
            raise ValueError(f"{field!r} is not a list of names")
    return mechanism_coverage


def _collect_file_skipped_units(results: Mapping[str, Any]) -> list[dict[str, str]]:
    """Collect units that were file-skipped via REQUIRED_MECHANISMS."""
    units = results.get("units")
    if not isinstance(units, list):
        return []
    skipped: list[dict[str, str]] = []
    for unit in units:
        if not isinstance(unit, Mapping):
            continue
        if not unit.get("file_skip"):
            continue
        if unit.get("harness_error") is True:
            # A refused static skip (unprovable count) is an error, not
            # a skip: it surfaces via the error channels, never here.
            continue
        entry: dict[str, str] = {"target": str(unit.get("target", ""))}
        sr = unit.get("skip_reasons")
        if isinstance(sr, Mapping):
            reasons = list(sr.keys())
            if reasons:
                entry["reason"] = str(reasons[0])
        skipped.append(entry)
    return skipped


def _mapping_or_empty(value: Mapping[str, Any] | None) -> Mapping[str, Any]:
    # Non-Mapping runtime values (e.g. coverage=[]) read as empty, never crash.
    return value if isinstance(value, Mapping) else {}


def _normalize_reason_text(
    reason: str | None, *, strip_pytest_prefix: bool = True, legacy_tuple_cleanup: bool = True
) -> str:
    if reason is None:
        return ""
    text = str(reason).strip()
    if not text:
        return ""
    if strip_pytest_prefix and text.startswith("Skipped:"):
        text = text[len("Skipped:") :].strip()
    if legacy_tuple_cleanup and "Skipped:" in text and text.startswith(("(", "[")):
        # Legacy salvage for stringified longrepr tuples only. Typed skip
        # messages and writer-normalized aggregate keys bypass this: their
        # own brackets, inner "Skipped:" text, and closing punctuation are
        # literal message content, never tuple wrapping (tier-2 R1 F8).
        text = text.rsplit("Skipped:", 1)[-1].strip().rstrip("')\"]")
    return text


def _build_summary_counts(results: Mapping[str, Any]) -> dict[str, int]:
    summary = results.get("summary")
    counts = {name: 0 for name in _KNOWN_OUTCOMES}

    if isinstance(summary, Mapping):
        for name in counts:
            counts[name] = _coerce_int(summary.get(name), default=0)
        return counts

    units = results.get("units")
    if not isinstance(units, list):
        return counts

    for unit in units:
        if not isinstance(unit, Mapping):
            continue
        unit_counts = unit.get("counts")
        if not isinstance(unit_counts, Mapping):
            continue
        for name in counts:
            counts[name] += _coerce_int(unit_counts.get(name), default=0)
    return counts


def _collect_results_details(
    results: Mapping[str, Any],
    *,
    seen_record_keys: set[tuple[str, str, str, str, str]] | None = None,
    seen_skip_keys: set[tuple[str, str, str, str, str]] | None = None,
    owner_aliases: Any | None = None,
) -> tuple[
    dict[str, set[str]],
    dict[tuple[str, str], dict[str, Any]],
    set[tuple[str, str]],
    list[str],
    int,
]:
    return _collect_results_details_with_dedup(
        results,
        seen_record_keys=seen_record_keys if seen_record_keys is not None else set(),
        seen_skip_keys=seen_skip_keys if seen_skip_keys is not None else set(),
        owner_aliases=owner_aliases,
    )


def _owner_unit_key(spelling: str, owner_aliases: Any | None) -> str:
    if owner_aliases is not None:
        identity: str | None = owner_aliases.file_identity(spelling)
        if identity is not None:
            return identity
    return spelling.split("::", 1)[0]


def _owner_key_nodeid(nodeid: str, owner_aliases: Any | None) -> str | None:
    if owner_aliases is None:
        return None
    canonical: str | None = owner_aliases.canonical_nodeid(nodeid)
    return canonical


def _collect_results_details_with_dedup(
    results: Mapping[str, Any],
    *,
    seen_record_keys: set[tuple[str, str, str, str, str]],
    seen_skip_keys: set[tuple[str, str, str, str, str]],
    owner_aliases: Any | None = None,
) -> tuple[
    dict[str, set[str]],
    dict[tuple[str, str], dict[str, Any]],
    set[tuple[str, str]],
    list[str],
    int,
]:
    outcomes_by_nodeid: dict[str, set[str]] = defaultdict(set)
    skip_buckets: dict[tuple[str, str], dict[str, Any]] = {}
    explicit_skip_reasons: set[tuple[str, str]] = set()
    warnings: list[str] = []
    test_record_count = 0

    units = results.get("units")
    if not isinstance(units, list):
        return outcomes_by_nodeid, skip_buckets, explicit_skip_reasons, warnings, test_record_count

    for unit in units:
        if not isinstance(unit, Mapping):
            warnings.append("results.json contains a non-mapping unit entry")
            continue

        unit_key = _owner_unit_key(str(unit.get("target", "")), owner_aliases)

        tests = unit.get("tests")
        if isinstance(tests, list):
            for record in tests:
                if not isinstance(record, Mapping):
                    warnings.append("results.json contains a non-mapping test entry")
                    continue
                seen, skip_reason = _observe_test_record(
                    record,
                    outcomes_by_nodeid,
                    skip_buckets,
                    unit_key=unit_key,
                    seen_record_keys=seen_record_keys,
                    seen_skip_keys=seen_skip_keys,
                    key_nodeid=_owner_key_nodeid(
                        str(record.get("nodeid", "")).strip(), owner_aliases
                    ),
                )
                if seen:
                    test_record_count += 1
                if skip_reason is not None:
                    explicit_skip_reasons.add((unit_key, skip_reason))
        else:
            if unit.get("skip_reasons"):
                warnings.append(
                    "results.json unit lacks explicit test details; "
                    "using aggregated skip_reasons only"
                )

    if not outcomes_by_nodeid and not skip_buckets:
        warnings.append("results.json did not expose per-test details")

    return outcomes_by_nodeid, skip_buckets, explicit_skip_reasons, warnings, test_record_count


def _attributed_skip_nodeids(logical: Any) -> dict[tuple[str, str], set[str]]:
    """Attribute aggregate skips to nodeids via the writer's logical map.

    Ran-file details carry nodeid -> reason (proven owner identity: the
    writer counted exactly these nodeids into ``skip_reasons``). Static
    file-skips carry reason -> count (int values, unattributed) and legacy
    files carry nothing: both yield no attribution and keep the plain
    count-add, never a silent drop (tier-2 R1 F2).
    """
    attributed: dict[tuple[str, str], set[str]] = {}
    if not isinstance(logical, Mapping):
        return attributed
    for nodeid, mapped_reason in logical.items():
        if not isinstance(nodeid, str) or not isinstance(mapped_reason, str):
            continue
        nodeid = nodeid.strip()
        if not nodeid:
            continue
        reason = _normalize_reason_text(
            mapped_reason, strip_pytest_prefix=False, legacy_tuple_cleanup=False
        )
        category = classify_skip_reason(reason)
        attributed.setdefault((category, reason), set()).add(nodeid)
    return attributed


def _collect_results_skip_reasons(
    results: Mapping[str, Any],
    *,
    blocked_reasons: set[tuple[str, str]],
) -> tuple[dict[tuple[str, str], dict[str, Any]], list[str]]:
    # Lazy: _report_records imports this module for build_quality_audit.
    from pkcs11_check.core._report_records import _LOGICAL_SKIP_REASONS

    skip_buckets: dict[tuple[str, str], dict[str, Any]] = {}
    warnings: list[str] = []

    units = results.get("units")
    if not isinstance(units, list):
        return skip_buckets, warnings

    for unit in units:
        if not isinstance(unit, Mapping):
            continue

        unit_key = _unit_key_from_target(str(unit.get("target", "")))
        skip_reasons = unit.get("skip_reasons")
        if not isinstance(skip_reasons, Mapping):
            continue
        attributed = _attributed_skip_nodeids(unit.get(_LOGICAL_SKIP_REASONS))

        for raw_reason, raw_count in skip_reasons.items():
            # Aggregate keys are already single-stripped by the detail
            # builder (old and new); stripping again would split an
            # adversarial double-prefixed reason into two buckets
            # (S180 check 6). Writer-normalized keys bypass both cleanups.
            reason = _normalize_reason_text(
                str(raw_reason), strip_pytest_prefix=False, legacy_tuple_cleanup=False
            )
            category = classify_skip_reason(reason)
            key = (category, reason)
            if (unit_key, reason) in blocked_reasons and not attributed.get(key):
                # Unattributed (legacy/static) and the explicit side
                # already covers this unit+reason: subsumed (base kept).
                # Attributed aggregates always flow to the merge, which
                # subtracts only proven overlap -- a covered ID never
                # drops its unattributed remainder (tier-2 R2).
                continue
            bucket = _ensure_skip_bucket(skip_buckets, reason, category)
            bucket["count"] += _coerce_int(raw_count, default=1)
            bucket["nodeids"].update(attributed.get(key, set()))
            bucket["sources"].add("results.skip_reasons")

    return skip_buckets, warnings


def _collect_report_log_details(
    records: list[Mapping[str, Any]],
    seen_outcomes: dict[str, set[str]],
    *,
    seen_record_keys: set[tuple[str, str, str, str, str]] | None = None,
    seen_skip_keys: set[tuple[str, str, str, str, str]] | None = None,
    owner_aliases: Any | None = None,
) -> tuple[
    dict[str, set[str]],
    dict[tuple[str, str], dict[str, Any]],
    set[tuple[str, str]],
    int,
    list[str],
]:
    return _collect_report_log_details_with_dedup(
        records,
        seen_outcomes,
        seen_record_keys=seen_record_keys if seen_record_keys is not None else set(),
        seen_skip_keys=seen_skip_keys if seen_skip_keys is not None else set(),
        owner_aliases=owner_aliases,
    )


def _collect_report_log_details_with_dedup(
    records: list[Mapping[str, Any]],
    seen_outcomes: dict[str, set[str]],
    *,
    seen_record_keys: set[tuple[str, str, str, str, str]],
    seen_skip_keys: set[tuple[str, str, str, str, str]],
    owner_aliases: Any | None = None,
) -> tuple[
    dict[str, set[str]],
    dict[tuple[str, str], dict[str, Any]],
    set[tuple[str, str]],
    int,
    list[str],
]:
    outcomes_by_nodeid: dict[str, set[str]] = defaultdict(set)
    skip_buckets: dict[tuple[str, str], dict[str, Any]] = {}
    explicit_skip_reasons: set[tuple[str, str]] = set()
    warnings: list[str] = []
    test_record_count = 0

    for record in records:
        if not isinstance(record, Mapping):
            warnings.append("report_log_records contains a non-mapping entry")
            continue
        if record.get("$report_type") != "TestReport":
            continue
        when = str(record.get("when", ""))
        if when not in {"call", "setup", "teardown"}:
            continue

        raw_outcome = str(record.get("outcome", ""))
        if when == "teardown" and raw_outcome == "skipped":
            continue

        raw_nodeid = str(record.get("nodeid", "")).strip()
        unit_key = _owner_unit_key(raw_nodeid, owner_aliases)
        seen, skip_reason = _observe_test_record(
            record,
            outcomes_by_nodeid,
            skip_buckets,
            unit_key=unit_key,
            seen_record_keys=seen_record_keys,
            seen_skip_keys=seen_skip_keys,
            key_nodeid=_owner_key_nodeid(raw_nodeid, owner_aliases),
        )
        if not seen:
            continue
        test_record_count += 1
        if skip_reason is not None:
            explicit_skip_reasons.add((unit_key, skip_reason))
    return outcomes_by_nodeid, skip_buckets, explicit_skip_reasons, test_record_count, warnings


def _observe_test_record(
    record: Mapping[str, Any],
    outcomes_by_nodeid: MutableMapping[str, set[str]],
    skip_buckets: MutableMapping[tuple[str, str], dict[str, Any]],
    *,
    unit_key: str,
    seen_record_keys: set[tuple[str, str, str, str, str]],
    seen_skip_keys: set[tuple[str, str, str, str, str]],
    key_nodeid: str | None = None,
) -> tuple[bool, str | None]:
    nodeid = str(record.get("nodeid", "")).strip()
    if not nodeid:
        return False, None

    when = str(record.get("when", ""))
    outcome = _normalized_outcome(str(record.get("outcome", "")), record.get("wasxfail"))
    if outcome not in _KNOWN_OUTCOMES:
        return False, None

    raw_reason = _reason_text_from_record(record)
    typed = _typed_skip_message(record.get("longrepr")) is not None
    reason = _normalize_reason_text(raw_reason, legacy_tuple_cleanup=not typed)
    record_phase = when if outcome != "skipped" else ""
    record_key = (unit_key, key_nodeid or nodeid, record_phase, outcome, reason)
    if record_key in seen_record_keys:
        return False, None
    seen_record_keys.add(record_key)

    if outcome in _PASSING_OUTCOMES and when in {"setup", "teardown"}:
        # A passing fixture phase observes the ID but is not evidence the test
        # itself passed: keep the node listed without a passing outcome.
        outcomes_by_nodeid.setdefault(nodeid, set())
    else:
        outcomes_by_nodeid[nodeid].add(outcome)

    if outcome != "skipped":
        return True, None

    if when == "teardown":
        return True, None

    if record_key in seen_skip_keys:
        return True, None
    seen_skip_keys.add(record_key)

    category = classify_skip_reason(reason)
    bucket = _ensure_skip_bucket(skip_buckets, reason, category)
    bucket["count"] += 1
    bucket["nodeids"].add(nodeid)
    bucket["sources"].add("test_record")
    return True, reason


def _typed_skip_message(longrepr: Any) -> str | None:
    """The verbatim message of a typed skip triple, else None.

    Pytest reports a skip as (file, line, message); the third field is the
    message itself, never a stringified tuple, so it takes only the
    single-prefix strip -- never the legacy tuple salvage (tier-2 R1 F8).
    """
    if (
        isinstance(longrepr, (list, tuple))
        and len(longrepr) >= 3
        and isinstance(longrepr[1], int)
        and not isinstance(longrepr[1], bool)
        and isinstance(longrepr[2], str)
    ):
        return longrepr[2]
    return None


def _reason_text_from_record(record: Mapping[str, Any]) -> str:
    longrepr = record.get("longrepr")
    if isinstance(longrepr, str):
        return longrepr
    if longrepr is None:
        return ""
    typed = _typed_skip_message(longrepr)
    if typed is not None:
        # Typed skip triple: read the third field itself. Stringifying
        # the whole triple lets the legacy normalizer eat the message's
        # own closing punctuation and split one skip into two buckets.
        return typed
    return str(longrepr)


def _normalized_outcome(outcome: str, wasxfail: Any) -> str:
    # Thin adapter: the marker translation lives in map_report_outcome.
    # This wrapper keeps the historical ``outcome=`` keyword for callers.
    return map_report_outcome(outcome, wasxfail)


def _unit_key_from_target(target: str) -> str:
    return target.split("::", 1)[0]


def _unit_key_from_nodeid(nodeid: str) -> str:
    return nodeid.split("::", 1)[0]


def _merge_outcomes(
    target: MutableMapping[str, set[str]],
    source: Mapping[str, set[str]],
) -> None:
    for nodeid, outcomes in source.items():
        target.setdefault(nodeid, set()).update(outcomes)


def _ensure_skip_bucket(
    buckets: MutableMapping[tuple[str, str], dict[str, Any]],
    reason: str,
    category: SkipReasonCategory,
) -> dict[str, Any]:
    key = (category, reason)
    bucket = buckets.get(key)
    if bucket is None:
        bucket = {
            "reason": reason,
            "category": category,
            "count": 0,
            "nodeids": set(),
            "sources": set(),
        }
        buckets[key] = bucket
    return bucket


def _merge_skip_bucket(
    target: MutableMapping[tuple[str, str], dict[str, Any]],
    bucket: Mapping[str, Any],
) -> None:
    key = (str(bucket["category"]), str(bucket["reason"]))
    merged = target.get(key)
    if merged is None:
        merged = {
            "reason": str(bucket["reason"]),
            "category": cast(SkipReasonCategory, str(bucket["category"])),
            "count": 0,
            "nodeids": set(),
            "sources": set(),
        }
        target[key] = merged
    merged["count"] += _coerce_int(bucket.get("count"), default=0)
    merged["nodeids"].update(bucket.get("nodeids", set()))
    merged["sources"].update(bucket.get("sources", set()))


def _merge_aggregate_skip_buckets(
    target: MutableMapping[tuple[str, str], dict[str, Any]],
    source: Mapping[tuple[str, str], dict[str, Any]],
) -> None:
    """Merge results-side aggregates, subtracting only proven overlap.

    An attributed aggregate nodeid already present on the explicit side is
    the same skip seen twice; every other aggregate count -- unattributed remainder or
    attributed-but-unmatched -- is added in full, never dropped
    (tier-2 R1 F2). The floor guards hand-built files whose map claims
    more nodeids than their count; same-run writer output always has
    count == attributed, so the floor never fires there.
    """
    for bucket in source.values():
        key = (str(bucket["category"]), str(bucket["reason"]))
        merged = target.get(key)
        if merged is None:
            _merge_skip_bucket(target, bucket)
            continue
        nodeids = set(bucket.get("nodeids", set()))
        overlap = named_by(nodeids, merged.get("nodeids", set()))
        add = _coerce_int(bucket.get("count"), default=0) - len(overlap)
        merged["count"] = _coerce_int(merged.get("count"), default=0) + max(0, add)
        merged["nodeids"].update(nodeids - overlap)
        merged["sources"].update(bucket.get("sources", set()))


def _merge_report_skip_buckets(
    target: MutableMapping[tuple[str, str], dict[str, Any]],
    source: Mapping[tuple[str, str], dict[str, Any]],
) -> None:
    """Merge raw-log skip buckets without double-counting known nodeids.

    Results-unit targets and raw nodeids can spell the same file
    differently (absolute unit target vs pytest-relative nodeid), so
    the per-collector dedup keys never meet and a plain count-add
    counts one skipped case twice. Nodeids themselves coincide, and
    within one collector each (nodeid, reason) counted at most once,
    so the report side contributes only nodeids the results side has
    not already counted in the same bucket. Distinct raw skips still
    count in full; nothing is dropped by reason alone.
    """
    for bucket in source.values():
        key = (str(bucket["category"]), str(bucket["reason"]))
        merged = target.get(key)
        if merged is None:
            _merge_skip_bucket(target, bucket)
            continue
        report_nodeids = set(bucket.get("nodeids", set()))
        if not report_nodeids:
            # No identity to join on: keep the plain count-add rather
            # than silently dropping unattributed evidence.
            merged["count"] = _coerce_int(merged.get("count"), default=0) + _coerce_int(
                bucket.get("count"), default=0
            )
            merged["sources"].update(bucket.get("sources", set()))
            continue
        new_nodeids = report_nodeids - set(merged.get("nodeids", set()))
        merged["count"] = _coerce_int(merged.get("count"), default=0) + len(new_nodeids)
        merged["nodeids"].update(bucket.get("nodeids", set()))
        merged["sources"].update(bucket.get("sources", set()))


def _serialize_skip_buckets(
    buckets: Mapping[tuple[str, str], dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for bucket in sorted(
        buckets.values(),
        key=lambda item: (-_coerce_int(item.get("count"), default=0), str(item.get("reason", ""))),
    ):
        findings.append(
            {
                "reason": bucket["reason"],
                "category": bucket["category"],
                "count": _coerce_int(bucket.get("count"), default=0),
                "nodeids": sorted(str(nodeid) for nodeid in bucket.get("nodeids", set())),
                "sources": sorted(str(source) for source in bucket.get("sources", set())),
            }
        )
    return findings


def _sorted_never_passed_nodeids(outcomes_by_nodeid: Mapping[str, set[str]]) -> list[str]:
    never_passed = [
        nodeid
        for nodeid, outcomes in outcomes_by_nodeid.items()
        if outcomes and outcomes.isdisjoint(_PASSING_OUTCOMES)
    ]
    return sorted(never_passed)


def _collect_selection_findings(
    records: list[Mapping[str, Any]],
    coverage: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], str | None, dict[str, set[str]]]:
    selection_records = [
        record for record in records if record.get("$report_type") == "SelectionReport"
    ]
    if not selection_records:
        return [], None, {}

    invoked_names = _mechanism_invoked_names(coverage)
    coverage_has_invoked = bool(invoked_names)
    scenario_names: set[str] = set()
    selected_mechanisms_by_scenario: dict[str, set[str]] = defaultdict(set)
    rejected_mechanisms_by_scenario: dict[str, set[str]] = defaultdict(set)
    rejected_reason_counts_by_scenario: dict[str, Counter[str]] = defaultdict(Counter)

    for record in selection_records:
        selection_coverage = record.get("selection_coverage")
        if not isinstance(selection_coverage, Mapping):
            return [], "selection telemetry missing selection_coverage payload", {}

        for scenario, raw_data in selection_coverage.items():
            if not isinstance(raw_data, Mapping):
                continue

            scenario_name = str(scenario)
            scenario_names.add(scenario_name)
            selected_mechanisms_by_scenario[scenario_name].update(
                _string_list(raw_data.get("selected_mechanisms"))
            )
            rejected_mechanisms_by_scenario[scenario_name].update(
                _string_list(raw_data.get("rejected_mechanisms"))
            )
            rejected_reason_counts_by_scenario[scenario_name].update(
                _string_counter(raw_data.get("rejected_reason_counts"))
            )

    findings: list[dict[str, Any]] = []
    for scenario_name in sorted(scenario_names):
        selected = sorted(selected_mechanisms_by_scenario.get(scenario_name, set()))
        rejected = sorted(rejected_mechanisms_by_scenario.get(scenario_name, set()))
        rejected_reason_counts = dict(
            sorted(rejected_reason_counts_by_scenario.get(scenario_name, Counter()).items())
        )
        selected_but_not_invoked = (
            sorted(mech for mech in selected if mech not in invoked_names)
            if coverage_has_invoked
            else []
        )

        findings.append(
            {
                "scenario": scenario_name,
                "selected_mechanisms": selected,
                "rejected_mechanisms": rejected,
                "selected_but_not_invoked": selected_but_not_invoked,
                "rejected_reason_counts": rejected_reason_counts,
                "rejected_reason_categories": _classify_reason_code_counts(rejected_reason_counts),
            }
        )

    return findings, None, selected_mechanisms_by_scenario


def _collect_mechanism_findings(
    coverage: Mapping[str, Any],
    selected_mechanisms_by_scenario: Mapping[str, set[str]],
) -> tuple[list[dict[str, Any]], str | None]:
    mechanism_coverage = coverage.get("mechanism_coverage")
    if not isinstance(mechanism_coverage, Mapping):
        return [], "coverage.json missing mechanism_coverage"

    state_names = _mechanism_state_name_sets(mechanism_coverage)
    available_names = state_names["advertised"]
    invoked_names = state_names["invoked"]
    if coverage_gap(coverage):
        # Nobody knows what the lost processes called.
        state_names["not_invoked"] = set()

    selected_to_scenarios: dict[str, list[str]] = defaultdict(list)
    for scenario, selected in selected_mechanisms_by_scenario.items():
        for mechanism in selected:
            nm = _normalize_mechanism_name(mechanism)
            selected_to_scenarios[nm].append(scenario)
            state_names["selected"].add(nm)

    findings: list[dict[str, Any]] = []
    mechanisms_with_state = set().union(*state_names.values())
    for mechanism in sorted(mechanisms_with_state | set(selected_to_scenarios)):
        scenarios = sorted(selected_to_scenarios.get(mechanism, []))
        telemetry_states = [
            state for state in _MECHANISM_STATE_ORDER if mechanism in state_names[state]
        ]
        status = _primary_mechanism_status(
            telemetry_states,
            selected_scenarios=scenarios,
            advertised_names=available_names,
        )
        if status in ("not_invoked", "selected_but_not_invoked") and coverage_gap(coverage):
            status = "unknown"
        findings.append(
            {
                "mechanism": mechanism,
                "status": status,
                "telemetry_states": telemetry_states,
                "selected_in_scenarios": scenarios,
                "available": mechanism in available_names,
                "invoked": mechanism in invoked_names,
                "advertised": mechanism in state_names["advertised"],
                "selected": mechanism in state_names["selected"],
                "selection_rejected": mechanism in state_names["selection_rejected"],
                "attempted": mechanism in state_names["attempted"],
                "accepted": mechanism in state_names["accepted"],
                "rejected_cleanly": mechanism in state_names["rejected_cleanly"],
                "skipped_by_capability": mechanism in state_names["skipped_by_capability"],
                "crashed": mechanism in state_names["crashed"],
                "timeout": mechanism in state_names["timeout"],
            }
        )

    return findings, None


def _normalize_mechanism_name(name: str) -> str:
    """Canonicalize a mechanism name to its ``CKM_``-prefixed form.

    Scenario-selection telemetry emits bare names (``AES_CBC``) while coverage emits
    ``CKM_``-prefixed names (``CKM_AES_CBC``); normalizing to one form keeps a mechanism
    a single merged finding instead of a phantom split across the two spellings (an
    accepted mechanism otherwise also showed a false ``selected_but_not_invoked`` twin).
    """
    name = str(name)
    return name if name.startswith(("CKM_", "0x")) else f"CKM_{name}"


def _norm_mech_set(value: Any) -> set[str]:
    """``_string_list`` then canonicalize each mechanism name (CKM_ form)."""
    return {_normalize_mechanism_name(n) for n in _string_list(value)}


def _mechanism_state_name_sets(
    mechanism_coverage: Mapping[str, Any],
) -> dict[str, set[str]]:
    advertised = _norm_mech_set(
        mechanism_coverage.get(
            "advertised_names",
            mechanism_coverage.get("available_names"),
        )
    )
    available = _norm_mech_set(mechanism_coverage.get("available_names"))
    advertised.update(available)
    invoked = _norm_mech_set(mechanism_coverage.get("invoked_names"))
    not_invoked = _norm_mech_set(mechanism_coverage.get("not_invoked_names"))
    if not not_invoked and available:
        not_invoked = available - invoked
    return {
        "advertised": advertised,
        "selected": _norm_mech_set(mechanism_coverage.get("selected_names")),
        "selection_rejected": _norm_mech_set(mechanism_coverage.get("selection_rejected_names")),
        "attempted": _norm_mech_set(mechanism_coverage.get("attempted_names")),
        "invoked": invoked,
        "accepted": _norm_mech_set(mechanism_coverage.get("accepted_names")),
        "rejected_cleanly": _norm_mech_set(mechanism_coverage.get("rejected_cleanly_names")),
        "skipped_by_capability": _norm_mech_set(
            mechanism_coverage.get("skipped_by_capability_names")
        ),
        "crashed": _norm_mech_set(mechanism_coverage.get("crashed_names")),
        "timeout": _norm_mech_set(mechanism_coverage.get("timeout_names")),
        "not_invoked": not_invoked,
    }


def _primary_mechanism_status(
    telemetry_states: list[str],
    *,
    selected_scenarios: list[str],
    advertised_names: set[str],
) -> str:
    for status in (
        "timeout",
        "crashed",
        "skipped_by_capability",
        "rejected_cleanly",
        "accepted",
        "attempted",
        "invoked",
    ):
        if status in telemetry_states:
            return status
    if selected_scenarios:
        return "selected_but_not_invoked"
    if "selection_rejected" in telemetry_states:
        return "selection_rejected"
    if "not_invoked" in telemetry_states:
        return "not_invoked"
    if "advertised" in telemetry_states and advertised_names:
        return "not_invoked"
    return "unknown"


def _classify_reason_code_counts(reason_counts: Mapping[str, int]) -> dict[str, int]:
    categories: Counter[str] = Counter()
    for code, count in reason_counts.items():
        categories[_classify_reason_code(str(code))] += _coerce_int(count, default=0)
    return dict(sorted(categories.items()))


def _classify_reason_code(code: str) -> SkipReasonCategory:
    return _SELECTED_REASON_CATEGORY.get(code, "unknown")  # type: ignore[return-value]


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    items = [str(item) for item in value if item is not None]
    return sorted(dict.fromkeys(items))


def _string_counter(value: Any) -> dict[str, int]:
    if not isinstance(value, Mapping):
        return {}
    counter: Counter[str] = Counter()
    for key, item in value.items():
        counter[str(key)] += _coerce_int(item, default=0)
    return dict(sorted(counter.items()))


def _mechanism_available_names(coverage: Mapping[str, Any]) -> list[str]:
    mechanism_coverage = coverage.get("mechanism_coverage")
    if not isinstance(mechanism_coverage, Mapping):
        return []
    return _string_list(mechanism_coverage.get("available_names"))


def _mechanism_invoked_names(coverage: Mapping[str, Any]) -> list[str]:
    mechanism_coverage = coverage.get("mechanism_coverage")
    if not isinstance(mechanism_coverage, Mapping):
        return []
    return _string_list(mechanism_coverage.get("invoked_names"))


def _count_units(results: Mapping[str, Any]) -> int:
    units = results.get("units")
    if not isinstance(units, list):
        return 0
    return sum(isinstance(unit, Mapping) and not unit_has_no_test(unit) for unit in units)


def _coerce_int(value: Any, *, default: int) -> int:
    """Coerce a summary numeric to int, else ``default`` (malformed -> absent).

    Ints must be int (never bool), >= 0, and float-convertible to a finite
    value; floats must be finite (truncated toward zero). A numeric string,
    a bool, a negative, NaN/inf, or an int too large to convert (OverflowError)
    is present-but-malformed and reads as the field's default, never raises.
    """
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        if value < 0:
            return default
        try:
            converted = float(value)
        except OverflowError:
            return default
        return value if math.isfinite(converted) else default
    if isinstance(value, float):
        if not math.isfinite(value) or value < 0:
            return default
        return int(value)
    return default


def _dedupe_preserve_order(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out
