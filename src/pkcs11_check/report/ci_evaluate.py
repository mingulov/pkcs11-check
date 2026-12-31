"""Evaluate saved checker evidence independently of provider execution and CI hosting."""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pkcs11_check.core._compare_cases import CaseSide, with_known_files
from pkcs11_check.core._json_input import read_json_object
from pkcs11_check.core._report_records import _static_skip_from_markers
from pkcs11_check.core.compare_results import (
    check_contract,
    normalize_target,
    project_results,
    read_results,
    status_class,
)
from pkcs11_check.core.expected_failures import load_policy, review_report
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.report_log import (
    SessionCompletionTracker,
    has_outcome,
    iter_classification_occurrences,
    iter_report_log_records,
    lifecycle_failed,
    logical_test_vote,
    map_report_record_outcome,
    outcome_is_higher,
)
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS, run_is_incomplete
from pkcs11_check.provenance import known_run_ids
from pkcs11_check.report.extract import extract_groups
from pkcs11_check.report.sanitize import finding_text

CI_SCHEMA = "pkcs11-check/ci/1"
_BAD_PHASES = frozenset({"failed", "error", "incomplete", "lost", "timeout"})
_FAIL = frozenset({"failed", "error", "crashed", "timeout"})
_LOST = frozenset({"xfailed", "skipped"})
_OUTCOMES = ("passed", "failed", "skipped", "xfailed", "xpassed", "error", "crashed", "timeout")
_METHOD = ("checker", "checker_version", "selection", "interface", "access", "test_data")
_VARIANT = ("variant_id", "os", "arch", "build", "profile", "backend_family")


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _name(value: str) -> str:
    name = normalize_target(normalize_nodeid(value))
    return f"testcases/{name}" if not name.startswith("testcases/") else name


def _obj(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


@dataclass
class _Report:
    path: Path
    identity: str
    data: Mapping[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    cases: dict[str, str] = field(default_factory=dict)
    case_reasons: dict[str, str] = field(default_factory=dict)
    failure_details: dict[str, set[str]] = field(default_factory=dict)
    conflicting_cases: set[str] = field(default_factory=set)
    unconfirmed: set[str] = field(default_factory=set)
    missing_names: bool = True
    journal_bound: bool = False
    errors: list[str] = field(default_factory=list)
    incomplete: bool = False
    infrastructure: bool = False
    result_digest: str | None = None
    journal_digest: str | None = None
    known_failure_review: Mapping[str, Any] = field(default_factory=dict)

    @property
    def journal(self) -> Path:
        return self.path.with_name("report.jsonl")


def _methodology(data: Mapping[str, Any]) -> dict[str, Any]:
    provenance = _obj(data.get("provenance"))
    env = _obj(provenance.get("platform"))
    settings = _obj(_obj(data.get("run")).get("selection"))
    versions = provenance.get("test_data")
    backend = _obj(provenance.get("crypto_backend"))
    libraries = _obj(provenance.get("module")).get("crypto_libraries")
    observed_backends = (
        sorted(
            f"{item['name']} {item.get('version') or 'version unknown'}"
            for item in libraries
            if isinstance(item, Mapping) and item.get("name")
        )
        if isinstance(libraries, list)
        else []
    )
    results = {
        "variant_id": data.get("variant_id"),
        "checker_version": _obj(provenance.get("framework")).get("version"),
        "os": env.get("system"),
        "arch": env.get("machine"),
        "selection": {"marker": settings.get("marker"), "match": settings.get("keyword")},
        "crypto_backend": ", ".join(observed_backends) or backend.get("name"),
        "test_data": [
            {
                key: entry.get(key)
                for key in ("name", "commit", "archive_sha256", "include_sha256", "present")
            }
            for entry in versions
            if isinstance(entry, Mapping)
        ]
        if isinstance(versions, list)
        else None,
    }
    return {key: value for key, value in results.items() if value is not None}


def _cases(report: _Report) -> None:
    side = CaseSide(report.data, report.path, _name)
    report.journal_bound = side.same_run is True and report.journal.is_file()
    if report.journal_bound:
        side.read_names(set(side.files))
        if side.problem:
            report.journal_bound = False
    if not report.journal_bound:
        if side.same_run is False or side.problem:
            report.errors.append("Test journal is damaged or does not agree with its results.")
        return
    report.missing_names = any(not file.all_named for file in side.files.values())
    report.cases = {
        name: outcome
        for path, file in side.files.items()
        if path not in report.unconfirmed and file.counted
        for name, outcome in file.named.items()
        if "::" in name
    }
    normalize = with_known_files(_name, report.data["units"])
    votes: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
    journal_outcomes: dict[str, str] = {}
    errors: list[str] = []
    sessions = SessionCompletionTracker()
    static_skips: Counter[str] = Counter()
    isolated = False
    previous = None
    for row in iter_report_log_records(
        report.journal,
        on_open_error=lambda _: errors.append("unreadable"),
        on_invalid=lambda: errors.append("invalid row"),
    ):
        kind = row.get("$report_type")
        if kind == "SessionStart" and previous == "IsolatedUnitReport":
            sessions.process_is_over()
        isolated |= kind == "IsolatedUnitReport"
        if kind == "IsolatedUnitReport" and (skip := _static_skip_from_markers([row])):
            if type(skip[1]) is int:
                static_skips[normalize(str(row.get("target", "")))] += skip[1]
        previous = kind
        sessions.observe(row)
        if lifecycle_failed(row) or (
            kind == "SessionFinish" and row.get("exitstatus") not in (0, 1)
        ):
            errors.append("unsuccessful session lifecycle")
        if kind != "TestReport":
            continue
        name = normalize(str(row.get("nodeid", "")))
        unit = name.partition("::")[0]
        if unit in report.unconfirmed:
            continue
        if not has_outcome(row):
            errors.append("missing outcome")
            continue
        phase = row.get("when")
        if (vote := logical_test_vote(phase, map_report_record_outcome(row))) is None:
            continue
        if name not in report.cases:
            errors.append("A journal result has no corresponding test in results.json")
            continue
        detail = row.get("wasxfail") if vote == "xfailed" else row.get("longrepr")
        if isinstance(detail, list) and len(detail) == 3:
            detail = detail[2]
        reason = " ".join(detail.split())[:300] if vote in _LOST and isinstance(detail, str) else ""
        votes[name, str(phase)].add((vote, reason))
        if outcome_is_higher(vote, journal_outcomes.get(name)):
            journal_outcomes[name] = vote
        if reason and report.cases[name] == vote:
            report.case_reasons[name] = reason
    if isolated and report.infrastructure:
        sessions.process_is_over()
    missing = {
        name for name, outcome in report.cases.items() if outcome not in {"crashed", "timeout"}
    } - {name for name, _ in votes}
    if any(
        report.cases[name] not in {"crashed", "timeout"} and vote != report.cases[name]
        for name, vote in journal_outcomes.items()
    ):
        errors.append("inconsistent outcomes")
    units = report.data["units"]
    only_static_skips = (
        not sessions.starts
        and not sessions.finishes
        and not votes
        and bool(units)
        and report.counts.get("total", 0) == report.counts.get("skipped", 0) > 0
        and all(unit.get("file_skip") is True and unit["status"] == "passed" for unit in units)
        and sum(static_skips.values()) == report.counts["skipped"]
        and all(
            _obj(unit.get("counts")).get("skipped") == static_skips[normalize(unit["target"])]
            for unit in units
        )
    )
    if (
        errors
        or (not sessions.complete and not only_static_skips)
        or sessions.cut_off > (report.counts.get("crashed", 0) + report.counts.get("timeout", 0))
    ):
        report.errors.append("Test journal contains damaged or incomplete sessions.")
        report.journal_bound = False
        report.cases.clear()
        return
    report.conflicting_cases = {key[0] for key, outcomes in votes.items() if len(outcomes) > 1}
    if report.conflicting_cases or missing:
        report.missing_names = True
        for name in report.conflicting_cases | missing:
            report.cases.pop(name, None)
    if report.counts.get("failed"):
        for occurrence in iter_classification_occurrences(iter_report_log_records(report.journal)):
            name = normalize(occurrence.nodeid)
            finding = occurrence.classification
            if report.cases.get(name) != "failed" or finding.get("outcome") != "fail":
                continue
            signature = {
                key: finding[key]
                for key in (
                    "reason",
                    "kind",
                    "mechanism",
                    "operation",
                    "actual_ckr",
                    "expected_ckr",
                    "params",
                    "source",
                    "vector_id",
                )
                if finding.get(key) is not None
            }
            signature["phase"] = occurrence.phase
            if occurrence.reason == "unclassified":
                signature["diagnostic"] = finding_text(finding)[:300]
            detail = json.dumps(signature, sort_keys=True, ensure_ascii=True)
            report.failure_details.setdefault(name, set()).add(detail)


def _check_counts(report: _Report) -> None:
    raw = report.data["summary"]
    totals: Counter[str] = Counter()
    for unit in report.data["units"]:
        counts = _obj(unit.get("counts"))
        if any(
            type(n) is not int or n < 0 or (n and key not in RESULT_OUTCOME_KEYS)
            for key, n in counts.items()
        ):
            raise ValueError("Invalid unit outcome counters")
        totals.update(counts)
    expected = {key: totals[key] for key in RESULT_OUTCOME_KEYS}
    expected.update(
        total=sum(totals.values()),
        child_crash=report.counts["child_crash"],
        child_timeout=report.counts["child_timeout"],
    )
    for name, count in expected.items():
        actual = raw.get(name, 0)
        if type(actual) is not int or actual < 0 or actual != count:
            raise ValueError(f"Summary and unit counts disagree for {name}")


def _load(path: Path, live: Mapping[str, Any] | None = None) -> _Report:
    result_path = (
        path.with_name("results.json") if path.name == "results.json" else path / "results.json"
    )
    report = _Report(result_path, path.parent.name if path.name == "results.json" else path.name)
    try:
        report.data = read_results(result_path)
        report.known_failure_review = _obj(report.data.get("expected_failures"))
        check_contract([(result_path, report.data)])
        report.result_digest = _digest(result_path)
        report.metadata = _methodology(report.data)
        receipt_path = result_path.with_name("ci.json")
        if live is not None:
            report.metadata.update({key: value for key, value in live.items() if value is not None})
        elif receipt_path.exists():
            receipt = read_json_object(receipt_path)
            if (
                receipt.get("schema") != CI_SCHEMA
                or receipt.get("results_sha256") != report.result_digest
                or type(receipt.get("incomplete")) is not bool
            ):
                raise ValueError("CI receipt does not match the saved results")
            report.metadata.update(_obj(receipt.get("provenance")))
            report.incomplete = receipt["incomplete"]
            report.known_failure_review = (
                _obj(receipt.get("known_failure_review")) or report.known_failure_review
            )
            if receipt.get("report_sha256") is not None:
                report.journal_digest = _digest(report.journal)
                if receipt["report_sha256"] != report.journal_digest:
                    raise ValueError("CI receipt does not match the saved journal")
        report.identity = str(report.metadata.get("variant_id") or report.identity)
        _, report.counts = project_results(report.data)
        _check_counts(report)
        units = report.data["units"]
        report.incomplete |= run_is_incomplete(report.data["summary"], units) or bool(
            report.data.get("lost_targets") or report.data.get("unfinished_units")
        )
        report.infrastructure = any(
            report.counts.get(key, 0) > 0
            for key in ("crashed", "timeout", "child_crash", "child_timeout", "error")
        ) or any(unit.get("status") in {"crashed", "timeout"} for unit in units)
        if report.counts.get("total", 0) <= 0:
            report.errors.append("No tests produced a result.")
        if any(status_class(str(unit.get("status"))) == "unknown" for unit in units):
            report.errors.append("Results contain an unknown unit status.")
        report.unconfirmed = {
            _name(str(unit)).partition("::")[0]
            for lost in report.data.get("lost_targets") or ()
            for unit in _obj(lost).get("unconfirmed_units", ())
        }
        _cases(report)
        if report.journal_bound and report.journal_digest is None:
            report.journal_digest = _digest(report.journal)
    except (OSError, ValueError, TypeError, RecursionError, AttributeError) as exc:
        report.errors.append(f"Report unavailable: {exc}")
    return report


def _method_changes(a: _Report, b: _Report, *, peers: bool = False) -> list[str]:
    keys = _METHOD if peers else (*_METHOD, *_VARIANT)
    changes = [key for key in keys if a.metadata.get(key) != b.metadata.get(key)]
    explicit_family = a.metadata.get("backend_family")
    if (
        not peers
        and a.metadata.get("crypto_backend") != b.metadata.get("crypto_backend")
        and (not explicit_family or explicit_family != b.metadata.get("backend_family"))
    ):
        changes.append("crypto_backend")
    return changes


def _baseline(current: _Report, base: _Report | None) -> dict[str, Any]:
    if base is None:
        return {"status": "missing"}
    subject = {
        "baseline": base.identity,
        "baseline_sha": base.metadata.get("sha"),
        "current_sha": current.metadata.get("sha"),
        "baseline_backend": base.metadata.get("crypto_backend"),
        "current_backend": current.metadata.get("crypto_backend"),
        "ref_kind": current.metadata.get("ref_kind"),
    }
    if base.errors or base.incomplete or base.infrastructure or not base.journal_bound:
        return {
            **subject,
            "status": "invalid",
            "reason": "Baseline evidence unavailable or incomplete",
        }
    if current.errors or not current.journal_bound:
        return {**subject, "status": "invalid", "reason": "Current journal cannot be verified"}
    if not base.metadata.get("variant_id") or not current.metadata.get("variant_id"):
        return {**subject, "status": "refused", "reason": "Variant identity is unavailable"}
    if changes := _method_changes(base, current):
        return {**subject, "status": "refused", "reason": "Changed " + ", ".join(changes)}
    shared = base.cases.keys() & current.cases.keys()
    missing = sorted(base.cases.keys() - current.cases.keys())
    complete = not (base.missing_names or current.missing_names or missing or current.incomplete)
    return {
        **subject,
        "status": "comparable" if complete else "limited" if shared else "unknown",
        "common_cases": len(shared),
        "regressions": sorted(
            key for key in shared if base.cases[key] == "passed" and current.cases[key] in _FAIL
        ),
        "lost_passes": sorted(
            key for key in shared if base.cases[key] == "passed" and current.cases[key] in _LOST
        ),
        "fixed": sorted(
            key for key in shared if base.cases[key] in _FAIL and current.cases[key] == "passed"
        ),
        "still_failing": sorted(
            key for key in shared if base.cases[key] in _FAIL and current.cases[key] in _FAIL
        ),
        "new_failures": sorted(
            key for key in current.cases.keys() - base.cases.keys() if current.cases[key] in _FAIL
        ),
        "lost_coverage": missing,
    }


def _peers(
    reports: Sequence[_Report], incomplete: bool, expected: Sequence[str] | None
) -> dict[str, Any]:
    ordered = sorted(reports, key=lambda report: report.identity)
    sets = [set(report.cases) for report in ordered]
    common = set.intersection(*sets) if sets else set()
    union = set.union(*sets) if sets else set()
    expected_ids = set(expected or ()) | {report.identity for report in ordered}
    compatible = bool(ordered) and all(
        not _method_changes(ordered[0], row, peers=True) for row in ordered[1:]
    )
    if not compatible:
        common.clear()
    rows = [
        {"target": key, "outcomes": outcomes}
        for key in sorted(common)
        if len(set(outcomes := [_peer_outcome(row, key) for row in ordered])) > 1
    ]
    known = compatible and not (incomplete or any(row.missing_names for row in ordered))
    return {
        "status": "peer",
        "reports": [row.identity for row in ordered],
        "builds": [
            {
                "id": row.identity,
                "sha": row.metadata.get("sha"),
                "checker": row.metadata.get("checker_version"),
                "backend": row.metadata.get("crypto_backend"),
                "incomplete": row.incomplete or bool(row.errors),
            }
            for row in ordered
        ],
        "common_cases": len(common) if known else None,
        "identical": len(common) - len(rows) if known else None,
        "differences": len(rows) if known else None,
        "measured_cases": len(common),
        "coverage_gaps": len(union - common),
        "missing_cases": [
            {
                "case": name,
                "responded": present,
                "missing": sorted(expected_ids - set(present)),
                "expected": len(expected_ids),
            }
            for name in sorted(union)
            if len(present := sorted({row.identity for row in ordered if name in row.cases}))
            < len(expected_ids)
        ],
        "conflicting_cases": sorted({case for row in ordered for case in row.conflicting_cases}),
        "reason": None if compatible else "Checker or selection differs between builds",
        "details": rows,
    }


def _peer_outcome(report: _Report, key: str) -> str:
    outcome = report.cases[key]
    reason = report.case_reasons.get(key) or " / ".join(sorted(report.failure_details.get(key, ())))
    return f"{outcome} ({reason})" if reason else outcome


def _review(report: _Report, policy: Path | None) -> tuple[Mapping[str, Any], str | None]:
    if policy is None and not report.known_failure_review:
        return {}, None
    if not report.journal_bound:
        return {}, "Known failures cannot be applied without a verified journal."
    try:
        reviewed = (
            review_report(load_policy(policy), report.journal, report.data["summary"])
            if policy is not None
            else report.known_failure_review
        )
    except (OSError, ValueError, RecursionError) as exc:
        return {}, f"Known-failures file could not be reviewed: {exc}"
    if (
        reviewed.get("status") != "reviewed"
        or reviewed.get("schema") != 1
        or reviewed.get("report_sha256") != report.journal_digest
        or not isinstance(reviewed.get("cases"), list)
        or not all(
            isinstance(case, Mapping)
            and isinstance(case.get("nodeid"), str)
            and isinstance(case.get("decision"), str)
            for case in reviewed["cases"]
        )
    ):
        return {}, "Known-failures review is unverified."
    return reviewed, None


def _findings(report: _Report, accepted: set[str]) -> list[dict[str, Any]]:
    groups: list[dict[str, Any]] = []
    covered: set[str] = set()
    if report.journal_bound:
        for group in extract_groups(report.journal, [], include_case_ids=True):
            if group.get("outcome") not in {"fail", "xfail"}:
                continue
            names = sorted({_name(node) for node in group["case_ids"]} & report.cases.keys())
            if group["outcome"] == "xfail":
                names = [name for name in names if name in accepted]
            if not names:
                continue
            covered.update(names)
            groups.append(
                {
                    "title": group.get("mechanism") or group.get("reason"),
                    "nodeid": names[0],
                    "count": len(names),
                    "test_ids": names,
                    "mechanism": group.get("mechanism"),
                    "operation": group.get("operation"),
                    "detail": group.get("summary"),
                    "expected": group.get("expected_ckr"),
                    "actual": group.get("actual_ckr"),
                    "params": group.get("param_breakdown"),
                    "accepted": all(n in accepted for n in names),
                }
            )
    for key, outcome in sorted(report.cases.items()):
        if outcome in _FAIL and key not in covered:
            groups.append(
                {"title": outcome, "nodeid": key, "count": 1, "accepted": key in accepted}
            )
    return groups


def evaluate(
    reports: Sequence[Path],
    *,
    baseline: Path | None = None,
    since: Path | None = None,
    require_baseline: bool = False,
    fail_on_findings: str = "auto",
    expected: Sequence[str] | None = None,
    jobs_result: str | None = None,
    current_metadata: Mapping[str, Any] | None = None,
    phases: Mapping[str, str] | None = None,
    known_failures: Path | None = None,
) -> dict[str, Any]:
    """Produce one decision from test evidence. Pass-to-fail requires the same case."""
    loaded = [
        _load(path, current_metadata if index == 0 else None) for index, path in enumerate(reports)
    ]
    current = loaded[0] if loaded else None
    identities = [row.identity for row in loaded]
    reasons = [
        f"{name} phase {state}." for name, state in (phases or {}).items() if state in _BAD_PHASES
    ]
    if not loaded:
        reasons.append("No reports supplied.")
    if len(set(identities)) != len(identities):
        reasons.append("Matrix contains duplicate report IDs.")
    if jobs_result is not None and jobs_result != "success":
        reasons.append(f"Matrix job result {jobs_result or 'unknown'}.")
    if expected is not None and (
        not expected
        or any(not item for item in expected)
        or Counter(expected) != Counter(identities)
    ):
        reasons.append("Matrix reports do not match the expected IDs.")
    if baseline is not None and len(loaded) > 1:
        reasons.append("A directional comparison needs one candidate report.")
    peer_mode = len(loaded) > 1 or expected is not None or jobs_result is not None
    findings: list[dict[str, Any]] = []
    open_failures = 0
    primary_exceptions: set[str] = set()
    primary_review: Mapping[str, Any] = {}
    infrastructure: list[str] = []
    reviews: list[dict[str, str]] = []
    changed = 0
    for report in sorted(loaded, key=lambda row: row.identity):
        reasons.extend(f"{report.identity}: {error}" for error in report.errors)
        if report.incomplete:
            reasons.append(f"{report.identity}: Run incomplete.")
        if report.infrastructure:
            infrastructure.append(f"{report.identity}: Crash, timeout, or execution error.")
        if (peer_mode or current_metadata is not None) and not report.journal_bound:
            reasons.append(f"{report.identity}: Test journal unavailable or unverified.")
        review, error = _review(report, known_failures)
        reviewed = {_name(case["nodeid"]): case["decision"] for case in review.get("cases", [])}
        accepted = {
            name
            for name, verdict in reviewed.items()
            if verdict == "expected" and report.cases.get(name) in {"failed", "xfailed"}
        }
        reviews.extend(
            {"nodeid": name, "decision": verdict, "variant": report.identity}
            for name, verdict in sorted(reviewed.items())
        )
        changed += sum(verdict == "changed" for verdict in reviewed.values())
        if report is current:
            primary_exceptions = accepted
            primary_review = review
        if error:
            reasons.append(f"{report.identity}: {error}")
        excused = sum(report.cases[name] == "failed" for name in accepted)
        open_failures += max(0, report.counts.get("failed", 0) - excused)
        findings.extend(
            {"variant": report.identity, **group} for group in _findings(report, accepted)
        )
    limited_evidence = bool(current and not current.journal_bound)
    incomplete = bool(reasons) or limited_evidence
    comparison: dict[str, Any] = (
        _baseline(current, _load(baseline) if baseline else None)
        if current
        else {"status": "missing"}
    )
    if peer_mode and baseline is None:
        comparison = _peers(loaded, incomplete, expected)
        if comparison["reason"] and (expected is not None or jobs_result is not None):
            reasons.append(comparison["reason"])
            incomplete = True
    elif baseline is None and not require_baseline:
        comparison = {"status": "single"}
    since_result = _baseline(current, _load(since)) if current and since else None
    comparable = comparison["status"] in {"comparable", "limited"}
    regressions = None
    if comparable:
        accepted_regressions = set(comparison["regressions"]) & primary_exceptions
        if accepted_regressions:
            comparison["accepted_regressions"] = sorted(accepted_regressions)
        regressions = (
            len(comparison["regressions"])
            - len(accepted_regressions)
            + len(comparison["lost_passes"])
        )
    if require_baseline and comparison["status"] != "comparable":
        reasons.append("Required baseline evidence is unavailable, incompatible, or incomplete.")
        incomplete = True
    reasons.extend(infrastructure)
    if regressions and fail_on_findings != "false":
        reasons.append(f"{regressions} confirmed regressions or lost passes.")
    if open_failures and (
        fail_on_findings == "true"
        or (fail_on_findings == "auto" and known_failures is not None and not comparable)
    ):
        reasons.append(f"{open_failures} unaccepted test failures.")
    if changed and fail_on_findings != "false":
        reasons.append(f"{changed} known failures changed from their reviewed signatures.")
    disposition = (
        "REVIEW"
        if not reasons and (open_failures or limited_evidence or comparison.get("differences"))
        else None
    )
    counts = {
        key: sum(report.counts.get(key, 0) for report in loaded)
        for key in (*_OUTCOMES, "total")
        if key in {"passed", "total"} or any(report.counts.get(key, 0) for report in loaded)
    }
    return {
        "schema": CI_SCHEMA,
        "result": "fail" if reasons else "pass",
        "incomplete": incomplete,
        "disposition": disposition,
        "reasons": list(dict.fromkeys(reasons)),
        "evidence_notes": ["Test journal unavailable or unverified."] if limited_evidence else [],
        "counts": {**counts, "reports": len(loaded)},
        "findings": findings,
        "known_failures": reviews,
        "known_failure_review": primary_review if not peer_mode else {},
        "regressions": regressions,
        "comparison": comparison,
        "since_comparison": since_result,
        "phases": dict(phases or {}),
        "provenance": current.metadata if current and not peer_mode else {},
        "results_sha256": current.result_digest if current and not peer_mode else None,
        "report_sha256": current.journal_digest if current and not peer_mode else None,
        "run_ids": known_run_ids(current.data.get("run_ids")) if current and not peer_mode else [],
    }
