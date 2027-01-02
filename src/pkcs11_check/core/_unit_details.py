"""Per-unit detail merging: grouping results by file, special-entry merges, unit status.

Moved verbatim from file_runner.py (god-module split, 2026-07-17).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Container, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from pkcs11_check.core._jsonl_extract import (
    _emit_external_provision_banner as _emit_external_provision_banner,
)
from pkcs11_check.core._jsonl_extract import (
    extract_coverage_from_jsonl as extract_coverage_from_jsonl,
)
from pkcs11_check.core._jsonl_extract import (
    extract_provisioning_from_jsonl as extract_provisioning_from_jsonl,
)
from pkcs11_check.core._jsonl_extract import (
    postprocess_jsonl_to_unified as postprocess_jsonl_to_unified,
)
from pkcs11_check.core._report_records import (
    _COMPLIANCE_NOTE_FIELDS as _COMPLIANCE_NOTE_FIELDS,
)
from pkcs11_check.core._report_records import (
    _DIAGNOSTIC_COUNTS as _DIAGNOSTIC_COUNTS,
)
from pkcs11_check.core._report_records import (
    _LOGICAL_SKIP_REASONS as _LOGICAL_SKIP_REASONS,
)
from pkcs11_check.core._report_records import (
    _LOGICAL_TEST_OUTCOMES as _LOGICAL_TEST_OUTCOMES,
)
from pkcs11_check.core._report_records import (
    _QUALITY_AUDIT_RECORD_FIELDS as _QUALITY_AUDIT_RECORD_FIELDS,
)
from pkcs11_check.core._report_records import (
    _build_detail_from_report_records as _build_detail_from_report_records,
)
from pkcs11_check.core._report_records import (
    _build_per_unit_details_from_record_map as _build_per_unit_details_from_record_map,
)
from pkcs11_check.core._report_records import (
    _build_per_unit_details_from_record_sources as _build_per_unit_details_from_record_sources,
)
from pkcs11_check.core._report_records import (
    _canonical_executions as _canonical_executions,
)
from pkcs11_check.core._report_records import (
    _compliance_notes_from_user_properties as _compliance_notes_from_user_properties,
)
from pkcs11_check.core._report_records import (
    _delete_unit_report_record_cache as _delete_unit_report_record_cache,
)
from pkcs11_check.core._report_records import (
    _extract_unit_report_records_from_jsonl as _extract_unit_report_records_from_jsonl,
)
from pkcs11_check.core._report_records import (
    _infer_unit_target_from_records as _infer_unit_target_from_records,
)
from pkcs11_check.core._report_records import (
    _iter_unit_report_record_chunks_from_jsonl as _iter_unit_report_record_chunks_from_jsonl,
)
from pkcs11_check.core._report_records import (
    _iter_unit_report_record_source as _iter_unit_report_record_source,
)
from pkcs11_check.core._report_records import (
    _load_cached_report_records_by_unit as _load_cached_report_records_by_unit,
)
from pkcs11_check.core._report_records import (
    _load_report_log_records as _load_report_log_records,
)
from pkcs11_check.core._report_records import _marker_is_wellformed
from pkcs11_check.core._report_records import (
    _ordered_report_record_units as _ordered_report_record_units,
)
from pkcs11_check.core._report_records import (
    _outcome_is_higher as _outcome_is_higher,
)
from pkcs11_check.core._report_records import (
    _reconcile_process_observations as _reconcile_process_observations,
)
from pkcs11_check.core._report_records import (
    _report_record_cache_dir as _report_record_cache_dir,
)
from pkcs11_check.core._report_records import (
    _report_record_cache_has_records as _report_record_cache_has_records,
)
from pkcs11_check.core._report_records import (
    _report_record_cache_path as _report_record_cache_path,
)
from pkcs11_check.core._report_records import (
    _ReportOwnerAliases as _ReportOwnerAliases,
)
from pkcs11_check.core._report_records import (
    _seed_missing_report_record_caches_from_jsonl as _seed_missing_report_record_caches_from_jsonl,
)
from pkcs11_check.core._report_records import (
    _unit_candidate_from_record as _unit_candidate_from_record,
)
from pkcs11_check.core._report_records import (
    _write_report_jsonl_from_record_map as _write_report_jsonl_from_record_map,
)
from pkcs11_check.core._report_records import (
    _write_report_jsonl_from_record_sources as _write_report_jsonl_from_record_sources,
)
from pkcs11_check.core._report_records import (
    _write_unit_report_record_cache as _write_unit_report_record_cache,
)
from pkcs11_check.core._report_records import (
    _write_unit_report_record_cache_from_jsonl_paths as _write_unit_report_record_cache_from_jsonl_paths,  # noqa: E501
)
from pkcs11_check.core._report_records import (
    extract_quality_report_records_from_jsonl as extract_quality_report_records_from_jsonl,
)
from pkcs11_check.core._report_records import (
    proved_zero_detail as proved_zero_detail,
)
from pkcs11_check.core._report_records import (
    rebase_occurrence_ids_for_merge as rebase_occurrence_ids_for_merge,
)
from pkcs11_check.core._report_records import (
    write_quality_json_report as write_quality_json_report,
)
from pkcs11_check.core._report_records import (
    write_report_jsonl as write_report_jsonl,
)
from pkcs11_check.core._run_state import (
    _DEFAULT_FINGERPRINT_ENV_KEYS as _DEFAULT_FINGERPRINT_ENV_KEYS,
)
from pkcs11_check.core._run_state import (
    _DEFAULT_FINGERPRINT_ENV_PREFIXES as _DEFAULT_FINGERPRINT_ENV_PREFIXES,
)
from pkcs11_check.core._run_state import (
    _FINGERPRINT_ENV_KEYS_ENV as _FINGERPRINT_ENV_KEYS_ENV,
)
from pkcs11_check.core._run_state import (
    _FINGERPRINT_ENV_PREFIXES_ENV as _FINGERPRINT_ENV_PREFIXES_ENV,
)
from pkcs11_check.core._run_state import (
    _POLICY_IGNORED_ENV_KEYS as _POLICY_IGNORED_ENV_KEYS,
)
from pkcs11_check.core._run_state import (
    _REDACTED_ENV_KEYS as _REDACTED_ENV_KEYS,
)
from pkcs11_check.core._run_state import (
    _backend_args_snapshot as _backend_args_snapshot,
)
from pkcs11_check.core._run_state import (
    _fingerprint_env as _fingerprint_env,
)
from pkcs11_check.core._run_state import (
    _fingerprint_env_selectors as _fingerprint_env_selectors,
)
from pkcs11_check.core._run_state import (
    _fingerprint_units as _fingerprint_units,
)
from pkcs11_check.core._run_state import (
    _load_available_mechanisms as _load_available_mechanisms,
)
from pkcs11_check.core._run_state import (
    _manifest_digest as _manifest_digest,
)
from pkcs11_check.core._run_state import (
    _path_snapshot as _path_snapshot,
)
from pkcs11_check.core._run_state import (
    _split_env_list as _split_env_list,
)
from pkcs11_check.core._run_state import (
    build_policy_fingerprint as build_policy_fingerprint,
)
from pkcs11_check.core._run_state import (
    build_state_fingerprint as build_state_fingerprint,
)
from pkcs11_check.core._run_state import (
    load_run_state as load_run_state,
)
from pkcs11_check.core._run_state import (
    save_run_state as save_run_state,
)
from pkcs11_check.core._run_state import (
    units_remaining_for_resume as units_remaining_for_resume,
)
from pkcs11_check.core._run_units import (
    _DETAIL_COUNT_KEYS as _DETAIL_COUNT_KEYS,
)
from pkcs11_check.core._run_units import (
    _DISABLE_COLLECTION_PROBES_ENV as _DISABLE_COLLECTION_PROBES_ENV,
)
from pkcs11_check.core._run_units import (
    _RESUME_COMPLETE_STATUSES as _RESUME_COMPLETE_STATUSES,
)
from pkcs11_check.core._run_units import (
    _SPECIAL_DETAIL_OUTCOMES as _SPECIAL_DETAIL_OUTCOMES,
)
from pkcs11_check.core._run_units import (
    _TIMEOUT_RETURN_CODE as _TIMEOUT_RETURN_CODE,
)
from pkcs11_check.core._run_units import (
    RECORDS_LOST as RECORDS_LOST,
)
from pkcs11_check.core._run_units import (
    UNIT_STATUS_PRIORITY as UNIT_STATUS_PRIORITY,
)
from pkcs11_check.core._run_units import (
    BackendIsolationPolicy as BackendIsolationPolicy,
)
from pkcs11_check.core._run_units import (
    CrashStatus as CrashStatus,
)
from pkcs11_check.core._run_units import (
    FileRunResult as FileRunResult,
)
from pkcs11_check.core._run_units import (
    FileRunState as FileRunState,
)
from pkcs11_check.core._run_units import (
    IsolatedReportConfig as IsolatedReportConfig,
)
from pkcs11_check.core._run_units import (
    IsolationGranularity as IsolationGranularity,
)
from pkcs11_check.core._run_units import (
    RunnerGranularity as RunnerGranularity,
)
from pkcs11_check.core._run_units import (
    _absolute_nodeid as _absolute_nodeid,
)
from pkcs11_check.core._run_units import (
    _empty_counts as _empty_counts,
)
from pkcs11_check.core._run_units import (
    _extract_option_value as _extract_option_value,
)
from pkcs11_check.core._run_units import (
    _flatten_longrepr as _flatten_longrepr,
)
from pkcs11_check.core._run_units import (
    _state_summary as _state_summary,
)
from pkcs11_check.core._run_units import (
    _unit_file_key as _unit_file_key,
)
from pkcs11_check.core._run_units import (
    normalize_policy_file_key as normalize_policy_file_key,
)
from pkcs11_check.core._unit_discovery import (
    _collection_args as _collection_args,
)
from pkcs11_check.core._unit_discovery import (
    _markers_by_file as _markers_by_file,
)
from pkcs11_check.core._unit_discovery import (
    _validate_pytest_target_exists as _validate_pytest_target_exists,
)
from pkcs11_check.core._unit_discovery import (
    collect_pytest_nodeids as collect_pytest_nodeids,
)
from pkcs11_check.core._unit_discovery import (
    discover_auto_isolation_units as discover_auto_isolation_units,
)
from pkcs11_check.core._unit_discovery import (
    discover_pytest_units as discover_pytest_units,
)
from pkcs11_check.core._unit_discovery import (
    file_forces_file_isolation as file_forces_file_isolation,
)
from pkcs11_check.core._unit_discovery import (
    file_isolation_mode as file_isolation_mode,
)
from pkcs11_check.core._unit_discovery import (
    load_isolation_policy as load_isolation_policy,
)
from pkcs11_check.core._unit_discovery import (
    load_promoted_files as load_promoted_files,
)
from pkcs11_check.core._unit_discovery import (
    save_isolation_policy as save_isolation_policy,
)
from pkcs11_check.core._unit_discovery import (
    validate_subprocess_per_test_expansion as validate_subprocess_per_test_expansion,
)
from pkcs11_check.core.crash_codes import death_text, is_crash_returncode, is_external_kill
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.pytest_settings import settings_for
from pkcs11_check.core.report_log import _ISOLATED_UNIT_REPORT_TYPE, records_of_types
from pkcs11_check.core.test_selection import extract_required_mechanisms
from pkcs11_check.core.test_selection import (
    write_deselect_file as write_deselect_file,
)
from pkcs11_check.refused_cleanups import IN_DETAIL


def _group_results_by_file(
    results: list[FileRunResult],
    details: dict[str, dict[str, Any]],
    *,
    owner_aliases: _ReportOwnerAliases | None = None,
) -> list[tuple[str, list[FileRunResult], dict[str, Any]]]:
    """Group results into file-level aggregates for the unified report.

    If all results are already file-level (no ``::`` in targets), returns
    them ungrouped.  Otherwise, groups test-level results by their file
    prefix and merges counts/tests from *details*.
    """
    has_test_level = any("::" in r.target for r in results)
    if not has_test_level and owner_aliases is None:
        return [(r.target, [r], details.get(r.target, {})) for r in results]

    groups: dict[str, list[FileRunResult]] = {}
    order: list[str] = []
    for result in results:
        file_key = (
            owner_aliases.file_identity(result.target) if owner_aliases is not None else None
        ) or result.target.split("::", 1)[0]
        if file_key not in groups:
            groups[file_key] = []
            order.append(file_key)
        groups[file_key].append(result)

    out: list[tuple[str, list[FileRunResult], dict[str, Any]]] = []
    for file_key in order:
        file_results = groups[file_key]
        file_target = (
            owner_aliases.report_target(file_key) if owner_aliases is not None else None
        ) or file_results[0].target.split("::", 1)[0]
        merged_counts: dict[str, int] = _empty_counts()
        merged_tests: list[dict[str, Any]] = []
        merged_compliance_notes: list[dict[str, Any]] = []
        merged_refused: list[dict[str, Any]] = []
        merged_skip_reasons: dict[str, int] = {}
        merged_executions: list[dict[str, Any]] = []
        merged_logical_outcomes: dict[str, str] = {}
        merged_logical_skip_reasons: dict[str, str] = {}
        additive_counts = _empty_counts()
        has_logical_metadata = False
        merged_incomplete = False
        merged_diagnostic_damage = False
        merged_harness_error = False
        merged_incomplete_files: set[str] = set()
        file_skip = False
        for r in file_results:
            detail = _copy_detail(details.get(r.target, {}))
            raw_logical_outcomes = detail.get(_LOGICAL_TEST_OUTCOMES)
            raw_diagnostic_counts = detail.get(_DIAGNOSTIC_COUNTS)
            represented_counts = _empty_counts()
            if isinstance(raw_logical_outcomes, Mapping):
                has_logical_metadata = True
                raw_skip_reasons = detail.get(_LOGICAL_SKIP_REASONS)
                if not raw_logical_outcomes and not raw_skip_reasons:
                    # Empty-logical details (proved-zero markers) carry
                    # their skip evidence directly; the derivation below
                    # would yield nothing and drop it (tier-1 F7).
                    for reason, count in detail.get("skip_reasons", {}).items():
                        merged_skip_reasons[reason] = merged_skip_reasons.get(reason, 0) + count
                for raw_nodeid, raw_outcome in raw_logical_outcomes.items():
                    if not isinstance(raw_nodeid, str) or not isinstance(raw_outcome, str):
                        continue
                    if raw_outcome in represented_counts:
                        represented_counts[raw_outcome] += 1
                    logical_nodeid = (
                        owner_aliases.canonical_nodeid(raw_nodeid)
                        if owner_aliases is not None
                        else None
                    ) or normalize_nodeid(_absolute_nodeid(file_key, raw_nodeid))
                    if _outcome_is_higher(raw_outcome, merged_logical_outcomes.get(logical_nodeid)):
                        merged_logical_outcomes[logical_nodeid] = raw_outcome
                        if (
                            raw_outcome == "skipped"
                            and isinstance(raw_skip_reasons, Mapping)
                            and isinstance(raw_skip_reasons.get(raw_nodeid), str)
                        ):
                            merged_logical_skip_reasons[logical_nodeid] = raw_skip_reasons[
                                raw_nodeid
                            ]
                        else:
                            merged_logical_skip_reasons.pop(logical_nodeid, None)
                if isinstance(raw_diagnostic_counts, Mapping):
                    for key in additive_counts:
                        value = raw_diagnostic_counts.get(key, 0)
                        if isinstance(value, int):
                            additive_counts[key] += value
                            represented_counts[key] += value
            else:
                for reason, count in detail.get("skip_reasons", {}).items():
                    merged_skip_reasons[reason] = merged_skip_reasons.get(reason, 0) + count

            for key in additive_counts:
                value = detail.get("counts", {}).get(key, 0)
                if isinstance(value, int):
                    additive_counts[key] += max(value - represented_counts[key], 0)
            merged_tests.extend(detail.get("tests", []))
            merged_compliance_notes.extend(detail.get("compliance_notes", []))
            merged_refused.extend(detail.get(IN_DETAIL, []))
            raw_executions = detail.get("executions")
            if isinstance(raw_executions, list):
                # Details joined here are disjoint attempts by construction, so
                # equal rows across sides are distinct occurrences that must
                # both survive with continued occurrence order (never deduped
                # as overlap). Consistency-only: production builders regroup
                # executions from raw details (see _canonical_unit_executions),
                # never from this merged copy.
                merged_executions = rebase_occurrence_ids_for_merge(
                    merged_executions,
                    [item for item in raw_executions if isinstance(item, Mapping)],
                )
            if detail.get("file_skip"):
                file_skip = True
            if detail.get("incomplete") is True:
                merged_incomplete = True
            if detail.get("diagnostic_damage") is True:
                merged_diagnostic_damage = True
            if detail.get("harness_error") is True:
                merged_harness_error = True
            incomplete_files = detail.get("incomplete_files")
            if isinstance(incomplete_files, list):
                merged_incomplete_files.update(
                    file_part for file_part in incomplete_files if isinstance(file_part, str)
                )
        merged_counts.update(additive_counts)
        for outcome in merged_logical_outcomes.values():
            if outcome in merged_counts:
                merged_counts[outcome] += 1
        for nodeid, reason in merged_logical_skip_reasons.items():
            if merged_logical_outcomes.get(nodeid) == "skipped":
                merged_skip_reasons[reason] = merged_skip_reasons.get(reason, 0) + 1
        merged_detail: dict[str, Any] = {"counts": merged_counts, "tests": merged_tests}
        if has_logical_metadata:
            merged_detail[_LOGICAL_TEST_OUTCOMES] = merged_logical_outcomes
            merged_detail[_DIAGNOSTIC_COUNTS] = additive_counts
            merged_detail[_LOGICAL_SKIP_REASONS] = merged_logical_skip_reasons
        if merged_compliance_notes:
            merged_detail["compliance_notes"] = merged_compliance_notes
        if merged_refused:
            merged_detail[IN_DETAIL] = merged_refused
        if merged_skip_reasons:
            merged_detail["skip_reasons"] = merged_skip_reasons
        if file_skip:
            merged_detail["file_skip"] = True
        if merged_incomplete:
            merged_detail["incomplete"] = True
        if merged_diagnostic_damage:
            merged_detail["diagnostic_damage"] = True
        if merged_harness_error:
            merged_detail["harness_error"] = True
        if merged_incomplete_files:
            merged_detail["incomplete_files"] = sorted(merged_incomplete_files)
        if merged_executions:
            merged_detail["executions"] = _canonical_executions(merged_executions)
        out.append((file_target, file_results, merged_detail))
    return out


def _copy_detail(detail: Mapping[str, Any] | None) -> dict[str, Any]:
    counts = _empty_counts()
    tests: list[dict[str, Any]] = []
    compliance_notes: list[dict[str, Any]] = []
    skip_reasons: dict[str, int] = {}
    executions: list[dict[str, Any]] = []
    logical_outcomes: dict[str, str] | None = None
    diagnostic_counts: dict[str, int] | None = None
    logical_skip_reasons: dict[str, str] | None = None

    if isinstance(detail, Mapping):
        raw_counts = detail.get("counts")
        if isinstance(raw_counts, Mapping):
            for key in counts:
                value = raw_counts.get(key, 0)
                if isinstance(value, int):
                    counts[key] = value
        raw_tests = detail.get("tests")
        if isinstance(raw_tests, list):
            tests = [dict(item) for item in raw_tests if isinstance(item, Mapping)]
        raw_compliance_notes = detail.get("compliance_notes")
        if isinstance(raw_compliance_notes, list):
            compliance_notes = [
                dict(item) for item in raw_compliance_notes if isinstance(item, Mapping)
            ]
        raw_skip_reasons = detail.get("skip_reasons")
        if isinstance(raw_skip_reasons, Mapping):
            skip_reasons = {
                str(reason): int(count)
                for reason, count in raw_skip_reasons.items()
                if isinstance(count, int)
            }
        raw_executions = detail.get("executions")
        if isinstance(raw_executions, list):
            executions = [dict(item) for item in raw_executions if isinstance(item, Mapping)]
        else:
            executions = []
        raw_logical_outcomes = detail.get(_LOGICAL_TEST_OUTCOMES)
        if isinstance(raw_logical_outcomes, Mapping):
            logical_outcomes = {
                str(nodeid): str(outcome)
                for nodeid, outcome in raw_logical_outcomes.items()
                if isinstance(nodeid, str) and isinstance(outcome, str)
            }
        raw_diagnostic_counts = detail.get(_DIAGNOSTIC_COUNTS)
        if isinstance(raw_diagnostic_counts, Mapping):
            diagnostic_counts = _empty_counts()
            for key in diagnostic_counts:
                value = raw_diagnostic_counts.get(key, 0)
                if isinstance(value, int):
                    diagnostic_counts[key] = value
        raw_logical_skip_reasons = detail.get(_LOGICAL_SKIP_REASONS)
        if isinstance(raw_logical_skip_reasons, Mapping):
            logical_skip_reasons = {
                str(nodeid): str(reason)
                for nodeid, reason in raw_logical_skip_reasons.items()
                if isinstance(nodeid, str) and isinstance(reason, str)
            }

    copied: dict[str, Any] = {"counts": counts, "tests": tests}
    if compliance_notes:
        copied["compliance_notes"] = compliance_notes
    if isinstance(detail, Mapping) and detail.get(IN_DETAIL):
        copied[IN_DETAIL] = [dict(entry) for entry in detail[IN_DETAIL]]
    if skip_reasons:
        copied["skip_reasons"] = skip_reasons
    if executions:
        copied["executions"] = executions
    if logical_outcomes is not None:
        copied[_LOGICAL_TEST_OUTCOMES] = logical_outcomes
    if diagnostic_counts is not None:
        copied[_DIAGNOSTIC_COUNTS] = diagnostic_counts
    if logical_skip_reasons is not None:
        copied[_LOGICAL_SKIP_REASONS] = logical_skip_reasons
    if isinstance(detail, Mapping) and detail.get("file_skip"):
        copied["file_skip"] = True
    if isinstance(detail, Mapping) and detail.get("incomplete") is True:
        copied["incomplete"] = True
    if isinstance(detail, Mapping) and detail.get("diagnostic_damage") is True:
        copied["diagnostic_damage"] = True
    if isinstance(detail, Mapping) and isinstance(detail.get("diagnostic_damage_files"), list):
        copied["diagnostic_damage_files"] = [
            str(part) for part in detail["diagnostic_damage_files"] if isinstance(part, str)
        ]
    if isinstance(detail, Mapping) and detail.get("harness_error") is True:
        copied["harness_error"] = True
    if isinstance(detail, Mapping) and isinstance(detail.get("incomplete_files"), list):
        copied["incomplete_files"] = [
            str(file_part) for file_part in detail["incomplete_files"] if isinstance(file_part, str)
        ]
    return copied


def _merge_attempt_details(
    prior: Mapping[str, Any] | None,
    current: Mapping[str, Any],
    *,
    unit: str,
) -> dict[str, Any]:
    """Merge retry details while keeping one conservative logical outcome."""
    if prior is None:
        return _copy_detail(current)

    merged = _copy_detail(prior)
    source = _copy_detail(current)
    logical_outcomes: dict[str, str] = {}
    logical_skip_reasons: dict[str, str] = {}
    diagnostic_counts = _empty_counts()
    has_logical_metadata = any(
        isinstance(detail.get(_LOGICAL_TEST_OUTCOMES), Mapping) for detail in (merged, source)
    )

    if has_logical_metadata:
        file_key = normalize_nodeid(unit.split("::", 1)[0])
        for detail in (merged, source):
            represented_counts = _empty_counts()
            raw_outcomes = detail.get(_LOGICAL_TEST_OUTCOMES)
            raw_skip_reasons = detail.get(_LOGICAL_SKIP_REASONS)
            if isinstance(raw_outcomes, Mapping):
                for raw_nodeid, outcome in raw_outcomes.items():
                    if not isinstance(raw_nodeid, str) or not isinstance(outcome, str):
                        continue
                    if outcome in represented_counts:
                        represented_counts[outcome] += 1
                    nodeid = normalize_nodeid(_absolute_nodeid(file_key, raw_nodeid))
                    if _outcome_is_higher(outcome, logical_outcomes.get(nodeid)):
                        logical_outcomes[nodeid] = outcome
                        if (
                            outcome == "skipped"
                            and isinstance(raw_skip_reasons, Mapping)
                            and isinstance(raw_skip_reasons.get(raw_nodeid), str)
                        ):
                            logical_skip_reasons[nodeid] = raw_skip_reasons[raw_nodeid]
                        else:
                            logical_skip_reasons.pop(nodeid, None)
            raw_diagnostic_counts = detail.get(_DIAGNOSTIC_COUNTS)
            if isinstance(raw_diagnostic_counts, Mapping):
                for outcome in diagnostic_counts:
                    value = raw_diagnostic_counts.get(outcome, 0)
                    if isinstance(value, int):
                        diagnostic_counts[outcome] += value
                        represented_counts[outcome] += value
            raw_counts = detail.get("counts")
            if isinstance(raw_counts, Mapping):
                for outcome in diagnostic_counts:
                    value = raw_counts.get(outcome, 0)
                    if isinstance(value, int):
                        diagnostic_counts[outcome] += max(value - represented_counts[outcome], 0)

        counts = dict(diagnostic_counts)
        for outcome in logical_outcomes.values():
            if outcome in counts:
                counts[outcome] += 1
        merged["counts"] = counts
        merged[_LOGICAL_TEST_OUTCOMES] = logical_outcomes
        merged[_DIAGNOSTIC_COUNTS] = diagnostic_counts
        merged[_LOGICAL_SKIP_REASONS] = logical_skip_reasons
        skip_reasons: dict[str, int] = {}
        for nodeid, reason in logical_skip_reasons.items():
            if logical_outcomes.get(nodeid) == "skipped":
                skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
        if skip_reasons:
            merged["skip_reasons"] = skip_reasons
        else:
            merged.pop("skip_reasons", None)
    else:
        for outcome, value in source["counts"].items():
            merged["counts"][outcome] += value
        for reason, count in source.get("skip_reasons", {}).items():
            merged.setdefault("skip_reasons", {})[reason] = (
                merged.get("skip_reasons", {}).get(reason, 0) + count
            )

    merged["tests"].extend(source["tests"])
    if source.get("compliance_notes"):
        merged.setdefault("compliance_notes", []).extend(source["compliance_notes"])
    if source.get(IN_DETAIL):
        merged.setdefault(IN_DETAIL, []).extend(source[IN_DETAIL])
    source_executions = source.get("executions")
    if isinstance(source_executions, list):
        prior_executions = merged.get("executions")
        # Fresh retry details are disjoint attempts by construction: equal
        # rows across sides are distinct occurrences that must both survive
        # with continued occurrence order (never deduped as overlap).
        merged["executions"] = rebase_occurrence_ids_for_merge(
            prior_executions if isinstance(prior_executions, list) else [],
            [item for item in source_executions if isinstance(item, Mapping)],
        )
    for flag in ("file_skip", "incomplete", "harness_error", "diagnostic_damage"):
        if source.get(flag) is True:
            merged[flag] = True
    incomplete_files = {
        file_part
        for detail in (merged, source)
        for file_part in detail.get("incomplete_files", [])
        if isinstance(file_part, str)
    }
    if incomplete_files:
        merged["incomplete_files"] = sorted(incomplete_files)
    damage_files = {
        file_part
        for detail in (merged, source)
        for file_part in detail.get("diagnostic_damage_files", [])
        if isinstance(file_part, str)
    }
    if damage_files:
        merged["diagnostic_damage_files"] = sorted(damage_files)
    return merged


def _increment_diagnostic_count(detail: dict[str, Any], outcome: str) -> None:
    detail.setdefault("counts", _empty_counts())[outcome] += 1
    if isinstance(detail.get(_LOGICAL_TEST_OUTCOMES), Mapping):
        diagnostic_counts = detail.setdefault(_DIAGNOSTIC_COUNTS, _empty_counts())
        diagnostic_counts[outcome] = diagnostic_counts.get(outcome, 0) + 1


def _ensure_timeout_recorded(detail: dict[str, Any] | None, unit: str) -> dict[str, Any]:
    """Guarantee a timed-out file keeps at least one timeout in its counts.

    Used on the timeout-retry success path: when a file timed out but the
    timeout could not be attributed to a specific test (no culprit, or the
    culprit passed in isolation) and the remaining tests then pass, the unit
    would otherwise be recorded as ``passed`` and the hang would vanish from the
    summary. This records an unattributed *file-level* timeout so a green retry
    never hides a real timeout (review finding R3).

    Idempotent: if a timeout is already counted (e.g. a confirmed culprit
    already added one) the detail is returned with only its structure
    normalized — never a second, double-counted timeout.
    """
    result: dict[str, Any] = detail if detail is not None else {}
    counts = result.setdefault("counts", _empty_counts())
    tests = result.setdefault("tests", [])
    if counts.get("timeout", 0) == 0:
        tests.append(
            {
                "nodeid": unit,
                "outcome": "timeout",
                "longrepr": (
                    "file timed out; cause not attributable to a single test "
                    "(remaining tests passed on retry after deselection)"
                ),
            }
        )
        _increment_diagnostic_count(result, "timeout")
    return result


def _synthetic_file_skip_detail(
    unit: str,
    reason: str,
    pytest_args: list[str],
    env: Mapping[str, str],
    *,
    disabled_nodeids: set[str] | None = None,
    known_tests: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Build counted skip detail for a file skipped before pytest execution.

    ``known_tests`` are the enabled tests of the unit as the collection of the run found them.
    They are counted without another collection if nothing can choose others for a test process.

    Collection failures propagate (typed refusal and plain failure
    alike): an uncollectable unit has an UNKNOWN count, and the
    scheduler -- not this counter -- owns the unknown-count
    disposition. An empty collection is proved zero (deselect-all or
    an empty file), never an invented single skip.

    The count is WORKER-effective: the unit's disabled ids ride the
    SAME deselect file the worker child would get, the helper env
    carries the SAME `-p` pins with plugin autoload disabled, and
    ambient PYTEST_ADDOPTS plus repo addopts apply identically -- so
    the helper collection selects EXACTLY what the worker would
    (tier-1 F5; tier-2 #3 corrected the earlier "neither pins `-p`"
    claim, which had checked argv only and missed the env pins).
    """
    if known_tests is not None and _only_own_settings(unit, pytest_args, env):
        return _counted_file_skip(reason, len(known_tests))

    # Deferred import: file_runner imports this module (cycle).
    from pkcs11_check.core.file_runner import _subprocess_plugin_env as _subprocess_plugin_env

    # Tier-2 R2: the unit-child flag stays set (worker-identical). It arms
    # per-item timeout timers that never fire under --collect-only and
    # suppresses a per-child git shell-out; dropping it would let
    # flag-conditional plugins select differently than the worker.
    collect_env = _subprocess_plugin_env(dict(env), unit)
    collect_env[_DISABLE_COLLECTION_PROBES_ENV] = "1"
    deselect_path = None
    if disabled_nodeids:
        deselect_path = write_deselect_file(disabled_nodeids)
        collect_env["PKCS11_CHECK_DESELECT_FILE"] = str(deselect_path)
    try:
        nodeids = collect_pytest_nodeids(
            [unit], pytest_args, env=collect_env, worker_effective=True
        )
    finally:
        if deselect_path is not None:
            deselect_path.unlink(missing_ok=True)

    return _counted_file_skip(reason, len(nodeids))


def _only_own_settings(unit: str, pytest_args: Sequence[str], env: Mapping[str, str]) -> bool:
    """Whether neither a project nor the environment can bring options or a plugin."""
    own = settings_for([unit])
    return bool(own) and set(own) <= set(pytest_args) and not env.get("PYTEST_ADDOPTS")


def _counted_file_skip(reason: str, skipped: int) -> dict[str, Any]:
    if not skipped:
        return proved_zero_detail(reason)
    counts = _empty_counts()
    counts["skipped"] = skipped
    return {
        "counts": counts,
        "tests": [],
        "skip_reasons": {reason: skipped},
        "file_skip": True,
    }


def _special_test_entry_from_result(result: FileRunResult) -> dict[str, Any] | None:
    status = result.status
    if result.status == "escalated":
        status = _effective_unit_status([result])
    if status not in {"crashed", "timeout", "crash_limited"} or (
        "::" not in result.target and result.status != "escalated"
    ):
        return None

    entry: dict[str, Any] = {
        "nodeid": result.target,
        "outcome": status,
        "duration": result.duration_s,
    }
    flat = result.stderr.strip() or result.stdout.strip()
    if status == "crashed" and is_external_kill(result.returncode):
        # The code tells the report that the module did not crash.
        entry["returncode"] = result.returncode
        flat = f"The test process {death_text(result.returncode)}.\n{flat}".rstrip()
    if not flat and status == "crash_limited":
        flat = "abandoned: per-file crash limit reached"
    if flat:
        entry["longrepr"] = flat
    if result.stdout.strip():
        entry["stdout"] = result.stdout
    if result.stderr.strip():
        entry["stderr"] = result.stderr
    return entry


def _is_found_inside(entry: Mapping[str, Any], detail: Mapping[str, Any]) -> bool:
    """Whether ``detail`` of a class or function unit has its crash at a test inside it.

    Or at the file, if the process died after its last test.
    """
    file, _, selector = str(entry["nodeid"]).partition("::")

    def tells_it(nodeid: str) -> bool:
        inside = nodeid.partition("::")[2].startswith((f"{selector}::", f"{selector}["))
        return inside or nodeid == file

    return bool(selector) and any(
        record.get("outcome") == entry["outcome"] and tells_it(str(record.get("nodeid", "")))
        for record in detail.get("tests", ())
    )


def _special_entry_matches(
    record: Mapping[str, Any], nodeid: str, outcome: str, evidence_type: str
) -> bool:
    """Return whether a stored record and an incoming entry describe one event.

    (nodeid, outcome) is the event identity; evidence_type is provenance, and
    entries rebuilt from durable JSONL lack it while their in-memory twins
    carry it. A missing type therefore matches anything -- but two PRESENT
    types must agree, else distinct evidence (provider-crash vs harness for
    the same marker) would collapse into one entry.
    """
    if str(record.get("nodeid", "")) != nodeid:
        return False
    if str(record.get("outcome", "")) != outcome:
        return False
    record_evidence = str(record.get("evidence_type", ""))
    if record_evidence and evidence_type and record_evidence != evidence_type:
        return False
    return True


def _merge_special_entries_into_detail(
    detail: Mapping[str, Any] | None,
    entries: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    merged = _copy_detail(detail)

    for entry in entries:
        nodeid = str(entry.get("nodeid", "")).strip()
        outcome = str(entry.get("outcome", "")).strip()
        if not nodeid or not outcome:
            continue
        evidence_type = str(entry.get("evidence_type", ""))
        match = next(
            (
                record
                for record in merged["tests"]
                if isinstance(record, dict)
                and _special_entry_matches(record, nodeid, outcome, evidence_type)
            ),
            None,
        )
        if match is not None:
            for field, value in entry.items():
                if field not in match:
                    match[field] = value
            continue
        merged["tests"].append(dict(entry))
        if outcome in {"crashed", "timeout", "crash_limited", "failed", "error"}:
            _increment_diagnostic_count(merged, outcome)

    return merged


def one_result_per_test(detail: Mapping[str, Any]) -> dict[str, Any]:
    """Count a test whose process crashed or hung once: as that crash or hang.

    Such a test can have other results: it had passed when the process died in its teardown, or
    it ran again alone. They stay with the entry of the crash, as ``other_results``. A failure of
    our own is no result of the test and stays an entry. ``detail`` is of one file or a part of it.
    """
    merged = _copy_detail(detail)

    def name(nodeid: object) -> str:  # a file has more than one spelling
        return str(nodeid).partition("::")[2]

    def results_of(test: str) -> list[dict[str, Any]]:
        return [
            entry
            for entry in merged["tests"]
            if name(entry.get("nodeid")) == test
            and entry.get("outcome") in merged["counts"]
            and entry.get("evidence_type") != "harness"
        ]

    logical = merged.get(_LOGICAL_TEST_OUTCOMES, {})
    skip_reasons = merged.get(_LOGICAL_SKIP_REASONS, {})
    in_log = {name(nodeid): (nodeid, outcome) for nodeid, outcome in logical.items()}
    dead = dict.fromkeys(
        name(entry.get("nodeid"))
        for entry in merged["tests"]
        if entry.get("outcome") in _DEATHS and entry.get("evidence_type") != "harness"
    )
    for test in dead:
        if not test or any(each.startswith((f"{test}::", f"{test}[")) for each in in_log):
            continue  # the process of a file, class or function
        entries = results_of(test)
        # A crash says more than a hang.
        kept = min(entries, key=lambda entry: _DEATHS.get(entry["outcome"], 2))
        others = [entry for entry in entries if entry is not kept]
        # Each death has a count of its own, and all that the log says has one together.
        counted = [entry["outcome"] for entry in others if entry["outcome"] in _DEATHS]
        nodeid, outcome = in_log.get(test, ("", ""))
        if outcome and outcome not in {e["outcome"] for e in entries if e["outcome"] in _DEATHS}:
            counted.append(outcome)
            if outcome not in {entry["outcome"] for entry in others}:
                others.append({"outcome": outcome})
            if outcome == "skipped" and (reason := skip_reasons.pop(nodeid, None)) is not None:
                reasons = merged.get("skip_reasons", {})
                reasons[reason] = reasons.get(reason, 1) - 1
                merged["skip_reasons"] = {text: n for text, n in reasons.items() if n > 0}
        for other in counted:
            merged["counts"][other] = max(merged["counts"][other] - 1, 0)
        if others:
            merged["tests"] = [
                entry for entry in merged["tests"] if not any(entry is each for each in others)
            ]
            kept["other_results"] = [
                {key: value for key, value in other.items() if key != "nodeid"} for other in others
            ]
            for other in others:
                if text := str(other.get("longrepr") or ""):
                    kept["longrepr"] = (
                        f"{kept.get('longrepr', '')}\n\nThe test also "
                        f"{_VERBS.get(other['outcome'], other['outcome'])}: "
                        f"{text}"
                    ).lstrip()
    return merged


_DEATHS = {"crashed": 0, "timeout": 1}
_VERBS = {"crashed": "crashed", "timeout": "timed out", "error": "had an error"}


def _overall_unit_status(file_results: list[FileRunResult]) -> str:
    seen = {result.status for result in file_results}
    for status in UNIT_STATUS_PRIORITY:
        if status in seen:
            return status
    return file_results[0].status


def _effective_unit_status(
    file_results: Sequence[FileRunResult], counts: Mapping[str, int] | None = None
) -> str:
    """Return the report status, retaining an escalated crash/timeout trigger.

    ``escalated`` is a resume-control marker kept in durable state.  A grouped
    report may also contain passing per-test children, so the trigger's exit
    code must still win at the reporting boundary.
    """
    results = list(file_results)
    status = _overall_unit_status(results)
    outer_deaths: set[str] = set()
    for result in file_results:
        if "::" not in result.target and result.status in {"crashed", "timeout"}:
            outer_deaths.add(result.status)
            continue
        # The runner records escalation only for the crash/timeout trigger of a
        # unit with several tests: a file, class or function.
        if result.status != "escalated":
            continue
        if result.returncode == _TIMEOUT_RETURN_CODE:
            outer_deaths.add("timeout")
        elif is_crash_returncode(result.returncode):
            outer_deaths.add("crashed")
        elif "::" not in result.target:
            status = "escalated"
    if outer_deaths:
        return next(candidate for candidate in UNIT_STATUS_PRIORITY if candidate in outer_deaths)
    return _status_with_detail_counts(status, counts)


def _status_with_detail_counts(status: str, counts: Mapping[str, int] | None) -> str:
    if not counts:
        return status
    if (
        status in {"escalated", "crash_limited"}
        and counts.get("error", 0) > 0
        and not any(counts.get(outcome, 0) > 0 for outcome in ("timeout", "crashed", "failed"))
    ):
        return status
    candidates = {status}
    candidates.update(
        outcome for outcome in ("timeout", "crashed", "failed") if counts.get(outcome, 0) > 0
    )
    if counts.get("error", 0) > 0:
        candidates.add("failed")
    return next(
        (candidate for candidate in UNIT_STATUS_PRIORITY if candidate in candidates),
        status,
    )


def _final_state_exit_code(
    state: FileRunState,
    existing_exit_code: int,
    per_unit_details: Mapping[str, Mapping[str, Any]] | None = None,
    units_incomplete: bool = False,
) -> int:
    """Keep infrastructure codes and reject any non-green durable result state.

    ``units_incomplete`` carries the built report's incomplete flag (a run
    must not exit 0 while reporting incomplete). Unlike recorded provider
    findings it never downgrades harness codes: incompleteness usually
    accompanies the harness failure itself, so it only ever flips 0 to 1.
    """
    results = getattr(state, "results", [])

    def has_provider_finding(result: FileRunResult) -> bool:
        if result.status in {"crashed", "timeout", "escalated", "crash_limited"}:
            return True
        detail = per_unit_details.get(result.target) if per_unit_details is not None else None
        counts = detail.get("counts") if isinstance(detail, Mapping) else None
        if isinstance(counts, Mapping) and any(
            int(counts.get(outcome, 0) or 0) > 0 for outcome in ("failed", "crashed", "timeout")
        ):
            return True
        return result.status == "failed" and result.returncode not in {2, 3, 4}

    if any(has_provider_finding(result) for result in results):
        return 1
    if existing_exit_code >= 2:
        return existing_exit_code
    if any(result.returncode in {2, 3, 4} for result in results):
        return 2
    if results and all(result.status == "empty" for result in results):
        detail_has_tests = False
        for detail in (per_unit_details or {}).values():
            counts = detail.get("counts") if isinstance(detail, Mapping) else None
            if isinstance(counts, Mapping) and any(
                int(counts.get(outcome, 0) or 0) > 0
                for outcome in ("passed", "failed", "skipped", "xfailed", "xpassed")
            ):
                detail_has_tests = True
                break
        if not detail_has_tests:
            return 2
    if units_incomplete or any(
        not result.completion_verified or result.status not in {"passed", "empty"}
        for result in results
    ):
        return max(existing_exit_code, 1)
    return existing_exit_code


def _records_reach_the_end(path: Path) -> bool:
    """Whether the saved records of a unit go on to the end of its last pytest session."""
    ended = False
    try:
        with path.open("rb") as lines:
            for _line, kind, record in records_of_types(
                lines, "SessionStart", "TestReport", "SessionFinish", _ISOLATED_UNIT_REPORT_TYPE
            ):
                if kind == _ISOLATED_UNIT_REPORT_TYPE:
                    # A file that was skipped as a whole has no session.
                    ended = ended or (record is not None and _marker_is_wellformed(record))
                elif kind:
                    ended = kind == "SessionFinish"
    except OSError:
        return False
    return ended


def mark_cut_records(
    state: FileRunState,
    state_file: Path,
    details: dict[str, dict[str, Any]],
    *,
    ran_now: Container[str] = (),
) -> list[str]:
    """Mark the units of an earlier run whose saved records are cut or gone.

    What is left of them is reported, but nobody knows what else the tests showed. A unit that
    an interrupt cut off runs again, and it is marked all the same: see `find_lost_records`.
    """
    cut = [
        result.target
        for result in state.results
        if result.target not in ran_now
        and result.status in {"passed", "failed"}
        and result.completion_verified
        and not result.cut_off
        and result.target not in state.report_records_by_unit
        and not _records_reach_the_end(_report_record_cache_path(state_file, result.target))
    ]
    lost = [unit for unit, size in state.interrupted.items() if size == RECORDS_LOST]
    cut = list(dict.fromkeys([*cut, *lost]))
    for unit in cut:
        details[unit] = {**details.get(unit, {}), "incomplete": True}
    return cut


def _size_of_records(state_file: Path, unit: str) -> int:
    try:
        return _report_record_cache_path(state_file, unit).stat().st_size
    except OSError:
        return 0


def note_interrupted_units(
    state: FileRunState, state_file: Path, details: Mapping[str, Mapping[str, Any]]
) -> None:
    """Remember how many records there are of each unit that an interrupt cut off.

    Such a unit has no final result, so only its records tell what its tests showed so far.
    """
    ended = {result.target for result in state.results if not result.cut_off}
    state.interrupted = {
        unit: size
        for unit, size in state.interrupted.items()
        if size == RECORDS_LOST or unit not in ended
    }
    for unit in state.units:
        tests_ended = any((details.get(unit, {}).get("counts") or {}).values())
        if unit not in ended and tests_ended and state.interrupted.get(unit) != RECORDS_LOST:
            state.interrupted[unit] = _size_of_records(state_file, unit)


def find_lost_records(state: FileRunState, state_file: Path) -> None:
    """At the start of a resumed run: find the units that have fewer records than were saved."""
    for unit, size in state.interrupted.items():
        if _size_of_records(state_file, unit) < size:
            state.interrupted[unit] = RECORDS_LOST


def with_interrupted_units(
    state: FileRunState, details: Mapping[str, Mapping[str, Any]]
) -> FileRunState:
    """Add a result to an output-only copy for each unit that an interrupt cut off.

    Such a unit has no result in the state, so that ``--resume`` runs it again, but some of
    its tests have one.
    """
    ended = {result.target for result in state.results}
    cut_off = []
    for unit in state.units:
        counts = details.get(unit, {}).get("counts") or {}
        if unit not in ended and any(counts.values()):
            bad = any(counts.get(name) for name in ("failed", "error", "crashed", "timeout"))
            cut_off.append(
                FileRunResult(
                    unit, "failed" if bad else "passed", 2, 0.0, completion_verified=False
                )
            )
    return replace(state, results=[*state.results, *cut_off]) if cut_off else state


def _resume_exit_code(state_file: Path, existing_exit_code: int) -> int:
    """Apply durable resume findings, including cached and inline report details.

    D1-blind by design: every public caller passes a nonzero code (early
    failures) or flows through to a D1-aware final exit, so no caller may
    pass 0 on a path where dropped executions are possible.
    """
    state = load_run_state(state_file)
    if state is None:
        return existing_exit_code
    units = list(dict.fromkeys([*state.units, *(result.target for result in state.results)]))
    inline_records = {
        unit: records
        for unit, records in state.report_records_by_unit.items()
        if isinstance(unit, str)
    }
    details = _build_per_unit_details_from_record_sources(
        state_file,
        units=units,
        inline_records_by_unit=inline_records,
    )
    return _final_state_exit_code(
        with_interrupted_units(state, details), existing_exit_code, details
    )


def supplemental_counts(detail: Mapping[str, Any]) -> dict[str, int]:
    """Count the findings of a detail that are not outcomes of its report log."""
    counts = detail.get("counts")
    outcomes = detail.get(_LOGICAL_TEST_OUTCOMES)
    logical = Counter(outcomes.values() if isinstance(outcomes, Mapping) else ())
    explicit = detail.get(_DIAGNOSTIC_COUNTS)
    found = {}
    for outcome in ("failed", "error", "crashed", "timeout", "crash_limited"):
        total = int(counts.get(outcome, 0)) if isinstance(counts, Mapping) else 0
        diagnostic = int(explicit.get(outcome, 0)) if isinstance(explicit, Mapping) else 0
        found[outcome] = diagnostic + max(total - logical[outcome] - diagnostic, 0)
    return found


def _merge_supplemental_special_details(
    base_details: Mapping[str, dict[str, Any]],
    supplemental_details: Mapping[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    merged = {unit: _copy_detail(detail) for unit, detail in base_details.items()}

    for unit, detail in supplemental_details.items():
        if not isinstance(detail, Mapping):
            continue
        if detail.get("file_skip") is True:
            merged[unit] = _copy_detail(detail)
            continue
        source_executions = detail.get("executions")
        if isinstance(source_executions, list):
            target = merged.setdefault(unit, _copy_detail(None))
            prior_executions = target.get("executions", [])
            target["executions"] = _canonical_executions(
                _reconcile_process_observations(
                    prior_executions if isinstance(prior_executions, list) else [],
                    [item for item in source_executions if isinstance(item, Mapping)],
                )
            )
        if detail.get("harness_error") is True:
            target = merged.setdefault(unit, _copy_detail(None))
            target["incomplete"] = True
            target["harness_error"] = True
        if detail.get("diagnostic_damage") is True:
            target = merged.setdefault(unit, _copy_detail(None))
            target["incomplete"] = True
            target["diagnostic_damage"] = True
            damage_files = {
                file_part
                for file_part in target.get("diagnostic_damage_files", [])
                if isinstance(file_part, str)
            } | {
                file_part
                for file_part in detail.get("diagnostic_damage_files", [])
                if isinstance(file_part, str)
            }
            if damage_files:
                target["diagnostic_damage_files"] = sorted(damage_files)
        raw_tests = detail.get("tests")
        if not isinstance(raw_tests, list):
            continue
        special_outcomes = _SPECIAL_DETAIL_OUTCOMES.union({"failed"})
        if detail.get("harness_error") is True:
            special_outcomes.add("error")
        special_entries = [
            record
            for record in raw_tests
            if isinstance(record, Mapping)
            and str(record.get("outcome", "")).strip() in special_outcomes
        ]
        if not special_entries:
            continue
        merged[unit] = _merge_special_entries_into_detail(merged.get(unit), special_entries)
        source_counts = detail.get("counts")
        if isinstance(source_counts, Mapping):
            target = merged[unit]
            target_diagnostic_counts = target.get(_DIAGNOSTIC_COUNTS)
            for outcome, supplemental_count in supplemental_counts(detail).items():
                if isinstance(target_diagnostic_counts, dict):
                    current_count = target_diagnostic_counts.get(outcome, 0)
                    if supplemental_count > current_count:
                        target["counts"][outcome] += supplemental_count - current_count
                        target_diagnostic_counts[outcome] = supplemental_count
                else:
                    target["counts"][outcome] = max(
                        target["counts"].get(outcome, 0), int(source_counts.get(outcome, 0))
                    )

    return merged


def _required_ckm_names_for_unit(unit: str) -> list[str]:
    required = extract_required_mechanisms(unit.split("::", 1)[0])
    if not required:
        return []
    return sorted(
        name if name.startswith("CKM_") else f"CKM_{name}"
        for name in required
        if isinstance(name, str) and name
    )


def _mechanism_name_set(value: Any) -> set[str]:
    if not isinstance(value, list):
        return set()
    return {str(name) for name in value if name is not None}


def _augment_mechanism_coverage_from_unit_outcomes(
    coverage: dict[str, Any] | None,
    state: FileRunState,
    *,
    per_unit_details: Mapping[str, dict[str, Any]] | None,
    owner_aliases: _ReportOwnerAliases | None = None,
) -> dict[str, Any] | None:
    """Annotate coverage states for explicit per-file mechanism outcomes."""
    if coverage is None:
        return None
    raw_mechanism_coverage = coverage.get("mechanism_coverage")
    if not isinstance(raw_mechanism_coverage, Mapping):
        return coverage

    augmented = dict(coverage)
    mechanism_coverage = dict(raw_mechanism_coverage)
    augmented["mechanism_coverage"] = mechanism_coverage

    bucket_names = {
        "skipped_by_capability_names": _mechanism_name_set(
            mechanism_coverage.get("skipped_by_capability_names")
        ),
        "crashed_names": _mechanism_name_set(mechanism_coverage.get("crashed_names")),
        "timeout_names": _mechanism_name_set(mechanism_coverage.get("timeout_names")),
    }

    for unit, file_results, merged_detail in _group_results_by_file(
        state.results,
        dict(per_unit_details or {}),
        owner_aliases=owner_aliases,
    ):
        required_names = _required_ckm_names_for_unit(unit)
        if not required_names:
            continue
        if merged_detail.get("file_skip") is True:
            bucket_names["skipped_by_capability_names"].update(required_names)
        status = _effective_unit_status(file_results, merged_detail.get("counts"))
        if status == "crashed":
            bucket_names["crashed_names"].update(required_names)
        elif status == "timeout":
            bucket_names["timeout_names"].update(required_names)

    for key, names in bucket_names.items():
        mechanism_coverage[key] = sorted(names)

    return augmented
