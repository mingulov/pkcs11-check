"""Isolated-run report writers: results JSON payload, JUnit XML, and dispatch.

Moved verbatim from file_runner.py (god-module split, 2026-07-17).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
from collections import Counter, defaultdict
from collections.abc import Container, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, NamedTuple
from xml.etree import ElementTree as ET  # nosec B405

from pkcs11_check.raw.write_protection import describe_skips

if TYPE_CHECKING:
    from pkcs11_check.core.test_selection import CaseSelection

from pkcs11_check.core._file_replace import write_whole_text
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
    _CarrierIndex as _CarrierIndex,
)
from pkcs11_check.core._report_records import (
    _compliance_notes_from_user_properties as _compliance_notes_from_user_properties,
)
from pkcs11_check.core._report_records import (
    _delete_unit_report_record_cache as _delete_unit_report_record_cache,
)
from pkcs11_check.core._report_records import (
    _execution_owner_file as _execution_owner_file,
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
from pkcs11_check.core._report_records import (
    _ordered_report_record_units as _ordered_report_record_units,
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
    ensure_occurrence_ids as ensure_occurrence_ids,
)
from pkcs11_check.core._report_records import (
    extract_quality_report_records_from_jsonl as extract_quality_report_records_from_jsonl,
)
from pkcs11_check.core._report_records import (
    fallback_execution_owner as fallback_execution_owner,
)
from pkcs11_check.core._report_records import (
    iter_continued_unit_rows as iter_continued_unit_rows,
)
from pkcs11_check.core._report_records import (
    parent_is_collection_bound as parent_is_collection_bound,
)
from pkcs11_check.core._report_records import (
    rebase_occurrence_ids_for_merge as rebase_occurrence_ids_for_merge,
)
from pkcs11_check.core._report_records import (
    unit_has_unexplained_execution as unit_has_unexplained_execution,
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
from pkcs11_check.core._unit_details import (
    _augment_mechanism_coverage_from_unit_outcomes as _augment_mechanism_coverage_from_unit_outcomes,  # noqa: E501
)
from pkcs11_check.core._unit_details import (
    _copy_detail as _copy_detail,
)
from pkcs11_check.core._unit_details import (
    _effective_unit_status as _effective_unit_status,
)
from pkcs11_check.core._unit_details import (
    _ensure_timeout_recorded as _ensure_timeout_recorded,
)
from pkcs11_check.core._unit_details import (
    _group_results_by_file as _group_results_by_file,
)
from pkcs11_check.core._unit_details import (
    _is_found_inside,
)
from pkcs11_check.core._unit_details import (
    _mechanism_name_set as _mechanism_name_set,
)
from pkcs11_check.core._unit_details import (
    _merge_special_entries_into_detail as _merge_special_entries_into_detail,
)
from pkcs11_check.core._unit_details import (
    _merge_supplemental_special_details as _merge_supplemental_special_details,
)
from pkcs11_check.core._unit_details import (
    _required_ckm_names_for_unit as _required_ckm_names_for_unit,
)
from pkcs11_check.core._unit_details import (
    _special_test_entry_from_result as _special_test_entry_from_result,
)
from pkcs11_check.core._unit_details import (
    _synthetic_file_skip_detail as _synthetic_file_skip_detail,
)
from pkcs11_check.core._unit_details import (
    one_result_per_test as one_result_per_test,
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
from pkcs11_check.core.crash_codes import death_text, is_external_kill
from pkcs11_check.core.missing_functions import describe_missing_functions
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.report_log import outcome_is_higher
from pkcs11_check.core.run_metrics import (
    RESULT_OUTCOME_KEYS,
    compute_child_subprocess_counts,
    run_is_incomplete,
)
from pkcs11_check.provenance import RESULTS_CONTRACT_VERSION, with_data_used, with_versions_used


def write_isolated_json_report(
    path: Path,
    state: FileRunState,
    *,
    per_unit_details: dict[str, dict[str, Any]] | None = None,
    coverage: dict[str, Any] | None = None,
    call_counters: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
    owner_aliases: _ReportOwnerAliases | None = None,
    selection: CaseSelection | None = None,
    disabled_baseline: Mapping[str, Any] | None = None,
    run: dict[str, Any] | None = None,
    profile_unstarted_units: int = 0,
    profile_limit_reason: Literal["profile_budget", "profile_authentication"] = "profile_budget",
    workers: Mapping[str, Any] | None = None,
    unfinished_units: int = 0,
    unfinished_tests: Sequence[str] = (),
) -> dict[str, Any]:
    """Write an aggregated JSON report for an isolated run in unified format."""
    provenance = with_data_used(provenance, state.data_used)
    provenance = with_versions_used(provenance, state.versions_used)
    payload = _build_isolated_json_payload(
        state,
        per_unit_details=per_unit_details,
        coverage=coverage,
        call_counters=call_counters,
        provenance=provenance,
        owner_aliases=owner_aliases,
        selection=selection,
        disabled_baseline=disabled_baseline,
        run=run,
        profile_unstarted_units=profile_unstarted_units,
        profile_limit_reason=profile_limit_reason,
        workers=workers,
        unfinished_units=unfinished_units,
        unfinished_tests=unfinished_tests,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    write_whole_text(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return payload


def _canonical_unit_executions(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Continue stamps across single observations, then canonicalize independent attempts."""
    return _canonical_executions(iter_continued_unit_rows(rows))


def _killed_without_result(
    results: Iterable[FileRunResult], tests: Iterable[Mapping[str, Any]], *, went_on: Container[str]
) -> bool:
    """Whether something else ended a process and the test that was running has no result.

    ``went_on`` are the units that ran again without the finished tests. There the entry of the
    killed test says whether it had a result when it ran alone.
    """

    def killed(code: object) -> bool:
        return isinstance(code, int) and is_external_kill(code)

    return any(
        result.status == "crashed" and killed(result.returncode) and result.target not in went_on
        for result in results
    ) or any(
        "::" in str(test.get("nodeid"))
        and test["nodeid"] not in went_on
        and test.get("outcome") == "crashed"
        and killed(test.get("returncode"))
        and "isolation_outcome" not in test
        for test in tests
    )


def _build_isolated_json_payload(
    state: FileRunState,
    *,
    per_unit_details: dict[str, dict[str, Any]] | None = None,
    coverage: dict[str, Any] | None = None,
    call_counters: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
    owner_aliases: _ReportOwnerAliases | None = None,
    selection: CaseSelection | None = None,
    disabled_baseline: Mapping[str, Any] | None = None,
    run: dict[str, Any] | None = None,
    profile_unstarted_units: int = 0,
    profile_limit_reason: Literal["profile_budget", "profile_authentication"] = "profile_budget",
    workers: Mapping[str, Any] | None = None,
    unfinished_units: int = 0,
    unfinished_tests: Sequence[str] = (),
) -> dict[str, Any]:
    details = per_unit_details or {}

    summary: dict[str, int] = {key: 0 for key in RESULT_OUTCOME_KEYS}

    grouped = _group_results_by_file(
        state.results,
        details,
        owner_aliases=owner_aliases,
    )
    units_out: list[dict[str, Any]] = []

    executions_by_unit: dict[str, list[Mapping[str, Any]]] = {}
    state_outer = [
        observation
        for observation in state.process_observations
        if isinstance(observation, Mapping) and observation.get("parent_nodeid") is None
    ]

    def execution_owner(execution: Mapping[str, Any]) -> str | None:
        owner = _execution_owner_file(execution)
        if owner is None or owner_aliases is None:
            return owner
        parent = execution.get("parent_nodeid")
        raw_target = parent if isinstance(parent, str) else execution.get("target", "")
        return owner_aliases.file_identity(str(raw_target)) or owner

    def _group_nested(details_key: str, execution: Mapping[str, Any]) -> None:
        owner = execution_owner(execution)
        if owner is None:
            owner = fallback_execution_owner(details_key, execution.get("parent_nodeid"))
        if owner is not None and owner != "<collection>":
            executions_by_unit.setdefault(owner, []).append(execution)
            return
        parent = execution.get("parent_nodeid")
        if owner == "<collection>" or parent_is_collection_bound(parent):
            # D1 ownerless collection (Task 3): seeded under the literal
            # key so a result-driven `<collection>` unit absorbs these rows
            # and the D1 loop emits ONE unit only when uncovered (never two).
            executions_by_unit.setdefault("<collection>", []).append(execution)
        # Else: blank/None/non-string parent stays discarded.

    def _group_outer(observation: Mapping[str, Any]) -> None:
        owner = execution_owner(observation)
        if owner is not None:
            executions_by_unit.setdefault(owner, []).append(observation)
        # Else: probe-role or malformed outer stays discarded.

    if state.process_observations_complete:
        for observation in state_outer:
            _group_outer(observation)
        for details_key, detail in details.items():
            if not isinstance(detail, Mapping):
                continue
            executions = detail.get("executions")
            if not isinstance(executions, list):
                continue
            for execution in executions:
                if not isinstance(execution, Mapping):
                    continue
                if execution.get("parent_nodeid") is None:
                    continue
                _group_nested(details_key, execution)
    else:
        # Legacy direct helpers have no canonical global sequence. Keep recovered
        # detail observations in source order and append only unmatched state entries.
        cached_outer: list[Mapping[str, Any]] = []
        for details_key, detail in details.items():
            if not isinstance(detail, Mapping):
                continue
            executions = detail.get("executions")
            if not isinstance(executions, list):
                continue
            for execution in executions:
                if not isinstance(execution, Mapping):
                    continue
                if execution.get("parent_nodeid") is None:
                    cached_outer.append(execution)
                else:
                    _group_nested(details_key, execution)

        for observation in _reconcile_process_observations(cached_outer, state_outer):
            _group_outer(observation)

    # D1 phantom guard (tier-2 B2): a headed group key with no proven
    # file identity must not become a phantom unit. With aliases, fold
    # such rows into `<collection>` (evaluated there; a carrier still
    # explains them). Without aliases there is no identity information,
    # so raw keys keep legacy emission.
    if owner_aliases is not None:
        for _key in [k for k in executions_by_unit if k != "<collection>"]:
            if owner_aliases.file_identity(_key) is None:
                executions_by_unit.setdefault("<collection>", []).extend(
                    executions_by_unit.pop(_key)
                )
    covered_execution_keys: set[str] = set()
    result_files = {normalize_nodeid(result.target).partition("::")[0] for result in state.results}
    # D1a carrier visibility (tier-2 B1): the explained-set is every
    # genuine report ID in the payload, whatever its outcome -- drawn
    # from ALL details, since a carrier can live in a result-less
    # detail (the D1 case itself) that grouping never visits.
    tested_all: set[str] = set()
    for _detail in details.values():
        if not isinstance(_detail, Mapping):
            continue
        _logical = _detail.get(_LOGICAL_TEST_OUTCOMES)
        if isinstance(_logical, Mapping):
            tested_all.update(str(nodeid) for nodeid in _logical)
    # One shared lazy index for every per-unit helper call below; the
    # raw set is complete here and its sole ownership passes to the
    # index (tier-2 R1 F10), so the builder drops its own reference.
    carrier_index = _CarrierIndex(tested_all)
    del tested_all

    def _d1a_owner_has_result(owner: str) -> bool:
        # D1a owner identity (tier-2 B2): no-result is decided by FILE
        # IDENTITY, not raw spelling (units are absolute while child
        # heads are rootdir-relative). Unresolvable owners fail closed
        # to evaluation; the carrier check then decides honestly.
        if owner_aliases is not None:
            identity = owner_aliases.file_identity(owner)
            if identity is None:
                return False
            return identity in result_identities
        return normalize_nodeid(owner) in result_files

    result_identities = {
        (owner_aliases.file_identity(target) or normalize_nodeid(target))
        if owner_aliases is not None
        else normalize_nodeid(target)
        for target in result_files
    }
    for file_target, file_results, merged_detail in grouped:
        special_entries = [
            entry
            for result in file_results
            if (entry := _special_test_entry_from_result(result)) is not None
            and not _is_found_inside(entry, details.get(result.target, {}))
        ]
        detail = one_result_per_test(
            _merge_special_entries_into_detail(merged_detail, special_entries)
        )
        counts = detail.get("counts")
        overall_status = _effective_unit_status(file_results, counts)
        if overall_status in {"failed", "crashed", "timeout"} and all(
            result.completion_verified for result in file_results
        ):
            matching_outcome = "failed" if overall_status == "failed" else overall_status
            has_matching_evidence = detail["counts"].get(matching_outcome, 0) > 0
            if overall_status == "failed":
                has_matching_evidence |= detail["counts"].get("error", 0) > 0
            # A hang in the file whose test crashed alone counts as that crash.
            has_matching_evidence |= any(
                other["outcome"] == matching_outcome
                for test in detail["tests"]
                for other in test.get("other_results", ())
            )
            if not has_matching_evidence:
                detail["counts"][matching_outcome] = 1
        duration = sum(r.duration_s for r in file_results)
        stdout_parts = [r.stdout for r in file_results if r.stdout]
        stderr_parts = [r.stderr for r in file_results if r.stderr]

        unit: dict[str, Any] = {
            "target": file_target,
            "status": overall_status,
            "returncode": (
                max(abs(r.returncode) for r in file_results)
                if overall_status in {"failed", "crashed", "timeout"}
                or any(not r.completion_verified for r in file_results)
                else 0
            ),
            "duration_s": round(duration, 3),
        }
        if any(not r.completion_verified for r in file_results):
            unit["incomplete"] = True
            unit["completion_verified"] = False
        if detail.get("incomplete") is True or _killed_without_result(
            file_results, detail.get("tests") or (), went_on=state.dead_tests
        ):
            unit["incomplete"] = True
        if detail.get("harness_error") is True:
            unit["harness_error"] = True
        if stdout_parts:
            unit["stdout"] = "\n".join(stdout_parts)
        if stderr_parts:
            unit["stderr"] = "\n".join(stderr_parts)

        if counts and any(v > 0 for v in counts.values()):
            unit["counts"] = counts
            for key in summary:
                summary[key] += counts.get(key, 0)
        tests = detail.get("tests")
        if tests:
            unit["tests"] = tests
        compliance_notes = detail.get("compliance_notes")
        if compliance_notes:
            unit["compliance_notes"] = compliance_notes
        sr = detail.get("skip_reasons")
        if sr:
            unit["skip_reasons"] = sr
        # Identity evidence for the quality audit's aggregate attribution
        # (S170/R2): the nodeid -> reason projection only. Static
        # {reason: count} shapes and empty maps carry no identity and
        # stay unpublished; counts already live in skip_reasons.
        logical_skips = detail.get(_LOGICAL_SKIP_REASONS)
        if isinstance(logical_skips, Mapping):
            identity = {
                nodeid: reason
                for nodeid, reason in logical_skips.items()
                if isinstance(nodeid, str) and isinstance(reason, str)
            }
            if identity:
                unit[_LOGICAL_SKIP_REASONS] = identity
        if detail.get("file_skip"):
            unit["file_skip"] = True
        execution_key = (
            owner_aliases.file_identity(file_target)
            if owner_aliases is not None
            else normalize_nodeid(file_target)
        ) or normalize_nodeid(file_target)
        executions = _canonical_unit_executions(executions_by_unit.get(execution_key, []))
        if executions:
            unit["executions"] = executions
        covered_execution_keys.add(execution_key)
        if unit_has_unexplained_execution(
            executions,
            carrier_index,
            owner_has_result=_d1a_owner_has_result,
        ):
            unit["incomplete"] = True

        if selection is not None:
            is_selection_unit = False
            if file_target == selection.source or normalize_nodeid(file_target) == normalize_nodeid(
                selection.source
            ):
                is_selection_unit = True
            else:
                try:
                    from pkcs11_check.core.test_selection import (
                        _resolve_candidate_file,
                        get_testcases_root,
                    )

                    root = get_testcases_root().resolve()
                    expected_file = (root / selection.source).resolve()
                    if _resolve_candidate_file(file_target, expected_file, root) == expected_file:
                        is_selection_unit = True
                except (OSError, ValueError):
                    pass
            if is_selection_unit:
                unit["selection_batch_id"] = selection.batch_id

        units_out.append(unit)

    # D1 zero-count + `<collection>` units (Task 3): execution groups no
    # result covered, including ownerless rows seeded under `<collection>`
    # (a result-driven `<collection>` unit absorbs them above instead, so
    # there is never a second one). Zero added testcase outcomes.
    for owner_key in sorted(set(executions_by_unit) - covered_execution_keys):
        d1_executions = _canonical_unit_executions(executions_by_unit[owner_key])
        d1_unit: dict[str, Any] = {
            "target": owner_key,
            "status": "passed",
            "returncode": 0,
            "duration_s": 0.0,
        }
        if d1_executions:
            d1_unit["executions"] = d1_executions
        if unit_has_unexplained_execution(
            d1_executions,
            carrier_index,
            owner_has_result=_d1a_owner_has_result,
        ):
            d1_unit["incomplete"] = True
        units_out.append(d1_unit)

    recovery_events = _recovery_events_from_state(state)
    for event_index, event in enumerate(recovery_events, start=1):
        event_id = event.get("event_id", event_index)
        counts = {key: 0 for key in RESULT_OUTCOME_KEYS}
        counts["crashed"] = 1
        trigger = str(event.get("trigger_unit") or "provider")
        units_out.append(
            {
                "target": f"{trigger}::daemon-recovery-{event_id}",
                "status": "crashed",
                "returncode": 1,
                "duration_s": 0.0,
                "counts": counts,
                "recovery_event": event,
            }
        )
        for key, value in counts.items():
            summary[key] += value

    # D7 (Task 3): every nested row leaves with an occurrence_id. Rows the
    # reducer already stamped keep their proven identity; rows that bypassed
    # the ordered flatten (legacy caches, direct details) read "unknown".
    for unit in units_out:
        ensure_occurrence_ids(unit.get("executions", []))

    summary["total"] = sum(summary[key] for key in RESULT_OUTCOME_KEYS)
    child_crash, child_timeout = compute_child_subprocess_counts(units_out)
    summary["child_crash"] = child_crash
    summary["child_timeout"] = child_timeout
    # Results that a missing token caused look like findings about the module.
    lost_targets = [
        {"id": target["id"], **target["lost"]}
        for target in (workers or {}).get("targets", ())
        if "lost" in target
    ]
    summary["incomplete"] = (
        bool(profile_unstarted_units)
        or bool(lost_targets)
        or bool(unfinished_units)
        or run_is_incomplete(summary, units_out)
    )

    payload: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": RESULTS_CONTRACT_VERSION,
        "summary": summary,
        "units": units_out,
    }
    if profile_unstarted_units:
        payload["execution_limit"] = {
            "reason": profile_limit_reason,
            "unstarted_units": profile_unstarted_units,
        }
    if unfinished_units:
        payload["unfinished_units"] = unfinished_units
    if unfinished_tests:
        payload["unfinished_tests"] = list(unfinished_tests)
    if selection is not None:
        payload["selection"] = selection.to_dict()
    if disabled_baseline is not None:
        payload["disabled_baseline"] = dict(disabled_baseline)
    if workers is not None:
        payload["workers"] = dict(workers)
    if lost_targets:
        payload["lost_targets"] = lost_targets
    if coverage:
        payload["coverage"] = coverage
    if call_counters:
        payload["call_counters"] = call_counters
    if provenance:
        payload["provenance"] = provenance
    # A run that ended before its first test has only the counters of its preflight.
    counted = [each for each in (call_counters or {}).get("by_round", ()) if each]
    # Of several runs, the log may not name one whose process died. Then nothing is certain.
    if run_ids := state.run_ids or (counted if len(counted) == 1 else []):
        payload["run_ids"] = list(run_ids)
    if run:
        payload["run"] = run
    if state.attempt_history:
        payload["attempt_history"] = state.attempt_history
    if recovery_events:
        payload["recovery_events"] = recovery_events
    return payload


def _recovery_events_from_state(state: FileRunState) -> list[dict[str, Any]]:
    """Return one event per confirmed daemon death, including legacy history-only state."""
    events = [event for event in state.recovery_events if isinstance(event, Mapping)]
    if events:
        return [dict(event) for event in events]
    recovered: list[dict[str, Any]] = []
    seen: set[str] = set()
    for attempt in state.attempt_history:
        event = attempt.get("recovery_event") if isinstance(attempt, Mapping) else None
        if not isinstance(event, Mapping):
            continue
        key = json.dumps(event, sort_keys=True, separators=(",", ":"))
        if key in seen:
            continue
        seen.add(key)
        recovered.append(dict(event))
    return recovered


def _junit_case_identity(target: str) -> tuple[str, str]:
    # Normalize both separators: Path renders os.sep ("\" on Windows) and
    # owner-alias targets can mix styles. On POSIX os.sep == "/", so output
    # there is byte-identical to before; on Windows classnames stay dotted.
    def _dotted(part: str) -> str:
        dotted = part.replace(os.sep, ".")
        if os.sep != "/":
            dotted = dotted.replace("/", ".")
        return dotted.strip(".") or "pkcs11-check"

    if "::" not in target:
        path = Path(target)
        return (_dotted(str(path.parent)), path.name)

    file_part, node_part = target.split("::", 1)
    if not file_part:
        # W4: cross-drive collection (Windows: target and cwd on
        # different drives) yields empty-head nodeids ("::test").
        # Path("").with_suffix("") raises ValueError, which killed
        # the whole JUnit secondary -- render under the fallback
        # classname instead (same fallback _dotted uses).
        return ("pkcs11-check", node_part)
    class_name = _dotted(str(Path(file_part).with_suffix("")))
    return (class_name, node_part)


class _PrimaryEmitItem(NamedTuple):
    """One primary-writer testcase (+ its derived siblings) for allocation."""

    raw_source: str
    esc_class: str
    esc_name: str
    is_clean: bool
    emits_collection_sibling: bool
    emits_harness_sibling: bool


def _junit_allocate_primary_identities(
    items: list[_PrimaryEmitItem],
) -> list[tuple[str, str]]:
    """Allocate the final ``(classname, name)`` per primary emit item.

    Only sanitizer-introduced collisions are disambiguated (primary-only
    rule): clean items always retain their escaped identity — even on a
    pre-existing clean collision, which is pinned, not repaired — while a
    dirty item whose escaped identity (or any derived sibling) hits a
    reserved identity takes a ``#<sha256-8>`` suffix on the NAME, reusing
    :func:`_junit_unique_identity`'s digest construction with the raw
    source string as the disambiguator. Repeats of one raw source share
    one final name (no suffix); distinct raws never share one. Siblings
    derive from the FINAL base name. Reservation is global and runs
    before ANY suffix allocation: every identity that will retain its
    escaped name (bases AND derived siblings) is reserved first, so an
    earlier group cannot claim a suffix candidate a later unaffected
    group keeps. A suffix candidate is accepted only when the base AND
    all its emitted siblings are free together.
    """
    final: list[tuple[str, str] | None] = [None] * len(items)
    reserved: set[tuple[str, str]] = set()

    def _derived(
        class_name: str,
        case_name: str,
        want_collection: bool,
        want_harness: bool,
    ) -> list[tuple[str, str]]:
        out = [(class_name, case_name)]
        if want_collection:
            out.append((class_name, f"{case_name}::collection-error"))
        if want_harness:
            out.append((class_name, f"{case_name}::harness-error"))
        return out

    # Group by raw source + escaped pair: repeats of one raw share one
    # final name. The escaped pair joins the key so a result target that
    # is string-equal to a recovery raw name (different classname) can
    # never inherit the wrong pair. Sibling flags union across the group
    # for acceptance; each item still emits only its own siblings.
    groups: dict[tuple[str, str, str], list[int]] = {}
    for index, item in enumerate(items):
        groups.setdefault((item.raw_source, item.esc_class, item.esc_name), []).append(index)

    def _group_flags(indices: list[int]) -> tuple[bool, bool]:
        return (
            any(items[i].emits_collection_sibling for i in indices),
            any(items[i].emits_harness_sibling for i in indices),
        )

    # Pass 1: clean groups always retain (even on mutual collision).
    for _group_key, indices in groups.items():
        item = items[indices[0]]
        if not item.is_clean:
            continue
        pair = (item.esc_class, item.esc_name)
        for index in indices:
            final[index] = pair
        reserved.update(_derived(*pair, *_group_flags(indices)))

    # Pass 2: dirty retention simulation — no suffix allocated yet, so a
    # later unaffected natural is reserved before any earlier suffix.
    needs_suffix: list[tuple[str, str, str]] = []
    for group_key, indices in groups.items():
        item = items[indices[0]]
        if final[indices[0]] is not None:
            continue
        pair = (item.esc_class, item.esc_name)
        if all(ident not in reserved for ident in _derived(*pair, *_group_flags(indices))):
            for index in indices:
                final[index] = pair
            reserved.update(_derived(*pair, *_group_flags(indices)))
        else:
            needs_suffix.append(group_key)

    # Pass 3: suffix allocation with sibling-aware acceptance.
    for group_key in needs_suffix:
        indices = groups[group_key]
        item = items[indices[0]]
        want_collection, want_harness = _group_flags(indices)
        seen = set(reserved)
        seen.add((item.esc_class, item.esc_name))
        while True:
            candidate_class, candidate_name = _junit_unique_identity(
                seen, item.esc_class, item.esc_name, item.raw_source
            )
            if all(
                ident not in reserved
                for ident in _derived(
                    candidate_class,
                    candidate_name,
                    want_collection,
                    want_harness,
                )
            ):
                final_pair = (candidate_class, candidate_name)
                for index in indices:
                    final[index] = final_pair
                reserved.update(
                    _derived(
                        candidate_class,
                        candidate_name,
                        want_collection,
                        want_harness,
                    )
                )
                break
            seen.add((candidate_class, candidate_name))

    return [pair for pair in final if pair is not None]


def write_isolated_junit_report(
    path: Path,
    state: FileRunState,
    *,
    suite_name: str = "pkcs11-check-isolated",
    per_unit_details: dict[str, dict[str, Any]] | None = None,
    owner_aliases: _ReportOwnerAliases | None = None,
) -> None:
    """Write an aggregated JUnit XML report for an isolated run."""
    path.parent.mkdir(parents=True, exist_ok=True)

    details = {
        unit: one_result_per_test(detail) for unit, detail in (per_unit_details or {}).items()
    }
    recovery_events = _recovery_events_from_state(state)

    def effective_status(result: FileRunResult) -> str:
        detail = details.get(result.target)
        counts = detail.get("counts") if isinstance(detail, Mapping) else None
        return _effective_unit_status([result], counts)

    def report_target(target: str) -> str:
        if owner_aliases is None:
            return target
        file_identity = owner_aliases.file_identity(target)
        if file_identity is None:
            return target
        file_target = owner_aliases.report_target(file_identity)
        if file_target is None:
            return target
        _, separator, suffix = target.partition("::")
        return f"{file_target}{separator}{suffix}"

    def detail_entries(result: FileRunResult) -> list[Mapping[str, Any]]:
        detail = details.get(result.target)
        if not isinstance(detail, Mapping):
            return []
        raw_tests = detail.get("tests")
        return (
            [record for record in raw_tests if isinstance(record, Mapping)]
            if isinstance(raw_tests, list)
            else []
        )

    def _evidence_type(record: Mapping[str, Any]) -> str:
        value = record.get("evidence_type")
        return value if value in {"provider", "collection", "harness"} else ""

    def collection_entries(result: FileRunResult) -> list[Mapping[str, Any]]:
        tests = detail_entries(result)
        typed = [record for record in tests if _evidence_type(record) == "collection"]
        if typed:
            return typed
        detail = details.get(result.target)
        if not isinstance(detail, Mapping) or detail.get("incomplete") is not True:
            return []
        if detail.get("harness_error") is True:
            return []
        # Legacy detail had no per-entry discriminator; incomplete_files was its
        # only reliable collection origin marker.
        raw_files = detail.get("incomplete_files")
        files = (
            {str(file_part) for file_part in raw_files if isinstance(file_part, str)}
            if isinstance(raw_files, list)
            else set()
        )
        if not files:
            if detail.get("diagnostic_damage") is True:
                return []
            return [record for record in tests if record.get("outcome") == "error"]
        entries: list[Mapping[str, Any]] = []
        for record in tests:
            if record.get("outcome") != "error":
                continue
            nodeid = str(record.get("nodeid", ""))
            file_part = nodeid.split("::", 1)[0]
            if file_part in files:
                entries.append(record)
        return entries

    def harness_entries(result: FileRunResult) -> list[Mapping[str, Any]]:
        tests = detail_entries(result)
        typed = [record for record in tests if _evidence_type(record) == "harness"]
        if typed:
            return typed
        detail = details.get(result.target)
        if not isinstance(detail, Mapping) or detail.get("harness_error") is not True:
            return []
        collection = {id(record) for record in collection_entries(result)}
        return [
            record
            for record in tests
            if record.get("outcome") == "error" and id(record) not in collection
        ]

    def public_detail_output(result: FileRunResult, detail: Mapping[str, Any] | None) -> str:
        """Serialize public finding evidence without exposing reducer metadata."""
        if not isinstance(detail, Mapping):
            return ""
        raw_tests = detail.get("tests")
        if not isinstance(raw_tests, list):
            return ""
        excluded = {id(record) for record in collection_entries(result)}
        excluded.update(id(record) for record in harness_entries(result))
        findings: list[dict[str, str]] = []
        for record in raw_tests:
            if not isinstance(record, Mapping):
                continue
            if id(record) in excluded:
                continue
            outcome = str(record.get("outcome") or "")
            if outcome not in {
                "failed",
                "skipped",
                "xfailed",
                "xpassed",
                "error",
                "crashed",
                "timeout",
                "crash_limited",
            }:
                continue
            finding = {
                "nodeid": str(record.get("nodeid") or ""),
                "outcome": outcome,
            }
            xfail_reason = record.get("wasxfail")
            detail_reason = record.get("longrepr")
            if xfail_reason:
                finding["reason"] = str(xfail_reason)
            if detail_reason and detail_reason != xfail_reason:
                finding["detail"] = str(detail_reason)
            findings.append(finding)
        counts = detail.get("counts")
        public_counts = (
            {
                key: int(value)
                for key, value in counts.items()
                if key in RESULT_OUTCOME_KEYS and isinstance(value, int) and value
            }
            if isinstance(counts, Mapping)
            else {}
        )
        if not findings and not any(public_counts.get(key, 0) for key in ("xfailed", "xpassed")):
            return ""
        lines = [f"counts: {json.dumps(public_counts, sort_keys=True)}"]
        lines.extend(f"finding: {json.dumps(finding, sort_keys=True)}" for finding in findings)
        return "\n".join(lines)

    def genuine_skip_only(detail: Mapping[str, Any] | None, status: str) -> bool:
        if status != "passed" or not isinstance(detail, Mapping):
            return False
        counts = detail.get("counts")
        if not isinstance(counts, Mapping) or int(counts.get("skipped", 0) or 0) <= 0:
            return False
        if int(counts.get("passed", 0) or 0) > 0:
            return False
        return not any(
            int(counts.get(outcome, 0) or 0) > 0
            for outcome in (
                "failed",
                "xfailed",
                "xpassed",
                "error",
                "crashed",
                "timeout",
                "crash_limited",
            )
        )

    def skip_reason_text(detail: Mapping[str, Any] | None) -> str:
        if not isinstance(detail, Mapping):
            return "tests were skipped"
        reasons = detail.get("skip_reasons")
        if not isinstance(reasons, Mapping):
            return "tests were skipped"
        return (
            "; ".join(
                f"{reason} ({count})" for reason, count in reasons.items() if isinstance(count, int)
            )
            or "tests were skipped"
        )

    def has_collection_error(result: FileRunResult) -> bool:
        return bool(collection_entries(result))

    def has_generic_harness_error(result: FileRunResult) -> bool:
        detail = details.get(result.target)
        return bool(harness_entries(result)) or (
            isinstance(detail, Mapping) and detail.get("harness_error") is True
        )

    def provider_evidence(
        result: FileRunResult, status: str, detail: Mapping[str, Any] | None
    ) -> bool:
        if status in {"crashed", "timeout", "escalated", "crash_limited"}:
            return True
        if status != "failed":
            return False
        counts = detail.get("counts") if isinstance(detail, Mapping) else None
        if isinstance(counts, Mapping) and any(
            int(counts.get(outcome, 0) or 0) > 0 for outcome in ("failed", "crashed", "timeout")
        ):
            return True
        return (
            result.completion_verified
            and not has_collection_error(result)
            and not has_generic_harness_error(result)
        )

    def has_generic_harness_evidence(result: FileRunResult) -> bool:
        return has_generic_harness_error(result) or (
            not result.completion_verified
            and not has_collection_error(result)
            and not has_generic_harness_error(result)
        )

    effective_results: list[
        tuple[
            FileRunResult,
            str,
            Mapping[str, Any] | None,
            bool,
            bool,
            bool,
        ]
    ] = []
    for result in state.results:
        status = effective_status(result)
        detail = details.get(result.target)
        has_provider = provider_evidence(result, status, detail)
        has_collection = has_collection_error(result)
        has_harness = has_generic_harness_evidence(result)
        effective_results.append(
            (result, status, detail, has_provider, has_collection, has_harness)
        )
    failures = sum(
        1
        for (
            _result,
            status,
            _detail,
            has_provider,
            _has_collection,
            _has_harness,
        ) in effective_results
        if status == "failed" and has_provider
    )
    errors = len(recovery_events) + sum(
        int(status in {"crashed", "timeout", "escalated", "crash_limited"})
        + int(has_collection)
        + int(has_harness)
        for (
            _result,
            status,
            _detail,
            _has_provider,
            has_collection,
            has_harness,
        ) in effective_results
    )
    skipped = sum(
        1
        for (
            result,
            status,
            _detail,
            _has_provider,
            _has_collection,
            _has_harness,
        ) in effective_results
        if (
            result.completion_verified and (status == "empty" or genuine_skip_only(_detail, status))
        )
    )
    duration_s = sum(result.duration_s for result, *_rest in effective_results)
    extra_cases = sum(
        int(has_collection) + int(has_harness)
        if has_provider
        else max(int(has_collection) + int(has_harness) - 1, 0)
        for (
            _result,
            _status,
            _detail,
            has_provider,
            has_collection,
            has_harness,
        ) in effective_results
    )

    suite = ET.Element(
        "testsuite",
        {
            "name": _junit_sanitize_xml_text(suite_name),
            "tests": str(len(state.results) + len(recovery_events) + extra_cases),
            "failures": str(failures),
            "errors": str(errors),
            "skipped": str(skipped),
            "time": f"{duration_s:.6f}",
        },
    )

    # Identity plan in emission order (results, then recovery events):
    # parse-first construction (NUL alone is pre-escaped: a raw NUL would
    # kill Path ops), with whole-string cleanness decided BEFORE
    # construction; the allocator then reserves clean identities first
    # and suffixes only sanitizer-introduced collisions. Clean input is
    # byte-identical (sanitize is a no-op).
    plan: list[_PrimaryEmitItem] = []
    for (
        plan_result,
        _plan_status,
        _plan_detail,
        plan_has_provider,
        plan_has_collection,
        plan_has_harness,
    ) in effective_results:
        plan_raw_target = report_target(plan_result.target)
        # Tier-2 #8b: parse-first (mirroring the sidecar), not
        # sanitize-first: escaping before path parsing introduces
        # backslashes that Windows reads as separators. NUL alone is
        # pre-escaped (it kills Path ops and is unrepresentable in
        # real paths); the escape alphabet adds no other separators,
        # so POSIX output is byte-identical.
        plan_parseable = plan_raw_target.replace("\x00", _junit_sanitize_xml_text("\x00"))
        plan_class_raw, plan_case_raw = _junit_case_identity(plan_parseable)
        plan_class = _junit_sanitize_xml_text(plan_class_raw)
        plan_case = _junit_sanitize_xml_text(plan_case_raw)
        plan.append(
            _PrimaryEmitItem(
                raw_source=plan_raw_target,
                esc_class=plan_class,
                esc_name=plan_case,
                # Whole-string cleanness (not component-wise: the NUL
                # pre-escape above must not read as clean, and suffix
                # dropping must not launder dirty raws into retention).
                is_clean=_junit_sanitize_xml_text(plan_raw_target) == plan_raw_target,
                emits_collection_sibling=bool(plan_has_collection and plan_has_provider),
                emits_harness_sibling=bool(
                    plan_has_harness and (plan_has_provider or plan_has_collection)
                ),
            )
        )
    for plan_event_index, plan_event in enumerate(recovery_events, start=1):
        plan_raw_name = f"daemon-recovery-{plan_event.get('event_id', plan_event_index)}"
        plan_safe_name = _junit_sanitize_xml_text(plan_raw_name)
        plan.append(
            _PrimaryEmitItem(
                raw_source=plan_raw_name,
                esc_class="pkcs11_check.recovery",
                esc_name=plan_safe_name,
                is_clean=plan_safe_name == plan_raw_name,
                emits_collection_sibling=False,
                emits_harness_sibling=False,
            )
        )
    final_identities = _junit_allocate_primary_identities(plan)

    for (
        emit_index,
        (
            result,
            status,
            unit_detail,
            has_provider,
            has_collection,
            has_harness,
        ),
    ) in enumerate(effective_results):
        detail_longrepr = ""
        harness_longrepr = ""
        if isinstance(unit_detail, Mapping):
            records = unit_detail.get("tests")
            if isinstance(records, list):
                collection_ids = {id(record) for record in collection_entries(result)}
                harness_ids = {id(record) for record in harness_entries(result)}
                detail_longrepr = _junit_sanitize_xml_text(
                    "\n\n".join(
                        str(record["longrepr"])
                        for record in records
                        if isinstance(record, Mapping)
                        and record.get("longrepr")
                        and id(record) not in collection_ids
                        and id(record) not in harness_ids
                    )
                )
                harness_longrepr = _junit_sanitize_xml_text(
                    "\n\n".join(
                        str(record["longrepr"])
                        for record in records
                        if isinstance(record, Mapping)
                        and record.get("longrepr")
                        and id(record) in harness_ids
                    )
                )
        collection_detail = _junit_sanitize_xml_text(
            "\n\n".join(
                str(record["longrepr"])
                for record in collection_entries(result)
                if record.get("longrepr")
            )
        )
        captured_diagnostic = (
            _junit_sanitize_xml_text(result.stderr).strip()
            or _junit_sanitize_xml_text(result.stdout).strip()
        )
        # Tier-2 #8a: fallback diagnostics name the raw result target
        # (base behavior); the alias is for identities, not diagnostics.
        safe_target = _junit_sanitize_xml_text(result.target)
        class_name, case_name = final_identities[emit_index]
        case = ET.SubElement(
            suite,
            "testcase",
            {
                "classname": class_name,
                "name": case_name,
                "time": f"{result.duration_s:.6f}",
            },
        )

        if has_harness and not has_provider and not has_collection:
            error = ET.SubElement(
                case,
                "error",
                {"message": "report log completion could not be verified", "type": "incomplete"},
            )
            error.text = (
                harness_longrepr
                or captured_diagnostic
                or f"Unit {safe_target} exited with code {result.returncode} without a "
                "matching SessionFinish record."
            )
        elif has_collection and not has_provider:
            error = ET.SubElement(
                case,
                "error",
                {"message": "pytest collection failed", "type": "collection"},
            )
            error.text = (
                collection_detail
                or captured_diagnostic
                or f"Unit {safe_target} failed during pytest collection."
            )
        elif status == "failed":
            failure = ET.SubElement(
                case,
                "failure",
                {
                    "message": f"pytest exited with code {result.returncode}",
                    "type": "failure",
                },
            )
            failure.text = (
                detail_longrepr
                or captured_diagnostic
                or f"Unit {safe_target} failed in isolated mode."
            )
        elif status == "crashed":
            killed = is_external_kill(result.returncode)
            error = ET.SubElement(
                case,
                "error",
                {
                    "message": (
                        f"isolated unit {death_text(result.returncode)}"
                        if killed
                        else f"isolated unit crashed (returncode {result.returncode})"
                    ),
                    "type": "crashed",
                },
            )
            error.text = (
                detail_longrepr
                or captured_diagnostic
                or f"Unit {safe_target} {'was killed' if killed else 'crashed'} in isolated mode."
            )
        elif status == "timeout":
            error = ET.SubElement(
                case,
                "error",
                {
                    "message": "isolated unit timed out",
                    "type": "timeout",
                },
            )
            error.text = (
                detail_longrepr
                or captured_diagnostic
                or f"Unit {safe_target} timed out in isolated mode."
            )
        elif status == "empty":
            skipped_node = ET.SubElement(case, "skipped", {"message": "no tests collected"})
            skipped_node.text = f"Unit {safe_target} collected no tests."
        elif genuine_skip_only(unit_detail, status):
            skipped_node = ET.SubElement(
                case,
                "skipped",
                {"message": "tests were skipped", "type": "skip"},
            )
            skipped_node.text = _junit_sanitize_xml_text(skip_reason_text(unit_detail))
        elif status == "escalated":
            error = ET.SubElement(
                case,
                "error",
                {"message": "unit escalated to per-test isolation", "type": "escalated"},
            )
            error.text = detail_longrepr or (
                f"Unit {safe_target} crashed at file granularity and was expanded to per-test "
                "isolation."
            )
        elif status == "crash_limited":
            error = ET.SubElement(
                case,
                "error",
                {
                    "message": "skipped after per-file crash limit was reached",
                    "type": "crash_limited",
                },
            )
            error.text = detail_longrepr or (
                f"Unit {safe_target} was skipped because this file exceeded the configured "
                "per-file crash limit in isolated mode."
            )

        # Sanitize AFTER json.dumps: the finding lines are JSON text (their
        # controls are already JSON-escaped, so this is a no-op there) and
        # pre-escaping fields would corrupt the decoded finding.
        serialized_detail = _junit_sanitize_xml_text(public_detail_output(result, unit_detail))
        if serialized_detail:
            output = ET.SubElement(case, "system-out")
            output.text = serialized_detail

        if has_collection and has_provider:
            collection_case = ET.SubElement(
                suite,
                "testcase",
                {
                    "classname": class_name,
                    "name": f"{case_name}::collection-error",
                    "time": "0.000000",
                },
            )
            error = ET.SubElement(
                collection_case,
                "error",
                {"message": "pytest collection failed", "type": "collection"},
            )
            error.text = (
                collection_detail
                or captured_diagnostic
                or f"Unit {safe_target} failed during pytest collection."
            )

        if has_harness and (has_provider or has_collection):
            harness_case = ET.SubElement(
                suite,
                "testcase",
                {
                    "classname": class_name,
                    "name": f"{case_name}::harness-error",
                    "time": "0.000000",
                },
            )
            error = ET.SubElement(
                harness_case,
                "error",
                {
                    "message": "report log completion could not be verified",
                    "type": "incomplete",
                },
            )
            error.text = (
                harness_longrepr
                or captured_diagnostic
                or f"Unit {safe_target} has additional harness error evidence."
            )

    for event_offset, event in enumerate(recovery_events):
        trigger = _junit_sanitize_xml_text(str(event.get("trigger_unit") or "provider"))
        recovery_class, recovery_name = final_identities[len(effective_results) + event_offset]
        case = ET.SubElement(
            suite,
            "testcase",
            {
                "classname": recovery_class,
                "name": recovery_name,
                "time": "0.000000",
            },
        )
        error = ET.SubElement(
            case,
            "error",
            {
                "message": f"daemon became unreachable after {trigger}",
                "type": "daemon-recovery",
            },
        )
        error.text = _junit_sanitize_xml_text(
            str(event.get("label") or "provider became unreachable")
        )

    _append_run_limits(suite, details.values(), None)  # this report has no coverage
    tree = ET.ElementTree(suite)
    ET.indent(tree, space="  ")
    _write_whole_xml(path, tree)


# Outcomes rendering as a JUnit <error>: hard infrastructure-level
# problems, never assertion failures.
_JUNIT_ERROR_OUTCOMES = frozenset({"error", "crashed", "timeout", "crash_limited"})

# Outcomes rendering as a JUnit <skipped>: genuine skips plus expected
# failures (pytest junitxml tradition: xfail -> skipped).
_JUNIT_SKIPPED_OUTCOMES = frozenset({"skipped", "xfailed"})


def _write_whole_xml(path: Path, tree: ET.ElementTree[Any]) -> None:
    """``tree.write``, but a report that does not fit on the disk leaves the old file."""
    buffer = io.BytesIO()
    tree.write(buffer, encoding="utf-8", xml_declaration=True)
    write_whole_text(path, buffer.getvalue().decode("utf-8"))


def append_junit_incomplete_case(path: Path, message: str) -> bool:
    """Add an ``incomplete`` error to a finished JUnit file and keep its test cases.

    Returns ``False``, leaving the file alone, when it cannot be read as JUnit.
    """
    return append_junit_error_case(path, "<run>", "incomplete", message)


def append_junit_error_case(path: Path, name: str, kind: str, message: str) -> bool:
    """Add an error that belongs to no test of a finished JUnit file, as above."""
    tree, suite = _read_junit(path)
    if tree is None or suite is None:
        return False
    try:
        totals = {key: int(suite.get(key) or 0) + 1 for key in ("tests", "errors")}
    except ValueError:
        return False
    case = ET.SubElement(
        suite, "testcase", {"classname": "pkcs11-check", "name": name, "time": "0.000"}
    )
    ET.SubElement(case, "error", {"type": kind, "message": _junit_sanitize_xml_text(message)})
    for key, total in totals.items():
        suite.set(key, str(total))
    _write_whole_xml(path, tree)
    return True


def append_junit_run_limits(
    path: Path, units: Iterable[object], coverage: Mapping[str, Any] | None
) -> None:
    """Add what the token could not do to a JUnit file that pytest wrote."""
    tree, suite = _read_junit(path)
    if tree is not None and suite is not None and _append_run_limits(suite, units, coverage):
        _write_whole_xml(path, tree)


def _read_junit(path: Path) -> tuple[ET.ElementTree[ET.Element] | None, ET.Element | None]:
    """The first test suite in a JUnit file that pytest wrote in this run, if it is one."""
    try:
        tree = ET.parse(path)  # nosec B314
    except (OSError, ET.ParseError):
        return None, None
    return tree, next(tree.getroot().iter("testsuite"), None)


def _append_run_limits(
    suite: ET.Element, units: Iterable[object], coverage: Mapping[str, Any] | None
) -> bool:
    """Add what the token could not do, as the console says it. Return whether there is any."""
    known = [unit for unit in units if isinstance(unit, Mapping)]
    texts = (describe_skips(known), describe_missing_functions(known, coverage))
    if limits := [text for text in texts if text]:
        ET.SubElement(suite, "system-out").text = _junit_sanitize_xml_text("\n".join(limits))
    return bool(limits)


def _junit_detail_text(record: Mapping[str, Any]) -> str:
    """Failure/skip detail for one test record (reason first, then longrepr)."""
    longrepr = record.get("longrepr")
    text = str(longrepr) if longrepr else ""
    wasxfail = record.get("wasxfail")
    if wasxfail and str(wasxfail) not in text:
        reason = str(wasxfail)
        text = f"{reason}\n{text}" if text else reason
    return text


def _junit_first_line(detail: str, fallback: str) -> str:
    stripped = detail.strip()
    if not stripped:
        return fallback
    return stripped.splitlines()[0]


# Outside the XML 1.0 Char production: tab/LF/CR plus #x20-#xD7FF,
# #xE000-#xFFFD, #x10000-#x10FFFF survive; everything else (notably
# NUL and ANSI escapes from captured diagnostics) is backslash-escaped.
_JUNIT_XML_BAD_CHARS = re.compile("[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _junit_escape_bad_char(match: re.Match[str]) -> str:
    """Render one run of non-XML characters as backslash escapes."""
    out = []
    for char in match.group(0):
        code = ord(char)
        out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
    return "".join(out)


def _junit_sanitize_xml_text(text: str) -> str:
    """Escape characters that would make JUnit output not well-formed (CX6a).

    Escapes (``\\x1b``) rather than stripping: stripping collapses
    distinct test ids (``[AB]`` vs ``[A\\x1bB]``) into one identity and a
    first-wins consumer could discard the failure (DX6). The escape is
    injective over the bad-character set but not over full strings: a
    literal ``\\x1b`` collides with an escaped ESC, so the renderer
    disambiguates on actual collision (``_junit_unique_identity``).
    """
    return _JUNIT_XML_BAD_CHARS.sub(_junit_escape_bad_char, text)


def _junit_unique_identity(
    seen: set[tuple[str, str]],
    class_name: str,
    case_name: str,
    disambiguator: str,
) -> tuple[str, str]:
    """Claim a collision-free (classname, name) identity for one testcase (EX5).

    The first occurrence keeps the clean name (no suffix churn for
    normal runs); a repeat appends a deterministic ``#<sha256-8>``
    suffix over the sanitized identity plus caller distinguishing
    material, re-checked against every emitted identity, so a
    first-wins consumer cannot discard a failure it dedups away.
    """
    key = (class_name, case_name)
    if key not in seen:
        seen.add(key)
        return key
    base = f"{class_name}\0{case_name}\0{disambiguator}"
    nonce = 0
    while True:
        digest = hashlib.sha256(f"{base}\0{nonce}".encode(errors="surrogatepass")).hexdigest()[:8]
        candidate = (class_name, f"{case_name}#{digest}")
        if candidate not in seen:
            seen.add(candidate)
            return candidate
        nonce += 1


def _append_junit_outcome(case: ET.Element, outcome: str, detail: str) -> str:
    """Attach the JUnit outcome child for one testcase; return its bucket.

    Buckets are ``failure`` (failed), ``error`` (error/crashed/timeout/
    crash_limited, plus anything unrecognized -- an unknown outcome must
    stay loud, never render as a pass), ``skipped``
    (skipped/xfailed), or ``passed`` (passed/xpassed: a strict xpass
    never survives as xpassed, it fails upstream). Buckets match on the
    raw outcome; every rendered string is sanitized for XML (CX6a).
    """
    clean_detail = _junit_sanitize_xml_text(detail)
    message = _junit_first_line(clean_detail, _junit_sanitize_xml_text(outcome))
    xml_type = _junit_sanitize_xml_text(outcome)
    if outcome == "failed":
        failure = ET.SubElement(case, "failure", {"message": message, "type": xml_type})
        if clean_detail:
            failure.text = clean_detail
        return "failure"
    if outcome in _JUNIT_ERROR_OUTCOMES or outcome not in RESULT_OUTCOME_KEYS:
        error = ET.SubElement(case, "error", {"message": message, "type": xml_type})
        if clean_detail:
            error.text = clean_detail
        return "error"
    if outcome in _JUNIT_SKIPPED_OUTCOMES:
        skipped = ET.SubElement(case, "skipped", {"message": message})
        if clean_detail:
            skipped.text = clean_detail
        return "skipped"
    return "passed"


def _junit_one_case_per_test(
    records: Sequence[Mapping[str, Any]], counts: Mapping[str, Any]
) -> list[tuple[Mapping[str, Any], list[Mapping[str, Any]]]]:
    """The records that are a testcase, each with the other records of the same test.

    A test counts once, by its worst outcome, but can have a record for its call and one
    for its teardown. Records that the counts cover stay testcases of their own.
    """
    surplus = Counter(str(record.get("outcome", "")) for record in records)
    surplus.subtract({key: value for key, value in counts.items() if isinstance(value, int)})
    worst: dict[str, Mapping[str, Any]] = {}
    for record in records:
        nodeid = str(record.get("nodeid") or "")
        kept = worst.get(nodeid)
        if kept is None or outcome_is_higher(str(record.get("outcome")), str(kept.get("outcome"))):
            worst[nodeid] = record
    others: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    cases: list[tuple[str, Mapping[str, Any]]] = []
    for record in records:
        nodeid, outcome = str(record.get("nodeid") or ""), str(record.get("outcome", ""))
        if counts and nodeid and record is not worst[nodeid] and surplus[outcome] > 0:
            surplus[outcome] -= 1
            others[nodeid].append(record)
        else:
            cases.append((nodeid, record))
    return [(record, others[nodeid] if record is worst[nodeid] else []) for nodeid, record in cases]


def _junit_skipped_tests(
    unit: Mapping[str, Any], records: Sequence[Mapping[str, Any]], counts: Mapping[str, Any]
) -> list[Mapping[str, Any]]:
    """A record for each skipped test that the unit names only with its reason.

    ``tests`` has the results that need a look. Never more than the counted skips.
    """
    reasons = unit.get(_LOGICAL_SKIP_REASONS)
    counted = counts.get("skipped", 0)
    if not isinstance(reasons, Mapping) or not isinstance(counted, int):
        return []
    known = {record.get("nodeid") for record in records}
    missing = counted - sum(record.get("outcome") == "skipped" for record in records)
    named = [
        {"nodeid": nodeid, "outcome": "skipped", "longrepr": reason}
        for nodeid, reason in reasons.items()
        if isinstance(nodeid, str) and isinstance(reason, str) and nodeid not in known
    ]
    return list(named[: max(missing, 0)])


def write_junit_from_results_payload(
    path: Path,
    payload: Mapping[str, Any],
    *,
    suite_name: str = "pkcs11-check",
) -> None:
    """Write JUnit XML rendered from a unified results payload.

    The ``--junit-file`` sidecar (#134): the same evidence the JSON
    summary uses (units + counts + test records), one ``<testcase>`` per
    test, so the testsuite counts equal the JSON summary totals:
    ``tests`` = total, ``failures`` = failed, ``errors`` =
    error+crashed+timeout+crash_limited, ``skipped`` = skipped+xfailed
    (xpassed renders as a plain passing case).

    Units whose counts exceed their records (the JSON writer bumps a
    count when a verified-complete unit carries no matching evidence --
    e.g. a crashed unit with zero records -- and daemon-recovery
    pseudo-units, which are counts-only by construction) gain synthetic
    ``<name>::<outcome>#<n>`` cases so the XML stays self-consistent with
    the JSON totals; the index suffix keeps each synthetic identity
    unique so CI cannot dedup them (CX6b). A skipped test has its own name
    and reason where the unit knows them. Records are never dropped: a
    second record of a test that counts once, such as its failed teardown,
    is in the ``<system-out>`` of its case; any other surplus renders in
    full and the counts follow the rendered cases.
    Every rendered string has non-XML characters backslash-escaped (CX6a/DX6).
    Identities that still collide gain a deterministic hash suffix (the
    first keeps the clean name), re-checked, so a first-wins consumer
    cannot discard a failure (EX5).
    """
    raw_units = payload.get("units")
    units = raw_units if isinstance(raw_units, list) else []
    suite = ET.Element("testsuite", {"name": _junit_sanitize_xml_text(suite_name)})
    failures = errors = skipped = 0
    duration_s = 0.0
    seen: set[tuple[str, str]] = set()
    for unit in units:
        if not isinstance(unit, Mapping):
            continue
        target = str(unit.get("target", ""))
        duration = unit.get("duration_s", 0.0)
        if isinstance(duration, (int, float)):
            duration_s += float(duration)
        raw_counts = unit.get("counts")
        counts = raw_counts if isinstance(raw_counts, Mapping) else {}
        raw_tests = unit.get("tests")
        records = raw_tests if isinstance(raw_tests, list) else []
        records = [record for record in records if isinstance(record, Mapping)]
        records += _junit_skipped_tests(unit, records, counts)
        rendered: dict[str, int] = {}
        for record, others in _junit_one_case_per_test(records, counts):
            outcome = str(record.get("outcome", ""))
            nodeid = record.get("nodeid")
            raw_class, raw_case = _junit_case_identity(str(nodeid) if nodeid else target)
            class_name = _junit_sanitize_xml_text(raw_class)
            case_name = _junit_sanitize_xml_text(raw_case)
            detail = _junit_detail_text(record)
            class_name, case_name = _junit_unique_identity(
                seen, class_name, case_name, f"{raw_class}\0{raw_case}\0{outcome}\0{detail}"
            )
            case = ET.SubElement(
                suite,
                "testcase",
                {"classname": class_name, "name": case_name, "time": "0.000000"},
            )
            bucket = _append_junit_outcome(case, outcome, detail)
            if others:
                texts = (f"also {o.get('outcome')}: {_junit_detail_text(o)}" for o in others)
                ET.SubElement(case, "system-out").text = _junit_sanitize_xml_text("\n".join(texts))
            if bucket == "failure":
                failures += 1
            elif bucket == "error":
                errors += 1
            elif bucket == "skipped":
                skipped += 1
            rendered[outcome] = rendered.get(outcome, 0) + 1
        for outcome in RESULT_OUTCOME_KEYS:
            expected = counts.get(outcome, 0)
            if not isinstance(expected, int) or expected <= 0:
                continue
            for index in range(expected - rendered.get(outcome, 0)):
                raw_class, raw_base = _junit_case_identity(target)
                class_name = _junit_sanitize_xml_text(raw_class)
                base_name = _junit_sanitize_xml_text(raw_base)
                class_name, synth_name = _junit_unique_identity(
                    seen,
                    class_name,
                    f"{base_name}::{outcome}#{index + 1}",
                    f"{target}\0{outcome}#{index}",
                )
                case = ET.SubElement(
                    suite,
                    "testcase",
                    {
                        "classname": class_name,
                        "name": synth_name,
                        "time": "0.000000",
                    },
                )
                bucket = _append_junit_outcome(case, outcome, "")
                if bucket == "failure":
                    failures += 1
                elif bucket == "error":
                    errors += 1
                elif bucket == "skipped":
                    skipped += 1
    _append_run_limits(suite, units, payload.get("coverage"))
    suite.set("tests", str(len(suite.findall("testcase"))))
    suite.set("failures", str(failures))
    suite.set("errors", str(errors))
    suite.set("skipped", str(skipped))
    suite.set("time", f"{duration_s:.6f}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tree = ET.ElementTree(suite)
    ET.indent(tree, space="  ")
    _write_whole_xml(path, tree)


def write_isolated_report(
    config: IsolatedReportConfig,
    state: FileRunState,
    *,
    per_unit_details: dict[str, dict[str, Any]] | None = None,
    owner_aliases: _ReportOwnerAliases | None = None,
) -> None:
    """Write the requested aggregated report format for an isolated run."""
    if config.output_format == "json":
        write_isolated_json_report(
            config.output_path,
            state,
            per_unit_details=per_unit_details,
            owner_aliases=owner_aliases,
            selection=config.selection,
        )
        return
    write_isolated_junit_report(
        config.output_path,
        state,
        per_unit_details=per_unit_details,
        owner_aliases=owner_aliases,
    )
