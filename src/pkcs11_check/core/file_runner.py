"""Per-unit pytest runner with subprocess isolation and resume support."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import nullcontext, suppress
from dataclasses import dataclass, field, replace
from functools import cache, wraps
from pathlib import Path
from typing import IO, Any, Literal

from rich.console import Console
from rich.markup import escape
from rich.text import Text

from pkcs11_check.classification import Classification, serialize
from pkcs11_check.core import changed_pins, fork_server, never_called, process_log
from pkcs11_check.core._counters_durability import (
    COUNTERS_ATTEMPT_ENV,
    COUNTERS_DIR_ENV,
    COUNTERS_ROLE_ENV,
    COUNTERS_UNIT_ENV,
    RECOVERY_SUPPLEMENTS_SUFFIX,
    CounterPersistenceError,
    CountersBarrierPlan,
    _record_identity_hex,
    append_supplement_records,
    collect_unit,
    discard_barrier_staging,
    discard_barrier_staging_if,
    durability_dir,
    prepare_resume,
    release_barrier_lock,
    supplements_path,
    sweep_orphans,
    try_acquire_barrier_lock,
    unseal,
    write_recovery_supplements,
)
from pkcs11_check.core._crash_classify import (
    _analyze_report_jsonl as _analyze_report_jsonl,
)
from pkcs11_check.core._crash_classify import (
    _crash_culprit_from_phases as _crash_culprit_from_phases,
)
from pkcs11_check.core._crash_classify import (
    _identify_crash_culprit as _identify_crash_culprit,
)
from pkcs11_check.core._crash_classify import (
    _identify_crash_culprit_from_records as _identify_crash_culprit_from_records,
)
from pkcs11_check.core._crash_classify import (
    _maybe_set_crash_journal as _maybe_set_crash_journal,
)
from pkcs11_check.core._crash_classify import (
    _read_jsonl_results as _read_jsonl_results,
)
from pkcs11_check.core._crash_classify import (
    _record_crash_phase as _record_crash_phase,
)
from pkcs11_check.core._crash_classify import (
    _status_from_returncode as _status_from_returncode,
)
from pkcs11_check.core._crash_classify import (
    closing_text as closing_text,
)
from pkcs11_check.core._crash_classify import (
    crash_classification as crash_classification,
)
from pkcs11_check.core._escalation import (
    _class_and_function_units,
)
from pkcs11_check.core._escalation import (
    _count_test_level_crashes_for_file as _count_test_level_crashes_for_file,
)
from pkcs11_check.core._escalation import (
    _effective_granularity as _effective_granularity,
)
from pkcs11_check.core._escalation import (
    _escalate_current_file as _escalate_current_file,
)
from pkcs11_check.core._escalation import (
    _insert_escalated_units as _insert_escalated_units,
)
from pkcs11_check.core._escalation import (
    _limit_remaining_units_for_file as _limit_remaining_units_for_file,
)
from pkcs11_check.core._escalation import (
    _promote_crashing_unit as _promote_crashing_unit,
)
from pkcs11_check.core._escalation import (
    _record_result as _record_result,
)
from pkcs11_check.core._escalation import (
    _refresh_state_plan as _refresh_state_plan,
)
from pkcs11_check.core._file_replace import write_whole_text
from pkcs11_check.core._jsonl_extract import (
    _emit_external_provision_banner as _emit_external_provision_banner,
)
from pkcs11_check.core._jsonl_extract import (
    announce_provisioning as announce_provisioning,
)
from pkcs11_check.core._jsonl_extract import (
    announce_run_limits as announce_run_limits,
)
from pkcs11_check.core._jsonl_extract import (
    extract_call_counters_from_jsonl as extract_call_counters_from_jsonl,
)
from pkcs11_check.core._jsonl_extract import (
    extract_coverage_from_jsonl as extract_coverage_from_jsonl,
)
from pkcs11_check.core._jsonl_extract import (
    extract_provenance_from_jsonl as extract_provenance_from_jsonl,
)
from pkcs11_check.core._jsonl_extract import (
    extract_provisioning_from_jsonl as extract_provisioning_from_jsonl,
)
from pkcs11_check.core._jsonl_extract import (
    extract_run_ids_from_jsonl as extract_run_ids_from_jsonl,
)
from pkcs11_check.core._jsonl_extract import (
    postprocess_jsonl_to_unified as postprocess_jsonl_to_unified,
)
from pkcs11_check.core._report_records import (
    _COMPLIANCE_NOTE_FIELDS as _COMPLIANCE_NOTE_FIELDS,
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
    _build_report_owner_aliases as _build_report_owner_aliases,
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
    _hydrate_process_observations as _hydrate_process_observations,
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
    _report_record_cache_dir as _report_record_cache_dir,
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
    _write_static_skip_report_record_cache as _write_static_skip_report_record_cache,
)
from pkcs11_check.core._report_records import (
    _write_unit_report_record_cache as _write_unit_report_record_cache,
)
from pkcs11_check.core._report_records import (
    _write_unit_report_record_cache_from_jsonl_paths as _write_unit_report_record_cache_from_jsonl_paths,  # noqa: E501
)
from pkcs11_check.core._report_records import (
    extract_quality_report_evidence_from_jsonl as extract_quality_report_evidence_from_jsonl,
)
from pkcs11_check.core._report_records import (
    extract_quality_report_records_from_jsonl as extract_quality_report_records_from_jsonl,
)
from pkcs11_check.core._report_records import (
    unprovable_count_detail as unprovable_count_detail,
)
from pkcs11_check.core._report_records import (
    write_quality_json_report as write_quality_json_report,
)
from pkcs11_check.core._report_records import (
    write_report_jsonl as write_report_jsonl,
)
from pkcs11_check.core._report_rollback import (
    PriorShardRollback as PriorShardRollback,
)
from pkcs11_check.core._report_writers import (
    _build_isolated_json_payload as _build_isolated_json_payload,
)
from pkcs11_check.core._report_writers import (
    _junit_case_identity as _junit_case_identity,
)
from pkcs11_check.core._report_writers import (
    append_junit_error_case as append_junit_error_case,
)
from pkcs11_check.core._report_writers import (
    append_junit_incomplete_case as append_junit_incomplete_case,
)
from pkcs11_check.core._report_writers import (
    append_junit_run_limits as append_junit_run_limits,
)
from pkcs11_check.core._report_writers import (
    write_isolated_json_report as write_isolated_json_report,
)
from pkcs11_check.core._report_writers import (
    write_isolated_junit_report as write_isolated_junit_report,
)
from pkcs11_check.core._report_writers import (
    write_isolated_report as write_isolated_report,
)
from pkcs11_check.core._report_writers import (
    write_junit_from_results_payload as write_junit_from_results_payload,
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
    StateFingerprintMismatchError as StateFingerprintMismatchError,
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
    moved_units_hint,
)
from pkcs11_check.core._run_state import (
    save_run_state as save_run_state,
)
from pkcs11_check.core._run_state import (
    units_remaining_for_resume as units_remaining_for_resume,
)
from pkcs11_check.core._run_state import (
    units_without_final_result as units_without_final_result,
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
    FileKeys as FileKeys,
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
    RanBy,
    _failed_test_lines,
    _incomplete_lines,
    _report_counter_lines,
    _reports_line,
    _unit_totals_line,
    time_limit_lines,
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
from pkcs11_check.core._secrets import HideInParts, hide_pins, secret_values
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
    _final_state_exit_code as _final_state_exit_code,
)
from pkcs11_check.core._unit_details import (
    _group_results_by_file as _group_results_by_file,
)
from pkcs11_check.core._unit_details import (
    _increment_diagnostic_count as _increment_diagnostic_count,
)
from pkcs11_check.core._unit_details import (
    _mechanism_name_set as _mechanism_name_set,
)
from pkcs11_check.core._unit_details import (
    _merge_attempt_details as _merge_attempt_details,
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
    _resume_exit_code as _resume_exit_code,
)
from pkcs11_check.core._unit_details import (
    _special_test_entry_from_result as _special_test_entry_from_result,
)
from pkcs11_check.core._unit_details import (
    _synthetic_file_skip_detail as _synthetic_file_skip_detail,
)
from pkcs11_check.core._unit_details import (
    find_lost_records,
    mark_cut_records,
    note_interrupted_units,
    with_interrupted_units,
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
from pkcs11_check.core._unit_tests import (
    UNCOLLECTED,
    DeathCount,
    WithoutResult,
    crash_returncode,
    culprit_entries,
    death_without_test,
    how_it_died,
    kill_note,
    name_dead_test,
    name_in_file,
    remember_dead_tests,
    restore_deaths,
    session_cut_off,
    tests_in_unit,
    tests_with_a_result,
)
from pkcs11_check.core.bounded_output import BoundedCapture
from pkcs11_check.core.call_counters import ISOLATION_ENV, RUN_ID_ENV
from pkcs11_check.core.characterization.profile_auth import (
    native_profile_user,
    profile_user_setup_unverified,
)
from pkcs11_check.core.checked_settings import FOLDER_ENV as CHECKED_SETTINGS_ENV
from pkcs11_check.core.child_progress import (
    CUT_OFF_TYPE,
    PROGRESS_ENV,
    after_tests,
    closing_step,
    ended_in_the_unload,
    progress_file_for,
    read_progress,
    running_test,
    settle,
    take_stderr,
    timeout_exit_was_due,
)
from pkcs11_check.core.cleanup_evidence import (
    CLEANUP_EVIDENCE_ENV,
    KIND_MODULE_FINALIZE,
    CleanupEvidenceState,
    cleanup_sidecar_for,
    read_cleanup_evidence,
)
from pkcs11_check.core.collection import CollectedPytestItem, collect_pytest_item_metadata
from pkcs11_check.core.collection_errors import (
    collection_failure_sidecar_path,
    ensure_failed_collection_report,
)
from pkcs11_check.core.crash_codes import crash_detail_name, is_crash_returncode
from pkcs11_check.core.device_gone import DEVICE_GONE_ENV, print_losses, read_events
from pkcs11_check.core.fork_server import IMPORTS_OF, ForkServers
from pkcs11_check.core.nodeids import normalize_nodeid, pytest_target_args
from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.core.profile_budget import ProfileBudgetExpiredError, seconds_remaining
from pkcs11_check.core.provider_workers import (
    WORKER_ENV,
    RunWorker,
    WorkerLane,
    WorkerPool,
    WorkerStoppedError,
)
from pkcs11_check.core.recovery import (
    Liveness,
    RecoveryConfig,
    RecoveryController,
    RecoveryOutcome,
    probe_provider_liveness,
    probe_provider_liveness_detailed,
    run_recover_cmd,
)
from pkcs11_check.core.report_log import (
    QualityReportEvidence,
    SessionCompletionTracker,
    iter_report_log_records,
    parse_report_log_line,
)
from pkcs11_check.core.request_history import describe_changes, settle_run
from pkcs11_check.core.test_selection import extract_required_mechanisms, write_deselect_file
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.core.toml_settings import read_toml_settings
from pkcs11_check.provenance import (
    known_run_ids,
    mixed_data_sets,
    mixed_versions,
    note_data_used,
    note_version_used,
    provenance_report,
)
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV

_MAX_TIMEOUT_RETRIES = 3
# Marker matched against captured output to tell "the module tore the process
# down" apart from "Python died normally".  Mirrors the probe layer's
# abrupt-exit discriminator (testcases/_probes/runner.py): a C exit() from
# inside a PKCS#11 call pre-empts CPython entirely, so there is nothing to
# print, while every Python-level death leaves a traceback.
_PYTHON_TRACEBACK_MARKER = "Traceback (most recent call last)"
# pytest's own codes for an interruption, an internal error and a usage error. The code alone
# does not say who ended the process. pytest removes the progress file on each of these ways
# out, so a module is blamed for such a code only if the file was still there.
_PYTEST_EXIT_CODES = frozenset({2, 3, 4})
# Upper bound for the record-presence scan: the first test's setup-phase
# record appears at the head of the stream, so a small prefix suffices.
_TEST_REPORT_SCAN_LIMIT = 4 * 1024 * 1024
_TEST_REPORT_NEEDLE = b'"$report_type": "TestReport"'
# Exit code when the selection (module/marker/match/path) collected ZERO tests:
# a run that executed nothing must not report success. Maps to the contract's
# "couldn't run" code 2 (docs/integration-contract.md), so CI gates on rc>=2.
_NO_TESTS_COLLECTED_EXIT = 2
# After a child exits on its own, any un-read pipe data is at most the OS pipe
# buffer and drains in milliseconds. Cap the post-exit reader-thread join so a
# grandchild that inherited the pipe write-end cannot stall the runner for the
# full per-test timeout (issue #3: Windows "hangs, single CTRL-C unblocks", where
# a provider DLL more readily leaves a handle-inheriting helper process). Daemon
# readers are abandoned after the grace and die at process exit.
_POST_EXIT_DRAIN_GRACE_S = 3.0


class PublicationError(Exception):
    """An isolated publication fault after rollback (039 failure channel).

    Direct ``Exception`` subclass (NOT ``OSError``/``FileNotFoundError``/
    ``ValueError``/``CounterPersistenceError``): raised by the arm guard
    itself after rollback (never inside the transaction, so no
    self-capture), it matches no typed catch on the way out and reaches
    the CLI call-site catch ahead of the typed catch. Always raised
    ``from`` the original fault, carrying the rollback evidence (arm +
    committed flag + restored labels) for diagnosis only: the CLI
    reads NOTHING from the carrier but ``fault`` -- it unwraps and
    re-raises the ORIGINAL fault so per-site routing is preserved
    exactly, and the committed flag stands exactly as the callback
    left it (never re-derived there). Post-commit secondary
    (quality/JUnit) faults stay RAW -- only pre-commit publication
    faults wrap.
    """

    def __init__(
        self,
        fault: Exception,
        *,
        arm: str,
        committed: bool,
        restored: tuple[str, ...],
    ) -> None:
        self.fault = fault
        self.arm = arm
        self.committed = committed
        self.restored = restored
        super().__init__(f"isolated {arm} publication failed and rolled back ({fault})")


def _stream_has_test_reports(jsonl_path: Path | None) -> bool:
    """Whether the report stream holds any test-phase record.

    The first test's setup-phase record appears at the head of the stream, so
    a bounded prefix scan suffices.  A chunk-overlap tail keeps a needle split
    across two reads detectable.
    """

    if jsonl_path is None:
        return False
    needle = _TEST_REPORT_NEEDLE
    try:
        with jsonl_path.open("rb") as handle:
            remaining = _TEST_REPORT_SCAN_LIMIT
            carry = b""
            while remaining > 0:
                chunk = handle.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                if needle in carry + chunk:
                    return True
                carry = (carry + chunk)[-(len(needle) - 1) :]
    except OSError:
        return False
    return False


def _file_limit_ran_out(status: str, jsonl_path: Path | None) -> bool:
    """Whether the long time limit of a whole file ran out in the setup of its first test.

    A module that hangs while it is loaded can block the timer of the single tests too. Then
    each new try of the file would take the whole limit again, once for every test.
    """
    return (
        status == "timeout"
        and jsonl_path is not None
        and running_test(iter_report_log_records(jsonl_path)) is not None
        and not _stream_has_test_reports(jsonl_path)
        and not _stream_has_timeout_expired(jsonl_path)
    )


def _stream_has_module_load(jsonl_path: Path | None) -> bool:
    """Whether the process ended early and had begun to load the module."""
    return jsonl_path is not None and any(
        record.get("$report_type") == CUT_OFF_TYPE and record.get("module_loaded") is True
        for record in iter_report_log_records(jsonl_path)
    )


def _module_terminated_process(
    *,
    returncode: int,
    session_exitstatus: int | None,
    stdout: str,
    stderr: str,
    jsonl_path: Path | None,
) -> bool:
    """Whether the MODULE tore the file-level pytest process down.

    Requires the full conjunction, mirroring the probe layer:

    * a non-negative exit code (signals take the crash path before this is
      consulted; a C ``exit(0)`` from inside a PKCS#11 call skips
      SessionFinish exactly like ``exit(n)`` does);
    * no SessionFinish record (orderly pytest always writes one, including
      genuine no-tests-collected exit 5 and every all-pass exit 0);
    * no Python traceback in captured output (every Python-level death,
      including pytest internal errors, leaves one);
    * proof that the module could have done it: a test-phase record, or, for a
      death in the first setup or in the collection, the process's own note
      that it had begun to load the module. Without either, for example when a
      broken plugin ends the process, it stays harness evidence. For the exit
      codes that pytest uses itself only the note counts: pytest removes it
      when it ends the process on its own.
    """

    return (
        returncode >= 0
        and session_exitstatus is None
        and _PYTHON_TRACEBACK_MARKER not in stderr
        and _PYTHON_TRACEBACK_MARKER not in stdout
        and (
            _stream_has_module_load(jsonl_path)
            or (returncode not in _PYTEST_EXIT_CODES and _stream_has_test_reports(jsonl_path))
        )
    )


def _module_exited_after_the_tests(
    *, returncode: int, stdout: str, stderr: str, jsonl_path: Path
) -> bool:
    """Whether the process ended with another code than pytest wanted, with the module in it.

    pytest had finished, so only code that runs while the process ends can have changed the
    code, for example the unloading of the module. An error in Python leaves a traceback, and a
    refused final ``C_Finalize`` changes the code to 1 and has a record of its own.
    """
    if returncode < 0 or any(_PYTHON_TRACEBACK_MARKER in text for text in (stdout, stderr)):
        return False
    completion = SessionCompletionTracker()
    loaded = finalize_failed = False
    for record in iter_report_log_records(jsonl_path, on_invalid=completion.invalidate):
        completion.observe(record)
        kind = record.get("$report_type")
        loaded |= kind in ("CoverageReport", "TeardownFinalize")
        finalize_failed |= kind == "TeardownFinalize" and record.get("outcome") != "ok"
    wanted = completion.single_exitstatus
    return loaded and wanted not in (None, returncode) and not finalize_failed


def module_exit_record(nodeid: str, returncode: int, diagnostic: str) -> dict[str, Any]:
    """Return the report record for a module that ended the test process with an exit code."""
    crash = Classification(
        reason="crash",
        outcome="fail",
        severity="HIGH",
        kind=None,
        label=nodeid,
        summary=f"{nodeid}: process terminated itself (exit {returncode})",
        operation=None,
        mechanism=None,
        expected_ckr=None,
        actual_ckr=None,
        spec_ref="",
        source=None,
        vector_id=None,
        detail={
            "mode": "abrupt-exit",
            "returncode": returncode,
            "recovery_obs_seq": None,
            "recovery_pid": None,
        },
    )
    return {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": "call",
        "outcome": "failed",
        "longrepr": (
            f"{diagnostic}\n"
            f"[abrupt-exit] file-level pytest process terminated itself "
            f"with exit code {returncode} without a SessionFinish record"
        ),
        "user_properties": [["pkcs11_classification", serialize([crash])]],
    }


def _unlink_cleanup_sidecar(jsonl_path: Path) -> None:
    """Remove an attempt's FW2 cleanup sidecar beside its report log.

    Irregular evidence (dangling/contradictory/failed finalize) is RETAINED
    on disk: it is the only durable proof of a hang/abort inside cleanup,
    and deleting it unread would erase exactly what FW2 exists to prove.
    """
    sidecar = cleanup_sidecar_for(jsonl_path)
    try:
        state = read_cleanup_evidence(sidecar)
    except Exception:  # noqa: BLE001 - retention check must never break cleanup
        return
    if state.contradictory or state.dangling_kinds:
        return
    if state.outcomes.get(KIND_MODULE_FINALIZE) not in (None, "ok"):
        return
    try:
        sidecar.unlink(missing_ok=True)
    except OSError:
        pass


def _attach_cleanup_evidence(
    run_state: Any | None, state_file: Path, unit: str, jsonl_path: Path | None
) -> Any:
    """Reconcile FW2 cleanup evidence and stamp the attempt observation.

    Returns the CleanupEvidenceState (absent when no path). Stamps the
    caller's in-memory run state when given; disk load/save is only a
    fallback for callers without one. Best-effort: never raises.
    """
    if jsonl_path is None:
        return CleanupEvidenceState(present=False)
    try:
        cleanup_state = read_cleanup_evidence(cleanup_sidecar_for(jsonl_path))
    except Exception:  # noqa: BLE001 - best-effort attach must never raise
        return CleanupEvidenceState(present=True, contradictory=True)
    if not (cleanup_state.present or cleanup_state.contradictory):
        return cleanup_state
    _label = (
        "contradictory"
        if cleanup_state.contradictory
        else "dangling"
        if cleanup_state.dangling_kinds
        else "failed"
        if cleanup_state.failed_kinds
        else "complete"
    )
    _observations: list[Any] | None = None
    _loaded: Any = None
    _owns_state = False
    if run_state is not None:
        _observations = getattr(run_state, "process_observations", None)
    else:
        try:
            _loaded = load_run_state(state_file)
        except Exception:  # noqa: BLE001 - attach is best-effort
            _loaded = None
        if _loaded is not None:
            _observations = _loaded.process_observations
            _owns_state = True
    matched = False
    if _observations is not None:
        for _obs in reversed(_observations):
            if isinstance(_obs, dict) and _obs.get("target") == unit:
                _obs["cleanup_state"] = _label
                if cleanup_state.details:
                    _obs["cleanup_detail"] = cleanup_state.details
                matched = True
                break
    if _owns_state and matched:
        # Attach is best-effort; retention backstops a failed save.
        with contextlib.suppress(Exception):
            save_run_state(state_file, _loaded)
    return cleanup_state


def _cleanup_rejection_reason(
    cleanup_state: Any,
    jsonl_path: Path | None,
    returncode: int,
    session_exitstatus: int | None,
) -> str | None:
    """Human reason when FW2 cleanup evidence rejects verification."""
    if cleanup_state.contradictory:
        return "contradictory cleanup evidence"
    if cleanup_state.has_dangling(KIND_MODULE_FINALIZE):
        return "dangling finalize intent (died or hung inside C_Finalize)"
    finalize_outcome = cleanup_state.outcomes.get(KIND_MODULE_FINALIZE)
    if returncode == 0 and finalize_outcome not in (None, "ok"):
        return "finalize failed but worker exited 0"
    if (
        returncode == 1
        and session_exitstatus == 0
        and finalize_outcome == "ok"
        and jsonl_path is not None
        and _stream_has_failed_teardown_finalize(jsonl_path)
    ):
        return "cleanup evidence contradicts failed-finalize stream record"
    if (
        returncode in {0, 1}
        and finalize_outcome is None
        and jsonl_path is not None
        and _stream_has_coverage_report(jsonl_path)
    ):
        return "missing finalize evidence"
    return None


def _stream_has_coverage_report(jsonl_path: Path | None) -> bool:
    """Whether the stream carries a CoverageReport (raw-present path proof).

    sessionfinish writes CoverageReport only when a raw module instance
    was populated, which is exactly the path that also runs the teardown
    finalize hook -- so its presence proves finalize evidence was due.
    """
    if jsonl_path is None:
        return False
    for record in iter_report_log_records(jsonl_path):
        if record.get("$report_type") == "CoverageReport":
            return True
    return False


def _stream_has_failed_teardown_finalize(jsonl_path: Path | None) -> bool:
    """Whether the attempt stream carries a failed TeardownFinalize record.

    F-044 evidence: a failed C_Finalize is recorded with outcome error, timeout
    or crashed. Malformed lines and a missing stream never verify (False).
    """
    if jsonl_path is None:
        return False
    for record in iter_report_log_records(jsonl_path):
        if record.get("$report_type") != "TeardownFinalize":
            continue
        if record.get("outcome") not in (None, "ok"):
            return True
    return False


_TIMEOUT_EXPIRED_NEEDLE = b'"$report_type": "TimeoutExpired"'


def _stream_has_timeout_expired(jsonl_path: Path | None) -> bool:
    """Whether the attempt stream carries the watchdog's TimeoutExpired record.

    F-012 evidence: the harness-owned event the per-test watchdog emits before
    exiting 124. A byte needle suffices -- providers cannot inject a raw JSONL
    record key (their text lands escaped inside string fields) -- and the scan
    runs only for children that actually exited 124.
    """
    if jsonl_path is None:
        return False
    needle = _TIMEOUT_EXPIRED_NEEDLE
    try:
        with jsonl_path.open("rb") as handle:
            carry = b""
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    return False
                if needle in carry + chunk:
                    return True
                carry = (carry + chunk)[-(len(needle) - 1) :]
    except OSError:
        return False


def _completion_verified_for_attempt(
    jsonl_path: Path | None,
    status: str,
    returncode: int,
    session_exitstatus: int | None,
    *,
    cleanup_expected: bool = False,
) -> bool:
    """Verify normal pytest completion when an attempt emitted a report stream."""
    if status in {"crashed", "timeout"} or jsonl_path is None:
        return True
    # FW2: a durable finalize intent with no outcome means the child died
    # or hung inside C_Finalize -- matching exit codes cannot verify such
    # an attempt clean. When the parent armed evidence for this launch
    # (cleanup_expected), a missing or contradictory sidecar likewise
    # cannot verify: missing completion never qualifies as clean.
    _cleanup = read_cleanup_evidence(cleanup_sidecar_for(jsonl_path))
    if _cleanup.contradictory:
        return False
    if _cleanup.present and _cleanup.has_dangling(KIND_MODULE_FINALIZE):
        return False
    _finalize_outcome = _cleanup.outcomes.get(KIND_MODULE_FINALIZE)
    if returncode in {0, 1, 5} and session_exitstatus == returncode:
        # Evidence-presence gate (FW2): only when the stream proves the
        # finalize hook was expected to run (CoverageReport is written on
        # the raw-present sessionfinish path only; no-raw units legitimately
        # produce no finalize evidence). rc 5 never loads the module. The
        # F-044 path below carries its own positive evidence.
        if cleanup_expected and returncode in {0, 1}:
            if _finalize_outcome is None and _stream_has_coverage_report(jsonl_path):
                return False
        # A failed finalize beside rc 0 is contradictory evidence (the
        # plugin flips the process to 1 on finalize failure); never verify.
        if returncode == 0 and _finalize_outcome not in (None, "ok"):
            return False
        return True
    # F-044 narrow 0-to-1 rule: reportlog writes SessionFinish(0) from the
    # original exitstatus argument, then a failed C_Finalize flips the process
    # to 1. That mismatch verifies ONLY with a failed TeardownFinalize record
    # in the same attempt -- never from the codes alone. A present sidecar
    # must corroborate (ok outcome contradicts the stream claim).
    return (
        returncode == 1
        and session_exitstatus == 0
        and _finalize_outcome != "ok"
        and _stream_has_failed_teardown_finalize(jsonl_path)
    )


# Active counters dir for this process's run (rc2 Task 3). Set by
# run_isolated_pytest_units at run start (env-or-stored resolution); _cache
# and the timeout path read it so per-attempt collection needs no signature
# change. Direct _cache callers (tests) fall back to the environment.
_ACTIVE_COUNTERS_DIR: Path | None = None


def _counters_dir_active() -> Path | None:
    """Return the run's counters dir (run-resolved, else the environment)."""
    if _ACTIVE_COUNTERS_DIR is not None:
        return _ACTIVE_COUNTERS_DIR
    return durability_dir()


def _counters_child_env(
    state: Any, base_env: Mapping[str, str], target: str, role: str
) -> dict[str, str]:
    """Build the counters identity overlay for one child launch.

    Returns {} when durability is disengaged (the base env carries no
    counters dir). Otherwise returns the dir + (unit, attempt, role), with
    the attempt numbered exactly like the process observation this launch
    will append (count of existing observations for (target, role)), so
    the child's self-registration matches the parent's collection key.
    """
    raw_dir = base_env.get(COUNTERS_DIR_ENV, "").strip()
    if not raw_dir:
        return {}
    attempt = sum(
        1
        for previous in getattr(state, "process_observations", [])
        if isinstance(previous, Mapping)
        and previous.get("target") == target
        and previous.get("parent_nodeid") is None
        and previous.get("role") == role
    )
    return {
        COUNTERS_DIR_ENV: raw_dir,
        COUNTERS_UNIT_ENV: target,
        COUNTERS_ATTEMPT_ENV: str(attempt),
        COUNTERS_ROLE_ENV: role if role in ("unit", "retry", "confirmation") else "unit",
    }


def _supplemented_cache_paths(
    state_file: Path, unit: str, jsonl_paths: Sequence[Path]
) -> list[Path]:
    """Prepend a unit's recovery supplements (archived sessions) when present.

    Supplements carry bare archived session records; the cache writer frames
    them as their own scope, so a requeued attempt's counters fold as
    themselves instead of staying dropped. Inert when no supplements exist.
    """
    supplements = supplements_path(state_file, unit)
    if supplements.exists():
        return [supplements, *jsonl_paths]
    return list(jsonl_paths)


def _collect_counters_for_attempt(
    unit: str,
    jsonl_path: Path,
    status: str,
    returncode: int,
    *,
    timed_out: bool = False,
    state: FileRunState | None = None,
) -> None:
    """Collect one attempt's counter evidence into its child JSONL (best effort).

    No-op when durability is disengaged. Collection appends gap-only
    partials + identity-bearing losses BEFORE the cache write, so the unit
    cache carries them; it never touches verdicts, detail, or retention.
    Never raises (collection warns and retains files for a retry).
    """
    counters_dir = _counters_dir_active()
    if counters_dir is None:
        return
    collect_unit(
        counters_dir,
        unit=unit,
        child_jsonl=jsonl_path,
        status=status,
        returncode=returncode,
        timed_out=timed_out,
        current_run=os.environ.get(RUN_ID_ENV, "").strip() or None,
        attempt=_last_attempt(state, unit),
    )


def _last_attempt(state: FileRunState | None, unit: str) -> int:
    """The number of the unit's last process, as in its environment (``_counters_child_env``)."""
    for process in reversed(state.process_observations if state is not None else []):
        if process.get("target") == unit and process.get("parent_nodeid") is None:
            attempt = process.get("attempt")
            return attempt if isinstance(attempt, int) else 0
    return 0


def _verify_counters_application(
    state_file: Path, unit: str, records: list[dict[str, Any]], *, pending: bool
) -> bool:
    """Whether every applied record is readable at its destination (#88R12-5).

    Staging must survive until the recovery records prove readable:
    an applied-but-unreadable batch (torn destination, swallowed
    write) fails the application instead of discarding its staging.
    Records without a stable identity hash are unverifiable and pass
    (they fail open at append time). Never raises.
    """
    wanted: set[str] = set()
    for record in records:
        identity = _record_identity_hex(record)
        if identity is not None:
            wanted.add(identity)
    if not wanted:
        return True
    try:
        if pending:
            # Production-reader parity (see append_supplement_records).
            have = {
                identity
                for record in iter_report_log_records(supplements_path(state_file, unit))
                if (identity := _record_identity_hex(record)) is not None
            }
        else:
            cache_path = _report_record_cache_path(state_file, unit)
            have = set()
            if cache_path.exists():
                for record in _load_report_log_records(cache_path):
                    identity = _record_identity_hex(record)
                    if identity is not None:
                        have.add(identity)
    except OSError:
        return False
    return wanted <= have


@contextlib.contextmanager
def _barrier_gate(root: Path | str) -> Iterator[tuple[bool, OSError | None]]:
    """Hold the per-root barrier lock for one discard, else yield why not.

    Application and fresh-run retirement serialize against barriers
    through this gate (#88R44-[C]r3): a gen check alone cannot close
    the check-then-unlink window, so the discard holds the same lock
    barriers do. Yields ``(admitted, fault)``: False with a None
    fault on contention, False carrying the OSError on a lock fault
    (#88R44-[C]r11 -- callers voice the true cause instead of
    blaming a rival), True with None once held. Never raises.
    """
    try:
        token = try_acquire_barrier_lock(root)
    except OSError as exc:
        yield False, exc
        return
    if token is None:
        yield False, None
        return
    try:
        yield True, None
    finally:
        release_barrier_lock(token)


def _retire_converged_barrier_staging(staged_root: Path | str, plan: CountersBarrierPlan) -> None:
    """Discard a converged plan's staging, generation-bound (#88R44-[C]r3).

    Retires only the generation this plan's barrier wrote: a rival
    barrier's restage between barrier and application survives for
    the next barrier instead of losing its generation. The check
    holds the barrier gate (a gen check alone cannot close the
    check-then-unlink window); contention keeps the staging. Plans
    without ``staging_gen`` keep staging unconditionally: no
    generation proof means no retire authority, even for hand-made
    plans (#88R44-[C]r4-directive). Voices a keep loudly; never
    raises.
    """
    with _barrier_gate(staged_root) as (gated, fault):
        if not gated:
            if fault is not None:
                warnings.warn(
                    f"counter barrier staging in {staged_root} cannot establish "
                    f"the barrier lock ({fault}); kept for the next barrier; exit: "
                    "fix the lock fault and rerun",
                    UserWarning,
                    stacklevel=2,
                )
            else:
                warnings.warn(
                    f"counter barrier staging in {staged_root} may belong to a live "
                    "rival barrier; kept for the next barrier (no lost update)",
                    UserWarning,
                    stacklevel=2,
                )
            return
        if "staging_gen" not in plan:
            warnings.warn(
                f"counter barrier staging in {staged_root} has no generation proof "
                "in this plan; kept for the next barrier (no lost update)",
                UserWarning,
                stacklevel=2,
            )
            return
        retired = discard_barrier_staging_if(staged_root, plan["staging_gen"])
        if not retired:
            warnings.warn(
                f"counter barrier staging in {staged_root} is newer than this plan's "
                "barrier (or the remove failed); kept for the next barrier "
                "(no lost update)",
                UserWarning,
                stacklevel=2,
            )


def _apply_counters_barrier_plan(
    state_file: Path,
    plan: CountersBarrierPlan,
    pending_units: list[str],
    console: Any,
) -> list[str]:
    """Land one resume-barrier plan in supplements/caches; filter skipped units.

    Records for pending units append to per-unit supplements (their rerun's
    cache prepends them); records for other units write through to their
    cache directly. Units with unresolved live writers drop from the pending
    set with a loud warning. Shared by the in-runner application and the
    fingerprint-mismatch refusal path (a refused resume must not drop an
    already-consumed CLI plan).

    Raises:
        CounterPersistenceError: When any destination fails. The barrier
            staging is retained for the next resume (which re-applies
            idempotently); the resume must not proceed without its
            recovered evidence.
    """
    staged_root = plan.get("counters_dir")
    held = plan.get("cleanup_held", [])
    pending_set = set(pending_units)
    failed: list[str] = []
    for unit, records in plan["cache_records"].items():
        if unit in pending_set:
            landed = append_supplement_records(state_file, unit, records)
        else:
            landed = _write_counters_recovery_cache(state_file, unit, records)
        if not landed:
            failed.append(unit)
    for unit, records in plan["cache_records"].items():
        if unit in failed or not records:
            continue
        if not _verify_counters_application(state_file, unit, records, pending=unit in pending_set):
            warnings.warn(
                f"counter barrier plan for {unit} not readable after landing; "
                "staging retained for the next resume",
                UserWarning,
                stacklevel=2,
            )
            failed.append(unit)
    skipped_live = set(plan.get("skipped_live", plan["skipped_units"]))
    for unit in plan["skipped_units"]:
        if unit in skipped_live:
            console.print(
                f"[red]Skipping conflicting rerun[/red] {escape(unit)}: an unverified live "
                f"counter producer is still running there (never assumed quiescent; "
                f"resolve it and resume again)"
            )
        else:
            console.print(
                f"[red]Skipping conflicting rerun[/red] {escape(unit)}: counter evidence there "
                f"is undecided (never assumed quiescent; resolve it and resume again)"
            )
    if plan["consumed"]:
        console.print(
            f"[dim]Counter resume barrier: collected {plan['consumed']} orphaned producer(s)[/dim]"
        )
    if failed:
        raise CounterPersistenceError(
            f"counter barrier plan failed to land for {sorted(failed)}; "
            "staging retained for the next resume"
        )
    if staged_root is None:
        warnings.warn(
            "counter barrier plan names no counters dir; "
            "staging (if any) left for the next barrier",
            UserWarning,
            stacklevel=2,
        )
    elif held or plan["unresolved"]:
        # Held cleanup targets keep their staging: discarding it would
        # expire the authority their retry needs, and the next barrier
        # would re-emit the records a second time. The retry finishes
        # the cleanup without re-emitting, and a later application
        # with nothing held discards the staging (#88R10-4c). The same
        # holds for explicitly unresolved producers: a deferral
        # decided nothing, so its staging (routing memory included)
        # stands for the retry instead of being re-derived blind
        # (#88R29-1).
        names = ", ".join(sorted(Path(entry).name for entry in held[:3]))
        if len(held) > 3:
            names += f", +{len(held) - 3} more"
        detail = (
            f"{len(held)} cleanup target(s) still present ({names})"
            if held
            else f"{len(plan['unresolved'])} producer(s) unresolved"
        )
        warnings.warn(
            f"counter barrier staging in {staged_root} retained: "
            f"{detail}; "
            "the next barrier retries them without re-emitting",
            UserWarning,
            stacklevel=2,
        )
    else:
        # Converged: nothing is held. Retire this plan's staging
        # generation -- the applied records' (or a stale leftover's
        # when nothing landed, clearing a leftover skip-hold with
        # it). Generation-bound under the barrier gate: a rival
        # barrier's newer generation survives for the next barrier
        # instead of losing its generation (#88R44-[C]r3); the
        # helper voices a keep loudly.
        _retire_converged_barrier_staging(staged_root, plan)
    skipped = set(plan["skipped_units"])
    return [unit for unit in pending_units if unit not in skipped]


def _setup_counters_durability(
    state_file: Path,
    state: Any,
    pending_units: list[str],
    resume: bool,
    previous_state: Any | None,
    run_id_value: str | None,
    env: dict[str, str],
    report_config: Any | None,
    console: Any,
    *,
    barrier_plan: CountersBarrierPlan | None = None,
) -> list[str]:
    """Resolve the counters dir and run the start-of-run barrier (rc2 Task 3).

    Fresh runs engage the environment's dir (unsealing a stale seal and
    sweeping torn files; other-run evidence is retained, never destroyed).
    Resumes reuse the state's recorded dir (evidence continuity wins over a
    differing environment, loudly), then run seal-collect-fence: recovered
    evidence routes into supplements (pending units) or cache write-through
    (skipped units), and units with unresolved live writers are dropped
    from the pending set with a loud warning. Returns the filtered pending
    units. Inert when neither the environment nor the state names a dir.

    ``barrier_plan`` is a CLI-provided resume plan (rc2 C2): the CLI runs
    the barrier before preflight and threads the plan down, so the in-runner
    barrier is skipped (guard flag) -- ``prepare_resume`` consumes producer
    files and must never run twice. The per-root barrier lock enforces
    that across processes too (a rival refuses loudly), and application
    retires only its own plan's staging generation (#88R44-[C]r3).
    None runs the barrier here (the fallback for programmatic
    callers).
    """
    global _ACTIVE_COUNTERS_DIR, _unload_failed
    _unload_failed = False
    env_dir = env.get(COUNTERS_DIR_ENV, "").strip()
    stored_dir = (
        getattr(previous_state, "counters_dir", None) if previous_state is not None else None
    )
    if resume and stored_dir:
        if env_dir and env_dir != stored_dir:
            console.print(
                f"[yellow]Counters dir differs from the recorded run dir; "
                f"using the recorded one for evidence continuity:[/yellow] {stored_dir}"
            )
        resolved: str | None = stored_dir
    else:
        resolved = env_dir or None
    if resolved is not None:
        # Children get this path, and a module may change their working directory.
        resolved = os.path.abspath(resolved)
    _ACTIVE_COUNTERS_DIR = Path(resolved) if resolved else None
    if resolved is None:
        return pending_units
    env[COUNTERS_DIR_ENV] = resolved
    counters_root = Path(resolved)
    if getattr(state, "counters_dir", None) != resolved:
        state.counters_dir = resolved
        save_run_state(state_file, state)
    if not resume:
        # Fresh engage serializes against barriers (#88R44-[C]r3):
        # lifting the seal or discarding staging under a live rival
        # barrier would break its quiescence or drop its generation.
        # Contention skips both loudly (evidence retained; the sweep
        # below still runs) instead of failing the fresh run: a live
        # barrier's seal will reject this run's producers visibly if
        # it is still up when they register.
        with _barrier_gate(counters_root) as (gated, fault):
            if not gated:
                if fault is not None:
                    warnings.warn(
                        f"cannot establish the barrier lock for {counters_root} "
                        f"({fault}); fresh engage keeps its seal and staging "
                        "(evidence retained); exit: fix the lock fault and rerun",
                        UserWarning,
                        stacklevel=2,
                    )
                else:
                    warnings.warn(
                        f"a resume barrier holds {counters_root}; fresh engage keeps "
                        "its seal and staging (evidence retained; retry engage after "
                        "the barrier finishes)",
                        UserWarning,
                        stacklevel=2,
                    )
            else:
                try:
                    unseal(counters_root)
                except CounterPersistenceError:
                    pass
                if not discard_barrier_staging(counters_root):
                    warnings.warn(
                        f"stale barrier staging in {counters_root} could not be removed; "
                        "a later resume may re-apply it",
                        UserWarning,
                        stacklevel=2,
                    )
        swept = sweep_orphans(counters_root, current_run=run_id_value)
        if swept["retained"]:
            console.print(
                f"[dim]Counters dir holds {swept['retained']} unclaimed evidence "
                f"file(s) from other runs (retained, not collected)[/dim]"
            )
        return pending_units
    if barrier_plan is None:
        prior_merged = report_config.jsonl_path if report_config is not None else None
        plan = prepare_resume(counters_root, prior_merged_jsonl=prior_merged)
    else:
        plan = barrier_plan
    if not plan.get("barrier_ok", False):
        raise CounterPersistenceError(
            f"counter resume barrier failed for {counters_root}; "
            "refusing to run without proven quiescence"
        )
    pending_units = _apply_counters_barrier_plan(state_file, plan, pending_units, console)
    sweep_orphans(
        counters_root,
        current_run=run_id_value,
        collected_runs=frozenset(plan["collected_runs"]),
        retain_uuids=frozenset(plan.get("unresolved", []) + plan.get("retained_uuids", [])),
    )
    return pending_units


def _write_counters_recovery_cache(
    state_file: Path, unit: str, records: list[dict[str, Any]]
) -> bool:
    """Write recovery records through to one unit's cache (skipped units only).

    Pending units receive recovery evidence via supplements (their rerun
    overwrites the cache); skipped units never rerun, so the cache itself
    carries the records into the merged stream. Idempotent: records
    already cached (a cleanup retry re-applying an applied batch) are
    skipped by identity hash, so the cache never republishes
    (#88R11-7). Returns False (with a warning) on I/O failure. Never
    raises.
    """
    if not records:
        return True
    try:
        cache_path = _report_record_cache_path(state_file, unit)
        existing = _load_report_log_records(cache_path) if cache_path.exists() else []
        applied = {
            identity
            for record in existing
            if (identity := _record_identity_hex(record)) is not None
        }
        fresh: list[dict[str, Any]] = []
        for record in records:
            identity = _record_identity_hex(record)
            if identity is None or identity not in applied:
                if identity is not None:
                    applied.add(identity)
                fresh.append(record)
        _write_unit_report_record_cache(state_file, unit, [*existing, *fresh])
    except (OSError, ValueError) as exc:
        warnings.warn(
            f"counter recovery cache for {unit} failed ({exc}); recovery evidence dropped",
            UserWarning,
            stacklevel=2,
        )
        return False
    return True


def _cache_attempt_report(
    *,
    state_file: Path,
    run_state: Any | None = None,
    unit: str,
    jsonl_path: Path,
    jsonl_paths: Sequence[Path] | None = None,
    detail: dict[str, Any] | None,
    status: str,
    returncode: int,
    session_exitstatus: int | None,
    stdout: str = "",
    stderr: str = "",
    evidence_nodeid: str | None = None,
) -> tuple[dict[str, Any] | None, bool]:
    """Persist one attempt's report evidence, including unverified completion."""
    # Counter durability (rc2 Task 3): collect this attempt's sidecar
    # evidence into the child JSONL first (counters-only: verdicts, detail,
    # and retention untouched), and cache archived recovery sessions
    # alongside. Both are inert when disengaged / absent.
    _collect_counters_for_attempt(
        unit, jsonl_path, status, returncode, timed_out=(status == "timeout"), state=run_state
    )
    jsonl_paths = _supplemented_cache_paths(state_file, unit, jsonl_paths or [jsonl_path])
    # FW2: reconcile cleanup evidence for EVERY attempt (including
    # crashed/timeout) and attach exact state to the attempt's process
    # observation before any unlink path can discard the sidecar.
    _cleanup_state = _attach_cleanup_evidence(run_state, state_file, unit, jsonl_path)
    _cleanup_reason = _cleanup_rejection_reason(
        _cleanup_state, jsonl_path, returncode, session_exitstatus
    )
    completion_verified = _completion_verified_for_attempt(
        jsonl_path, status, returncode, session_exitstatus, cleanup_expected=True
    )
    if not completion_verified:
        if stderr.strip() or stdout.strip():
            diagnostic = stderr.strip() or stdout.strip()
        elif _cleanup_reason is not None:
            diagnostic = (
                f"pytest exited with code {returncode} rejected by cleanup evidence: "
                f"{_cleanup_reason}"
            )
        else:
            diagnostic = (
                f"pytest exited with code {returncode} without a matching SessionFinish record"
            )
        if _cleanup_reason is not None and (stderr.strip() or stdout.strip()):
            diagnostic += f" [cleanup-evidence: {_cleanup_reason}]"
        running = running_test(iter_report_log_records(jsonl_path))
        marker_nodeid = evidence_nodeid or running or unit
        if _module_terminated_process(
            returncode=returncode,
            session_exitstatus=session_exitstatus,
            stdout=stdout,
            stderr=stderr,
            jsonl_path=jsonl_path,
        ):
            # The module terminated its own process (e.g. a C exit() from
            # inside a PKCS#11 call): a crash finding by project doctrine, kept
            # in provider counts.  It must never become inferred harness_error.
            # It is the finding of the test that was running, when one was.
            marker_nodeid = evidence_nodeid or _identify_crash_culprit(jsonl_path)[0] or unit
            abrupt = module_exit_record(marker_nodeid, returncode, diagnostic)
            with jsonl_path.open("a", encoding="utf-8") as report_fh:
                report_fh.write(json.dumps(abrupt) + "\n")
            # Read again with that record, so that the exit counts once: as in the
            # report that is made from the log.
            detail = _merge_special_entries_into_detail(
                _analyze_report_jsonl(jsonl_path)[0],
                [
                    {
                        "nodeid": marker_nodeid,
                        "outcome": "failed",
                        "evidence_type": "provider-crash",
                        "returncode": returncode,
                        "completion_verified": False,
                        "longrepr": diagnostic,
                    }
                ],
            )
            detail["incomplete"] = True
            _write_unit_report_record_cache_from_jsonl_paths(
                state_file, unit, jsonl_paths or [jsonl_path]
            )
            return detail, completion_verified
        marker = {
            "$report_type": "HarnessError",
            "nodeid": marker_nodeid,
            "outcome": "error",
            "returncode": returncode,
            "completion_verified": False,
            "longrepr": diagnostic,
        }
        with jsonl_path.open("a", encoding="utf-8") as report_fh:
            report_fh.write(json.dumps(marker) + "\n")
        detail = _merge_special_entries_into_detail(
            detail,
            [
                {
                    "nodeid": marker_nodeid,
                    "outcome": "error",
                    "evidence_type": "harness",
                    "returncode": returncode,
                    "completion_verified": False,
                    "longrepr": diagnostic,
                }
            ],
        )
        detail["incomplete"] = True
        detail["harness_error"] = True
    _write_unit_report_record_cache_from_jsonl_paths(state_file, unit, jsonl_paths or [jsonl_path])
    return detail, completion_verified


# Per-file subprocess timeout ceiling (4h): the documented cap applies to the
# final budget, not only to the count-derived half of it.
_UNIT_TIMEOUT_CAP_SECONDS = 14400


def _unit_timeout_seconds(
    test_timeout: int,
    granularity: IsolationGranularity,
    *,
    num_tests: int = 0,
) -> int:
    if granularity == "test":
        return max(test_timeout + stretched(60), stretched(120))
    most = stretched(_UNIT_TIMEOUT_CAP_SECONDS)
    fallback = max(test_timeout * 30, stretched(900))
    if num_tests > 0:
        # 5s per test + 60s startup overhead, floor 300s.
        count_budget = stretched(max(num_tests * 5 + 60, 300))
        return min(max(fallback, count_budget), most)
    return min(fallback, most)


# Plugins the per-unit pytest subprocess actually needs. Disabling autoload of
# everything else (hypothesis, pytest-benchmark, pytest-cov, xdist) trims ~0.15s
# of fixed startup off every isolated unit. hypothesis/benchmark are re-enabled
# only for the files that use them (detected from source) so test behavior is
# unchanged.
_BASE_SUBPROCESS_PLUGINS: tuple[str, ...] = ("pkcs11-check", "pytest_reportlog", "timeout")
_HYPOTHESIS_IMPORT_RE = re.compile(r"(?m)^\s*(?:from|import)\s+hypothesis\b")
_BENCHMARK_FIXTURE_RE = re.compile(r"def\s+\w+\s*\([^)]*\bbenchmark\b")


@cache
def _unit_plugin_addopts(file_path: str) -> str | None:
    """Return the ``-p ...`` addopts for a unit's subprocess, or None to leave
    plugin autoload enabled (used when the source cannot be read)."""
    try:
        text = Path(file_path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    plugins = list(_BASE_SUBPROCESS_PLUGINS)
    if _HYPOTHESIS_IMPORT_RE.search(text):
        plugins.append("hypothesispytest")
    if _BENCHMARK_FIXTURE_RE.search(text):
        plugins.append("benchmark")
    return " ".join(f"-p {name}" for name in plugins)


# Kept as a literal rather than imported from plugin.py: the runner must not import
# the pytest plugin, which is loaded inside the children it launches.
_UNIT_CHILD_ENV = "PKCS11_CHECK_UNIT_CHILD"


def _parent_provenance_record() -> dict[str, Any]:
    """Compute the run's single ProvenanceReport record.

    Called once per isolated run; children inherit the version via
    PKCS11_CHECK_FRAMEWORK_VERSION and skip their own emission.
    """
    from pkcs11_check.provenance import build_provenance_record, framework_repo_root

    return {
        "$report_type": "ProvenanceReport",
        **build_provenance_record(env=os.environ, repo_root=framework_repo_root()),
    }


def _subprocess_plugin_env(
    base_env: Mapping[str, str],
    unit: str,
    *,
    isolation: str | None = None,
    run_id: str | None = None,
) -> dict[str, str]:
    """Per-unit env that disables pytest plugin autoload and enables only the
    plugins the unit needs. Behavior-preserving; only trims startup cost."""
    env = dict(base_env)
    # Mark this as an isolated child unit. plugin.py arms its own per-test timeout timer
    # only when this is set: that timer calls os._exit(124) from a watchdog thread, which
    # is the only thing that can stop a hang inside native code -- but it must never run
    # in-process (`--isolation none`), where it would kill the CLI before results.json is
    # written. Set BEFORE the early return below so units without plugin addopts get it.
    env[_UNIT_CHILD_ENV] = "1"
    # The --isolation flag value, read by the CallCountersReport session record
    # (fw#73). Guarded: callers that do not pass it leave the key untouched, so
    # a preset value is preserved (like the framework-version pin) and an
    # absent one stays absent (the plugin defaults to "unknown").
    if isolation is not None:
        env[ISOLATION_ENV] = isolation
    # The per-invocation run id, read by the session record and per-test
    # entries for round attribution. Same guarded rule: preset preserved,
    # absent stays absent (the extractor folds such records into the implicit
    # "" round).
    if run_id is not None:
        env[RUN_ID_ENV] = run_id
    # UTF-8 so a unit's pytest subprocess output (rich marks etc.) does not crash on a
    # Windows cp1252 console; no-op off Windows. setdefault respects an explicit value.
    if sys.platform == "win32":
        env.setdefault("PYTHONUTF8", "1")
    addopts = _unit_plugin_addopts(unit.split("::", 1)[0])
    if addopts is None:
        return env
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    existing = env.get("PYTEST_ADDOPTS", "").strip()
    env["PYTEST_ADDOPTS"] = f"{addopts} {existing}".strip()
    return env


def _join_readers_bounded(threads: list[threading.Thread], *, grace: float) -> None:
    """Join each reader thread, but never wait longer than ``grace`` seconds total
    after the child has already exited. A still-running daemon reader is abandoned
    (it dies at process exit); its un-drained tail is acceptable to lose."""
    deadline = time.monotonic() + grace
    for thread in threads:
        thread.join(timeout=max(0.0, deadline - time.monotonic()))


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """SIGKILL a unit child's whole process group/tree (F-022).

    POSIX children run in their own session (see below), so one killpg covers
    the child plus orphaned probe grandchildren. Windows has no POSIX groups:
    taskkill walks the parent chain (/T). Best-effort throughout -- an already
    reaped root (notably on the abnormal-exit path, where taskkill has no live
    PID to walk from) is silence, and a missing taskkill falls back to killing
    the direct child. A deliberately daemonized (setsid/reparented) descendant
    escapes on both platforms; that stays a documented residual.
    """
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                timeout=stretched(30),
                check=False,
            )
            return
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            proc.kill()
        except OSError:
            pass
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        # Already gone (ESRCH) or reaped mid-call: nothing to contain.
        pass


# U6: live-display chatter hidden from unit runs unless verbose. The
# pytest-reportlog plugin unconditionally prints its tmp report-log path in
# the terminal summary; users should never see internal per-process paths.
_DISPLAY_NOISE_MARKERS: tuple[str, ...] = ("generated report log file:",)
_DISPLAY_NOISE_MARKER_BYTES: tuple[bytes, ...] = tuple(
    marker.encode("utf-8") for marker in _DISPLAY_NOISE_MARKERS
)
# U6: backstop on held-back unterminated display bytes. Only tails ending
# in a marker prefix can still grow past this (anything else either
# resolves to noise-definite or flushes as liveness); past the cap the
# head flushes but a marker-length overlap is kept, so the flush can
# never break a marker across the boundary (R19-3).
_DISPLAY_HOLD_CAP = 1024
_DISPLAY_MARKER_OVERLAP = max(len(marker) for marker in _DISPLAY_NOISE_MARKER_BYTES) - 1


def _display_line_allowed(line: str) -> bool:
    """U6: whether a child output line may reach live display."""
    return not any(marker in line for marker in _DISPLAY_NOISE_MARKERS)


def _carry_holds_marker(carry: bytes) -> bool:
    """U6: whether an unterminated tail already contains a noise marker."""
    return any(marker in carry for marker in _DISPLAY_NOISE_MARKER_BYTES)


def _carry_is_noise_prefix(carry: bytes) -> bool:
    """U6: whether an unterminated tail is worth holding one more chunk.

    Suffix-based: the marker may start anywhere in the tail (a wide
    write_sep line buries it past a thousand dashes), so any tail whose
    ending is a marker prefix is held. Pure dash/space framing is held
    too (it may lead a noise line); past the cap it flushes with the
    overlap kept, so framing alone may show but the marker and everything
    after it never does, however the pipe chunks.
    """
    if not carry.strip(b"- "):
        return True
    for marker in _DISPLAY_NOISE_MARKER_BYTES:
        for size in range(1, min(len(carry), len(marker)) + 1):
            if marker.startswith(carry[-size:]):
                return True
    return False


class _QuietDisplayFilter:
    """U6: chunking-independent live-display filter for quiet unit output.

    Complete lines filter on the noise markers. An unterminated tail is
    noise-definite (marker present) -> dropped, suppressing through the
    next newline; noise-possible (ending in a marker prefix) -> held for
    the next chunk; anything else -> shown immediately, so short liveness
    output (pytest -q dots) never waits for EOF while the child is quiet.
    Past the hold cap the head flushes but a marker-length overlap stays,
    so chunking can never break a marker across the boundary. Capture is
    untouched (the caller records every byte); this only decides display.
    """

    def __init__(self) -> None:
        self._carry = b""
        self._suppressing = False

    def feed(self, chunk: bytes) -> bytes:
        """Filter one pipe chunk; return the bytes to display now."""
        data = self._carry + chunk
        self._carry = b""
        if self._suppressing:
            _, sep, rest = data.partition(b"\n")
            if not sep:
                return b""
            self._suppressing = False
            data = rest
        *lines, tail = data.split(b"\n")
        out = bytearray()
        for line in lines:
            if _display_line_allowed(line.decode("utf-8", errors="replace")):
                out += line + b"\n"
        if _carry_holds_marker(tail):
            self._suppressing = True
        elif len(tail) > _DISPLAY_HOLD_CAP:
            out += tail[: len(tail) - _DISPLAY_MARKER_OVERLAP]
            self._carry = tail[len(tail) - _DISPLAY_MARKER_OVERLAP :]
        elif not _carry_is_noise_prefix(tail):
            out += tail
        else:
            self._carry = tail
        return bytes(out)

    def finish(self) -> bytes:
        """Flush a held tail at EOF (still withholding a noise tail)."""
        tail, self._carry = self._carry, b""
        self._suppressing = False
        if tail and _display_line_allowed(tail.decode("utf-8", errors="replace")):
            return tail
        return b""


def _say_never_called(
    coverage: Mapping[str, Any] | None, state_file: Path, state: FileRunState
) -> None:
    """Name the listed mechanisms that no test called, after a run of the whole suite.

    ``coverage`` is what coverage.json got. A run without that file has the same records.
    """
    if not never_called.whole_suite():
        return
    saved = bool(coverage)
    if not coverage:
        with tempfile.TemporaryDirectory(prefix="pkcs11-check-coverage-") as folder:
            log = Path(folder, "report.jsonl")
            _write_report_jsonl_from_record_sources(
                state_file,
                units=state.units,
                inline_records_by_unit=dict(state.report_records_by_unit),
                output_path=log,
            )
            coverage = extract_coverage_from_jsonl(log) if log.exists() else None
    never_called.announce_never_called(coverage, saved=saved)


def _retry_pytest_cmd(unit: str, pytest_args: list[str], jsonl_path: Path) -> list[str]:
    """Build a crash/timeout retry child command (single constructor).

    Both retry sites share this shape so the literal unit transport
    cannot drift between them again (tier-1 R2 F1).
    """
    return [
        sys.executable,
        "-m",
        "pytest",
        *pytest_target_args([unit]),
        *pytest_args,
        "--report-log",
        str(jsonl_path),
    ]


#: Least time a test process gets after its last test: a module may need a while to close,
#: however short the limit of a single test is.
_AFTER_TESTS_MIN_SECONDS = 60

#: What a test process gets above the limit that its running test sets for itself. The process
#: ends itself before that, unless the hang keeps it from doing so.
_OWN_LIMIT_MARGIN_SECONDS = 60


def _wait_for_child(
    proc: subprocess.Popen[bytes],
    timeout: float,
    cmd: list[str],
    env: Mapping[str, str] | None,
) -> None:
    """``proc.wait`` with the limit that fits what the test process says it is doing.

    Raises ``subprocess.TimeoutExpired`` as ``wait`` does. A running test with a time limit of
    its own (``pytest.mark.timeout``) gets all of it, and its time is not taken from the other
    tests. Once no test is left, the limit is twice the per-test ``--timeout`` and at least
    :data:`_AFTER_TESTS_MIN_SECONDS`. Without that option or a progress file there is the one
    limit only.
    """
    progress = (env or {}).get(PROGRESS_ENV)
    try:
        per_test = float(_extract_option_value(cmd, "--timeout") or 0)
    except ValueError:
        per_test = 0
    if not progress or per_test <= 0:
        proc.wait(timeout=timeout)
        return
    deadline = time.monotonic() + timeout
    for_others = deadline
    limited = False
    with_more_time: Any = None
    since = 0.0
    said: dict[str, Any] = {}
    while True:
        remaining = max(0.0, deadline - time.monotonic())
        try:
            proc.wait(timeout=min(1.0, remaining))
            return
        except subprocess.TimeoutExpired:
            said = read_progress(Path(progress)) or said  # or it is being written just now
            now, own = time.monotonic(), said.get("own_limit")
            if not isinstance(own, int | float):
                own = None
            test = None if own is None else (said.get("nodeid"), own)
            changed = test != with_more_time
            if changed and with_more_time is not None:
                for_others += now - since
                deadline = for_others
            if changed and own is not None:  # once for each test
                since = now
                deadline = max(for_others, now + own + stretched(_OWN_LIMIT_MARGIN_SECONDS))
            with_more_time = test
            if changed and (budget := seconds_remaining()) is not None:  # of the whole run
                deadline = min(deadline, now + budget)
            if remaining <= 1.0 and deadline <= now:
                raise
        if not limited and said.get("after_tests") is True:
            limited = True
            grace = max(2 * per_test, stretched(_AFTER_TESTS_MIN_SECONDS))
            deadline = min(deadline, time.monotonic() + grace)


def _run_subprocess_tee(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: int,
    quiet_unit_display: bool = False,
    lane: WorkerLane | None = None,
) -> tuple[int, str, str, dict[str, object]]:
    """Run a subprocess with tee-style output: live display AND capture.

    Returns (returncode, captured_stdout, captured_stderr, observation).
    If the process is killed by a signal, returncode is negative.
    With ``quiet_unit_display`` (U6), internal chatter lines are withheld
    from live display; capture stays byte-complete either way.
    With ``lane`` the output goes to that worker's own display.
    """
    if (remaining := seconds_remaining()) is not None and remaining <= 0:
        raise ProfileBudgetExpiredError
    # Pytest changes the asserts of the plugins that it finds by itself, when it imports them.
    plugins_are_named = env.get("PYTEST_DISABLE_PLUGIN_AUTOLOAD")
    servers = _FORK_SERVERS_CTX.get() if plugins_are_named else None
    server = servers.get(env) if servers is not None else None
    proc = fork_server.start(
        server,
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        # F-022: own process group on POSIX so abnormal exits can contain the
        # whole tree (Windows walks the tree via taskkill instead).
        start_new_session=sys.platform != "win32",
    )
    if lane is not None:
        lane.attach(proc)
    stdout_buf = BoundedCapture("stdout")
    stderr_buf = BoundedCapture("stderr")

    # Drain each pipe in its own thread rather than selecting over the pipe fds:
    # selectors.select() on an OS pipe is POSIX-only (Windows select() accepts
    # only sockets -> WSAENOTSOCK, issue #3). Threads read+tee identically on both
    # platforms and drain concurrently with the child, so output larger than the
    # pipe buffer cannot deadlock the child.
    console_lock = threading.Lock()
    secrets = secret_values(env, read_toml_settings())

    def _pump(stream: IO[bytes], buf: BoundedCapture, is_stdout: bool) -> None:
        display_filter = _QuietDisplayFilter() if quiet_unit_display else None
        without_pins = HideInParts(secrets)
        display_gone = False
        try:
            while True:
                chunk = stream.read1(8192) if hasattr(stream, "read1") else stream.read(8192)
                if not chunk:
                    break
                buf.write(chunk)
                if display_gone:
                    continue
                target: Any = lane or (sys.stdout.buffer if is_stdout else sys.stderr.buffer)
                shown = chunk if display_filter is None else display_filter.feed(chunk)
                shown = without_pins.feed(shown)
                try:
                    with console_lock:
                        if shown:
                            target.write(shown)
                        if lane is None:
                            target.flush()
                except (OSError, ValueError):
                    # Our own output is closed or full. The test process must not notice:
                    # it would end when nobody reads its pipe any more.
                    display_gone = True
        except (OSError, ValueError):
            # stream closed underneath us (e.g. proc.kill on the timeout path).
            pass
        finally:
            tail = b"" if display_filter is None else display_filter.finish()
            tail = without_pins.feed(tail) + without_pins.finish()
            if tail and not display_gone:
                try:
                    target = lane or (sys.stdout.buffer if is_stdout else sys.stderr.buffer)
                    with console_lock:
                        target.write(tail)
                        if lane is None:
                            target.flush()
                except (OSError, ValueError):
                    pass
            try:
                stream.close()
            except OSError:
                pass

    threads: list[threading.Thread] = []
    for stream, buf, is_stdout in (
        (proc.stdout, stdout_buf, True),
        (proc.stderr, stderr_buf, False),
    ):
        if stream is None:
            continue
        thread = threading.Thread(target=_pump, args=(stream, buf, is_stdout), daemon=True)
        thread.start()
        threads.append(thread)

    remaining = seconds_remaining()
    wait_timeout = float(timeout) if remaining is None else min(float(timeout), max(0.0, remaining))
    timed_out = False
    try:
        _wait_for_child(proc, wait_timeout, cmd, env)
    except subprocess.TimeoutExpired:
        # The child is still running at the deadline -- a genuine timeout. Kill
        # the whole tree (F-022) and reap it (never leave a zombie behind, R5),
        # retaining the final return code in structured evidence.
        timed_out = True
        _kill_process_tree(proc)
        proc.wait()
        _join_readers_bounded(threads, grace=stretched(0.5))
    except BaseException:
        # The child is detached (own session), so our SIGINT did not reach it, and no
        # error of ours does: contain the tree before propagating, or it orphans.
        _kill_process_tree(proc)
        proc.wait()
        _join_readers_bounded(threads, grace=stretched(_POST_EXIT_DRAIN_GRACE_S))
        process_log.note_end_of(proc)
        raise
    else:
        # The child exited on its own -- cleanly OR via a crash signal (negative
        # returncode). Drain the readers, but only for a short grace: the child is
        # gone, so any un-read data is at most the OS pipe buffer. A surviving
        # grandchild that inherited the pipe must NOT hold the runner for the
        # full residual timeout (issue #3 Windows hang); abandon a stuck reader after
        # the grace and report the child's real returncode.
        _join_readers_bounded(threads, grace=stretched(_POST_EXIT_DRAIN_GRACE_S))
        # F-012: the child exited on its own -- timed_out means WE killed it
        # (the branch above). A self-exit 124 is upgraded to a timeout by the
        # caller only with positive watchdog evidence, never here.
        timed_out = False
        log = _report_log_of(cmd)
        if proc.returncode not in {0, 1, 5} or (
            log is not None and not _finished_with(log, proc.returncode)
        ):
            # F-022: abnormal exits (crash, abrupt self-exit) contain the group
            # so stragglers cannot hold sessions or token state across units.
            # Clean exits are left alone. Best-effort: the child is reaped.
            _kill_process_tree(proc)

    proc.wait()
    if lane is not None:
        lane.detach()
    returncode = proc.returncode
    running = process_log.running_calls(proc.pid)
    process_log.note_end_of(proc)
    process_log.collect()
    stdout, stderr = (
        buf.getvalue().decode("utf-8", errors="replace") for buf in (stdout_buf, stderr_buf)
    )
    if (progress := env.get(PROGRESS_ENV)) and (last_words := take_stderr(Path(progress))):
        last_words = hide_pins(f"{last_words.rstrip()}\n", secrets)
        stderr = last_words + stderr
        _say_beside_the_output(last_words, lane)
    observation = build_process_observation(
        target="",
        role="unit",
        attempt=0,
        returncode=returncode,
        timed_out=timed_out,
        stderr=stderr,
    )
    if running:  # an ordinary exit can still turn out to be a hang, or the module's own exit
        observation["running"] = running
    if progress:
        if timed_out and after_tests(Path(progress)):
            observation["after_tests"] = True
        if step := closing_step(Path(progress)):
            observation["closing"] = step
            ended_itself = not timed_out and not is_crash_returncode(returncode)
            if ended_itself and ended_in_the_unload(Path(progress)):
                observation["termination"] = {**_termination(observation), "kind": "abrupt_exit"}
    return (
        _TIMEOUT_RETURN_CODE if timed_out else (returncode if returncode is not None else 1),
        hide_pins(stdout, secrets),
        hide_pins(stderr, secrets),
        observation,
    )


def _append_process_observation(
    state: FileRunState,
    observation: Mapping[str, object],
    *,
    target: str,
    role: str,
) -> None:
    entry = dict(observation)
    entry["target"] = target
    entry["parent_nodeid"] = None
    entry["role"] = role
    entry["attempt"] = sum(
        1
        for previous in state.process_observations
        if previous.get("target") == target
        and previous.get("parent_nodeid") is None
        and previous.get("role") == role
    )
    state.process_observations.append(entry)


def _termination(observation: Mapping[str, object]) -> Mapping[str, object]:
    """How the observed process ended."""
    termination = observation.get("termination")
    return termination if isinstance(termination, Mapping) else {}


def _observation_claims_timeout(observation: Mapping[str, object]) -> bool:
    """Whether a process observation already carries a timeout verdict."""
    return _termination(observation).get("kind") == "timeout"


_FORK_SERVERS_CTX: contextvars.ContextVar[ForkServers | None] = contextvars.ContextVar(
    "fork_servers", default=None
)
#: What every test process imports before it reads its test file.
_IN_EACH_TEST_PROCESS = (
    "pytest",
    "pytest_timeout",
    "pkcs11_check.plugin",
    f"{IMPORTS_OF}pkcs11_check.testcases.conftest",
)
#: Where the report logs of the test processes are during a run. Nobody else can write there:
#: some files have a name that anybody can derive from the one of a log.
_LOG_FOLDER_CTX: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "pkcs11_check_log_folder", default=None
)

#: CI4 planned-shard binding for the in-flight ``run_isolated_pytest_units``
#: call (set by the public wrapper, reset on exit). ``_run_outer_tee`` is
#: the single spawn choke point, so the per-child allowlist scope is
#: resolved there from this binding + the launch target.
_SHARD_BINDING_CTX: contextvars.ContextVar[Any] = contextvars.ContextVar(
    "pkcs11_check_shard_binding", default=None
)


def _vector_parent_for_target(binding: Any, target: str) -> tuple[str, ...] | None:
    """File units use native paths; per-test units use slash-canonical paths.

    Compare only the owning file. The exact dispatch key (including the
    entire parameter suffix) must still be present in the raw allowlist.
    """
    parents: tuple[tuple[str, tuple[str, ...]], ...] = getattr(binding, "vector_parents", ())
    if not parents:
        return None
    owner = normalize_nodeid(target.partition("::")[0])
    return next((ids for path, ids in parents if normalize_nodeid(path) == owner), None)


def _split_scope_for_target(
    binding: Any, target: str
) -> tuple[tuple[str, ...], dict[str, str]] | None:
    """The admitted file and planned streams of a whole split-only file target."""
    if "::" in target:
        return None
    owner = normalize_nodeid(target)
    for path, ids, streams in getattr(binding, "split_parents", ()):
        if normalize_nodeid(path) == owner:
            return ids, dict(streams)
    return None


def _apply_shard_allowlist_env(
    env: dict[str, str], binding: Any, target: str, *, alone: str | None = None
) -> None:
    """Point ``env`` at the allowlist scope file for one planned child.

    Scope resolution: exact unit-target key, else the target's file
    part. An unresolved target gets an empty scope file, which the
    collection hook fails closed on (plans never launch such units).
    A binding without an attempt directory (seam-only doubles) leaves
    the environment untouched. A split-only file proves its planned scope
    in every whole-file launch. A launch of one exact case, such as a crash
    confirmation (``alone``), has no file to prove and uses the plain allowlist;
    an independent vector is its own scope then and still leaves its evidence.
    """
    from pkcs11_check.core.shard_execution import ALLOWED_NODEIDS_ENV

    attempt_dir = getattr(binding, "attempt_dir", None)
    if attempt_dir is None:
        env.pop(ALLOWED_NODEIDS_ENV, None)
        return
    raw_map = dict(getattr(binding, "raw_nodeids_by_file", ()) or ())
    scope = raw_map.get(target)
    if scope is None:
        scope = raw_map.get(target.partition("::")[0], ())
    digest = hashlib.sha256(target.encode("utf-8")).hexdigest()[:16]
    scope_path = Path(attempt_dir) / "shard-allowed" / f"shard-allowed-nodeids-{digest}.txt"
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    parent = _vector_parent_for_target(binding, target)
    if parent is not None:
        from pkcs11_check.core.vector_dispatch import SUFFIX, write_scope

        if "::" in target:
            # Direct per-test dispatch already selects one exact item.
            # Do not silently widen an unexpected retry to the parent.
            scope = raw_map.get(target, ())
            parent = scope
        elif alone is not None:
            name = alone.partition("::")[2]
            parent = scope = tuple(each for each in scope if each.partition("::")[2] == name)
        scope_path = scope_path.with_suffix(SUFFIX)
        write_scope(scope_path, parent, scope)
    elif alone is None and (split := _split_scope_for_target(binding, target)) is not None:
        from pkcs11_check.core.vector_dispatch import SPLIT_SUFFIX, write_split_scope

        scope_path = scope_path.with_suffix(SPLIT_SUFFIX)
        write_split_scope(scope_path, split[0], scope, split[1])
    else:
        scope_path.write_text("".join(f"{nodeid}\n" for nodeid in scope), encoding="utf-8")
    env[ALLOWED_NODEIDS_ENV] = str(scope_path)


def _timeout_output(exc: subprocess.TimeoutExpired) -> tuple[str, str]:
    """What the process wrote before it timed out: the stack that shows where it hung."""
    stdout, stderr = (text if isinstance(text, str) else "" for text in (exc.output, exc.stderr))
    return stdout, stderr


def _device_gone_file(folder: str, worker: str) -> Path:
    """The file with which the test processes of one target share the loss of its device."""
    return Path(folder, f"device-gone-{worker}")


def _report_log_of(cmd: Sequence[str]) -> Path | None:
    """The report log that a command of pytest writes."""
    place = cmd.index("--report-log") + 1 if "--report-log" in cmd else len(cmd)
    return Path(cmd[place]) if place < len(cmd) else None


def _finished_with(log: Path, returncode: int) -> bool:
    """Whether the last session in the log finished with this code: the usual case, and quick."""
    last = b""
    with contextlib.suppress(OSError), log.open("rb") as lines:
        for line in lines:
            if b'"SessionFinish"' in line:
                last = line
    record = parse_report_log_line(last) or {}
    return record.get("$report_type") == "SessionFinish" and record.get("exitstatus") == returncode


def _module_ended_the_process(returncode: int, stdout: str, stderr: str, log: Path) -> bool:
    """Whether the module certainly ended the process with an exit code.

    The process then says itself that it had begun to load the module, or pytest had finished.
    With less evidence the attempt stays incomplete (see ``_cache_attempt_report``).
    """
    if is_crash_returncode(returncode) or _finished_with(log, returncode):
        return False
    completion = SessionCompletionTracker()
    for record in iter_report_log_records(log, on_invalid=completion.invalidate):
        completion.observe(record)
    if completion.single_exitstatus is not None:
        return _module_exited_after_the_tests(
            returncode=returncode, stdout=stdout, stderr=stderr, jsonl_path=log
        )
    return _stream_has_module_load(log) and _module_terminated_process(
        returncode=returncode,
        session_exitstatus=None,
        stdout=stdout,
        stderr=stderr,
        jsonl_path=log,
    )


def _status_of_process(state: FileRunState, unit: str, returncode: int) -> str:
    """The status of the unit's last process: a module that ends it crashed, with any code."""
    for process in reversed(state.process_observations):
        if process.get("target") == unit:
            if _termination(process).get("kind") == "abrupt_exit":
                return "crashed"
            break
    return _status_from_returncode(returncode)


_DEATHS = frozenset({"signal", "exception", "abrupt_exit", "timeout"})

_UNLOAD_ENV = "P11TEST_UNLOAD_MODULE"

#: The unload of the module ended a test process of this run. It would end all others too, so
#: they do without it: one finding says it, and the results of the other files stay clean.
_unload_failed = False


def _say_beside_the_output(text: str, lane: WorkerLane | None) -> None:
    """Write a line of our own between the lines of a test process."""
    with suppress(OSError, ValueError):  # our own output is closed or full
        if lane is not None:
            lane.write(text.encode())
        else:
            sys.stderr.write(text)
            sys.stderr.flush()


def _note_failed_unload(observation: Mapping[str, object], returncode: int) -> str:
    """Remember that the module does not survive its unload, and say so. Return the text."""
    global _unload_failed
    _unload_failed = True
    termination = _termination(observation)
    if _observation_claims_timeout(observation):
        ended = "did not return"
    elif termination.get("kind") == "abrupt_exit":
        ended = f"ended the process with exit code {returncode}"
    else:
        ended = f"crashed with {termination.get('signal_name') or crash_detail_name(returncode)}"
    when = "while" if observation.get("closing") == "unload" else "after"
    text = f"The module {ended} {when} it was unloaded, at the end of a test process."
    return text


def _died_while_closing(state: FileRunState, unit: str) -> str | None:
    """The step in which the unit's last process died after its last test, if it did.

    Nothing is left to try again then.
    """
    for process in reversed(state.process_observations):
        if process.get("target") == unit:
            return closing_text(process)
    return None


def _run_outer_tee(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: int,
    state: FileRunState,
    state_file: Path,
    target: str,
    role: str,
    timeout_evidence: Callable[[], bool] | None = None,
    quiet_unit_display: bool = False,
    lane: WorkerLane | None = None,
    alone: str | None = None,
) -> tuple[int, str, str]:
    """Run one outer process, append its evidence, and preserve timeout flow.

    ``alone`` is the one test that a confirmation runs, while ``target`` stays its unit.

    ``timeout_evidence`` reports whether the child's stream carries the
    watchdog's TimeoutExpired record. A self-exit 124 becomes a timeout only
    then (F-012); without evidence it stays an abrupt exit. Consulted lazily,
    only for children that exited 124 without a timeout verdict already.

    Counter durability (rc2 Task 3) rides here: every unit/confirmation/
    retry launch carries its counters identity (the single spawn choke
    point), so children self-register under the attempt this launch will
    observe. Inert when disengaged.
    """
    # Per-launch copy (tier-2 R11 Important): counters/allowlist/
    # cleanup injections below must never leak into the caller's
    # shared environment -- a leaked allowlist path poisons the
    # fingerprint _escalation rebuilds after confirmation, making
    # the attempt unresumable, and can reach later discovery.
    env = dict(env)
    if _unload_failed:
        env[_UNLOAD_ENV] = "false"
    env.update(_counters_child_env(state, env, target, role))
    # CI4: planned-shard per-child allowlist scope (see ContextVar below).
    _shard_binding_ctx = _SHARD_BINDING_CTX.get()
    if _shard_binding_ctx is not None:
        _apply_shard_allowlist_env(env, _shard_binding_ctx, target, alone=alone)
    # FW2: per-attempt cleanup-evidence sidecar next to the report log.
    if (report_path := _report_log_of(cmd)) is not None:
        env[CLEANUP_EVIDENCE_ENV] = str(cleanup_sidecar_for(report_path))
        env[PROGRESS_ENV] = str(progress_file_for(report_path))
    else:
        env.pop(CLEANUP_EVIDENCE_ENV, None)
        env.pop(PROGRESS_ENV, None)
    if (folder := _LOG_FOLDER_CTX.get()) is not None:
        env[DEVICE_GONE_ENV] = str(_device_gone_file(folder, lane.worker.id if lane else ""))
        env[CHECKED_SETTINGS_ENV] = str(folder)
    # Passed only when set (default False == absent): keeps the legacy call
    # shape for the many fixed-signature test doubles of the tee.
    tee_kwargs: dict[str, Any] = {"quiet_unit_display": True} if quiet_unit_display else {}
    if lane is not None:
        tee_kwargs["lane"] = lane
    if changed_pins.run_is_over(env):
        raise WorkerStoppedError  # the token has another PIN: the command says which
    second_timer = False
    try:
        with lane.child_running() if lane is not None else nullcontext():
            tee_result = _run_subprocess_tee(cmd, env=env, timeout=timeout, **tee_kwargs)
        # The test held the interpreter lock, so the process could not report its time limit.
        second_timer = (
            tee_result[0] == 1 and report_path is not None and timeout_exit_was_due(report_path)
        )
    except subprocess.TimeoutExpired:
        _append_process_observation(
            state,
            build_process_observation(target, role, 0, _TIMEOUT_RETURN_CODE, timed_out=True),
            target=target,
            role=role,
        )
        save_run_state(state_file, state)
        raise
    finally:
        changed_pins.process_ended(env)
        if report_path is not None:
            settle(report_path, timed_out=second_timer)

    returncode = tee_result[0]
    captured_stdout = tee_result[1]
    captured_stderr = tee_result[2]
    if second_timer and report_path is not None:
        # The process could only write its stack, which does not say which test it was.
        test = running_test(iter_report_log_records(report_path)) or target
        notice = f"\n=== pkcs11-check: per-test timeout expired in {test} ===\n"
        captured_stderr += notice
        _say_beside_the_output(notice, lane)
    if len(tee_result) > 3 and isinstance(tee_result[3], dict):
        # A provided verdict (mock oracle or real tee observation) is trusted.
        observation = tee_result[3]
    else:
        # Synthesized from the code alone: a bare 124 is NOT a timeout here --
        # the evidence upgrade below decides that (F-012).
        observation = build_process_observation(target, role, 0, returncode)
    if _observation_claims_timeout(observation):
        pass
    elif second_timer or (
        returncode == _TIMEOUT_RETURN_CODE and timeout_evidence is not None and timeout_evidence()
    ):
        # F-012 upgrade: the child exited 124 on its own with no timeout
        # verdict yet. Only positive watchdog evidence (the TimeoutExpired
        # record in its stream) promotes this to a timeout; a provider that
        # merely exits 124 keeps its abrupt-exit evidence.
        seen = {key: observation[key] for key in ("running",) if key in observation}
        observation = build_process_observation(target, role, 0, returncode, timed_out=True)
        observation.update(seen)
    elif report_path is not None and _module_ended_the_process(
        returncode, captured_stdout, captured_stderr, report_path
    ):
        observation = {
            **observation,
            "termination": {**_termination(observation), "kind": "abrupt_exit"},
        }
        # The reports show this text, and an exit alone leaves no other trace.
        culprit = _identify_crash_culprit(report_path)[0]
        captured_stderr = (
            f"The module ended the test process with exit code {returncode}"
            f"{f' in {culprit}' if culprit else ''}.\n{captured_stderr}"
        )
    if _termination(observation).get("kind") not in _DEATHS:
        for key in ("closing", "running"):  # an ordinary end
            observation.pop(key, None)
    # The text of the standard output is only shown if there is no other.
    notice = process_log.not_returned(observation.get("running"))
    if notice and (captured_stderr.strip() or not captured_stdout.strip()):
        captured_stderr = notice + captured_stderr
        _say_beside_the_output(notice, lane)
    if observation.get("closing") in ("unload", "unloaded"):
        notice = _note_failed_unload(observation, returncode)
        captured_stderr = f"{notice}\n{captured_stderr}"
        _say_beside_the_output(
            f"{notice} The other test processes of this run do not unload it.\n", lane
        )
    _append_process_observation(
        state,
        observation,
        target=target,
        role=role,
    )
    save_run_state(state_file, state)
    if _observation_claims_timeout(observation):
        raise subprocess.TimeoutExpired(cmd, timeout, captured_stdout, captured_stderr)
    return returncode, captured_stdout, captured_stderr


def _build_recovery_controller(
    recovery_config: RecoveryConfig | None, pytest_args: list[str]
) -> RecoveryController | None:
    """Bind a RecoveryController to this run's provider, or None when recovery is off.

    The probe/recover callables close over the run's module/interface/slot (extracted from
    pytest_args). ``recover`` performs one cycle: in ``cmd`` mode it invokes the no-shell command,
    then (both modes) waits ``wait_s`` for the external supervisor; the injected probe decides
    whether the daemon actually came back. Returns None when disabled so the run loop stays inert.
    """
    if recovery_config is None or recovery_config.mode == "off":
        return None
    module_path = _extract_option_value(pytest_args, "--p11-module")
    interface = _extract_option_value(pytest_args, "--p11-interface") or "auto"
    slot_raw = _extract_option_value(pytest_args, "--p11-slot")
    try:
        slot = int(slot_raw) if slot_raw else 0
    except ValueError:
        slot = 0

    def _probe() -> bool:
        if not module_path:
            return True  # cannot probe without a module -> treat as alive (never recover)
        live = probe_provider_liveness(
            Path(module_path),
            interface=interface,
            slot=slot,
            timeout=int(recovery_config.probe_timeout_s),
        )
        if live:
            return True
        # A single failing probe can be a slow/timeout blip on a live-but-busy provider; a real
        # daemon death is persistent. Re-confirm once before declaring it dead, so we never
        # recover (in cmd mode, restart) a provider that is merely slow.
        return probe_provider_liveness(
            Path(module_path),
            interface=interface,
            slot=slot,
            timeout=int(recovery_config.probe_timeout_s),
        )

    def _confirm() -> Liveness:
        # Post-restart confirmation: observed liveness only. A single
        # detailed probe per attempt (the loop itself retries); UNKNOWN
        # aborts the episode honestly -- never a RECOVERED verdict on an
        # exit nobody observed (tier-2 R2).
        if not module_path:
            return Liveness.ALIVE  # unreachable (no module never recovers); match _probe
        return probe_provider_liveness_detailed(
            Path(module_path),
            interface=interface,
            slot=slot,
            timeout=int(recovery_config.probe_timeout_s),
        )

    def _recover() -> bool:
        if recovery_config.mode == "cmd" and recovery_config.recover_cmd:
            run_recover_cmd(recovery_config.recover_cmd, timeout=recovery_config.cmd_timeout_s)
        time.sleep(recovery_config.wait_s)
        return True

    return RecoveryController(recovery_config, probe=_probe, recover=_recover, confirm=_confirm)


@dataclass
class _RecoveryAction:
    """What the run loop must do after feeding a batch of results to the controller."""

    abort: bool = False
    requeue: list[str] = field(default_factory=list)
    records: list[dict[str, Any]] = field(default_factory=list)
    requeue_events: list[tuple[dict[str, Any], list[str]]] = field(default_factory=list)


def _recovery_attempts_path(state_file: Path) -> Path:
    """Return the append-only sidecar used while superseded attempts are re-queued."""
    return state_file.with_name(f"{state_file.name}.recovery.jsonl")


# Report sidecars reset beside JSON outputs (JUnit-only runs own just their
# XML, JX2) and guarded for every format. The jsonl parent omits
# report.jsonl/quality.json (quality lives with the output; the jsonl itself
# is named explicitly) -- mirrored exactly by the guard set.
_OUTPUT_SIDECAR_NAMES = (
    "report.jsonl",
    "quality.json",
    "coverage.json",
    "provisioning.json",
    process_log.FILE_NAME,
)
_JSONL_SIDECAR_NAMES = ("coverage.json", "provisioning.json")


def _run_artifact_guard_paths(
    state_file: Path | None, report_config: IsolatedReportConfig | None
) -> list[Path]:
    """Every independently-named durable path a run may reset or write (F-038).

    Two runs sharing ANY of these paths must not overlap. State-derived
    siblings (collection sidecar, recovery journal, report cache, recovery
    supplements, preflight evidence, counters dir) need no separate entry:
    they are pure functions of the state path, so the state guard already
    covers them. Report outputs and their sidecars are named independently
    of the state, hence listed explicitly. Either root may be None when the
    mode does not touch it (non-isolated runs use no state).
    """
    paths = [state_file] if state_file is not None else []
    if report_config is not None:
        paths.append(report_config.output_path)
        paths.extend(report_config.output_path.parent / name for name in _OUTPUT_SIDECAR_NAMES)
        if report_config.jsonl_path is not None:
            paths.append(report_config.jsonl_path)
            paths.extend(report_config.jsonl_path.parent / name for name in _JSONL_SIDECAR_NAMES)
        if report_config.junit_path is not None:
            paths.append(report_config.junit_path)
    return paths


def _is_owned_counters_dir(state_name: str, candidate_name: str) -> bool:
    """Whether a sibling matches our allocated counters-dir forms.

    Legacy canonical (``{state}.counters``) or run-specific
    (``{state}.counters.{8 hex}``). Anything else -- including hostile
    lookalikes -- is never removed.
    """
    canonical = f"{state_name}.counters"
    if candidate_name == canonical:
        return True
    prefix = f"{canonical}."
    if not candidate_name.startswith(prefix):
        return False
    nonce = candidate_name[len(prefix) :]
    return len(nonce) == 8 and all(char in "0123456789abcdef" for char in nonce)


def _remove_retired_counters_dir_locked(path: Path) -> None:
    """Remove one retired counters dir assuming its lock is held (#88R44-[C]r5).

    The whole-reset path holds every candidate's lock across its
    mutation phase, so no barrier can start mid-reset.
    Symlink-safe; warns on leftovers. Never raises.
    """
    if not path.exists() and not path.is_symlink():
        return
    try:
        if path.is_symlink() or (path.exists() and not path.is_dir()):
            # A relocated link (drop the link only, never delete through
            # it) or a junk file (remove it so layout creation cannot fail
            # on it).
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        else:
            return
    except OSError:
        pass
    if path.exists() or path.is_symlink():
        warnings.warn(
            f"retired counters dir {path} could not be fully removed; left in place",
            UserWarning,
            stacklevel=2,
        )


def _is_report_file(path: Path) -> bool:
    """Whether ``path`` is a file or a link to one, and not for example ``/dev/stdout``."""
    if path.absolute().parent == Path("/dev"):
        return False
    return path.is_file() or (path.is_symlink() and not path.exists())


def _reset_fresh_run_artifacts(
    state_file: Path,
    report_config: IsolatedReportConfig | None,
) -> bool:
    """Remove durable artifacts that must not survive a fresh run.

    Contention is checked BEFORE any mutation (#88R44-[C]r5): if any
    retired root is held by a live barrier (or its lock faults),
    the WHOLE reset refuses loudly with everything intact -- a
    partial reset would destroy the operator's retry inputs (notably
    the state file, which keeps the resume option alive) while the
    barrier is live. All candidate locks hold across the mutation
    phase, so no barrier can start mid-reset either.

    Returns True when the reset completed, False when it refused
    (#88R44-[C]r6): the refusal warning names the exit, and the
    caller must stop before writing state or reports. Each
    canonical root is acquired once (#88R44-[C]r6): two allocated
    aliases of one directory share one lock key, so per-alias
    acquisition would contend with itself -- while every eligible
    alias is still removed.
    """
    # Phase 1: enumerate (side-effect-free apart from warnings).
    # Counter dirs (rc2 N-C3): each fresh series allocates its own dir, so
    # every retired sibling goes with the abandoned state instead of being
    # emptied in place (emptying a reused dir deletes live producers'
    # registries and lets their re-created sidecars fold into the new run).
    # Found by glob, never by reading the dead state (which may itself be
    # corrupt -- reset must not crash on garbage). The live dir (this run's
    # env export) is never touched, and only exact allocated forms are
    # removed: hostile lookalikes are retained with a loud warning.
    current = os.environ.get(COUNTERS_DIR_ENV, "").strip() or None
    prefix = f"{state_file.name}.counters"
    candidates: list[Path] = []
    for candidate in sorted(state_file.parent.glob(f"{prefix}*")):
        if current is not None and candidate == Path(current):
            continue
        if candidate.name.endswith(".lock") and _is_owned_counters_dir(
            state_file.name, candidate.name[: -len(".lock")]
        ):
            # A barrier-lock guard file for an owned root
            # (#88R44-[C]r5-minor): the lock lives beside the root by
            # design, so its name matches the scan glob. It is
            # neither a counters dir nor a hostile lookalike -- its
            # inode may serialize a live barrier, so it stays
            # silently in place.
            continue
        if not _is_owned_counters_dir(state_file.name, candidate.name):
            # A counters home is a folder. A file of such a name is for example
            # an output of the run or its guard lock: nothing to say about it.
            if candidate.is_dir():
                warnings.warn(
                    f"sibling {candidate} looks like a counters dir but matches "
                    "no allocated form; left in place",
                    UserWarning,
                    stacklevel=2,
                )
            continue
        candidates.append(candidate)
    # Each canonical root acquires once (#88R44-[C]r6): aliases share
    # the lock's canonical key, so acquiring per-alias would refuse
    # on the second as though a live barrier held it. Mutation below
    # still visits every alias. The key derivation matches
    # try_acquire_barrier_lock exactly (resolve, non-strict), and the
    # resolution itself sits inside the handler (#88R44-[C]r7): a
    # resolution fault refuses exactly like an acquisition fault
    # instead of escaping the verdict. Loop-induced RuntimeErrors
    # normalize to OSError at each resolve (#88R44-[C]r9): our own
    # above, the lock helper's internally -- so the OSError handler
    # covers both resolves narrowly.
    seen_roots: set[str] = set()
    tokens: list[str] = []
    try:
        for candidate in candidates:
            try:
                try:
                    canonical = str(candidate.resolve(strict=False))
                except RuntimeError as resolve_exc:
                    # Symlink loops raise RuntimeError even non-strict
                    # on Python 3.12 (#88R44-[C]r9): normalize at the
                    # source so the OSError handler below covers both
                    # resolves (the lock helper normalizes its own
                    # internal resolve the same way).
                    raise OSError(
                        f"cannot resolve retired counters dir {candidate}: {resolve_exc}"
                    ) from resolve_exc
                if canonical in seen_roots:
                    continue
                seen_roots.add(canonical)
                token = try_acquire_barrier_lock(candidate)
            except OSError as exc:
                warnings.warn(
                    f"fresh reset refused: retired counters dir {candidate} cannot "
                    f"establish the barrier lock ({exc}); all reset inputs left in "
                    "place; exit: fix the filesystem fault and rerun, or remove "
                    "the retired dir by hand once certain no barrier is live",
                    UserWarning,
                    stacklevel=2,
                )
                return False
            if token is None:
                warnings.warn(
                    f"fresh reset refused: retired counters dir {candidate} is held "
                    "by a live barrier; all reset inputs left in place; retry after "
                    "the barrier finishes",
                    UserWarning,
                    stacklevel=2,
                )
                return False
            tokens.append(token)
        # Phase 2: mutate (all contention settled, all locks held).
        state_file.unlink(missing_ok=True)
        collection_failure_sidecar_path(state_file).unlink(missing_ok=True)
        _recovery_attempts_path(state_file).unlink(missing_ok=True)
        # Counter evidence siblings (rc2 C2): stale recovery supplements would
        # prepend into the new run's caches -- they must go, or a fresh series
        # silently absorbs a dead one's evidence.
        for stale_supplements in state_file.parent.glob(
            f"{state_file.name}.*{RECOVERY_SUPPLEMENTS_SUFFIX}"
        ):
            stale_supplements.unlink(missing_ok=True)
        for candidate in candidates:
            _remove_retired_counters_dir_locked(candidate)
        report_cache_dir = _report_record_cache_dir(state_file)
        if report_cache_dir.is_symlink():
            # A relocated cache dir: drop the link only. rmtree would raise on a
            # link, and deleting through it could wipe an unrelated tree; the cache
            # is recreated fresh at its canonical path on demand.
            report_cache_dir.unlink()
        elif report_cache_dir.exists():
            shutil.rmtree(report_cache_dir)
        if report_config is None:
            return True
        if report_config.output_format == "json":
            sidecar_paths: set[Path] = {
                report_config.output_path.parent / name for name in _OUTPUT_SIDECAR_NAMES
            }
        else:
            # JX2: a JUnit-only run owns only its XML -- JSON siblings
            # beside it belong to a prior shard and stay for salvage (a
            # truncated results.json still reconstructs from a surviving
            # report.jsonl). The guard set stays broad on purpose.
            sidecar_paths = set()
        if report_config.jsonl_path is not None:
            report_config.jsonl_path.unlink(missing_ok=True)
            _unlink_cleanup_sidecar(report_config.jsonl_path)
            sidecar_paths.update(
                {report_config.jsonl_path.parent / name for name in _JSONL_SIDECAR_NAMES}
            )
        report_config.output_path.unlink(missing_ok=True)
        if report_config.junit_path is not None and _is_report_file(report_config.junit_path):
            report_config.junit_path.unlink()
        for sidecar_path in sidecar_paths:
            sidecar_path.unlink(missing_ok=True)
        return True
    finally:
        for token in reversed(tokens):
            release_barrier_lock(token)


def _collection_failure_reporting_copy(
    state_file: Path,
    state: FileRunState,
    inline_records_by_unit: dict[str, Sequence[Mapping[str, Any]]],
) -> tuple[FileRunState, dict[str, Sequence[Mapping[str, Any]]]]:
    """Add durable global collection evidence to an output-only state copy."""
    records = _collection_failure_records(state_file)
    if not records:
        return state, inline_records_by_unit

    target = "<collection>"
    output_units = list(state.units)
    output_results = [result for result in state.results if result.target != target]
    output_inline = dict(inline_records_by_unit)
    if target not in output_units:
        output_units.append(target)
    output_results.append(
        FileRunResult(
            target=target,
            status="failed",
            returncode=2,
            duration_s=0.0,
            completion_verified=False,
        )
    )
    # The state-adjacent sidecar is the authoritative global source. A stale
    # synthetic cache shard must not hide or add to its diagnostics.
    _delete_unit_report_record_cache(state_file, target)
    output_inline[target] = [*output_inline.get(target, ()), *records]
    return replace(state, units=output_units, results=output_results), output_inline


def _collection_failure_records(state_file: Path) -> list[dict[str, Any]]:
    return [
        record
        for record in _load_report_log_records(collection_failure_sidecar_path(state_file))
        if record.get("$report_type") == "CollectReport" and record.get("outcome") == "failed"
    ]


def _state_attempt_history(state: Any) -> list[dict[str, Any]]:
    history = getattr(state, "attempt_history", None)
    if not isinstance(history, list):
        history = []
        setattr(state, "attempt_history", history)
    return history


def _state_recovery_events(state: Any) -> list[dict[str, Any]]:
    events = getattr(state, "recovery_events", None)
    if not isinstance(events, list):
        events = []
        setattr(state, "recovery_events", events)
    return events


def _process_observations_for_target(state: Any, target: str) -> list[dict[str, Any]]:
    observations = getattr(state, "process_observations", [])
    if not isinstance(observations, list):
        return []
    selected: list[dict[str, Any]] = []
    for observation in observations:
        if not isinstance(observation, Mapping):
            continue
        if _process_observation_matches_target(observation, target):
            selected.append(dict(observation))
    return selected


def _process_observation_matches_target(observation: Mapping[str, Any], target: str) -> bool:
    file_target = target.split("::", 1)[0]
    observed_target = str(observation.get("target", ""))
    parent_nodeid = str(observation.get("parent_nodeid", "") or "")
    if "::" in target:
        return observed_target == target or parent_nodeid == target
    return observed_target == target or parent_nodeid.startswith(f"{file_target}::")


def _records_for_target(state: Any, state_file: Path | None, target: str) -> list[dict[str, Any]]:
    records_by_unit = getattr(state, "report_records_by_unit", {})
    records = records_by_unit.get(target, []) if isinstance(records_by_unit, Mapping) else []
    if records:
        return [dict(record) for record in records if isinstance(record, Mapping)]
    if state_file is None:
        return []
    return _load_report_log_records(_report_record_cache_path(state_file, target))


def _append_recovery_attempt_wrappers(
    state_file: Path | None, attempts: Sequence[Mapping[str, Any]]
) -> None:
    if state_file is None or not attempts:
        return
    path = _recovery_attempts_path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for attempt in attempts:
            fh.write(
                json.dumps(
                    {
                        "$report_type": "RecoveryAttempt",
                        "target": attempt.get("target", ""),
                        "attempt": dict(attempt),
                    }
                )
                + "\n"
            )
        fh.flush()
        os.fsync(fh.fileno())


def _scan_hint_rvs(result: FileRunResult, hint_rvs: frozenset[str]) -> frozenset[str]:
    """Return the configured hint CK_RV names that appear in this unit's captured output.

    The hint is only a cheap suspicion trigger deciding WHEN to run the liveness probe; it
    never decides that the daemon is dead on its own (a CK_RV allowlist would fire
    constantly on healthy modules that use generic error fallbacks).
    """
    if not hint_rvs:
        return frozenset()
    blob = f"{result.stderr}\n{result.stdout}"
    return frozenset(name for name in hint_rvs if name in blob)


def _apply_recovery_between_units(
    controller: RecoveryController,
    new_results: Sequence[FileRunResult],
    *,
    console: Console,
) -> _RecoveryAction:
    """Feed newly-completed unit results to the recovery controller, in order.

    Prints a never-silent banner on each confirmed daemon-death event (the crash finding is
    never hidden) and on abort. Returns the action for the run loop: abort, plus any units to
    re-queue and the synthetic crash records to persist.
    """
    action = _RecoveryAction()
    for result in new_results:
        hint_rvs = _scan_hint_rvs(result, controller.config.hint_rvs)
        assessment = controller.assess(result.target, result.status, hint_rvs)
        if not assessment.records:
            continue
        action.records.extend(assessment.records)
        for record in assessment.records:
            trigger = record.get("trigger_unit", result.target)
            console.print(f"[red]DAEMON UNREACHABLE[/red] after {trigger} (liveness probe failed)")
        if assessment.outcome is RecoveryOutcome.ABORT:
            # An unconfirmed abort ends the FIRST attempt (neither attempts
            # nor budget exhausted); it gets its own honest message (tier-2 R3).
            unconfirmed = any(
                isinstance(record.get("recovery"), dict)
                and record["recovery"].get("reason") == "recovery_unconfirmed"
                for record in assessment.records
            )
            if unconfirmed:
                console.print(
                    "[red]Provider recovery unconfirmed[/red] - liveness was never observed "
                    "after the recovery attempt; stopping this run. Remaining units not run."
                )
            else:
                console.print(
                    "[red]Provider unrecoverable[/red] - stopping this run (recovery attempts or "
                    "global budget exhausted). Remaining units not run."
                )
            action.abort = True
            return action
        if assessment.outcome is RecoveryOutcome.RECOVERED_RETRY:
            console.print("[green]Daemon recovered[/green] - re-running the units it took down.")
            requeue_units = list(assessment.requeue_units)
            action.requeue.extend(requeue_units)
            action.requeue_events.append((assessment.records[0], requeue_units))
        elif assessment.outcome is RecoveryOutcome.QUARANTINE:
            console.print(
                f"[yellow]Quarantining[/yellow] {result.target} - repeatedly crashed the daemon."
            )
    return action


def _record_recovery_findings(state: Any, records: Sequence[dict[str, Any]]) -> None:
    """Persist each confirmed daemon-death event as a real finding in report.jsonl.

    The controller emits these as standalone records with their own synthetic identity, so
    they survive the re-queue that deletes the dying daemon's false failures -- the crash
    itself is a finding and must never be dropped along with the noise it caused.
    """
    events = _state_recovery_events(state)
    for record in records:
        event = dict(record)
        event["event_id"] = len(events) + 1
        events.append(event)
        record["event_id"] = event["event_id"]
        trigger = str(record.get("trigger_unit") or "")
        entry = {
            "schema": 1,
            "$report_type": "RecoveryEvent",
            "event_id": event["event_id"],
            "target": trigger,
            "reason": record.get("reason", "crash"),
            "outcome": "fail",
            "severity": "HIGH",
            "kind": record.get("kind"),
            "label": record.get("label", ""),
            "summary": f"{trigger}: {record.get('label', 'provider became unreachable')}",
            "operation": None,
            "mechanism": None,
            "expected_ckr": None,
            "actual_ckr": None,
            "spec_ref": "",
            "source": None,
            "vector_id": None,
            "detail": {
                "mode": "daemon_death",
                "streak": record.get("streak", []),
                "recovery_event": event,
            },
        }
        state.report_records_by_unit.setdefault(f"{trigger}::daemon-recovery", []).append(entry)


def _requeue_units_after_recovery(
    requeue: Sequence[str],
    *,
    units: list[str],
    index: int,
    pending_units: list[str],
    state: Any,
    state_file: Path | None = None,
    recovery_event: Mapping[str, Any] | None = None,
) -> int | None:
    """Drop the failures a dying daemon produced and rewind so those units run again.

    A result recorded while the daemon was going down is not the module's verdict, it is an
    artifact of talking to a corpse: keeping it would report a cascade of false failures
    against the provider. Delete those results (and their report records) and rewind to the
    earliest one so they are re-run against the recovered daemon.

    Returns the index to rewind to, or None if none of the units have run yet. Bounded by the
    controller's per-unit quarantine counter: a unit that reproducibly kills the daemon is
    quarantined instead of re-queued, so this cannot loop forever.
    """
    wanted = set(requeue)
    positions = [i for i, unit in enumerate(units) if unit in wanted and i <= index]
    if not positions:
        return None
    targets = {units[i] for i in positions}
    attempts: list[dict[str, Any]] = []
    history = _state_attempt_history(state)
    for result in state.results:
        if result.target not in targets:
            continue
        attempt_number = (
            sum(1 for previous in history if previous.get("target") == result.target) + 1
        )
        attempt: dict[str, Any] = {
            "target": result.target,
            "status": result.status,
            "returncode": result.returncode,
            "completion_verified": result.completion_verified,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "records": _records_for_target(state, state_file, result.target),
            "reason": "daemon-recovery-requeue",
            "attempt": attempt_number,
            "recovery_event": dict(recovery_event) if recovery_event is not None else None,
            "process_observations": _process_observations_for_target(state, result.target),
        }
        history.append(attempt)
        attempts.append(attempt)
        # Counter durability (rc2 Task 3): archive this attempt's session
        # records for its rerun's cache, so the requeued attempt's counters
        # fold as themselves instead of staying dropped. Inert unless
        # engaged (run-resolved); never raises.
        if state_file is not None:
            write_recovery_supplements(
                state_file,
                result.target,
                attempt["records"],
                engaged=_counters_dir_active() is not None,
            )
    _append_recovery_attempt_wrappers(state_file, attempts)
    observations = getattr(state, "process_observations", [])
    if isinstance(observations, list) and hasattr(state, "process_observations"):
        state.process_observations[:] = [
            observation
            for observation in observations
            if not isinstance(observation, Mapping)
            or not any(
                _process_observation_matches_target(observation, target) for target in targets
            )
        ]
    if state_file is not None:
        for target in targets:
            _delete_unit_report_record_cache(state_file, target)
    state.results[:] = [result for result in state.results if result.target not in targets]
    for unit in targets:
        state.report_records_by_unit.pop(unit, None)
        if unit not in pending_units:
            pending_units.append(unit)
    return min(positions)


def _compare_files(state_file: Path, state: FileRunState, console: Console) -> bool:
    """Correct the results now that all files are done. Returns False if that was not possible.

    A refusal may contradict what another file saw accepted. A run can end before it is
    compared, so a resumed run that has nothing left to do is compared too.
    """
    try:
        changes = settle_run(state_file, state)
        for line in describe_changes(changes):
            console.print(escape(line), highlight=False, soft_wrap=True)
        if changes:  # otherwise a resume with nothing to do leaves the file as it was
            save_run_state(state_file, state)
    except OSError as exc:
        console.print(f"[red]ERROR:[/red] the files were not compared: {escape(str(exc))}")
        return False
    return True


def _record_output_name(state_file: Path, state: FileRunState, output_path: Path) -> None:
    """Save the name of a results file before it is written, so that a resume knows it.

    Only a shard attempt asks for it: its resume admits a file that lies in its folder.
    """
    if _SHARD_BINDING_CTX.get() is not None and output_path.name not in state.output_names:
        state.output_names.append(output_path.name)
        save_run_state(state_file, state)


def _exit_code_for_no_pending_units(
    *,
    state: FileRunState,
    state_file: Path,
    report_config: IsolatedReportConfig | None,
    collected_items: Sequence[CollectedPytestItem] | None,
    units: list[str],
    resume: bool,
    collection_failure_present: bool,
    console: Console,
    provenance: dict[str, Any] | None,
    parent_provenance_record: dict[str, Any],
    on_summary_saved: Callable[[], None] | None = None,
    without_result: WithoutResult = WithoutResult(),  # noqa: B008  # frozen
    hint: str = "",
) -> int:
    """Report and exit when no units are pending (fresh empty run or full resume).

    F-026 extraction from :func:`run_isolated_pytest_units`: byte-identical
    behavior -- writes the same reports from durable state and returns the
    same exit code. Separated for reviewability; no oracle changes besides
    the Task 3 incomplete probe (0->1 only, plus the rich INCOMPLETE line).

    039: on the JSON arm a publication fault rolls the shard back to the
    snapshot and raises PublicationError (from the fault); on_summary_saved
    fires once the summary is durable, before the secondaries (JX3).
    """
    resume_exit_code = max(
        _NO_TESTS_COLLECTED_EXIT if not units else 0,
        1 if _state_recovery_events(state) or _state_attempt_history(state) else 0,
        1 if collection_failure_present else 0,
        0 if _compare_files(state_file, state, console) else 1,
    )
    # Nothing is pending, yet a unit can be without a result: the counter barrier of a
    # resumed run refuses to rerun a unit whose earlier process may still be alive.
    output_state = state
    coverage_data: dict[str, Any] | None = None
    if report_config is not None:
        call_counters_data: dict[str, Any] | None = None
        quality_records: list[dict[str, Any]] = []
        quality_report_evidence: QualityReportEvidence | None = None
        inline_report_records_by_unit: dict[str, Sequence[Mapping[str, Any]]] = {}
        for unit, records in state.report_records_by_unit.items():
            inline_report_records_by_unit.setdefault(unit, records)
        output_state, inline_report_records_by_unit = _collection_failure_reporting_copy(
            state_file,
            state,
            inline_report_records_by_unit,
        )
        owner_aliases = _build_report_owner_aliases(
            list(
                dict.fromkeys(
                    [
                        *output_state.units,
                        *(result.target for result in output_state.results),
                    ]
                )
            ),
            collected_items or (),
        )
        if resume and report_config.jsonl_path is not None and report_config.jsonl_path.exists():
            candidate_targets = set(output_state.units) | {
                result.target for result in output_state.results
            }
            _seed_missing_report_record_caches_from_jsonl(
                state_file,
                report_config.jsonl_path,
                candidate_targets=candidate_targets,
                skip_units=set(state.report_records_by_unit) | set(inline_report_records_by_unit),
                owner_aliases=owner_aliases,
            )
        merged_details = _build_per_unit_details_from_record_sources(
            state_file,
            units=output_state.units,
            inline_records_by_unit=inline_report_records_by_unit,
        )
        restore_deaths(state, merged_details)
        _say_cut_records(mark_cut_records(state, state_file, merged_details), console)
        resume_exit_code = _final_state_exit_code(state, resume_exit_code, merged_details)
        # 039: snapshot the publication set BEFORE the first write below
        # (JSON arms only -- other formats keep today's raw behavior).
        _rollback_pairs: list[tuple[Path, str]] = []
        if report_config.output_format == "json":
            if report_config.jsonl_path is not None:
                _rollback_pairs.append((report_config.jsonl_path, "stream"))
                _rollback_pairs.append(
                    (report_config.jsonl_path.parent / "coverage.json", "coverage")
                )
                _rollback_pairs.append(
                    (
                        report_config.jsonl_path.parent / "provisioning.json",
                        "provisioning",
                    )
                )
            _rollback_pairs.append((report_config.output_path, "summary"))
        _prior_shard = (
            PriorShardRollback(
                _rollback_pairs,
                on_warning=lambda message: console.print(f"[yellow]Warning:[/yellow] {message}"),
            )
            if _rollback_pairs
            else None
        )
        # Assigned in the JSON branch below; initialized for the
        # post-try secondary block (mypy definite-assignment).
        results_payload: dict[str, Any] = {}
        try:
            if report_config.jsonl_path is not None:
                wrote_report_jsonl = _write_report_jsonl_from_record_sources(
                    state_file,
                    units=output_state.units,
                    inline_records_by_unit=inline_report_records_by_unit,
                    output_path=report_config.jsonl_path,
                    attempt_history=state.attempt_history,
                    recovery_events=state.recovery_events,
                    collection_failure_path=collection_failure_sidecar_path(state_file),
                    provenance_record=provenance_report(
                        parent_provenance_record["framework"], state.versions_used, state.run_ids
                    ),
                )
                if wrote_report_jsonl or report_config.jsonl_path.exists():
                    coverage_data = extract_coverage_from_jsonl(report_config.jsonl_path)
                    call_counters_data = extract_call_counters_from_jsonl(report_config.jsonl_path)
                    quality_records = extract_quality_report_records_from_jsonl(
                        report_config.jsonl_path
                    )
                    # The single-run raw report.jsonl IS the declared authoritative source for
                    # this run's classification observability (never sum shard quality.json
                    # counts -- there is only one source here).
                    quality_report_evidence = extract_quality_report_evidence_from_jsonl(
                        [report_config.jsonl_path]
                    )
                    coverage_data = _augment_mechanism_coverage_from_unit_outcomes(
                        coverage_data,
                        output_state,
                        per_unit_details=merged_details,
                        owner_aliases=owner_aliases,
                    )
                    if coverage_data:
                        coverage_path = report_config.jsonl_path.parent / "coverage.json"
                        write_whole_text(coverage_path, json.dumps(coverage_data, indent=2) + "\n")
                    provisioning_data = extract_provisioning_from_jsonl(report_config.jsonl_path)
                    if provisioning_data is not None:
                        provisioning_path = report_config.jsonl_path.parent / "provisioning.json"
                        write_whole_text(
                            provisioning_path, json.dumps(provisioning_data, indent=2) + "\n"
                        )
                        announce_provisioning(provisioning_data)
            if report_config.output_format == "json":
                _record_output_name(state_file, state, report_config.output_path)
                results_payload = write_isolated_json_report(
                    report_config.output_path,
                    output_state,
                    per_unit_details=merged_details,
                    coverage=coverage_data,
                    call_counters=call_counters_data,
                    provenance=provenance,
                    owner_aliases=owner_aliases,
                    selection=report_config.selection if report_config else None,
                    disabled_baseline=report_config.disabled_baseline if report_config else None,
                    unfinished_units=without_result.total,
                    unfinished_tests=without_result.tests,
                )
                if on_summary_saved is not None:
                    # JX3: the canonical summary is durable -- commit now,
                    # before the quality.json/JUnit secondaries below.
                    # Contract: callbacks must not raise -- a raising
                    # callback would roll back an already-signaled commit
                    # (today's callbacks are infallible flag-setters).
                    on_summary_saved()
        except Exception as exc:  # noqa: BLE001  # 039: ANY-fault transaction, rollback+wrap
            if _prior_shard is None:
                raise
            _prior_shard.rollback()
            raise PublicationError(
                exc,
                arm="no-pending",
                committed=False,
                restored=tuple(label for _, label in _rollback_pairs),
            ) from exc
        if report_config.output_format == "json":
            quality_path = report_config.output_path.parent / "quality.json"
            write_quality_json_report(
                quality_path,
                results_payload,
                coverage=coverage_data,
                report_log_records=quality_records,
                quality_report_evidence=quality_report_evidence,
            )
            if report_config.junit_path is not None:
                write_junit_from_results_payload(report_config.junit_path, results_payload)
                _append_run_errors_to_junit(report_config.junit_path, without_result, None)
        else:
            write_isolated_report(
                report_config,
                output_state,
                per_unit_details=merged_details,
                owner_aliases=owner_aliases,
            )
            if report_config.output_format == "junit":
                _append_run_errors_to_junit(report_config.output_path, without_result, None)
            results_payload = _build_isolated_json_payload(
                output_state, per_unit_details=merged_details, owner_aliases=owner_aliases
            )
    else:
        inline_report_records_by_unit = {
            unit: records for unit, records in state.report_records_by_unit.items()
        }
        merged_details = _build_per_unit_details_from_record_sources(
            state_file,
            units=state.units,
            inline_records_by_unit=inline_report_records_by_unit,
        )
        restore_deaths(state, merged_details)
        _say_cut_records(mark_cut_records(state, state_file, merged_details), console)
        resume_exit_code = _final_state_exit_code(state, resume_exit_code, merged_details)
        owner_aliases = _build_report_owner_aliases(
            list(
                dict.fromkeys(
                    [
                        *state.units,
                        *(result.target for result in state.results),
                    ]
                )
            ),
            collected_items or (),
        )
        results_payload = _build_isolated_json_payload(
            state, per_unit_details=merged_details, owner_aliases=owner_aliases
        )
    announce_run_limits(merged_details.values(), coverage_data)
    if not without_result.total:
        _say_never_called(coverage_data, state_file, state)
    gaps = _tests_without_result(without_result, hint=hint)
    _print_end_of_run(console, results_payload, output_state, merged_details, report_config, gaps)
    if results_payload["summary"]["incomplete"] or without_result.total > 0:
        resume_exit_code = _final_state_exit_code(state, resume_exit_code, merged_details, True)
    if units:
        if without_result.units:
            console.print(
                f"[red]Nothing was run[/red] - {without_result.units} test unit(s) still have no "
                "final result, because an earlier run was cut off. Run without --resume to test "
                "them again."
            )
        elif resume_exit_code:
            console.print(
                "[red]Nothing to do[/red] - durable isolated state is not green; "
                "review the recorded failures before accepting this run."
            )
        else:
            console.print("[green]Nothing to do[/green] - all isolated units already completed.")
    return resume_exit_code


def _say_cut_records(units: Sequence[str], console: Console) -> None:
    if units:
        names = ", ".join(escape(Path(unit.partition("::")[0]).name) for unit in units[:5])
        more = f" and {len(units) - 5} more" if len(units) > 5 else ""
        console.print(
            f"[red]INCOMPLETE[/red] the saved test records of {names}{more} are cut or gone, so "
            "results are missing. Run without --resume to test again.",
            soft_wrap=True,
        )


def _print_end_of_run(
    console: Console,
    payload: Mapping[str, Any],
    state: FileRunState,
    details: Mapping[str, Mapping[str, Any]],
    report_config: IsolatedReportConfig | None,
    gaps: Sequence[str],
) -> None:
    """End every run with the same lines, whatever kind of report it writes."""
    config = report_config
    lines = _failed_test_lines(payload, config.output_path if config else None)
    lines += _report_counter_lines(state, details, payload["summary"])
    lines += _incomplete_lines(payload, gaps)
    lines += time_limit_lines(payload, planned=_SHARD_BINDING_CTX.get() is not None)
    if state.results:
        lines.append(_unit_totals_line(state))
    if config is None:
        lines.append(_reports_line())
    else:
        log = config.jsonl_path if config.jsonl_path and config.jsonl_path.exists() else None
        lines.append(_reports_line(config.output_path, log, config.junit_path))
    _print_lines(console, lines)


def _print_lines(console: Console, lines: Iterable[str]) -> None:
    for line in lines:
        try:
            word, space, rest = line.partition(" ")
            text = Text.assemble((word, "red" if word == "INCOMPLETE" else ""), space, rest)
            console.print(text, soft_wrap=True)
        except (OSError, ValueError) as exc:
            # A closed output stream must not change the computed verdict.
            # Keep the calculation of the lines outside this I/O-only handler.
            if sys.stderr is not None:
                with contextlib.suppress(OSError, ValueError):
                    sys.stderr.write(
                        "Warning: could not display isolated report counters "
                        f"({type(exc).__name__})\n"
                    )
            break


def _write_final_reports(
    *,
    per_unit_details: dict[str, dict[str, Any]],
    report_config: IsolatedReportConfig | None,
    state: FileRunState,
    state_file: Path,
    collected_items: Sequence[CollectedPytestItem] | None,
    resume: bool,
    executed_units: set[str],
    provenance: dict[str, Any] | None,
    parent_provenance_record: dict[str, Any],
    console: Console,
    on_summary_saved: Callable[[], None] | None = None,
    profile_unstarted_units: int = 0,
    profile_limit_reason: Literal["profile_budget", "profile_authentication"] = "profile_budget",
    workers: Mapping[str, Any] | None = None,
    without_result: WithoutResult = WithoutResult(),  # noqa: B008  # frozen
    gaps: Sequence[str] = (),
) -> tuple[dict[str, dict[str, Any]], bool]:
    """Write report.jsonl/coverage/quality/results from durable record sources.

    F-026 extraction from :func:`run_isolated_pytest_units` (its ``finally``
    suite): byte-identical behavior -- same artifacts from the same state,
    returning the merged per-unit details plus whether the reported summary
    carries incomplete (Task 3 exit rule, probed in memory on every path
    including rich, which configures no report files).
    Separated for reviewability; no oracle changes besides that flag.

    039: on the JSON arm a publication fault rolls the shard back to the
    snapshot and raises PublicationError (from the fault); on_summary_saved
    fires once the summary is durable, before the secondaries (JX3).
    """
    coverage_data = None
    call_counters_data: dict[str, Any] | None = None
    quality_records = []
    quality_report_evidence = None
    merged_details = dict(per_unit_details)
    output_state = state
    if report_config is not None:
        inline_report_records_by_unit: dict[str, Sequence[Mapping[str, Any]]] = {}
        for unit, records in state.report_records_by_unit.items():
            inline_report_records_by_unit.setdefault(unit, records)
        output_state, inline_report_records_by_unit = _collection_failure_reporting_copy(
            state_file,
            state,
            inline_report_records_by_unit,
        )
        owner_aliases = _build_report_owner_aliases(
            list(
                dict.fromkeys(
                    [
                        *output_state.units,
                        *(result.target for result in output_state.results),
                    ]
                )
            ),
            collected_items or (),
        )
        # 039: snapshot the publication set BEFORE the first write below
        # (JSON arms only -- other formats keep today's raw behavior).
        _rollback_pairs: list[tuple[Path, str]] = []
        if report_config.output_format == "json":
            if report_config.jsonl_path is not None:
                _rollback_pairs.append((report_config.jsonl_path, "stream"))
                _rollback_pairs.append(
                    (report_config.jsonl_path.parent / "coverage.json", "coverage")
                )
                _rollback_pairs.append(
                    (
                        report_config.jsonl_path.parent / "provisioning.json",
                        "provisioning",
                    )
                )
            _rollback_pairs.append((report_config.output_path, "summary"))
        _prior_shard = (
            PriorShardRollback(
                _rollback_pairs,
                on_warning=lambda message: console.print(f"[yellow]Warning:[/yellow] {message}"),
            )
            if _rollback_pairs
            else None
        )
        # Assigned in the JSON branch below; initialized for the
        # post-try secondary block (mypy definite-assignment).
        results_payload: dict[str, Any] = {}
        try:
            if report_config.jsonl_path is not None:
                if resume and report_config.jsonl_path.exists():
                    candidate_targets = set(output_state.units) | {
                        result.target for result in output_state.results
                    }
                    for unit in executed_units:
                        inline_report_records_by_unit.pop(unit, None)
                    _seed_missing_report_record_caches_from_jsonl(
                        state_file,
                        report_config.jsonl_path,
                        candidate_targets=candidate_targets,
                        skip_units=set(state.report_records_by_unit)
                        | set(inline_report_records_by_unit)
                        | executed_units,
                        owner_aliases=owner_aliases,
                    )
                wrote_report_jsonl = _write_report_jsonl_from_record_sources(
                    state_file,
                    units=output_state.units,
                    inline_records_by_unit=inline_report_records_by_unit,
                    output_path=report_config.jsonl_path,
                    attempt_history=state.attempt_history,
                    recovery_events=state.recovery_events,
                    collection_failure_path=collection_failure_sidecar_path(state_file),
                    provenance_record=provenance_report(
                        parent_provenance_record["framework"], state.versions_used, state.run_ids
                    ),
                )
                if wrote_report_jsonl or report_config.jsonl_path.exists():
                    merged_details = _build_per_unit_details_from_record_sources(
                        state_file,
                        units=output_state.units,
                        inline_records_by_unit=inline_report_records_by_unit,
                    )
                    merged_details = _merge_supplemental_special_details(
                        merged_details,
                        per_unit_details,
                    )
                    coverage_data = extract_coverage_from_jsonl(report_config.jsonl_path)
                    call_counters_data = extract_call_counters_from_jsonl(report_config.jsonl_path)
                    quality_records = extract_quality_report_records_from_jsonl(
                        report_config.jsonl_path
                    )
                    # The single-run raw report.jsonl IS the declared authoritative source for
                    # this run's classification observability (never sum shard quality.json
                    # counts -- there is only one source here).
                    quality_report_evidence = extract_quality_report_evidence_from_jsonl(
                        [report_config.jsonl_path]
                    )
                    coverage_data = _augment_mechanism_coverage_from_unit_outcomes(
                        coverage_data,
                        output_state,
                        per_unit_details=merged_details,
                        owner_aliases=owner_aliases,
                    )
                if coverage_data:
                    coverage_path = report_config.jsonl_path.parent / "coverage.json"
                    write_whole_text(coverage_path, json.dumps(coverage_data, indent=2) + "\n")
                provisioning_data = extract_provisioning_from_jsonl(report_config.jsonl_path)
                if provisioning_data is not None:
                    provisioning_path = report_config.jsonl_path.parent / "provisioning.json"
                    write_whole_text(
                        provisioning_path, json.dumps(provisioning_data, indent=2) + "\n"
                    )
                    announce_provisioning(provisioning_data)
            else:
                merged_details = _build_per_unit_details_from_record_sources(
                    state_file,
                    units=output_state.units,
                    inline_records_by_unit=inline_report_records_by_unit,
                )
                merged_details = _merge_supplemental_special_details(
                    merged_details,
                    per_unit_details,
                )
            restore_deaths(state, merged_details, executed_units)
            if resume:
                cut = mark_cut_records(state, state_file, merged_details, ran_now=executed_units)
                _say_cut_records(cut, console)
            output_state = with_interrupted_units(output_state, merged_details)
            note_interrupted_units(state, state_file, merged_details)
            if state.interrupted:
                save_run_state(state_file, state)
            if report_config.output_format == "json":
                _record_output_name(state_file, state, report_config.output_path)
                results_payload = write_isolated_json_report(
                    report_config.output_path,
                    output_state,
                    per_unit_details=merged_details,
                    coverage=coverage_data,
                    call_counters=call_counters_data,
                    provenance=provenance,
                    owner_aliases=owner_aliases,
                    selection=report_config.selection if report_config else None,
                    disabled_baseline=report_config.disabled_baseline if report_config else None,
                    profile_unstarted_units=profile_unstarted_units,
                    profile_limit_reason=profile_limit_reason,
                    workers=workers,
                    unfinished_units=without_result.total,
                    unfinished_tests=without_result.tests,
                )
                if on_summary_saved is not None:
                    # JX3: the canonical summary is durable -- commit now,
                    # before the quality.json/JUnit secondaries below.
                    # Contract: callbacks must not raise -- a raising
                    # callback would roll back an already-signaled commit
                    # (today's callbacks are infallible flag-setters).
                    on_summary_saved()
        except Exception as exc:  # noqa: BLE001  # 039: ANY-fault transaction, rollback+wrap
            if _prior_shard is None:
                raise
            _prior_shard.rollback()
            raise PublicationError(
                exc,
                arm="final-reports",
                committed=False,
                restored=tuple(label for _, label in _rollback_pairs),
            ) from exc
        if report_config.output_format == "json":
            quality_path = report_config.output_path.parent / "quality.json"
            write_quality_json_report(
                quality_path,
                results_payload,
                coverage=coverage_data,
                report_log_records=quality_records,
                quality_report_evidence=quality_report_evidence,
            )
            if report_config.junit_path is not None:
                write_junit_from_results_payload(report_config.junit_path, results_payload)
                _append_run_errors_to_junit(report_config.junit_path, without_result, workers)
        else:
            write_isolated_report(
                report_config,
                output_state,
                per_unit_details=merged_details,
                owner_aliases=owner_aliases,
            )
            if report_config.output_format == "junit":
                _append_run_errors_to_junit(report_config.output_path, without_result, workers)
            results_payload = _build_isolated_json_payload(
                output_state, per_unit_details=merged_details, owner_aliases=owner_aliases
            )
    else:
        # No report configured (rich): no files to read the flag from, so
        # rebuild + probe in memory the way the junit arm does. The rebuild
        # covers resume-skipped units, whose details never enter the live
        # map; live details merge over it as supplemental. Built from live
        # state, not the collection-failure reporting copy (that copy has
        # cache-shard side effects and exists only to shape artifacts).
        inline_report_records_by_unit = {
            unit: records for unit, records in state.report_records_by_unit.items()
        }
        merged_details = _build_per_unit_details_from_record_sources(
            state_file,
            units=state.units,
            inline_records_by_unit=inline_report_records_by_unit,
        )
        merged_details = _merge_supplemental_special_details(
            merged_details,
            per_unit_details,
        )
        restore_deaths(state, merged_details, executed_units)
        if resume:
            cut = mark_cut_records(state, state_file, merged_details, ran_now=executed_units)
            _say_cut_records(cut, console)
        note_interrupted_units(state, state_file, merged_details)
        if state.interrupted:
            save_run_state(state_file, state)
        owner_aliases = _build_report_owner_aliases(
            list(
                dict.fromkeys(
                    [
                        *state.units,
                        *(result.target for result in state.results),
                    ]
                )
            ),
            collected_items or (),
        )
        results_payload = _build_isolated_json_payload(
            state, per_unit_details=merged_details, owner_aliases=owner_aliases
        )
    announce_run_limits(merged_details.values(), coverage_data)
    if not without_result.total:
        _say_never_called(coverage_data, state_file, state)
    _print_end_of_run(console, results_payload, output_state, merged_details, report_config, gaps)
    incomplete = bool(results_payload["summary"]["incomplete"])
    return merged_details, incomplete or without_result.total > 0


def _units_without_result(units: int, tests: Sequence[int | None], *, stopped: bool) -> list[str]:
    """How many units have no final result and why; ``tests`` are their known tests."""
    if not units:
        return []
    known = [number for number in tests if number is not None]
    count = f" with {sum(known)} test(s)" if len(known) == len(tests) == units else ""
    why = "the run stopped at a failure" if stopped else "the run ended before they were finished"
    return [f"{units} test unit(s){count}: no final result, {why}"]


def _tests_without_result(without_result: WithoutResult, *, hint: str = "") -> list[str]:
    """Say in one line that the end of a test process left tests without a final result."""
    if without_result.uncollected:
        left = f"tests in {without_result.uncollected} target(s) that could not be collected" + (
            f" and {len(without_result.tests)} other test(s)" if without_result.tests else ""
        )
    elif without_result.tests:
        left = f"{len(without_result.tests)} test(s)"
    else:
        return []
    return [f"{left}: no final result, test process ended early{hint}"]


def _append_run_errors_to_junit(
    path: Path, without_result: WithoutResult, workers: Mapping[str, Any] | None
) -> None:
    for target in (workers or {}).get("targets", ()):
        if lost := target.get("lost"):
            append_junit_incomplete_case(
                path,
                f"the token of worker {target['id']} was lost ({lost['reason']}); results can"
                f" be wrong in: {', '.join(lost['unconfirmed_units'])}",
            )
    if without_result.units:
        append_junit_incomplete_case(
            path, f"the run ended before {without_result.units} test unit(s) had a result"
        )
    if without_result.tests or without_result.uncollected:
        names = [*without_result.tests]
        if without_result.uncollected:
            names.append(f"tests in {without_result.uncollected} target(s) without a list of tests")
        append_junit_incomplete_case(
            path, f"no final result, because the test process ended early: {', '.join(names)}"
        )


def _is_foreign_state(prior_state: FileRunState | None, module: Path | str | None) -> bool:
    """True when the stored module snapshot proves a cross-provider resume (GX2).

    Pure admission predicate: the same rule the CLI's
    ``_prior_state_for_early_failure`` gate applies. Legacy states
    without a snapshot, and runs whose own module file is missing or
    unreadable, stay unverifiable (False); only a proven snapshot
    difference is foreign (True).
    """
    if prior_state is None or prior_state.module_snapshot is None:
        return False
    if module is None:
        return False
    current = _path_snapshot(str(module))
    if current is None or current == prior_state.module_snapshot:
        return False
    return True


def _worker_environment(env: Mapping[str, str], worker: RunWorker) -> dict[str, str]:
    merged: dict[str, str | None] = {**env, **worker.env, WORKER_ENV: worker.id}
    return {name: value for name, value in merged.items() if value is not None}


def _order_by_unit(state: FileRunState) -> None:
    """Put what several workers recorded into the order of the units."""
    position: dict[str, int] = {}
    for index, unit in enumerate(state.units):
        # Tests given up at the crash limit are not units: they follow their file.
        position[_unit_file_key(unit)] = index
    position.update({unit: index for index, unit in enumerate(state.units)})

    def place(target: str) -> int:
        return position.get(target, position.get(_unit_file_key(target), len(state.units)))

    state.results.sort(key=lambda result: place(result.target))
    state.process_observations.sort(key=lambda seen: place(str(seen.get("target"))))


def _run_isolated_pytest_units_impl(
    units: list[str],
    pytest_args: list[str],
    *,
    deselect_by_file: Mapping[str, set[str]] | None = None,
    baseline_fingerprint: str | None = None,
    timeout: int,
    state_file: Path,
    policy_file: Path | None,
    report_config: IsolatedReportConfig | None,
    resume: bool,
    stop_on_failure: bool,
    console: Console,
    granularity: RunnerGranularity = "file",
    max_crashes_per_file: int = 10,
    provenance: dict[str, Any] | None = None,
    recovery_config: RecoveryConfig | None = None,
    collected_items: Sequence[CollectedPytestItem] | None = None,
    unit_test_counts: Mapping[str, int] | None = None,
    selection_batch_id: str | None = None,
    selection_digest: str | None = None,
    counters_barrier_plan: CountersBarrierPlan | None = None,
    shard_binding: Any | None = None,
    quiet_unit_display: bool = False,
    on_summary_saved: Callable[[], None] | None = None,
    on_state_accepted: Callable[[], None] | None = None,
    target_binding: str | None = None,
    workers: Sequence[RunWorker] = (),
    choice: Mapping[str, Any] | None = None,
) -> int:
    """Run pytest units in fresh subprocesses and persist progress.

    ``workers`` are independent targets that share the units (see
    ``core.provider_workers``). ``pytest_args`` and the environment then describe the
    first of them. Without workers the units run one after another, as always.

    ``choice`` is what chose the units; the state file keeps it for ``--resume``.

    ``target_binding`` is a URI selection that every child re-confirms before it
    uses the selected slot position. It is part of the resume fingerprint.

    ``on_summary_saved`` (039) fires once the canonical JSON summary is
    durable at each publication point (no-pending + final-reports arms,
    before the secondaries): the CLI's explicit commit signal, replacing
    the (mtime, ino) inference on the runner path.

    ``on_state_accepted`` is called when the saved state fits this run and before any
    report is written; an exception from it ends the run like a state that does not fit.

    ``quiet_unit_display`` (U6) withholds internal per-unit chatter lines
    (e.g. the reportlog plugin's tmp-path notice) from live display;
    captures stay complete.

    ``recovery_config`` (default None / mode "off") enables crashing-daemon recovery: the run
    detects a dead daemon between units, pauses for it to return, supersedes the false-failure
    cascade, and resumes or aborts honestly. The wiring is inert unless mode != "off", so a
    default run is byte-identical. See core/recovery.py.

    ``counters_barrier_plan`` (default None) is a CLI-provided resume-barrier
    plan (rc2 C2): the CLI runs the barrier before preflight and threads the
    plan down, so the in-runner barrier is skipped and the plan is only
    applied. None runs the barrier in-runner (the programmatic fallback).
    """
    if workers and (
        resume
        or stop_on_failure
        or native_profile_user()
        or (recovery_config is not None and recovery_config.mode != "off")
    ):
        raise ValueError("workers cannot resume, stop at a failure, recover a daemon or profile")
    env = os.environ.copy()
    if target_binding is not None:
        env[TARGET_BINDING_ENV] = target_binding
    # U6: passed only when set (default False == absent), like the tee layer
    # below, so fixed-signature test doubles of _run_outer_tee keep working.
    outer_tee_kwargs: dict[str, Any] = {"quiet_unit_display": True} if quiet_unit_display else {}
    # Framework version, computed once per run: children inherit the pin (no
    # per-unit git shell-out) and skip their own ProvenanceReport; the parent
    # merges exactly one into report.jsonl at the writer calls below.
    parent_provenance_record = _parent_provenance_record()
    env["PKCS11_CHECK_FRAMEWORK_VERSION"] = parent_provenance_record["framework"]["version"]
    # The --isolation flag value and the per-invocation run id (both seeded by
    # test_cmd) ride the base env so every child -- unit, confirmation,
    # escalation -- reports the same mode and round. Read, not popped:
    # _STATE_IGNORED_ENV_KEYS excludes both, so the fingerprinted snapshot is
    # identical with the keys present (no pop/restore needed), while the values
    # below still thread explicitly into each unit's plugin env (confirmation
    # and escalation children inherit them from the base env directly).
    isolation_value = env.get(ISOLATION_ENV)
    run_id_value = env.get(RUN_ID_ENV)
    # All of a unit's tests are in its file. With the absolute path a child finds
    # them also when its pytest rootdir is not the one of the planning collection.
    deselect_by_file = {
        unit: {normalize_nodeid(_absolute_nodeid(_unit_file_key(unit), n)) for n in nodeids}
        for unit, nodeids in (deselect_by_file or {}).items()
    }
    tests_by_file: dict[str, list[str]] = {}
    file_keys = FileKeys()
    for item in collected_items or ():
        tests_by_file.setdefault(file_keys[item.file_path], []).append(name_in_file(item.nodeid))
    file_test_counts = {file_key: len(tests) for file_key, tests in tests_by_file.items()}
    if unit_test_counts:
        for k, v in unit_test_counts.items():
            norm_k = normalize_policy_file_key(k)
            unit_k = _unit_file_key(k)
            file_test_counts[k] = v
            file_test_counts[norm_k] = v
            file_test_counts[unit_k] = v
    group_units = _class_and_function_units(units, tests_by_file)
    _shard_identity = shard_binding.fingerprint_payload() if shard_binding is not None else None
    if workers:
        # Several targets were used, so no single-target run may continue this one.
        _shard_identity = {**(_shard_identity or {}), "workers": [w.id for w in workers]}
    fingerprint = (
        build_state_fingerprint(
            units,
            pytest_args,
            env,
            baseline_fingerprint=baseline_fingerprint,
            selection_batch_id=selection_batch_id,
            selection_digest=selection_digest,
            shard_identity=_shard_identity,
        )
        if units
        else ""
    )
    # B1/R2-F2: module identity rides in the state (same snapshot the
    # fingerprint hashes), so an early-failure resume — which cannot rebuild
    # the full fingerprint without collected units — can still refuse a
    # cross-provider merge. None when no --p11-module rides the args.
    module_arg = _extract_option_value(pytest_args, "--p11-module")
    run_module_snapshot = _path_snapshot(module_arg) if module_arg is not None else None
    if not resume:
        if not _reset_fresh_run_artifacts(state_file, report_config):
            # Reset refused (a live barrier holds a retired root, or
            # a lock faulted): fail fast without touching the state
            # file or running anything (#88R44-[C]r6). The helper
            # already voiced the refusal with its cause + exit; the
            # cause-neutral verdict below reports it as the run's
            # verdict so no partial outputs suggest a fresh series
            # started.
            console.print(
                "[red]ERROR:[/red] fresh-run reset refused (see the warning above "
                "for the cause); state and reports left in place"
            )
            return 2
    previous_state = load_run_state(state_file) if resume else None
    collection_failure_records = _collection_failure_records(state_file)
    collection_failure_present = bool(collection_failure_records)
    if collection_failure_present:
        console.print("[red]INCOMPLETE[/red] prior pytest collection failure evidence retained")
        for record in collection_failure_records:
            if diagnostic := str(record.get("longrepr", "")).strip():
                console.print(diagnostic)
    if not units:
        # No tests were collected — the module / marker / match / path selection
        # matched nothing. A run that executed zero tests must NOT report success
        # (that lets a scoping mistake pass green in CI). This is a "couldn't run"
        # condition, not a clean pass. See docs/integration-contract.md.
        console.print(
            "[red]ERROR: no tests were collected[/red] — the module / marker / "
            "match / path selection matched nothing. Refusing to report success "
            "for a run that executed zero tests."
        )
        if resume and previous_state is not None:
            if _is_foreign_state(previous_state, module_arg):
                # GX2: the fingerprint gate below never runs with zero
                # units, but a PROVEN cross-provider state must still
                # never be reported -- the replay would stamp the other
                # provider's units with this run's selection. Same
                # refusal (and barrier-plan landing) as the fingerprint
                # gate; the exit code is unchanged (2 either way).
                if counters_barrier_plan is not None:
                    _apply_counters_barrier_plan(state_file, counters_barrier_plan, units, console)
                msg = (
                    f"state file {state_file} belongs to a different module run; "
                    "use a different --state-file or remove the old one"
                )
                raise StateFingerprintMismatchError(msg)
            state = previous_state
            # No C11 backfill here (R5-F2): with zero units the fingerprint
            # is "" and the mismatch check never runs, so stamping this
            # run's module onto the kept state would verify nothing.
        else:
            state = FileRunState(
                units=[],
                fingerprint=fingerprint,
                results=[],
                module_snapshot=run_module_snapshot,
            )
            if not resume:
                save_run_state(state_file, state)
        pending_units: list[str] = []
    elif previous_state is not None and previous_state.fingerprint != fingerprint:
        if counters_barrier_plan is not None:
            # The CLI already ran the barrier and consumed the producer
            # files; land the plan in supplements before refusing, so a
            # later correct resume folds it instead of silently dropping it.
            # Every unit counts as pending here (no run proceeds), so all
            # records supplement.
            _apply_counters_barrier_plan(state_file, counters_barrier_plan, units, console)
        msg = (
            f"state file {state_file} belongs to a different isolated run; "
            + (
                moved_units_hint(previous_state.units)
                or "the module, the token, an option, a setting or the test data has changed; "
            )
            + "repeat the saved command, or start again without --resume"
        )
        raise StateFingerprintMismatchError(msg)
    else:
        state = previous_state or FileRunState(
            units=units,
            fingerprint=fingerprint,
            results=[],
            module_snapshot=run_module_snapshot,
            choice=dict(choice) if choice else None,
        )
        # B1/C11: backfill the module snapshot onto legacy states (saved
        # before the field existed) on an accepted resume, so the next
        # early failure can verify instead of merging blind. Safe here:
        # the fingerprint gate above already matched, and the fingerprint
        # hashes this same snapshot. In-memory only; per-unit saves persist.
        if (
            previous_state is not None
            and state.module_snapshot is None
            and run_module_snapshot is not None
        ):
            state.module_snapshot = run_module_snapshot
        if previous_state is not None:
            find_lost_records(state, state_file)
        pending_units = units_remaining_for_resume(units, previous_state)

    if on_state_accepted is not None:
        try:
            on_state_accepted()
        except BaseException:
            if counters_barrier_plan is not None:  # as above: a later resume needs them
                _apply_counters_barrier_plan(state_file, counters_barrier_plan, units, console)
            raise

    if units and resume and previous_state is not None and not state.process_observations_complete:
        state.process_observations = _hydrate_process_observations(
            state.process_observations,
            report_config.jsonl_path if report_config is not None else None,
        )
        state.process_observations_complete = True
        save_run_state(state_file, state)

    if resume and units:
        if previous_state is None:
            console.print(
                f"[yellow]No prior state[/yellow] at [bold]{state_file}[/bold]; starting fresh."
            )
            save_run_state(state_file, state)
        else:
            console.print(
                f"[cyan]Resuming[/cyan] isolated run from "
                f"[bold]{state_file}[/bold] ({len(pending_units)}/{len(units)} units pending)"
            )
    elif units:
        state = FileRunState(
            units=units,
            fingerprint=fingerprint,
            results=[],
            module_snapshot=run_module_snapshot,
            choice=dict(choice) if choice else None,
        )
        save_run_state(state_file, state)
        if granularity == "test":
            unit_noun = "tests"
        elif granularity == "file":
            unit_noun = "files"
        else:
            unit_noun = "units"
        console.print(
            f"[cyan]Running[/cyan] {len(units)} pytest {unit_noun} "
            f"with {granularity} isolation "
            f"(state: [bold]{state_file}[/bold])"
        )

    pending_units = _setup_counters_durability(
        state_file,
        state,
        pending_units,
        resume,
        previous_state,
        run_id_value,
        env,
        report_config,
        console,
        barrier_plan=counters_barrier_plan,
    )

    if pending_units:
        earlier = bool(state.results)
        state.ran_by = RanBy(
            data_used=note_data_used(state.data_used, provenance, earlier_results=earlier),
            versions_used=note_version_used(
                state.versions_used, parent_provenance_record["framework"], earlier_results=earlier
            ),
            run_ids=known_run_ids([*state.run_ids, run_id_value]),
        )
    history = state.ran_by or state
    if resume and (versions := mixed_versions(history.versions_used)):
        console.print(
            "[yellow]Warning:[/yellow] the results of this run are from different versions of "
            f"pkcs11-check: {', '.join(versions)}. The report names each one."
        )
    if resume and (mixed := mixed_data_sets(history.data_used)):
        console.print(
            "[yellow]Warning:[/yellow] the results of this run use test data of "
            f"different commits: {', '.join(mixed)}. The report names each one."
        )

    per_unit_details: dict[str, dict[str, Any]] = {}
    executed_units: set[str] = set()
    known_tests: dict[str, list[str] | None] = {}
    shard_tests = dict(shard_binding.raw_nodeids_by_file) if shard_binding is not None else {}

    def tests_of(unit: str, *, collect: bool = False) -> list[str] | None:
        """Return the enabled tests of a unit, by their name in the file, or None."""
        if unit not in known_tests:
            tests = [name_in_file(nodeid) for nodeid in shard_tests.get(unit, ())]
            tests = tests or tests_in_unit(unit, tests_by_file)
            if not tests and not collect:
                return None
            if not tests:
                collection_env = {**env, "PKCS11_CHECK_NO_COLLECTION_CACHE": "1"}
                with contextlib.suppress(OSError, ValueError):
                    found = collect_pytest_item_metadata([unit], pytest_args, env=collection_env)
                    tests = [name_in_file(item.nodeid) for item in found]
            disabled = {name_in_file(nodeid) for nodeid in deselect_by_file.get(unit, ())}
            known_tests[unit] = [t for t in tests if t not in disabled] if tests else None
        return known_tests[unit]

    def several_left(unit: str, finished: set[str]) -> bool:
        """Whether more than one test of a file is without a result, as far as known."""
        tests = tests_of(unit, collect=True)
        return tests is None or len(set(tests) - {name_in_file(t) for t in finished}) > 1

    def ended_early(result: FileRunResult) -> bool:
        """Whether the test process may have left tests without a final result."""
        if result.status in {"crashed", "timeout"}:
            return True
        if result.completion_verified:
            return False
        # Codes 2 to 4 are errors that pytest has reported, unless its session did not end.
        return result.returncode not in {2, 3, 4} or session_cut_off(
            state, state_file, result.target, result.returncode
        )

    def run_rest_alone(unit: str, finished: set[str], deaths_alone: DeathCount) -> bool:
        """Whether a file at its crash limit goes on with one process for each test.

        A crash that a test does not do alone comes from what the process did before, so the
        tests that did not run yet can still have a result. The limit is for the tests that
        die on their own.
        """
        if deaths_alone.reached(max_crashes_per_file):
            return False
        tests = tests_of(unit, collect=True) or ()
        return bool(set(tests) - {name_in_file(t) for t in finished})

    def tests_left(unit: str) -> list[str]:
        """Return the tests of a unit that have no result and are no units themselves."""
        done = tests_with_a_result(state, state_file, unit)
        file_key = _unit_file_key(unit)
        done.update(name_in_file(u) for u in units if _unit_file_key(u) == file_key)
        path = unit.partition("::")[0]
        return [f"{path}::{test}" for test in tests_of(unit) or () if test not in done]

    if shard_binding is not None:  # its plan says ``file``, and nothing else is accepted
        how_to_run_them = "; run them without the plan, with --isolation auto"
    elif granularity == "file" and not stop_on_failure:
        how_to_run_them = "; use --isolation auto"
    else:
        how_to_run_them = "; --resume does not run them, a new run does"

    def without_result() -> WithoutResult:
        open_units = units_without_final_result(units, state)
        targets = {result.target for result in state.results}
        tests: dict[str, None] = {}
        uncollected = set()
        for result in state.results:
            unit = result.target
            single = "::" in unit and unit not in group_units and granularity != "file"
            if single or not ended_early(result):
                continue
            if f"{unit}::{UNCOLLECTED}" in targets:
                continue
            if tests_of(unit) is None:
                # With another granularity the unit was tried again until it was finished.
                if granularity == "file" and unit not in open_units:
                    uncollected.add(unit)
            elif left := tests_left(unit):
                tests.update(dict.fromkeys(left))
                open_units.discard(unit)
        return WithoutResult(len(open_units), tuple(tests), len(uncollected))

    if resume and granularity == "file":
        for result in state.results:
            if ended_early(result):
                tests_of(result.target, collect=True)
    available_mechanisms = _load_available_mechanisms(pytest_args)
    recovery_controller = _build_recovery_controller(recovery_config, pytest_args)
    recovery_enabled = isinstance(recovery_controller, RecoveryController)
    # Number of results already fed to the recovery controller. Seed from any results already in
    # state (a --resume run) so the look-back only ever covers deaths in THIS session, not stale
    # historical failures (which are already recorded).
    recovery_assessed = len(state.results)

    if not pending_units:
        return _exit_code_for_no_pending_units(
            state=state,
            state_file=state_file,
            report_config=report_config,
            collected_items=collected_items,
            units=units,
            resume=resume,
            collection_failure_present=collection_failure_present,
            console=console,
            provenance=provenance,
            parent_provenance_record=parent_provenance_record,
            on_summary_saved=on_summary_saved,
            without_result=without_result(),
            hint=how_to_run_them,
        )

    exit_code = max(
        1 if _state_recovery_events(state) or _state_attempt_history(state) else 0,
        1 if collection_failure_present else 0,
    )
    unstarted_from = 0
    profile_unstarted = 0
    profile_limit_reason: Literal["profile_budget", "profile_authentication"] = "profile_budget"
    stop_profile_user = False
    authenticated_profile = native_profile_user()

    def drive_units(
        env: dict[str, str],
        pytest_args: list[str],
        console: Console,
        outer_tee_kwargs: dict[str, Any],
        lane: WorkerLane | None = None,
    ) -> int | None:
        """Run units until none is left; an exit code means the run stops here.

        With workers, every worker runs this loop with its own arguments and holds the
        run lock except while its test process runs.
        """
        nonlocal exit_code, unstarted_from, recovery_assessed
        nonlocal profile_unstarted, profile_limit_reason, stop_profile_user
        index = 0
        retrying: str | None = None
        # A confirmation reports a hang as a timeout, as the process of a unit does. Without
        # the mark, its hang looks like a failure of the report log.
        # It says something about one test, and nothing about the unload of the module.
        confirmation_env = {**env, _UNIT_CHILD_ENV: "1", _UNLOAD_ENV: "false"}

        def settle_retry() -> None:
            """The retried unit is finished: its result is no longer provisional."""
            nonlocal retrying
            for result in [r for r in state.results if r.target == retrying and r.cut_off]:
                _record_result(state, replace(result, cut_off=False))
                save_run_state(state_file, state)
            retrying = None

        def here() -> int:
            # Units inserted by another worker may have moved this one.
            return index if lane is None else units.index(unit)

        def limit_rest_of_file() -> None:
            """Skip the other class, function and test units of a file with too many crashes."""
            if _limit_remaining_units_for_file(
                unit=unit,
                units=units,
                index=units.index(unit),
                pending_units=pending_units,
                state=state,
                pytest_args=pytest_args,
                env=env,
                console=console,
                max_crashes_per_file=max_crashes_per_file,
                baseline_fingerprint=baseline_fingerprint,
                shard_identity=_shard_identity,
                tests_left=lambda other: tests_left(other) if other in group_units else None,
            ):
                save_run_state(state_file, state)

        def stop_at_crash_limit(
            crash_count: DeathCount,
            detail: dict[str, Any] | None,
            left_out: set[str],
            *,
            status: str = "crashed",
            returncode: int,
            duration_s: float,
            verified: bool,
        ) -> None:
            """Finish a unit with too many crashes and name its tests that did not run."""
            if detail is not None:
                per_unit_details[unit] = detail
                remember_dead_tests(state, unit, detail)
            _record_result(
                state,
                FileRunResult(
                    target=unit,
                    status=status,
                    returncode=returncode,
                    duration_s=duration_s,
                    completion_verified=verified,
                    stderr=(
                        "per-file crash limit reached after "
                        f"{crash_count.text(max_crashes_per_file)}"
                    ),
                ),
            )
            unit_path = unit.partition("::")[0]
            error = "direct pytest collection returned no node IDs after crash limit"
            try:
                collected = discover_pytest_units(
                    [unit],
                    Path(unit).parent,
                    granularity="test",
                    pytest_args=pytest_args,
                    env=env,
                )
            except (OSError, ValueError) as exc:
                collected = []
                error = str(exc) or type(exc).__name__
            if collected:
                # A test that is also a target of its own has a result or gets one.
                done = tests_with_a_result(state, state_file, unit)
                done.update(name_in_file(nodeid) for nodeid in left_out)
                file_key = _unit_file_key(unit)
                done.update(name_in_file(u) for u in units if _unit_file_key(u) == file_key)
                limited = [
                    _absolute_nodeid(unit_path, nodeid)
                    for nodeid in collected
                    if name_in_file(nodeid) not in done
                ]
                error = ""
            else:
                limited = [f"{unit}::{UNCOLLECTED}"]
            for target in limited:
                _record_result(
                    state,
                    FileRunResult(
                        target=target,
                        status="crash_limited",
                        returncode=0,
                        duration_s=0.0,
                        stderr=error,
                    ),
                )
            save_run_state(state_file, state)
            console.print(
                "[yellow]Adaptive isolation:[/yellow] reached the per-file crash limit for "
                f"{escape(Path(unit).name)} ({crash_count.progress(max_crashes_per_file)}); "
                "moving to the next unit."
            )

        def crashes_of_other_units() -> DeathCount:
            """Count the crashes of the file's other class, function and test units."""
            if "::" not in unit:
                return DeathCount()
            return _count_test_level_crashes_for_file(state, _unit_file_key(unit), except_unit=unit)

        while (
            lane is not None
            or index < len(units)
            or (recovery_enabled and recovery_assessed < len(state.results))
        ):
            unstarted_from = index
            settle_retry()
            if stop_profile_user:
                profile_limit_reason = "profile_authentication"
                profile_unstarted = sum(unit in pending_units for unit in units[index:])
                exit_code = max(exit_code, 1)
                console.print(
                    "[yellow]Profile USER setup not verified:[/yellow] "
                    f"{profile_unstarted} native units were not started; "
                    "retaining partial artifacts."
                )
                break
            # -- Crashing-daemon recovery (between-unit look-back) --
            # Feed every result completed since the last check to the controller, in order, BEFORE
            # running the next unit. A confirmed daemon death triggers wait/restart + re-probe here,
            # so the upcoming unit runs against a recovered daemon (or the run aborts honestly).
            # Inert unless recovery is enabled, so default runs are byte-identical.
            if (
                recovery_enabled
                and recovery_controller is not None
                and recovery_assessed < len(state.results)
            ):
                recovery_action = _apply_recovery_between_units(
                    recovery_controller,
                    state.results[recovery_assessed:],
                    console=console,
                )
                recovery_assessed = len(state.results)
                _record_recovery_findings(state, recovery_action.records)
                if recovery_action.records and not recovery_action.requeue:
                    save_run_state(state_file, state)
                if recovery_action.records:
                    exit_code = 1
                if recovery_action.abort:
                    exit_code = 1
                    break
                if recovery_action.requeue:
                    rewind_to: int | None = None
                    requeue_events = recovery_action.requeue_events or [
                        (
                            recovery_action.records[-1] if recovery_action.records else {},
                            recovery_action.requeue,
                        )
                    ]
                    for recovery_event, recovery_units in requeue_events:
                        candidate = _requeue_units_after_recovery(
                            recovery_units,
                            units=units,
                            index=index,
                            pending_units=pending_units,
                            state=state,
                            state_file=state_file,
                            recovery_event=recovery_event,
                        )
                        for recovery_unit in recovery_units:
                            per_unit_details.pop(recovery_unit, None)
                            state.dead_tests.pop(recovery_unit, None)
                        if candidate is not None:
                            rewind_to = (
                                candidate if rewind_to is None else min(rewind_to, candidate)
                            )
                    if rewind_to is not None:
                        # The dropped results were never the module's verdict; re-run them
                        # against the recovered daemon so the report says what it really does.
                        recovery_assessed = len(state.results)
                        save_run_state(state_file, state)
                        index = rewind_to
                        continue

            if lane is not None:
                index = lane.next_index(units, pending_units, state.results)
                if lane.lost is not None:
                    exit_code = max(exit_code, 1)
            if index >= len(units):
                break
            unit = units[index]
            if unit not in pending_units:
                index += 1
                continue

            if (remaining := seconds_remaining()) is not None and remaining <= 0:
                raise ProfileBudgetExpiredError

            unit_granularity = _effective_granularity(unit, granularity, group_units)
            executed_units.add(unit)
            state.dead_tests.pop(unit, None)
            prior_cache_snapshot: Path | None = None
            if resume:
                prior_cache = _report_record_cache_path(state_file, unit)
                if prior_cache.exists():
                    snapshot_fd, snapshot_raw = tempfile.mkstemp(
                        prefix="pkcs11-check-resume-cache-", suffix=".jsonl"
                    )
                    os.close(snapshot_fd)
                    prior_cache_snapshot = Path(snapshot_raw)
                    shutil.copyfile(prior_cache, prior_cache_snapshot)
            if report_config is not None and not resume:
                _delete_unit_report_record_cache(state_file, unit)
                state.report_records_by_unit.pop(unit, None)
            console.print(f"[cyan][{index + 1}/{len(units)}][/cyan] {escape(unit)}")

            # -- Static mechanism skip --
            # A file-only synthetic skip cannot prove the disposition of
            # every independently declared vector. Request real item reports.
            if (
                available_mechanisms is not None
                and _vector_parent_for_target(_SHARD_BINDING_CTX.get(), unit) is None
            ):
                required = extract_required_mechanisms(unit.split("::", 1)[0])
                if required is not None:
                    missing = [m for m in required if m not in available_mechanisms]
                    if missing:
                        reason = f"{', '.join(missing)} not supported by module"
                        # Worker-effective count (tier-1 F5): file, class
                        # and function units count survivors after baseline
                        # deselection, like the worker would; single tests
                        # were already excluded by the planner when disabled.
                        static_disabled = set(deselect_by_file.get(unit, set()))
                        try:
                            file_skip_detail = _synthetic_file_skip_detail(
                                unit,
                                reason,
                                pytest_args,
                                env,
                                disabled_nodeids=static_disabled,
                            )
                        except ValueError as exc:
                            # Unknown count (typed refusal or collection
                            # failure alike): the static reason is known
                            # but nothing may be counted. Record the
                            # counted harness error, never a skip.
                            console.print(
                                f"  [red]file-skip refused: {reason} (count unprovable)[/red]"
                            )
                            refusal_reason = f"unprovable-{reason}: {exc}"
                            result = FileRunResult(
                                target=unit,
                                status="failed",
                                returncode=1,
                                duration_s=0.0,
                            )
                            _record_result(state, result)
                            per_unit_details[unit] = unprovable_count_detail(unit, refusal_reason)
                            _write_static_skip_report_record_cache(
                                state_file,
                                unit,
                                reason=refusal_reason,
                                skipped=0,
                            )
                            save_run_state(state_file, state)
                            index += 1
                            continue
                        console.print(f"  [dim]file-skip: {reason}[/dim]")
                        result = FileRunResult(
                            target=unit,
                            status="passed",
                            returncode=0,
                            duration_s=0.0,
                        )
                        _record_result(state, result)
                        per_unit_details[unit] = file_skip_detail
                        _write_static_skip_report_record_cache(
                            state_file,
                            unit,
                            reason=reason,
                            skipped=file_skip_detail["counts"]["skipped"],
                        )
                        save_run_state(state_file, state)
                        index += 1
                        continue

            start = time.monotonic()
            unit_disabled_nodeids = set(deselect_by_file.get(unit, set()))

            # Keep JSONL detail for every isolated subprocess so harness exits
            # and incomplete sessions retain direct evidence at any granularity.
            unit_jsonl_path: Path | None = None
            initial_deselect_path: Path | None = None
            run_env = _subprocess_plugin_env(
                env, unit, isolation=isolation_value, run_id=run_id_value
            )
            _maybe_set_crash_journal(run_env, unit)
            collect_report_log = True
            if unit_disabled_nodeids:
                initial_deselect_path = write_deselect_file(unit_disabled_nodeids)
                run_env["PKCS11_CHECK_DESELECT_FILE"] = str(initial_deselect_path)
            if collect_report_log:
                unit_jsonl_fd, unit_jsonl_raw = tempfile.mkstemp(
                    prefix="pkcs11-check-jsonl-", suffix=".jsonl", dir=_LOG_FOLDER_CTX.get()
                )
                os.close(unit_jsonl_fd)
                unit_jsonl_path = Path(unit_jsonl_raw)
                cmd = [
                    sys.executable,
                    "-m",
                    "pytest",
                    *pytest_target_args([unit]),
                    *pytest_args,
                    "--report-log",
                    str(unit_jsonl_path),
                ]
            else:
                cmd = [
                    sys.executable,
                    "-m",
                    "pytest",
                    *pytest_target_args([unit]),
                    *pytest_args,
                ]

            try:
                try:
                    returncode, captured_stdout, captured_stderr = _run_outer_tee(
                        cmd,
                        env=run_env,
                        timeout=_unit_timeout_seconds(
                            timeout,
                            unit_granularity,
                            num_tests=file_test_counts.get(_unit_file_key(unit), 0),
                        ),
                        state=state,
                        state_file=state_file,
                        target=unit,
                        role="unit",
                        timeout_evidence=lambda: _stream_has_timeout_expired(unit_jsonl_path),
                        **outer_tee_kwargs,
                    )
                    status = _status_of_process(state, unit, returncode)
                    if authenticated_profile:
                        stop_profile_user = (
                            unit_jsonl_path is None
                            or profile_user_setup_unverified(unit_jsonl_path, unit)
                        )
                    if unit_jsonl_path is not None:
                        ensure_failed_collection_report(
                            unit_jsonl_path,
                            target=unit,
                            status=status,
                            returncode=returncode,
                            stdout=captured_stdout,
                            stderr=captured_stderr,
                        )
                except (KeyboardInterrupt, WorkerStoppedError):
                    # The unit runs again after --resume, but what its tests showed stays.
                    if unit_jsonl_path is not None:
                        # The process was stopped from outside, like one that the system kills.
                        _collect_counters_for_attempt(
                            unit, unit_jsonl_path, "crashed", -9, state=state
                        )
                        earlier = [prior_cache_snapshot] if prior_cache_snapshot is not None else []
                        _write_unit_report_record_cache_from_jsonl_paths(
                            state_file, unit, [*earlier, unit_jsonl_path]
                        )
                        seen = _analyze_report_jsonl(unit_jsonl_path)[0]
                        if seen is not None:
                            per_unit_details[unit] = {**seen, "incomplete": True}
                    raise
                except subprocess.TimeoutExpired as exc:
                    duration_s = time.monotonic() - start
                    captured_stdout, captured_stderr = _timeout_output(exc)
                    status = "timeout"
                    returncode = _TIMEOUT_RETURN_CODE
                    if authenticated_profile:
                        stop_profile_user = (
                            unit_jsonl_path is None
                            or profile_user_setup_unverified(unit_jsonl_path, unit)
                        )
                    if unit_jsonl_path is not None:
                        _collect_counters_for_attempt(
                            unit, unit_jsonl_path, status, returncode, timed_out=True, state=state
                        )
                        _write_unit_report_record_cache_from_jsonl_paths(
                            state_file,
                            unit,
                            _supplemented_cache_paths(state_file, unit, [unit_jsonl_path]),
                        )
                    if (
                        granularity == "mixed"
                        and unit_granularity == "file"
                        and not stop_profile_user
                        and not stop_on_failure
                    ):
                        retrying = unit
                    result = FileRunResult(
                        target=unit,
                        status="timeout",
                        returncode=_TIMEOUT_RETURN_CODE,
                        duration_s=duration_s,
                        # Saved before the retry, so it also survives a killed runner.
                        cut_off=retrying is not None,
                    )
                    if retrying is None:
                        output = captured_stderr.strip() or captured_stdout.strip()
                        name_dead_test(
                            state,
                            unit,
                            unit_jsonl_path,
                            status,
                            returncode,
                            output,
                            closing=_died_while_closing(state, unit),
                        )
                    _attach_cleanup_evidence(state, state_file, unit, unit_jsonl_path)
                    _record_result(state, result)
                    save_run_state(state_file, state)

                    # -- Timeouts do NOT promote to policy (unlike crashes) --

                    # -- Progressive timeout retry for file-level mixed mode --
                    if (
                        granularity == "mixed"
                        and unit_granularity == "file"
                        and not stop_profile_user
                        and not stop_on_failure
                    ):
                        to_deselect: set[str] = set(unit_disabled_nodeids)
                        to_accum_detail: dict[str, Any] | None = None
                        total_retry_dur = 0.0
                        to_iter_jsonl: Path | None = unit_jsonl_path
                        to_retry_temps: list[Path] = []
                        to_report_jsonl_paths: list[Path] = (
                            [prior_cache_snapshot] if prior_cache_snapshot is not None else []
                        ) + ([unit_jsonl_path] if unit_jsonl_path is not None else [])
                        iter_status = status
                        iter_returncode = returncode
                        escalate = False
                        retry_count = 0
                        confirmed_crash_returncode: int | None = None
                        to_crash_output = (
                            captured_stderr.strip()
                            or captured_stdout.strip()
                            or f"exit code {returncode}"
                        )
                        # The first timeout counts for the crash limit too.
                        to_crash_count = crashes_of_other_units()
                        to_crash_count.add(killed=False)
                        to_deaths_alone = crashes_of_other_units()
                        to_all_named = False
                        all_confirmation_completion_verified = True

                        try:
                            while True:
                                # Stream JSONL once for completed + culprit + detail.
                                if to_iter_jsonl is not None:
                                    (
                                        iter_detail,
                                        culprit,
                                        completed,
                                        _session_exitstatus,
                                    ) = _analyze_report_jsonl(to_iter_jsonl)
                                    iter_detail, _ = _cache_attempt_report(
                                        state_file=state_file,
                                        run_state=state,
                                        unit=unit,
                                        jsonl_path=to_iter_jsonl,
                                        jsonl_paths=to_report_jsonl_paths,
                                        detail=iter_detail,
                                        status=iter_status,
                                        returncode=iter_returncode,
                                        session_exitstatus=_session_exitstatus,
                                    )
                                else:
                                    culprit, completed = None, []
                                    iter_detail = None

                                to_deselect.update(completed)
                                if _file_limit_ran_out(iter_status, to_iter_jsonl) and several_left(
                                    unit, to_deselect
                                ):
                                    culprit = None  # split the file instead

                                # Merge partial results
                                if iter_detail is not None:
                                    to_accum_detail = _merge_attempt_details(
                                        to_accum_detail, iter_detail, unit=unit
                                    )

                                if culprit:
                                    # Confirm timeout culprit individually
                                    console.print(
                                        f"[yellow]Confirming timeout culprit:[/yellow] "
                                        f"{escape(culprit)}"
                                    )
                                    remember_dead_tests(
                                        state,
                                        unit,
                                        to_accum_detail,
                                        unconfirmed=(
                                            culprit,
                                            iter_status,
                                            iter_returncode,
                                            to_crash_output,
                                        ),
                                    )
                                    save_run_state(state_file, state)
                                    confirmation_target = _absolute_nodeid(
                                        _unit_file_key(unit), culprit
                                    )
                                    confirm_jsonl_fd, confirm_jsonl_raw = tempfile.mkstemp(
                                        prefix="pkcs11-check-confirmation-",
                                        suffix=".jsonl",
                                        dir=_LOG_FOLDER_CTX.get(),
                                    )
                                    os.close(confirm_jsonl_fd)
                                    confirm_jsonl_path = Path(confirm_jsonl_raw)
                                    to_report_jsonl_paths.append(confirm_jsonl_path)
                                    try:
                                        confirm_rc, confirm_out, confirm_err = _run_outer_tee(
                                            [
                                                sys.executable,
                                                "-m",
                                                "pytest",
                                                *pytest_target_args([confirmation_target]),
                                                *pytest_args,
                                                "--report-log",
                                                str(confirm_jsonl_path),
                                            ],
                                            env=confirmation_env,
                                            timeout=_unit_timeout_seconds(timeout, "test"),
                                            state=state,
                                            state_file=state_file,
                                            target=unit,
                                            role="confirmation",
                                            alone=confirmation_target,
                                            timeout_evidence=lambda: _stream_has_timeout_expired(
                                                confirm_jsonl_path
                                            ),
                                            **outer_tee_kwargs,
                                        )
                                        confirm_status = _status_of_process(state, unit, confirm_rc)
                                        ensure_failed_collection_report(
                                            confirm_jsonl_path,
                                            target=culprit,
                                            status=confirm_status,
                                            returncode=confirm_rc,
                                            stdout=confirm_out,
                                            stderr=confirm_err,
                                        )
                                        (
                                            _confirm_detail,
                                            _confirm_culprit,
                                            _confirm_completed,
                                            confirm_exitstatus,
                                        ) = _analyze_report_jsonl(confirm_jsonl_path)
                                        _confirm_detail, confirm_completion_verified = (
                                            _cache_attempt_report(
                                                state_file=state_file,
                                                run_state=state,
                                                unit=unit,
                                                jsonl_path=confirm_jsonl_path,
                                                jsonl_paths=to_report_jsonl_paths,
                                                detail=_confirm_detail,
                                                status=confirm_status,
                                                returncode=confirm_rc,
                                                session_exitstatus=confirm_exitstatus,
                                                stdout=confirm_out,
                                                stderr=confirm_err,
                                                evidence_nodeid=culprit,
                                            )
                                        )
                                    except subprocess.TimeoutExpired as exc:
                                        confirm_rc = _TIMEOUT_RETURN_CODE
                                        confirm_out, confirm_err = _timeout_output(exc)
                                        confirm_status = "timeout"
                                        ensure_failed_collection_report(
                                            confirm_jsonl_path,
                                            target=culprit,
                                            status=confirm_status,
                                            returncode=confirm_rc,
                                            stdout=confirm_out,
                                            stderr=confirm_err,
                                        )
                                        (
                                            _confirm_detail,
                                            _confirm_culprit,
                                            _confirm_completed,
                                            confirm_exitstatus,
                                        ) = _analyze_report_jsonl(confirm_jsonl_path)
                                        _confirm_detail, confirm_completion_verified = (
                                            _cache_attempt_report(
                                                state_file=state_file,
                                                run_state=state,
                                                unit=unit,
                                                jsonl_path=confirm_jsonl_path,
                                                jsonl_paths=to_report_jsonl_paths,
                                                detail=_confirm_detail,
                                                status=confirm_status,
                                                returncode=confirm_rc,
                                                session_exitstatus=confirm_exitstatus,
                                                stdout=confirm_out,
                                                stderr=confirm_err,
                                                evidence_nodeid=culprit,
                                            )
                                        )
                                    all_confirmation_completion_verified = (
                                        all_confirmation_completion_verified
                                        and confirm_completion_verified
                                    )
                                    entries = culprit_entries(
                                        culprit,
                                        iter_status,
                                        to_crash_output,
                                        alone=confirm_status,
                                        closing=_died_while_closing(state, unit),
                                        detail=_confirm_detail,
                                        verified=confirm_completion_verified,
                                        died_with=iter_returncode,
                                        returncode=confirm_rc,
                                        stdout=confirm_out,
                                        stderr=confirm_err,
                                    )
                                    to_accum_detail = _merge_special_entries_into_detail(
                                        to_accum_detail, entries
                                    )
                                    if not confirm_completion_verified:
                                        to_accum_detail["incomplete"] = True
                                        to_accum_detail["harness_error"] = True
                                    alone = how_it_died(confirm_status, confirm_rc)
                                    if "crashed" in (iter_status, confirm_status):
                                        confirmed_crash_returncode = crash_returncode(
                                            confirm_rc if confirm_status == "crashed" else None,
                                            iter_returncode if iter_status == "crashed" else None,
                                            confirmed_crash_returncode,
                                        )
                                    to_deselect.add(culprit)
                                    if confirm_status in {"crashed", "timeout"}:
                                        to_deaths_alone.add(killed=alone == "killed")
                                elif iter_status == "crashed":
                                    # No test was running, as in the final C_Finalize.
                                    confirmed_crash_returncode = crash_returncode(
                                        iter_returncode, confirmed_crash_returncode
                                    )
                                    to_accum_detail = _merge_special_entries_into_detail(
                                        to_accum_detail,
                                        [
                                            death_without_test(
                                                unit,
                                                "crashed",
                                                iter_returncode,
                                                to_crash_output,
                                                _died_while_closing(state, unit),
                                            )
                                        ],
                                    )
                                elif completed:
                                    # The finished tests are left out now, so this hang
                                    # would not show again.
                                    to_accum_detail = _merge_special_entries_into_detail(
                                        to_accum_detail,
                                        [
                                            death_without_test(
                                                unit,
                                                "timeout",
                                                iter_returncode,
                                                to_crash_output,
                                                _died_while_closing(state, unit),
                                            )
                                        ],
                                    )
                                if to_crash_count.reached(max_crashes_per_file):
                                    if run_rest_alone(unit, to_deselect, to_deaths_alone):
                                        escalate = to_all_named = True
                                        break
                                    stop_at_crash_limit(
                                        to_crash_count,
                                        _ensure_timeout_recorded(to_accum_detail, unit),
                                        to_deselect,
                                        status=iter_status,
                                        returncode=iter_returncode,
                                        duration_s=duration_s + total_retry_dur,
                                        verified=all_confirmation_completion_verified,
                                    )
                                    exit_code = 1
                                    index += 1
                                    break

                                # -- check exit conditions --
                                if not culprit and not completed:
                                    escalate = True
                                    break
                                if not to_deselect:
                                    escalate = True
                                    break
                                if retry_count >= _MAX_TIMEOUT_RETRIES:
                                    escalate = to_all_named = True
                                    break

                                # -- retry file with deselect --
                                # Saved now, so it survives a runner killed in the retry.
                                remember_dead_tests(state, unit, to_accum_detail)
                                save_run_state(state_file, state)
                                deselect_path = write_deselect_file(to_deselect)
                                to_retry_temps.append(deselect_path)

                                retry_jsonl_fd, retry_jsonl_raw = tempfile.mkstemp(
                                    prefix="pkcs11-check-timeout-retry-",
                                    suffix=".jsonl",
                                    dir=_LOG_FOLDER_CTX.get(),
                                )
                                os.close(retry_jsonl_fd)
                                retry_jsonl_path = Path(retry_jsonl_raw)
                                to_retry_temps.append(retry_jsonl_path)
                                to_report_jsonl_paths.append(retry_jsonl_path)

                                retry_env = dict(run_env)
                                retry_env["PKCS11_CHECK_DESELECT_FILE"] = str(deselect_path)
                                retry_cmd = _retry_pytest_cmd(unit, pytest_args, retry_jsonl_path)
                                console.print(
                                    f"[yellow]Adaptive isolation:[/yellow] "
                                    f"retrying {escape(unit)} with "
                                    f"{len(to_deselect)} tests deselected "
                                    f"(timeout retry {retry_count + 1}/"
                                    f"{_MAX_TIMEOUT_RETRIES})"
                                )
                                retry_start = time.monotonic()
                                try:
                                    retry_rc, retry_out, retry_err = _run_outer_tee(
                                        retry_cmd,
                                        env=retry_env,
                                        timeout=_unit_timeout_seconds(
                                            timeout,
                                            unit_granularity,
                                            num_tests=file_test_counts.get(_unit_file_key(unit), 0),
                                        ),
                                        state=state,
                                        state_file=state_file,
                                        target=unit,
                                        role="retry",
                                        timeout_evidence=lambda: _stream_has_timeout_expired(
                                            retry_jsonl_path
                                        ),
                                        **outer_tee_kwargs,
                                    )
                                    retry_status = _status_of_process(state, unit, retry_rc)
                                    ensure_failed_collection_report(
                                        retry_jsonl_path,
                                        target=unit,
                                        status=retry_status,
                                        returncode=retry_rc,
                                        stdout=retry_out,
                                        stderr=retry_err,
                                    )
                                except subprocess.TimeoutExpired as exc:
                                    retry_status = "timeout"
                                    retry_rc = _TIMEOUT_RETURN_CODE
                                    retry_out, retry_err = _timeout_output(exc)
                                retry_dur = time.monotonic() - retry_start
                                total_retry_dur += retry_dur
                                iter_status = retry_status
                                iter_returncode = retry_rc

                                if retry_status not in {"timeout", "crashed"}:
                                    # Retry completed (pass or fail) - merge
                                    (
                                        final_detail,
                                        _retry_culprit,
                                        _retry_completed,
                                        retry_exitstatus,
                                    ) = _analyze_report_jsonl(retry_jsonl_path)
                                    final_detail, retry_completion_verified = _cache_attempt_report(
                                        state_file=state_file,
                                        run_state=state,
                                        unit=unit,
                                        jsonl_path=retry_jsonl_path,
                                        jsonl_paths=to_report_jsonl_paths,
                                        detail=final_detail,
                                        status=retry_status,
                                        returncode=retry_rc,
                                        session_exitstatus=retry_exitstatus,
                                        stdout=retry_out,
                                        stderr=retry_err,
                                    )
                                    if final_detail is not None:
                                        to_accum_detail = _merge_attempt_details(
                                            to_accum_detail, final_detail, unit=unit
                                        )

                                    # The file timed out at least once. When a
                                    # specific test was confirmed as the culprit
                                    # its timeout is already counted above; when
                                    # it could not be attributed (no culprit, or
                                    # the culprit passed in isolation) and the
                                    # rest then pass, preserve an unattributed
                                    # file-level timeout so the green retry does
                                    # not hide a real hang (review finding R3).
                                    to_accum_detail = _ensure_timeout_recorded(
                                        to_accum_detail, unit
                                    )

                                    final_result = FileRunResult(
                                        target=unit,
                                        status=retry_status,
                                        returncode=retry_rc,
                                        duration_s=retry_dur,
                                    )
                                    final_status = _effective_unit_status(
                                        [final_result],
                                        to_accum_detail.get("counts")
                                        if to_accum_detail is not None
                                        else None,
                                    )
                                    final_returncode = retry_rc
                                    if final_status == "timeout":
                                        final_returncode = _TIMEOUT_RETURN_CODE
                                    elif final_status == "crashed":
                                        final_returncode = (
                                            confirmed_crash_returncode
                                            if confirmed_crash_returncode is not None
                                            else retry_rc
                                        )

                                    final_died = how_it_died(final_status, final_returncode)
                                    keep = (
                                        final_status != "passed"
                                        or not retry_completion_verified
                                        or (
                                            to_accum_detail is not None
                                            and any(
                                                to_accum_detail["counts"].get(k, 0) > 0
                                                for k in (
                                                    "failed",
                                                    "xfailed",
                                                    "xpassed",
                                                    "error",
                                                )
                                            )
                                        )
                                    )
                                    result = FileRunResult(
                                        target=unit,
                                        status=final_status,
                                        returncode=final_returncode,
                                        duration_s=(duration_s + total_retry_dur),
                                        stdout=(retry_out if keep else ""),
                                        stderr=(retry_err if keep else ""),
                                        completion_verified=(
                                            retry_completion_verified
                                            and all_confirmation_completion_verified
                                        ),
                                    )
                                    _record_result(state, result)
                                    save_run_state(state_file, state)
                                    if to_accum_detail is not None:
                                        per_unit_details[unit] = to_accum_detail
                                    if not (
                                        retry_completion_verified
                                        and all_confirmation_completion_verified
                                    ):
                                        console.print(
                                            f"[red]INCOMPLETE[/red] "
                                            f"{escape(unit)}: retry report log "
                                            "has no valid SessionFinish matching the exit code"
                                        )
                                        exit_code = 1
                                    elif final_status not in {"passed", "empty"}:
                                        console.print(
                                            f"[red]RETRY {final_died.upper()}[/red] "
                                            f"{escape(unit)} "
                                            f"({total_retry_dur:.1f}s, "
                                            f"{len(to_deselect)} deselected; "
                                            "result of the whole file)"
                                        )
                                    else:
                                        console.print(
                                            f"[green]RETRY OK[/green] {escape(unit)} "
                                            f"({total_retry_dur:.1f}s, "
                                            f"{len(to_deselect)} deselected)"
                                        )
                                    if final_status in {"failed", "crashed", "timeout"}:
                                        exit_code = 1
                                    index += 1
                                    break  # exit retry loop

                                # Retry also timed out or crashed - loop
                                retry_count += 1
                                retry_died = how_it_died(retry_status, retry_rc)
                                to_crash_count.add(killed=retry_died == "killed")
                                to_crash_output = (
                                    retry_err.strip()
                                    or retry_out.strip()
                                    or f"exit code {retry_rc}"
                                )
                                console.print(
                                    f"[red]RETRY {retry_died.upper()}[/red] {escape(unit)} "
                                    f"(attempt {retry_count}/{_MAX_TIMEOUT_RETRIES})"
                                )
                                to_iter_jsonl = retry_jsonl_path
                                # Continue the while loop

                            remember_dead_tests(state, unit, to_accum_detail)
                        finally:
                            all_iter_jsonls = to_report_jsonl_paths
                            _write_unit_report_record_cache_from_jsonl_paths(
                                state_file,
                                unit,
                                _supplemented_cache_paths(state_file, unit, all_iter_jsonls),
                            )
                            save_run_state(state_file, state)
                            for tmp in dict.fromkeys(to_retry_temps + all_iter_jsonls):
                                tmp.unlink(missing_ok=True)
                                _unlink_cleanup_sidecar(tmp)

                        if not escalate:
                            # Retry loop succeeded
                            limit_rest_of_file()
                            continue

                        # Fall back: escalate remaining tests
                        if to_accum_detail is not None:
                            per_unit_details[unit] = to_accum_detail

                        escalated_units = _escalate_current_file(
                            unit=unit,
                            units=units,
                            index=here(),
                            state=state,
                            pytest_args=pytest_args,
                            env=env,
                            console=console,
                            disabled_nodeids=unit_disabled_nodeids,
                            exclude_nodeids=to_deselect,
                            baseline_fingerprint=baseline_fingerprint,
                            shard_identity=_shard_identity,
                        )
                        if escalated_units:
                            _record_result(
                                state,
                                FileRunResult(
                                    target=unit,
                                    status="escalated",
                                    # The code of a timeout would count the file itself too.
                                    returncode=1 if to_all_named else _TIMEOUT_RETURN_CODE,
                                    duration_s=duration_s,
                                    completion_verified=all_confirmation_completion_verified,
                                ),
                            )
                            save_run_state(state_file, state)
                            pending_units.extend(escalated_units)
                            exit_code = 1
                            console.print(f"[red]TIMEOUT[/red] {escape(unit)} ({duration_s:.1f}s)")
                            index += 1
                            continue

                    if granularity in {"mixed", "test"} and "::" in unit:
                        limit_rest_of_file()
                    if granularity == "file":
                        tests_of(unit, collect=True)

                    console.print(f"[red]TIMEOUT[/red] {escape(unit)} ({duration_s:.1f}s)")
                    exit_code = 1
                    if stop_on_failure:
                        console.print(
                            f"[yellow]Stopped[/yellow] at {escape(unit)}. Resume with "
                            f"[bold]--resume --state-file {state_file}[/bold]."
                        )
                        unstarted_from = index + 1
                        return _final_state_exit_code(state, exit_code, per_unit_details)
                    index += 1
                    continue

                duration_s = time.monotonic() - start

                # Extract per-test detail before building the result so we
                # can decide whether to keep stdout/stderr.
                # Keep the JSONL path for the crash handler (iterative deselect
                # needs to re-read it for culprit identification).
                crash_jsonl_path: Path | None = unit_jsonl_path
                detail: dict[str, Any] | None = None
                completion_verified = True
                if unit_jsonl_path is not None:
                    (
                        detail,
                        _culprit,
                        _completed,
                        _session_exitstatus,
                    ) = _analyze_report_jsonl(unit_jsonl_path)
                    detail, completion_verified = _cache_attempt_report(
                        state_file=state_file,
                        run_state=state,
                        unit=unit,
                        jsonl_path=unit_jsonl_path,
                        jsonl_paths=(
                            ([prior_cache_snapshot] if prior_cache_snapshot is not None else [])
                            + [unit_jsonl_path]
                        ),
                        detail=detail,
                        status=status,
                        returncode=returncode,
                        session_exitstatus=_session_exitstatus,
                        stdout=captured_stdout,
                        stderr=captured_stderr,
                    )
                    if status not in ("crashed", "timeout"):
                        unit_jsonl_path.unlink(missing_ok=True)
                        _unlink_cleanup_sidecar(unit_jsonl_path)
                        crash_jsonl_path = None
                    elif granularity != "mixed":
                        # No deselect loop will consume the crash JSONL:
                        # drop its cleanup sidecar now (retention guard
                        # keeps irregular evidence on disk).
                        _unlink_cleanup_sidecar(unit_jsonl_path)
                    unit_jsonl_path = None

                # Keep output for non-passing units AND for units that
                # contain xfailed/xpassed/error tests (useful for debugging
                # even when the overall unit status is "passed").
                has_notable_tests = detail is not None and any(
                    detail["counts"].get(k, 0) > 0
                    for k in ("failed", "xfailed", "xpassed", "error")
                )
                keep_output = (
                    status not in ("passed",) or has_notable_tests or not completion_verified
                )
                closing = _died_while_closing(state, unit)
                if (
                    status == "crashed"
                    and completion_verified
                    and not closing
                    and granularity == "mixed"
                    and unit_granularity == "file"
                    and not stop_profile_user
                    and not stop_on_failure
                ):
                    retrying = unit
                result = FileRunResult(
                    target=unit,
                    status=status,
                    returncode=returncode,
                    duration_s=duration_s,
                    stdout=captured_stdout if keep_output else "",
                    stderr=captured_stderr if keep_output else "",
                    completion_verified=completion_verified,
                    # Saved before the retry, so it also survives a killed runner.
                    cut_off=retrying is not None,
                )
                if status in {"crashed", "timeout"} and retrying is None:
                    output = captured_stderr.strip() or captured_stdout.strip()
                    name_dead_test(
                        state,
                        unit,
                        crash_jsonl_path,
                        status,
                        returncode,
                        output,
                        closing=closing,
                    )
                _record_result(state, result)
                save_run_state(state_file, state)
                if detail is not None:
                    per_unit_details[unit] = detail
                if granularity == "file" and ended_early(result):
                    tests_of(unit, collect=True)

                if not completion_verified:
                    console.print(
                        f"[red]INCOMPLETE[/red] {escape(unit)}: report log has no valid "
                        "SessionFinish matching the subprocess exit code"
                    )
                    exit_code = 1
                    if stop_on_failure:
                        console.print(
                            f"[yellow]Stopped[/yellow] at {escape(unit)}. Resume with "
                            f"[bold]--resume --state-file {state_file}[/bold]."
                        )
                        unstarted_from = index + 1
                        return _final_state_exit_code(state, exit_code, per_unit_details)
                    index += 1
                    continue

                if status in {"passed", "empty"}:
                    console.print(
                        f"[green]{status.upper()}[/green] {escape(unit)} ({duration_s:.1f}s)"
                    )
                    index += 1
                    continue

                died = how_it_died(status, returncode)
                if status == "crashed":
                    # A kill from outside says nothing about how this file runs next time.
                    _promote_crashing_unit(
                        policy_file if died == "crashed" and not closing else None,
                        pytest_args,
                        env,
                        unit,
                        unit_granularity,
                        "crashed",
                        console,
                    )
                    if (
                        granularity == "mixed"
                        and unit_granularity == "file"
                        and not closing
                        and not stop_profile_user
                        and not stop_on_failure
                    ):
                        # Iterative deselect: re-run the file repeatedly,
                        # each time deselecting completed tests + confirmed
                        # crash culprits, until the file passes or exit
                        # conditions are met.
                        deselect_set: set[str] = set(unit_disabled_nodeids)
                        crash_count = crashes_of_other_units()
                        deaths_alone = crashes_of_other_units()
                        unit_returncode = returncode
                        past_limit = False
                        accumulated_detail: dict[str, Any] | None = None
                        total_retry_dur = 0.0
                        iter_jsonl_path: Path | None = crash_jsonl_path
                        retry_temp_files: list[Path] = []
                        report_jsonl_paths: list[Path] = (
                            [prior_cache_snapshot] if prior_cache_snapshot is not None else []
                        ) + ([crash_jsonl_path] if crash_jsonl_path is not None else [])
                        iter_status = status
                        iter_returncode = returncode
                        iter_crash_output = (
                            captured_stderr.strip()
                            or captured_stdout.strip()
                            or f"exit code {returncode}"
                        )
                        escalate = False
                        all_confirmation_completion_verified = True

                        try:
                            while True:
                                # Stream JSONL once for completed + culprit + detail.
                                if iter_jsonl_path is not None:
                                    (
                                        iter_detail,
                                        culprit,
                                        completed,
                                        _session_exitstatus,
                                    ) = _analyze_report_jsonl(iter_jsonl_path)
                                    iter_detail, _ = _cache_attempt_report(
                                        state_file=state_file,
                                        run_state=state,
                                        unit=unit,
                                        jsonl_path=iter_jsonl_path,
                                        jsonl_paths=report_jsonl_paths,
                                        detail=iter_detail,
                                        status=iter_status,
                                        returncode=iter_returncode,
                                        session_exitstatus=_session_exitstatus,
                                    )
                                else:
                                    culprit, completed = None, []
                                    iter_detail = None

                                deselect_set.update(completed)
                                if _file_limit_ran_out(
                                    iter_status, iter_jsonl_path
                                ) and several_left(unit, deselect_set):
                                    culprit = None  # split the file instead

                                # Merge partial results
                                if iter_detail is not None:
                                    accumulated_detail = _merge_attempt_details(
                                        accumulated_detail, iter_detail, unit=unit
                                    )

                                if culprit:
                                    # Confirm crash by running culprit alone
                                    console.print(
                                        f"[yellow]Confirming crash culprit:[/yellow] "
                                        f"{escape(culprit)}"
                                    )
                                    remember_dead_tests(
                                        state,
                                        unit,
                                        accumulated_detail,
                                        unconfirmed=(
                                            culprit,
                                            iter_status,
                                            iter_returncode,
                                            iter_crash_output,
                                        ),
                                    )
                                    save_run_state(state_file, state)
                                    confirmation_target = _absolute_nodeid(
                                        _unit_file_key(unit), culprit
                                    )
                                    confirm_jsonl_fd, confirm_jsonl_raw = tempfile.mkstemp(
                                        prefix="pkcs11-check-confirmation-",
                                        suffix=".jsonl",
                                        dir=_LOG_FOLDER_CTX.get(),
                                    )
                                    os.close(confirm_jsonl_fd)
                                    confirm_jsonl_path = Path(confirm_jsonl_raw)
                                    report_jsonl_paths.append(confirm_jsonl_path)
                                    try:
                                        confirm_rc, confirm_out, confirm_err = _run_outer_tee(
                                            [
                                                sys.executable,
                                                "-m",
                                                "pytest",
                                                *pytest_target_args([confirmation_target]),
                                                *pytest_args,
                                                "--report-log",
                                                str(confirm_jsonl_path),
                                            ],
                                            env=confirmation_env,
                                            timeout=_unit_timeout_seconds(timeout, "test"),
                                            state=state,
                                            state_file=state_file,
                                            target=unit,
                                            role="confirmation",
                                            alone=confirmation_target,
                                            timeout_evidence=lambda: _stream_has_timeout_expired(
                                                confirm_jsonl_path
                                            ),
                                            **outer_tee_kwargs,
                                        )
                                        confirm_status = _status_of_process(state, unit, confirm_rc)
                                        ensure_failed_collection_report(
                                            confirm_jsonl_path,
                                            target=culprit,
                                            status=confirm_status,
                                            returncode=confirm_rc,
                                            stdout=confirm_out,
                                            stderr=confirm_err,
                                        )
                                        (
                                            _confirm_detail,
                                            _confirm_culprit,
                                            _confirm_completed,
                                            confirm_exitstatus,
                                        ) = _analyze_report_jsonl(confirm_jsonl_path)
                                        _confirm_detail, confirm_completion_verified = (
                                            _cache_attempt_report(
                                                state_file=state_file,
                                                run_state=state,
                                                unit=unit,
                                                jsonl_path=confirm_jsonl_path,
                                                jsonl_paths=report_jsonl_paths,
                                                detail=_confirm_detail,
                                                status=confirm_status,
                                                returncode=confirm_rc,
                                                session_exitstatus=confirm_exitstatus,
                                                stdout=confirm_out,
                                                stderr=confirm_err,
                                                evidence_nodeid=culprit,
                                            )
                                        )
                                    except subprocess.TimeoutExpired as exc:
                                        confirm_rc = _TIMEOUT_RETURN_CODE
                                        confirm_out, confirm_err = _timeout_output(exc)
                                        confirm_status = "timeout"
                                        confirm_completion_verified = True
                                        ensure_failed_collection_report(
                                            confirm_jsonl_path,
                                            target=culprit,
                                            status=confirm_status,
                                            returncode=confirm_rc,
                                            stdout=confirm_out,
                                            stderr=confirm_err,
                                        )
                                        (
                                            _confirm_detail,
                                            _confirm_culprit,
                                            _confirm_completed,
                                            confirm_exitstatus,
                                        ) = _analyze_report_jsonl(confirm_jsonl_path)
                                        _confirm_detail, confirm_completion_verified = (
                                            _cache_attempt_report(
                                                state_file=state_file,
                                                run_state=state,
                                                unit=unit,
                                                jsonl_path=confirm_jsonl_path,
                                                jsonl_paths=report_jsonl_paths,
                                                detail=_confirm_detail,
                                                status=confirm_status,
                                                returncode=confirm_rc,
                                                session_exitstatus=confirm_exitstatus,
                                                stdout=confirm_out,
                                                stderr=confirm_err,
                                                evidence_nodeid=culprit,
                                            )
                                        )
                                    all_confirmation_completion_verified = (
                                        all_confirmation_completion_verified
                                        and confirm_completion_verified
                                    )
                                    entries = culprit_entries(
                                        culprit,
                                        iter_status,
                                        iter_crash_output,
                                        alone=confirm_status,
                                        closing=_died_while_closing(state, unit),
                                        detail=_confirm_detail,
                                        verified=confirm_completion_verified,
                                        died_with=iter_returncode,
                                        returncode=confirm_rc,
                                        stdout=confirm_out,
                                        stderr=confirm_err,
                                    )
                                    accumulated_detail = _merge_special_entries_into_detail(
                                        accumulated_detail, entries
                                    )
                                    if not confirm_completion_verified:
                                        accumulated_detail["incomplete"] = True
                                        accumulated_detail["harness_error"] = True
                                    in_file = how_it_died(iter_status, iter_returncode)
                                    alone = how_it_died(confirm_status, confirm_rc)
                                    if confirm_status == "crashed":
                                        unit_returncode = crash_returncode(
                                            unit_returncode, confirm_rc
                                        )
                                    deselect_set.add(culprit)
                                    crash_count.add(
                                        killed=in_file == "killed"
                                        and alone not in {"crashed", "timeout"}
                                    )
                                    if confirm_status in {"crashed", "timeout"}:
                                        deaths_alone.add(killed=alone == "killed")
                                    if crash_count.reached(max_crashes_per_file):
                                        if run_rest_alone(unit, deselect_set, deaths_alone):
                                            escalate = past_limit = True
                                            break
                                        stop_at_crash_limit(
                                            crash_count,
                                            accumulated_detail,
                                            deselect_set,
                                            returncode=unit_returncode,
                                            duration_s=duration_s + total_retry_dur,
                                            verified=all_confirmation_completion_verified,
                                        )
                                        exit_code = 1
                                        index += 1
                                        break

                                # - check exit conditions --
                                # No ARG_MAX limit - deselect via file, not args
                                if not culprit and not completed:
                                    # No info from JSONL - cannot deselect
                                    escalate = True
                                    break
                                if not deselect_set:
                                    # Nothing to deselect - escalate
                                    escalate = True
                                    break
                                if not culprit:
                                    # No test was running, as in the final
                                    # C_Finalize. The retry leaves out every
                                    # finished test and can pass, so record
                                    # the crash or hang for the file itself.
                                    accumulated_detail = _merge_special_entries_into_detail(
                                        accumulated_detail,
                                        [
                                            death_without_test(
                                                unit,
                                                iter_status,
                                                iter_returncode,
                                                iter_crash_output,
                                                _died_while_closing(state, unit),
                                            )
                                        ],
                                    )

                                # - retry with deselect via file --
                                # Write deselected nodeids to a temp file
                                # instead of --deselect args (avoids ARG_MAX).
                                # Saved now, so it survives a runner killed in the retry.
                                remember_dead_tests(state, unit, accumulated_detail)
                                save_run_state(state_file, state)
                                deselect_path = write_deselect_file(deselect_set)
                                retry_temp_files.append(deselect_path)

                                retry_jsonl_fd, retry_jsonl_raw = tempfile.mkstemp(
                                    prefix="pkcs11-check-retry-",
                                    suffix=".jsonl",
                                    dir=_LOG_FOLDER_CTX.get(),
                                )
                                os.close(retry_jsonl_fd)
                                retry_jsonl_path = Path(retry_jsonl_raw)
                                retry_temp_files.append(retry_jsonl_path)
                                report_jsonl_paths.append(retry_jsonl_path)

                                retry_env = dict(run_env)
                                retry_env["PKCS11_CHECK_DESELECT_FILE"] = str(deselect_path)
                                retry_cmd = _retry_pytest_cmd(unit, pytest_args, retry_jsonl_path)
                                console.print(
                                    f"[yellow]Adaptive isolation:[/yellow] "
                                    f"retrying {escape(unit)} with "
                                    f"{len(deselect_set)} tests deselected"
                                )
                                retry_start = time.monotonic()
                                try:
                                    retry_rc, retry_out, retry_err = _run_outer_tee(
                                        retry_cmd,
                                        env=retry_env,
                                        timeout=_unit_timeout_seconds(
                                            timeout,
                                            unit_granularity,
                                            num_tests=file_test_counts.get(_unit_file_key(unit), 0),
                                        ),
                                        state=state,
                                        state_file=state_file,
                                        target=unit,
                                        role="retry",
                                        timeout_evidence=lambda: _stream_has_timeout_expired(
                                            retry_jsonl_path
                                        ),
                                        **outer_tee_kwargs,
                                    )
                                    retry_status = _status_of_process(state, unit, retry_rc)
                                    ensure_failed_collection_report(
                                        retry_jsonl_path,
                                        target=unit,
                                        status=retry_status,
                                        returncode=retry_rc,
                                        stdout=retry_out,
                                        stderr=retry_err,
                                    )
                                except subprocess.TimeoutExpired as exc:
                                    retry_status = "timeout"
                                    retry_rc = _TIMEOUT_RETURN_CODE
                                    retry_out, retry_err = _timeout_output(exc)
                                retry_dur = time.monotonic() - retry_start
                                total_retry_dur += retry_dur
                                iter_status = retry_status
                                iter_returncode = retry_rc

                                if retry_status not in ("crashed", "timeout"):
                                    # Retry succeeded - merge final results
                                    (
                                        final_detail,
                                        _retry_culprit,
                                        _retry_completed,
                                        retry_exitstatus,
                                    ) = _analyze_report_jsonl(retry_jsonl_path)
                                    final_detail, retry_completion_verified = _cache_attempt_report(
                                        state_file=state_file,
                                        run_state=state,
                                        unit=unit,
                                        jsonl_path=retry_jsonl_path,
                                        jsonl_paths=report_jsonl_paths,
                                        detail=final_detail,
                                        status=retry_status,
                                        returncode=retry_rc,
                                        session_exitstatus=retry_exitstatus,
                                        stdout=retry_out,
                                        stderr=retry_err,
                                    )
                                    if final_detail is not None:
                                        accumulated_detail = _merge_attempt_details(
                                            accumulated_detail, final_detail, unit=unit
                                        )

                                    final_result = FileRunResult(
                                        target=unit,
                                        status=retry_status,
                                        returncode=retry_rc,
                                        duration_s=retry_dur,
                                    )
                                    final_status = _effective_unit_status(
                                        [final_result],
                                        accumulated_detail.get("counts")
                                        if accumulated_detail is not None
                                        else None,
                                    )
                                    final_returncode = retry_rc
                                    if final_status == "timeout":
                                        final_returncode = _TIMEOUT_RETURN_CODE
                                    elif final_status == "crashed":
                                        final_returncode = unit_returncode

                                    final_died = how_it_died(final_status, final_returncode)
                                    keep = (
                                        final_status != "passed"
                                        or not retry_completion_verified
                                        or (
                                            accumulated_detail is not None
                                            and any(
                                                accumulated_detail["counts"].get(k, 0) > 0
                                                for k in (
                                                    "failed",
                                                    "xfailed",
                                                    "xpassed",
                                                    "error",
                                                    "crashed",
                                                    "timeout",
                                                )
                                            )
                                        )
                                    )
                                    result = FileRunResult(
                                        target=unit,
                                        status=final_status,
                                        returncode=final_returncode,
                                        duration_s=(duration_s + total_retry_dur),
                                        stdout=(retry_out if keep else ""),
                                        stderr=(retry_err if keep else ""),
                                        completion_verified=(
                                            retry_completion_verified
                                            and all_confirmation_completion_verified
                                        ),
                                    )
                                    _record_result(state, result)
                                    save_run_state(state_file, state)
                                    if accumulated_detail is not None:
                                        per_unit_details[unit] = accumulated_detail
                                    if not (
                                        retry_completion_verified
                                        and all_confirmation_completion_verified
                                    ):
                                        console.print(
                                            f"[red]INCOMPLETE[/red] "
                                            f"{escape(unit)}: retry report log "
                                            "has no valid SessionFinish matching the exit code"
                                        )
                                        exit_code = 1
                                    elif final_status in {"passed", "empty"}:
                                        console.print(
                                            f"[green]RETRY OK[/green] {escape(unit)} "
                                            f"({total_retry_dur:.1f}s, "
                                            f"{len(deselect_set)} deselected)"
                                        )
                                    else:
                                        console.print(
                                            f"[red]RETRY {final_died.upper()}[/red] "
                                            f"{escape(unit)} "
                                            f"({total_retry_dur:.1f}s, "
                                            f"{len(deselect_set)} deselected; "
                                            "result of the whole file)"
                                        )
                                    if final_status in {"failed", "crashed", "timeout"}:
                                        exit_code = 1
                                    index += 1
                                    break  # exit deselect loop, continue

                                # Retry also crashed - loop with new JSONL
                                if retry_status == "crashed":
                                    unit_returncode = crash_returncode(unit_returncode, retry_rc)
                                killed = how_it_died(retry_status, retry_rc) == "killed"
                                console.print(
                                    f"[red]RETRY {'KILLED' if killed else 'CRASHED'}[/red] "
                                    f"{escape(unit)} "
                                    f"(iteration {crash_count.own + crash_count.killed + 1})"
                                )
                                iter_jsonl_path = retry_jsonl_path
                                iter_crash_output = (
                                    retry_err.strip()
                                    or retry_out.strip()
                                    or f"exit code {retry_rc}"
                                )
                                # Continue the while loop

                            remember_dead_tests(state, unit, accumulated_detail)
                        finally:
                            all_iter_jsonls = report_jsonl_paths
                            _write_unit_report_record_cache_from_jsonl_paths(
                                state_file,
                                unit,
                                _supplemented_cache_paths(state_file, unit, all_iter_jsonls),
                            )
                            save_run_state(state_file, state)
                            for tmp in dict.fromkeys(retry_temp_files + all_iter_jsonls):
                                tmp.unlink(missing_ok=True)
                                _unlink_cleanup_sidecar(tmp)

                        if not escalate:
                            # Deselect loop broke via successful retry
                            limit_rest_of_file()
                            continue

                        # Escalate: fall through to per-test isolation
                        if accumulated_detail is not None:
                            per_unit_details[unit] = accumulated_detail

                        escalated_units = _escalate_current_file(
                            unit=unit,
                            units=units,
                            index=here(),
                            state=state,
                            pytest_args=pytest_args,
                            env=env,
                            console=console,
                            disabled_nodeids=unit_disabled_nodeids,
                            exclude_nodeids=deselect_set,
                            baseline_fingerprint=baseline_fingerprint,
                            shard_identity=_shard_identity,
                        )
                        if escalated_units:
                            _record_result(
                                state,
                                FileRunResult(
                                    target=unit,
                                    status="escalated",
                                    # Past the limit every crash is named already.
                                    returncode=1 if past_limit else unit_returncode,
                                    duration_s=duration_s,
                                ),
                            )
                            save_run_state(state_file, state)
                            pending_units.extend(escalated_units)
                            exit_code = 1
                            console.print(
                                f"[red]{died.upper()}[/red] {escape(unit)} ({duration_s:.1f}s)"
                                f"{kill_note(returncode)}"
                            )
                            index += 1
                            continue

                if (
                    granularity in {"mixed", "test"}
                    and "::" in unit
                    and not stop_on_failure
                    and status in {"crashed", "timeout"}
                ):
                    limit_rest_of_file()
                exit_code = 1
                console.print(
                    f"[red]{died.upper()}[/red] {escape(unit)} ({duration_s:.1f}s)"
                    f"{kill_note(returncode)}"
                )
                if stop_on_failure:
                    console.print(
                        f"[yellow]Stopped[/yellow] at {escape(unit)}. Resume with "
                        f"[bold]--resume --state-file {state_file}[/bold]."
                    )
                    unstarted_from = index + 1
                    return _final_state_exit_code(state, exit_code, per_unit_details)
                index += 1
            finally:
                if initial_deselect_path is not None:
                    initial_deselect_path.unlink(missing_ok=True)
                if unit_jsonl_path is not None:
                    unit_jsonl_path.unlink(missing_ok=True)
                    _unlink_cleanup_sidecar(unit_jsonl_path)
                if prior_cache_snapshot is not None:
                    prior_cache_snapshot.unlink(missing_ok=True)
        unstarted_from = index
        settle_retry()
        return None

    pool: WorkerPool | None = None
    stopped: int | None = None
    try:
        if workers:
            pool = WorkerPool(workers, console, kill_tree=_kill_process_tree)
            pool.run(
                lambda lane: drive_units(
                    _worker_environment(env, lane.worker),
                    list(lane.worker.pytest_args),
                    lane.console,
                    {**outer_tee_kwargs, "lane": lane},
                    lane,
                )
            )
        elif (stopped := drive_units(env, pytest_args, console, outer_tee_kwargs)) is not None:
            return stopped
    except WorkerStoppedError:
        exit_code = max(exit_code, 1)
    except ProfileBudgetExpiredError:
        # Only exact profile delegation sets the deadline. None of the
        # remaining targets acquires a made-up skip or provider outcome.
        profile_unstarted = sum(unit in pending_units for unit in units[unstarted_from:])
        exit_code = max(exit_code, 1)
        console.print(
            f"[yellow]Profile budget exhausted:[/yellow] "
            f"{profile_unstarted} native units were not started; retaining partial artifacts."
        )
    finally:
        if pool is not None:
            _order_by_unit(state)
            save_run_state(state_file, state)
        left = without_result()
        if profile_unstarted:
            left = replace(left, units=0)  # the report counts these as unstarted
        waiting = units_remaining_for_resume(units, state)
        gaps = _units_without_result(
            left.units,
            [None if (tests := tests_of(unit)) is None else len(tests) for unit in waiting],
            stopped=stopped is not None,
        ) + _tests_without_result(left, hint=how_to_run_them)
        if (folder := _LOG_FOLDER_CTX.get()) is not None:
            names = [worker.id for worker in workers] or [""]
            print_losses(
                console, [(name, read_events(_device_gone_file(folder, name))) for name in names]
            )
        if not _compare_files(state_file, state, console):
            exit_code = max(exit_code, 1)
        try:
            merged_details, reports_incomplete = _write_final_reports(
                per_unit_details=per_unit_details,
                report_config=report_config,
                state=state,
                state_file=state_file,
                collected_items=collected_items,
                resume=resume,
                executed_units=executed_units,
                provenance=provenance,
                parent_provenance_record=parent_provenance_record,
                console=console,
                on_summary_saved=on_summary_saved,
                profile_unstarted_units=profile_unstarted,
                profile_limit_reason=profile_limit_reason,
                workers=pool.report() if pool is not None else None,
                without_result=left,
                gaps=gaps,
            )
        except Exception:
            _print_lines(console, _incomplete_lines({}, gaps))
            raise

    return _final_state_exit_code(state, exit_code, merged_details, reports_incomplete)


@wraps(_run_isolated_pytest_units_impl)
def run_isolated_pytest_units(*args: Any, **kwargs: Any) -> int:
    """CI4 wrapper: publish the shard binding to ``_run_outer_tee``.

    The implementation keeps its fixed signature (many test doubles
    patch callees, never this entry); the wrapper sets/resets the
    ContextVar so per-child allowlist scopes resolve at spawn time.
    ``wraps`` keeps the impl signature introspectable on this entry.
    """
    token = _SHARD_BINDING_CTX.set(kwargs.get("shard_binding"))
    try:
        with tempfile.TemporaryDirectory(
            prefix="pkcs11-check-logs-", ignore_cleanup_errors=True
        ) as folder:
            logs = _LOG_FOLDER_CTX.set(folder)
            servers = ForkServers(_IN_EACH_TEST_PROCESS)
            forks = _FORK_SERVERS_CTX.set(servers)
            try:
                return _run_isolated_pytest_units_impl(*args, **kwargs)
            finally:
                _FORK_SERVERS_CTX.reset(forks)
                servers.close()
                _LOG_FOLDER_CTX.reset(logs)
    finally:
        _SHARD_BINDING_CTX.reset(token)


def state_results_by_status(path: Path) -> dict[str, int]:
    """Return a small status histogram for a saved state file."""
    state = load_run_state(path, look_only=True)
    if state is None:
        return {}

    summary = _state_summary(state)
    summary.pop("total", None)
    return summary
