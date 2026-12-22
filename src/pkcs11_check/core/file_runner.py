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
import stat
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cache, wraps
from pathlib import Path
from types import MappingProxyType
from typing import IO, TYPE_CHECKING, Any, Literal, Protocol

from rich.console import Console

from pkcs11_check.classification import Classification, serialize
from pkcs11_check.core._counters_durability import (
    COUNTERS_ATTEMPT_ENV,
    COUNTERS_DIR_ENV,
    COUNTERS_FLUSH_K_ENV,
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
    is_sealed,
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
    crash_classification as crash_classification,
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
from pkcs11_check.core._jsonl_extract import (
    _emit_external_provision_banner as _emit_external_provision_banner,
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
    append_junit_incomplete_case as append_junit_incomplete_case,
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
from pkcs11_check.core._run_units import _report_counter_lines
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
from pkcs11_check.core.call_counters import ISOLATION_ENV, RUN_ID_ENV
from pkcs11_check.core.characterization.profile_auth import (
    native_profile_user,
    profile_user_setup_unverified,
)
from pkcs11_check.core.cleanup_evidence import (
    CLEANUP_EVIDENCE_ENV,
    KIND_INDEPENDENT_SESSION_DATA_DESTROY,
    KIND_INDEPENDENT_USER_LOGOUT,
    KIND_MODULE_FINALIZE,
    KIND_SESSION_CLOSE,
    CleanupEvidenceState,
    cleanup_sidecar_for,
    read_cleanup_evidence,
)
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.collection_errors import (
    collection_failure_sidecar_path,
    ensure_failed_collection_report,
)
from pkcs11_check.core.local_workers import (
    Assignment,
    Handback,
    PreparedTarget,
    ScheduleResult,
    UnitOutcome,
    WorkerStop,
    WorkUnit,
    schedule_units,
)
from pkcs11_check.core.nodeids import literal_pytest_target, normalize_nodeid
from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.core.profile_budget import ProfileBudgetExpiredError, seconds_remaining
from pkcs11_check.core.recovery import (
    Liveness,
    RecoveryConfig,
    RecoveryController,
    RecoveryOutcome,
    probe_provider_liveness,
    probe_provider_liveness_detailed,
    run_recover_cmd,
)
from pkcs11_check.core.report_log import QualityReportEvidence, iter_report_log_records
from pkcs11_check.core.test_selection import extract_required_mechanisms, write_deselect_file

if TYPE_CHECKING:
    from pkcs11_check.core.independent_vector_evidence import VectorBatchReport
    from pkcs11_check.core.independent_vector_scope import IndependentVectorBatch
    from pkcs11_check.core.shard_execution import ShardBinding

_MAX_TIMEOUT_RETRIES = 3
# Marker matched against captured output to tell "the module tore the process
# down" apart from "Python died normally".  Mirrors the probe layer's
# abrupt-exit discriminator (testcases/_probes/runner.py): a C exit() from
# inside a PKCS#11 call pre-empts CPython entirely, so there is nothing to
# print, while every Python-level death leaves a traceback.
_PYTHON_TRACEBACK_MARKER = "Traceback (most recent call last)"
# Operator interruption is neither a provider finding nor a harness defect.
# Exit codes 3/4 are pytest's reserved internal-error/usage-error codes and stay
# harness evidence (pinned by test_progressive_timeout_confirmation_*): a module
# choosing exactly those codes to kill the run is outside the threat model.
# It keeps the historical harness-evidence path below.
_OPERATOR_EXIT_CODES = frozenset({2})
_RESERVED_PYTEST_EXIT_CODES = frozenset({3, 4})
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

    * a non-negative exit code that is not operator interruption (signals take
      the crash path before this is consulted; a C ``exit(0)`` from inside a
      PKCS#11 call skips SessionFinish exactly like ``exit(n)`` does);
    * no SessionFinish record (orderly pytest always writes one, including
      genuine no-tests-collected exit 5 and every all-pass exit 0);
    * no Python traceback in captured output (every Python-level death,
      including pytest internal errors, leaves one);
    * at least one test-phase record (the provider only loads inside test
      setup, so pre-first-record deaths cannot be attributed to it).
    """

    return (
        returncode >= 0
        and returncode not in _OPERATOR_EXIT_CODES
        and returncode not in _RESERVED_PYTEST_EXIT_CODES
        and session_exitstatus is None
        and _PYTHON_TRACEBACK_MARKER not in stderr
        and _PYTHON_TRACEBACK_MARKER not in stdout
        and _stream_has_test_reports(jsonl_path)
    )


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
    )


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
                f"[red]Skipping conflicting rerun[/red] {unit}: an unverified live "
                f"counter producer is still running there (never assumed quiescent; "
                f"resolve it and resume again)"
            )
        else:
            console.print(
                f"[red]Skipping conflicting rerun[/red] {unit}: counter evidence there "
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
    global _ACTIVE_COUNTERS_DIR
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
    collect_counters: bool = True,
) -> tuple[dict[str, Any] | None, bool]:
    """Persist one attempt's report evidence, including unverified completion."""
    # Counter durability (rc2 Task 3): collect this attempt's sidecar
    # evidence into the child JSONL first (counters-only: verdicts, detail,
    # and retention untouched), and cache archived recovery sessions
    # alongside. Both are inert when disengaged / absent.
    if collect_counters:
        _collect_counters_for_attempt(
            unit, jsonl_path, status, returncode, timed_out=(status == "timeout")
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
        marker_nodeid = evidence_nodeid or unit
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
            abrupt = {
                "$report_type": "TestReport",
                "nodeid": marker_nodeid,
                "when": "call",
                "outcome": "failed",
                "longrepr": (
                    f"{diagnostic}\n"
                    f"[abrupt-exit] file-level pytest process terminated itself "
                    f"with exit code {returncode} without a SessionFinish record"
                ),
                "user_properties": [
                    [
                        "pkcs11_classification",
                        serialize(
                            [
                                Classification(
                                    reason="crash",
                                    outcome="fail",
                                    severity="HIGH",
                                    kind=None,
                                    label=marker_nodeid,
                                    summary=(
                                        f"{marker_nodeid}: process terminated itself "
                                        f"(exit {returncode})"
                                    ),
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
                            ]
                        ),
                    ]
                ],
            }
            with jsonl_path.open("a", encoding="utf-8") as report_fh:
                report_fh.write(json.dumps(abrupt) + "\n")
            detail = _merge_special_entries_into_detail(
                detail,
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
        return max(test_timeout + 60, 120)
    fallback = max(test_timeout * 30, 900)
    if num_tests > 0:
        # 5s per test + 60s startup overhead, floor 300s.
        count_budget = max(num_tests * 5 + 60, 300)
        return min(max(fallback, count_budget), _UNIT_TIMEOUT_CAP_SECONDS)
    return min(fallback, _UNIT_TIMEOUT_CAP_SECONDS)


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


_CAPTURE_MAX_BYTES = 1024 * 1024
_CAPTURE_HEAD_BYTES = 512 * 1024


class _BoundedCapture:
    """Retain at most ``max_bytes`` of a child stream: head + tail (F-021).

    The pump keeps draining (a capped reader must never block the child), but
    retention is the first ``head_bytes`` plus the last ``max_bytes -
    head_bytes``. Past the cap, ``getvalue`` splices in a marker with explicit
    omitted/total counts. The diagnostic tail -- the evidence that explains a
    timeout -- always survives.
    """

    def __init__(
        self,
        label: str,
        *,
        max_bytes: int = _CAPTURE_MAX_BYTES,
        head_bytes: int = _CAPTURE_HEAD_BYTES,
    ) -> None:
        self._label = label
        self._max_bytes = max_bytes
        self._head_bytes = min(head_bytes, max_bytes)
        self._head = bytearray()
        self._tail: deque[bytes] = deque()
        self._tail_bytes = 0
        self._total = 0

    def write(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._total += len(chunk)
        if len(self._head) < self._head_bytes:
            room = self._head_bytes - len(self._head)
            self._head += chunk[:room]
            chunk = chunk[room:]
            if not chunk:
                return
        self._tail.append(chunk)
        self._tail_bytes += len(chunk)
        tail_cap = self._max_bytes - self._head_bytes
        while self._tail_bytes > tail_cap:
            self._tail_bytes -= len(self._tail.popleft())

    def getvalue(self) -> bytes:
        if self._total <= self._max_bytes:
            return bytes(self._head) + b"".join(self._tail)
        tail = b"".join(self._tail)
        shown = len(self._head) + len(tail)
        marker = (
            f"\n... [pkcs11-check: {self._label} truncated, "
            f"{self._total - shown} bytes omitted "
            f"(showing {shown} of {self._total} bytes)] ...\n"
        ).encode("ascii")
        return bytes(self._head) + marker + tail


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
                timeout=30,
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


def _retry_pytest_cmd(unit: str, pytest_args: list[str], jsonl_path: Path) -> list[str]:
    """Build a crash/timeout retry child command (single constructor).

    Both retry sites share this shape so the literal unit transport
    cannot drift between them again (tier-1 R2 F1).
    """
    return [
        sys.executable,
        "-m",
        "pytest",
        literal_pytest_target(unit),
        *pytest_args,
        "--report-log",
        str(jsonl_path),
    ]


@dataclass(slots=True)
class _OwnedChildClock:
    spawn_return_ns: int | None = None
    reap_observed_ns: int | None = None

    def observe_reap(self, returncode: int | None) -> None:
        if returncode is not None and self.reap_observed_ns is None:
            self.reap_observed_ns = time.monotonic_ns()


def _run_subprocess_tee(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: int,
    quiet_unit_display: bool = False,
    cwd: Path | None = None,
    display: bool = True,
    local_stop: WorkerStop | None = None,
    local_clock: _OwnedChildClock | None = None,
) -> tuple[int, str, str, dict[str, object]]:
    """Run a subprocess with tee-style output: live display AND capture.

    Returns (returncode, captured_stdout, captured_stderr, observation).
    If the process is killed by a signal, returncode is negative.
    With ``quiet_unit_display`` (U6), internal chatter lines are withheld
    from live display; capture stays byte-complete either way.
    """
    if (remaining := seconds_remaining()) is not None and remaining <= 0:
        raise ProfileBudgetExpiredError
    if local_stop is not None and local_stop.requested:
        raise _StoppedBeforeSpawnError
    popen_cwd: dict[str, Any] = {} if cwd is None else {"cwd": cwd}
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        # F-022: own process group on POSIX so abnormal exits can contain the
        # whole tree (Windows walks the tree via taskkill instead).
        start_new_session=sys.platform != "win32",
        **popen_cwd,
    )
    if local_clock is not None:
        local_clock.spawn_return_ns = time.monotonic_ns()
    stdout_buf = _BoundedCapture("stdout")
    stderr_buf = _BoundedCapture("stderr")

    # Drain each pipe in its own thread rather than selecting over the pipe fds:
    # selectors.select() on an OS pipe is POSIX-only (Windows select() accepts
    # only sockets -> WSAENOTSOCK, issue #3). Threads read+tee identically on both
    # platforms and drain concurrently with the child, so output larger than the
    # pipe buffer cannot deadlock the child.
    console_lock = threading.Lock()

    def _pump(stream: IO[bytes], buf: _BoundedCapture, is_stdout: bool) -> None:
        display_filter = _QuietDisplayFilter() if display and quiet_unit_display else None
        try:
            while True:
                chunk = stream.read1(8192) if hasattr(stream, "read1") else stream.read(8192)
                if not chunk:
                    break
                buf.write(chunk)
                if not display:
                    continue
                target = sys.stdout.buffer if is_stdout else sys.stderr.buffer
                with console_lock:
                    if display_filter is None:
                        target.write(chunk)
                    else:
                        shown = display_filter.feed(chunk)
                        if shown:
                            target.write(shown)
                    target.flush()
        except (OSError, ValueError):
            # stream closed underneath us (e.g. proc.kill on the timeout path).
            pass
        finally:
            if display_filter is not None:
                tail = display_filter.finish()
                if tail:
                    try:
                        target = sys.stdout.buffer if is_stdout else sys.stderr.buffer
                        with console_lock:
                            target.write(tail)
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
    deadline = time.monotonic() + wait_timeout
    timed_out = False
    interrupted = False
    forced_stop = False
    try:
        if local_stop is None:
            proc.wait(timeout=wait_timeout)
        else:
            interrupted, forced_stop = _wait_local_process(proc, local_stop, deadline)
    except subprocess.TimeoutExpired:
        # The child is still running at the deadline -- a genuine timeout. Kill
        # the whole tree (F-022) and reap it (never leave a zombie behind, R5),
        # retaining the final return code in structured evidence.
        timed_out = True
        _kill_process_tree(proc)
        if local_stop is None:
            proc.wait()
        else:
            try:
                proc.wait(timeout=_POST_EXIT_DRAIN_GRACE_S)
            except subprocess.TimeoutExpired:
                raise _ClosureUnconfirmedError(proc.pid) from None
        if local_clock is not None:
            local_clock.observe_reap(proc.returncode)
        _join_readers_bounded(threads, grace=max(0.0, deadline + 0.5 - time.monotonic()))
    except KeyboardInterrupt:
        # The child is detached (own session), so our SIGINT did not reach it:
        # contain the tree before propagating, or it orphans.
        _kill_process_tree(proc)
        proc.wait()
        if local_clock is not None:
            local_clock.observe_reap(proc.returncode)
        _join_readers_bounded(threads, grace=_POST_EXIT_DRAIN_GRACE_S)
        raise
    else:
        if local_clock is not None:
            local_clock.observe_reap(proc.returncode)
        # The child exited on its own -- cleanly OR via a crash signal (negative
        # returncode). Drain the readers, but only for a short grace: the child is
        # gone, so any un-read data is at most the OS pipe buffer. A surviving
        # grandchild that inherited the pipe must NOT hold the runner for the
        # full residual timeout (issue #3 Windows hang); abandon a stuck reader after
        # the grace and report the child's real returncode.
        _join_readers_bounded(threads, grace=_POST_EXIT_DRAIN_GRACE_S)
        # F-012: the child exited on its own -- timed_out means WE killed it
        # (the branch above). A self-exit 124 is upgraded to a timeout by the
        # caller only with positive watchdog evidence, never here.
        timed_out = False
        if proc.returncode not in {0, 1, 5} and not forced_stop:
            # F-022: abnormal exits (crash, abrupt self-exit) contain the group
            # so stragglers cannot hold sessions or token state across units.
            # Clean exits are left alone. Best-effort: the child is reaped.
            _kill_process_tree(proc)

    proc.wait()
    returncode = proc.returncode
    if local_clock is not None:
        local_clock.observe_reap(returncode)
    stdout = stdout_buf.getvalue().decode("utf-8", errors="replace")
    stderr = stderr_buf.getvalue().decode("utf-8", errors="replace")
    observation = build_process_observation(
        target="",
        role="unit",
        attempt=0,
        returncode=returncode,
        timed_out=timed_out,
        stderr=stderr,
    )
    if local_stop is not None:
        observation["pid"] = proc.pid
    if interrupted:
        observation["cancelled_by_parent"] = True
        observation["forced_stop"] = forced_stop
    return (
        _TIMEOUT_RETURN_CODE if timed_out else (returncode if returncode is not None else 1),
        stdout,
        stderr,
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


def _observation_claims_timeout(observation: Mapping[str, object]) -> bool:
    """Whether a process observation already carries a timeout verdict."""
    termination = observation.get("termination")
    return isinstance(termination, Mapping) and termination.get("kind") == "timeout"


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


def _apply_shard_allowlist_env(env: dict[str, str], binding: Any, target: str) -> None:
    """Point ``env`` at the allowlist scope file for one planned child.

    Scope resolution: exact unit-target key, else the target's file
    part. An unresolved target gets an empty scope file, which the
    collection hook fails closed on (plans never launch such units).
    A binding without an attempt directory (seam-only doubles) leaves
    the environment untouched.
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
        scope_path = scope_path.with_suffix(SUFFIX)
        write_scope(scope_path, parent, scope)
    else:
        scope_path.write_text("".join(f"{nodeid}\n" for nodeid in scope), encoding="utf-8")
    env[ALLOWED_NODEIDS_ENV] = str(scope_path)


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
) -> tuple[int, str, str]:
    """Run one outer process, append its evidence, and preserve timeout flow.

    ``timeout_evidence`` reports whether the child's stream carries the
    watchdog's TimeoutExpired record. A self-exit 124 becomes a timeout only
    then (F-012); without evidence it stays an abrupt exit. Consulted lazily,
    only for children that exited 124 without a timeout verdict already.

    Counter durability (rc2 Task 3) rides here: every unit/confirmation/
    retry launch carries its counters identity (the single spawn choke
    point), so children self-register under the attempt this launch will
    observe. Inert when disengaged.
    """
    env = _prepare_outer_env(cmd, env=env, state=state, target=target, role=role)
    # Passed only when set (default False == absent): keeps the legacy call
    # shape for the many fixed-signature test doubles of the tee.
    tee_kwargs: dict[str, Any] = {"quiet_unit_display": True} if quiet_unit_display else {}
    try:
        tee_result = _run_subprocess_tee(cmd, env=env, timeout=timeout, **tee_kwargs)
    except subprocess.TimeoutExpired:
        _append_process_observation(
            state,
            build_process_observation(target, role, 0, _TIMEOUT_RETURN_CODE, timed_out=True),
            target=target,
            role=role,
        )
        save_run_state(state_file, state)
        raise

    return _commit_outer_tee(
        tee_result,
        cmd=cmd,
        timeout=timeout,
        state=state,
        state_file=state_file,
        target=target,
        role=role,
        timeout_evidence=timeout_evidence,
    )


def _prepare_outer_env(
    cmd: list[str], *, env: dict[str, str], state: FileRunState, target: str, role: str
) -> dict[str, str]:
    # Per-launch copy (tier-2 R11 Important): counters/allowlist/
    # cleanup injections below must never leak into the caller's
    # shared environment -- a leaked allowlist path poisons the
    # fingerprint _escalation rebuilds after confirmation, making
    # the attempt unresumable, and can reach later discovery.
    from pkcs11_check.core.target_runtime import child_target_environment

    env = child_target_environment(env)
    env.update(_counters_child_env(state, env, target, role))
    # CI4: planned-shard per-child allowlist scope (see ContextVar below).
    _shard_binding_ctx = _SHARD_BINDING_CTX.get()
    if _shard_binding_ctx is not None:
        _apply_shard_allowlist_env(env, _shard_binding_ctx, target)
    # FW2: per-attempt cleanup-evidence sidecar next to the report log.
    if "--report-log" in cmd:
        _rl_index = cmd.index("--report-log") + 1
        if _rl_index < len(cmd):
            env[CLEANUP_EVIDENCE_ENV] = str(cleanup_sidecar_for(Path(cmd[_rl_index])))
    else:
        env.pop(CLEANUP_EVIDENCE_ENV, None)
    return env


def _commit_outer_tee(
    tee_result: tuple[int, str, str, dict[str, object]],
    *,
    cmd: list[str],
    timeout: int,
    state: FileRunState,
    state_file: Path,
    target: str,
    role: str,
    timeout_evidence: Callable[[], bool] | None = None,
) -> tuple[int, str, str]:
    returncode = tee_result[0]
    captured_stdout = tee_result[1]
    captured_stderr = tee_result[2]
    if len(tee_result) > 3 and isinstance(tee_result[3], dict):
        # A provided verdict (mock oracle or real tee observation) is trusted.
        observation = tee_result[3]
    else:
        # Synthesized from the code alone: a bare 124 is NOT a timeout here --
        # the evidence upgrade below decides that (F-012).
        observation = build_process_observation(target, role, 0, returncode)
    if returncode == _TIMEOUT_RETURN_CODE and not _observation_claims_timeout(observation):
        # F-012 upgrade: the child exited 124 on its own with no timeout
        # verdict yet. Only positive watchdog evidence (the TimeoutExpired
        # record in its stream) promotes this to a timeout; a provider that
        # merely exits 124 keeps its abrupt-exit evidence.
        has_evidence = timeout_evidence is not None and timeout_evidence()
        if has_evidence:
            observation = build_process_observation(target, role, 0, returncode, timed_out=True)
    _append_process_observation(
        state,
        observation,
        target=target,
        role=role,
    )
    save_run_state(state_file, state)
    if _observation_claims_timeout(observation):
        raise subprocess.TimeoutExpired(cmd, timeout)
    return returncode, captured_stdout, captured_stderr


class _StoppedBeforeSpawnError(Exception):
    """The owned launcher observed a stop before it called Popen."""


class _ClosureUnconfirmedError(Exception):
    """The launched process was not reaped by the bounded owned drain."""

    def __init__(self, pid: int) -> None:
        super().__init__("The owned child did not reach a confirmed reap")
        self.pid = pid


def _wait_local_process(
    proc: subprocess.Popen[bytes], stop: WorkerStop, deadline: float
) -> tuple[bool, bool]:
    """Signal this owned process group on cancellation; do not extend its deadline."""
    while True:
        if stop.requested:
            try:
                os.killpg(proc.pid, signal.SIGINT)
            except ProcessLookupError:
                pass  # The root can have exited; attempt the same bounded reap.
            except OSError:
                _kill_process_tree(proc)
                try:
                    proc.wait(timeout=_POST_EXIT_DRAIN_GRACE_S)
                except subprocess.TimeoutExpired:
                    raise _ClosureUnconfirmedError(proc.pid) from None
                return True, True
            try:
                proc.wait(timeout=max(0.0, min(0.5, deadline - time.monotonic())))
                return True, False
            except subprocess.TimeoutExpired:
                _kill_process_tree(proc)
                try:
                    proc.wait(timeout=_POST_EXIT_DRAIN_GRACE_S)
                except subprocess.TimeoutExpired:
                    raise _ClosureUnconfirmedError(proc.pid) from None
                return True, True
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            # Keep the existing distinction for a terminal process observed at
            # the deadline versus one we actually have to kill.
            proc.wait(timeout=0)
            return False, False
        try:
            proc.wait(timeout=min(0.05, remaining))
            return False, False
        except subprocess.TimeoutExpired:
            pass


@dataclass(frozen=True, slots=True)
class _LocalProcess:
    directory: Path
    report: Path
    command: tuple[str, ...] = field(repr=False)
    environment: Mapping[str, str] = field(repr=False)
    timeout: int


@dataclass(frozen=True, slots=True)
class _LocalProcessOutcome:
    state: Literal["not-started", "reaped", "unconfirmed"]
    raw_code: int | None
    observation: dict[str, object] | None
    duration_s: float
    retained: bool
    spawn_return_ns: int | None = None
    reap_observed_ns: int | None = None


def _peak_owned_child_intervals(processes: Sequence[_LocalProcessOutcome | None]) -> int | None:
    """Half-open intervals of directly owned child processes at the parent's clock."""
    edges: list[tuple[int, int]] = []
    for process in processes:
        if process is None or not process.retained:
            return None
        start, end = process.spawn_return_ns, process.reap_observed_ns
        if process.state == "not-started" and start is None and end is None:
            continue
        if process.state != "reaped" or start is None or end is None or end <= start:
            return None
        edges.extend(((start, 1), (end, -1)))
    peak = live = 0
    for _, delta in sorted(edges):
        live += delta
        peak = max(peak, live)
    return peak


def _prepare_local_process(
    command: Callable[[Path], Sequence[str]],
    *,
    env: Mapping[str, str],
    target_environment: Callable[[Mapping[str, str]], Mapping[str, str]],
    timeout: int,
    private_root: Path,
) -> _LocalProcess:
    """Allocate one POSIX private process. Only the parent prepares target authority."""
    if (
        os.name != "posix"
        or not private_root.is_absolute()
        or private_root.resolve(strict=True) != private_root
        or not private_root.is_dir()
        or private_root.stat().st_uid != os.getuid()
        or private_root.stat().st_mode & 0o077
        or type(timeout) is not int
        or timeout < 1
    ):
        raise ValueError("An owned private process directory and timeout are required")
    directory = Path(tempfile.mkdtemp(dir=private_root, prefix="unit-"))
    report = directory / "report.jsonl"
    child_env = dict(target_environment(dict(env)))
    child_env.update({name: str(directory) for name in ("TMPDIR", "TEMP", "TMP")})
    child_env[CLEANUP_EVIDENCE_ENV] = str(cleanup_sidecar_for(report))
    argv = tuple(command(report))
    if not argv or any(not isinstance(argument, str) or "\0" in argument for argument in argv):
        raise ValueError("A fixed reviewed unit command is required")
    return _LocalProcess(directory, report, argv, MappingProxyType(child_env), timeout)


def _private_text(path: Path, text: str) -> None:
    with path.open("x", encoding="utf-8") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())


def _retain_local_process(prepared: _LocalProcess, outcome: _LocalProcessOutcome) -> None:
    # The leaf directory is unique per issue; this metadata contains no
    # command, environment, target proof, or captured output.
    stage = prepared.directory / "process.staged"
    _private_text(
        stage,
        json.dumps(
            {
                "state": outcome.state,
                "raw_code": outcome.raw_code,
                "observation": outcome.observation,
                "duration_s": outcome.duration_s,
                "owned_child_interval": {
                    "spawn_return_ns": outcome.spawn_return_ns,
                    "reap_observed_ns": outcome.reap_observed_ns,
                },
            },
            sort_keys=True,
        )
        + "\n",
    )
    os.replace(stage, prepared.directory / "process.json")
    _sync_private_directory(prepared.directory)


def _sync_private_directory(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _execute_local_process(prepared: _LocalProcess, stop: WorkerStop) -> _LocalProcessOutcome:
    """Run and capture this one reaped result without touching shared case state."""
    start = time.monotonic()
    raw_code = None
    observation = None
    stdout = stderr = ""
    state: Literal["not-started", "reaped", "unconfirmed"] = "unconfirmed"
    clock = _OwnedChildClock()
    try:
        if stop.requested:
            raise _StoppedBeforeSpawnError
        _, stdout, stderr, observation = _run_subprocess_tee(
            list(prepared.command),
            env=dict(prepared.environment),
            timeout=prepared.timeout,
            cwd=prepared.directory,
            display=False,
            local_stop=stop,
            local_clock=clock,
        )
        termination = observation.get("termination")
        raw = termination.get("raw_code") if isinstance(termination, dict) else None
        if type(raw) is int:
            raw_code = raw
            state = "reaped"
    except _StoppedBeforeSpawnError:
        state = "not-started"
    except _ClosureUnconfirmedError as exc:
        # The owned Popen PID is known despite the missing terminal status.
        observation = build_process_observation("", "unit", 0, None)
        observation["pid"] = exc.pid
    except OSError:
        # No positive launch or terminal fact observed.
        pass
    result = _LocalProcessOutcome(
        state,
        raw_code,
        observation,
        time.monotonic() - start,
        True,
        clock.spawn_return_ns,
        clock.reap_observed_ns,
    )
    try:
        if stdout:
            _private_text(prepared.directory / "stdout.txt", stdout)
        if stderr:
            _private_text(prepared.directory / "stderr.txt", stderr)
        _retain_local_process(prepared, result)
    except OSError:
        result = replace(result, retained=False)
    return result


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
_OUTPUT_SIDECAR_NAMES = ("report.jsonl", "quality.json", "coverage.json", "provisioning.json")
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
    )
    reports_incomplete = False
    if report_config is not None:
        coverage_data: dict[str, Any] | None = None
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
        for result in state.results:
            if result.status not in {"crashed", "timeout"}:
                continue
            resume_detail = merged_details.setdefault(
                result.target,
                {"counts": _empty_counts(), "tests": []},
            )
            counts = resume_detail.setdefault("counts", _empty_counts())
            counts[result.status] = max(counts.get(result.status, 0), 1)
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
                    provenance_record=parent_provenance_record,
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
                        coverage_path.write_text(
                            json.dumps(coverage_data, indent=2) + "\n", encoding="utf-8"
                        )
                    provisioning_data = extract_provisioning_from_jsonl(report_config.jsonl_path)
                    if provisioning_data is not None:
                        provisioning_path = report_config.jsonl_path.parent / "provisioning.json"
                        provisioning_path.write_text(
                            json.dumps(provisioning_data, indent=2) + "\n", encoding="utf-8"
                        )
                        if provisioning_data["totals"].get("ran_via_external", 0) > 0:
                            _emit_external_provision_banner(
                                provisioning_data["totals"]["ran_via_external"]
                            )
            if report_config.output_format == "json":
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
            reports_incomplete = bool(results_payload.get("summary", {}).get("incomplete", False))
        else:
            write_isolated_report(
                report_config,
                output_state,
                per_unit_details=merged_details,
                owner_aliases=owner_aliases,
            )
            reports_incomplete = _payload_incomplete_for_details(
                output_state, merged_details, owner_aliases, console=console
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
        for result in state.results:
            if result.status not in {"crashed", "timeout"}:
                continue
            resume_detail = merged_details.setdefault(
                result.target,
                {"counts": _empty_counts(), "tests": []},
            )
            counts = resume_detail.setdefault("counts", _empty_counts())
            counts[result.status] = max(counts.get(result.status, 0), 1)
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
        reports_incomplete = _payload_incomplete_for_details(
            state, merged_details, owner_aliases, console=console
        )
    if reports_incomplete and resume_exit_code == 0 and report_config is None:
        console.print("[red]INCOMPLETE[/red] isolated pytest run: reported units are incomplete")
    if reports_incomplete:
        resume_exit_code = _final_state_exit_code(state, resume_exit_code, merged_details, True)
    if units:
        if resume_exit_code:
            console.print(
                "[red]Nothing to do[/red] - durable isolated state is not green; "
                "review the recorded failures before accepting this run."
            )
        else:
            console.print("[green]Nothing to do[/green] - all isolated units already completed.")
    return resume_exit_code


def _payload_incomplete_for_details(
    state: FileRunState,
    details: dict[str, dict[str, Any]],
    owner_aliases: _ReportOwnerAliases | None = None,
    *,
    console: Console | None = None,
) -> bool:
    """Whether units built from details would report incomplete (Task 3).

    Builds the JSON payload in memory without writing anything, so non-JSON
    report paths can apply the same exit rule as JSON ones. Selection,
    coverage, counters, provenance, and run blocks never affect the flag.
    """
    payload = _build_isolated_json_payload(
        state, per_unit_details=details, owner_aliases=owner_aliases
    )
    summary = payload.get("summary")
    if console is not None and isinstance(summary, Mapping):
        for line in _report_counter_lines(state, details, summary):
            try:
                console.print(line, markup=False)
            except (OSError, ValueError) as exc:
                # A closed output stream must not change the computed verdict.
                # Keep counter calculation outside this I/O-only handler.
                if sys.stderr is not None:
                    with contextlib.suppress(OSError, ValueError):
                        sys.stderr.write(
                            "Warning: could not display isolated report counters "
                            f"({type(exc).__name__})\n"
                        )
                break
    return bool(isinstance(summary, Mapping) and summary.get("incomplete", False))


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
    counter_attribution_unconfirmed: bool = False,
    explicit_owner_aliases: _ReportOwnerAliases | None = None,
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
    reports_incomplete = False
    if report_config is not None:
        inline_report_records_by_unit: dict[str, Sequence[Mapping[str, Any]]] = {}
        for unit, records in state.report_records_by_unit.items():
            inline_report_records_by_unit.setdefault(unit, records)
        output_state, inline_report_records_by_unit = _collection_failure_reporting_copy(
            state_file,
            state,
            inline_report_records_by_unit,
        )
        owner_aliases = explicit_owner_aliases or _build_report_owner_aliases(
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
                    provenance_record=parent_provenance_record,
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
                    if counter_attribution_unconfirmed and call_counters_data is not None:
                        # Some booked work may have run without a nameable
                        # counter producer. Do not invent a lost PID or calls.
                        call_counters_data["complete"] = False
                        for round_data in call_counters_data.get("by_round", {}).values():
                            round_data["complete"] = False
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
                    coverage_path.write_text(
                        json.dumps(coverage_data, indent=2) + "\n", encoding="utf-8"
                    )
                provisioning_data = extract_provisioning_from_jsonl(report_config.jsonl_path)
                if provisioning_data is not None:
                    provisioning_path = report_config.jsonl_path.parent / "provisioning.json"
                    provisioning_path.write_text(
                        json.dumps(provisioning_data, indent=2) + "\n", encoding="utf-8"
                    )
                    if provisioning_data["totals"].get("ran_via_external", 0) > 0:
                        _emit_external_provision_banner(
                            provisioning_data["totals"]["ran_via_external"]
                        )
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
            if report_config.output_format == "json":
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
            reports_incomplete = bool(results_payload.get("summary", {}).get("incomplete", False))
        else:
            write_isolated_report(
                report_config,
                output_state,
                per_unit_details=merged_details,
                owner_aliases=owner_aliases,
            )
            reports_incomplete = _payload_incomplete_for_details(
                output_state, merged_details, owner_aliases, console=console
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
        owner_aliases = explicit_owner_aliases or _build_report_owner_aliases(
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
        reports_incomplete = _payload_incomplete_for_details(
            state, merged_details, owner_aliases, console=console
        )
    return merged_details, reports_incomplete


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


@dataclass(frozen=True, slots=True)
class IndependentRunAccounting:
    """Fresh stock parent authority, never inferred from provider environments."""

    run_id: str
    counters_dir: Path | None = None
    shared_provenance: Mapping[str, Any] | None = field(default=None, repr=False)


_INDEPENDENT_COUNTER_ENV = frozenset(
    {
        COUNTERS_DIR_ENV,
        COUNTERS_FLUSH_K_ENV,
        COUNTERS_UNIT_ENV,
        COUNTERS_ATTEMPT_ENV,
        COUNTERS_ROLE_ENV,
        RUN_ID_ENV,
        ISOLATION_ENV,
        "PKCS11_CHECK_FRAMEWORK_VERSION",
        _UNIT_CHILD_ENV,
    }
)


def _independent_accounting_provenance(
    authority: IndependentRunAccounting,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Only stock common fields. Never project a worker's environment/metadata."""
    from pkcs11_check.provenance import framework_version

    parent = _parent_provenance_record()
    framework = parent["framework"]
    if re.fullmatch(r"[A-Za-z0-9._+~:-]{1,128}", framework["version"]) is None:
        framework = framework_version(env={}, repo_root=None)
        parent = {"$report_type": "ProvenanceReport", "framework": framework}
    supplied = authority.shared_provenance or {}
    result: dict[str, Any] = {"framework": framework}
    text = r"[A-Za-z0-9._+~:-]{1,128}"

    def project(block: object, fields: Mapping[str, str]) -> dict[str, Any]:
        if not isinstance(block, Mapping):
            return {}
        return {
            key: value
            for key, pattern in fields.items()
            if isinstance((value := block.get(key)), str) and re.fullmatch(pattern, value)
        }

    platform = supplied.get("platform")
    if isinstance(platform, Mapping):
        host = project(platform, {"system": text, "machine": text, "byteorder": "little|big"})
        for key in ("pointer_bits", "ck_ulong_bits"):
            if type(bits := platform.get(key)) is int and bits in (32, 64):
                host[key] = bits
        for key, fields in (
            ("os", ("id", "version_id")),
            ("python", ("implementation", "version")),
            ("libc", ("name", "version", "source")),
        ):
            leaf = project(platform.get(key), dict.fromkeys(fields, text))
            if leaf:
                host[key] = leaf
        if host:
            result["platform"] = host
    module = supplied.get("module")
    client = module.get("file") if isinstance(module, Mapping) else None
    if isinstance(client, Mapping):
        observed = project(client, {"basename": text, "sha256": r"[0-9a-f]{64}"})
        count = client.get("size_bytes")
        if len(observed) == 2 and type(count) is int and 0 <= count < (1 << 63):
            result["module"] = {"file": {**observed, "size_bytes": count}}
    packages = supplied.get("test_data")
    if isinstance(packages, list) and len(packages) <= 64:
        pins = {
            "repo": r"[A-Za-z0-9._-]{1,64}/[A-Za-z0-9._-]{1,64}",
            "commit": r"(?:[0-9a-f]{40}|[0-9a-f]{64})",
            "archive_sha256": r"[0-9a-f]{64}",
            "include_sha256": r"(?:[0-9a-f]{64})?",
        }
        records = []
        for package in packages:
            row = project(package, {"name": text, **pins})
            if (
                len(row) != 5
                or not isinstance(package, Mapping)
                or type(present := package.get("present")) is not bool
            ):
                continue
            row["present"] = present
            fetched = project(
                package.get("fetched"),
                {
                    **pins,
                    "fetched_at": r"[0-9:T.Z+-]{1,48}",
                },
            )
            if set(fetched) >= {"repo", "commit", "archive_sha256", "fetched_at"}:
                row["fetched"] = fetched
            records.append(row)
        if records:
            result["test_data"] = records
    return parent, result


def _reserve_independent_accounting(accounting: IndependentRunAccounting) -> None:
    if (
        not isinstance(accounting.run_id, str)
        or re.fullmatch(r"[0-9]{8}T[0-9]{12}Z-p[1-9][0-9]{0,15}-[0-9a-f]{8}", accounting.run_id)
        is None
    ):
        raise ValueError("A fresh stock invocation ID is required for independent accounting")
    root = accounting.counters_dir
    if root is None:
        return
    try:
        if (
            os.name != "posix"
            or not root.is_absolute()
            or root.resolve(strict=True) != root
            or not root.is_dir()
            or root.stat().st_uid != os.getuid()
            or root.stat().st_mode & 0o077
            or is_sealed(root)
            or any(root.iterdir())
        ):
            raise ValueError
        _private_text(root / ".independent-invocation", accounting.run_id + "\n")
        _sync_private_directory(root)
    except (OSError, RuntimeError, ValueError):
        raise ValueError("A private unused stock counters root is required") from None


@dataclass(frozen=True, slots=True)
class _IndependentCounterOwner:
    root: Path
    run_id: str
    unit: str

    def child_env(self) -> dict[str, str]:
        return {
            COUNTERS_DIR_ENV: str(self.root),
            COUNTERS_UNIT_ENV: self.unit,
            COUNTERS_ATTEMPT_ENV: "0",
            COUNTERS_ROLE_ENV: "unit",
        }

    def worker_uuid(self, pid: int | None) -> str | None:
        from pkcs11_check.core._durability_io import read_registry_file
        from pkcs11_check.core.counters_schema import REGISTRY_DIRNAME, is_worker_uuid

        if pid is None:
            return None
        owned = set()
        for path in (self.root / REGISTRY_DIRNAME).glob("*.json"):
            row = read_registry_file(path)
            if (
                row is not None
                and row.get("run_id") == self.run_id
                and row.get("unit") == self.unit
                and type(row.get("pid")) is int
                and row["pid"] == pid
                and type(row.get("attempt")) is int
                and row["attempt"] == 0
                and row.get("role") == "unit"
                and row.get("isolation") == "file"
                and is_worker_uuid(row.get("worker_uuid"))
            ):
                owned.add(row["worker_uuid"])
        return next(iter(owned)) if len(owned) == 1 else None


def _counter_proxy(
    source: Path,
    destination: Path,
    *,
    owner: _IndependentCounterOwner,
    pid: int | None,
    worker: str | None,
) -> bool:
    """Reframe one checked snapshot; keep only directly owned child counter records."""
    from pkcs11_check.core.counters_schema import (
        LOST_REPORT_TYPE,
        PARTIAL_REPORT_TYPE,
        SESSION_REPORT_TYPE,
        TEST_ENTRY_PROPERTY,
        is_session_record,
        is_test_entry,
    )

    def same_producer(value: Mapping[str, Any]) -> bool:
        return (
            worker is not None
            and value.get("worker_uuid") == worker
            and value.get("run_id") == owner.run_id
            and value.get("pid") == pid
            and value.get("isolation") == "file"
        )

    complete = False
    with destination.open("x", encoding="utf-8") as out:
        for record in iter_report_log_records(source):
            kind = record.get("$report_type")
            if kind == SESSION_REPORT_TYPE:
                if (
                    not is_session_record(record)
                    or not same_producer(record)
                    or record.get("role", "unit") != "unit"
                ):
                    continue
                complete = True
            elif kind in (LOST_REPORT_TYPE, PARTIAL_REPORT_TYPE, "ProvenanceReport"):
                # The parent stock collector adds only the owned recovered
                # counter sidecars after this pass; provenance is parent-only.
                continue
            elif kind == "TestReport" and isinstance(props := record.get("user_properties"), list):
                record["user_properties"] = [
                    value
                    for value in props
                    if not (
                        isinstance(value, list)
                        and value
                        and value[0] == TEST_ENTRY_PROPERTY
                        and (
                            len(value) != 2
                            or not is_test_entry(value[1])
                            or not same_producer(value[1])
                        )
                    )
                ]
            out.write(json.dumps(record) + "\n")
        out.flush()
        os.fsync(out.fileno())
    return complete


def _owned_counter_recovery(
    row: dict[str, Any],
    owner: _IndependentCounterOwner,
    pid: int | None,
    worker: str | None,
) -> bool:
    from pkcs11_check.core.counters_schema import is_lost_record, is_sidecar_partial

    return (
        worker is not None
        and pid is not None
        and (is_sidecar_partial(row) or is_lost_record(row))
        and row.get("worker_uuid") == worker
        and row.get("pid") == pid
        and row.get("run_id") == owner.run_id
        and row.get("unit") == owner.unit
        and type(row.get("attempt")) is int
        and row["attempt"] == 0
        and row.get("role", "unit") == "unit"
        and row.get("isolation") == "file"
    )


def _independent_counter_loss(
    owner: _IndependentCounterOwner, process: _LocalProcessOutcome
) -> dict[str, Any] | None:
    from pkcs11_check.core._counters_durability import _lost_record, end_state_for_attempt

    pid = (process.observation or {}).get("pid")
    if type(pid) is not int or pid <= 0:
        return None
    raw = process.raw_code
    timed_out = _observation_claims_timeout(process.observation or {})
    return _lost_record(
        end_state=(
            "unresolved"
            if process.state != "reaped"
            else end_state_for_attempt(
                status="failed" if raw is None else _status_from_returncode(raw),
                returncode=raw,
                timed_out=timed_out,
            )
        ),
        worker_uuid=None,
        pid=pid,
        run_id=owner.run_id,
        unit=owner.unit,
        attempt=0,
        isolation="file",
    )


@dataclass(frozen=True, slots=True)
class IndependentFileUnit:
    source: Path
    display_ids: tuple[str, ...]  # Exact normalized pytest display IDs from the parent.
    portable_ids: tuple[str, ...]  # Exact parent-admitted IDs; not derived from output.
    compatible: tuple[str, ...] = ()
    estimated_cost: float = 1.0
    exclusive: bool = False
    required_cleanup_once: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class IndependentFileWorker[Binding]:
    target: PreparedTarget
    binding: Binding = field(repr=False)
    environment: Mapping[str, str] = field(repr=False)
    pytest_args: tuple[str, ...] = field(repr=False)


class _AttestationTicket(Protocol):
    def environment(self) -> dict[str, str]: ...


@dataclass(frozen=True, slots=True)
class IndependentUnitDisposition:
    assignment: Assignment
    portable_ids: tuple[str, ...]
    status: Literal["verified", "unconfirmed", "not-started"]
    raw_code: int | None
    target_observation_sha256: str | None
    reason: str | None


def independent_pytest_args(root: Path, pinned_ini: Path) -> tuple[str, ...]:
    """Fixed stock plugins and exactly the empty invocation-owned config."""
    if (
        not pinned_ini.is_absolute()
        or pinned_ini.resolve(strict=True) != pinned_ini
        or not pinned_ini.is_file()
        or pinned_ini.stat().st_size != len(b"[pytest]\n")
        or pinned_ini.read_bytes() != b"[pytest]\n"
    ):
        raise ValueError("An exact clean independent pytest configuration is required")
    return (
        f"-c{pinned_ini}",
        f"--rootdir={root}",
        f"--confcutdir={root}",
        "-pno:cacheprovider",
        "-ppkcs11_check.plugin",
        "-ppytest_timeout",
        "-ppytest_reportlog.plugin",
    )


def _independent_collect_root(
    root: Path, args: tuple[str, ...], *, pinned_ini: Path | None = None
) -> tuple[str, ...]:
    """Pin the exact admitted root; private cwd is not pytest's collection root."""
    if not root.is_absolute() or root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("An exact canonical collection root is required")
    pinned = f"--rootdir={root}"
    fixed = () if pinned_ini is None else independent_pytest_args(root, pinned_ini)
    normalized: list[str] = []
    remaining = iter(args)
    for argument in remaining:
        if argument == "-p" and next(remaining, None) == "no:cacheprovider":
            argument = "-pno:cacheprovider"
        if (
            argument
            in {"--", "--rootdir", "--report-log", "--override-ini", "--override_ini", "-p"}
            or argument.startswith(("--report-log=", "--override-ini=", "--override_ini="))
            or (
                argument.startswith("-p")
                and argument != "-pno:cacheprovider"
                and argument not in fixed
            )
            or argument.startswith("-o")
            or (
                argument.startswith(("-c", "--inifilename", "--confcutdir"))
                and argument not in fixed
            )
            or (argument.startswith("--rootdir=") and argument != pinned)
        ):
            raise ValueError("Unexpected root, reporting or pytest extension override")
        normalized.append(argument)
    if normalized.count(pinned) > 1:
        raise ValueError("More than one collection root")
    if fixed and any(normalized.count(token) != 1 for token in fixed):
        raise ValueError("Independent pytest configuration or plugins are not pinned")
    if pinned not in normalized:
        normalized.append(pinned)
    return tuple(normalized)


def _independent_roster(
    units: tuple[IndependentFileUnit, ...],
    root: Path,
    *,
    portable_root: Path | None = None,
) -> tuple[tuple[WorkUnit, ...], list[CollectedPytestItem]]:
    portable_root = root if portable_root is None else portable_root
    if any(
        not candidate.is_absolute()
        or candidate.resolve(strict=True) != candidate
        or not candidate.is_dir()
        for candidate in (root, portable_root)
    ):
        raise ValueError("Exact canonical collection and portable roots are required")
    paths: set[Path] = set()
    seen_display: set[str] = set()
    seen_portable: set[str] = set()
    representatives: list[CollectedPytestItem] = []
    scheduled: list[WorkUnit] = []
    for unit in units:
        filename = unit.source
        if (
            not filename.is_absolute()
            or filename.resolve(strict=True) != filename
            or not filename.is_file()
            or not filename.is_relative_to(root)
            or not filename.is_relative_to(portable_root)
            or filename in paths
            or not unit.display_ids
            or len(unit.display_ids) != len(unit.portable_ids)
        ):
            raise ValueError("Expected distinct admitted whole files with corresponding case IDs")
        if unit.required_cleanup_once and (
            len(unit.display_ids) != 1
            or unit.required_cleanup_once
            not in (
                (KIND_INDEPENDENT_USER_LOGOUT,),
                (KIND_INDEPENDENT_USER_LOGOUT, KIND_INDEPENDENT_SESSION_DATA_DESTROY),
            )
        ):
            raise ValueError("Expected reviewed one-case disposable USER cleanup")
        heads: set[str] = set()
        for display, portable in zip(unit.display_ids, unit.portable_ids, strict=True):
            head, sep, tail = display.partition("::")
            portable_head, portable_sep, portable_tail = portable.partition("::")
            if (
                head != filename.relative_to(root).as_posix()
                or not sep
                or not tail
                or not portable_sep
                or portable_tail != tail
                or portable_head != filename.relative_to(portable_root).as_posix()
                or normalize_nodeid(display) != display
                or normalize_nodeid(portable) != portable
                or any(c in display or c in portable for c in ("\r", "\n", "\0"))
                or display in seen_display
                or portable in seen_portable
            ):
                raise ValueError("Expected exact admitted portable/display case attribution")
            seen_display.add(display)
            seen_portable.add(portable)
            if head not in heads:
                # A nested ProcessReport can reference the display head rather
                # than the dispatched absolute file; preserve its owner alias.
                representatives.append(CollectedPytestItem(display, str(filename), []))
                heads.add(head)
        paths.add(filename)
        scheduled.append(
            WorkUnit(str(filename), unit.compatible, unit.estimated_cost, unit.exclusive)
        )
    return tuple(scheduled), representatives


def _independent_batch_aliases(
    batches: tuple[IndependentVectorBatch, ...], aliases: Mapping[str, tuple[int, str]]
) -> _ReportOwnerAliases:
    """Keep physical display/case aliases distinct from the stable batch accounting keys."""
    physical = {batch.key: normalize_nodeid(batch.source.as_posix()) for batch in batches}
    files = {path: path for path in physical.values()}
    case_owners = {alias: batches[i].key for alias, (i, _) in aliases.items()}
    for batch in batches:
        files[batch.display_ids[0].partition("::")[0]] = physical[batch.key]
    return _ReportOwnerAliases(
        file_identities_by_alias=files,
        file_identities_by_candidate=physical,
        candidates_by_alias={**{key: key for key in physical}, **case_owners},
        candidates_by_canonical_nodeid=case_owners,
        file_owners={},
        report_targets={path: path for path in physical.values()},
    )


def _check_independent_report(report: Path, *, display_ids: tuple[str, ...], raw_code: int) -> None:
    from pkcs11_check.core.report_log import SessionCompletionTracker, is_stock_warning_record
    from pkcs11_check.core.shard_plan import _strict_parse_json

    session = SessionCompletionTracker()
    phases: dict[str, tuple[str, ...]] = {}
    allowed = frozenset(display_ids)
    setup_ok: dict[str, bool] = {}
    ordinary_failure = False
    started = closed = False
    with report.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = _strict_parse_json(line, "private unit report")
            if not isinstance(row, dict):
                raise ValueError("Invalid private unit report")
            kind = row.get("$report_type")
            if (
                not isinstance(kind, str)
                or not kind
                or closed
                or (not started and kind != "SessionStart")
            ):
                raise ValueError("Unexpected record outside child session bookends")
            session.observe(row)
            started = True
            if kind == "SessionFinish":
                closed = True
            if kind == "CollectReport":
                if (
                    phases
                    or row.get("when", "collect") != "collect"
                    or row.get("outcome") == "failed"
                ):
                    raise ValueError("Child collection did not complete before case execution")
                continue
            if kind == "WarningMessage" and is_stock_warning_record(row):
                continue
            if kind != "TestReport":
                if (
                    kind == "WarningMessage"
                    or "when" in row
                    or kind in ("HarnessError", "TimeoutExpired")
                    or (kind == "TeardownFinalize" and row.get("outcome") != "ok")
                ):
                    raise ValueError("Auxiliary record contradicts ordinary case completion")
                continue
            if row.get("lifecycle") is not None:
                raise ValueError("Lifecycle evidence cannot be an ordinary child case phase")
            node = row.get("nodeid")
            phase = row.get("when")
            if not isinstance(node, str) or normalize_nodeid(node) not in allowed:
                raise ValueError("Unexpected child case scope")
            node = normalize_nodeid(node)
            previous = phases.get(node, ())
            ordinary_failure |= row.get("outcome") == "failed"
            if (
                (phase == "setup" and not previous)
                or (phase == "call" and previous == ("setup",) and setup_ok[node])
                or (
                    phase == "teardown"
                    and (
                        previous == ("setup", "call")
                        or (previous == ("setup",) and not setup_ok[node])
                    )
                )
            ):
                phases[node] = (*previous, phase)
                if phase == "setup":
                    setup_ok[node] = row.get("outcome") == "passed"
            else:
                raise ValueError("Unexpected, duplicate or unaccounted child case phase")
    if (
        session.single_exitstatus != raw_code
        or ordinary_failure != (raw_code == 1)
        or phases.keys() != allowed
        or any(observed[-1] != "teardown" for observed in phases.values())
    ):
        raise ValueError("The exact authorized child roster did not complete")


def run_independent_file_units[Binding, Ticket: _AttestationTicket](
    units: tuple[IndependentFileUnit | IndependentVectorBatch, ...],
    workers: tuple[IndependentFileWorker[Binding], ...],
    *,
    collection_root: Path,
    private_root: Path,
    state_file: Path,
    report_config: IsolatedReportConfig,
    requested: int,
    host_limit: int | None,
    timeout: int,
    prepare_attestation: Callable[[Path, Binding], Ticket],
    verify_attestation: Callable[[Ticket], str],
    bind_environment: Callable[[Mapping[str, str], Binding], Mapping[str, str]],
    console: Console,
    stop: WorkerStop | None = None,
    retain_disposition: Callable[[IndependentUnitDisposition], None] | None = None,
    accounting: IndependentRunAccounting | None = None,
    portable_root: Path | None = None,
    pinned_ini: Path | None = None,
    vector_binding: ShardBinding | None = None,
    retain_vector_report: Callable[[VectorBatchReport], None] | None = None,
) -> tuple[int, ScheduleResult]:
    """Independent file-isolated executor; no resume, replay or cross-shard dispatch.

    Caller owns admission, process policy and output reservation. Supply the actual
    stock collection root, reviewed effective pytest arguments, fixed closed
    worker environments, and target-proof callbacks. A distinct portable root
    is allowed only when it is also an exact ancestor of every admitted file.
    In this conservative
    fixture-bearing lane no outcome qualifies without checked session close
    and module finalize. Such a proof does not establish physical independence.
    """
    from pkcs11_check.core.independent_attempt import _case_aliases
    from pkcs11_check.core.independent_vector_evidence import (
        VectorBatchReport,
        _validate_batches,
        _verified_batch_evidence,
    )
    from pkcs11_check.core.independent_vector_scope import IndependentVectorBatch
    from pkcs11_check.core.merge_input import snapshot_stream
    from pkcs11_check.core.shard_execution import (
        ALLOWED_NODEIDS_ENV,
        RECEIPT_FILENAME,
        build_started_receipt,
        load_shard_receipt,
    )
    from pkcs11_check.core.vector_dispatch import SUFFIX, format_scope

    report_outputs = (
        state_file,
        report_config.output_path,
        report_config.jsonl_path,
        report_config.junit_path,
    )
    if any(path is not None and os.path.lexists(path) for path in report_outputs):
        raise ValueError("Independent file reports require a fresh output generation")
    batches = tuple(unit for unit in units if isinstance(unit, IndependentVectorBatch))
    batch_aliases: dict[str, tuple[int, str]] = {}
    batch_owners: _ReportOwnerAliases | None = None
    if vector_binding is not None:
        if (
            len(batches) != len(units)
            or retain_vector_report is None
            or retain_disposition is None
            or accounting is None
            or pinned_ini is None
            or portable_root not in (None, collection_root)
            or not collection_root.is_absolute()
            or not collection_root.is_dir()
            or collection_root.resolve(strict=True) != collection_root
            or vector_binding.attempt_dir != private_root.parent
            or private_root.name != "private"
            or state_file != private_root / "state.json"
            or accounting.counters_dir not in (None, private_root / "counters")
            or report_config.output_format != "json"
            or report_config.output_path != private_root / "parent" / "results.json"
            or report_config.jsonl_path != private_root / "parent" / "report.jsonl"
            or report_config.junit_path not in (None, private_root / "parent" / "junit.xml")
            or tuple(w.target.alias for w in workers)
            != tuple(row.worker_id for row in vector_binding.worker_bindings)
            or not workers
        ):
            raise ValueError("An exact fresh independent vector attempt is required")
        for directory in (private_root.parent, private_root, private_root / "parent"):
            if (
                os.name != "posix"
                or not directory.is_absolute()
                or directory.resolve(strict=True) != directory
                or not directory.is_dir()
                or directory.stat().st_uid != os.getuid()
                or directory.stat().st_mode & 0o077
            ):
                raise ValueError("Independent vector output directories must be owned and private")
        receipt = private_root.parent / RECEIPT_FILENAME
        if not stat.S_ISREG(receipt.lstat().st_mode) or load_shard_receipt(
            receipt
        ) != build_started_receipt(vector_binding):
            raise ValueError("Independent vector execution requires its original started receipt")
        _validate_batches(vector_binding, batches, collection_root)
        if any(
            batch.source.resolve(strict=True) != batch.source or not batch.source.is_file()
            for batch in batches
        ):
            raise ValueError("Independent vector batch source is not an admitted regular file")
        batch_aliases = _case_aliases(batches, distinct_sources=False)
        batch_owners = _independent_batch_aliases(batches, batch_aliases)
        scheduled = tuple(WorkUnit(batch.key) for batch in batches)
        representatives: list[CollectedPytestItem] = []
    else:
        if batches or retain_vector_report is not None:
            raise ValueError("Independent vector work requires explicit plan authority")
        ordinary = tuple(unit for unit in units if isinstance(unit, IndependentFileUnit))
        if len(ordinary) != len(units):
            raise ValueError("Expected admitted independent ordinary whole files")
        scheduled, representatives = _independent_roster(
            ordinary, collection_root, portable_root=portable_root
        )
    batch_markers = tuple(batch.key for batch in batches)
    targets = {worker.target.alias: worker for worker in workers}
    if pinned_ini is not None and pinned_ini != private_root / "pytest.ini":
        raise ValueError("A fixed invocation-owned pytest configuration is required")
    extra_args = {
        row.target.alias: _independent_collect_root(
            collection_root, row.pytest_args, pinned_ini=pinned_ini
        )
        for row in workers
    }
    for worker in workers:
        if pinned_ini is not None and any(
            worker.environment.get(name) != "1"
            for name in (
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
                "PYTHONDONTWRITEBYTECODE",
                "PYTHONSAFEPATH",
            )
        ):
            raise ValueError("Independent collection needs a closed Python and pytest environment")
        # Keep recovery, ambient pytest hooks and counters wiring in the serial
        # caller until explicitly integrated with reviewed independent policy.
        if any(
            key.upper() in {"PYTEST_ADDOPTS", "PYTEST_PLUGINS", COUNTERS_DIR_ENV}
            for key in worker.environment
        ):
            raise ValueError(
                "Ambient pytest or counter state is not admitted for independent files"
            )
    count_owners: dict[int, _IndependentCounterOwner] = {}
    parent_record: dict[str, Any] = {}
    provenance: dict[str, Any] | None = None
    if accounting is not None:
        parent_record, provenance = _independent_accounting_provenance(accounting)
        if scheduled and workers and (stop is None or not stop.requested):
            _reserve_independent_accounting(accounting)
    state = FileRunState([u.key for u in scheduled], "private-independent-file-run", [])
    if accounting is not None and accounting.counters_dir is not None:
        state.counters_dir = str(accounting.counters_dir)
    plans: dict[int, tuple[_LocalProcess, Ticket]] = {}
    snapshots: dict[int, Path] = {}
    verified_digests: dict[int, str] = {}
    vector_report_digests: dict[int, str] = {}
    details: dict[str, dict[str, Any]] = {}
    unnamed_counter_scope = False
    observed_children: list[_LocalProcessOutcome | None] = []

    def record_issue(assignment: Assignment) -> None:
        i = assignment.unit_index
        unit = units[i]
        worker = targets[assignment.target.alias]
        prepared = _prepare_local_process(
            lambda report: _retry_pytest_cmd(
                str(unit.source), list(extra_args[worker.target.alias]), report
            ),
            env=worker.environment,
            target_environment=lambda base: bind_environment(base, worker.binding),
            timeout=_unit_timeout_seconds(timeout, "file", num_tests=len(unit.display_ids)),
            private_root=private_root,
        )
        if isinstance(unit, IndependentVectorBatch):
            scope = prepared.directory / ("allowed" + SUFFIX)
            _private_text(scope, format_scope(unit.parent_display_ids, unit.display_ids))
        else:
            scope = prepared.directory / "allowed.txt"
            _private_text(scope, "".join(node + "\n" for node in unit.display_ids))
        ticket = prepare_attestation(prepared.directory / "target-attestation.json", worker.binding)
        ticket_env = ticket.environment()
        if any(key.upper() in _INDEPENDENT_COUNTER_ENV for key in ticket_env):
            raise ValueError("Target proof must not change invocation accounting")
        private_env = {
            key: value
            for key, value in prepared.environment.items()
            if key.upper() not in _INDEPENDENT_COUNTER_ENV
        }
        private_env.update(ticket_env)
        private_env[ALLOWED_NODEIDS_ENV] = str(scope)
        if accounting is not None:
            private_env.update(
                {
                    RUN_ID_ENV: accounting.run_id,
                    ISOLATION_ENV: "file",
                    _UNIT_CHILD_ENV: "1",
                    "PKCS11_CHECK_FRAMEWORK_VERSION": parent_record["framework"]["version"],
                }
            )
            if accounting.counters_dir is not None:
                if is_sealed(accounting.counters_dir):
                    raise ValueError("The invocation counter root is sealed")
                root = Path(tempfile.mkdtemp(dir=accounting.counters_dir, prefix="unit-"))
                _sync_private_directory(accounting.counters_dir)
                owner = _IndependentCounterOwner(root, accounting.run_id, assignment.unit.key)
                count_owners[assignment.issue_order] = owner
                private_env.update(owner.child_env())
        prepared = replace(prepared, environment=MappingProxyType(private_env))
        _private_text(
            prepared.directory / "issue.json",
            json.dumps(
                {
                    "issue": assignment.issue_order,
                    "unit": i,
                    "worker": worker.target.alias,
                    **({"unit_key": unit.key} if isinstance(unit, IndependentVectorBatch) else {}),
                },
                sort_keys=True,
            )
            + "\n",
        )
        _sync_private_directory(prepared.directory)
        plans[assignment.issue_order] = prepared, ticket

    def execute(assignment: Assignment, cancel: WorkerStop) -> Handback[_LocalProcessOutcome]:
        process = _execute_local_process(plans[assignment.issue_order][0], cancel)
        return Handback(assignment, process.raw_code, True, process)

    def verify(assignment: Assignment, handback: Handback[_LocalProcessOutcome]) -> bool:
        issue = assignment.issue_order
        result = handback.payload
        raw = result.raw_code
        if result.state != "reaped" or raw not in (0, 1) or not result.retained:
            return False
        assert type(raw) is int
        termination = (result.observation or {}).get("termination")
        if not isinstance(termination, dict) or termination.get("kind") != "exit":
            return False
        prepared, ticket = plans[issue]
        report = prepared.report
        protected = prepared.directory / "verified"
        try:
            # One immutable parent view is used for validation and all later
            # canonical readers; leave the child's original streams untouched.
            attestation = prepared.directory / "target-attestation.json"
            digest = verify_attestation(ticket)
            if (
                re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or not stat.S_ISREG(attestation.lstat().st_mode)
                or attestation.stat().st_size > 4096
                or hashlib.sha256(attestation.read_bytes()).hexdigest() != digest
                or not stat.S_ISREG(report.lstat().st_mode)
                or not stat.S_ISREG(cleanup_sidecar_for(report).lstat().st_mode)
            ):
                return False
            protected.mkdir(mode=0o700)
            captured = protected / "report.jsonl"
            report_sha = snapshot_stream(report, captured)
            snapshot_stream(cleanup_sidecar_for(report), cleanup_sidecar_for(captured))
            unit = units[assignment.unit_index]
            required_once = (
                unit.required_cleanup_once if isinstance(unit, IndependentFileUnit) else ()
            )
            captured_cleanup = cleanup_sidecar_for(captured)
            if vector_binding is not None or required_once:
                observed_pid = (result.observation or {}).get("pid")
                if type(observed_pid) is not int or observed_pid < 1:
                    return False
                if required_once:
                    cleanup = read_cleanup_evidence(
                        captured_cleanup,
                        owner_pid=observed_pid,
                        required_once=(*required_once, KIND_SESSION_CLOSE, KIND_MODULE_FINALIZE),
                    )
                else:
                    cleanup = read_cleanup_evidence(captured_cleanup, owner_pid=observed_pid)
            else:
                cleanup = read_cleanup_evidence(captured_cleanup)
            if (
                not cleanup.present
                or cleanup.contradictory
                or cleanup.dangling_kinds
                or cleanup.failed_kinds
                or cleanup.outcomes.get(KIND_SESSION_CLOSE) != "ok"
                or cleanup.outcomes.get(KIND_MODULE_FINALIZE) != "ok"
            ):
                return False
            _check_independent_report(
                captured, display_ids=units[assignment.unit_index].display_ids, raw_code=raw
            )
            if vector_binding is not None:
                _verified_batch_evidence(
                    vector_binding,
                    batches,
                    batch_aliases,
                    VectorBatchReport(assignment, raw, captured),
                    markers=batch_markers,
                )
                vector_report_digests[issue] = report_sha
        except (OSError, ValueError, RecursionError):
            return False
        snapshots[issue] = captured
        verified_digests[issue] = digest
        return True

    def stage(outcome: UnitOutcome[_LocalProcessOutcome]) -> None:
        a = outcome.assignment
        process = None if outcome.handback is None else outcome.handback.payload
        observed_children.append(process)
        status: Literal["verified", "unconfirmed", "not-started"] = (
            "verified"
            if outcome.accepted
            else "not-started"
            if process is not None and process.state == "not-started"
            else "unconfirmed"
        )
        raw = None if process is None else process.raw_code
        digest = verified_digests.get(a.issue_order) if outcome.accepted else None
        _private_text(
            plans[a.issue_order][0].directory / "verdict.json",
            json.dumps(
                {
                    "status": status,
                    "raw_code": raw,
                    "reason": outcome.rejection,
                    "target_observation_sha256": digest,
                    **(
                        {
                            "report_sha256": vector_report_digests.get(a.issue_order)
                            if outcome.accepted
                            else None
                        }
                        if vector_binding is not None
                        else {}
                    ),
                },
                sort_keys=True,
            )
            + "\n",
        )
        if retain_disposition is not None:
            retain_disposition(
                IndependentUnitDisposition(
                    a, units[a.unit_index].portable_ids, status, raw, digest, outcome.rejection
                )
            )
        if retain_vector_report is not None and outcome.accepted:
            assert type(raw) is int
            retain_vector_report(VectorBatchReport(a, raw, snapshots[a.issue_order]))

    def commit(outcome: UnitOutcome[_LocalProcessOutcome]) -> None:
        nonlocal unnamed_counter_scope
        a = outcome.assignment
        key = a.unit.key
        owner = count_owners.get(a.issue_order)
        process = None if outcome.handback is None else outcome.handback.payload
        if process is not None and process.observation is not None:
            _append_process_observation(state, process.observation, target=key, role="unit")
        if process is None or process.state != "reaped" or process.raw_code is None:
            # This establishes neither a terminal exit nor permission to collect.
            # Only a positively observed PID permits a stock loss record.
            if owner is not None and (process is None or process.state != "not-started"):
                loss = None if process is None else _independent_counter_loss(owner, process)
                if loss is None:
                    unnamed_counter_scope = True
                else:
                    state.report_records_by_unit[key] = [loss]
            return
        if process.observation is None:
            unnamed_counter_scope |= owner is not None
            return
        raw = process.raw_code
        counter_loss = None
        private_process = plans[a.issue_order][0]
        if owner is not None:
            reported_pid = process.observation.get("pid")
            pid = reported_pid if type(reported_pid) is int else None
            # The stock collector may retire the original registration. Bind
            # this issue's expected producer before invoking it.
            booked_worker = owner.worker_uuid(pid)
            counter_input = private_process.directory / "counter-private.jsonl"
            projected = None
            has_session = False
            if outcome.accepted:
                captured = snapshots[a.issue_order]
                projected = (captured.parent / "counted") / "report.jsonl"
                projected.parent.mkdir(mode=0o700)
                has_session = _counter_proxy(
                    captured, projected, owner=owner, pid=pid, worker=booked_worker
                )
                _private_text(
                    cleanup_sidecar_for(projected),
                    cleanup_sidecar_for(captured).read_text(encoding="utf-8"),
                )
                snapshot_stream(projected, counter_input)
            elif private_process.report.is_file():
                snapshot_stream(private_process.report, counter_input)
            collected = collect_unit(
                owner.root,
                unit=owner.unit,
                child_jsonl=counter_input,
                status=_status_from_returncode(raw),
                returncode=raw,
                timed_out=_observation_claims_timeout(process.observation),
                current_run=owner.run_id,
            )
            # collect_unit intentionally admits all Run/Unit producers.
            # Nothing it appended goes into the canonical stream by default.
            proved = [
                row for row in collected if _owned_counter_recovery(row, owner, pid, booked_worker)
            ]
            if (
                not outcome.accepted
                or len(proved) != len(collected)
                or (
                    not has_session
                    and not any(row["$report_type"] == "CallCountersLost" for row in proved)
                )
            ):
                counter_loss = _independent_counter_loss(owner, process)
                unnamed_counter_scope |= counter_loss is None
            if projected is not None:
                snapshots[a.issue_order] = projected
                with projected.open("a", encoding="utf-8") as stream:
                    for row in proved:
                        stream.write(json.dumps(row) + "\n")
                    if counter_loss is not None:
                        stream.write(json.dumps(counter_loss) + "\n")
        if outcome.accepted:
            captured = snapshots[a.issue_order]
            detail, _, _, terminal = _analyze_report_jsonl(captured)
            status = _status_from_returncode(raw)
            detail, complete = _cache_attempt_report(
                state_file=state_file,
                run_state=state,
                unit=key,
                jsonl_path=captured,
                detail=detail,
                status=status,
                returncode=raw,
                session_exitstatus=terminal,
                collect_counters=False,
            )
            if detail is not None:
                details[key] = detail
        else:
            status, complete = "failed", False
            state.report_records_by_unit[key] = [
                {
                    "$report_type": "HarnessError",
                    "nodeid": key,
                    "outcome": "error",
                    "returncode": raw,
                    "completion_verified": False,
                    "longrepr": "Independent worker handback did not verify",
                }
            ]
            if counter_loss is not None:
                state.report_records_by_unit[key].append(counter_loss)
        _record_result(
            state, FileRunResult(key, status, raw, process.duration_s, completion_verified=complete)
        )
        save_run_state(state_file, state)

    result = schedule_units(
        scheduled,
        tuple(w.target for w in workers),
        requested=requested,
        host_limit=host_limit,
        record_issue=record_issue,
        execute=execute,
        stage=stage,
        commit=commit,
        stop=stop,
        verify=verify,
    )
    incomplete = bool(result.unissued or result.quarantined or result.stopped)
    if incomplete:
        marker = "<independent-workers>"
        state.units.append(marker)
        state.report_records_by_unit[marker] = [
            {
                "$report_type": "HarnessError",
                "nodeid": marker,
                "outcome": "error",
                "completion_verified": False,
                "longrepr": (
                    "Independent worker coverage is incomplete; counter scope unconfirmed"
                    if unnamed_counter_scope
                    else "Independent worker coverage is incomplete"
                ),
            }
        ]
        _record_result(state, FileRunResult(marker, "failed", 1, 0.0, completion_verified=False))
        save_run_state(state_file, state)
    merged, reports_incomplete = _write_final_reports(
        per_unit_details=details,
        report_config=report_config,
        state=state,
        state_file=state_file,
        collected_items=representatives,
        resume=False,
        executed_units={r.target for r in state.results},
        provenance=provenance,
        parent_provenance_record=parent_record,
        console=console,
        counter_attribution_unconfirmed=unnamed_counter_scope,
        explicit_owner_aliases=batch_owners,
    )
    reported = replace(result, observed_child_peak=_peak_owned_child_intervals(observed_children))
    return _final_state_exit_code(state, int(incomplete), merged, reports_incomplete), reported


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
) -> int:
    """Run pytest units in fresh subprocesses and persist progress.

    ``on_summary_saved`` (039) fires once the canonical JSON summary is
    durable at each publication point (no-pending + final-reports arms,
    before the secondaries): the CLI's explicit commit signal, replacing
    the (mtime, ino) inference on the runner path.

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
    env = os.environ.copy()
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
    deselect_by_file = {unit: set(nodeids) for unit, nodeids in (deselect_by_file or {}).items()}
    file_test_counts: dict[str, int] = {}
    for item in collected_items or ():
        file_key = normalize_policy_file_key(item.file_path)
        file_test_counts[file_key] = file_test_counts.get(file_key, 0) + 1
    if unit_test_counts:
        for k, v in unit_test_counts.items():
            norm_k = normalize_policy_file_key(k)
            unit_k = _unit_file_key(k)
            file_test_counts[k] = v
            file_test_counts[norm_k] = v
            file_test_counts[unit_k] = v
    _shard_identity = shard_binding.fingerprint_payload() if shard_binding is not None else None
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
            "use a different --state-file or remove the old one"
        )
        raise StateFingerprintMismatchError(msg)
    else:
        state = previous_state or FileRunState(
            units=units,
            fingerprint=fingerprint,
            results=[],
            module_snapshot=run_module_snapshot,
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
        pending_units = units_remaining_for_resume(units, previous_state)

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
            units=units, fingerprint=fingerprint, results=[], module_snapshot=run_module_snapshot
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

    per_unit_details: dict[str, dict[str, Any]] = {}
    executed_units: set[str] = set()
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
        )

    exit_code = max(
        1 if _state_recovery_events(state) or _state_attempt_history(state) else 0,
        1 if collection_failure_present else 0,
    )
    index = 0
    profile_unstarted = 0
    profile_limit_reason: Literal["profile_budget", "profile_authentication"] = "profile_budget"
    stop_profile_user = False
    authenticated_profile = native_profile_user()
    try:
        while index < len(units) or (recovery_enabled and recovery_assessed < len(state.results)):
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

            if index >= len(units):
                break
            unit = units[index]
            if unit not in pending_units:
                index += 1
                continue

            if (remaining := seconds_remaining()) is not None and remaining <= 0:
                raise ProfileBudgetExpiredError

            unit_granularity = _effective_granularity(unit, granularity)
            executed_units.add(unit)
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
            console.print(f"[cyan][{index + 1}/{len(units)}][/cyan] {unit}")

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
                        # Worker-effective count (tier-1 F5): file units
                        # count survivors after baseline deselection, like
                        # the worker would; test units were already
                        # excluded by the planner when disabled.
                        static_disabled = (
                            set(deselect_by_file.get(unit, set()))
                            if unit_granularity == "file"
                            else set()
                        )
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
            unit_disabled_nodeids = (
                set(deselect_by_file.get(unit, set())) if unit_granularity == "file" else set()
            )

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
                    prefix="pkcs11-check-jsonl-", suffix=".jsonl"
                )
                os.close(unit_jsonl_fd)
                unit_jsonl_path = Path(unit_jsonl_raw)
                cmd = [
                    sys.executable,
                    "-m",
                    "pytest",
                    literal_pytest_target(unit),
                    *pytest_args,
                    "--report-log",
                    str(unit_jsonl_path),
                ]
            else:
                cmd = [
                    sys.executable,
                    "-m",
                    "pytest",
                    literal_pytest_target(unit),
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
                    status = _status_from_returncode(returncode)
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
                except subprocess.TimeoutExpired:
                    duration_s = time.monotonic() - start
                    status = "timeout"
                    returncode = _TIMEOUT_RETURN_CODE
                    if authenticated_profile:
                        stop_profile_user = (
                            unit_jsonl_path is None
                            or profile_user_setup_unverified(unit_jsonl_path, unit)
                        )
                    if unit_jsonl_path is not None:
                        _collect_counters_for_attempt(
                            unit, unit_jsonl_path, status, returncode, timed_out=True
                        )
                        _write_unit_report_record_cache_from_jsonl_paths(
                            state_file,
                            unit,
                            _supplemented_cache_paths(state_file, unit, [unit_jsonl_path]),
                        )
                    result = FileRunResult(
                        target=unit,
                        status="timeout",
                        returncode=_TIMEOUT_RETURN_CODE,
                        duration_s=duration_s,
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

                                # Merge partial results
                                if iter_detail is not None:
                                    to_accum_detail = _merge_attempt_details(
                                        to_accum_detail, iter_detail, unit=unit
                                    )

                                if culprit:
                                    # Confirm timeout culprit individually
                                    console.print(
                                        f"[yellow]Confirming timeout culprit:[/yellow] {culprit}"
                                    )
                                    confirmation_target = _absolute_nodeid(
                                        _unit_file_key(unit), culprit
                                    )
                                    confirm_jsonl_fd, confirm_jsonl_raw = tempfile.mkstemp(
                                        prefix="pkcs11-check-confirmation-",
                                        suffix=".jsonl",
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
                                                confirmation_target,
                                                *pytest_args,
                                                "--report-log",
                                                str(confirm_jsonl_path),
                                            ],
                                            env=env,
                                            timeout=_unit_timeout_seconds(timeout, "test"),
                                            state=state,
                                            state_file=state_file,
                                            target=unit,
                                            role="confirmation",
                                            timeout_evidence=lambda: _stream_has_timeout_expired(
                                                confirm_jsonl_path
                                            ),
                                            **outer_tee_kwargs,
                                        )
                                        confirm_status = _status_from_returncode(confirm_rc)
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
                                    except subprocess.TimeoutExpired:
                                        confirm_rc = _TIMEOUT_RETURN_CODE
                                        confirm_out = confirm_err = ""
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
                                    culprit_outcome = (
                                        confirm_status
                                        if confirm_status in {"crashed", "timeout", "failed"}
                                        and confirm_completion_verified
                                        else (
                                            "error"
                                            if not confirm_completion_verified
                                            else "passed-in-isolation"
                                        )
                                    )
                                    to_culprit_entry: dict[str, Any] = {
                                        "nodeid": culprit,
                                        "outcome": culprit_outcome,
                                        "evidence_type": (
                                            "harness"
                                            if not confirm_completion_verified
                                            else "provider"
                                        ),
                                        "returncode": confirm_rc,
                                        "completion_verified": confirm_completion_verified,
                                    }
                                    if culprit_outcome in {
                                        "crashed",
                                        "timeout",
                                        "failed",
                                        "error",
                                    }:
                                        to_culprit_entry["longrepr"] = (
                                            confirm_err.strip()
                                            or confirm_out.strip()
                                            or f"confirmation exited with code {confirm_rc}"
                                        )
                                    if confirm_out.strip():
                                        to_culprit_entry["stdout"] = confirm_out
                                    if confirm_err.strip():
                                        to_culprit_entry["stderr"] = confirm_err
                                    to_accum_detail = _merge_special_entries_into_detail(
                                        to_accum_detail, [to_culprit_entry]
                                    )
                                    if not confirm_completion_verified:
                                        to_accum_detail["incomplete"] = True
                                        to_accum_detail["harness_error"] = True
                                    if culprit_outcome == "crashed":
                                        confirmed_crash_returncode = confirm_rc
                                    to_deselect.add(culprit)

                                # -- check exit conditions --
                                if not culprit and not completed:
                                    escalate = True
                                    break
                                if not to_deselect:
                                    escalate = True
                                    break
                                if retry_count >= _MAX_TIMEOUT_RETRIES:
                                    escalate = True
                                    break

                                # -- retry file with deselect --
                                deselect_path = write_deselect_file(to_deselect)
                                to_retry_temps.append(deselect_path)

                                retry_jsonl_fd, retry_jsonl_raw = tempfile.mkstemp(
                                    prefix="pkcs11-check-timeout-retry-",
                                    suffix=".jsonl",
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
                                    f"retrying {unit} with "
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
                                    retry_status = _status_from_returncode(retry_rc)
                                    ensure_failed_collection_report(
                                        retry_jsonl_path,
                                        target=unit,
                                        status=retry_status,
                                        returncode=retry_rc,
                                        stdout=retry_out,
                                        stderr=retry_err,
                                    )
                                except subprocess.TimeoutExpired:
                                    retry_status = "timeout"
                                    retry_rc = _TIMEOUT_RETURN_CODE
                                    retry_out = retry_err = ""
                                retry_dur = time.monotonic() - retry_start
                                total_retry_dur += retry_dur
                                iter_status = retry_status
                                iter_returncode = retry_rc

                                if retry_status != "timeout":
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
                                            f"[red]INCOMPLETE[/red] {unit}: retry report log "
                                            "has no valid SessionFinish matching the exit code"
                                        )
                                        exit_code = 1
                                    elif final_status not in {"passed", "empty"}:
                                        console.print(
                                            f"[red]RETRY {final_status.upper()}[/red] {unit} "
                                            f"({total_retry_dur:.1f}s, "
                                            f"{len(to_deselect)} deselected)"
                                        )
                                    else:
                                        console.print(
                                            f"[green]RETRY OK[/green] {unit} "
                                            f"({total_retry_dur:.1f}s, "
                                            f"{len(to_deselect)} deselected)"
                                        )
                                    if final_status in {"failed", "crashed", "timeout"}:
                                        exit_code = 1
                                    index += 1
                                    break  # exit retry loop

                                # Retry also timed out - loop
                                retry_count += 1
                                console.print(
                                    f"[red]RETRY TIMEOUT[/red] {unit} "
                                    f"(attempt {retry_count}/{_MAX_TIMEOUT_RETRIES})"
                                )
                                to_iter_jsonl = retry_jsonl_path
                                # Continue the while loop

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
                            continue

                        # Fall back: escalate remaining tests
                        if to_accum_detail is not None:
                            per_unit_details[unit] = to_accum_detail

                        escalated_units = _escalate_current_file(
                            unit=unit,
                            units=units,
                            index=index,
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
                                    returncode=_TIMEOUT_RETURN_CODE,
                                    duration_s=duration_s,
                                    completion_verified=all_confirmation_completion_verified,
                                ),
                            )
                            save_run_state(state_file, state)
                            pending_units.extend(escalated_units)
                            exit_code = 1
                            console.print(f"[red]TIMEOUT[/red] {unit} ({duration_s:.1f}s)")
                            index += 1
                            continue

                    if granularity in {"mixed", "test"} and unit_granularity == "test":
                        limited_units = _limit_remaining_units_for_file(
                            unit=unit,
                            units=units,
                            index=index,
                            pending_units=pending_units,
                            state=state,
                            pytest_args=pytest_args,
                            env=env,
                            console=console,
                            max_crashes_per_file=max_crashes_per_file,
                            baseline_fingerprint=baseline_fingerprint,
                            shard_identity=_shard_identity,
                        )
                        if limited_units:
                            save_run_state(state_file, state)

                    console.print(f"[red]TIMEOUT[/red] {unit} ({duration_s:.1f}s)")
                    exit_code = 1
                    if stop_on_failure:
                        console.print(
                            f"[yellow]Stopped[/yellow] at {unit}. Resume with "
                            f"[bold]--resume --state-file {state_file}[/bold]."
                        )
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
                result = FileRunResult(
                    target=unit,
                    status=status,
                    returncode=returncode,
                    duration_s=duration_s,
                    stdout=captured_stdout if keep_output else "",
                    stderr=captured_stderr if keep_output else "",
                    completion_verified=completion_verified,
                )
                _record_result(state, result)
                save_run_state(state_file, state)
                if detail is not None:
                    per_unit_details[unit] = detail

                if not completion_verified:
                    console.print(
                        f"[red]INCOMPLETE[/red] {unit}: report log has no valid "
                        "SessionFinish matching the subprocess exit code"
                    )
                    exit_code = 1
                    if stop_on_failure:
                        console.print(
                            f"[yellow]Stopped[/yellow] at {unit}. Resume with "
                            f"[bold]--resume --state-file {state_file}[/bold]."
                        )
                        return _final_state_exit_code(state, exit_code, per_unit_details)
                    index += 1
                    continue

                if status in {"passed", "empty"}:
                    console.print(f"[green]{status.upper()}[/green] {unit} ({duration_s:.1f}s)")
                    index += 1
                    continue

                if status == "crashed":
                    _promote_crashing_unit(
                        policy_file,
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
                        and not stop_profile_user
                        and not stop_on_failure
                    ):
                        # Iterative deselect: re-run the file repeatedly,
                        # each time deselecting completed tests + confirmed
                        # crash culprits, until the file passes or exit
                        # conditions are met.
                        deselect_set: set[str] = set(unit_disabled_nodeids)
                        crash_count = 0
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

                                # Merge partial results
                                if iter_detail is not None:
                                    accumulated_detail = _merge_attempt_details(
                                        accumulated_detail, iter_detail, unit=unit
                                    )

                                if culprit:
                                    # Confirm crash by running culprit alone
                                    console.print(
                                        f"[yellow]Confirming crash culprit:[/yellow] {culprit}"
                                    )
                                    confirmation_target = _absolute_nodeid(
                                        _unit_file_key(unit), culprit
                                    )
                                    confirm_jsonl_fd, confirm_jsonl_raw = tempfile.mkstemp(
                                        prefix="pkcs11-check-confirmation-",
                                        suffix=".jsonl",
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
                                                confirmation_target,
                                                *pytest_args,
                                                "--report-log",
                                                str(confirm_jsonl_path),
                                            ],
                                            env=env,
                                            timeout=_unit_timeout_seconds(timeout, "test"),
                                            state=state,
                                            state_file=state_file,
                                            target=unit,
                                            role="confirmation",
                                            timeout_evidence=lambda: _stream_has_timeout_expired(
                                                confirm_jsonl_path
                                            ),
                                            **outer_tee_kwargs,
                                        )
                                        confirm_status = _status_from_returncode(confirm_rc)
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
                                    except subprocess.TimeoutExpired:
                                        confirm_rc = _TIMEOUT_RETURN_CODE
                                        confirm_out = ""
                                        confirm_err = (
                                            "crash culprit confirmation timed out after "
                                            f"{_unit_timeout_seconds(timeout, 'test')} seconds"
                                        )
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
                                    # Record culprit as a standalone result
                                    if confirm_status in {"crashed", "timeout"}:
                                        culprit_outcome = confirm_status
                                    elif not confirm_completion_verified:
                                        culprit_outcome = "error"
                                    else:
                                        culprit_outcome = "crashed"
                                    culprit_entry: dict[str, Any] = {
                                        "nodeid": culprit,
                                        "outcome": culprit_outcome,
                                        "evidence_type": (
                                            "harness"
                                            if not confirm_completion_verified
                                            else "provider"
                                        ),
                                        "returncode": confirm_rc,
                                        "completion_verified": confirm_completion_verified,
                                    }
                                    if confirm_status in {"crashed", "timeout"} or (
                                        not confirm_completion_verified
                                    ):
                                        culprit_entry["longrepr"] = (
                                            confirm_err.strip()
                                            or confirm_out.strip()
                                            or f"confirmation exited with code {confirm_rc}"
                                        )
                                    else:
                                        crash_detail = (
                                            captured_stderr.strip()
                                            or captured_stdout.strip()
                                            or f"file-level pytest run crashed with rc={returncode}"
                                        )
                                        culprit_entry["longrepr"] = (
                                            "File-level pytest run crashed while this test was "
                                            "active; the test passed in isolation. "
                                            f"Original crash detail: {crash_detail}"
                                        )
                                        culprit_entry["isolation_outcome"] = "passed-in-isolation"
                                    if confirm_out.strip():
                                        culprit_entry["stdout"] = confirm_out
                                    if confirm_err.strip():
                                        culprit_entry["stderr"] = confirm_err
                                    accumulated_detail = _merge_special_entries_into_detail(
                                        accumulated_detail, [culprit_entry]
                                    )
                                    if not confirm_completion_verified:
                                        accumulated_detail["incomplete"] = True
                                        accumulated_detail["harness_error"] = True
                                    if culprit_outcome == "error":
                                        # The file-level crash remains a finding even when
                                        # confirmation itself only produced harness evidence.
                                        _increment_diagnostic_count(accumulated_detail, "crashed")
                                    deselect_set.add(culprit)
                                    crash_count += 1
                                    if (
                                        max_crashes_per_file > 0
                                        and crash_count >= max_crashes_per_file
                                    ):
                                        if accumulated_detail is not None:
                                            per_unit_details[unit] = accumulated_detail
                                        _record_result(
                                            state,
                                            FileRunResult(
                                                target=unit,
                                                status="crashed",
                                                returncode=returncode,
                                                duration_s=(duration_s + total_retry_dur),
                                                completion_verified=(
                                                    all_confirmation_completion_verified
                                                ),
                                                stderr=(
                                                    "per-file crash limit reached after "
                                                    f"{crash_count} confirmed crashes"
                                                ),
                                            ),
                                        )
                                        collection_error: str | None
                                        try:
                                            collected_nodeids = discover_pytest_units(
                                                [unit],
                                                Path(unit).parent,
                                                granularity="test",
                                                pytest_args=pytest_args,
                                                env=env,
                                            )
                                        except (OSError, ValueError) as exc:
                                            collected_nodeids = []
                                            collection_error = str(exc) or type(exc).__name__
                                        else:
                                            collected_nodeids = [
                                                _absolute_nodeid(unit, nodeid)
                                                for nodeid in collected_nodeids
                                            ]
                                            deselect_set = {
                                                _absolute_nodeid(unit, nodeid)
                                                for nodeid in deselect_set
                                            }
                                            collection_error = (
                                                "direct pytest collection returned no node IDs "
                                                "after crash limit"
                                                if not collected_nodeids
                                                else None
                                            )
                                        if collection_error is not None:
                                            _record_result(
                                                state,
                                                FileRunResult(
                                                    target=(
                                                        f"{unit}::[pkcs11-check-crash-limited-"
                                                        "uncollected]"
                                                    ),
                                                    status="crash_limited",
                                                    returncode=0,
                                                    duration_s=0.0,
                                                    stderr=collection_error,
                                                ),
                                            )
                                        else:
                                            for nodeid in collected_nodeids:
                                                if nodeid not in deselect_set:
                                                    _record_result(
                                                        state,
                                                        FileRunResult(
                                                            target=nodeid,
                                                            status="crash_limited",
                                                            returncode=0,
                                                            duration_s=0.0,
                                                        ),
                                                    )
                                        save_run_state(state_file, state)
                                        console.print(
                                            "[yellow]Adaptive isolation:[/yellow] "
                                            f"reached the per-file crash limit for "
                                            f"{Path(unit).name} "
                                            f"({crash_count}/{max_crashes_per_file}); "
                                            "moving to the next unit."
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
                                    timed_out = iter_status == "timeout"
                                    accumulated_detail = _merge_special_entries_into_detail(
                                        accumulated_detail,
                                        [
                                            {
                                                "nodeid": unit,
                                                "outcome": ("timeout" if timed_out else "crashed"),
                                                "evidence_type": "provider",
                                                "returncode": iter_returncode,
                                                "longrepr": (
                                                    "The test process "
                                                    f"{'timed out' if timed_out else 'crashed'} "
                                                    "while no test was running, for example in "
                                                    "the final C_Finalize. "
                                                    f"Detail: {iter_crash_output}"
                                                ),
                                            }
                                        ],
                                    )

                                # - retry with deselect via file --
                                # Write deselected nodeids to a temp file
                                # instead of --deselect args (avoids ARG_MAX).
                                deselect_path = write_deselect_file(deselect_set)
                                retry_temp_files.append(deselect_path)

                                retry_jsonl_fd, retry_jsonl_raw = tempfile.mkstemp(
                                    prefix="pkcs11-check-retry-",
                                    suffix=".jsonl",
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
                                    f"retrying {unit} with "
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
                                    retry_status = _status_from_returncode(retry_rc)
                                    ensure_failed_collection_report(
                                        retry_jsonl_path,
                                        target=unit,
                                        status=retry_status,
                                        returncode=retry_rc,
                                        stdout=retry_out,
                                        stderr=retry_err,
                                    )
                                except subprocess.TimeoutExpired:
                                    retry_status = "timeout"
                                    retry_rc = _TIMEOUT_RETURN_CODE
                                    retry_out = retry_err = ""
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
                                        final_returncode = returncode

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
                                            f"[red]INCOMPLETE[/red] {unit}: retry report log "
                                            "has no valid SessionFinish matching the exit code"
                                        )
                                        exit_code = 1
                                    elif final_status in {"passed", "empty"}:
                                        console.print(
                                            f"[green]RETRY OK[/green] {unit} "
                                            f"({total_retry_dur:.1f}s, "
                                            f"{len(deselect_set)} deselected)"
                                        )
                                    else:
                                        console.print(
                                            f"[red]RETRY {final_status.upper()}[/red] {unit} "
                                            f"({total_retry_dur:.1f}s, "
                                            f"{len(deselect_set)} deselected)"
                                        )
                                    if final_status in {"failed", "crashed", "timeout"}:
                                        exit_code = 1
                                    index += 1
                                    break  # exit deselect loop, continue

                                # Retry also crashed - loop with new JSONL
                                console.print(
                                    f"[red]RETRY CRASHED[/red] {unit} (iteration {crash_count + 1})"
                                )
                                iter_jsonl_path = retry_jsonl_path
                                iter_crash_output = (
                                    retry_err.strip()
                                    or retry_out.strip()
                                    or f"exit code {retry_rc}"
                                )
                                # Continue the while loop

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
                            continue

                        # Escalate: fall through to per-test isolation
                        if accumulated_detail is not None:
                            per_unit_details[unit] = accumulated_detail

                        escalated_units = _escalate_current_file(
                            unit=unit,
                            units=units,
                            index=index,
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
                                    returncode=returncode,
                                    duration_s=duration_s,
                                ),
                            )
                            save_run_state(state_file, state)
                            pending_units.extend(escalated_units)
                            exit_code = 1
                            console.print(f"[red]CRASHED[/red] {unit} ({duration_s:.1f}s)")
                            index += 1
                            continue

                if (
                    granularity in {"mixed", "test"}
                    and unit_granularity == "test"
                    and not stop_on_failure
                    and status in {"crashed", "timeout"}
                ):
                    limited_units = _limit_remaining_units_for_file(
                        unit=unit,
                        units=units,
                        index=index,
                        pending_units=pending_units,
                        state=state,
                        pytest_args=pytest_args,
                        env=env,
                        console=console,
                        max_crashes_per_file=max_crashes_per_file,
                        baseline_fingerprint=baseline_fingerprint
                        if shard_binding is not None
                        else None,
                        shard_identity=_shard_identity,
                    )
                    if limited_units:
                        save_run_state(state_file, state)

                exit_code = 1
                console.print(f"[red]{status.upper()}[/red] {unit} ({duration_s:.1f}s)")
                if stop_on_failure:
                    console.print(
                        f"[yellow]Stopped[/yellow] at {unit}. Resume with "
                        f"[bold]--resume --state-file {state_file}[/bold]."
                    )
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
    except ProfileBudgetExpiredError:
        # Only exact profile delegation sets the deadline. None of the
        # remaining targets acquires a made-up skip or provider outcome.
        profile_unstarted = sum(unit in pending_units for unit in units[index:])
        exit_code = max(exit_code, 1)
        console.print(
            f"[yellow]Profile budget exhausted:[/yellow] "
            f"{profile_unstarted} native units were not started; retaining partial artifacts."
        )
    finally:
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
        )

    if exit_code == 0 and reports_incomplete and report_config is None:
        console.print("[red]INCOMPLETE[/red] isolated pytest run: reported units are incomplete")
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
        return _run_isolated_pytest_units_impl(*args, **kwargs)
    finally:
        _SHARD_BINDING_CTX.reset(token)


def state_results_by_status(path: Path) -> dict[str, int]:
    """Return a small status histogram for a saved state file."""
    state = load_run_state(path)
    if state is None:
        return {}

    summary = _state_summary(state)
    summary.pop("total", None)
    return summary
