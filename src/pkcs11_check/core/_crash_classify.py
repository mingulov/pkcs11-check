"""Crash / timeout classification and crash-culprit identification from report.jsonl.

Moved verbatim from file_runner.py (god-module split, 2026-07-17).
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from pkcs11_check.core._file_replace import replace_when_free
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
from pkcs11_check.core._report_records import (
    _ordered_report_record_units as _ordered_report_record_units,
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
    write_quality_json_report as write_quality_json_report,
)
from pkcs11_check.core._report_records import (
    write_report_jsonl as write_report_jsonl,
)
from pkcs11_check.core._report_writers import (
    _build_isolated_json_payload as _build_isolated_json_payload,
)
from pkcs11_check.core._report_writers import (
    _junit_case_identity as _junit_case_identity,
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
    _ensure_timeout_recorded as _ensure_timeout_recorded,
)
from pkcs11_check.core._unit_details import (
    _group_results_by_file as _group_results_by_file,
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
    _overall_unit_status as _overall_unit_status,
)
from pkcs11_check.core._unit_details import (
    _required_ckm_names_for_unit as _required_ckm_names_for_unit,
)
from pkcs11_check.core._unit_details import (
    _special_test_entry_from_result as _special_test_entry_from_result,
)
from pkcs11_check.core._unit_details import (
    _status_with_detail_counts as _status_with_detail_counts,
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
from pkcs11_check.core.child_progress import CUT_OFF_TYPE
from pkcs11_check.core.crash_codes import (
    crash_detail_name as _crash_detail_name,
)
from pkcs11_check.core.crash_codes import (
    external_kill_cause,
    external_kill_text,
    is_external_kill,
)
from pkcs11_check.core.crash_codes import (
    is_windows_crash_code as _is_windows_crash_code,
)
from pkcs11_check.core.process_log import calls_text
from pkcs11_check.core.report_log import (
    SessionCompletionTracker as _SessionCompletionTracker,
)
from pkcs11_check.core.report_log import (
    iter_report_log_records as _iter_report_log_records,
)


def _status_from_returncode(returncode: int) -> str:
    if returncode == 0:
        return "passed"
    if returncode == 5:
        return "empty"
    # F-012: no 124 arm. Genuine watchdog exits take the TimeoutExpired path
    # before this mapping is consulted; a bare 124 reaching here has no
    # watchdog evidence and is an ordinary exit like any other code.
    if returncode < 0:
        return "crashed"
    if sys.platform == "win32" and _is_windows_crash_code(returncode):
        return "crashed"
    return "failed"


# Termination kinds a dead test unit can present (P11C-0198-012). Each maps to its
# own (reason, summary) identity below: a timeout is unresolved attribution, never
# a crash; signals stay crash evidence.
_TERMINATION_KINDS = frozenset(
    {"timeout", "signal", "exception", "external-kill", "abrupt_exit", "exit", "unknown"}
)

# Kinds that are crash evidence against the module. Every other kind states only
# that the measurement is missing: loud FAIL/HIGH probe_incomplete with
# unresolved attribution, never a crash and never a fabricated CKR.
_CRASH_EVIDENCE_KINDS = frozenset({"signal", "exception", "abrupt_exit"})


def _observation_termination_kind(observation: Mapping[str, object] | None) -> str | None:
    """Return the structured termination kind carried by an observation, if any."""
    if not isinstance(observation, Mapping):
        return None
    termination = observation.get("termination")
    if not isinstance(termination, Mapping):
        return None
    kind = termination.get("kind")
    code = termination.get("raw_code")
    if kind == "signal" and isinstance(code, int) and is_external_kill(code):
        return "external-kill"  # recorded before a kill had a kind of its own
    return kind if isinstance(kind, str) and kind in _TERMINATION_KINDS else None


def _classification_termination_kind(
    *,
    returncode: int | None,
    timed_out: bool,
    observation: Mapping[str, object] | None,
) -> str:
    """Resolve how a dead test unit terminated.

    A runner-owned typed timeout is authoritative: the watchdog observed the hang
    directly, so it wins over any incidental exit code. Otherwise the structured
    observation wins over the bare return code; the bare code resolves last, with
    NTSTATUS detection deliberately platform-independent (a POSIX exit code can
    never have the top two bits set, so there is no ambiguity to gate on).
    """
    if timed_out:
        return "timeout"
    obs_kind = _observation_termination_kind(observation)
    if obs_kind is not None:
        return obs_kind
    if returncode is None:
        return "unknown"
    if is_external_kill(returncode):
        return "external-kill"
    if returncode < 0:
        return "signal"
    if _is_windows_crash_code(returncode):
        return "exception"
    return "exit"


_CLOSING_TEXTS = {
    "C_Finalize": "in C_Finalize",
    "unload": "while the module was unloaded",
    "unloaded": "after the module was unloaded",
    "exit": "while the process ended",
}


def closing_text(observation: Mapping[str, object] | None) -> str | None:
    """Where a process died that had no test left, or None."""
    return _CLOSING_TEXTS.get(str((observation or {}).get("closing")))


def _termination_summary(
    kind: str,
    target: str,
    returncode: int | None,
    observation: Mapping[str, object] | None,
    calls: str = "",
) -> str:
    """One human-facing summary per termination kind; never a crash description
    for a non-crash kind."""
    termination: Mapping[str, object] | None = None
    if isinstance(observation, Mapping):
        raw = observation.get("termination")
        termination = raw if isinstance(raw, Mapping) else None

    def _obs_int(key: str) -> int | None:
        value = termination.get(key) if termination is not None else None
        return value if isinstance(value, int) else None

    where = closing_text(observation)
    if kind == "timeout" and observation is not None and observation.get("after_tests") is True:
        return (
            f"{target}: process timed out while it closed, after its last test had ended "
            f"({where or 'C_Finalize, library unload or process exit did not return'})"
        )
    calls = calls or calls_text((observation or {}).get("running"))
    closing = f" in {calls}" if calls else ""
    if where:
        closing = f" {where}, after its last test had ended"
    if kind == "timeout":
        return (
            f"{target}: process timed out{closing} without completing -- completion and "
            "progress unknown (typed runner timeout)"
        )
    if kind == "signal":
        name: object = termination.get("signal_name") if termination is not None else None
        if not isinstance(name, str) or not name:
            fallback = _obs_int("raw_code") if termination is not None else returncode
            name = _crash_detail_name(fallback)
        return f"{target}: process crashed with {name}{closing}"
    if kind == "exception":
        status = _obs_int("windows_status")
        name = _crash_detail_name(status if status is not None else returncode)
        return f"{target}: process crashed with Windows exception {name}{closing}"
    if kind == "abrupt_exit":
        raw = _obs_int("raw_code")
        code = raw if raw is not None else returncode
        suffix = f" (exit code {code})" if isinstance(code, int) else ""
        if "::" not in target:  # nothing says that a test was running
            where = calls or "a call or while it was closed or unloaded"
            return f"{target}: the module ended the process{suffix}, in {where}"
        where = calls or "the call"
        return f"{target}: process terminated itself from inside {where}{suffix} without returning"
    if kind == "external-kill":
        code = _obs_int("raw_code") if termination is not None else returncode
        return (
            f"{target}: process was {external_kill_text(code)} -- completion and progress "
            f"unknown ({external_kill_cause(code)})"
        )
    if kind == "exit":
        raw = _obs_int("raw_code")
        code = raw if raw is not None else returncode
        suffix = f" (code {code})" if isinstance(code, int) else ""
        return (
            f"{target}: process exited{suffix} without completing -- completion "
            "and progress unknown"
        )
    return f"{target}: process termination unknown -- completion and progress unknown"


def crash_classification(
    *,
    returncode: int | None,
    target: str,
    timed_out: bool = False,
    observation: Mapping[str, object] | None = None,
    calls: str = "",
) -> dict[str, object]:
    """Build a Classification-shaped dict for a dead test unit (process is dead, so
    this is produced runner/report-side, not via classify()).

    The termination kind determines the verdict (P11C-0198-012): signals, Windows
    exceptions, and abrupt self-termination are ``crash`` evidence; a typed
    timeout, an external kill, an ordinary exit, and an unknown termination are
    FAIL/HIGH ``probe_incomplete`` -- the measurement is missing and attribution
    is unresolved, so the summary never describes them as a crash and no CKR is
    fabricated. Detail shapes are unchanged (observation / mode / signal): the
    grouping key derives the termination from them (report/extract.py).

    ``calls`` names the call in which it ended, if ``observation`` does not.
    """
    kind = _classification_termination_kind(
        returncode=returncode, timed_out=timed_out, observation=observation
    )
    reason = "crash" if kind in _CRASH_EVIDENCE_KINDS else "probe_incomplete"
    if observation is not None:
        detail: dict[str, object] = {"observation": dict(observation)}
    elif timed_out:
        detail = {"mode": "timeout"}
    else:
        detail = {"signal": _crash_detail_name(returncode), "returncode": returncode}
    return {
        "schema": 1,
        "reason": reason,
        "outcome": "fail",
        "severity": "HIGH",
        "kind": None,
        "label": target,
        "summary": _termination_summary(kind, target, returncode, observation, calls),
        "operation": None,
        "mechanism": None,
        "expected_ckr": None,
        "actual_ckr": None,
        "spec_ref": "",
        "source": None,
        "vector_id": None,
        "detail": detail,
    }


def _maybe_set_crash_journal(run_env: dict[str, str], unit: str) -> None:
    """Opt-in: give the unit's subprocess a per-unit CK_RV crash journal.

    Off unless ``PKCS11_CHECK_RV_TRACE_JOURNAL_DIR`` is set (per-call flush has a
    cost, so it is not on by default). When set, a crash leaves the dying C_*
    call on disk under that dir; ``pkcs11-check crash-calls <dir>`` summarizes it.
    The ``{pid}`` placeholder is expanded by the child (``raw.api._journal_path``)
    so concurrent subprocesses don't collide.
    """
    journal_dir = run_env.get("PKCS11_CHECK_RV_TRACE_JOURNAL_DIR")
    if not journal_dir:
        return
    from pkcs11_check.core.crash_journal import unit_journal_slug

    Path(journal_dir).mkdir(parents=True, exist_ok=True)
    run_env["PKCS11_CHECK_RV_TRACE_JOURNAL"] = str(
        Path(journal_dir) / f"{unit_journal_slug(unit)}-{{pid}}.jsonl"
    )


def _identify_crash_culprit_from_records(
    records: Iterable[Mapping[str, Any]],
) -> tuple[str | None, list[str]]:
    """Identify crash culprit and completed tests from already-loaded records.

    Returns ``(culprit_nodeid, list_of_completed_nodeids)``.
    *culprit* is the nodeid that has ``setup`` started but no ``teardown``
    completed - i.e. the test that was running when the process crashed.
    Returns ``(None, completed_list)`` if every test finished cleanly.

    Takes records (already filtered to dicts by ``_load_report_log_records``)
    so a caller that also needs the per-test detail can parse the JSONL once
    and feed both this and ``_build_detail_from_report_records``.
    """
    phases: dict[str, set[str]] = {}
    for rec in records:
        _record_crash_phase(phases, rec)

    return _crash_culprit_from_phases(phases)


def _record_crash_phase(
    phases: dict[str, set[str]],
    rec: Mapping[str, Any],
) -> None:
    """Track pytest phase progress for crash culprit identification."""
    report_type = rec.get("$report_type", "TestReport")
    if report_type not in ("TestReport", CUT_OFF_TYPE):
        return
    nodeid = rec.get("nodeid", "")
    # A test that was running when its process ended had started its setup.
    when = "setup" if report_type == CUT_OFF_TYPE else rec.get("when", "")
    if not isinstance(nodeid, str) or not nodeid:
        return
    if not when:
        return
    # Tuple membership uses equality, never hashing, so unhashable phases
    # (list/dict from a corrupt log) land here instead of aborting report
    # writing on the crash path. Unknown phases keep the node's log
    # position exactly as before (culprit selection scans in insertion
    # order) but record no phase signal.
    if when not in ("setup", "call", "teardown"):
        phases.setdefault(nodeid, set())
        return
    phases.setdefault(nodeid, set()).add(when)


def _crash_culprit_from_phases(phases: Mapping[str, set[str]]) -> tuple[str | None, list[str]]:
    """Return the unfinished setup node and completed tests from phase state."""
    completed: list[str] = []
    culprit: str | None = None
    for nid, ph in phases.items():
        if "teardown" in ph:
            completed.append(nid)
        elif "setup" in ph and culprit is None:
            culprit = nid

    return culprit, completed


def _identify_crash_culprit(jsonl_path: Path) -> tuple[str | None, list[str]]:
    """Identify crash culprit and completed tests from a partial JSONL file.

    Thin path wrapper over :func:`_identify_crash_culprit_from_records`.
    """
    return _identify_crash_culprit_from_records(_iter_report_log_records(jsonl_path))


def _read_jsonl_results(jsonl_path: Path) -> dict[str, Any] | None:
    """Read a pytest-reportlog JSONL file and return per-test outcomes.

    Returns ``{"counts": {...}, "tests": [...]}`` where ``tests`` contains
    only non-passing entries (failed, xfailed, xpassed, error).
    Returns ``None`` if the file is missing or empty.
    """
    return _build_detail_from_report_records(_iter_report_log_records(jsonl_path))


def _analyze_report_jsonl(
    jsonl_path: Path,
    *,
    state_file: Path | None = None,
    unit: str | None = None,
) -> tuple[dict[str, Any] | None, str | None, list[str], int | None]:
    """Stream a report JSONL once to build detail, crash progress, and optional cache."""
    if (state_file is None) != (unit is None):
        raise ValueError("state_file and unit must be provided together")

    phases: dict[str, set[str]] = {}
    completion = _SessionCompletionTracker()
    cache_path = _report_record_cache_path(state_file, unit) if state_file and unit else None
    tmp_path = cache_path.with_suffix(".jsonl.tmp") if cache_path is not None else None
    wrote_cache = False

    def iter_records(cache_fh: Any | None = None) -> Iterable[dict[str, Any]]:
        nonlocal wrote_cache
        for record in _iter_report_log_records(jsonl_path, on_invalid=completion.invalidate):
            _record_crash_phase(phases, record)
            completion.observe(record)
            if cache_fh is not None:
                cache_fh.write(json.dumps(record) + "\n")
                wrote_cache = True
            yield record

    if cache_path is None or tmp_path is None:
        detail = _build_detail_from_report_records(iter_records())
        culprit, completed = _crash_culprit_from_phases(phases)
        return detail, culprit, completed, completion.single_exitstatus

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with tmp_path.open("w", encoding="utf-8") as out_fh:
            detail = _build_detail_from_report_records(iter_records(out_fh))
        if wrote_cache:
            replace_when_free(tmp_path, cache_path)
        else:
            tmp_path.unlink(missing_ok=True)
            cache_path.unlink(missing_ok=True)
        culprit, completed = _crash_culprit_from_phases(phases)
        return detail, culprit, completed, completion.single_exitstatus
    finally:
        tmp_path.unlink(missing_ok=True)
