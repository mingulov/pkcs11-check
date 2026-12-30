"""Run-state persistence, policy/state fingerprints, and resume selection.

Moved verbatim from file_runner.py (god-module split, 2026-07-17).
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path
from typing import Any

from pkcs11_check.core import process_log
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
from pkcs11_check.core._secrets import SECRET_ARGV_FLAGS, redact_secret_args
from pkcs11_check.core.call_counters import ISOLATION_ENV, RUN_ID_ENV
from pkcs11_check.core.changed_pins import ACCEPTED_ENV as PIN_ACCEPTED_ENV
from pkcs11_check.core.changed_pins import FOLDER_ENV as PIN_FOLDER_ENV
from pkcs11_check.core.collection_errors import collection_failure_sidecar_path
from pkcs11_check.core.moved_tests import MovedTestsError, shipped_moved_tests
from pkcs11_check.core.preflight import (
    PREFLIGHT_EVIDENCE_ENV,
    load_manifest,
    preflight_evidence_path_for_state,
)
from pkcs11_check.core.second_token import (
    OTHER_PIN_ENV,
    OTHER_SLOT_ENV,
    OTHER_SO_PIN_ENV,
    SECOND_TOKEN_ENV,
    identity_in,
)
from pkcs11_check.provenance import known_run_ids, versions_used

# The fingerprint detects when the run's effective configuration changed, so
# stale resume/policy state is not reused. By default it covers the framework's
# own env namespaces only. A provider exposes its token/config through its own
# env vars, so point PKCS11_CHECK_FINGERPRINT_ENV_PREFIXES (and, rarely,
# PKCS11_CHECK_FINGERPRINT_ENV_KEYS) at any extra prefixes/keys to have that
# provider's configuration invalidate the fingerprint too. Both accept a comma-
# or whitespace-separated list.
_FINGERPRINT_ENV_PREFIXES_ENV = "PKCS11_CHECK_FINGERPRINT_ENV_PREFIXES"

_FINGERPRINT_ENV_KEYS_ENV = "PKCS11_CHECK_FINGERPRINT_ENV_KEYS"

_DEFAULT_FINGERPRINT_ENV_KEYS = ("P11TEST_PIN", "P11TEST_SO_PIN")

_DEFAULT_FINGERPRINT_ENV_PREFIXES = ("P11TEST_", "PKCS11_")

_REDACTED_ENV_KEYS = {
    "P11TEST_PIN",
    "P11TEST_SO_PIN",
    OTHER_PIN_ENV,
    OTHER_SO_PIN_ENV,
    "P11TEST_WRAP_KEY_VALUE",
}

#: Ends of names whose values are secrets, also of variables that another tool reads.
_SECRET_NAME_ENDS = (
    *("PIN", "PASSWORD", "PASSPHRASE", "SECRET", "KEY_VALUE"),
    *("_PASS", "_PASSWD", "_PWD", "_PSK", "_API_KEY"),
)

# The --isolation flag value rides os.environ from test_cmd to the runner (fw#73):
# it matches the PKCS11_ fingerprint prefix but is a plumbing detail, not run
# configuration. Ignored on both fingerprints so start/mid-run/pre-fw#73
# fingerprints are identical and policy write (seeded) matches policy read
# (pre-seed at discovery time). The per-invocation run id rides the same
# bridge and is ignored for the same reason: a fresh id per invocation MUST
# NOT invalidate resume (every resume round seeds a new one).
# Counter-durability plumbing (rc2 Task 3): the evidence home and the
# per-launch identity ride os.environ like the run id above. Ignored on both
# fingerprints: engaging durability (or resuming with a different launch
# identity) must not invalidate resume or policy state. The retained
# preflight evidence path (rc2 Task 4) joins them: it names a run artifact,
# not run configuration.
_COUNTERS_IGNORED_ENV_KEYS = frozenset(
    {
        "PKCS11_CHECK_COUNTERS_DIR",
        "PKCS11_CHECK_COUNTERS_UNIT",
        "PKCS11_CHECK_COUNTERS_ATTEMPT",
        "PKCS11_CHECK_COUNTERS_ROLE",
        PREFLIGHT_EVIDENCE_ENV,
        process_log.FOLDER_ENV,  # a new one in each run
    }
)

_POLICY_IGNORED_ENV_KEYS = {
    # CI4 attempt identity rides the env bridge like the run id; the
    # binding itself is carried explicitly in the state fingerprint.
    "PKCS11_CHECK_ATTEMPT_ID",
    "P11TEST_ISOLATION",
    "P11TEST_MAX_CRASHES_PER_FILE",
    "P11TEST_POLICY_FILE",
    "P11TEST_RESUME",
    "P11TEST_STATE_FILE",
    "P11TEST_STOP_ON_FAILURE",
    # Derived from the checkout, not operator-selected: committing between a run
    # and its resume must not invalidate the state file.
    "PKCS11_CHECK_FRAMEWORK_VERSION",
    ISOLATION_ENV,
    RUN_ID_ENV,
    PIN_FOLDER_ENV,  # a new one in each run, as the run id
    SECOND_TOKEN_ENV,  # known only after the preflight; the selection itself is compared
    PIN_ACCEPTED_ENV,  # what this run has seen
    *_COUNTERS_IGNORED_ENV_KEYS,
}

# Same exclusion for the resume-validation fingerprint: resuming across
# framework versions was always allowed, and the version pin must not newly
# forbid it (the report names each version that ran tests, see `versions_used`).
# The run id joins it for the same reason as above: resume across run ids is
# the normal case (each CLI invocation seeds a fresh one), not a config change.
_STATE_IGNORED_ENV_KEYS = frozenset(
    {
        "PKCS11_CHECK_FRAMEWORK_VERSION",
        "PKCS11_CHECK_ATTEMPT_ID",
        "P11TEST_RESUME",  # set for the second run only
        ISOLATION_ENV,
        RUN_ID_ENV,
        PIN_FOLDER_ENV,
        SECOND_TOKEN_ENV,
        PIN_ACCEPTED_ENV,
        *_COUNTERS_IGNORED_ENV_KEYS,
    }
)


def _recovery_attempts_path(path: Path) -> Path:
    return path.with_name(f"{path.name}.recovery.jsonl")


def state_derived_sibling_paths(state_file: Path) -> tuple[tuple[Path, str], ...]:
    """Fixed per-run files derived from a state path, with display labels.

    Each entry comes from the helper that owns that file (never a
    hardcoded suffix here), so the list cannot drift from the writers.
    Used by admission checks that must not let another output alias
    resume evidence (DX1). Nonce/unit-keyed derivatives (fresh counters
    dirs, per-unit supplements) are not enumerable and stay out.
    """
    return (
        (_recovery_attempts_path(state_file), "recovery journal"),
        (collection_failure_sidecar_path(state_file), "collection journal"),
        (preflight_evidence_path_for_state(state_file), "preflight counter journal"),
    )


def _load_recovery_attempt_sidecar(path: Path) -> list[dict[str, Any]]:
    """Load and validate pending recovery archives before applying any of them."""
    sidecar = _recovery_attempts_path(path)
    if not sidecar.exists():
        return []
    attempts: list[dict[str, Any]] = []
    try:
        lines = sidecar.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read recovery sidecar {sidecar}: {exc}") from exc
    for line_number, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            continue
        try:
            wrapper = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"malformed recovery sidecar {sidecar} at line {line_number}") from exc
        if not isinstance(wrapper, dict) or wrapper.get("$report_type") != "RecoveryAttempt":
            raise ValueError(
                f"invalid recovery sidecar {sidecar} at line {line_number}: "
                "expected RecoveryAttempt wrapper"
            )
        attempt = wrapper.get("attempt")
        if not isinstance(attempt, dict):
            raise ValueError(
                f"invalid recovery sidecar {sidecar} at line {line_number}: "
                "attempt must be an object"
            )
        target = attempt.get("target")
        if not isinstance(target, str) or not target:
            raise ValueError(
                f"invalid recovery sidecar {sidecar} at line {line_number}: "
                "attempt target is required"
            )
        if wrapper.get("target", target) != target:
            raise ValueError(
                f"invalid recovery sidecar {sidecar} at line {line_number}: "
                "wrapper and attempt targets differ"
            )
        if attempt.get("reason") != "daemon-recovery-requeue":
            raise ValueError(
                f"invalid recovery sidecar {sidecar} at line {line_number}: "
                "unexpected attempt reason"
            )
        if (
            not isinstance(attempt.get("status"), str)
            or type(attempt.get("returncode")) is not int
            or type(attempt.get("completion_verified")) is not bool
            or type(attempt.get("attempt")) is not int
            or attempt["attempt"] < 1
            or not isinstance(attempt.get("records"), list)
        ):
            raise ValueError(
                f"invalid recovery sidecar {sidecar} at line {line_number}: "
                "incomplete attempt fields"
            )
        attempts.append(dict(attempt))
    return attempts


def _recovery_attempt_key(attempt: Mapping[str, Any]) -> str:
    return json.dumps(attempt, sort_keys=True, separators=(",", ":"))


def _reconcile_recovery_attempts(
    path: Path,
    state: FileRunState,
    sidecar_attempts: list[dict[str, Any]],
    *,
    look_only: bool = False,
) -> None:
    if not sidecar_attempts:
        return
    known = {_recovery_attempt_key(attempt) for attempt in state.attempt_history}
    targets: set[str] = set()
    for attempt in sidecar_attempts:
        key = _recovery_attempt_key(attempt)
        if key not in known:
            state.attempt_history.append(attempt)
            known.add(key)
        target = attempt["target"]
        targets.add(target)

        event = attempt.get("recovery_event")
        if not isinstance(event, Mapping):
            continue
        event_key = _recovery_attempt_key(event)
        if any(_recovery_attempt_key(existing) == event_key for existing in state.recovery_events):
            continue
        state.recovery_events.append(dict(event))

    state.results[:] = [result for result in state.results if result.target not in targets]
    state.process_observations[:] = [
        observation
        for observation in state.process_observations
        if not isinstance(observation, Mapping)
        or not any(
            str(observation.get("target", "")) == target
            or str(observation.get("parent_nodeid", "") or "").startswith(f"{target}::")
            for target in targets
        )
    ]
    for target in targets:
        state.report_records_by_unit.pop(target, None)
        if not look_only:
            _delete_unit_report_record_cache(path, target)


def _load_sizes(raw: object) -> dict[str, int]:
    if not isinstance(raw, dict):
        return {}
    return {unit: size for unit, size in raw.items() if type(size) is int}


def _load_dead_tests(raw: object) -> dict[str, dict[str, Any]]:
    """Read the remembered crashes and hangs; a damaged part is left out."""
    found: dict[str, dict[str, Any]] = {}
    for unit, saved in raw.items() if isinstance(raw, dict) else ():
        if not isinstance(saved, dict):
            continue
        tests, counts = saved.get("tests"), saved.get("counts")
        if isinstance(tests, list) and isinstance(counts, dict):
            found[unit] = {
                **saved,
                "tests": [
                    entry
                    for entry in tests
                    if isinstance(entry, dict)
                    and isinstance(entry.get("nodeid"), str)
                    and isinstance(entry.get("outcome"), str)
                ],
                "counts": {key: n for key, n in counts.items() if type(n) is int and n >= 0},
            }
    return found


def _load_data_used(raw: Any, *, has_results: bool) -> dict[str, list[str | None]] | None:
    if not isinstance(raw, dict):
        return None if has_results else {}
    return {
        str(name): [commit if isinstance(commit, str) else None for commit in commits]
        for name, commits in raw.items()
        if isinstance(commits, list)
    }


def _load_versions_used(raw: Any, *, has_results: bool) -> list[dict[str, Any] | None] | None:
    if not isinstance(raw, list):
        return None if has_results else []
    return versions_used({"used_versions": raw})


def load_run_state(path: Path, *, look_only: bool = False) -> FileRunState | None:
    """Load a resumable runner state from disk.

    A run also removes the record caches of the attempts that its recovery journal
    supersedes. With ``look_only`` no file is changed.
    """
    if not path.exists() or path.is_dir():
        return None

    raw = json.loads(path.read_text(encoding="utf-8"))
    results = [
        FileRunResult(
            **(
                {**item, "completion_verified": False}
                # Codes of pytest itself, unless the module ended the process with one of them.
                if item.get("returncode") in {2, 3, 4} and item.get("status") != "crashed"
                else item
            )
        )
        for item in raw.get("results", [])
    ]
    for result in results:
        seconds = result.duration_s
        if not (
            isinstance(result.target, str)
            and isinstance(result.status, str)
            and isinstance(seconds, (int, float))
            and not isinstance(seconds, bool)
        ):
            raise ValueError("a result has a target, a status or a time of the wrong type")
    report_records_by_unit: dict[str, list[dict[str, Any]]] = {}
    raw_records = raw.get("report_records_by_unit", {})
    if isinstance(raw_records, dict):
        for unit, records in raw_records.items():
            if not isinstance(unit, str) or not isinstance(records, list):
                continue
            parsed_records = [record for record in records if isinstance(record, dict)]
            if parsed_records:
                report_records_by_unit[unit] = parsed_records
    raw_observations = raw.get("process_observations", [])
    observations_well_formed = isinstance(raw_observations, list) and all(
        isinstance(observation, dict) for observation in raw_observations
    )
    process_observations = (
        [dict(observation) for observation in raw_observations if isinstance(observation, dict)]
        if isinstance(raw_observations, list)
        else []
    )
    raw_attempt_history = raw.get("attempt_history", [])
    attempt_history = (
        [dict(attempt) for attempt in raw_attempt_history if isinstance(attempt, Mapping)]
        if isinstance(raw_attempt_history, list)
        else []
    )
    raw_recovery_events = raw.get("recovery_events", [])
    recovery_events = (
        [dict(event) for event in raw_recovery_events if isinstance(event, Mapping)]
        if isinstance(raw_recovery_events, list)
        else []
    )
    raw_counters_dir = raw.get("counters_dir")
    raw_module_snapshot = raw.get("module_snapshot")
    raw_run_started = raw.get("run_started_at")
    raw_run_segments = raw.get("run_segments", [])
    run_segments: list[dict[str, Any]] = []
    if isinstance(raw_run_segments, list):
        for segment in raw_run_segments:
            if not isinstance(segment, Mapping):
                continue
            wall = segment.get("wall_seconds")
            if (
                isinstance(segment.get("started_at"), str)
                and segment["started_at"]
                and isinstance(segment.get("finished_at"), str)
                and segment["finished_at"]
                and isinstance(wall, (int, float))
                and not isinstance(wall, bool)
                and wall >= 0
            ):
                run_segments.append(dict(segment))
    units, chosen = raw.get("units", []), (raw.get("choice") or {}).get("files") or []
    for name, value in (("units", units), ("choice.files", chosen)):
        if not isinstance(value, list) or not all(isinstance(each, str) for each in value):
            raise ValueError(f"{name} is no list of names")
    state = FileRunState(
        units=list(units),
        fingerprint=str(raw.get("fingerprint", "")),
        results=results,
        report_records_by_unit=report_records_by_unit,
        process_observations=process_observations,
        process_observations_complete=(
            "process_observations" in raw
            and raw.get("process_observations_complete") is True
            and observations_well_formed
        ),
        dead_tests=_load_dead_tests(raw.get("dead_tests")),
        interrupted=_load_sizes(raw.get("interrupted")),
        attempt_history=attempt_history,
        recovery_events=recovery_events,
        counters_dir=raw_counters_dir if isinstance(raw_counters_dir, str) else None,
        module_snapshot=dict(raw_module_snapshot)
        if isinstance(raw_module_snapshot, Mapping)
        else None,
        run_started_at=raw_run_started
        if isinstance(raw_run_started, str) and raw_run_started
        else None,
        run_segments=run_segments,
        data_used=_load_data_used(raw.get("data_used"), has_results=bool(results)),
        run_ids=known_run_ids(raw.get("run_ids")),
        versions_used=_load_versions_used(raw.get("versions_used"), has_results=bool(results)),
        choice=dict(raw_choice) if isinstance(raw_choice := raw.get("choice"), Mapping) else None,
        output_names=[str(name) for name in raw.get("output_names", [])],
    )
    _reconcile_recovery_attempts(
        path, state, _load_recovery_attempt_sidecar(path), look_only=look_only
    )
    return state


def _result_payload(result: FileRunResult) -> dict[str, Any]:
    payload = asdict(result)
    if not result.cut_off:
        del payload["cut_off"]  # keeps an ordinary state file readable for older versions
    return payload


def save_run_state(path: Path, state: FileRunState) -> None:
    """Persist the current runner state to disk.

    ``save_run_state`` is called once per completed unit (plus extra times on
    crash/timeout escalation), so its cost is paid ~N times over a full run.
    We deliberately do NOT serialize ``state.report_records_by_unit`` here:
    those per-test JSONL records are already persisted authoritatively as
    per-unit shards under ``<state>.report-records/`` (written by
    ``_write_unit_report_record_cache``) and the end-of-run merge always reads
    them back from those shards. Embedding the records in state.json made the
    payload grow to hundreds of MB and turned the per-unit save into an O(n^2)
    re-serialization (~14 min on a full slow-module round) for data that is never
    the sole source of truth. The in-memory dict is retained only as a
    legacy/debug inline-state fallback; normal runs reconstruct records from
    the shards (and the prior report.jsonl on resume).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "fingerprint": state.fingerprint,
        "units": state.units,
        "results": [_result_payload(result) for result in state.results],
        "process_observations": state.process_observations,
        "process_observations_complete": state.process_observations_complete,
        "attempt_history": state.attempt_history,
        "recovery_events": state.recovery_events,
    }
    if state.dead_tests:
        payload["dead_tests"] = state.dead_tests
    if state.interrupted:
        payload["interrupted"] = state.interrupted
    if state.data_used is not None:
        payload["data_used"] = state.data_used
    if state.run_ids:
        payload["run_ids"] = state.run_ids
    if state.versions_used is not None:
        payload["versions_used"] = state.versions_used
    if state.choice is not None:
        payload["choice"] = state.choice
    if state.output_names:
        payload["output_names"] = state.output_names
    if state.counters_dir is not None:
        payload["counters_dir"] = state.counters_dir
    if state.module_snapshot is not None:
        payload["module_snapshot"] = state.module_snapshot
    if state.run_started_at is not None:
        payload["run_started_at"] = state.run_started_at
    if state.run_segments:
        payload["run_segments"] = state.run_segments
    if os.environ.get("PKCS11_CHECK_STATE_INLINE_RECORDS") == "1":
        # Opt-in legacy/debug behavior: embed the per-unit report records inline.
        # This is the O(n^2) re-serialization the default path deliberately
        # avoids (records already live in per-unit shards). Retained only as an
        # escape hatch for offline state inspection and for A/B perf measurement;
        # it is OFF by default and never needed for resume.
        payload["report_records_by_unit"] = state.report_records_by_unit
    # F19: atomic write — a kill mid-write must not corrupt state.json (resume
    # would then fail loudly on a truncated file). Same tmp+replace idiom as
    # collection_errors / merge; os.replace is atomic on one filesystem.
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    try:
        tmp_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        replace_when_free(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)
    _recovery_attempts_path(path).unlink(missing_ok=True)


def _manifest_digest(pytest_args: list[str]) -> str | None:
    manifest_path = _extract_option_value(pytest_args, "--p11-manifest")
    if manifest_path is None:
        return None

    path = Path(manifest_path)
    if not path.exists():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_available_mechanisms(pytest_args: list[str]) -> frozenset[str] | None:
    """Load mechanism names from the manifest referenced by --p11-manifest.

    Returns a frozenset containing both 'CKM_AES_CBC' and 'AES_CBC' forms,
    or None if no manifest is available.
    """
    manifest_path = _extract_option_value(pytest_args, "--p11-manifest")
    if manifest_path is None:
        return None
    path = Path(manifest_path)
    if not path.exists():
        return None
    try:
        manifest = load_manifest(path)
    except Exception:  # noqa: BLE001
        return None
    if manifest.status != "ok":
        return None
    names: set[str] = set()
    for mech in manifest.mechanisms:
        names.add(mech)
        if mech.startswith("CKM_"):
            names.add(mech[4:])
    return frozenset(names)


# M-12: the snapshot allowlist derives its secret half from the central
# SECRET_ARGV_FLAGS policy, so a future secret flag snapshots redacted
# instead of being hand-added (possibly raw) or silently dropped.
_SNAPSHOT_PLAINTEXT_FLAGS = frozenset(
    {
        "--p11-module",
        "--p11-interface",
        "--p11-slot",
        "--p11-manifest",
    }
)
_SNAPSHOT_VALUE_FLAGS = _SNAPSHOT_PLAINTEXT_FLAGS | SECRET_ARGV_FLAGS


def _snapshot_value(flag: str, value: str) -> str:
    if flag in SECRET_ARGV_FLAGS:
        return "<redacted>"
    if flag == "--p11-manifest":
        return "<manifest>"
    return value


def _backend_args_snapshot(pytest_args: list[str]) -> list[str]:
    args: list[str] = []
    skip_next = False
    for index, arg in enumerate(pytest_args):
        if skip_next:
            skip_next = False
            continue

        if arg in _SNAPSHOT_VALUE_FLAGS:
            value = pytest_args[index + 1] if index + 1 < len(pytest_args) else ""
            args.extend([arg, _snapshot_value(arg, value)])
            skip_next = True
            continue

        if any(arg.startswith(f"{option}=") for option in _SNAPSHOT_VALUE_FLAGS):
            option, value = arg.split("=", 1)
            args.append(f"{option}={_snapshot_value(option, value)}")
            continue

        if arg == "--p11-destructive":
            args.append(arg)

    return args


def build_policy_fingerprint(pytest_args: list[str], env: Mapping[str, str] | None = None) -> str:
    """Build a stable backend fingerprint for adaptive isolation policy."""
    module_snapshot = None
    module_path = _extract_option_value(pytest_args, "--p11-module")
    if module_path is not None:
        module_snapshot = _path_snapshot(module_path)

    payload = json.dumps(
        {
            "backend_args": _backend_args_snapshot(pytest_args),
            "env": _fingerprint_env(env or os.environ, ignored_keys=_POLICY_IGNORED_ENV_KEYS),
            "manifest_digest": _manifest_digest(pytest_args),
            "module": module_snapshot,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


#: Read size for content digests. Provider modules are a few MB at most.
_DIGEST_CHUNK = 1 << 20


def _content_digest(path: Path) -> str:
    """SHA-256 of the file's bytes, or a sentinel if it cannot be read."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(_DIGEST_CHUNK), b""):
                digest.update(chunk)
    except OSError:
        # Unreadable is itself a state change worth invalidating a resume on, and it must
        # not collide with any real digest.
        return "unreadable"
    return digest.hexdigest()


def _path_snapshot(path_str: str) -> dict[str, int | str] | None:
    path = Path(path_str)
    if not path.exists():
        return None

    stat = path.stat()
    return {
        "path": str(path.resolve()),
        "size": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
        # size+mtime_ns alone is NOT an identity. Filesystem timestamp granularity is
        # coarse enough that consecutive writes share one mtime_ns -- measured on Windows,
        # where five back-to-back writes to the same path produced a single identical
        # st_mtime_ns -- so swapping in a different provider module of the same size was
        # invisible here. Resume would then merge results from two different modules into
        # one report and call it a continuation, which for a conformance tool means
        # attributing one module's findings to another. Hash the bytes instead.
        "sha256": _content_digest(path),
    }


def _fingerprint_units(units: list[str]) -> list[dict[str, int | str]]:
    snapshots: list[dict[str, int | str]] = []
    seen: set[str] = set()
    for unit in units:
        file_part = unit.split("::", 1)[0]
        snapshot = _path_snapshot(file_part)
        if snapshot is None:
            continue
        path_key = str(snapshot["path"])
        if path_key in seen:
            continue
        snapshots.append(snapshot)
        seen.add(path_key)
    return snapshots


def _split_env_list(value: str | None) -> tuple[str, ...]:
    """Parse a comma- or whitespace-separated env value into a tuple of tokens."""
    if not value:
        return ()
    return tuple(value.replace(",", " ").split())


def _fingerprint_env_selectors(
    env: Mapping[str, str],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (exact_keys, prefixes) to fingerprint: framework-generic defaults
    plus any provider-specific selectors registered via the extension env vars."""
    keys = _DEFAULT_FINGERPRINT_ENV_KEYS + _split_env_list(env.get(_FINGERPRINT_ENV_KEYS_ENV))
    prefixes = _DEFAULT_FINGERPRINT_ENV_PREFIXES + _split_env_list(
        env.get(_FINGERPRINT_ENV_PREFIXES_ENV)
    )
    return keys, prefixes


def _fingerprint_env(
    env: Mapping[str, str], *, ignored_keys: set[str] | frozenset[str] = frozenset()
) -> dict[str, str]:
    keys, prefixes = _fingerprint_env_selectors(env)
    snapshot: dict[str, str] = {}
    for key in sorted(env):
        if key in ignored_keys:
            continue
        if key in keys or key.startswith(prefixes):
            if key in _REDACTED_ENV_KEYS or key.upper().endswith(_SECRET_NAME_ENDS):
                snapshot[key] = "<set>" if env[key] else "<unset>"
            elif key == OTHER_SLOT_ENV and not env[key].isdigit():
                # A URI: the file must tell two of them apart without a serial number.
                snapshot[key] = hashlib.sha256(env[key].encode("utf-8", "replace")).hexdigest()
            else:
                snapshot[key] = env[key]
    return snapshot


class StateFingerprintMismatchError(ValueError):
    """Resume refused: the state file belongs to a different isolated run.

    A ValueError subclass (existing handlers and message assertions keep
    working); the distinct type lets the CLI quarantine the refused run's
    evidence scope instead of treating it as an ordinary runner failure
    (B1/R4-2).
    """


def build_state_fingerprint(
    units: list[str],
    pytest_args: list[str],
    env: Mapping[str, str] | None = None,
    *,
    baseline_fingerprint: str | None = None,
    selection_batch_id: str | None = None,
    selection_digest: str | None = None,
    shard_identity: Mapping[str, Any] | None = None,
) -> str:
    """Build a stable fingerprint for resume validation.

    ``shard_identity`` (CI4 binding payload) is included only when a
    binding exists, so legacy fingerprints are byte-identical."""
    manifest_digest = _manifest_digest(pytest_args)
    # Secrets first (central policy: values must not invalidate resume), then
    # manifest paths (stability across renames — a different reason, kept local).
    redacted_args = redact_secret_args(pytest_args)
    stable_args: list[str] = []
    redact_next = False
    for arg in redacted_args:
        if redact_next:
            stable_args.append("<redacted>")
            redact_next = False
            continue
        if arg.startswith("--p11-manifest="):
            stable_args.append("--p11-manifest=<manifest>")
            continue
        stable_args.append(arg)
        if arg == "--p11-manifest":
            redact_next = True
    redacted_args = stable_args

    module_snapshot = None
    module_path = _extract_option_value(pytest_args, "--p11-module")
    if module_path is not None:
        module_snapshot = _path_snapshot(module_path)

    payload_obj: dict[str, Any] = {
        "baseline_fingerprint": baseline_fingerprint,
        "env": _fingerprint_env(env or os.environ, ignored_keys=_STATE_IGNORED_ENV_KEYS),
        "manifest_digest": manifest_digest,
        "module": module_snapshot,
        "pytest_args": redacted_args,
        "selection_batch_id": selection_batch_id,
        "selection_digest": selection_digest,
        "unit_files": _fingerprint_units(units),
        "units": units,
    }
    if shard_identity is not None:
        payload_obj["shard"] = dict(shard_identity)
    # A digest. The place of the token may change, for example when a reader is plugged in.
    if (second := identity_in((env or os.environ).get(SECOND_TOKEN_ENV))) is not None:
        payload_obj["second_token"] = second
    payload = json.dumps(
        payload_obj,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def moved_units_hint(units: list[str]) -> str:
    """Name the units of a saved run whose test file has moved since, or return nothing."""
    try:
        moved = shipped_moved_tests()
    except MovedTestsError:
        return ""
    places = {}
    for unit in units:
        path = unit.partition("::")[0]
        # A file that is still there has not moved, whatever its name is.
        if (new := moved.new_nodeid(path)) is not None and not Path(path).exists():
            places[path] = new
    if not places:
        return ""
    names = [f"{old} is now {new}" for old, new in places.items()]
    more = f" and {len(names) - 5} more" if len(names) > 5 else ""
    return f"test files have moved since it was saved: {', '.join(names[:5])}{more}; "


def units_remaining_for_resume(units: list[str], state: FileRunState | None) -> list[str]:
    """Return units that still need to run for a resumed session."""
    if state is None:
        return list(units)

    attempted = {result.target for result in state.results}
    return [unit for unit in units if unit not in attempted]


def units_without_final_result(units: list[str], state: FileRunState) -> set[str]:
    """Return units that never ran or were cut off while they ran."""
    cut_off = {result.target for result in state.results if result.cut_off}
    return cut_off.union(units_remaining_for_resume(units, state))
