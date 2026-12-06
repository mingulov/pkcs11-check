"""Unit discovery: pytest collection, isolation-mode selection, and isolation policy IO.

Moved verbatim from file_runner.py (god-module split, 2026-07-17).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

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
from pkcs11_check.core.collection import (
    CollectedPytestItem,
    CollectedSkip,
    collect_pytest_items_with_skips,
)
from pkcs11_check.core.collection_errors import collection_failure_message
from pkcs11_check.core.nodeids import normalize_nodeid


def _validate_pytest_target_exists(target: str) -> None:
    if "::" in target:
        file_part = target.split("::", 1)[0]
        if Path(file_part).exists():
            return
        msg = f"pytest target not found: {target}"
        raise FileNotFoundError(msg)

    if Path(target).exists():
        return

    msg = f"pytest target not found: {target}"
    raise FileNotFoundError(msg)


def _collection_args(pytest_args: list[str]) -> list[str]:
    args: list[str] = []
    skip_next = False
    for arg in pytest_args:
        if skip_next:
            skip_next = False
            continue

        if arg in {"-q", "-qq", "-v", "--no-header", "--report-log"}:
            continue
        if arg.startswith("--tb="):
            continue
        if arg.startswith("--report-log="):
            continue
        if arg.startswith("--junit-xml="):
            continue
        if arg in {"--tb", "--junit-xml", "--report-log"}:
            skip_next = True
            continue

        args.append(arg)

    # Single -q: it lists node-ids on pytest 8 and 9, while -qq on pytest 9
    # switched to per-file "path: count" summaries with no node-ids (GH #143).
    # -o addopts=: pytest verbosity flags stack, so a repo addopts -v would net
    # the -q back to default verbosity and --collect-only would print a tree
    # with no node-ids. Same precedent as nodeids._guard_collection_args.
    args.extend(["-o", "addopts=", "--collect-only", "-q"])
    return args


_PYTEST_FILE_SUMMARY_RE = re.compile(r".+: \d+")


def _is_pytest_file_summary(line: str) -> bool:
    """Return True for pytest ``--collect-only`` per-file summary lines.

    pytest 9 ``-qq`` emits ``path: count`` lines instead of node-ids; such a line
    never contains ``::``, so it parses to nothing and must fail loud (GH #143).
    """
    return "::" not in line and _PYTEST_FILE_SUMMARY_RE.fullmatch(line) is not None


def collect_pytest_nodeids(
    targets: list[str],
    pytest_args: list[str],
    *,
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Collect pytest nodeids for the requested targets using a subprocess."""
    cmd = [sys.executable, "-m", "pytest", *targets, *_collection_args(pytest_args)]
    child_env = dict(env or os.environ)
    # Ambient PYTEST_ADDOPTS stacks like repo addopts (a -v there would net the
    # -q back to default verbosity and hide the node-ids); scrub it so the
    # collection shape is deterministic (GH #143).
    child_env.pop("PYTEST_ADDOPTS", None)
    completed = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        # F18: a stray provider byte must not lose the collected nodeids.
        errors="replace",
        env=child_env,
    )

    if completed.returncode not in {0, 5}:
        raise ValueError(
            collection_failure_message(
                returncode=completed.returncode,
                stdout=completed.stdout,
                stderr=completed.stderr,
                targets=targets,
                pytest_args=_collection_args(pytest_args),
            )
        )

    # Empty-head repair (GH #143 R2): cross-drive collection on Windows
    # (target and cwd on different drives) makes pytest emit node-ids with
    # an EMPTY path portion ("::test_case"). With exactly one file target
    # every line belongs to it, so the head repairs to the target's
    # basename -- the spelling pytest prints when rootdir resolution
    # works. Directory/multiple/missing targets stay unrepaired: no
    # single owner exists there (same ambiguous shape as before).
    repair_head: str | None = None
    if len(targets) == 1:
        sole_file = targets[0].split("::", 1)[0]
        if sole_file and Path(sole_file).is_file():
            repair_head = Path(sole_file).name
    nodeids: list[str] = []
    saw_file_summary = False
    for raw_line in completed.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "::" not in line:
            if _is_pytest_file_summary(line):
                saw_file_summary = True
            continue
        # Canonicalize to forward slashes: on Windows pytest emits OS-native (\)
        # path separators in node-ids, but disabled/deselect sets are normalized
        # (core/nodeids.py), so a raw comparison in the escalation path would never
        # match and a disabled crashing test would be re-included. No-op on POSIX.
        normalized = normalize_nodeid(line)
        head, sep, tail = normalized.partition("::")
        if not head and sep and repair_head is not None:
            normalized = f"{repair_head}{sep}{tail}"
        nodeids.append(normalized)

    if not nodeids and completed.returncode == 0 and saw_file_summary:
        raise ValueError(
            "pytest --collect-only produced no node-id lines, only pytest file summary "
            f"lines ('path: count'): targets={targets}; single -q collection no longer "
            "lists node-ids on this pytest version"
        )

    return nodeids


def discover_pytest_units(
    targets: list[str],
    default_root: Path,
    *,
    granularity: IsolationGranularity = "file",
    pytest_args: list[str] | None = None,
    env: Mapping[str, str] | None = None,
    collected_out: list[CollectedPytestItem] | None = None,
    skips_out: list[CollectedSkip] | None = None,
) -> list[str]:
    """Expand pytest targets into an ordered list of file or test units.

    ``skips_out`` pairs with ``collected_out``: when provided, collection-skip
    records from the same pass are appended to it (never a second pass).
    """
    requested = targets or [str(default_root)]

    for target in requested:
        _validate_pytest_target_exists(target)

    if granularity == "test":
        # The listing collector has no file metadata. Use metadata here so the path is
        # anchored to the actual file, independent of pytest's rootdir.
        collection_env = dict(env or os.environ)
        collection_env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
        collected_items, collection_skips = collect_pytest_items_with_skips(
            requested,
            pytest_args or [],
            env=collection_env,
        )
        if collected_out is not None:
            collected_out.extend(collected_items)
        if skips_out is not None:
            skips_out.extend(collection_skips)
        return [
            _absolute_nodeid(normalize_policy_file_key(item.file_path), item.nodeid)
            for item in collected_items
        ]

    units: list[str] = []
    seen: set[str] = set()

    for target in requested:
        if "::" in target:
            if target not in seen:
                units.append(target)
                seen.add(target)
            continue

        path = Path(target)
        if path.is_dir():
            for file_path in sorted(path.rglob("test_*.py")):
                unit = str(file_path)
                if unit not in seen:
                    units.append(unit)
                    seen.add(unit)
            continue

        if path.is_file():
            unit = str(path)
            if unit not in seen:
                units.append(unit)
                seen.add(unit)
            continue

    return units


def file_isolation_mode(
    marker_names: set[str] | list[str] | tuple[str, ...],
) -> IsolationGranularity:
    """Return the preferred isolated granularity for collected marker names."""
    if "subprocess_per_test" in marker_names:
        return "test"
    return "file"


def file_forces_file_isolation(marker_names: set[str] | list[str] | tuple[str, ...]) -> bool:
    """Return True if collected marker names should stay at file granularity."""
    if "subprocess_per_test" in marker_names:
        return False
    return "subprocess" in marker_names


def _markers_by_file(items: list[CollectedPytestItem]) -> dict[str, set[str]]:
    markers_by_file: dict[str, set[str]] = {}
    for item in items:
        file_key = normalize_policy_file_key(item.file_path)
        markers_by_file.setdefault(file_key, set()).update(item.markers)
    return markers_by_file


def validate_subprocess_per_test_expansion(
    units: Sequence[str],
    collected_items: Sequence[CollectedPytestItem],
) -> None:
    """Refuse file-level units for files marked ``subprocess_per_test``."""
    marked_files = {
        normalize_policy_file_key(item.file_path)
        for item in collected_items
        if "subprocess_per_test" in item.markers
    }
    if not marked_files:
        return

    bare_file_units: set[str] = set()
    nodeid_units: set[str] = set()
    for unit in units:
        file_part = unit.split("::", 1)[0]
        file_key = normalize_policy_file_key(file_part)
        if "::" in unit:
            nodeid_units.add(file_key)
        else:
            bare_file_units.add(file_key)

    bad_files = sorted(file_key for file_key in marked_files if file_key in bare_file_units)
    missing_nodeids = sorted(file_key for file_key in marked_files if file_key not in nodeid_units)
    if bad_files or missing_nodeids:
        affected = sorted(set(bad_files) | set(missing_nodeids))
        msg = "subprocess_per_test file was not expanded to per-test units: " + ", ".join(affected)
        raise ValueError(msg)


def discover_auto_isolation_units(
    targets: list[str],
    default_root: Path,
    *,
    pytest_args: list[str],
    policy_file: Path | None = None,
    env: Mapping[str, str] | None = None,
    collected_out: list[CollectedPytestItem] | None = None,
    skips_out: list[CollectedSkip] | None = None,
) -> list[str]:
    """Expand targets into a mixed file/test unit list for auto isolation.

    If ``collected_out`` is provided, the per-item metadata gathered here (a
    full ``--collect-only`` pass over the suite) is appended to it so the caller
    can reuse it — e.g. for the disabled-baseline selection plan — instead of
    running a second identical collection pass over ~all tests at startup.
    ``skips_out`` pairs with it for collection-skip records from the same pass.
    """
    file_units = discover_pytest_units(targets, default_root, granularity="file")
    units: list[str] = []
    promoted_files = load_promoted_files(policy_file, pytest_args, env)
    collected_items, collection_skips = collect_pytest_items_with_skips(
        targets,
        pytest_args,
        env=dict(env or os.environ),
    )
    if collected_out is not None:
        collected_out.extend(collected_items)
    if skips_out is not None:
        skips_out.extend(collection_skips)
    markers_by_file = _markers_by_file(collected_items)

    # One pass over collected items builds BOTH the set of files that have
    # collected nodes (respects -m / -k filters) AND an index of nodeids per
    # file key. The per-file expansion below then does an O(1) lookup instead of
    # re-scanning every collected item (with a path resolve each) for every
    # test-isolated file — O(files x items). See review finding E4.
    collected_files: set[str] | None = None
    nodeids_by_file_key: dict[str, list[str]] = {}
    if collected_items:
        collected_files = set()
        for item in collected_items:
            fk = normalize_policy_file_key(item.file_path)
            collected_files.add(fk)
            nodeids_by_file_key.setdefault(fk, []).append(item.nodeid)

    expanded_indexed_files: set[str] = set()
    emitted_test_nodes: set[str] = set()

    for file_unit in file_units:
        file_path = Path(file_unit.split("::", 1)[0])
        file_key = normalize_policy_file_key(str(file_path))

        # Skip files with no collected items (filtered out by -m or -k)
        if collected_files is not None and file_key not in collected_files:
            continue

        marker_names = markers_by_file.get(file_key, set())
        mode = file_isolation_mode(marker_names)
        if normalize_policy_file_key(str(file_path)) in promoted_files:
            mode = "test"
        if mode == "test":
            nodeids = nodeids_by_file_key.get(file_key, [])
            if nodeids:
                # Distinct selectors for one file share this complete metadata
                # list. Expand it once, while fallback below still runs for each
                # selector when the global metadata collection was empty.
                if file_key in expanded_indexed_files:
                    continue
                expanded_indexed_files.add(file_key)
            else:
                nodeids = discover_pytest_units(
                    [file_unit],
                    default_root,
                    granularity="test",
                    pytest_args=pytest_args,
                    env=env,
                )
            # Pin each per-test unit to the resolved absolute file path so it is
            # runnable and key-matchable regardless of pytest's rootdir (which can
            # be dragged to '/' by a stray absolute path on the command line for an
            # installed package with no config file above it).
            for nodeid in nodeids:
                unit = _absolute_nodeid(file_key, nodeid)
                if unit not in emitted_test_nodes:
                    emitted_test_nodes.add(unit)
                    units.append(unit)
        else:
            units.append(file_unit)

    validate_subprocess_per_test_expansion(units, collected_items)
    return units


def load_isolation_policy(path: Path) -> dict[str, BackendIsolationPolicy]:
    """Load the adaptive isolation policy file."""
    if not path.exists():
        return {}

    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        msg = f"invalid isolation policy file: {path}"
        raise ValueError(msg)
    raw_backends = raw.get("backends", {})
    if not isinstance(raw_backends, dict):
        msg = f"invalid isolation policy file: {path}"
        raise ValueError(msg)

    policies: dict[str, BackendIsolationPolicy] = {}
    for fingerprint, item in raw_backends.items():
        if not isinstance(fingerprint, str) or not isinstance(item, dict):
            continue
        promoted_files = [
            str(value) for value in item.get("promoted_files", []) if isinstance(value, str)
        ]
        crashed_tests = [
            str(value) for value in item.get("crashed_tests", []) if isinstance(value, str)
        ]
        policies[fingerprint] = BackendIsolationPolicy(
            fingerprint=fingerprint,
            promoted_files=promoted_files,
            crashed_tests=crashed_tests,
        )

    return policies


def save_isolation_policy(path: Path, policies: Mapping[str, BackendIsolationPolicy]) -> None:
    """Persist the adaptive isolation policy file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "backends": {
            fingerprint: {
                "promoted_files": policy.promoted_files,
                "crashed_tests": policy.crashed_tests,
            }
            for fingerprint, policy in sorted(policies.items())
        }
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_promoted_files(
    path: Path | None,
    pytest_args: list[str],
    env: Mapping[str, str] | None = None,
) -> set[str]:
    """Return files promoted to per-test isolation for this backend."""
    if path is None:
        return set()

    policies = load_isolation_policy(path)
    fingerprint = build_policy_fingerprint(pytest_args, env)
    policy = policies.get(fingerprint)
    if policy is None:
        return set()
    return {normalize_policy_file_key(file_path) for file_path in policy.promoted_files}
