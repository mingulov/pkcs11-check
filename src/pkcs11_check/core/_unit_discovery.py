"""Unit discovery: pytest collection, isolation-mode selection, and isolation policy IO.

Moved verbatim from file_runner.py (god-module split, 2026-07-17).
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from pkcs11_check.core._file_replace import write_whole_text
from pkcs11_check.core._json_input import read_json_object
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
    CollectionCompletion,
    collect_pytest_items_authoritative,
    collect_pytest_items_with_skips,
)
from pkcs11_check.core.nodeids import (
    AmbiguousCollectionError,
    repair_or_refuse_nodeids_with_files,
)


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


#: Options dropped with a separate value: EXACTLY the Task-0 bypass
#: enumeration (plus pre-existing drops). Attached `--opt=value` forms
#: drop as one token. Actions verified against installed pytest 9.2.0.
#: Deliberately NOT scrubbed: `--rootdir` (degraded roots are a REALITY
#: the repair-or-refusal machinery handles, and live fixtures reproduce
#: them by forcing the root outside the tree) and every other unlisted
#: spelling (builders never emit them, targets ride literal, so they
#: cannot arrive; extending the tables is a future hardening tranche).
_COLLECTION_DROP_VALUE_OPTIONS = frozenset(
    {
        "--verbosity",
        "--capture",
        "--report-log",
        "--junitxml",
        "--junit-xml",
        "--tb",
    }
)

#: Flags dropped without a value (Task-0 enumeration + pre-existing).
_COLLECTION_DROP_FLAGS = frozenset(
    {
        "-q",
        "-v",
        "-s",
        "--verbose",
        "--quiet",
        "--no-header",
    }
)

#: Short flags dropped without a value, alone or inside clusters.
_COLLECTION_DROP_SHORTS = frozenset("qvs")

#: Options whose separate value is preserved verbatim (legitimate
#: selection and our own plumbed options; values may start with `-`).
_COLLECTION_KEEP_VALUE_OPTIONS = frozenset(
    {
        "-k",
        "-m",
        "-r",
        "--report-chars",
        "--p11-module",
        "--p11-interface",
        "--p11-slot",
        "--timeout",
        "--p11-pin",
        "--p11-so-pin",
        "--p11-key-inject",
        "--p11-vendor-mechanism",
        "--p11-wrap-key-source",
        "--p11-wrap-key-label",
        "--p11-wrap-key-handle",
        "--p11-wrap-mech",
        "--p11-wrap-rsa-bits",
        "--p11-wrap-oaep-hash",
        "--p11-external-provision-cmd",
        "--p11-rv-trace-compact",
        "--p11-profile-disposable-receipt",
        "--p11-manifest",
    }
)

#: `-o` keys dropped with their pair (caller addopts would restack
#: verbosity; the renderer ini overrides every global level).
_COLLECTION_DROP_O_KEYS = frozenset({"addopts", "verbosity_test_cases"})

#: Short options taking a value (cluster-aware, argparse semantics).
#: `-o` carries the interfering-key rule; the rest keep option+value.
_COLLECTION_VALUE_SHORTS = frozenset("kmor")


def _collection_args(pytest_args: list[str], *, reset_addopts: bool = True) -> list[str]:
    args: list[str] = []
    tokens = list(pytest_args)
    index = 0
    while index < len(tokens):
        token = tokens[index]
        # Attached long form: `--opt=value` decides by the option name.
        if token.startswith("--") and "=" in token:
            name = token.split("=", 1)[0]
            if name in _COLLECTION_DROP_FLAGS or name in _COLLECTION_DROP_VALUE_OPTIONS:
                index += 1
                continue
            args.append(token)
            index += 1
            continue
        # Separate long form.
        if token.startswith("--"):
            if token in _COLLECTION_DROP_FLAGS:
                index += 1
                continue
            if token in _COLLECTION_DROP_VALUE_OPTIONS:
                index += 2
                continue
            if token in _COLLECTION_KEEP_VALUE_OPTIONS:
                args.append(token)
                if index + 1 < len(tokens):
                    args.append(tokens[index + 1])
                    index += 1
                index += 1
                continue
            # Unknown long: keep (today's behavior; pytest fails loud if
            # truly unknown). Unknown `--p11-*` likewise: builders emit
            # attached form for option-looking values, so no skip is safe.
            args.append(token)
            index += 1
            continue
        # Exact `-o key=value`: drop interfering keys, keep the rest.
        if token == "-o":
            if index + 1 < len(tokens):
                key = tokens[index + 1].split("=", 1)[0]
                if key in _COLLECTION_DROP_O_KEYS:
                    index += 2
                    continue
                args.append(token)
                args.append(tokens[index + 1])
                index += 2
                continue
            args.append(token)
            index += 1
            continue
        # Short cluster or single short: argparse left-to-right semantics.
        if token.startswith("-") and len(token) > 2 and token[1] != "-":
            kept, consumed = _scrub_short_cluster(token, tokens, index)
            args.extend(kept)
            index = consumed
            continue
        # Single shorts: drops first, then value-takers with values.
        if token in _COLLECTION_DROP_FLAGS:
            index += 1
            continue
        if token in _COLLECTION_DROP_VALUE_OPTIONS:
            index += 2
            continue
        if token in _COLLECTION_KEEP_VALUE_OPTIONS:
            args.append(token)
            if index + 1 < len(tokens):
                args.append(tokens[index + 1])
                index += 1
            index += 1
            continue
        # Anything else (positionals, unknown shorts): today's behavior.
        args.append(token)
        index += 1

    # --verbosity=0 after user args pins the absolute level before our -o
    # overrides; -o verbosity_test_cases=-1 neutralizes the ini renderer
    # override no global flag touches; -o addopts= clears ambient addopts
    # (a repo -v would net -q back to default verbosity and print a tree).
    # Trailing -q lands exactly quiet. Single -q lists node-ids on
    # pytest 8 and 9 (GH #143); -qq prints per-file summaries instead.
    # Tier-2 #3: worker-effective callers keep repo addopts (selection!).
    tail = ["--verbosity=0", "-o", "verbosity_test_cases=-1"]
    if reset_addopts:
        tail += ["-o", "addopts="]
    tail += ["--collect-only", "-q"]
    args.extend(tail)
    return args


def _scrub_short_cluster(token: str, tokens: list[str], index: int) -> tuple[list[str], int]:
    """Scrub one short-option cluster with argparse value semantics.

    Returns the kept tokens and the next unconsumed index. A value-taker
    consumes the cluster rest (stripping a `=`) or the next token; a
    cluster holding any drop short and no kept value-taker dies whole.
    """
    shorts = token[1:]
    # Find the first value-taking short, if any.
    value_at: int | None = None
    for position, char in enumerate(shorts):
        if char in _COLLECTION_VALUE_SHORTS or char == "o":
            value_at = position
            break
    if value_at is not None:
        option = f"-{shorts[value_at]}"
        rest = shorts[value_at + 1 :]
        if rest.startswith("="):
            rest = rest[1:]
        if rest:
            value: str | None = rest
            next_index = index + 1
        elif index + 1 < len(tokens):
            value = tokens[index + 1]
            next_index = index + 2
        else:
            value = None
            next_index = index + 1
        if option == "-o":
            key = (value or "").split("=", 1)[0]
            if key in _COLLECTION_DROP_O_KEYS:
                return [], next_index
        # Kept value-taker (-k/-m/-r/allowed -o): option + value verbatim.
        kept = [token] if rest else [token, value] if value is not None else [token]
        return kept, next_index
    if any(char in _COLLECTION_DROP_SHORTS for char in shorts):
        return [], index + 1
    return [token], index + 1


def _collect_and_repair_pairs(
    targets: list[str],
    pytest_args: list[str],
    *,
    env: Mapping[str, str] | None,
    worker_effective: bool,
    require_parseable: bool,
    skips_out: list[CollectedSkip] | None = None,
) -> list[tuple[str, str]]:
    """Authoritative collection plus repair, carrying proven owners (S44).

    Single implementation behind both public spellings: the same shaped
    collection, completion gate, and repair -- with each repaired id still
    paired to its proven file so callers can match on identity before
    projecting to printable ids.
    """
    child_env = dict(env if env is not None else os.environ)
    if not worker_effective:
        # Ambient PYTEST_ADDOPTS stacks like repo addopts; scrub it so the
        # helper child's collection shape is deterministic (GH #143).
        child_env.pop("PYTEST_ADDOPTS", None)
    shaped = _collection_args(pytest_args, reset_addopts=not worker_effective)
    items, skips, completion = collect_pytest_items_authoritative(targets, shaped, env=child_env)
    if not completion.completed:
        raise AmbiguousCollectionError(_unknown_count_message(completion, targets))
    if skips_out is not None:
        skips_out.extend(skips)
    pairs = [(item.nodeid, item.file_path) for item in items]
    return repair_or_refuse_nodeids_with_files(pairs, targets, require_parseable=require_parseable)


def collect_pytest_nodeids(
    targets: list[str],
    pytest_args: list[str],
    *,
    env: Mapping[str, str] | None = None,
    worker_effective: bool = False,
    require_parseable: bool = False,
) -> list[str]:
    """Collect pytest nodeids for the requested targets (structured).

    Runs the authoritative structured collection (cache bypassed: no
    cached entry can serve a count) and repairs degraded heads against
    proven file owners, refusing loud when no single file can own an
    id. Text parsing is gone: node-id LINES cannot carry file
    identity, which is what collapsed owners silently (A#3).

    With worker_effective=True the child keeps ambient PYTEST_ADDOPTS
    and repo addopts, matching the unit subprocess's effective
    selection (static-skip counts); otherwise both are scrubbed for
    listing determinism (GH #143).
    """
    return [
        nodeid
        for nodeid, _file_path in _collect_and_repair_pairs(
            targets,
            pytest_args,
            env=env,
            worker_effective=worker_effective,
            require_parseable=require_parseable,
        )
    ]


def collect_pytest_nodeids_with_files(
    targets: list[str],
    pytest_args: list[str],
    *,
    env: Mapping[str, str] | None = None,
    worker_effective: bool = False,
    require_parseable: bool = False,
    skips_out: list[CollectedSkip] | None = None,
) -> list[tuple[str, str]]:
    """Collect (repaired id, proven file) pairs for the requested targets (S44).

    Same collection, completion gate, and repair as
    :func:`collect_pytest_nodeids`: the listing path filters on identity
    before projecting to printable ids, so it needs the owner each
    repaired id came from. Pass ``skips_out`` to distinguish no matching
    items from a skipped collector in the same pass.
    """
    return _collect_and_repair_pairs(
        targets,
        pytest_args,
        env=env,
        worker_effective=worker_effective,
        require_parseable=require_parseable,
        skips_out=skips_out,
    )


def _unknown_count_message(completion: CollectionCompletion, targets: list[str]) -> str:
    """Refusal evidence for an unprovable collection (listing path)."""
    if completion.pre is None and completion.final is None and completion.raw == 0:
        return (
            f"collection for targets={targets} produced no completion "
            f"evidence (rc={completion.exit_code}); refusing to list an "
            "unprovable set"
        )
    return (
        f"collection count unprovable for targets={targets}: "
        f"raw={completion.raw} pre={completion.pre} "
        f"final={completion.final} deselected={completion.deselected} "
        f"rc={completion.exit_code} (a collection hook altered the item "
        "set or collection did not finish; refusing to list a partial set)"
    )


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
        keys = FileKeys()
        return [_absolute_nodeid(keys[item.file_path], item.nodeid) for item in collected_items]

    units: list[str] = []
    for target in requested:
        path = Path(target)
        if "::" in target:
            units.append(target)
        elif path.is_dir():
            units += [str(file_path) for file_path in sorted(path.rglob("test_*.py"))]
        elif path.is_file():
            units.append(str(path))
    return _without_repeats(units)


def _without_repeats(units: list[str]) -> list[str]:
    """Leave out a unit that is there before, or whose file, class or function is there."""
    names = [_absolute_nodeid(normalize_policy_file_key(u.partition("::")[0]), u) for u in units]
    asked = set(names)
    seen: set[str] = set()
    kept = []
    for unit, name in zip(units, names, strict=True):
        file, _, test = name.partition("::")
        parts = [file, *test.partition("[")[0].split("::")]
        around = {"::".join(parts[: n + 1]) for n in range(len(parts))} - {name}
        if name not in seen and not around & asked:
            kept.append(unit)
        seen.add(name)
    return kept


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
    keys = FileKeys()
    for item in items:
        markers_by_file.setdefault(keys[item.file_path], set()).update(item.markers)
    return markers_by_file


def validate_subprocess_per_test_expansion(
    units: Sequence[str],
    collected_items: Sequence[CollectedPytestItem],
) -> None:
    """Refuse file-level units for files marked ``subprocess_per_test``."""
    keys = FileKeys()
    marked_files = {
        keys[item.file_path] for item in collected_items if "subprocess_per_test" in item.markers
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
        keys = FileKeys()
        for item in collected_items:
            fk = keys[item.file_path]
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


def files_with_tests(
    units: Iterable[str], items: Iterable[CollectedPytestItem], skips: Iterable[CollectedSkip]
) -> list[str]:
    """The units whose file has a collected test, or was skipped as a whole."""
    files = {normalize_policy_file_key(path) for path in {item.file_path for item in items}}
    skipped = {Path(skip.nodeid).name for skip in skips}
    return [
        unit
        for unit in units
        if normalize_policy_file_key(path := unit.partition("::")[0]) in files
        or Path(path).name in skipped
    ]


def load_isolation_policy(path: Path) -> dict[str, BackendIsolationPolicy]:
    """Load the adaptive isolation policy file."""
    if not path.exists():
        return {}

    raw = read_json_object(path)
    raw_backends = raw.get("backends", {})
    if not isinstance(raw_backends, dict):
        msg = f"invalid isolation policy file: {path}"
        raise ValueError(msg)

    policies: dict[str, BackendIsolationPolicy] = {}
    for fingerprint, item in raw_backends.items():
        if not isinstance(fingerprint, str) or not isinstance(item, dict):
            continue
        for field in ("promoted_files", "crashed_tests"):
            if not isinstance(item.get(field, []), list):
                raise ValueError(f"invalid isolation policy file: {path}: {field} is not a list")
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
    write_whole_text(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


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
