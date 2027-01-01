"""Per-unit report-record cache and report.jsonl assembly for the isolated runner.

Moved verbatim from file_runner.py (god-module split, 2026-07-17): streaming record
cache (one file per unit), report.jsonl writers built from record sources, and the
per-unit detail builders derived from report records.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check import refused_cleanups
from pkcs11_check.core._file_replace import replace_when_free, write_whole_text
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
    _flatten_longrepr_detail as _flatten_longrepr_detail,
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
from pkcs11_check.core.call_counters import CALL_COUNTERS_REPORT_TYPE
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.counted_tests import CLAIM_STATE, Counted, CounterReader
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.quality_audit import build_quality_audit
from pkcs11_check.core.report_log import (
    _ISOLATED_UNIT_REPORT_TYPE as _ISOLATED_UNIT_REPORT_TYPE,
)
from pkcs11_check.core.report_log import (
    F11_CONTRACT_VERSION as _F11_CONTRACT_VERSION,
)
from pkcs11_check.core.report_log import (
    F11_COUNT_SEMANTICS as _F11_COUNT_SEMANTICS,
)
from pkcs11_check.core.report_log import (
    NOT_PARSED,
    can_contain,
    logical_test_vote,
    marker_attempt_scope,
    outcome_is_higher,
    parse_report_log_line,
    records_of_types,
)
from pkcs11_check.core.report_log import (
    ClassificationOccurrence as ClassificationOccurrence,
)
from pkcs11_check.core.report_log import (
    QualityReportEvidence as QualityReportEvidence,
)
from pkcs11_check.core.report_log import (
    UnclassifiedEvidence as UnclassifiedEvidence,
)
from pkcs11_check.core.report_log import (
    first_claimed_op as _first_claimed_op,
)
from pkcs11_check.core.report_log import (
    iter_classification_occurrences as _iter_classification_occurrences,
)
from pkcs11_check.core.report_log import (
    iter_report_log_lines as _iter_report_log_lines,
)
from pkcs11_check.core.report_log import (
    iter_report_log_records as _iter_report_log_records,
)
from pkcs11_check.core.report_log import (
    map_report_record_outcome as _map_record_outcome,
)
from pkcs11_check.core.report_log import (
    map_teardown_finalize_outcome as _map_finalize_outcome,
)
from pkcs11_check.provenance import known_run_ids


def _resolved_report_file(path: str, cwd: Path) -> str:
    normalized = normalize_nodeid(path)
    candidate = Path(normalized)
    if not candidate.is_absolute():
        candidate = cwd / candidate
    return normalize_nodeid(str(candidate.resolve()))


@dataclass(frozen=True)
class _ReportOwnerAliases:
    """Authoritative report aliases derived from scheduling and collection metadata."""

    file_identities_by_alias: Mapping[str, str]
    file_identities_by_candidate: Mapping[str, str]
    candidates_by_alias: Mapping[str, str]
    candidates_by_canonical_nodeid: Mapping[str, str]
    file_owners: Mapping[str, str]
    report_targets: Mapping[str, str]

    def file_identity(self, target: str) -> str | None:
        normalized = normalize_nodeid(target.strip())
        candidate_identity = self.file_identities_by_candidate.get(normalized)
        if candidate_identity is not None:
            return candidate_identity
        return self.file_identities_by_alias.get(normalized.split("::", 1)[0])

    def canonical_nodeid(self, nodeid: str) -> str | None:
        normalized = normalize_nodeid(nodeid.strip())
        file_identity = self.file_identity(normalized)
        if file_identity is None:
            return None
        return normalize_nodeid(_absolute_nodeid(file_identity, normalized))

    def owner_for_nodeid(self, nodeid: str) -> str | None:
        normalized = normalize_nodeid(nodeid.strip())
        direct = self.candidates_by_alias.get(normalized)
        if direct is not None:
            file_identity = self.file_identity(direct)
            if file_identity is not None and file_identity in self.file_owners:
                return self.file_owners[file_identity]
            return direct
        file_identity = self.file_identity(normalized)
        if file_identity is None:
            return None
        file_owner = self.file_owners.get(file_identity)
        if file_owner is not None:
            return file_owner
        canonical = self.canonical_nodeid(normalized)
        return self.candidates_by_canonical_nodeid.get(canonical or "")

    def candidate_for_target(self, target: str) -> str | None:
        normalized = normalize_nodeid(target.strip())
        direct = self.candidates_by_alias.get(normalized)
        if direct is not None:
            return direct
        canonical = self.canonical_nodeid(normalized)
        return self.candidates_by_canonical_nodeid.get(canonical or "")

    def possible_legacy_owners(self, nodeid: str) -> frozenset[str]:
        file_identity = self.file_identity(nodeid)
        if file_identity is None:
            return frozenset()
        owners = {self.file_owners[file_identity]} if file_identity in self.file_owners else set()
        canonical = self.canonical_nodeid(nodeid)
        exact = self.candidates_by_canonical_nodeid.get(canonical or "")
        if exact is not None:
            owners.add(exact)
        return frozenset(owners)

    def report_target(self, file_identity: str) -> str | None:
        return self.report_targets.get(file_identity)


def _build_report_owner_aliases(
    candidate_targets: Sequence[str],
    collected_items: Sequence[CollectedPytestItem] = (),
    *,
    cwd: Path | None = None,
) -> _ReportOwnerAliases:
    """Build the one report-owner index used by resume extraction and reporting."""
    base = (cwd or Path.cwd()).resolve()
    file_identities_by_alias: dict[str, str] = {}
    file_identities_by_candidate: dict[str, str] = {}
    candidates_by_alias: dict[str, str] = {}
    candidates_by_canonical_nodeid: dict[str, str] = {}
    candidates_by_file: dict[str, list[str]] = {}

    def register_file_alias(alias: str, file_identity: str) -> None:
        normalized_alias = normalize_nodeid(alias.strip()).split("::", 1)[0]
        prior = file_identities_by_alias.get(normalized_alias)
        if prior is not None and prior != file_identity:
            raise ValueError(
                "ambiguous report owner alias "
                f"{normalized_alias!r}: collected as both {prior!r} and {file_identity!r}"
            )
        file_identities_by_alias[normalized_alias] = file_identity

    ordered_candidates = list(dict.fromkeys(str(target) for target in candidate_targets))
    for target in ordered_candidates:
        normalized = normalize_nodeid(target.strip())
        if not normalized:
            continue
        file_part = normalized.split("::", 1)[0]
        file_identity = _resolved_report_file(file_part, base)
        register_file_alias(file_part, file_identity)
        register_file_alias(file_identity, file_identity)
        file_identities_by_candidate[normalized] = file_identity
        candidates_by_alias.setdefault(normalized, target)
        candidates_by_file.setdefault(file_identity, []).append(target)
        canonical = normalize_nodeid(_absolute_nodeid(file_identity, normalized))
        candidates_by_canonical_nodeid.setdefault(canonical, target)

    resolved: dict[str, str] = {}  # the tests of a file all have the same path
    for item in collected_items:
        raw_nodeid = normalize_nodeid(item.nodeid.strip())
        if not raw_nodeid:
            continue
        if (file_identity := resolved.get(item.file_path, "")) == "":
            file_identity = resolved[item.file_path] = _resolved_report_file(item.file_path, base)
        register_file_alias(raw_nodeid, file_identity)
        register_file_alias(item.file_path, file_identity)
        register_file_alias(file_identity, file_identity)

    file_owners: dict[str, str] = {}
    report_targets: dict[str, str] = {}
    for file_identity, candidates in candidates_by_file.items():
        bare_candidates = [candidate for candidate in candidates if "::" not in candidate]
        if bare_candidates:
            file_owners[file_identity] = bare_candidates[0]
            report_targets[file_identity] = bare_candidates[0]
        else:
            report_targets[file_identity] = candidates[0].split("::", 1)[0]

    return _ReportOwnerAliases(
        file_identities_by_alias=file_identities_by_alias,
        file_identities_by_candidate=file_identities_by_candidate,
        candidates_by_alias=candidates_by_alias,
        candidates_by_canonical_nodeid=candidates_by_canonical_nodeid,
        file_owners=file_owners,
        report_targets=report_targets,
    )


_marker_attempt_scope = marker_attempt_scope


def _isolated_unit_report(
    unit: str,
    attempt: int,
    *,
    reason: str | None = None,
    skipped: int | None = None,
    supplement: bool = False,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "$report_type": _ISOLATED_UNIT_REPORT_TYPE,
        "target": unit,
        "attempt": attempt,
    }
    # Recovery-supplement framing (tier-2 R13 F1): the marker scopes
    # archived counter records prepended for a requeued unit, NOT a
    # launch -- it must never consume a launch ordinal in segment
    # pairing. Plain attempt markers carry no such field.
    if supplement:
        record["supplement"] = True
    # Static-skip provenance only: a unit skipped before pytest execution
    # records why and how many collected tests were skipped, so resume and
    # merge paths can rebuild the same file-skip detail the fresh run held in
    # memory.  Plain attempt markers (stream framing) carry neither field and
    # must never synthesize evidence.
    if reason is not None:
        record["reason"] = reason
    if skipped is not None:
        record["skipped"] = skipped
    return record


def _load_report_log_records(jsonl_path: Path) -> list[dict[str, Any]]:
    """Load parseable JSONL report-log records from disk (streamed line-by-line)."""
    return list(_iter_report_log_records(jsonl_path))


def _canonical_executions(
    *groups: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Canonicalize executions in their supplied order."""
    executions: list[dict[str, Any]] = []
    attempts: dict[tuple[str, str, str], int] = {}
    for group in groups:
        for raw in group:
            if not isinstance(raw, Mapping):
                continue
            execution = dict(raw)
            if execution.get("kind") in ("fixture_cleanup", "recovery"):
                # IN6a/IN12 rows are not process executions: never renumbered,
                # never counted as retry attempts downstream.
                execution["attempt"] = 0
                executions.append(execution)
                continue
            key = (
                str(execution.get("parent_nodeid") or ""),
                str(execution.get("role") or ""),
                str(execution.get("target") or ""),
            )
            execution["attempt"] = attempts.get(key, 0)
            attempts[key] = execution["attempt"] + 1
            executions.append(execution)
    return executions


#: D7 association key (Task 3): per-occurrence execution identity. New writers
#: stamp every nested row; readers tolerate its absence as legacy (pre-D7).
OCCURRENCE_ID_KEY = "occurrence_id"

#: Explicit unknown occurrence: the row bypassed the ordered flatten, so its
#: occurrence among same-parent siblings is unproven. Reads metric-ineligible;
#: absence of the key reads legacy instead (a distinct disposition).
UNKNOWN_OCCURRENCE_ID = "unknown"


def ensure_occurrence_ids(executions: Iterable[Mapping[str, Any]]) -> None:
    """Stamp absent D7 keys on nested rows with the explicit unknown value.

    Live builders call this post-order over their emitted rows: rows the
    reducer already stamped keep their proven identity (first stamp wins);
    rows that bypassed the ordered flatten (legacy caches, direct details)
    have unproven occurrence. Outer rows never carry the key. Mutates the
    given row dicts in place.
    """
    for execution in executions:
        if not isinstance(execution, dict):
            continue
        if execution.get("parent_nodeid") is None:
            continue
        if OCCURRENCE_ID_KEY not in execution:
            execution[OCCURRENCE_ID_KEY] = UNKNOWN_OCCURRENCE_ID


def _occurrence_index(execution: Mapping[str, Any]) -> int | None:
    """Well-formed D7 index of a nested row, or None when unproven.

    Well-formed means the key is present, is not the explicit unknown
    value, and reads "{row-parent}#{n}" with a canonical non-negative
    integer n (no leading zeros, so "P#01" never collides with "P#1").
    Absent, unknown, malformed, and parent-mismatched keys all read None;
    absence additionally feeds the legacy metric rule.
    """
    parent = execution.get("parent_nodeid")
    if parent is None:
        return None
    value = execution.get(OCCURRENCE_ID_KEY)
    if not isinstance(value, str) or value == UNKNOWN_OCCURRENCE_ID:
        return None
    head, sep, tail = value.rpartition("#")
    if not sep or head != str(parent):
        return None
    if not tail or not tail.isascii() or not tail.isdecimal():
        return None
    index = int(tail)
    if tail != str(index):
        return None
    return index


def _association_rows(
    rows: Sequence[Mapping[str, Any]],
) -> list[Mapping[str, Any]]:
    """Rows eligible for child-crash association (IN7 F1/F2).

    Only call-phase rows (or legacy rows without a phase stamp) may
    associate; setup/teardown rows stay visible in executions but must
    not sway the counted-occurrence tie-break. Orphaned rows and
    fixture_cleanup/recovery rows (IN6a/IN12; not process executions)
    never associate to any parent.
    """
    return [
        row
        for row in rows
        if row.get("phase") in (None, "call")
        and not row.get("orphaned")
        and row.get("kind") not in ("fixture_cleanup", "recovery")
    ]


def counted_execution_for_parent(
    rows: Sequence[Mapping[str, Any]], failed_entry_count: int
) -> Mapping[str, Any] | None:
    """Select the contributing row for one parent's nested executions.

    Keyed parents (any row carrying the key): the counted occurrence
    decides. When every well-formed row's report failed (row count equals
    failed-entry count) the earliest index wins the tie; on any other
    count the counted occurrence is unprovable from rows alone, so this
    abstains and the counted report's diagnostic decides instead (a
    guessed non-success row would misbind past a clean counted child).
    Duplicate indices with differing terminations abstain (the slot's
    kind is ambiguous, so the legacy diagnostic decides instead); same
    terminations keep earliest. A success winner abstains when a
    keyless, unknown, or malformed sibling carries a non-success
    termination (proven silence must not override unproven evidence).
    Keyless, unknown, and malformed rows never contribute beside keyed
    siblings; a parent with keys but no well-formed row contributes
    nothing (explicitly unproven). Legacy parents (no keys at all): the
    latest row, the unchanged historical rule. Zero failed entries: no
    contribution. Residual: failed reports without observations are
    invisible here; that needs outcome linkage (a schema change) to
    close fully.
    """
    rows = _association_rows(rows)
    if failed_entry_count <= 0 or not rows:
        return None
    indexed: list[tuple[int, Mapping[str, Any]]] = []
    for row in rows:
        index = _occurrence_index(row)
        if index is not None:
            indexed.append((index, row))
    if not indexed:
        if any(OCCURRENCE_ID_KEY in row for row in rows):
            return None
        return rows[-1]
    if len(indexed) != failed_entry_count:
        return None
    pool = indexed
    terminations_by_index: dict[int, set[str]] = {}
    for index, row in pool:
        terminations_by_index.setdefault(index, set()).add(
            json.dumps(row.get("termination"), sort_keys=True, default=str)
        )
    if any(len(shapes) > 1 for shapes in terminations_by_index.values()):
        return None
    winner = min(pool, key=lambda pair: pair[0])[1]
    if execution_termination_ok(winner) and any(
        _occurrence_index(row) is None and not execution_termination_ok(row) for row in rows
    ):
        return None
    return winner


def associable_executions_for_parent(
    rows: Sequence[Mapping[str, Any]],
) -> list[Mapping[str, Any]]:
    """Rows of one parent that can associate for metric suppression.

    Well-formed rows always; keyless rows only beside no keyed sibling
    (legacy rule); unknown and malformed rows never. Blank parents
    never, matching the historical truthy-parent filter.
    """
    rows = _association_rows(rows)
    if not rows:
        return []
    keyed = any(OCCURRENCE_ID_KEY in row for row in rows)
    associable: list[Mapping[str, Any]] = []
    for row in rows:
        if not row.get("parent_nodeid"):
            continue
        if _occurrence_index(row) is not None:
            associable.append(row)
        elif not keyed and OCCURRENCE_ID_KEY not in row:
            associable.append(row)
    return associable


def iter_continued_unit_rows(
    rows: Iterable[Mapping[str, Any]],
) -> Iterator[Mapping[str, Any]]:
    """Continue singleton occurrence stamps in report order without copying prior rows.

    The first valid stamp for each parent keeps its original index. Each later
    valid singleton starts at the preceding output index plus one; other rows
    do not advance the parent. This is not a rebase for multi-row groups.
    Returned rows are read-only to the caller; canonicalization makes fresh dicts.
    """
    last: dict[str, int] = {}
    for row in rows:
        index = _occurrence_index(row)
        if index is None:
            yield row
            continue
        parent = str(row.get("parent_nodeid"))
        if parent in last:
            index = last[parent] + 1
            row = {**row, OCCURRENCE_ID_KEY: f"{parent}#{index}"}
        last[parent] = index
        yield row


def rebase_occurrence_ids_for_merge(
    prior_rows: Sequence[Mapping[str, Any]], current_rows: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """Concatenate current rows after prior rows, continuing occurrence order.

    Attempt/file-group mergers join disjoint attempts by construction (fresh
    retry details), so equal rows across sides are distinct occurrences that
    must both survive. Prior rows ride verbatim; current well-formed indices
    shift by (prior per-parent max + 1 - current per-parent min), preserving
    gaps; unknown, keyless, and malformed rows ride verbatim. Copies; inputs
    are never mutated. An empty prior side leaves current rows untouched.
    """
    result = [dict(row) for row in prior_rows]
    prior_max: dict[str, int] = {}
    for row in prior_rows:
        index = _occurrence_index(row)
        if index is None:
            continue
        parent = str(row.get("parent_nodeid"))
        prior_max[parent] = max(index, prior_max.get(parent, index))
    current_min: dict[str, int] = {}
    for row in current_rows:
        index = _occurrence_index(row)
        if index is None:
            continue
        parent = str(row.get("parent_nodeid"))
        current_min[parent] = min(index, current_min.get(parent, index))
    for row in current_rows:
        index = _occurrence_index(row)
        parent = str(row.get("parent_nodeid"))
        rebased = dict(row)
        if index is not None and parent in prior_max:
            continued = prior_max[parent] + 1 + index - current_min[parent]
            rebased[OCCURRENCE_ID_KEY] = f"{row.get('parent_nodeid')}#{continued}"
        result.append(rebased)
    return result


def _process_observations_from_user_properties(user_properties: Any) -> list[dict[str, Any]]:
    if not isinstance(user_properties, list):
        return []
    observations: list[dict[str, Any]] = []
    for prop in user_properties:
        if not isinstance(prop, (list, tuple)) or len(prop) != 2:
            continue
        name, value = prop
        if name != "pkcs11_process_observations" or not isinstance(value, list):
            continue
        observations.extend(dict(item) for item in value if isinstance(item, Mapping))
    return observations


def _report_record_cache_dir(state_file: Path) -> Path:
    return state_file.parent / f".{state_file.name}.report-records"


def _report_record_cache_path(state_file: Path, unit: str) -> Path:
    digest = hashlib.sha256(unit.encode("utf-8")).hexdigest()
    return _report_record_cache_dir(state_file) / f"{digest}.jsonl"


def _write_unit_report_record_cache(
    state_file: Path,
    unit: str,
    records: Sequence[Mapping[str, Any]],
) -> None:
    cache_path = _report_record_cache_path(state_file, unit)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(
        "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
    )


#: Reason prefixes distinguishing unprovable/partial static-skip evidence.
#: `unprovable-` claims the count itself is unknown (never counted);
#: `unattributed-` claims a proven line count without proven owners
#: (counted, rows deferred to owner restoration).
_UNPROVABLE_REASON_PREFIX = "unprovable-"
_UNATTRIBUTED_REASON_PREFIX = "unattributed-"


def _marker_is_wellformed(rec: Mapping[str, Any]) -> bool:
    """ONE validation rule for static-skip markers, both readers.

    Well-formed iff nonempty-string reason AND non-bool-int skipped AND
    skipped >= 0. Malformed markers (empty reason, bool/non-int/negative
    counts) are rejected IDENTICALLY by the framing predicate and the
    detail reducer -- never counted, never refused, never synthesized.
    """
    reason = rec.get("reason")
    skipped = rec.get("skipped")
    return (
        isinstance(reason, str)
        and bool(reason)
        and isinstance(skipped, int)
        and not isinstance(skipped, bool)
        and skipped >= 0
    )


def _split_report_segments(
    records: Sequence[Mapping[str, Any]],
) -> list[list[Mapping[str, Any]]]:
    """Split one unit's record stream into launch segments.

    Breaks before every ``SessionStart`` and before a second
    isolated-unit marker inside one segment: marker-only empty launches
    otherwise merge into the previous segment's tail and shift ordinal
    pairing (tier-2 R12/R13). Shared by the shard materializer so the
    split rule has exactly one owner.
    """
    segments: list[list[Mapping[str, Any]]] = []
    current: list[Mapping[str, Any]] = []
    segment_has_marker = False
    for record in records:
        report_type = record.get("$report_type")
        is_marker = report_type == _ISOLATED_UNIT_REPORT_TYPE
        if current and (report_type == "SessionStart" or (is_marker and segment_has_marker)):
            segments.append(current)
            current = []
            segment_has_marker = False
        current.append(record)
        if is_marker:
            segment_has_marker = True
    if current:
        segments.append(current)
    return segments


def _segment_is_supplement(segment: Sequence[Mapping[str, Any]]) -> bool:
    """True iff the segment is recovery-supplement framing, not a launch.

    Supplement segments carry archived counter records for a requeued
    unit (tier-2 R13 F1): they neither die as launches nor consume a
    process-observation ordinal. Genuine empty launches (untagged
    marker-only segments) DO consume their ordinal.
    """
    return any(
        record.get("$report_type") == _ISOLATED_UNIT_REPORT_TYPE
        and record.get("supplement") is True
        for record in segment
    )


def _write_static_skip_report_record_cache(
    state_file: Path, unit: str, *, reason: str, skipped: int
) -> None:
    """Persist authoritative unit provenance when collection skips the whole unit.

    A static capability skip never starts pytest, so it has no pytest ``TestReport`` to
    serialize.  The isolated-unit marker is the truthful raw evidence: the scheduler did
    account for this unit, while no call-phase record is fabricated for tests that did not
    execute.  The reason and skipped count ride on the marker so resume and merge paths
    rebuild the identical file-skip detail instead of zeroing it.
    """

    _write_unit_report_record_cache(
        state_file, unit, [_isolated_unit_report(unit, 0, reason=reason, skipped=skipped)]
    )


def _record_of(record: Mapping[str, Any], raw: bytes) -> Mapping[str, Any]:
    """The record of a line, also if it was not made before."""
    return (parse_report_log_line(raw) or {}) if record is NOT_PARSED else record


def _line_of(record: Mapping[str, Any], raw: bytes = b"") -> bytes:
    """The line for a record: for a test report without a fault the one it was read from.

    Only if that is a plain line for every reader: some also end a line at a carriage return, or
    at a letter that is not ASCII.
    """
    if record is NOT_PARSED and raw.isascii() and b"\r" not in raw:
        return raw if raw.endswith(b"\n") else raw + b"\n"
    return json.dumps(_record_of(record, raw)).encode() + b"\n"


def _write_unit_report_record_cache_from_jsonl_paths(
    state_file: Path,
    unit: str,
    jsonl_paths: Sequence[Path],
) -> None:
    """Persist one unit's report-record cache by streaming source JSONL files."""
    cache_path = _report_record_cache_path(state_file, unit)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cache_path.with_suffix(".jsonl.tmp")
    wrote = False
    next_attempt = 0
    # Recovery-supplement sources are framed with tagged non-launch
    # markers (tier-2 R13 F1): a local-scope import avoids a module
    # cycle with the durability IO owner of the supplements path.
    from pkcs11_check.core._durability_io import supplements_path

    _supplements_resolved = supplements_path(state_file, unit).resolve()

    # attempt -> supplement-tagged flag of its first emitter in this
    # write. Renumbering fires only ACROSS the tagged/untagged class
    # boundary: same-class duplicate markers are the designed republish
    # shape (framed pairs stay byte-identical), while a supplement
    # marker sharing a genuine launch's pair would collide scopes.
    _emitted_attempts: dict[int, bool] = {}
    # Attempts this write ASSIGNED by renumbering: a later copied marker
    # whose raw attempt lands on one must renumber too, or the writer
    # itself creates a same-class collision between two launches
    # (tier-2 R16). Same-class duplicates not involving a renumbered
    # attempt stay verbatim (the designed republish shape).
    _renumbered_attempts: set[int] = set()

    def _fresh_marker_line(*, supplement_source: bool) -> tuple[bytes, int]:
        # Every framed marker consumes its attempt slot, supplement
        # markers included (tier-1 delta): sharing a (target, attempt)
        # pair with a genuine launch would collide in consumers that
        # scope framing by that pair. Ordinal pairing is positional
        # and never reads the value. Registration into
        # _emitted_attempts happens at WRITE time by the caller: a
        # pending marker discarded for a copied one never emitted.
        nonlocal next_attempt
        attempt = next_attempt
        record = _isolated_unit_report(unit, attempt, supplement=supplement_source)
        next_attempt += 1
        return _line_of(record), attempt

    try:
        with tmp_path.open("wb") as out_fh:
            for jsonl_path in jsonl_paths:
                _is_supplement_source = jsonl_path.resolve() == _supplements_resolved
                source_started = False
                _source_records = 0
                _pending_marker: bytes | None = None
                _pending_attempt: int | None = None
                _pending_supplement = False

                for raw_line, record in _iter_report_log_lines(jsonl_path):
                    _source_records += 1
                    report_type = record.get("$report_type")
                    if report_type == _ISOLATED_UNIT_REPORT_TYPE:
                        # A copied marker satisfies a pending SessionStart
                        # marker (prior-cache sources already carry one):
                        # emitting ours too would split one launch into
                        # two segments and shift ordinal pairing (R13 F1).
                        # Reclaim the discarded pending slot (tier-2
                        # R17 minor): keeping it burned would leave
                        # renumbered attempts out of ingestion order.
                        if _pending_attempt is not None:
                            next_attempt = _pending_attempt
                        _pending_marker = None
                        _pending_attempt = None
                        source_started = True
                        raw_attempt = record.get("attempt")
                        if isinstance(raw_attempt, int) and not isinstance(raw_attempt, bool):
                            _record_supplement = record.get("supplement") is True
                            _prior_class = _emitted_attempts.get(raw_attempt)
                            if _prior_class is not None and (
                                _prior_class != _record_supplement
                                or raw_attempt in _renumbered_attempts
                            ):
                                # Mixed-source write (supplements first,
                                # then a prior-cache snapshot): a copied
                                # marker repeats an attempt this write
                                # emitted under the OTHER class. Renumber
                                # only across that boundary so same-class
                                # republish streams stay byte-identical
                                # (tier-1 delta 2; framed-pair design).
                                record = {**record, "attempt": next_attempt}
                                _emitted_attempts[next_attempt] = _record_supplement
                                _renumbered_attempts.add(next_attempt)
                                next_attempt += 1
                            else:
                                _emitted_attempts.setdefault(raw_attempt, _record_supplement)
                                next_attempt = max(next_attempt, raw_attempt + 1)
                        out_fh.write(_line_of(record))
                        wrote = True
                        continue
                    if _pending_marker is not None:
                        out_fh.write(_pending_marker)
                        if _pending_attempt is not None:
                            _emitted_attempts[_pending_attempt] = _pending_supplement
                        _pending_marker = None
                        _pending_attempt = None
                    if report_type == "SessionStart" and (
                        not source_started or _is_supplement_source
                    ):
                        # Supplement sources append one SessionStart
                        # bookend per recovery batch (tier-1 delta):
                        # EVERY batch frames with a tagged marker, or
                        # later batches segment as untagged launches
                        # and consume ordinals again.
                        # iter_classification_occurrences() resets attribution
                        # provenance on SessionStart (a real, necessary guard against an
                        # unmarked shard inheriting a previous shard's marker). A pytest
                        # report log always opens with SessionStart, so a marker written
                        # before it here would be wiped by that same reset the instant
                        # it is read back. Emit the session bookend first, THEN the
                        # marker, so the reset fires before attribution is established
                        # rather than after it. The marker is held pending so a
                        # source already carrying its own marker (prior cache)
                        # never gains a duplicate (R13 F1).
                        out_fh.write(_line_of(record))
                        _pending_marker, _pending_attempt = _fresh_marker_line(
                            supplement_source=_is_supplement_source
                        )
                        _pending_supplement = _is_supplement_source
                        source_started = True
                        wrote = True
                        continue
                    if not source_started:
                        _line, _att = _fresh_marker_line(supplement_source=_is_supplement_source)
                        _emitted_attempts[_att] = _is_supplement_source
                        out_fh.write(_line)
                        source_started = True
                    out_fh.write(_line_of(record, raw_line))
                    wrote = True
                if _pending_marker is not None:
                    out_fh.write(_pending_marker)
                    if _pending_attempt is not None:
                        _emitted_attempts[_pending_attempt] = _pending_supplement
                    _pending_marker = None
                    _pending_attempt = None
                    wrote = True
                if _source_records == 0 and not _is_supplement_source:
                    # Empty launches still own an attempt slot
                    # (tier-2 R12): emit the marker so ordinal
                    # observation pairing stays exact and the
                    # launch's disposition remains attributable as
                    # an unknown-node death instead of shifting
                    # every later pairing. Empty supplement sources
                    # frame nothing (R13 F1).
                    _line, _att = _fresh_marker_line(supplement_source=_is_supplement_source)
                    _emitted_attempts[_att] = _is_supplement_source
                    out_fh.write(_line)
                    wrote = True
        if wrote:
            replace_when_free(tmp_path, cache_path)
        else:
            tmp_path.unlink(missing_ok=True)
            cache_path.unlink(missing_ok=True)
    finally:
        tmp_path.unlink(missing_ok=True)


def _delete_unit_report_record_cache(state_file: Path, unit: str) -> None:
    _report_record_cache_path(state_file, unit).unlink(missing_ok=True)


def _load_cached_report_records_by_unit(
    state_file: Path,
    units: list[str],
) -> dict[str, list[dict[str, Any]]]:
    cached: dict[str, list[dict[str, Any]]] = {}
    for unit in units:
        records = _load_report_log_records(_report_record_cache_path(state_file, unit))
        if records:
            cached[unit] = records
    return cached


def _ordered_report_record_units(
    units: Sequence[str],
    inline_records_by_unit: Mapping[str, Sequence[Mapping[str, Any]]],
) -> Iterable[str]:
    seen: set[str] = set()
    for unit in units:
        seen.add(unit)
        yield unit
    for unit in sorted(inline_records_by_unit):
        if unit not in seen:
            yield unit


def _iter_unit_report_lines(
    state_file: Path,
    unit: str,
    inline_records_by_unit: Mapping[str, Sequence[Mapping[str, Any]]],
) -> Iterator[tuple[bytes, Mapping[str, Any]]]:
    """Like `_iter_unit_report_record_source`, with the line of each record. For the test reports of
    a shard the record is ``NOT_PARSED``.
    """
    some = False
    if (shard := _report_record_cache_path(state_file, unit)).exists():
        for raw, record in _iter_report_log_lines(shard):
            some = True
            yield raw, record
    if not some:
        for inline in inline_records_by_unit.get(unit, []):
            if isinstance(inline, Mapping):
                yield b"", inline


def _iter_unit_report_record_source(
    state_file: Path,
    unit: str,
    inline_records_by_unit: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    consult_cache: bool = True,
) -> Iterable[Mapping[str, Any]]:
    """Yield one unit's report records from its cache shard or inline fallback."""
    if consult_cache:
        cache_path = _report_record_cache_path(state_file, unit)
        yielded_cache_record = False
        if cache_path.exists():
            for record in _iter_report_log_records(cache_path):
                yielded_cache_record = True
                yield record
            if yielded_cache_record:
                return

    for inline_record in inline_records_by_unit.get(unit, []):
        if isinstance(inline_record, Mapping):
            yield inline_record


def _saved_process_observations(state_file: Path) -> list[dict[str, Any]]:
    """Read saved outer observations without making run-state a module dependency."""
    try:
        raw = json.loads(state_file.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError, RecursionError):
        return []
    observations = raw.get("process_observations", []) if isinstance(raw, dict) else []
    if not isinstance(observations, list):
        return []
    return [dict(item) for item in observations if isinstance(item, Mapping)]


def _saved_process_observations_complete(state_file: Path) -> bool:
    try:
        raw = json.loads(state_file.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError, RecursionError):
        return False
    observations = raw.get("process_observations") if isinstance(raw, dict) else None
    return (
        raw.get("process_observations_complete") is True
        and isinstance(observations, list)
        and all(isinstance(observation, Mapping) for observation in observations)
    )


def _process_observation_key(observation: Mapping[str, Any]) -> str:
    """Content identity of an observation, excluding its volatile attempt number.

    Canonical renumbering reassigns attempts every pass, so same-content rows
    with different attempts are one occurrence renumbered (overlap), not two
    occurrences. Keying on content keeps republish/hydrate a fixed point
    instead of growing a phantom row per pass.
    """
    content = {key: value for key, value in observation.items() if key != "attempt"}
    return json.dumps(content, sort_keys=True, separators=(",", ":"))


def _execution_owner_file(execution: Mapping[str, Any]) -> str | None:
    """Return the owning file, rejecting malformed nested ownership."""
    target = normalize_nodeid(str(execution.get("target", "")).strip())
    parent_value = execution.get("parent_nodeid")
    if parent_value is None:
        if execution.get("role") == "probe":
            return None
        return target.split("::", 1)[0] or None
    if not isinstance(parent_value, str):
        return None
    parent_nodeid = normalize_nodeid(parent_value.strip())
    if not parent_nodeid:
        return None
    return parent_nodeid.split("::", 1)[0] or None


def fallback_execution_owner(details_key: str, parent: Any) -> str | None:
    """Resolve an empty-head parent against its details key (D1 fallback).

    Accepts ONLY a nonblank string parent with an empty head and a
    nonempty tail, plus a key with a nonblank file head; a `::test`
    or blank key is unresolvable (same as blank), and headed parents
    stay with normal ownership. Returns the key's file head.
    """
    if not isinstance(parent, str):
        return None
    head, sep, tail = normalize_nodeid(parent.strip()).partition("::")
    if not sep or head or not tail:
        return None
    key_head = normalize_nodeid(details_key).split("::", 1)[0]
    if not key_head:
        return None
    return key_head


def parent_is_collection_bound(parent: Any) -> bool:
    """Whether an ownerless parent belongs in the `<collection>` unit.

    ONLY a nonblank string parent with an empty head and a nonempty
    tail qualifies (cross-drive `::test` rows); blank/None/non-string
    parents stay discarded, and headed parents stay with normal
    ownership. Shared by both builders (tier-1 will verify sameness).
    """
    if not isinstance(parent, str) or not parent.strip():
        return False
    head, sep, tail = normalize_nodeid(parent.strip()).partition("::")
    return bool(sep) and not head and bool(tail)


def execution_termination_ok(execution: Mapping[str, Any]) -> bool:
    """Whether an execution row is complete evidence of nothing-amiss.

    ONLY a clean exit (kind "exit" + code 0) qualifies; every other
    shape (signal, timeout, nonzero exit, unknown, missing) is a
    flag candidate when unexplained. Fail-closed on malformed rows.
    """
    termination = execution.get("termination")
    if not isinstance(termination, Mapping):
        return False
    return termination.get("kind") == "exit" and termination.get("raw_code") == 0


class _CarrierIndex:
    """Payload-owned carrier membership with lazy canonical derivation.

    Builders construct one index per report from their raw genuine-ID
    set (never mutated afterwards) and share it across every per-unit
    helper call. The normalized membership set is derived only on the
    first membership query, so outer-only groups cost zero carrier
    normalizations. A plain ``set`` here would be indistinguishable
    from a raw set, so the distinct type carries the invariant: raw
    spellings in, canonical membership out.
    """

    __slots__ = ("_canonical", "_raw")

    def __init__(self, raw_nodeids: Iterable[str]) -> None:
        # Sole ownership of the one raw set (tier-2 R1 F10): a finished
        # frozenset transfers without a copy; a finished set is frozen
        # once here (the single retained copy -- builders drop their own
        # reference and read marker suppression via index.raw). Only
        # general iterables pay per-element coercion.
        if isinstance(raw_nodeids, frozenset):
            self._raw = raw_nodeids
        elif isinstance(raw_nodeids, set):
            self._raw = frozenset(raw_nodeids)
        else:
            self._raw = frozenset(str(nodeid) for nodeid in raw_nodeids)
        self._canonical: set[str] | None = None

    @property
    def raw(self) -> frozenset[str]:
        return self._raw

    def __contains__(self, normalized_nodeid: str) -> bool:
        if self._canonical is None:
            self._canonical = {normalize_nodeid(nodeid) for nodeid in self._raw}
        return normalized_nodeid in self._canonical


def unit_has_unexplained_execution(
    executions: Iterable[Mapping[str, Any]],
    tested_nodeids: Iterable[str] | _CarrierIndex,
    *,
    owner_has_result: Callable[[str], bool],
) -> bool:
    """D1a flag evaluation: any row whose execution is unaccounted for?

    Scope is per row: ownerless rows (empty-head parents) are always
    evaluated; headed rows only when their owner file has no result.
    There is no termination qualifier and no key-type distinction: even
    a success row flags when its test never produced a record (flags
    track coverage, while occurrence proof lives in the metric
    channel). A scoped row is EXPLAINED by carrier identity alone: its
    parent names a tested node ID of any outcome. Callers pass the
    BUILDER-WIDE genuine-report set (a details-fallback row can land
    in a unit far from its carrier, so unit-local matching would miss
    it). Blank parents fail closed. Outer rows flag when their target
    owner lacks a result; probe-role outers never flag (builders
    discard them upstream). Both sides normalize here, so callers
    pass raw spellings.
    """
    # Shared-index callers derive canonically at most once (lazily, on
    # first membership need); direct iterable callers keep the eager
    # materialization, including one-shot iterator consumption.
    carrier: _CarrierIndex | None = None
    tested: set[str] = set()
    if isinstance(tested_nodeids, _CarrierIndex):
        carrier = tested_nodeids
    else:
        tested = {normalize_nodeid(str(nodeid)) for nodeid in tested_nodeids}
    for execution in executions:
        if not isinstance(execution, Mapping):
            continue
        parent = execution.get("parent_nodeid")
        if parent is None:
            if execution.get("role") == "probe":
                continue
            owner = _execution_owner_file(execution)
            if owner is None or not owner_has_result(owner):
                return True
            continue
        owner = _execution_owner_file(execution)
        if owner is not None and owner_has_result(owner):
            continue
        text = parent if isinstance(parent, str) else str(parent)
        normalized = normalize_nodeid(text.strip())
        if not normalized:
            return True
        if carrier is not None:
            if normalized not in carrier:
                return True
        elif normalized not in tested:
            return True
    return False


def _reconcile_process_observations(
    prior_observations: Sequence[Mapping[str, Any]],
    saved_observations: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Merge saved occurrences not already present in prior source history."""
    reconciled = [dict(observation) for observation in prior_observations]
    prior_counts = Counter(_process_observation_key(observation) for observation in reconciled)
    for observation in saved_observations:
        key = _process_observation_key(observation)
        if prior_counts[key] > 0:
            prior_counts[key] -= 1
            continue
        reconciled.append(dict(observation))
    return reconciled


def _hydrate_process_observations(
    saved_observations: Sequence[Mapping[str, Any]],
    jsonl_path: Path | None,
) -> list[dict[str, Any]]:
    """Recover outer observations from a legacy state and its global JSONL log."""
    recovered: list[dict[str, Any]] = []
    seen_records: set[tuple[tuple[str, int | None] | None, str]] = set()
    attempt_scope: tuple[str, int | None] | None = None
    if jsonl_path is not None:
        for record in _iter_report_log_records(jsonl_path):
            if record.get("$report_type") == "SessionStart":
                # Tier-2 #7: hydration dedup is session-scoped.
                seen_records.clear()
                attempt_scope = None
                continue
            if record.get("$report_type") == _ISOLATED_UNIT_REPORT_TYPE:
                attempt_scope = _marker_attempt_scope(record)
                continue
            if record.get("$report_type") != "ProcessReport":
                continue
            source_key = json.dumps(record, sort_keys=True, separators=(",", ":"))
            dedup_key = (attempt_scope, source_key)
            if dedup_key in seen_records:
                continue
            seen_records.add(dedup_key)
            observation = record.get("observation")
            if isinstance(observation, Mapping) and observation.get("parent_nodeid") is None:
                recovered.append(dict(observation))

    return _canonical_executions(_reconcile_process_observations(recovered, saved_observations))


def _write_report_jsonl_from_record_sources(
    state_file: Path,
    *,
    units: Sequence[str],
    inline_records_by_unit: Mapping[str, Sequence[Mapping[str, Any]]],
    output_path: Path,
    attempt_history: Sequence[Mapping[str, Any]] = (),
    recovery_events: Sequence[Mapping[str, Any]] = (),
    collection_failure_path: Path | None = None,
    provenance_record: Mapping[str, Any] | None = None,
) -> bool:
    """Write merged report.jsonl from per-unit cache shards without loading all records.

    ``provenance_record`` is appended once and replaces what a shard has: that can be the record
    of an earlier publication, which a resume has read back from the old report. Without it the
    first one from the shards stays (matching the extractor). So a run carries exactly one.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_suffix(".jsonl.tmp")
    wrote = False
    durable_events = [event for event in recovery_events if isinstance(event, Mapping)]
    if not durable_events:
        seen_events: set[str] = set()
        for attempt in attempt_history:
            event = attempt.get("recovery_event") if isinstance(attempt, Mapping) else None
            if not isinstance(event, Mapping):
                continue
            event_key = json.dumps(event, sort_keys=True, separators=(",", ":"))
            if event_key not in seen_events:
                seen_events.add(event_key)
                durable_events.append(dict(event))
    try:
        # newline="\n": report.jsonl is a machine artifact with LF-exact
        # bytes on every platform (no CRLF smudge on Windows checkouts).
        with tmp_path.open("w", encoding="utf-8", newline="\n") as out_fh:
            collection_records = (
                _load_report_log_records(collection_failure_path)
                if collection_failure_path is not None
                else []
            )
            collection_keys = {
                json.dumps(record, sort_keys=True, separators=(",", ":"))
                for record in collection_records
            }
            saved_observations = [
                observation
                for observation in _saved_process_observations(state_file)
                if observation.get("parent_nodeid") is None
            ]
            if _saved_process_observations_complete(state_file):
                for observation in saved_observations:
                    out_fh.write(
                        json.dumps(
                            {
                                "$report_type": "ProcessReport",
                                "target": observation.get("target", ""),
                                "observation": observation,
                            }
                        )
                        + "\n"
                    )
                    wrote = True
            else:
                cached_observations: list[dict[str, Any]] = []
                cached_scopes: list[tuple[str, int | None] | None] = []
                seen_process_records: set[tuple[tuple[str, int | None] | None, str]] = set()
                attempt_scope: tuple[str, int | None] | None = None

                # Legacy state has no global sequence; recover source process history first.
                for unit in _ordered_report_record_units(units, inline_records_by_unit):
                    for _, record in _iter_unit_report_lines(
                        state_file, unit, inline_records_by_unit
                    ):
                        if record.get("$report_type") == "SessionStart":
                            # Tier-2 R2: source-history dedup is session-scoped.
                            seen_process_records.clear()
                            attempt_scope = None
                            continue
                        if record.get("$report_type") == _ISOLATED_UNIT_REPORT_TYPE:
                            attempt_scope = _marker_attempt_scope(record)
                            continue
                        if record.get("$report_type") != "ProcessReport":
                            continue
                        source_key = json.dumps(record, sort_keys=True, separators=(",", ":"))
                        dedup_key = (attempt_scope, source_key)
                        if dedup_key in seen_process_records:
                            continue
                        seen_process_records.add(dedup_key)
                        source_observation = record.get("observation")
                        if isinstance(source_observation, Mapping) and (
                            source_observation.get("parent_nodeid") is None
                        ):
                            cached_observations.append(dict(source_observation))
                            cached_scopes.append(attempt_scope)

                # Reconcile source history and saved occurrences; survivors keep
                # their cached scope by content multiset (saved uniques read None).
                reconciled = _reconcile_process_observations(
                    cached_observations, saved_observations
                )
                scope_pool: dict[str, deque[tuple[str, int | None] | None]] = {}
                for observation, scope in zip(cached_observations, cached_scopes):
                    scope_pool.setdefault(_process_observation_key(observation), deque()).append(
                        scope
                    )
                scoped: list[tuple[tuple[str, int | None] | None, dict[str, Any]]] = []
                for observation in reconciled:
                    pool = scope_pool.get(_process_observation_key(observation))
                    scoped.append((pool.popleft() if pool else None, observation))
                # Written in reconcile order (cache before saved), canonicalized
                # over that same order. Framing markers separate distinct
                # scopes so republished rows re-read in their proven scopes;
                # a single scope needs no markers (one scope dedups exactly
                # like none), keeping legacy single-scope bytes unchanged.
                # Degenerate scopes never frame output (conservative: they
                # dedup together but claim no proven attempt). Residual,
                # narrowed: canonical trailing rows self-distinguish by
                # attempt on re-read, so only a pre-canonical trailing
                # multiset (identical bytes incl. attempt) can collapse
                # into the last framed scope; nested rows are immune
                # either way (their keys distinguish them in any scope).
                canonicalized = _canonical_executions([observation for _, observation in scoped])
                live_scopes = {
                    scope
                    for scope, _ in scoped
                    if scope is not None and scope[0] and scope[1] is not None
                }
                need_markers = len(live_scopes) > 1
                written_scope: tuple[str, int | None] | None = None
                for (scope, _), observation in zip(scoped, canonicalized):
                    if (
                        need_markers
                        and scope is not None
                        and scope[0]
                        and scope[1] is not None
                        and scope != written_scope
                    ):
                        out_fh.write(json.dumps(_isolated_unit_report(scope[0], scope[1])) + "\n")
                        wrote = True
                        written_scope = scope
                    out_fh.write(
                        json.dumps(
                            {
                                "$report_type": "ProcessReport",
                                "target": observation.get("target", ""),
                                "observation": observation,
                            }
                        )
                        + "\n"
                    )
                    wrote = True

            # Ordinary records are always sourced from report-record shards.
            for event in durable_events:
                if not isinstance(event, Mapping):
                    continue
                out_fh.write(
                    json.dumps(
                        {
                            "$report_type": "RecoveryEvent",
                            "event_id": event.get("event_id", ""),
                            "target": event.get("trigger_unit", ""),
                            "event": dict(event),
                        }
                    )
                    + "\n"
                )
                wrote = True
            for attempt in attempt_history:
                if not isinstance(attempt, Mapping):
                    continue
                out_fh.write(
                    json.dumps(
                        {
                            "$report_type": "RecoveryAttempt",
                            "target": attempt.get("target", ""),
                            "attempt": dict(attempt),
                        }
                    )
                    + "\n"
                )
                wrote = True
            provenance_seen = False
            framing_seen: set[tuple[str, int | None]] = set()
            for unit in _ordered_report_record_units(units, inline_records_by_unit):
                source_started = False
                for raw, record in _iter_unit_report_lines(
                    state_file, unit, inline_records_by_unit
                ):
                    if record.get("$report_type") == "SessionStart":
                        # Tier-2 #7: framing dedup is session-scoped; each
                        # session segment keeps its own framing markers.
                        framing_seen.clear()
                    if record.get("$report_type") in ("ProcessReport", "RecoveryEvent"):
                        continue
                    if record.get("$report_type") == _ISOLATED_UNIT_REPORT_TYPE:
                        # Plain framing markers dedup by scope (republished
                        # output re-seeds cleanly instead of growing a marker
                        # per pass); evidence markers always pass through.
                        if record.get("reason") is None and record.get("skipped") is None:
                            scope = _marker_attempt_scope(record)
                            if scope in framing_seen:
                                continue
                            framing_seen.add(scope)
                    if record.get("$report_type") == "ProvenanceReport":
                        if provenance_seen or provenance_record is not None:
                            continue
                        provenance_seen = True
                    if (
                        collection_keys
                        and json.dumps(
                            _record_of(record, raw), sort_keys=True, separators=(",", ":")
                        )
                        in collection_keys
                    ):
                        continue
                    if not source_started:
                        if record.get("$report_type") != _ISOLATED_UNIT_REPORT_TYPE:
                            out_fh.write(json.dumps(_isolated_unit_report(unit, 0)) + "\n")
                            wrote = True
                        source_started = True
                    out_fh.write(_line_of(record, raw).decode())
                    wrote = True
            if collection_records:
                out_fh.write(json.dumps(_isolated_unit_report("<collection>", 0)) + "\n")
                wrote = True
            for record in collection_records:
                out_fh.write(json.dumps(record) + "\n")
                wrote = True
            # Provenance rides along with real records, never alone: a stream
            # containing only the framework version would conjure a report.jsonl
            # for a run that recorded nothing. Absence is the designed signal
            # (a missing shard stream reads as partial at merge time).
            if provenance_record is not None and wrote:
                out_fh.write(json.dumps(dict(provenance_record)) + "\n")
        if wrote:
            replace_when_free(tmp_path, output_path)
        else:
            tmp_path.unlink(missing_ok=True)
    finally:
        tmp_path.unlink(missing_ok=True)
    return wrote


def _build_per_unit_details_from_record_sources(
    state_file: Path,
    *,
    units: Sequence[str],
    inline_records_by_unit: Mapping[str, Sequence[Mapping[str, Any]]],
    consult_cache: bool = True,
) -> dict[str, dict[str, Any]]:
    """Build per-unit detail blocks from cache shards with inline fallback.

    ``consult_cache=False`` draws from the inline records only (B1/R5-F5):
    a refused separate report must never render the other run's cached
    records, and must not delete them either.
    """
    details: dict[str, dict[str, Any]] = {}
    for unit in _ordered_report_record_units(units, inline_records_by_unit):
        detail = _build_detail_from_report_records(
            _iter_unit_report_record_source(
                state_file, unit, inline_records_by_unit, consult_cache=consult_cache
            )
        )
        if detail is not None:
            details[unit] = detail
    return details


# The only consumer of these records is build_quality_audit(); it reads just
# these top-level fields. Projecting to them drops the heavy unused fields
# (rv-trace user_properties, captured sections, keywords, location, timings) so
# the in-container quality pass holds ~3x less than the full records. Verified
# byte-identical against real artifacts (tests/test_jsonl_streaming.py). If the
# quality audit starts reading a new record field, add it here (the golden test
# on quality.json will catch the omission). Two user properties are kept: a positive
# call's pkcs11_claimed_op for the hollow-pass oracle, and the clean-ups that the
# module refused; every other user property stays dropped. A claim also gets what the
# call counters say about it, see `counted_tests`.
_QUALITY_AUDIT_RECORD_FIELDS = frozenset(
    {
        "$report_type",
        "nodeid",
        "when",
        "outcome",
        "wasxfail",
        "longrepr",
        "reason",
        "count",
        "nodeids",
        "sources",
        "selection_coverage",
        "selected_mechanisms",
        "rejected_reason_counts",
        "rejected_mechanisms",
    }
)


def _positive_call_claim(rec: Mapping[str, Any]) -> str | None:
    """The claimed op of a passing call record, else None.

    The hollow-pass oracle counts positive call claims; every other user
    property (rv traces, classifications) stays dropped by the projection.
    """
    if rec.get("$report_type", "TestReport") != "TestReport":
        return None
    if str(rec.get("when", "")) != "call" or str(rec.get("outcome", "")) != "passed":
        return None
    return _first_claimed_op(rec)


def extract_quality_report_records_from_jsonl(jsonl_path: Path) -> list[dict[str, Any]]:
    """Extract the quality-audit-relevant report-log records from JSONL.

    Streams + filters to TestReport/SelectionReport in one pass and projects each
    record to the fields build_quality_audit reads, so the full record set is
    never materialized.
    """
    records: list[dict[str, Any]] = []
    # Streamed via the shared binary-decode iterator (see report_log.py's
    # iter_report_log_records) rather than a text-mode `for line in fh` loop, so a
    # single undecodable byte anywhere in the file only drops that one line instead
    # of raising UnicodeDecodeError and losing every remaining record.
    counters = CounterReader()
    claims: list[tuple[dict[str, Any], Counted]] = []
    for rec in _iter_report_log_records(jsonl_path):
        report_type = rec.get("$report_type", "TestReport")
        if not isinstance(report_type, str):
            # Present-but-malformed framing (JSON null, a list, ...): an
            # unknown record type, skipped like any other unknown type and
            # never hashed (an unhashable value aborts the projection).
            continue
        counted = counters.read(rec)
        if report_type in {"TestReport", "SelectionReport"}:
            slim = {k: v for k, v in rec.items() if k in _QUALITY_AUDIT_RECORD_FIELDS}
            slim.pop(CLAIM_STATE, None)  # only the counters of this log say it
            claim = _positive_call_claim(rec)
            kept: list[Any] = [] if claim is None else [["pkcs11_claimed_op", claim]]
            kept += refused_cleanups.properties_of(rec.get("user_properties"))
            if kept:
                slim["user_properties"] = kept
            if counted is not None and counted.claim is not None and rec.get("when") == "call":
                claims.append((slim, counted))
            records.append(slim)
    counters.settle()
    for slim, counted in claims:
        slim[CLAIM_STATE] = counted.claim_state
    return records


# Bounded sample size for QualityReportEvidence.unclassified.samples. Bounding the
# sample list keeps this extractor's memory footprint small even on a chatty run; the
# authoritative counts (occurrences, unique_testcases, phase/target/attempt counts,
# per_file_counts) are always computed from the full stream and are never derived from
# len(samples) or otherwise capped by it.
_MAX_UNCLASSIFIED_SAMPLES = 20

_UNCLASSIFIED_REASON = "unclassified"


def _has_classifications(line: bytes) -> bool:
    return can_contain(line, "pkcs11_classification")


def extract_quality_report_evidence_from_jsonl(
    jsonl_paths: Sequence[Path],
) -> QualityReportEvidence:
    """Extract raw ``unclassified``-classification occurrence evidence from JSONL sources.

    ``jsonl_paths`` is the full list of declared authoritative raw report-log sources (one
    per shard/isolated-run artifact the caller expects to exist) -- NOT the six re-exporting
    modules' single merged ``report.jsonl`` path, though a single-element list is exactly
    that common case. A path that does not exist on disk counts as a missing source and
    contributes to a ``"partial"`` status with lower-bound counts; this function never
    raises for a missing source or a failed open. An I/O error while consuming
    an open stream propagates rather than returning an apparently complete prefix.

    This reads the immutable, unmodified raw stream directly (via
    :func:`iter_classification_occurrences` over :func:`iter_report_log_records`), entirely
    separate from :func:`extract_quality_report_records_from_jsonl`'s repaired/projected
    stream -- the two must never be conflated (see the shared F11 contract). Marker
    provenance (``IsolatedUnitReport`` target/attempt) is reset for every source in
    ``jsonl_paths`` (a fresh :func:`iter_classification_occurrences` call per source) and at
    every ``SessionStart`` within a source, so an unmarked shard never inherits a prior
    shard's marker.

    Returns a :class:`QualityReportEvidence` whose ``unclassified`` block is ``None`` --
    never a zero-valued block -- when no declared source could be inspected at all
    (``status == "unavailable"``, including when ``jsonl_paths`` is empty).
    """
    malformed_records = 0
    malformed_markers = 0
    malformed_properties = 0
    malformed_entries = 0

    def _on_invalid() -> None:
        nonlocal malformed_records
        malformed_records += 1

    def _on_malformed_marker() -> None:
        nonlocal malformed_markers
        malformed_markers += 1

    def _on_malformed_property() -> None:
        nonlocal malformed_properties
        malformed_properties += 1

    def _on_malformed_entry() -> None:
        nonlocal malformed_entries
        malformed_entries += 1

    expected_sources = len(jsonl_paths)
    missing_sources = 0
    failed_opens = 0

    def _on_open_error(_exc: OSError) -> None:
        nonlocal failed_opens
        failed_opens += 1

    occurrences_total = 0
    canonical_nodeids: set[str] = set()
    exact_duplicates = 0
    phase_counts: Counter[str] = Counter()
    target_counts: Counter[str] = Counter()
    attempt_counts: Counter[int] = Counter()
    unattributed = 0
    per_file_counts: Counter[str] = Counter()
    samples: list[ClassificationOccurrence] = []
    seen_duplicate_keys: set[tuple[str, int, str, str, str]] = set()

    for source_index, path in enumerate(jsonl_paths):
        if not path.is_file():
            missing_sources += 1
            continue
        # Account for the stream we actually consume, not a separate probe
        # that could succeed before the real open fails. Open errors also
        # trigger on_invalid once; an empty but readable source is valid.
        raw_records = _iter_report_log_records(
            path, on_invalid=_on_invalid, on_open_error=_on_open_error, needs=_has_classifications
        )
        for occurrence in _iter_classification_occurrences(
            raw_records,
            source_index=source_index,
            reason_filter=_UNCLASSIFIED_REASON,
            on_malformed_marker=_on_malformed_marker,
            on_malformed_property=_on_malformed_property,
            on_malformed_entry=_on_malformed_entry,
        ):
            occurrences_total += 1
            canonical_nodeids.add(occurrence.canonical_nodeid)
            phase_counts[occurrence.phase] += 1
            per_file_counts[occurrence.canonical_nodeid.split("::", 1)[0]] += 1
            if occurrence.target is not None and occurrence.attempt is not None:
                target_counts[occurrence.target] += 1
                attempt_counts[occurrence.attempt] += 1
                dup_key = (
                    occurrence.target,
                    occurrence.attempt,
                    occurrence.nodeid,
                    occurrence.phase,
                    json.dumps(occurrence.classification, sort_keys=True, separators=(",", ":")),
                )
                if dup_key in seen_duplicate_keys:
                    exact_duplicates += 1
                else:
                    seen_duplicate_keys.add(dup_key)
            else:
                unattributed += 1
            if len(samples) < _MAX_UNCLASSIFIED_SAMPLES:
                samples.append(occurrence)

    malformed_total = (
        malformed_records + malformed_markers + malformed_properties + malformed_entries
    )

    readable_sources = expected_sources - missing_sources - failed_opens
    if readable_sources == 0:
        status_reasons = (
            ("no declared raw source was inspectable",)
            if expected_sources
            else ("no raw source declared",)
        )
        return QualityReportEvidence(
            contract_version=_F11_CONTRACT_VERSION,
            status="unavailable",
            status_reasons=status_reasons,
            expected_sources=expected_sources,
            readable_sources=readable_sources,
            missing_sources=missing_sources,
            malformed_records=malformed_records,
            malformed_markers=malformed_markers,
            malformed_properties=malformed_properties,
            malformed_entries=malformed_entries,
            count_semantics=_F11_COUNT_SEMANTICS,
            unclassified=None,
        )

    lower_bound = missing_sources > 0 or malformed_total > 0
    status_reasons_list: list[str] = []
    if missing_sources:
        status_reasons_list.append(f"missing raw source(s): {missing_sources}")
    if malformed_records:
        status_reasons_list.append(f"malformed JSON/object record(s): {malformed_records}")
    if malformed_markers:
        status_reasons_list.append(f"malformed isolation marker(s): {malformed_markers}")
    if malformed_properties:
        status_reasons_list.append(
            f"malformed classification propert(y/ies): {malformed_properties}"
        )
    if malformed_entries:
        status_reasons_list.append(f"malformed classification entr(y/ies): {malformed_entries}")

    return QualityReportEvidence(
        contract_version=_F11_CONTRACT_VERSION,
        status="partial" if lower_bound else "complete",
        status_reasons=tuple(status_reasons_list),
        expected_sources=expected_sources,
        readable_sources=readable_sources,
        missing_sources=missing_sources,
        malformed_records=malformed_records,
        malformed_markers=malformed_markers,
        malformed_properties=malformed_properties,
        malformed_entries=malformed_entries,
        count_semantics=_F11_COUNT_SEMANTICS,
        unclassified=UnclassifiedEvidence(
            occurrences=occurrences_total,
            lower_bound=lower_bound,
            unique_testcases=len(canonical_nodeids),
            exact_duplicate_occurrences=exact_duplicates,
            phase_counts=dict(phase_counts),
            target_counts=dict(target_counts),
            attempt_counts=dict(attempt_counts),
            unattributed_occurrences=unattributed,
            per_file_counts=dict(per_file_counts),
            samples=tuple(samples),
        ),
    )


def write_quality_json_report(
    path: Path,
    results: Mapping[str, Any],
    *,
    coverage: Mapping[str, Any] | None = None,
    report_log_records: Iterable[Mapping[str, Any]] | None = None,
    quality_report_evidence: QualityReportEvidence | None = None,
    owner_aliases: Any | None = None,
) -> None:
    """Write the quality audit artifact.

    ``quality_report_evidence`` is passed straight through to
    :func:`build_quality_audit` -- see its docstring. Plumbing only: this function does not
    compute or interpret it.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = build_quality_audit(
        results=results,
        coverage=coverage,
        report_log_records=report_log_records,
        quality_report_evidence=quality_report_evidence,
        owner_aliases=owner_aliases,
    )
    # So that a reader can tell whether this file belongs to the results and the log beside it.
    identity = ("run_ids", "run_ids_not_in_report", "run_pairs_unproven")
    payload |= {key: results[key] for key in identity if key in results}
    write_whole_text(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def write_report_jsonl(jsonl_paths: list[Path], output_path: Path) -> None:
    """Stream-concatenate per-unit JSONL temp files into a single artifact.

    Writes to a sibling .tmp file first, then atomically renames to
    output_path.  Deletes all source JSONL temp files in a finally block
    regardless of success or failure.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_suffix(".jsonl.tmp")
    try:
        with tmp_path.open("wb") as out_fh:
            for src in jsonl_paths:
                try:
                    with src.open("rb") as in_fh:
                        shutil.copyfileobj(in_fh, out_fh)
                except (FileNotFoundError, OSError):
                    pass  # missing temp file - skip silently
        replace_when_free(tmp_path, output_path)
    finally:
        tmp_path.unlink(missing_ok=True)
        for src in jsonl_paths:
            src.unlink(missing_ok=True)


def _infer_unit_target_from_records(
    records: Sequence[Mapping[str, Any]],
    candidate_targets: set[str],
    *,
    owner_aliases: _ReportOwnerAliases | None = None,
) -> str | None:
    aliases = owner_aliases or _build_report_owner_aliases(sorted(candidate_targets))
    owners: list[str] = []
    explicit_owner: str | None = None
    for record in records:
        report_type = record.get("$report_type", "TestReport")
        if not isinstance(report_type, str):
            # Present-but-malformed framing: an unknown record type, never
            # hashed (an unhashable value would abort the reader).
            continue
        if report_type not in {
            "TestReport",
            "CollectReport",
            "HarnessError",
            "ProcessReport",
            _ISOLATED_UNIT_REPORT_TYPE,
        }:
            continue
        field = (
            "target" if report_type in {"ProcessReport", _ISOLATED_UNIT_REPORT_TYPE} else "nodeid"
        )
        value = str(record.get(field, "")).strip()
        if report_type == "CollectReport" and not value and record.get("outcome") == "passed":
            continue
        if report_type == _ISOLATED_UNIT_REPORT_TYPE:
            owner = aliases.candidate_for_target(value) if value else None
            if owner is None:
                raise ValueError(
                    f"cannot safely reconstruct report ownership; unknown owner marker {value!r}"
                )
            if explicit_owner is not None and owner != explicit_owner:
                raise ValueError(
                    "ambiguous explicit report ownership within one record chunk: "
                    f"{explicit_owner}, {owner}"
                )
            explicit_owner = owner
            continue

        if report_type == "ProcessReport":
            owner = aliases.candidate_for_target(value) if value else None
            possible_owners = frozenset({owner}) if owner is not None else frozenset()
        else:
            possible_owners = aliases.possible_legacy_owners(value) if value else frozenset()
        if explicit_owner is not None:
            if explicit_owner == "<collection>" and report_type == "CollectReport":
                continue
            if possible_owners and explicit_owner not in possible_owners:
                raise ValueError(
                    "conflicting report ownership: "
                    f"marker owns {explicit_owner!r}, record belongs to "
                    f"{', '.join(sorted(possible_owners))}"
                )
            continue
        if not possible_owners:
            raise ValueError(
                "cannot safely reconstruct report ownership; "
                f"unmarked record owner {value!r} is unknown"
            )
        if len(possible_owners) > 1:
            raise ValueError(
                "ambiguous legacy report ownership for "
                f"{value!r}: {', '.join(sorted(possible_owners))}"
            )
        owners.extend(possible_owners)

    if explicit_owner is not None:
        return explicit_owner
    if not owners:
        return None
    unique_owners = list(dict.fromkeys(owners))
    if len(unique_owners) != 1:
        raise ValueError(
            "ambiguous report ownership within one legacy record chunk: " + ", ".join(unique_owners)
        )
    return unique_owners[0]


def _unit_candidate_from_record(
    record: Mapping[str, Any],
    candidate_targets: set[str],
    *,
    owner_aliases: _ReportOwnerAliases | None = None,
) -> str | None:
    aliases = owner_aliases or _build_report_owner_aliases(sorted(candidate_targets))
    report_type = record.get("$report_type", "TestReport")
    if not isinstance(report_type, str):
        return None
    if report_type not in {
        "TestReport",
        "CollectReport",
        "HarnessError",
        "ProcessReport",
        _ISOLATED_UNIT_REPORT_TYPE,
    }:
        return None
    field = "target" if report_type in {"ProcessReport", _ISOLATED_UNIT_REPORT_TYPE} else "nodeid"
    nodeid = str(record.get(field, "")).strip()
    if not nodeid:
        return None
    if report_type in {"ProcessReport", _ISOLATED_UNIT_REPORT_TYPE}:
        return aliases.candidate_for_target(nodeid)
    return aliases.owner_for_nodeid(nodeid)


def _extract_unit_report_records_from_jsonl(
    jsonl_path: Path,
    *,
    candidate_targets: set[str],
    owner_aliases: _ReportOwnerAliases | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Split a merged report.jsonl back into per-unit record chunks."""
    records_by_unit: dict[str, list[dict[str, Any]]] = {}
    for unit_target, records in _iter_unit_report_record_chunks_from_jsonl(
        jsonl_path,
        candidate_targets=candidate_targets,
        owner_aliases=owner_aliases,
    ):
        records_by_unit.setdefault(unit_target, []).extend(records)
    return records_by_unit


def _iter_unit_report_record_chunks_from_jsonl(
    jsonl_path: Path,
    *,
    candidate_targets: set[str],
    owner_aliases: _ReportOwnerAliases | None = None,
) -> Iterable[tuple[str, list[dict[str, Any]]]]:
    """Yield per-unit record chunks from a merged report.jsonl without a full map."""
    aliases = owner_aliases or _build_report_owner_aliases(sorted(candidate_targets))
    current_chunk: list[dict[str, Any]] = []
    current_target: str | None = None

    def pop_current_chunk() -> tuple[str, list[dict[str, Any]]] | None:
        nonlocal current_chunk, current_target
        if not current_chunk:
            return None
        unit_target = _infer_unit_target_from_records(
            current_chunk,
            candidate_targets,
            owner_aliases=aliases,
        )
        chunk = current_chunk
        current_chunk = []
        current_target = None
        if unit_target is not None:
            return unit_target, chunk
        raise ValueError(
            "cannot safely reconstruct report ownership; original report was not replaced"
        )

    for record in _iter_report_log_records(jsonl_path):
        # RecoveryAttempt is a global archival record, not part of the preceding unit's
        # TestReport chunk. The final merge writes the authoritative state history once.
        if record.get("$report_type") in ("RecoveryAttempt", _ISOLATED_UNIT_REPORT_TYPE):
            chunk = pop_current_chunk()
            if chunk is not None:
                yield chunk
            if record.get("$report_type") == "RecoveryAttempt":
                continue
        record_target = _unit_candidate_from_record(
            record,
            candidate_targets,
            owner_aliases=aliases,
        )
        if current_chunk and current_chunk[0].get("$report_type") == _ISOLATED_UNIT_REPORT_TYPE:
            record_target = current_target
        if (
            current_chunk
            and current_target is not None
            and record_target is not None
            and record_target != current_target
        ):
            chunk = pop_current_chunk()
            if chunk is not None:
                yield chunk
        current_chunk.append(record)
        if current_target is None and record_target is not None:
            current_target = record_target

    chunk = pop_current_chunk()
    if chunk is not None:
        yield chunk


def _report_record_cache_has_records(state_file: Path, unit: str) -> bool:
    for _record in _iter_report_log_records(_report_record_cache_path(state_file, unit)):
        return True
    return False


def _validate_legacy_report_ownership(
    jsonl_path: Path,
    *,
    candidate_targets: set[str],
    owner_aliases: _ReportOwnerAliases,
) -> None:
    """Validate every source chunk before replacing any report-record cache."""
    for _unit, _records in _iter_unit_report_record_chunks_from_jsonl(
        jsonl_path,
        candidate_targets=candidate_targets,
        owner_aliases=owner_aliases,
    ):
        pass


def _seed_missing_report_record_caches_from_jsonl(
    state_file: Path,
    jsonl_path: Path,
    *,
    candidate_targets: set[str],
    skip_units: Iterable[str] = (),
    owner_aliases: _ReportOwnerAliases | None = None,
) -> None:
    """Populate absent per-unit cache shards by streaming an existing merged report."""
    skip_unit_set = set(skip_units)
    if all(
        unit in skip_unit_set or _report_record_cache_has_records(state_file, unit)
        for unit in candidate_targets
    ):
        return
    aliases = owner_aliases or _build_report_owner_aliases(sorted(candidate_targets))
    _validate_legacy_report_ownership(
        jsonl_path,
        candidate_targets=candidate_targets,
        owner_aliases=aliases,
    )
    existing_cache_units: set[str] = set()
    tmp_paths: dict[str, Path] = {}
    attempts_by_unit: dict[str, int] = {}
    try:
        for unit, records in _iter_unit_report_record_chunks_from_jsonl(
            jsonl_path,
            candidate_targets=candidate_targets,
            owner_aliases=aliases,
        ):
            if unit in skip_unit_set or unit in existing_cache_units:
                continue
            if unit not in tmp_paths and _report_record_cache_has_records(state_file, unit):
                existing_cache_units.add(unit)
                continue
            cache_path = _report_record_cache_path(state_file, unit)
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = tmp_paths.get(unit)
            if tmp_path is None:
                tmp_path = cache_path.with_suffix(".jsonl.resume.tmp")
                tmp_path.unlink(missing_ok=True)
                tmp_paths[unit] = tmp_path
            with tmp_path.open("a", encoding="utf-8") as out_fh:
                if not any(
                    record.get("$report_type") == _ISOLATED_UNIT_REPORT_TYPE for record in records
                ):
                    attempt = attempts_by_unit.get(unit, 0)
                    out_fh.write(json.dumps(_isolated_unit_report(unit, attempt)) + "\n")
                    attempts_by_unit[unit] = attempt + 1
                for record in records:
                    out_fh.write(json.dumps(record) + "\n")
        for unit, tmp_path in tmp_paths.items():
            replace_when_free(tmp_path, _report_record_cache_path(state_file, unit))
    finally:
        for tmp_path in tmp_paths.values():
            tmp_path.unlink(missing_ok=True)


def _write_report_jsonl_from_record_map(
    report_records_by_unit: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    units: list[str],
    output_path: Path,
) -> None:
    """Write a merged report.jsonl from in-memory per-unit record groups."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_suffix(".jsonl.tmp")
    written_units: set[str] = set()
    try:
        # newline="\n": report.jsonl is a machine artifact with LF-exact
        # bytes on every platform (no CRLF smudge on Windows checkouts).
        with tmp_path.open("w", encoding="utf-8", newline="\n") as out_fh:
            for unit in units:
                for record in report_records_by_unit.get(unit, []):
                    out_fh.write(json.dumps(record) + "\n")
                written_units.add(unit)
            for unit in sorted(report_records_by_unit):
                if unit in written_units:
                    continue
                for record in report_records_by_unit[unit]:
                    out_fh.write(json.dumps(record) + "\n")
        replace_when_free(tmp_path, output_path)
    finally:
        tmp_path.unlink(missing_ok=True)


_COMPLIANCE_NOTE_FIELDS = ("description", "level", "reference", "test_id", "nodeid")


def _compliance_notes_from_user_properties(
    user_properties: Any,
    *,
    nodeid: str,
) -> list[dict[str, str]]:
    if not isinstance(user_properties, list):
        return []

    notes: list[dict[str, str]] = []
    for prop in user_properties:
        if not isinstance(prop, (list, tuple)) or len(prop) != 2:
            continue
        name, value = prop
        if name != "pkcs11_compliance_notes" or not isinstance(value, list):
            continue
        for raw_note in value:
            if not isinstance(raw_note, Mapping):
                continue
            note = {
                field: str(raw_note.get(field, ""))
                for field in _COMPLIANCE_NOTE_FIELDS
                if raw_note.get(field, "") not in (None, "")
            }
            if "nodeid" not in note and nodeid:
                note["nodeid"] = nodeid
            if note.get("description") and note.get("level"):
                notes.append(note)
    return notes


_LOGICAL_TEST_OUTCOMES = "_logical_test_outcomes"
_DIAGNOSTIC_COUNTS = "_diagnostic_counts"
_LOGICAL_SKIP_REASONS = "_logical_skip_reasons"
# Compatibility name for existing direct readers and the unit-detail facade.
_outcome_is_higher = outcome_is_higher


def _static_skip_from_markers(
    markers: Sequence[Mapping[str, Any]],
) -> tuple[str, int] | None:
    """Recover static-skip provenance from enriched isolated-unit markers.

    Returns (reason, skipped) when the last well-formed marker carries a
    positive count under a non-refusal reason. Plain attempt markers carry
    no reason and never synthesize evidence; unprovable markers route to
    `_refusal_from_markers` instead; the caller guarantees no other
    evidence record was seen.
    """

    last = _last_wellformed_marker(markers)
    if last is None:
        return None
    reason = last.get("reason")
    skipped = last.get("skipped")
    if not isinstance(reason, str) or reason.startswith(_UNPROVABLE_REASON_PREFIX):
        return None
    if isinstance(skipped, int) and skipped > 0:
        return (reason, skipped)
    return None


def _last_wellformed_marker(
    markers: Iterable[Mapping[str, Any]],
) -> Mapping[str, Any] | None:
    """Return the last well-formed static-skip marker, if any."""
    found: Mapping[str, Any] | None = None
    for rec in markers:
        if _marker_is_wellformed(rec):
            found = rec
    return found


def _refusal_from_markers(
    markers: Iterable[Mapping[str, Any]],
) -> tuple[str, str] | None:
    """Recover an unprovable-count refusal from enriched markers.

    Returns (target, reason) when the last well-formed marker carries
    the unprovable prefix (any count -- the flag dominates a disclaimed
    number, which is never counted). Otherwise None.
    """
    last = _last_wellformed_marker(markers)
    if last is None:
        return None
    reason = last.get("reason")
    if isinstance(reason, str) and reason.startswith(_UNPROVABLE_REASON_PREFIX):
        target = last.get("target")
        return (str(target) if target is not None else "", reason)
    return None


def _proved_zero_from_markers(
    markers: Sequence[Mapping[str, Any]],
) -> tuple[str, int] | None:
    """Recover proved-zero provenance from enriched markers.

    Returns (reason, 0) when the last well-formed marker carries a
    non-refusal reason with a zero count: zero runnable tests proven,
    never an invented skip. Positive counts route to
    `_static_skip_from_markers` instead.
    """
    last = _last_wellformed_marker(markers)
    if last is None:
        return None
    reason = last.get("reason")
    skipped = last.get("skipped")
    if not isinstance(reason, str) or reason.startswith(_UNPROVABLE_REASON_PREFIX):
        return None
    if skipped == 0 and not isinstance(skipped, bool):
        return (reason, 0)
    return None


def proved_zero_detail(reason: str) -> dict[str, Any]:
    """Build the proved-zero file-skip detail (zero runnable, skip kept).

    Shared by the fresh scheduler disposition and cache reconstruction
    so both read identically (tier-1 F7): zero counts, no tests, the
    zero-count reason entry proving the zero (not an absent unit),
    file-skip provenance, and no incomplete flag. Reducer metadata
    rides present-empty exactly as the rebuild arm emits it.
    """
    return {
        "counts": _empty_counts(),
        "tests": [],
        _LOGICAL_TEST_OUTCOMES: {},
        _DIAGNOSTIC_COUNTS: _empty_counts(),
        _LOGICAL_SKIP_REASONS: {},
        "skip_reasons": {reason: 0},
        "file_skip": True,
    }


def unprovable_count_detail(target: str, reason: str) -> dict[str, Any]:
    """Build the counted harness-error detail for an unprovable count.

    Shared by the fresh scheduler disposition and cache reconstruction
    so both read identically: one counted harness error, zero skips,
    zero provider findings, incomplete + harness-error flags. The
    `file_skip` provenance stays (the unit never executed) while the
    error row keeps the run loud.
    """
    file_counts = _empty_counts()
    file_counts["error"] = 1
    diagnostic = (
        f"{target or 'unit'}: static-skip count unprovable "
        f"({reason}); no test executed, none counted"
    )
    return {
        "counts": file_counts,
        "tests": [
            {
                "nodeid": target or "<unknown>",
                "outcome": "error",
                "evidence_type": "harness",
                "longrepr": diagnostic,
            }
        ],
        _LOGICAL_TEST_OUTCOMES: {},
        _DIAGNOSTIC_COUNTS: _empty_counts(),
        _LOGICAL_SKIP_REASONS: {},
        "skip_reasons": {},
        "file_skip": True,
        "incomplete": True,
        "harness_error": True,
    }


def _build_detail_from_report_records(
    records: Iterable[Mapping[str, Any]],
    *,
    result_record_hook: Callable[[Mapping[str, Any]], None] | None = None,
) -> dict[str, Any] | None:
    """Build detail with one conservative outcome per ordinary logical testcase."""
    counts: dict[str, int] = {
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "xfailed": 0,
        "xpassed": 0,
        "error": 0,
        "crashed": 0,
        "timeout": 0,
    }
    non_passing: list[dict[str, Any]] = []
    compliance_notes: list[dict[str, str]] = []
    seen_compliance_notes: set[tuple[tuple[str, str], ...]] = set()
    refused: list[dict[str, Any]] = []
    skip_reasons: dict[str, int] = {}
    logical_outcomes: dict[str, str] = {}
    # Sparse lifecycle labels of current winners only: replaced winners
    # drop their label, ties keep it. The full winning record is never
    # retained for the hook -- only (nodeid, effective outcome, label).
    winning_lifecycle: set[str] = set()
    logical_skip_reasons: dict[str, str] = {}
    diagnostic_counts = _empty_counts()
    collect_errors: list[Mapping[str, Any]] = []
    harness_errors: list[Mapping[str, Any]] = []
    static_markers: list[Mapping[str, Any]] = []
    saw_evidence = False
    # Malformed diagnostic fragments (bad sections/longrepr shapes,
    # non-string nodeids) never abort the build and never change a
    # verdict, but they degrade the detail to incomplete so the damage
    # is declared instead of silently absorbed.
    damaged_diagnostics = False
    collect_error_files: set[str] = set()
    damaged_files: set[str] = set()
    _current_damage_file: list[str] = [""]

    def _flag_damage() -> None:
        nonlocal damaged_diagnostics
        damaged_diagnostics = True
        if _current_damage_file[0]:
            damaged_files.add(_current_damage_file[0])

    finalize_events: list[Mapping[str, Any]] = []
    # Execution dedup is scoped by attempt framing: equal records in distinct
    # proven attempts are distinct occurrences and all survive, while replays
    # within one scope (or unmarked streams) collapse. Occurrence counters
    # stay global: scopes order attempts, counters order rows.
    execution_records_seen: set[tuple[tuple[str, int | None] | None, str]] = set()
    execution_observations: list[dict[str, Any]] = []
    occurrence_counters: dict[str, int] = {}
    attempt_scope: tuple[str, int | None] | None = None

    for rec in records:
        if not isinstance(rec, Mapping):
            continue

        report_type = rec.get("$report_type", "TestReport")
        when = rec.get("when", "")
        outcome = rec.get("outcome", "")
        nodeid = rec.get("nodeid", "")

        if report_type == "SessionStart":
            # Tier-2 #7: execution dedup is session-scoped (association
            # resets per SessionStart); a new session re-opens every key.
            execution_records_seen.clear()
            attempt_scope = None
            continue

        if report_type == "ProcessReport":
            observation = rec.get("observation")
            if isinstance(observation, Mapping):
                source_key = json.dumps(rec, sort_keys=True, separators=(",", ":"))
                dedup_key = (attempt_scope, source_key)
                if dedup_key not in execution_records_seen:
                    execution_records_seen.add(dedup_key)
                    row = dict(observation)
                    # Report-less nested rows: no enclosing report proves the
                    # occurrence, so they read the explicit unknown value.
                    if row.get("parent_nodeid") is not None and OCCURRENCE_ID_KEY not in row:
                        row[OCCURRENCE_ID_KEY] = UNKNOWN_OCCURRENCE_ID
                    execution_observations.append(row)
            continue

        if report_type == "TeardownFinalize":
            finalize_events.append(rec)
            continue

        if report_type == "CollectReport":
            if outcome != "failed":
                continue
            collect_errors.append(rec)
            saw_evidence = True
            continue

        if report_type == "HarnessError":
            harness_errors.append(rec)
            saw_evidence = True
            continue

        if report_type == _ISOLATED_UNIT_REPORT_TYPE:
            attempt_scope = _marker_attempt_scope(rec)
            static_markers.append(rec)
            continue

        if report_type != "TestReport":
            continue
        saw_evidence = True

        if when not in ("setup", "call", "teardown"):
            continue

        # IN7: observations drain on their owning phase report (all phases).
        observations = _process_observations_from_user_properties(rec.get("user_properties"))
        if observations:
            source_key = json.dumps(rec, sort_keys=True, separators=(",", ":"))
            dedup_key = (attempt_scope, source_key)
            if dedup_key not in execution_records_seen:
                execution_records_seen.add(dedup_key)
                # The enclosing report proves each attached row's
                # occurrence: nth same-parent row in flatten order. First
                # stamp wins; every row consumes a counter slot.
                for observation in observations:
                    parent = observation.get("parent_nodeid")
                    if parent is None:
                        execution_observations.append(observation)
                        continue
                    slot = occurrence_counters.get(str(parent), 0)
                    occurrence_counters[str(parent)] = slot + 1
                    if OCCURRENCE_ID_KEY not in observation:
                        observation[OCCURRENCE_ID_KEY] = f"{parent}#{slot}"
                    execution_observations.append(observation)
        # Finalizers and terminal setups do not have a later call report.
        for note in _compliance_notes_from_user_properties(
            rec.get("user_properties"), nodeid=str(nodeid)
        ):
            key = tuple((field, note.get(field, "")) for field in _COMPLIANCE_NOTE_FIELDS)
            if key in seen_compliance_notes:
                continue
            seen_compliance_notes.add(key)
            compliance_notes.append(note)
        refused += [
            {"nodeid": str(nodeid), **entry}
            for entry in refused_cleanups.refused_in(rec.get("user_properties"))
        ]

        mapped = _map_record_outcome(rec)
        _current_damage_file[0] = str(nodeid).split("::", 1)[0] or "<collection>"
        # Outcome-independent diagnostic validation: every record is
        # flattened once here -- successful setup/teardown reports are
        # filtered out below, and losing retries must not silently
        # drop their diagnostic damage. The winning skip-reason and
        # non-passing entry paths reuse this flattening.
        _hoisted_flat, _hoisted_damaged = _flatten_longrepr_detail(rec.get("longrepr"))
        if _hoisted_damaged:
            _flag_damage()
        _sections_value = rec.get("sections", [])
        if isinstance(_sections_value, list):
            for _section in _sections_value:
                if not (
                    isinstance(_section, list)
                    and len(_section) >= 2
                    and isinstance(_section[0], str)
                    and isinstance(_section[1], str)
                ):
                    _flag_damage()
                    break
        else:
            # Absent sections default to [] above; an explicit null
            # (or any non-list) is malformed damage.
            _flag_damage()
        effective_outcome = logical_test_vote(when, mapped)
        if effective_outcome is None:
            continue
        if not (isinstance(nodeid, str) and nodeid):
            # Malformed identity: keep counting this record (dropping a
            # failure could turn the run green) but declare the damage.
            _flag_damage()
        logical_nodeid = str(nodeid)
        if _outcome_is_higher(effective_outcome, logical_outcomes.get(logical_nodeid)):
            logical_outcomes[logical_nodeid] = effective_outcome
            if rec.get("lifecycle") == "session-teardown":
                winning_lifecycle.add(logical_nodeid)
            else:
                winning_lifecycle.discard(logical_nodeid)
            if effective_outcome == "skipped":
                raw_longrepr = rec.get("longrepr")
                if (
                    isinstance(raw_longrepr, (list, tuple))
                    and len(raw_longrepr) >= 3
                    and isinstance(raw_longrepr[0], str)
                    and isinstance(raw_longrepr[1], int)
                    and not isinstance(raw_longrepr[1], bool)
                    and isinstance(raw_longrepr[2], str)
                ):
                    # Typed skip triple: the third field is the message
                    # verbatim. Strip only the leading pytest prefix --
                    # trailing punctuation belongs to the reason.
                    reason = raw_longrepr[2].strip()
                    if reason.startswith("Skipped:"):
                        reason = reason[len("Skipped:") :].strip()
                    reason = reason or "skipped"
                else:
                    reason = _hoisted_flat
                    if not reason:
                        reason = "skipped"
                    if "Skipped:" in reason:
                        reason = reason.split("Skipped:", 1)[1].strip().rstrip("')") or "skipped"
                logical_skip_reasons[logical_nodeid] = reason
            else:
                logical_skip_reasons.pop(logical_nodeid, None)

        if effective_outcome in {"passed", "skipped"}:
            # Diagnostics were validated outcome-independently above
            # (skipped longreprs in the skip branch).
            continue

        entry: dict[str, Any] = {
            "nodeid": nodeid,
            "outcome": effective_outcome,
            "duration": rec.get("duration", 0.0),
        }
        if when != "call":
            entry["when"] = when
        if rec.get("start") is not None:
            entry["start"] = rec["start"]
        if rec.get("wasxfail") is not None:
            entry["wasxfail"] = rec["wasxfail"]
        flat = _hoisted_flat
        if flat:
            entry["longrepr"] = flat
        if rec.get("location"):
            entry["location"] = rec["location"]
        sections = rec.get("sections", [])
        if isinstance(sections, list):
            for section in sections:
                if isinstance(section, list) and len(section) >= 2:
                    name, content = section[0], section[1]
                    if isinstance(name, str):
                        if not isinstance(content, str):
                            _flag_damage()
                            content = str(content)
                        if "stdout" in name.lower():
                            entry["stdout"] = content
                        elif "stderr" in name.lower():
                            entry["stderr"] = content
                    else:
                        _flag_damage()
                else:
                    _flag_damage()
        else:
            _flag_damage()
        non_passing.append(entry)

    for nodeid, effective_outcome in logical_outcomes.items():
        counts[effective_outcome] = counts.get(effective_outcome, 0) + 1
        if result_record_hook is not None:
            projection: dict[str, Any] = {
                "nodeid": nodeid,
                "outcome": effective_outcome,
            }
            if nodeid in winning_lifecycle:
                projection["lifecycle"] = "session-teardown"
            result_record_hook(projection)
        if effective_outcome == "skipped":
            reason = logical_skip_reasons[nodeid]
            skip_reasons[reason] = skip_reasons.get(reason, 0) + 1

    for rec in collect_errors:
        counts["error"] = counts.get("error", 0) + 1
        diagnostic_counts["error"] += 1
        nodeid = str(rec.get("nodeid", ""))
        file_part = nodeid.split("::", 1)[0] or "<collection>"
        collect_error_files.add(file_part)
        if result_record_hook is not None:
            result_record_hook({**rec, "nodeid": file_part, "outcome": "error"})
        entry = {
            "nodeid": nodeid or file_part,
            "outcome": "error",
            "evidence_type": "collection",
            "duration": rec.get("duration", 0.0),
        }
        flat, damaged_lr = _flatten_longrepr_detail(rec.get("longrepr"))
        if damaged_lr:
            _current_damage_file[0] = file_part
            _flag_damage()
        if flat:
            entry["longrepr"] = flat
        non_passing.append(entry)

    for rec in harness_errors:
        counts["error"] = counts.get("error", 0) + 1
        diagnostic_counts["error"] += 1
        nodeid = str(rec.get("nodeid") or rec.get("target") or "<harness>")
        harness_entry: dict[str, Any] = {
            "nodeid": nodeid,
            "outcome": "error",
            "evidence_type": "harness",
            "duration": rec.get("duration", 0.0),
        }
        for field in ("returncode", "completion_verified", "stdout", "stderr"):
            if field in rec:
                harness_entry[field] = rec[field]
        flat, damaged_lr = _flatten_longrepr_detail(rec.get("longrepr"))
        if damaged_lr:
            _current_damage_file[0] = nodeid.split("::", 1)[0] or "<collection>"
            _flag_damage()
        if flat:
            harness_entry["longrepr"] = flat
        non_passing.append(harness_entry)
        if result_record_hook is not None:
            result_record_hook({**rec, "nodeid": nodeid, "outcome": "error"})

    if finalize_events:
        # Single-event classification lives in core/report_log.py; this
        # consumer keeps its own strongest-event selection below.
        finalize_outcome = _map_finalize_outcome

        priority = {None: 0, "error": 1, "crashed": 2, "timeout": 3}
        finalize = max(finalize_events, key=lambda rec: priority[finalize_outcome(rec)])
        finalize_effective_outcome = finalize_outcome(finalize)
        if finalize_effective_outcome is not None:
            error = str(finalize.get("error") or "").strip()
            if not error:
                rv = finalize.get("rv")
                rv_name = finalize.get("rv_name") or "unknown CK_RV"
                if rv is None:
                    rv_text = "unknown"
                else:
                    try:
                        rv_text = f"0x{int(rv):08x}"
                    except (TypeError, ValueError):
                        rv_text = str(rv)
                error = f"C_Finalize returned {rv_name} ({rv_text})"
            entry = {
                "nodeid": "C_Finalize::teardown",
                "outcome": finalize_effective_outcome,
                "duration": 0.0,
                "longrepr": error,
                # Session-global teardown: not attributable to any file. The
                # marker routes this record to the <lifecycle> pseudo-unit
                # instead of a phantom per-file unit.
                "lifecycle": "session-teardown",
            }
            counts[finalize_effective_outcome] = counts.get(finalize_effective_outcome, 0) + 1
            diagnostic_counts[finalize_effective_outcome] += 1
            non_passing.append(entry)
            if result_record_hook is not None:
                result_record_hook(
                    {
                        "$report_type": "TestReport",
                        "when": "teardown",
                        **entry,
                    }
                )

    executions = execution_observations
    if not any(counts.values()) and not compliance_notes and not executions and not refused:
        if not saw_evidence:
            refusal = _refusal_from_markers(static_markers)
            if refusal is not None:
                target, reason = refusal
                return unprovable_count_detail(target, reason)
            static_skip = _static_skip_from_markers(static_markers)
            if static_skip is not None:
                reason, skipped = static_skip
                file_counts = dict(counts)
                file_counts["skipped"] = skipped
                return {
                    "counts": file_counts,
                    "tests": [],
                    _LOGICAL_TEST_OUTCOMES: {},
                    _DIAGNOSTIC_COUNTS: _empty_counts(),
                    _LOGICAL_SKIP_REASONS: {reason: skipped},
                    "skip_reasons": {reason: skipped},
                    "file_skip": True,
                }
            proved_zero = _proved_zero_from_markers(static_markers)
            if proved_zero is not None:
                reason, _zero = proved_zero
                return proved_zero_detail(reason)
        if damaged_diagnostics:
            # Damage with no countable records (e.g. only a successful
            # setup with malformed diagnostics): preserve a zero-count
            # damaged detail instead of returning None, which the
            # scanner would substitute with a clean zero-count detail.
            damaged_detail: dict[str, Any] = {
                "counts": dict(counts),
                "tests": [],
                _LOGICAL_TEST_OUTCOMES: {},
                _DIAGNOSTIC_COUNTS: _empty_counts(),
                _LOGICAL_SKIP_REASONS: {},
                "incomplete": True,
                "diagnostic_damage": True,
            }
            if damaged_files:
                damaged_detail["diagnostic_damage_files"] = sorted(damaged_files)
            return damaged_detail
        return None
    result: dict[str, Any] = {
        "counts": counts,
        "tests": non_passing,
        _LOGICAL_TEST_OUTCOMES: logical_outcomes,
        _DIAGNOSTIC_COUNTS: diagnostic_counts,
        _LOGICAL_SKIP_REASONS: logical_skip_reasons,
    }
    if collect_errors:
        result["incomplete"] = True
        if collect_error_files:
            result["incomplete_files"] = sorted(collect_error_files)
    if damaged_diagnostics:
        result["incomplete"] = True
        # Diagnostic damage is not collection damage: without this
        # marker the JUnit writer's legacy fallback reclassifies every
        # error entry (incl. provider setup failures) as collection
        # evidence solely because diagnostics were damaged.
        result["diagnostic_damage"] = True
        if damaged_files:
            result["diagnostic_damage_files"] = sorted(damaged_files)
    if harness_errors:
        result["incomplete"] = True
        result["harness_error"] = True
    if compliance_notes:
        result["compliance_notes"] = compliance_notes
    if refused:
        result[refused_cleanups.IN_DETAIL] = refused
    if skip_reasons:
        result["skip_reasons"] = skip_reasons
    if executions:
        result["executions"] = executions
    return result


def _build_per_unit_details_from_record_map(
    report_records_by_unit: Mapping[str, Sequence[Mapping[str, Any]]],
) -> dict[str, dict[str, Any]]:
    details: dict[str, dict[str, Any]] = {}
    for unit, records in report_records_by_unit.items():
        detail = _build_detail_from_report_records(records)
        if detail is not None:
            details[unit] = detail
    return details


def extract_run_ids_from_jsonl(jsonl_path: Path) -> list[str]:
    """The IDs of the runs that a report log is from, in the order of the log.

    ``ProvenanceReport`` names the runs that ran tests. Without one, as in a log of an earlier
    release or of a run that ended early, the counters of the calls say it.
    """
    named: dict[str, None] = {}
    counted: dict[str, None] = {}
    with contextlib.suppress(FileNotFoundError), jsonl_path.open("rb") as lines:
        for _line, kind, record in records_of_types(
            lines, "ProvenanceReport", CALL_COUNTERS_REPORT_TYPE
        ):
            if record is None:
                continue
            if kind == "ProvenanceReport":
                named.update(dict.fromkeys(known_run_ids(record.get("run_ids"))))
            else:
                counted.update(dict.fromkeys(known_run_ids([record.get("run_id")])))
    return list(named or counted)


def run_ids_of_a_log(log: Path) -> list[str]:
    """The same for a log that may be missing or unreadable, which its own reader reports."""
    try:
        return extract_run_ids_from_jsonl(log) if log.is_file() else []
    except OSError:
        return []
