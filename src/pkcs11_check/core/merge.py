"""Merge artifacts from parallel shard runs into one combined result set.

A "shard" is one container/process that ran ``pkcs11-check test`` over a
*disjoint subset* of the test files (each against its own isolated PKCS#11
server/token). Combining their artifact directories reproduces the artifacts a
single full run would have produced:

- ``report.jsonl``  : concatenation of the shard JSONL files (record sets are
  disjoint by unit, so the union is the full record set), with a compatibility
  enrichment that copies teardown-only RV traces onto failed/xfail reports from
  older shard artifacts.
- ``results.json``  : summary counters summed, ``units`` lists concatenated,
  ``call_counters`` merged from the per-shard JSONL extracts (fresh marker/pid
  provenance per shard, then summed/ANDed/concatenated with conditional
  round/shard tags, plus the per-round blocks under shard-namespaced
  ``by_round`` keys), so the merge is exact and order-independent for
  counters too.
- ``coverage.json`` : recomputed from the concatenated JSONL via the existing
  :func:`extract_coverage_from_jsonl`, which unions names and sums counts and
  is order-independent — so the merge is exact (a split→merge round-trip
  reproduces the original).
- ``quality.json``  : regenerated (it is a pure function of the merged results +
  coverage + records).

The merge logic is intentionally a thin orchestration over functions that
already exist in :mod:`pkcs11_check.core.file_runner`; the only genuinely new
behaviour is summing summaries, concatenating the per-unit lists, and preserving
failure-local RV trace visibility for shards produced before failed reports
carried their own trace.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import sys
import tempfile
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from pkcs11_check import provenance as provenance_mod
from pkcs11_check.core._file_replace import (
    UNENCODABLE,
    output_problem,
    replace_when_free,
    write_whole_text,
)
from pkcs11_check.core._jsonl_extract import (
    _strip_single_module_tag as _strip_single_module_tag,
)
from pkcs11_check.core._run_guard import RunArtifactsLockedError, run_artifact_guard
from pkcs11_check.core.artifact_bundle import publish_bundle
from pkcs11_check.core.case_junit import CaseReport
from pkcs11_check.core.counters_schema import (
    canonicalize_module_first,
    merge_module_first,
)
from pkcs11_check.core.expected_failures import Policy, review_problem, review_report
from pkcs11_check.core.file_runner import (
    extract_call_counters_from_jsonl,
    extract_coverage_from_jsonl,
    extract_quality_report_evidence_from_jsonl,
    extract_quality_report_records_from_jsonl,
    extract_run_ids_from_jsonl,
    postprocess_jsonl_to_unified,
    write_quality_json_report,
)
from pkcs11_check.core.merge_input import snapshot_stream
from pkcs11_check.core.nodeids import name_across_runs, named_by, normalize_nodeid
from pkcs11_check.core.plan_shape import expected_pool
from pkcs11_check.core.report_log import (
    _ISOLATED_UNIT_REPORT_TYPE as _ISOLATED_UNIT_REPORT_TYPE,
)
from pkcs11_check.core.report_log import (
    iter_report_log_records as _iter_report_log_records,
)
from pkcs11_check.core.report_log import iter_user_properties as _iter_user_properties
from pkcs11_check.core.report_log import lifecycle_failed, logical_test_vote
from pkcs11_check.core.report_log import map_report_record_outcome as _map_record_outcome
from pkcs11_check.core.report_log import marker_attempt_scope as _promotion_attempt_scope
from pkcs11_check.core.report_log import outcome_is_higher as _outcome_is_higher
from pkcs11_check.core.report_log import (
    parse_report_log_line as _parse_report_log_line,
)
from pkcs11_check.core.report_log import user_property_names as _user_property_names
from pkcs11_check.core.request_history import Change, describe_changes, settle_shards
from pkcs11_check.core.run_metrics import (
    MERGE_FAILURE_OUTCOMES,
    RESULT_OUTCOME_KEYS,
    RUN_UNITS,
    compute_child_subprocess_counts,
    only_a_time_limit_is_open,
    run_is_incomplete,
    unit_has_no_test,
    unit_is_evidence_only,
)
from pkcs11_check.core.shard_execution import (
    RECEIPT_FILENAME,
    RESULTS_FILENAME,
    ShardAdmissionError,
    ShardReceiptV2,
    adapt_receipt,
    load_shard_receipt_with_digest,
)
from pkcs11_check.core.shard_plan import (
    ShardAssignment,
    ShardPlan,
    ShardReceipt,
    _strict_parse_json,
    validate_shard_receipts,
)
from pkcs11_check.core.subprocess_trace import extract_subprocess_rv_trace
from pkcs11_check.core.test_selection import CaseSelection, load_case_selection

_SUMMARY_KEYS = RESULT_OUTCOME_KEYS
#: What a merge writes into its folder.
_MERGED_FILES = ("report.jsonl", "results.json", "coverage.json", "quality.json")


def _concat_jsonl(paths: list[Path], output_path: Path) -> frozenset[int]:
    """Non-destructively concatenate JSONL files into ``output_path``.

    Unlike ``file_runner.write_report_jsonl`` this does NOT delete the sources
    (they are shard artifacts we want to keep), and it ensures a trailing
    newline between files so records never run together.

    Returns the cumulative yielded-record offsets at which each source file
    ends (all but the last existing source), counted in this same single
    read pass that copies the bytes: a source mutated after concatenation
    cannot move its boundary. The counting mirrors the shared record
    iterator exactly (blank-bytes lines skipped, then
    :func:`parse_report_log_line`), so the offsets match the yielded-record
    positions the coverage extractor enumerates over the merged stream,
    including the newline guard between files. The hollow-pass oracle
    treats each offset as a session boundary (R4 finding 4): claims before
    any SessionStart of their own file are unmeasured and never inherit a
    prior file's telemetry. The offsets travel out-of-band; the merged
    bytes stay a pure concatenation.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    counts: list[int] = []
    with output_path.open("wb") as out_fh:
        for src in paths:
            if not src.exists():
                continue  # mirror the historical skip of an absent shard file
            count = 0
            written = 0
            last_byte = b""
            with src.open("rb") as in_fh:
                for raw_line in in_fh:
                    out_fh.write(raw_line)
                    written += len(raw_line)
                    if raw_line:
                        last_byte = raw_line[-1:]
                    if not raw_line.strip():
                        continue
                    if _parse_report_log_line(raw_line) is not None:
                        count += 1
            counts.append(count)
            # Guard against a source file that does not end in a newline,
            # judged from the bytes just copied (never a re-read).
            if written and last_byte != b"\n":
                out_fh.write(b"\n")
    boundaries: set[int] = set()
    total = 0
    for count in counts[:-1]:
        total += count
        if total > 0:
            boundaries.add(total)
    return frozenset(boundaries)


def _record_needs_rv_trace(record: dict[str, Any]) -> bool:
    return record.get("outcome") == "failed" or record.get("wasxfail") is not None


def _record_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return "\n".join(_record_text(v) for v in value.values())
    if isinstance(value, list):
        return "\n".join(_record_text(v) for v in value)
    return ""


def _rv_trace_props(record: dict[str, Any]) -> list[list[Any]]:
    props: list[list[Any]] = []
    current_trace_len = 0
    for prop in _iter_user_properties(record):
        if not isinstance(prop, (list, tuple)) or len(prop) != 2:
            continue
        name, value = prop
        if not isinstance(name, str):
            # A non-string name (a list, a dict, ...) can never be a trace
            # tag; skipping it here also keeps the set-membership test below
            # from hashing an unhashable name (TypeError aborts the merge).
            continue
        if name in {"pkcs11_rv_trace", "pkcs11_rv_trace_dropped"}:
            # A non-list trace value is malformed evidence: it must not
            # participate in promotion at all (not counted, not stored).
            if name == "pkcs11_rv_trace" and not isinstance(value, list):
                continue
            props.append([name, value])
            if name == "pkcs11_rv_trace":
                current_trace_len = len(value)

    trace = extract_subprocess_rv_trace(_record_text(record.get("longrepr")))
    if trace and len(trace) > current_trace_len:
        props = [prop for prop in props if prop[0] != "pkcs11_rv_trace"]
        props.append(["pkcs11_rv_trace", trace])
    return props


def _stream_records(jsonl_path: Path) -> Iterator[dict[str, Any]]:
    """Yield parsed dict records from a JSONL file line-by-line (no load-all).

    Delegates to the shared binary-decode iterator (report_log.iter_report_log_records)
    rather than a text-mode `for line in fh` loop, so a single undecodable byte anywhere
    in the file only drops that one line instead of raising UnicodeDecodeError and losing
    every remaining record.
    """
    yield from _iter_report_log_records(jsonl_path)


class _PromotionSegments:
    """Segment counter for trace promotion, mirroring the coverage
    extractor's boundary vocabulary: shard-file boundaries, SessionStart,
    SessionFinish, proven attempt changes, and damaged framing each open
    a fresh segment. Traces are elected and applied per segment, so a
    teardown trace can never be credited to a failure in another
    session, attempt, or shard. Legacy unmarked streams stay in
    segment 0 and promote exactly as before.
    """

    def __init__(self, shard_boundaries: frozenset[int]) -> None:
        self._boundaries = shard_boundaries
        self.segment = 0
        self._attempt_scope: tuple[str, int | None] | None = None

    def _open_segment(self) -> None:
        # Every boundary forgets the retained attempt identity: a
        # marker repeated verbatim after a shard/damaged boundary must
        # open a fresh scope, exactly as it would standalone.
        self.segment += 1
        self._attempt_scope = None

    def at_yielded(self, yielded_index: int) -> None:
        if yielded_index in self._boundaries:
            self._open_segment()

    def on_invalid(self) -> None:
        self._open_segment()

    def observe(self, record: Mapping[str, Any]) -> int | None:
        """Feed one yielded record. Returns its segment for ordinary
        records, or None for framing records (which open a segment)."""
        report_type = record.get("$report_type", "TestReport")
        if report_type in ("SessionStart", "SessionFinish"):
            self._open_segment()
            return None
        if "$report_type" in record and not isinstance(report_type, str):
            self._open_segment()
            return None
        if report_type == _ISOLATED_UNIT_REPORT_TYPE:
            scope = _promotion_attempt_scope(record)
            if scope != self._attempt_scope:
                self.segment += 1
                self._attempt_scope = scope
            return None
        return self.segment


def _apply_trace_promotion(
    record: dict[str, Any],
    trace_by_node: dict[tuple[int, str], list[list[Any]]],
    segment: int,
) -> bool:
    """Promote the node's best trace onto a failed/xfail report. Returns True if
    the record was modified."""
    if record.get("$report_type", "TestReport") != "TestReport":
        return False
    if not _record_needs_rv_trace(record):
        return False
    trace_props = trace_by_node.get((segment, str(record.get("nodeid", ""))))
    if not trace_props:
        return False
    user_properties = record.setdefault("user_properties", [])
    if not isinstance(user_properties, list):
        return False
    existing = _user_property_names(record)
    changed = False
    for name, value in trace_props:
        if name not in existing:
            user_properties.append([name, value])
            changed = True
            continue
        for index, prop in enumerate(user_properties):
            if not isinstance(prop, (list, tuple)) or len(prop) != 2:
                continue
            existing_name, existing_value = prop
            if existing_name != name:
                continue
            if existing_value in (None, "", [], {}) and value not in (None, "", [], {}):
                user_properties[index] = [name, value]
                changed = True
            break
    return changed


def _promote_rv_traces_to_outcome_reports(
    jsonl_path: Path, *, shard_boundaries: frozenset[int] = frozenset()
) -> frozenset[int]:
    """Copy teardown-only RV traces onto failed/xfail reports for old shard artifacts.

    Streamed in at most two passes so the full record set is never held in
    memory: pass 1 builds the per-segment best trace (segments follow the
    coverage extractor's boundaries); pass 2 streams once more,
    applying the promotion while writing a temp file and tracking whether
    anything actually changed. The temp is renamed over the original only if a
    promotion was applied, otherwise it is discarded (original left untouched).
    Output is byte-identical to the previous detect-then-rewrite implementation.

    Returns the yielded-record offsets at which the rewrite dropped a
    boundary-significant line (R5 finding 1). The rewrite drops every line
    the shared iterator does not yield, as before, so its bytes are
    unchanged for every input; but a non-blank line that fails to parse is
    exactly a line the iterator answers with its invalid hook, and the
    coverage extractor opens a fresh unmeasured segment there (a destroyed
    SessionStart may stand where the damage is). Dropping such a line
    silently would erase that split and let later claims inherit the
    earlier segment's telemetry. Reporting the next yielded index lets the
    caller pass it as an out-of-band boundary (the same channel shard-file
    boundaries already travel), so extraction splits identically while the
    byte-exact merge contract keeps holding for well-formed streams and
    the historical drop behavior stays pinned. Blank-bytes lines never
    fire the invalid hook downstream, so they report no break. When no
    rewrite replaces the file, the damaged lines survive in place and the
    extractor's own hook splits, so the returned set is empty.
    """
    segments = _PromotionSegments(shard_boundaries)
    trace_by_node: dict[tuple[int, str], list[list[Any]]] = {}
    for yielded, record in enumerate(
        _iter_report_log_records(jsonl_path, on_invalid=segments.on_invalid)
    ):
        segments.at_yielded(yielded)
        segment = segments.observe(record)
        if segment is None:
            continue
        if record.get("$report_type", "TestReport") != "TestReport":
            continue
        nodeid = str(record.get("nodeid", ""))
        props = _rv_trace_props(record)
        if not nodeid or not props:
            continue
        key = (segment, nodeid)
        current = trace_by_node.get(key, [])
        # Same list-only discipline as _rv_trace_props: a non-list trace
        # value (int, str, dict) counts as length zero, never raises and
        # never wins by character/key count.
        current_value = dict(current).get("pkcs11_rv_trace") if current else None
        current_trace_len = len(current_value) if isinstance(current_value, list) else 0
        new_value = dict(props).get("pkcs11_rv_trace")
        new_trace_len = len(new_value) if isinstance(new_value, list) else 0
        if not current or new_trace_len > current_trace_len:
            trace_by_node[key] = props

    if not trace_by_node:
        return frozenset()

    tmp_path = jsonl_path.with_suffix(jsonl_path.suffix + ".tmp")
    changed = False
    breaks: set[int] = set()
    yielded = 0
    rewrite_segments = _PromotionSegments(shard_boundaries)
    # Raw binary pass: the classification blank/damaged/valid must mirror
    # the shared iterator line for line. Binary mode keeps LF-exact bytes
    # on every platform and never decodes a damaged line as a whole.
    with jsonl_path.open("rb") as in_fh, tmp_path.open("wb") as out_fh:
        for raw_line in in_fh:
            if not raw_line.strip():
                continue
            parsed_record = _parse_report_log_line(raw_line)
            if parsed_record is None:
                breaks.add(yielded)
                rewrite_segments.on_invalid()
                continue
            rewrite_segments.at_yielded(yielded)
            segment = rewrite_segments.observe(parsed_record)
            if segment is not None and _apply_trace_promotion(
                parsed_record, trace_by_node, segment
            ):
                changed = True
            out_fh.write((json.dumps(parsed_record) + "\n").encode("utf-8"))
            yielded += 1
    if changed:
        replace_when_free(tmp_path, jsonl_path)
        return frozenset(breaks)
    tmp_path.unlink(missing_ok=True)
    return frozenset()


def _stamp_selection_batch_id(
    units: Any,
    batch_id: str,
    *,
    conflict_label: str,
    shard_name: str | None = None,
    overwrite: bool = False,
) -> None:
    """Annotate each real unit with ``batch_id``, refusing an explicit conflict.

    The single definition of the ``::daemon-recovery-`` rule: those synthetic
    units stand for a confirmed daemon death, not for a collected test case, so
    they are never part of a case batch and are deliberately left unstamped.
    Every stamping site in this module goes through here so that rule has one
    definition.

    ``overwrite`` replaces an existing value instead of only filling a missing
    one; a truthy value that disagrees with ``batch_id`` is an error either way.
    """
    for unit in units or []:
        if not isinstance(unit, dict):
            continue
        target = str(unit.get("target", ""))
        if "::daemon-recovery-" in target:
            continue
        unit_batch = unit.get("selection_batch_id")
        if unit_batch and unit_batch != batch_id:
            location = f" in {shard_name}" if shard_name else ""
            raise ValueError(
                f"unit selection_batch_id {unit_batch} does not match "
                f"{conflict_label} {batch_id}{location}"
            )
        if overwrite:
            unit["selection_batch_id"] = batch_id
        else:
            unit.setdefault("selection_batch_id", batch_id)


def _split_coverage_selector(selector: str) -> tuple[str, str | None]:
    """Split a coverage selector into ``(file, node)`` (node ``None`` = whole file)."""
    file_part, sep, node_part = selector.partition("::")
    return file_part, (node_part if sep else None)


def _unit_is_evidence_only(unit: Mapping[str, Any]) -> bool:
    """Whether a unit carries only dropped-execution evidence (Task 3).

    The predicate itself lives in ``core.run_metrics`` so the compliance
    reader classifies the same carrier identically without importing this
    merger; this alias keeps the historical merge-local name.
    """
    return unit_is_evidence_only(unit)


def _unit_coverage_selectors(payload: dict[str, Any]) -> set[str]:
    """Unit-target coverage of an ordinary (selection-free) payload.

    Session-global pseudo-units (``<collection>``, ``<lifecycle>``) legitimately
    repeat in every shard, as do ``::daemon-recovery-`` synthetics (one per
    confirmed daemon death, never part of a case batch), so all are excluded;
    evidence-only units (dropped-execution evidence without counted results)
    claim no coverage either; every other duplicate target is a double-count.
    """
    selectors: set[str] = set()
    for unit in payload.get("units", []) or []:
        if not isinstance(unit, dict):
            continue
        target = str(unit.get("target", ""))
        if not target or target in RUN_UNITS or "::daemon-recovery-" in target:
            continue
        if _unit_is_evidence_only(unit):
            continue
        selectors.add(target)
    return selectors


def _coverage_file_part(selector: str) -> str:
    """File part of a coverage selector (bare file or node), the same in every checkout."""
    return name_across_runs(selector).partition("::")[0]


def _executed_nodeids(shard_dir: Path) -> set[str] | None:
    """``::``-bearing TestReport nodeids executed by one shard, the same in every checkout.

    Returns None when the sidecar is missing, unreadable, or holds a
    malformed line: disjointness is then unprovable and the caller must
    fail closed. File-level synthetic records (abrupt markers whose nodeid
    is a bare file) are excluded — they mark every shard, not tests.
    """
    path = shard_dir / "report.jsonl"
    if not path.is_file():
        return None
    executed: set[str] = set()
    try:
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    return None
                if not isinstance(record, dict):
                    return None
                if record.get("$report_type") != "TestReport":
                    continue
                nodeid = record.get("nodeid")
                if not isinstance(nodeid, str) or "::" not in nodeid:
                    continue
                executed.add(name_across_runs(nodeid))
    except (OSError, UnicodeDecodeError):
        return None
    return executed


def _executed_coverage_excuses_overlap(
    payloads: list[dict[str, Any]],
    payload_selections: list[CaseSelection | None],
    overlap: set[str],
    shard_dirs: list[Path] | None,
    executed_cache: dict[int, set[str] | None],
) -> bool:
    """Whether executed-node evidence excuses a unit-target collision.

    Manifest-less merges only: when every payload claiming an overlapping
    file proves (via its own report.jsonl) a pairwise-disjoint executed
    node set, the file claims are per-node batches, not double execution.
    Any manifest covering the collision, any missing/unreadable/corrupt
    sidecar, or any shared node keeps the refusal.

    ``executed_cache`` (payload index -> executed set) persists across the
    overlap loop's repeated calls so each sidecar is parsed at most once.
    """
    if shard_dirs is None or len(shard_dirs) != len(payloads):
        return False
    overlap_files = {_coverage_file_part(s) for s in overlap}
    basenames = {file.rpartition("/")[2] for file in overlap_files}
    for manifest in payload_selections:
        if manifest is None:
            continue
        manifest_files = {_coverage_file_part(n) for n in manifest.nodeids}
        if manifest_files & overlap_files:
            return False
    executed_sets: list[set[str]] = []
    for idx, (payload, manifest, shard_dir) in enumerate(
        zip(payloads, payload_selections, shard_dirs)
    ):
        if manifest is not None:
            continue
        claimant_files = {_coverage_file_part(s) for s in _unit_coverage_selectors(payload)}
        if not (claimant_files & overlap_files):
            continue
        if idx not in executed_cache:
            executed_cache[idx] = _executed_nodeids(shard_dir)
        executed = executed_cache[idx]
        if executed is None:
            return False
        executed_sets.append(executed)
    if len(executed_sets) < 2:
        return False
    union: set[str] = set()
    for executed in executed_sets:
        # The path begins at the root folder of pytest, which can differ between the shards.
        if executed & union:
            return False
        ours, others = (
            [name for name in names if any(f"{base}::" in name for base in basenames)]
            for names in (executed, union)
        )
        if named_by(ours, others) or named_by(others, ours):
            return False
        union |= executed
    return True


def _validate_selection_payloads(
    payloads: list[dict[str, Any]],
    *,
    testcases_root: Path | None = None,
    shard_dirs: list[Path] | None = None,
) -> list[CaseSelection]:
    """Validate selection metadata consistency across shard payloads.

    ``shard_dirs`` (parallel to ``payloads``) enables the executed-coverage
    fallback: same-file collisions between manifest-less payloads merge
    when every colliding shard proves disjoint executed nodes. The pure
    payload layer passes none and keeps refusing unconditionally.
    """
    payload_selections: list[CaseSelection | None] = []
    for payload in payloads:
        raw_selection = payload.get("selection")
        if raw_selection is not None:
            if not isinstance(raw_selection, dict):
                raise ValueError(
                    f"invalid selection payload: expected dict, got {type(raw_selection).__name__}"
                )
            selection = CaseSelection.from_dict(raw_selection, testcases_root=testcases_root)
            payload_selections.append(selection)
            _stamp_selection_batch_id(
                payload.get("units"),
                selection.batch_id,
                conflict_label="payload batch_id",
            )
        else:
            payload_selections.append(None)
            for unit in payload.get("units", []) or []:
                if isinstance(unit, dict) and unit.get("selection_batch_id"):
                    raise ValueError(
                        "unit has selection_batch_id but payload has no selection manifest"
                    )

    selections = [s for s in payload_selections if s is not None]
    if selections:
        plan_ids = {s.plan_id for s in selections}
        if len(plan_ids) > 1:
            raise ValueError(
                f"conflicting selection plan IDs across merged shards: {sorted(plan_ids)}"
            )
        seen_batch_ids: set[str] = set()
        for s in selections:
            if s.batch_id in seen_batch_ids:
                raise ValueError(f"duplicate selection batch ID in merge: {s.batch_id}")
            seen_batch_ids.add(s.batch_id)

    # Unified coverage-overlap check (F19, extended by N-002/F-015): a payload
    # contributes its selection nodeids when it has a manifest (the
    # authoritative membership — per-file units in selection payloads
    # legitimately repeat across disjoint batches), else its unit targets.
    # The mere presence of a selection must not disable the ordinary checks.
    #
    # Ownership-indexed: selectors can only overlap within one normalized
    # file (a bare file claims the whole file; a node claims itself and its
    # ``::`` children at separator boundaries), so per-file owner sets plus
    # a ``::``-prefix walk decide every rule pairwise comparison did, in
    # O(selectors) instead of O(selectors^2).
    bare_owners: dict[str, set[int]] = {}
    node_owners: dict[str, dict[str, set[int]]] = {}
    raw_selector: dict[tuple[str, str], str] = {}
    for idx, (payload, manifest) in enumerate(zip(payloads, payload_selections)):
        if manifest is not None:
            selectors = set(manifest.nodeids)
        else:
            selectors = _unit_coverage_selectors(payload)
        for sel in selectors:
            file_part, node_part = _split_coverage_selector(name_across_runs(sel))
            if node_part is None:
                bare_owners.setdefault(file_part, set()).add(idx)
                raw_selector.setdefault((file_part, ""), sel)
            else:
                node_owners.setdefault(file_part, {}).setdefault(node_part, set()).add(idx)
                raw_selector.setdefault((file_part, node_part), sel)
    overlap: dict[str, set[str]] = {}
    for file_part, owners in bare_owners.items():
        claimants = set(owners)
        for other in node_owners.get(file_part, {}).values():
            claimants |= other
        if len(claimants) > 1:
            overlap.setdefault(file_part, set()).add(raw_selector[(file_part, "")])
    for file_part, nodes in node_owners.items():
        if file_part in overlap:
            continue
        offenders = overlap.setdefault(file_part, set())
        for node_part, owners in nodes.items():
            if len(owners) > 1:
                offenders.add(raw_selector[(file_part, node_part)])
                continue
            ancestor, sep, _ = node_part.rpartition("::")
            while sep:
                ancestor_owners = nodes.get(ancestor)
                if ancestor_owners is not None and not ancestor_owners <= owners:
                    offenders.add(raw_selector[(file_part, node_part)])
                    break
                ancestor, sep, _ = ancestor.rpartition("::")
        if not offenders:
            del overlap[file_part]
    executed_cache: dict[int, set[str] | None] = {}
    for file_part in sorted(overlap):
        if _executed_coverage_excuses_overlap(
            payloads, payload_selections, {file_part}, shard_dirs, executed_cache
        ):
            continue
        raise ValueError(
            "overlapping execution coverage across merged shards "
            f"(summaries would double-count): {sorted(overlap[file_part])}"
        )

    return selections


def _merged_shard_provenance(
    payloads: list[dict[str, Any]],
    names: Sequence[str] = (),
) -> tuple[dict[str, Any] | None, bool]:
    """Decide merged provenance without borrowing identity (F-025).

    Returns (merged_provenance, mixed). Every dict-valued provenance must
    agree, else ValueError; payloads without one (missing or malformed) make
    the merge mixed instead of inheriting the first-known stamp. The mixed
    marker keeps the shared known value subordinate for diagnosis -- readers
    must treat status:mixed as unattributed, never as identity.

    Fetch receipts compare by identity IGNORING ``fetched_at`` (volatile
    clock): shards fetched at different times still merge, and the merged
    receipt claims ``fetched_at`` only on unanimous support. Best-effort
    observation keys compare under the unknown-rule (absent merges, two
    different present values refuse) and the merged block claims the
    agreed value from whichever side observed it. The extraction
    selection identities (expected + recorded ``include_sha256``)
    compare under the same unknown-rule: two KNOWN values that differ
    (same archive, different selections) refuse (EX4).
    """
    owned = list(provenance_mod.direct_shard_blocks(payloads, "provenance"))
    known = [p for _, p in owned]
    unknown = len(payloads) - len(known)
    if known:
        # Two folders can have the same name.
        labels = [names[i] if i < len(names) else f"shard {i + 1}" for i, _ in owned]
        if len(set(labels)) != len(labels):
            labels = [
                f"shard {i + 1} ({label})" for (i, _), label in zip(owned, labels, strict=True)
            ]
        difference = provenance_mod.shard_difference(dict(zip(labels, known, strict=True)))
        if difference is not None:
            raise ValueError(f"{difference}; refusing to merge mismatched test inputs")
        provenance_mod.check_optional_key_agreement(known)
        provenance_mod.check_test_data_include_agreement(known)
    if not known:
        return None, False
    if unknown == 0:
        merged = copy.deepcopy(known[0])
        provenance_mod.drop_non_unanimous_writer(merged, known)
        provenance_mod.drop_non_unanimous_fetched_at(merged, known)
        provenance_mod.merge_optional_keys(merged, known)
        provenance_mod.merge_test_data_include(merged, known)
        return merged, False
    return (
        {
            "status": "mixed",
            "reason": (
                f"{unknown} of {len(payloads)} merged payloads carry no "
                "provenance; refusing to stamp the merge with one shard's"
            ),
            "shards_with_provenance": len(known),
            "shards_without_provenance": unknown,
            "known_provenance": known[0],
        },
        True,
    )


def _copy_round_block(block: dict[str, Any]) -> dict[str, Any]:
    """Detach a per-round block (fresh modules + rows; never aliases the shard block)."""
    by_module: dict[str, Any] = {"total_calls": 0, "by_module": {}}
    merge_module_first(by_module, block["by_module"])
    copied: dict[str, Any] = {
        "complete": block["complete"],
        "total_calls": by_module["total_calls"],
        "by_module": by_module,
        "probes_lost": int(block["probes_lost"]),
        "by_process": [dict(row) for row in block["by_process"]],
    }
    if block.get("lost_processes"):
        copied["lost_processes"] = [dict(row) for row in block["lost_processes"]]
    if block.get("probes_detail"):
        copied["probes_detail"] = [
            dict(row)
            for row in block["probes_detail"]
            if isinstance(row, Mapping)
            and (
                row.get("probe_seq") is None
                or (
                    isinstance(row.get("probe_seq"), int)
                    and not isinstance(row.get("probe_seq"), bool)
                )
            )
        ]
    return copied


def _lost_row_sort_key(row: dict[str, Any]) -> str:
    """Deterministic lost-row order (full row bytes; merge-order independent)."""
    return json.dumps(row, sort_keys=True)


def _collected_row_sort_key(
    item: tuple[str, str, dict[str, Any]],
) -> tuple[str, str, str, int, str, str]:
    """Deterministic order for merged rows: (shard, round, uuid, pid, module, bytes)."""
    shard, run, base = item
    return (
        shard or "",
        run or "",
        base.get("worker_uuid") or "",
        int(base["pid"]),
        base.get("module") or "",
        json.dumps(base, sort_keys=True),
    )


def _call_counter_shard_labels(shard_dirs: list[Path]) -> list[str]:
    """Return one merge label per shard dir (deterministic, order-independent).

    Unique basenames keep the plain ``"{basename}"`` label; colliding
    basenames (legit layouts such as ``hostA/shard`` + ``hostB/shard`` are
    never rejected) gain ``"@{sha8(resolved-absolute-path)}"``. Final-label
    collisions between a generated label and a literal basename (e.g. a
    generated ``shard@h`` vs a literal ``shard@h`` dir) resolve with a
    ``@2``/``@3``/... counter suffix, assigned in sorted-by-resolved-path
    order so numbering never depends on CLI arg order. Identical resolved
    dirs share one label (same dir passed twice still fuses); the
    collision count runs over distinct resolved paths, so a repeated dir
    keeps the plain basename instead of gaining a digest.
    """
    distinct: dict[str, set[str]] = {}
    for shard_dir in shard_dirs:
        distinct.setdefault(shard_dir.name, set()).add(str(shard_dir.resolve()))
    counts = {name: len(paths) for name, paths in distinct.items()}
    base: list[str] = []
    for shard_dir in shard_dirs:
        if counts[shard_dir.name] == 1:
            base.append(shard_dir.name)
            continue
        digest = hashlib.sha256(str(shard_dir.resolve()).encode("utf-8")).hexdigest()[:8]
        base.append(f"{shard_dir.name}@{digest}")
    resolved = [str(shard_dir.resolve()) for shard_dir in shard_dirs]
    order = sorted(range(len(shard_dirs)), key=lambda i: resolved[i])
    final: list[str] = [""] * len(shard_dirs)
    used: set[str] = set()
    seen_path: dict[str, str] = {}
    for i in order:
        if resolved[i] in seen_path:
            final[i] = seen_path[resolved[i]]
            continue
        candidate = base[i]
        suffix = 2
        while candidate in used:
            candidate = f"{base[i]}@{suffix}"
            suffix += 1
        final[i] = candidate
        used.add(candidate)
        seen_path[resolved[i]] = candidate
    return final


def _merge_call_counter_blocks(
    blocks: list[tuple[Path, dict[str, Any]]],
) -> dict[str, Any] | None:
    """Merge per-shard call-counter extracts into one block (C3b).

    Each ``(shard_dir, block)`` pair was extracted from its own shard JSONL
    in fresh state (own marker/pid provenance, so a numeric pid can never
    collide across shards and a truncated shard cannot inherit a marker).
    Totals, modules, and probes_lost are summed, ``complete`` is ANDed,
    ``by_round`` maps merge under shard-namespaced flat keys
    (``"{label}/{run_id}"`` where ``label`` is the basename, or
    ``"{basename}@{sha8}"`` when basenames collide, so a CI-matrix
    same-second same-pid run_id collision across machines never fuses and
    duplicate basenames never fuse either). Labels are unique per resolved
    shard dir, so a repeated label is the same shard extracted twice: an
    identical snapshot fuses to the first copy with only ``complete``
    still ANDed, while any difference refuses loud with ``ValueError``
    (the shard mutated between extractions -- concurrent-mutation
    evidence, never silently fused and never merged whole, either of
    which would double-count the repeated contributions). Distinct
    shards always fuse, even on uuid collision. ``by_process`` rows otherwise concatenate
    with no fusion of distinct processes, sorted by (shard, round, uuid,
    pid, module) with ties broken on the full row bytes, so both merge
    orders yield the identical block. Module, bucket,
    function, and RV maps are recursively canonicalized at the return, so
    ``json.dumps`` output is byte-identical across merge orders even for
    heterogeneous shapes. ``"round"``/``"shard"``/``"module"`` keys are
    present on a block's rows iff more than one distinct value appears
    among them (single-round single-shard single-module output reads
    exactly like a single extract); the row ``"round"`` is the raw run_id
    (the ``"shard"`` tag beside it keeps it attributable). Untagged rows
    are attributed to the unique round WITH rows (a pid-less C2-only
    ``""`` round beside one attributed round must not steal them), and
    untagged rows from a single-module shard gain that shard's module when
    the merge holds more than one (exact, not inferred: the shard block
    proves every row's module). ``unattributed_segments`` concatenate
    across shards with ``"shard"`` tags (scopes are shard-local, so
    segments never dedup across shards), tagged iff more than one shard
    merges, mirroring lost rows.
    """
    if not blocks:
        return None
    labels = _call_counter_shard_labels([shard_dir for shard_dir, _ in blocks])
    by_module: dict[str, Any] = {"total_calls": 0, "by_module": {}}
    probes_lost = 0
    complete = True
    collected: list[tuple[str, str, dict[str, Any]]] = []
    collected_lost: list[tuple[str, dict[str, Any]]] = []
    collected_segments: list[tuple[str, dict[str, Any]]] = []
    detail_keys: set[tuple[str, int, str]] = set()
    by_round: dict[str, dict[str, Any]] = {}
    seen: dict[str, dict[str, Any]] = {}
    for index, (_, block) in enumerate(blocks):
        shard_label = labels[index]
        shard_rounds: dict[str, Any] = block["by_round"]
        shard_round_keys = sorted(shard_rounds)
        rounds_with_rows = [r for r in shard_round_keys if shard_rounds[r].get("by_process")]
        shard_modules = set(block["by_module"]["by_module"])
        shard_module = next(iter(shard_modules)) if len(shard_modules) == 1 else None
        attributed: list[tuple[str, dict[str, Any]]] = []
        for row in block["by_process"]:
            base = {key: value for key, value in row.items() if key != "round"}
            # Rows with calls always need the stamp for the merged strip
            # decision; module-less zero-call rows (loss-attributed, no
            # module traffic) must never gain it -- that tag would be
            # fabricated attribution (contract review F1).
            if "module" not in base and shard_module is not None and base.get("total_calls", 0) > 0:
                base["module"] = shard_module
            run = row.get("round")
            if run is None:
                # Untagged rows (extract tags iff >1 round WITH rows) belong
                # to the unique round with rows; a pid-less C2-only "" round
                # beside one attributed round must not steal them.
                run = rounds_with_rows[0] if len(rounds_with_rows) == 1 else ""
            attributed.append((str(run), base))
        # Same-label gate (I5): labels are unique per resolved shard dir,
        # so a repeated label is the same shard extracted twice. An
        # identical snapshot fuses (only completeness still ANDs -- the
        # safe direction); any difference means the shard mutated between
        # extractions and refuses loud like the N-001/overlap refusals.
        # Never a silent subset fuse and never a whole-block merge of a
        # partially overlapping aggregate (both double-count repeats).
        first = seen.get(shard_label)
        if first is not None:
            if block != first:
                raise ValueError(
                    f"inconsistent call-counter snapshots for shard {shard_label!r}: "
                    "refusing to merge (same shard extracted twice with different results)"
                )
            if not block["complete"]:
                complete = False
            continue
        seen[shard_label] = block
        merge_module_first(by_module, block["by_module"])
        # Shard producers are disjoint, so derived shard totals sum exactly
        # (the per-producer ledger operator's disjoint case); identical
        # same-label snapshots fuse above instead of doubling.
        probes_lost += int(block["probes_lost"])
        if not block["complete"]:
            complete = False
        for row in block.get("lost_processes", []):
            collected_lost.append((shard_label, dict(row)))
        # Unattributed segments (rc3 Area C): shard-local scopes, so shards
        # concatenate (never dedup across shards) with shard tags, exactly
        # like lost rows. Non-dict entries are malformed input and skip
        # (the extractor never emits them; the merge must not crash).
        for segment in block.get("unattributed_segments", []):
            if isinstance(segment, dict):
                collected_segments.append((shard_label, dict(segment)))
        for detail in block.get("probes_detail", []):
            uuid = detail.get("worker_uuid")
            seq = detail.get("probe_seq")
            status = detail.get("status")
            if (
                isinstance(uuid, str)
                and isinstance(seq, int)
                and not isinstance(seq, bool)
                and isinstance(status, str)
            ):
                # Triples, not pairs: the same probe folded in one shard
                # and lost-claimed in another stays visible as both rows
                # (merge unions; it never fuses across statuses).
                detail_keys.add((uuid, seq, status))
        for run in shard_round_keys:
            # Namespaced keys embed the shard label, so a repeat would need
            # the same label twice -- decided at the same-label gate above
            # (identical fuses, different refuses), never merged here.
            namespaced = f"{shard_label}/{run}"
            by_round[namespaced] = _copy_round_block(shard_rounds[run])
        for run, base in attributed:
            collected.append((shard_label, run, base))
    show_shard = len({shard for shard, _, _ in collected}) > 1
    show_round = len({run for _, run, _ in collected}) > 1
    collected.sort(key=_collected_row_sort_key)
    by_process: list[dict[str, Any]] = []
    for shard_label, run, base in collected:
        tagged = dict(base)
        if show_round:
            tagged["round"] = run
        if show_shard:
            tagged["shard"] = shard_label
        by_process.append(tagged)
    _strip_single_module_tag(by_process)
    # Lost rows tag their shard whenever the merge holds more than one: a
    # scope_index without its shard is unattributable (unlike by_process
    # rows, whose round tag beside them keeps them attributable).
    show_lost_shard = len(set(labels)) > 1
    collected_lost.sort(key=lambda item: (item[0], _lost_row_sort_key(item[1])))
    lost_processes: list[dict[str, Any]] = []
    for shard_label, row in collected_lost:
        tagged = dict(row)
        if show_lost_shard:
            tagged["shard"] = shard_label
        lost_processes.append(tagged)
    collected_segments.sort(key=lambda item: (item[0], _lost_row_sort_key(item[1])))
    segments: list[dict[str, Any]] = []
    for shard_label, segment in collected_segments:
        tagged_segment = dict(segment)
        if show_lost_shard:
            tagged_segment["shard"] = shard_label
        segments.append(tagged_segment)
    by_module = canonicalize_module_first(by_module)
    for round_block in by_round.values():
        round_block["by_module"] = canonicalize_module_first(round_block["by_module"])
    merged_block: dict[str, Any] = {
        "complete": complete,
        "total_calls": by_module["total_calls"],
        "by_module": by_module,
        "probes_lost": probes_lost,
        "by_process": by_process,
        "by_round": {key: by_round[key] for key in sorted(by_round)},
    }
    if lost_processes:
        merged_block["lost_processes"] = lost_processes
    if segments:
        merged_block["unattributed_segments"] = segments
    if detail_keys:
        merged_block["probes_detail"] = [
            {"worker_uuid": uuid, "probe_seq": seq, "status": status}
            for uuid, seq, status in sorted(detail_keys)
        ]
    return merged_block


def merge_results_payloads(
    payloads: list[dict[str, Any]],
    *,
    coverage: dict[str, Any] | None,
    call_counters: dict[str, Any] | None = None,
    shard_meta: dict[str, Any] | None = None,
    incomplete_evidence: bool = False,
    testcases_root: Path | None = None,
    shard_dirs: list[Path] | None = None,
) -> dict[str, Any]:
    """Combine N ``results.json`` payloads (summary summed, units concatenated).

    ``call_counters`` (merged from the per-shard JSONL extracts by the caller)
    is attached when provided.

    Contract gate first: shards must agree on one ``contract_version``
    (missing counts as legacy); the merged payload stamps the agreed version
    and stays unstamped for all-legacy merges. Per-shard ``run`` blocks are
    never aggregated: each dict-valued one is retained verbatim under
    ``shards.runs`` instead.
    """
    agreed_contract = provenance_mod.check_contract_versions(payloads)
    _validate_selection_payloads(payloads, testcases_root=testcases_root, shard_dirs=shard_dirs)
    merged_provenance, provenance_mixed = _merged_shard_provenance(payloads)

    summary: dict[str, int] = {key: 0 for key in _SUMMARY_KEYS}
    units: list[dict[str, Any]] = []
    incoming_incomplete = False
    for payload in payloads:
        psum = payload.get("summary", {}) or {}
        incoming_incomplete = incoming_incomplete or bool(psum.get("incomplete", False))
        for key in _SUMMARY_KEYS:
            summary[key] += int(psum.get(key, 0) or 0)
        units.extend(payload.get("units", []) or [])
    summary["total"] = sum(summary[key] for key in _SUMMARY_KEYS)
    child_crash, child_timeout = compute_child_subprocess_counts(units)
    summary["child_crash"] = child_crash
    summary["child_timeout"] = child_timeout
    # Mixed provenance cannot prove a complete run: unattributed inputs make
    # the merge incomplete even when every counted test passed (F-025).
    summary["incomplete"] = incoming_incomplete or incomplete_evidence or provenance_mixed
    summary["incomplete"] = run_is_incomplete(summary, units)

    merged: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": "test-run",
    }
    if agreed_contract is not None:
        merged["contract_version"] = agreed_contract
    merged["summary"] = summary
    merged["units"] = units
    if unfinished := sum(int(payload.get("unfinished_units", 0) or 0) for payload in payloads):
        merged["unfinished_units"] = unfinished
    if names := [test for payload in payloads for test in payload.get("unfinished_tests") or ()]:
        merged["unfinished_tests"] = names
    # Two shards can use the same worker names.
    names = [path.name for path in shard_dirs or ()]
    lost = [
        {**entry, **({"shard": names[index]} if len(names) == len(payloads) else {})}
        for index, payload in enumerate(payloads)
        for entry in payload.get("lost_targets", ())
    ]
    if lost:
        merged["lost_targets"] = lost
    if merged_provenance:
        merged["provenance"] = merged_provenance
    if coverage:
        merged["coverage"] = coverage
    if call_counters:
        merged["call_counters"] = call_counters
    shard_runs = provenance_mod.collect_shard_runs(payloads)
    if shard_runs:
        if shard_meta is not None:
            merged["shards"] = {**shard_meta, "runs": shard_runs}
        else:
            merged["shards"] = {"runs": shard_runs}
    elif shard_meta is not None:
        merged["shards"] = shard_meta
    return merged


def _recover_selection_from_sidecar(
    payload: dict[str, Any],
    sidecar_selection: CaseSelection,
    shard_dir: Path,
    warnings: list[str],
) -> None:
    """Recover batch membership from ``selection.json`` for a *salvaged* payload.

    Salvage only. An intact ``results.json`` proves its own membership: the
    framework emits the top-level ``selection`` block whenever
    ``--selection-manifest`` was honored, so a missing block there means the
    manifest never reached the child and the run covered the full source file.
    Where the payload could not be produced normally (corrupt/missing
    ``results.json``, or an externally salvaged ``partial`` payload) that
    self-proof does not exist, and the sidecar is the only membership evidence
    left — it records what the batch was *planned* to be, not that it was
    enforced. The recovery is therefore always warned, and every such payload is
    also marked incomplete by its caller.
    """
    payload["selection"] = sidecar_selection.to_dict()
    _stamp_selection_batch_id(
        payload.get("units"),
        sidecar_selection.batch_id,
        conflict_label="sidecar batch_id",
        shard_name=shard_dir.name,
        overwrite=True,
    )
    warnings.append(
        f"{shard_dir.name}: selection membership recovered from selection.json for a "
        f"salvaged payload; exact batch enforcement is unproven "
        f"(batch {sidecar_selection.batch_id})"
    )


def _unusable_summary_reason(summary: Any, units: Any = None) -> str | None:
    """Return ``None`` when a shard summary block is usable, else a short reason.

    A usable block is a mapping whose present outcome counters (the canonical
    :data:`RESULT_OUTCOME_KEYS`) are nonnegative integers -- never booleans,
    strings, or floats -- and whose declared ``total``, when present, agrees
    with those counters. A proved zero and a missing counter are usable (the
    latter reads as zero, as in legacy sparse blocks without a ``total``); a
    typed refusal is not. Diagnostic subsets (``child_crash``/``child_timeout``)
    are recomputed at merge time and never counted here.

    A missing counter reads as zero only while nothing retained proves
    otherwise: the shard's own retained units carry explicit per-outcome
    ``counts``, and every such well-formed entry is a floor the summary
    must cover. A sparse ``{}`` beside a unit counting one failure would
    otherwise merge as ``failed=0`` at exit 0 while retaining the failed
    unit. Only well-formed entries (nonnegative integers, never booleans)
    prove a floor; malformed unit counts prove nothing and are ignored.
    """
    if not isinstance(summary, dict):
        return "summary block missing or not an object"
    counted = 0
    for key in RESULT_OUTCOME_KEYS:
        if key not in summary:
            continue
        value = summary[key]
        if type(value) is not int or value < 0:
            return f"counter {key!r} is not a nonnegative integer: {value!r:.80}"
        counted += value
    if "total" in summary:
        declared = summary["total"]
        if type(declared) is not int or declared < 0:
            return f"declared total is not a nonnegative integer: {declared!r:.80}"
        if declared != counted:
            return f"declared total {declared} disagrees with outcome counters {counted}"
    if isinstance(units, list):
        floor: dict[str, int] = {}
        for unit in units:
            if not isinstance(unit, dict):
                continue
            counts = unit.get("counts")
            if not isinstance(counts, dict):
                continue
            for key in RESULT_OUTCOME_KEYS:
                value = counts.get(key)
                if type(value) is int and value > 0:
                    floor[key] = floor.get(key, 0) + value
        for key, minimum in floor.items():
            if int(summary.get(key, 0)) < minimum:
                return (
                    f"counter {key!r} reads {summary.get(key, 0)} below the "
                    f"{minimum} proved by retained unit counts"
                )
    return None


#: Outcomes that are only ever counted from a test's own record. A failure, a crash, a
#: timeout or an error can also be counted from the way a process ended.
_RECORDED_OUTCOMES = ("passed", "skipped", "xfailed", "xpassed")


def _test_key(nodeid: str) -> str:
    """A nodeid without its folders: a log and a summary may spell the path differently."""
    file, separator, test = nodeid.partition("::")
    return file.replace("\\", "/").rpartition("/")[2] + separator + test


def _unlogged_failures(units: Any, report_path: Path) -> list[str]:
    """The failed tests that ``results.json`` names and the report log has no report of."""
    named = {
        _test_key(str(test["nodeid"])): str(test["nodeid"])
        for unit in units or ()
        for test in unit.get("tests") or ()
        if test.get("outcome") == "failed" and test.get("nodeid")
    }
    for record in _stream_records(report_path) if named else ():
        # A passed record, such as the setup of a test or the collection of a file,
        # says nothing about a failure.
        kind = record.get("$report_type")
        if kind not in ("TestReport", "CollectReport") or record.get("outcome") == "passed":
            continue
        if isinstance(nodeid := record.get("nodeid"), str):
            named.pop(_test_key(nodeid), None)
    return sorted(named.values())


def _log_problem(data: Mapping[str, Any], report_path: Path) -> str | None:
    """Say how the report log and the results of a shard contradict each other, or ``None``."""
    summary = data["summary"]
    with tempfile.TemporaryDirectory() as tmp:
        logged = postprocess_jsonl_to_unified(report_path, Path(tmp) / "results.json")["summary"]
    short = [
        f"{logged.get(key, 0)} {key} tests (results.json counts {summary[key]})"
        for key in _RECORDED_OUTCOMES
        if summary.get(key, 0) > logged.get(key, 0)
    ]
    if failed := _unlogged_failures(data.get("units"), report_path):
        more = f" and {len(failed) - 3} more" if len(failed) > 3 else ""
        short.append(f"none of the failed {', '.join(failed[:3])}{more}")
    if short:
        return (
            f"report.jsonl has records for {', '.join(short)}: it is cut or damaged; merged "
            "JSONL, coverage, and quality evidence will be short"
        )
    if (more_failed := _failures(logged)) > (counted := _failures(summary)):
        return (
            f"report.jsonl has {more_failed} tests that failed, results.json counts {counted}; "
            "the two files do not belong together or one is damaged"
        )
    return None


def _load_shard_payload(
    shard_dir: Path,
    warnings: list[str],
    *,
    testcases_root: Path | None = None,
    planned_payload: dict[str, Any] | None = None,
    planned_report: Path | None = None,
) -> dict[str, Any] | None:
    """Load a shard's ``results.json``, salvaging it from ``report.jsonl`` if needed.

    A shard is finalized by writing ``report.jsonl`` incrementally and
    ``results.json`` last; an OOM/kill between the two (the very pressure the
    bounded pool guards against) leaves a shard with real failed/crashed records
    in its JSONL but no — or a truncated — ``results.json``. Folding only the
    JSONL into the merged report while dropping such a shard from the summed
    summary would *hide findings* from the headline counts. So:

    - present and valid ``results.json`` → use it. Such a payload also proves its
      own case-batch membership: the framework emits the top-level ``selection``
      block whenever ``--selection-manifest`` was honored, so a missing block
      beside a ``selection.json`` sidecar means the manifest never reached the
      child (that run covered the full source file) and is an error, not
      something to be stamped from the sidecar;
    - missing or corrupt ``results.json`` but a non-empty ``report.jsonl`` →
      reconstruct an equivalent summary/units payload from that JSONL and record
      a warning. Only here (and for an externally salvaged ``partial`` payload)
      is batch membership recovered from the sidecar, warned as unproven;
    - neither usable → record a warning so the loss is never silent.

    Any abnormality is appended to ``warnings`` for the caller to surface.
    """
    results_path = shard_dir / "results.json"
    report_path = planned_report if planned_report is not None else shard_dir / "report.jsonl"
    selection_path = shard_dir / "selection.json"

    sidecar_selection: CaseSelection | None = None
    if planned_payload is None and selection_path.exists():
        # Planned mode ignores the unhashed sidecar entirely (CI5
        # tier-1): a byte-foreign selection.json must neither veto
        # hash-bound shards nor mint batch membership.
        sidecar_selection = load_case_selection(selection_path, testcases_root=testcases_root)

    if planned_payload is not None or results_path.exists():
        try:
            # In planned mode, hash, reconciliation and aggregation must
            # refer to the same snapshot. Legacy imports still read here.
            data = (
                planned_payload
                if planned_payload is not None
                else json.loads(results_path.read_text(encoding="utf-8"))
            )
        except (json.JSONDecodeError, OSError, UnicodeDecodeError) as exc:
            warnings.append(
                f"{shard_dir.name}: results.json unreadable ({exc.__class__.__name__}); "
                "reconstructing summary from report.jsonl"
            )
        else:
            if isinstance(data, dict):
                partial = data.get("partial")
                # A ``partial`` block marks an externally salvaged payload (e.g.
                # docker/optee-pkcs11/salvage-artifacts.py rebuilding results.json from
                # state.json after the guest died). Such a payload parses as an object but
                # legitimately never carried the framework's own ``selection`` block.
                # A payload whose summary cannot account for its outcomes keeps
                # facing every identity gate below (a missing selection block
                # beside a sidecar still refuses, as for intact payloads) --
                # only its counts and units are reconstructed from the stream.
                summary_error = _unusable_summary_reason(data.get("summary"), data.get("units"))
                salvaged = isinstance(partial, dict)
                if isinstance(partial, dict):  # narrows for mypy
                    completed = partial.get("completed_units", "?")
                    planned = partial.get("planned_units", "?")
                    reason = str(partial.get("reason", "partial shard results"))
                    warnings.append(
                        f"{shard_dir.name}: partial results ({completed}/{planned} "
                        f"units completed): {reason}"
                    )
                    summary = data.setdefault("summary", {})
                    if isinstance(summary, dict):
                        summary["incomplete"] = True

                if sidecar_selection is not None:
                    if "selection" in data:
                        if data["selection"] != sidecar_selection.to_dict():
                            raise ValueError(
                                f"selection mismatch between results.json and "
                                f"selection.json in {shard_dir.name}"
                            )
                        _stamp_selection_batch_id(
                            data.get("units"),
                            sidecar_selection.batch_id,
                            conflict_label="sidecar batch_id",
                            shard_name=shard_dir.name,
                        )
                    elif salvaged:
                        # Salvaged payload: the run never got to emit its own proof, so
                        # membership can only come from the sidecar (see the helper).
                        _recover_selection_from_sidecar(
                            data, sidecar_selection, shard_dir, warnings
                        )
                    else:
                        raise ValueError(
                            f"results.json in {shard_dir.name} has no selection block but "
                            f"selection.json is present: the run did not honor "
                            f"--selection-manifest, so it executed the full source file "
                            f"instead of batch {sidecar_selection.batch_id}"
                        )
                elif "selection" in data:
                    if isinstance(data["selection"], dict):
                        parsed_sel = CaseSelection.from_dict(
                            data["selection"], testcases_root=testcases_root
                        )
                        _stamp_selection_batch_id(
                            data.get("units"),
                            parsed_sel.batch_id,
                            conflict_label="results.json selection batch_id",
                            shard_name=shard_dir.name,
                        )
                    else:
                        raise ValueError(
                            f"results.json selection is not a dict in {shard_dir.name}"
                        )
                if summary_error is not None:
                    # The counts are unusable but the identity checks above
                    # (selection agreement, batch stamping) already ran on the
                    # original block and stay in force. Reconstruct counts and
                    # units from the shard's own stream; the shard's own
                    # contract claim is kept and keeps voting in the contract
                    # gate (no synthetic stamp).
                    if report_path.exists():
                        warnings.append(
                            f"{shard_dir.name}: results.json summary unusable "
                            f"({summary_error}); reconstructing summary from report.jsonl"
                        )
                        with tempfile.TemporaryDirectory() as tmp:
                            salvaged_payload = postprocess_jsonl_to_unified(
                                report_path, Path(tmp) / "results.json"
                            )
                        data["summary"] = salvaged_payload["summary"]
                        data["summary"]["incomplete"] = True
                        data["units"] = salvaged_payload.get("units", [])
                        if int(data["summary"].get("total", 0) or 0) == 0:
                            warnings.append(
                                f"{shard_dir.name}: results.json summary unusable and "
                                "report.jsonl empty; shard findings LOST from the merged summary"
                            )
                        return data
                    warnings.append(
                        f"{shard_dir.name}: results.json summary unusable "
                        f"({summary_error}) and report.jsonl missing; "
                        "shard findings LOST from the merged summary"
                    )
                    if sidecar_selection is not None:
                        # Reachable only with a checked selection block: a
                        # missing block beside a sidecar refused above, and a
                        # partial-marked block recovered from the sidecar there.
                        evidenceless: dict[str, Any] = {
                            "tool": "pkcs11-check",
                            "kind": "test-run",
                            "contract_version": provenance_mod.RESULTS_CONTRACT_VERSION,
                            "synthetic": True,
                            "summary": {"incomplete": True, "total": 0},
                            "units": [],
                        }
                        if isinstance(data.get("selection"), dict):
                            evidenceless["selection"] = data["selection"]
                        return evidenceless
                    return None
                # F-013: valid results but no report stream — the merged JSONL and
                # the coverage extracted from it will be short. Say so loudly and
                # mark the payload incomplete (flows into the merged summary).
                problem = None
                if not report_path.exists():
                    problem = (
                        "report.jsonl missing; merged JSONL, coverage, "
                        "and quality evidence will be short"
                    )
                elif planned_payload is None and not salvaged:  # planned: bytes are hashed
                    problem = _log_problem(data, report_path)
                if problem is not None:
                    warnings.append(f"{shard_dir.name}: {problem}")
                    summary = data.setdefault("summary", {})
                    if isinstance(summary, dict):
                        summary["incomplete"] = True
                return data
            warnings.append(
                f"{shard_dir.name}: results.json is not an object; "
                "reconstructing summary from report.jsonl"
            )

    # results.json missing or corrupt: salvage from the shard's own JSONL.
    # postprocess_jsonl_to_unified always returns a dict (never None). A zero-count salvage is
    # only a genuine loss when results.json *existed* (proof the shard ran) but was corrupt --
    # then an empty report.jsonl means the findings are gone; a simply-missing results.json with
    # an empty JSONL is treated as "shard produced nothing", not a loss.
    if report_path.exists():
        with tempfile.TemporaryDirectory() as tmp:
            payload = postprocess_jsonl_to_unified(report_path, Path(tmp) / "results.json")
        # Merge-internal: a reconstruction makes no contract claim of its own
        # (its stamp is merger-made), so it does not vote in the contract gate.
        payload["synthetic"] = True
        payload["summary"]["incomplete"] = True
        total = int(payload.get("summary", {}).get("total", 0) or 0)
        if not results_path.exists() and total > 0:
            warnings.append(
                f"{shard_dir.name}: results.json missing; reconstructed "
                f"{total} outcomes from report.jsonl"
            )
        elif results_path.exists() and total == 0:
            warnings.append(
                f"{shard_dir.name}: results.json corrupt and report.jsonl empty; "
                "shard findings LOST from the merged summary"
            )
        if sidecar_selection is not None:
            _recover_selection_from_sidecar(payload, sidecar_selection, shard_dir, warnings)
        return payload

    if results_path.exists():
        # Corrupt results.json AND no salvageable report.jsonl: a genuine loss.
        warnings.append(
            f"{shard_dir.name}: results.json corrupt and report.jsonl missing/empty; "
            "shard findings LOST from the merged summary"
        )
    else:
        warnings.append(
            f"{shard_dir.name}: results.json and report.jsonl missing; "
            "shard findings LOST from the merged summary"
        )
    if sidecar_selection is not None:
        synthetic: dict[str, Any] = {
            "tool": "pkcs11-check",
            "kind": "test-run",
            "contract_version": provenance_mod.RESULTS_CONTRACT_VERSION,
            # Merge-internal: this evidence-less shard makes no contract claim
            # and does not vote in the contract gate (it warns instead).
            "synthetic": True,
            "summary": {"incomplete": True, "total": 0},
            "units": [],
        }
        _recover_selection_from_sidecar(synthetic, sidecar_selection, shard_dir, warnings)
        return synthetic
    return None


def _reject_output_alias(shard_dirs: list[Path], output_dir: Path) -> None:
    """Refuse a merge whose output would overwrite one of its inputs (N-001).

    Checked before any read or write: an ``output_dir`` resolving to (or
    aliasing via symlink/hardlink) an input shard would truncate that shard's
    ``report.jsonl``/``results.json`` while the merged summary still claimed
    its outcomes.
    """
    resolved_output = output_dir.resolve()
    for shard_dir in shard_dirs:
        if shard_dir.resolve() == resolved_output:
            raise ValueError(
                f"merge output {output_dir} aliases its input shard dir "
                f"{shard_dir}: refusing to overwrite raw evidence"
            )
        try:
            aliased = shard_dir.exists() and output_dir.exists() and shard_dir.samefile(output_dir)
        except OSError:
            aliased = False
        if aliased:
            raise ValueError(
                f"merge output {output_dir} aliases its input shard dir "
                f"{shard_dir}: refusing to overwrite raw evidence"
            )
    names = (*_MERGED_FILES, "report.jsonl.tmp")
    if (problem := output_problem((output_dir / name for name in names), shard_dirs)) is not None:
        raise ValueError(f"nothing is written, because {problem}")


def _lexists(path: Path) -> bool:
    """lstat-based existence (a broken symlink still counts)."""
    try:
        path.lstat()
    except OSError:
        return False
    return True


def _add_mechanisms_of_whole_files(
    coverage: Mapping[str, Any] | None, payloads: Iterable[Mapping[str, Any]]
) -> None:
    """Add what a file needs that was skipped, crashed or hung: only the results say it."""
    merged = (coverage or {}).get("mechanism_coverage")
    if not isinstance(merged, dict):
        return
    for key in ("skipped_by_capability_names", "crashed_names", "timeout_names"):
        names = set(merged.get(key) or ())
        for payload in payloads:
            own = payload.get("coverage")
            own = own.get("mechanism_coverage") if isinstance(own, Mapping) else None
            listed = own.get(key) if isinstance(own, Mapping) else None
            if isinstance(listed, list):
                names.update(name for name in listed if isinstance(name, str))
        if names:
            merged[key] = sorted(names)


def _note_correction(corrected: dict[str, dict[str, str]], change: Change) -> None:
    """Note the new outcome of the test that ``change`` is about, if it has one."""
    if change.fails or change.offers or change.used:
        now = "failed" if change.fails else "xfailed"
        phases = corrected.setdefault(change.nodeid, {})
        if phases.get(change.phase) != "failed":
            phases[change.phase] = now


def merge_shard_dirs(
    shard_dirs: list[Path],
    output_dir: Path,
    *,
    testcases_root: Path | None = None,
    expected_plan: ShardPlan | None = None,
    expected_count: int | None = None,
) -> dict[str, Any]:
    """Merge the artifact directories of N shard runs into ``output_dir``.

    Each shard dir is expected to contain ``results.json`` and ``report.jsonl``
    (as produced by ``pkcs11-check test --output json``). Returns the merged
    ``results.json`` payload.

    With ``expected_plan`` the strict planned path runs instead (CI5):
    receipts are validated against the plan roster and the bundle is
    published atomically. Without it, receipt-bearing planned dirs are
    refused -- they must go through the planned path, never silently
    merge as legacy shards.

    Only for legacy runs, ``expected_count`` detects omitted input directories.
    A matching count is not proof of shard identity or of a common selection.
    """
    if expected_count is not None:
        if expected_plan is not None:
            raise ValueError("--expect cannot be combined with --plan")
        if type(expected_count) is not int or expected_count < 1:
            raise ValueError("--expect needs a positive integer")
        if len(shard_dirs) > expected_count:
            raise ValueError(
                f"--expect {expected_count} legacy shard directories, got {len(shard_dirs)}"
            )
        if len({path.resolve() for path in shard_dirs}) != len(shard_dirs):
            raise ValueError("--expect requires distinct shard directories")
    if expected_plan is not None:
        return merge_planned_shard_dirs(
            shard_dirs,
            output_dir,
            plan=expected_plan,
            testcases_root=testcases_root,
        )
    _reject_output_alias(shard_dirs, output_dir)
    try:
        return _merge_all_or_nothing(shard_dirs, output_dir, testcases_root, expected_count)
    except RunArtifactsLockedError as exc:
        raise ValueError(
            f"another run or merge is writing to {output_dir}; wait for it or choose another folder"
        ) from exc


def _merge_all_or_nothing(
    shard_dirs: list[Path],
    output_dir: Path,
    testcases_root: Path | None,
    expected_count: int | None,
) -> dict[str, Any]:
    """The old files are replaced when all new ones are there.

    The new ones are written inside ``output_dir``, which can be a mount of its own. A new folder
    is made at the end only: a merge that is refused leaves nothing behind.
    """
    place = next(path for path in (output_dir, *output_dir.absolute().parents) if path.is_dir())
    with tempfile.TemporaryDirectory(prefix=".merge-", dir=place) as folder:
        staging = Path(folder)
        merged = _merge_shard_bundle(
            shard_dirs,
            staging,
            testcases_root=testcases_root,
            planned_payloads=None,
            expected_count=expected_count,
        )
        output_dir.mkdir(parents=True, exist_ok=True)
        # A run or a second merge may write the same files.
        with run_artifact_guard(output_dir / "results.json", output_dir / "report.jsonl"):
            _replace_together(staging, output_dir)
    return merged


def _replace_together(staging: Path, output_dir: Path) -> None:
    """Replace all files of a merge, or none.

    An old file without a new one goes too: an old coverage.json tells about other results.
    """
    old = Path(tempfile.mkdtemp(dir=staging))
    begun: list[tuple[Path, Path]] = []
    try:
        for name in _MERGED_FILES:
            target, kept = (output_dir / name).resolve(), old / name
            if target.exists():
                replace_when_free(target, kept)
            begun.append((target, kept))
            if (staging / name).exists():
                replace_when_free(staging / name, target)
    except OSError:
        for target, kept in begun:
            if kept.exists():
                replace_when_free(kept, target)
            else:
                target.unlink(missing_ok=True)
        raise


def _merge_shard_bundle(
    shard_dirs: list[Path],
    output_dir: Path,
    *,
    testcases_root: Path | None,
    planned_payloads: Mapping[Path, tuple[int, dict[str, Any], Path]] | None,
    expected_count: int | None = None,
    corrected: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Merge legacy inputs or the exact payloads accepted by planned reconciliation.

    ``corrected`` gets the tests that another shard sheds light on, and the new outcomes of
    their phases.
    """
    _reject_output_alias(shard_dirs, output_dir)
    if planned_payloads is None:
        for shard_dir in shard_dirs:
            if _lexists(shard_dir / RECEIPT_FILENAME):
                raise ValueError(
                    f"shard dir {shard_dir} carries a planned-shard receipt "
                    f"({RECEIPT_FILENAME}); legacy merge refuses it -- "
                    "use merge-shards --plan instead"
                )
    payloads: list[dict[str, Any]] = []
    coverage_dirs: list[Path] = []
    payload_sources: list[dict[str, int]] = []
    unproven_pairs: list[str] = []
    payload_names: list[str] = []
    files_per_shard: list[int] = []
    warnings: list[str] = []
    if expected_count is not None and len(shard_dirs) < expected_count:
        warnings.append(
            f"expected {expected_count} legacy shard directories, got {len(shard_dirs)}"
        )
    for dir_index, d in enumerate(shard_dirs):
        planned = None if planned_payloads is None else planned_payloads[d]
        payload = _load_shard_payload(
            d,
            warnings,
            testcases_root=testcases_root,
            planned_payload=None if planned is None else planned[1],
            planned_report=None if planned is None else planned[2] / "report.jsonl",
        )
        if payload is None:
            files_per_shard.append(0)
            continue
        report = (d if planned is None else planned[2]) / "report.jsonl"
        if payload.get("synthetic") is not True and report.is_file():
            same = provenance_mod.same_runs(payload, extract_run_ids_from_jsonl(report))
            if same is False:
                raise ValueError(
                    f"results.json and report.jsonl in {d} are from different runs; "
                    "copy both files of one run again"
                )
            if same is None:
                unproven_pairs.append(d.name)
        payloads.append(payload)
        payload_names.append(d.name)
        coverage_dirs.append(d if planned is None else planned[2])
        # This is the position in shards.dirs, not a basename (which
        # can repeat), a compressed run index, or the original CLI order
        # in a planned merge. Preserve the independently verified ID.
        source = {"dir_index": dir_index}
        if planned is not None:
            source["shard_id"] = planned[0]
        payload_sources.append(source)
        files_per_shard.append(
            sum(
                not (isinstance(unit, Mapping) and unit_has_no_test(unit))
                for unit in payload.get("units") or ()
            )
        )
        if isinstance(payload.get("shards"), Mapping):
            # Already-merged input: its leaf run blocks cannot survive a
            # nested merge (only direct inputs contribute shards.runs).
            # Advise during the load pass, before any output; this is a
            # plain note, never a warnings-list entry (those mark the
            # merge incomplete and would change exit semantics).
            print(
                f"[merge] note: {d} is itself a merged artifact; per-run "
                "metadata from its leaves will not be retained. Merge the "
                "original shard directories in one merge-shards pass to "
                "keep every run block.",
                file=sys.stderr,
            )

    # Cross-shard validation BEFORE any output writes or concatenation:
    # (contract gate first: same helper and verdict as merge_results_payloads.)
    provenance_mod.check_contract_versions(payloads)
    _validate_selection_payloads(payloads, testcases_root=testcases_root, shard_dirs=coverage_dirs)

    # Same gate as merge_results_payloads (shared helper, same verdict), run
    # before any output writes; a mixed merge also warns loudly here.
    _, shard_provenance_mixed = _merged_shard_provenance(payloads, payload_names)
    if shard_provenance_mixed:
        warnings.append(
            "shard provenance is mixed: some shards carry no provenance, so "
            "the merged run is marked incomplete and unattributed"
        )

    output_dir.mkdir(parents=True, exist_ok=True)

    report_paths = [
        (d if planned_payloads is None else planned_payloads[d][2]) / "report.jsonl"
        for d in shard_dirs
    ]
    # No shard knows what a module accepted in another one, so they are compared here.
    settled = tempfile.TemporaryDirectory()
    by_report = {d / "report.jsonl": each for d, each in zip(coverage_dirs, payloads, strict=True)}
    report_paths, changes, unsettled = settle_shards(
        report_paths, by_report, Path(settled.name), _call_counter_shard_labels(shard_dirs)
    )
    warnings += unsettled
    for line in describe_changes(changes):
        print(f"[merge] {line}", file=sys.stderr)
    for change in changes:
        if corrected is not None:
            _note_correction(corrected, change)
    merged_report = output_dir / "report.jsonl"
    # Classification observability is read from these per-shard raw sources -- each one
    # declared separately (not the single concatenated `merged_report`) for two reasons:
    # (1) a shard whose report.jsonl is missing is then a genuine missing declared source
    # (-> "partial"/lower-bound), which reading only the concatenated file could never
    # detect, since `_concat_jsonl` silently skips an absent shard file; (2) each path gets
    # its own fresh marker-provenance scope (per the shared contract's "reset marker
    # provenance at shard/session boundaries"), instead of one shard's trailing
    # IsolatedUnitReport marker leaking into the next shard's leading records. These files
    # are also untouched by the repair below -- `_promote_rv_traces_to_outcome_reports`
    # only ever rewrites `merged_report` -- so this read is authoritative and pre-repair by
    # construction; it must run independent of (and is safe to run before) that repair,
    # which silently drops any malformed line on rewrite and would otherwise make a
    # repaired, no-longer-authoritative stream look "complete". Pooled quality always
    # regenerates from these raw sources -- never from summed shard quality.json counts.
    quality_report_evidence = extract_quality_report_evidence_from_jsonl(report_paths)
    # Boundaries are counted during the concatenation copy itself (R5
    # finding 2), never by re-reading the live sources afterwards.
    shard_boundaries = _concat_jsonl(report_paths, merged_report)
    # The promotion rewrite reports the yielded offsets where it dropped a
    # boundary-significant line (R5 finding 1); those indexes count the
    # same yielded sequence the concatenation counted, so both offset sets
    # feed the extractor in one out-of-band channel.
    promotion_breaks = _promote_rv_traces_to_outcome_reports(
        merged_report, shard_boundaries=shard_boundaries
    )

    # The concatenated stream carries explicit file boundaries into the coverage
    # extractor (R4 finding 4): without them an interrupted shard's leading
    # claims would inherit the previous file's telemetry. A single-file merge
    # passes an empty set and reads exactly like a standalone stream.
    coverage = (
        extract_coverage_from_jsonl(
            merged_report, shard_boundaries=shard_boundaries | promotion_breaks
        )
        if merged_report.exists()
        else None
    )
    _add_mechanisms_of_whole_files(coverage, payloads)
    # Counters extract PER SHARD (fresh marker/pid provenance per source, like
    # the quality-evidence read above), never from the concatenated stream: a
    # truncated shard must not inherit its neighbour's marker, and a numeric
    # pid must not collide across shards (C3). Shards without counters data
    # (old artifacts) contribute nothing.
    shard_blocks: list[tuple[Path, dict[str, Any]]] = []
    for shard_dir, report_path in zip(shard_dirs, report_paths, strict=True):
        block = extract_call_counters_from_jsonl(report_path)
        if block is not None:
            shard_blocks.append((shard_dir, block))
    call_counters = _merge_call_counter_blocks(shard_blocks)
    coverage_path = output_dir / "coverage.json"
    if coverage:
        write_whole_text(coverage_path, json.dumps(coverage, indent=2) + "\n")
    else:
        # Retire a stale sidecar when this generation has no coverage: a
        # reused output directory must answer "unavailable", never the
        # previous generation's "no loss". This runs only on the success
        # path, after every input check -- a rejected merge leaves the old
        # artifacts untouched, and unrelated files are never disturbed.
        coverage_path.unlink(missing_ok=True)

    if unproven_pairs:
        print(
            "[merge] note: nothing proves that results.json and report.jsonl are from the same "
            f"run in: {', '.join(unproven_pairs)}",
            file=sys.stderr,
        )
    for warning in warnings:
        print(f"[merge] WARNING: {warning}", file=sys.stderr)

    shard_meta: dict[str, Any] = {
        "count": len(shard_dirs),
        "dirs": [d.name for d in shard_dirs],
        "files_per_shard": files_per_shard,
    }
    for field in ("run", "provenance"):
        owners = [
            payload_sources[i] for i, _ in provenance_mod.direct_shard_blocks(payloads, field)
        ]
        if owners:
            shard_meta[f"{field}_sources"] = owners
    if expected_count is not None:
        shard_meta["expected_count"] = expected_count
    if warnings:
        shard_meta["warnings"] = list(warnings)
    merged = merge_results_payloads(
        payloads,
        coverage=coverage,
        call_counters=call_counters,
        shard_meta=shard_meta,
        incomplete_evidence=bool(warnings),
        testcases_root=testcases_root,
        shard_dirs=coverage_dirs,
    )
    if unproven_pairs:
        merged["run_pairs_unproven"] = True
    # A shard names its runs in its results, or an older one only in its report.
    runs = provenance_mod.known_run_ids(
        [
            each
            for path, payload in by_report.items()
            for each in provenance_mod.known_run_ids(payload.get("run_ids"))
            or extract_run_ids_from_jsonl(path)
        ]
    )
    if runs:
        merged["run_ids"] = runs
        reported = extract_run_ids_from_jsonl(merged_report)
        if unreported := [each for each in runs if each not in reported]:
            merged["run_ids_not_in_report"] = unreported
    write_whole_text(
        output_dir / "results.json", json.dumps(merged, indent=2, ensure_ascii=False) + "\n"
    )

    records = (
        extract_quality_report_records_from_jsonl(merged_report) if merged_report.exists() else []
    )
    write_quality_json_report(
        output_dir / "quality.json",
        merged,
        coverage=coverage,
        report_log_records=records,
        quality_report_evidence=quality_report_evidence,
    )
    settled.cleanup()
    return merged


# --- strict planned merge (CI5) ---------------------------------------------
#
# Planned mode never trusts a shard directory's say-so: every supplied
# dir must carry a schema-2 receipt that binds to the expected plan,
# its hashed artifacts must match byte-for-byte, and its node ledger
# (outcomes.jsonl) plus diagnostics must recompute against the plan
# roster. Anything foreign, overlapping, tampered, or ambiguous is a
# PlannedMergeRefusedError (CLI exit 2, nothing published). A shard that
# never terminated (started receipt) or was never supplied is a
# missing shard: the supplied remainder still publishes as an
# incomplete salvage bundle naming the missing IDs.


class PlannedMergeRefusedError(ValueError):
    """Planned-merge input is foreign/tampered/ambiguous: publish nothing."""


_PLANNED_ARTIFACT_FILES: tuple[tuple[str, str], ...] = (
    ("report", "report.jsonl"),
    ("results", RESULTS_FILENAME),
    ("outcomes", "outcomes.jsonl"),
    ("diagnostics", "diagnostics.jsonl"),
)
_OUTCOME_VOCAB = frozenset(RESULT_OUTCOME_KEYS)
_DIAG_KINDS = frozenset({"collection", "lifecycle", "harness"})
_INVALID_PROBLEM_KINDS = frozenset(
    {
        "foreign_receipt",
        "duplicate_shard",
        "duplicate_resource",
        "accounting_mismatch",
        "exit_mismatch",
    }
)


def _reject_planned_output_alias(shard_dirs: list[Path], output_dir: Path) -> None:
    """Refuse an output that is, contains, or sits inside an input dir."""
    resolved = output_dir.resolve()
    for shard_dir in shard_dirs:
        base = shard_dir.resolve()
        if resolved == base or resolved in base.parents or base in resolved.parents:
            raise PlannedMergeRefusedError(
                f"merge output {output_dir} aliases shard dir {shard_dir}: "
                "refusing to overwrite raw evidence"
            )


def _parse_planned_object(path: Path, line: str) -> dict[str, Any]:
    if not line.strip():
        raise PlannedMergeRefusedError(f"blank row in {path}")
    try:
        row = _strict_parse_json(line, path.name)
    except (ValueError, RecursionError) as exc:
        raise PlannedMergeRefusedError(f"malformed row in {path}: {exc}") from exc
    if not isinstance(row, dict):
        raise PlannedMergeRefusedError(f"non-object row in {path}")
    return row


def _planned_lines(path: Path, source: Path, *, report: bool = False) -> Iterator[str]:
    """Decode bound evidence with absolute byte offsets, including CRLF.

    Ledgers retain splitlines semantics. Ordinary reports use physical
    LF boundaries and the same whitespace policy as report_log: splitting
    U+2028 inside a valid JSON string would manufacture two corrupt rows.
    """
    offset = 0
    try:
        with path.open("rb") as stream:
            for raw in stream:
                try:
                    physical = raw.decode("utf-8")
                except UnicodeDecodeError as exc:
                    bad = raw[exc.start : exc.end].hex()
                    raise PlannedMergeRefusedError(
                        f"cannot read {source}: invalid UTF-8 at byte {offset + exc.start} "
                        f"(0x{bad}): {exc.reason}"
                    ) from exc
                offset += len(raw)
                if report:
                    if raw.strip():
                        yield physical.strip()
                else:
                    yield from physical.splitlines()
    except OSError as exc:
        raise PlannedMergeRefusedError(
            f"cannot read {source}: {exc.strerror or type(exc).__name__}"
        ) from exc


def _planned_reports(path: Path, source: Path, *, completed: bool) -> Iterator[dict[str, Any]]:
    if not completed:
        # A terminated attempt can leave a torn tail. Keep evidence on
        # either side and preserve the original incomplete disposition.
        yield from _iter_report_log_records(path)
        return
    for line in _planned_lines(path, source, report=True):
        yield _parse_planned_object(source, line)


def _consume_planned_rows(
    path: Path, source: Path, accept: Callable[[dict[str, Any]], None]
) -> None:
    """Visit one strict ledger without retaining its text, lines and every row.

    Preserve the old error precedence: reading/decoding the file, parsing
    all the JSON objects, then interpreting them in order. Even after a
    semantic error, a malformed tail must not disappear behind it.
    """
    parse_error: str | None = None
    content_error: str | None = None
    for line in _planned_lines(path, source):
        if parse_error is not None:
            continue  # Still detect a later I/O or UTF-8 failure.
        try:
            row = _parse_planned_object(source, line)
        except PlannedMergeRefusedError as exc:
            parse_error = str(exc)
            continue
        if content_error is None:
            try:
                accept(row)
            except PlannedMergeRefusedError as exc:
                content_error = str(exc)
    if reason := parse_error or content_error:
        raise PlannedMergeRefusedError(reason)


def _planned_outcomes(
    path: Path, source: Path, receipt: ShardReceiptV2, assignment: ShardAssignment
) -> tuple[dict[str, str], dict[str, int]]:
    by_node: dict[str, str] = {}
    outcome_counts: dict[str, int] = {}

    def record(row: dict[str, Any]) -> None:
        nodeid = row.get("nodeid")
        outcome = row.get("outcome")
        if (
            not isinstance(nodeid, str)
            or not isinstance(outcome, str)
            or outcome not in _OUTCOME_VOCAB
        ):
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: malformed outcome row {row!r:.120}"
            )
        if nodeid in by_node:
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: duplicate outcome row for {nodeid}"
            )
        by_node[nodeid] = outcome
        outcome_counts[outcome] = outcome_counts.get(outcome, 0) + 1

    _consume_planned_rows(path, source, record)
    expected = set(assignment.nodeids)
    expected.difference_update(receipt.unaccounted_nodeids)
    if by_node.keys() != expected or len(by_node) != receipt.outcome_count:
        raise PlannedMergeRefusedError(
            f"shard {receipt.shard_id}: outcomes ledger does not recompute "
            "against the receipt partition"
        )
    return by_node, outcome_counts


def _planned_diagnostics(
    path: Path, source: Path, receipt: ShardReceiptV2, assignment: ShardAssignment
) -> dict[str, int]:
    diag_counts: dict[str, int] = {}

    def record(row: dict[str, Any]) -> None:
        kind = row.get("kind")
        outcome = row.get("outcome")
        count = row.get("count")
        nodeid = row.get("nodeid")
        if (
            not isinstance(kind, str)
            or kind not in _DIAG_KINDS
            or not isinstance(outcome, str)
            or outcome not in _OUTCOME_VOCAB
            or type(count) is not int
            or count < 1
        ):
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: malformed diagnostic row {row!r:.120}"
            )
        if kind != "lifecycle" and nodeid is not None:
            if not isinstance(nodeid, str) or not _diag_nodeid_allowed(nodeid, assignment):
                raise PlannedMergeRefusedError(
                    f"shard {receipt.shard_id}: diagnostic row references "
                    f"foreign node {nodeid!r:.120}"
                )
        diag_counts[outcome] = diag_counts.get(outcome, 0) + count

    _consume_planned_rows(path, source, record)
    return diag_counts


def _validate_planned_artifacts(
    plan: ShardPlan,
    shard_dir: Path,
    receipt: ShardReceiptV2,
    cases: CaseReport | None,
    snapshots: Path,
) -> tuple[dict[str, Any] | None, str | None]:
    """Hash-bind and recompute one accepted shard.

    Returns ``(payload, exclusion_reason)``: hash mismatches always
    refuse; recomputation failures refuse for completed receipts and
    exclude-and-name for incomplete/worker-2-3 receipts (tier-2 R19
    I1); any None-bound artifact makes the shard disposition-only."""
    hashes = receipt.artifact_sha256
    snapshots.mkdir()
    present: dict[str, Path] = {}
    results: bytes | None = None
    for key, filename in _PLANNED_ARTIFACT_FILES:
        expected = hashes.get(key)
        if expected is None:
            continue
        candidate = shard_dir / filename
        if not candidate.is_file():
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: receipt-bound artifact {filename} is missing"
            )
        try:
            if key == "results":
                results = candidate.read_bytes()
                digest = hashlib.sha256(results).hexdigest()
            else:
                # The origin is not read again. Hash and capture the same
                # bounded chunks for recomputation and every later consumer.
                digest = snapshot_stream(candidate, snapshots / filename)
        except OSError as exc:
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: cannot read {filename}: {exc}"
            ) from exc
        if digest != expected:
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: artifact {filename} hash mismatch "
                "(tampered after receipt)"
            )
        if key != "results":
            present[key] = snapshots / filename
    if results is None or len(present) + 1 != len(_PLANNED_ARTIFACT_FILES):
        # Any None-bound artifact (pre-dispatch terminal, resume-stale
        # files): the shard is disposition-only -- NONE of its files
        # may enter the merged payloads, including report.jsonl which
        # the legacy inner merge would otherwise concat unbound
        # (tier-1 CI5 critical 2).
        return None, "unbound-artifact"
    if receipt.state == "incomplete":
        # The adapter binds the EXPECTED module to retain a diagnostic
        # for an interrupted worker. That does not admit a prefix to
        # the pool. Check every artifact hash before this exclusion.
        if receipt.observed_module_sha256 is None:
            return None, "module-unobserved"
        if receipt.observed_module_sha256 != receipt.expected_module_sha256:
            return None, "module-different"
        # The fault funnel can retain a prefix without recollection
        # fields. Keep validating those ledgers below, but never pool
        # results when a recorded recollection contradicts the plan.
        if receipt.observed_count not in (None, receipt.expected_count) or (
            receipt.observed_digest not in (None, receipt.expected_digest)
        ):
            return None, "roster-different"
    try:
        return _recompute_planned_shard(plan, present, shard_dir, receipt, results, cases), None
    except (PlannedMergeRefusedError, UnicodeDecodeError, RecursionError) as exc:
        if receipt.state == "completed":
            # Completed inconsistencies refuse -- as the planned invalid
            # arm, never as an escaping traceback class (tier-2 R20 I1).
            if isinstance(exc, PlannedMergeRefusedError):
                raise
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: recomputation failed: {exc}"
            ) from exc
        return None, str(exc)


def _planned_name(raw: str, admitted: Collection[str]) -> str:
    """The name that the plan uses for ``raw``, which can have a longer path."""
    head, sep, tail = normalize_nodeid(raw).partition("::")
    while head:
        if (name := head + sep + tail) in admitted:
            return name
        head = head.partition("/")[2]
    raise PlannedMergeRefusedError(f"a shard reports a test that is not in the plan: {raw!r:.160}")


def _assigned_owners(raw: str, ledger: Collection[str]) -> list[str]:
    """The assigned tests that a report can mean by ``raw``, never by a bare test name.

    Prefer exact portable IDs. A prefixed worker path can be attributed only
    when one whole file suffix plus the entire parameter tail is unique.
    An ambiguous suffix does not prove either assignment.
    """
    nodeid = normalize_nodeid(raw)
    if nodeid in ledger:
        return [nodeid]
    head, sep, tail = nodeid.partition("::")
    owners: list[str] = []
    while "/" in head:
        head = head.partition("/")[2]
        if (candidate := head + sep + tail) in ledger:
            owners.append(candidate)
    return owners


def _failures(counts: Mapping[str, Any]) -> int:
    return sum(int(counts.get(outcome, 0) or 0) for outcome in MERGE_FAILURE_OUTCOMES)


def _recompute_planned_shard(
    plan: ShardPlan,
    present: dict[str, Path],
    source: Path,
    receipt: ShardReceiptV2,
    results: bytes,
    cases: CaseReport | None,
) -> dict[str, Any]:
    """Strict recomputation for one hash-bound shard (tier-2 R19).

    Completed receipts refuse on any inconsistency; incomplete and
    worker-exit-2/3 receipts exclude-and-name instead (the caller
    converts the refusal then), so degraded shards salvage rather
    than block publication of every other shard's findings.
    """
    assignment = plan.shards[receipt.shard_id]
    try:
        payload = _strict_parse_json(results, "results.json")
    except (ValueError, RecursionError) as exc:
        raise PlannedMergeRefusedError(
            f"shard {receipt.shard_id}: results.json is not strict JSON: {exc}"
        ) from exc
    if not isinstance(payload, dict):
        raise PlannedMergeRefusedError(f"shard {receipt.shard_id}: results.json is not an object")
    units_value = payload.get("units")
    if units_value is not None and (
        not isinstance(units_value, list) or any(not isinstance(u, dict) for u in units_value)
    ):
        raise PlannedMergeRefusedError(
            f"shard {receipt.shard_id}: results.json units is not a list of objects"
        )
    summary = payload.get("summary")
    unusable = _unusable_summary_reason(summary, payload.get("units"))
    if unusable is not None:
        raise PlannedMergeRefusedError(
            f"shard {receipt.shard_id}: summary unusable in planned mode: {unusable}"
        )
    assert isinstance(summary, dict)
    if receipt.state == "completed":
        # The planned writer will not complete a receipt with an
        # implicit total or a missing / non-literal completeness flag.
        # Sparse legacy summaries and incomplete salvage are separate.
        # A time limit sets the flag too, also if the other tests ran in a new process.
        flag = summary.get("incomplete")
        if "total" not in summary or not (
            flag is False or (flag is True and only_a_time_limit_is_open(payload))
        ):
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: completed summary requires total and incomplete=false"
            )
        for field, value in summary.items():
            if field == "incomplete":
                continue
            if type(value) is not int or value < 0:
                raise PlannedMergeRefusedError(
                    f"shard {receipt.shard_id}: invalid summary counter {field!r}"
                )
            if (
                value
                and field not in RESULT_OUTCOME_KEYS
                and field not in {"total", "child_crash", "child_timeout"}
            ):
                raise PlannedMergeRefusedError(
                    f"shard {receipt.shard_id}: unknown nonzero summary counter {field!r}"
                )
        if "child_crash" in summary or "child_timeout" in summary:
            child_counts = compute_child_subprocess_counts(units_value or [])
            for field, observed in zip(("child_crash", "child_timeout"), child_counts, strict=True):
                if field in summary and summary[field] != observed:
                    raise PlannedMergeRefusedError(
                        f"shard {receipt.shard_id}: summary {field} disagrees with retained units"
                    )
    _ledger_outcome_by_node, outcome_counts = _planned_outcomes(
        present["outcomes"], source / "outcomes.jsonl", receipt, assignment
    )
    diag_counts = _planned_diagnostics(
        present["diagnostics"], source / "diagnostics.jsonl", receipt, assignment
    )
    # Lower floor (tier-1 CI5 critical 1 + delta-2 + tier-2 R19 I3):
    # the published summary is a RECORD projection. Segv units
    # legitimately emit complete-claiming summaries whose projection
    # diverges from ledger+diagnostics, and those shards are
    # incomplete receipts (cleanup evidence cannot verify after a
    # destructor death). The floor therefore binds completed receipts
    # unconditionally -- a completed receipt whose summary hides a
    # ledger failure behind incomplete=true refuses (hidden failure).
    if receipt.state == "completed":
        for outcome_name in set(outcome_counts) | set(diag_counts):
            proved = outcome_counts.get(outcome_name, 0) + diag_counts.get(outcome_name, 0)
            if int(summary.get(outcome_name, 0)) < proved:
                raise PlannedMergeRefusedError(
                    f"shard {receipt.shard_id}: summary {outcome_name} counter "
                    "is below the recomputed ledger+diagnostics floor"
                )
    # Upper bound (tier-1 CI5 important 4): no counter may exceed
    # ledger + diagnostics + raw TestReport records in the bound
    # report stream -- gross overcount (passed=99 for 2 nodes) refuses.
    report_counts: dict[str, int] = {}
    unnamed_failures = 0
    # Winning outcome per node, builder-faithful (tier-2 R20/R21):
    # records are MAPPED through the builder outcome mapping
    # (xfail/xpass, crash classification -> crashed; non-call passed
    # records dropped; other non-call failures become error), then one
    # winning outcome per nodeid by builder precedence. Only partial
    # receipts may salvage readable records around a torn line.
    _winning: dict[str, str] = {}
    for row in _planned_reports(
        present["report"], source / "report.jsonl", completed=receipt.state == "completed"
    ):
        kind = row.get("$report_type")
        if kind != "TestReport":
            # Lifecycle diagnostics are not case outcomes. Like a
            # failing test, however, they preclude a clean completion.
            # Do not double count them as extra test IDs or alter salvage.
            if (
                receipt.state == "completed"
                and receipt.worker_exit_code == 0
                and lifecycle_failed(row)
            ):
                raise PlannedMergeRefusedError(
                    f"shard {receipt.shard_id}: clean receipt contradicts {kind} failure"
                )
            continue
        nodeid_value = row.get("nodeid")
        if not isinstance(nodeid_value, str) or not nodeid_value:
            if receipt.state == "completed":
                raise PlannedMergeRefusedError(
                    f"shard {receipt.shard_id}: a test report has no test name"
                )
            unnamed_failures += row.get("outcome") == "failed"
            continue
        mapped = _map_record_outcome(row)
        when = row.get("when")
        # A tolerant legacy mapper defaults a missing outcome to
        # "passed". It cannot prove a positive planned observation.
        if mapped == "passed" and row.get("outcome") != "passed":
            continue
        effective = logical_test_vote(when, mapped)
        if effective is None or effective not in _OUTCOME_VOCAB:
            continue
        if _outcome_is_higher(effective, _winning.get(nodeid_value)):
            _winning[nodeid_value] = effective
    # A worker names a test from its own root, so the same test can have another path here.
    _winning_by_owner: dict[str, str] = {}
    for raw, winner in _winning.items():
        owners = _assigned_owners(raw, _ledger_outcome_by_node)
        owner = owners[0] if len(owners) == 1 else raw
        if _outcome_is_higher(winner, _winning_by_owner.get(owner)):
            _winning_by_owner[owner] = winner
    for outcome_name in _winning_by_owner.values():
        report_counts[outcome_name] = report_counts.get(outcome_name, 0) + 1
    # The other direction for a shard that is not completed: its summary may differ from
    # the evidence, but a failure that only the evidence has must not end in a clean merge.
    if receipt.state != "completed" and max(
        _failures(outcome_counts), _failures(report_counts) + unnamed_failures
    ) > _failures(summary):
        summary["incomplete"] = True
        print(
            f"[merge] warning: shard {receipt.shard_id}: outcomes.jsonl or report.jsonl has a "
            "failure that results.json does not count",
            file=sys.stderr,
        )
    pass_owners: set[str] = set()
    for raw, winner in _winning.items() if receipt.state == "completed" else ():
        owners = _assigned_owners(raw, _ledger_outcome_by_node)
        if not owners and "::" in raw:
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: report.jsonl has a test that is not assigned "
                f"to it: {raw!r:.160}"
            )
        if len(owners) != 1:
            continue
        # The worker can know of a crash or a failure that no report has, but not of
        # another ordinary result than the report.
        recorded = _ledger_outcome_by_node[owners[0]]
        if recorded != winner and recorded in _RECORDED_OUTCOMES:
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: {owners[0]!r:.160} is {recorded} in "
                f"outcomes.jsonl and {winner} in report.jsonl"
            )
        if winner == "passed":
            pass_owners.add(owners[0])
    if receipt.state == "completed" and summary.get("passed", 0):
        # A skip may have no report; a crash may be followed by a
        # passing confirmation. Neither a ledger entry alone nor a
        # diagnostic can manufacture an ordinary passing call.
        for ledger_id, ledger_result in _ledger_outcome_by_node.items():
            if ledger_result == "passed" and ledger_id not in pass_owners:
                raise PlannedMergeRefusedError(
                    f"shard {receipt.shard_id}: ledger pass without a winning "
                    f"passing call for {ledger_id!r:.120}"
                )
        if summary["passed"] > len(pass_owners):
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: summary passed counter exceeds "
                "distinct winning passing calls"
            )
    # Ledger allowance (tier-2 R21 Critical, generalizing the static-
    # skip special case): a confirmed crash/timeout that PASSES on
    # confirmation leaves no record in the ledger outcome, and a
    # static skip leaves no record at all -- yet the worker summary
    # counts both. Ledger nodes whose winning record outcome (or
    # absence) differs from their ledger outcome allow one count each
    # in their ledger outcome.
    _allowance: dict[str, int] = {}
    for row_nodeid in assignment.nodeids:
        ledger_outcome = _ledger_outcome_by_node.get(row_nodeid)
        if ledger_outcome is not None and _winning_by_owner.get(row_nodeid) != ledger_outcome:
            _allowance[ledger_outcome] = _allowance.get(ledger_outcome, 0) + 1
    for outcome_name in RESULT_OUTCOME_KEYS:
        if outcome_name not in summary:
            continue
        if receipt.state == "completed":
            # Tight bound for verified shards (tier-2 R19 I4 + R20 +
            # R21): projection <= winning records + diagnostics +
            # ledger allowance.
            bound = (
                report_counts.get(outcome_name, 0)
                + diag_counts.get(outcome_name, 0)
                + _allowance.get(outcome_name, 0)
            )
        else:
            bound = (
                outcome_counts.get(outcome_name, 0)
                + diag_counts.get(outcome_name, 0)
                + report_counts.get(outcome_name, 0)
            )
        if int(summary[outcome_name]) > bound:
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: summary {outcome_name} counter "
                "exceeds the recomputed records bound"
            )
    # Completed worker exit codes must agree with the evidence in
    # BOTH directions (tier-1 CI5 important 3 + tier-2 R19 I3): exit 1
    # without any failure is inconsistent, and exit 0/clean hiding a
    # ledger/diagnostic/summary failure is a false green.
    if receipt.state == "completed":
        failure_keys = MERGE_FAILURE_OUTCOMES
        has_failure = (
            any(int(summary.get(k, 0)) > 0 for k in failure_keys)
            or any(outcome_counts.get(k, 0) > 0 for k in failure_keys)
            or any(diag_counts.get(k, 0) > 0 for k in failure_keys)
            or any(report_counts.get(k, 0) > 0 for k in failure_keys)
        )
        # The worker derives completed exit 1 from accounted logical
        # outcomes, not from a raw record or a diagnostic alone. The
        # completed floor above then ensures the finding reaches the
        # published summary that the CLI uses for its exit code.
        if receipt.worker_exit_code == 1 and not any(
            outcome_counts.get(k, 0) > 0 for k in failure_keys
        ):
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: completed receipt claims worker "
                "exit 1 without a ledger finding"
            )
        if receipt.worker_exit_code == 0 and has_failure:
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: completed receipt claims worker "
                "exit 0/clean while failures are present"
            )
    if cases is not None:
        full = receipt.state == "completed" or receipt.every_test_has_a_result
        cases.accept(_ledger_outcome_by_node, completed=full)
    return payload


def _diag_nodeid_allowed(nodeid: str, assignment: Any) -> bool:
    if nodeid in assignment.nodeids or nodeid == "<collection>":
        return True
    # Unit targets are worker-local paths (Windows separators on
    # Windows shards); directory-level collection ids name a parent
    # of an assigned file (tier-2 R19 I6).
    file_part = nodeid.split("::", 1)[0].replace("\\", "/").rstrip("/")
    for f in assignment.files:
        normalized = f.replace("\\", "/")
        if file_part == normalized or file_part.endswith("/" + normalized):
            return True
        # Directory-level ids: whole-component prefix of an assigned
        # file path (worker paths may be absolute or root-relative);
        # empty components never match (tier-2 R21 Minor2).
        file_parts = normalized.split("/")
        id_parts = file_part.split("/")
        if (
            id_parts
            and all(id_parts)
            and len(id_parts) <= len(file_parts)
            and all(part == id_part for part, id_part in zip(file_parts, id_parts))
        ):
            return True
    return False


def merge_planned_shard_dirs(
    shard_dirs: list[Path],
    output_dir: Path,
    *,
    plan: ShardPlan,
    testcases_root: Path | None = None,
    plan_dir: Path | None = None,
    project_vector_costs: Path | None = None,
    require_vectors: str | None = None,
    record_vector_checks: bool = False,
    preserve_vector_checks: Path | None = None,
    expect_receipts: Path | None = None,
    expected_policy: Policy | None = None,
    fail_on_now_passing: bool = False,
    case_junit: bool = False,
) -> dict[str, Any]:
    """Strict planned merge (CI5): validate receipts against ``plan``,
    recompute per-shard ledgers, publish the merged bundle atomically.

    Raises :class:`PlannedMergeRefusedError` for foreign/overlap/tamper/
    ambiguous input -- nothing is published in that case. Missing or
    nonterminal shards publish as an incomplete salvage bundle.
    """
    if fail_on_now_passing and expected_policy is None:
        raise PlannedMergeRefusedError("--fail-on-now-passing requires --expected-failures")
    if require_vectors is not None and (
        require_vectors not in ("applicable", "all") or not plan.vector_files
    ):
        raise PlannedMergeRefusedError(
            "--require-vectors needs a vector plan and policy 'applicable' or 'all'"
        )
    from pkcs11_check.core.receipt_index import receipt_set

    _reject_planned_output_alias(shard_dirs, output_dir)
    checks = None
    if record_vector_checks or preserve_vector_checks is not None:
        from pkcs11_check.core.vector_checks import VectorChecks

        if preserve_vector_checks is not None:
            _reject_planned_output_alias([preserve_vector_checks], output_dir)
        try:
            checks = VectorChecks(
                plan, preserve=preserve_vector_checks, record=record_vector_checks
            )
        except (OSError, ValueError, RecursionError) as exc:
            raise PlannedMergeRefusedError(f"vector checks refused: {exc}") from exc
    if expect_receipts is not None:
        _reject_planned_output_alias([expect_receipts], output_dir)
    if expected_policy is not None:
        _reject_planned_output_alias([expected_policy.source], output_dir)
    if plan_dir is not None:
        _reject_planned_output_alias([plan_dir], output_dir)
    if project_vector_costs is not None:
        from pkcs11_check.core.shard_plan import PLAN_FILE

        target = project_vector_costs
        base = target.parent if target.name == PLAN_FILE and target.is_file() else target
        _reject_planned_output_alias([base], output_dir)
    if output_dir.is_symlink():
        raise PlannedMergeRefusedError(f"refusing symlinked merge output: {output_dir}")
    if output_dir.exists() and not output_dir.is_dir():
        raise PlannedMergeRefusedError(f"merge output is not a directory: {output_dir}")
    receipt_digests: dict[int, str] = {}
    by_shard: dict[int, tuple[Path, ShardReceiptV2]] = {}
    adapted: list[ShardReceipt] = []
    nonterminal_ids: list[int] = []
    seen_resources: set[str] = set()
    for shard_dir in shard_dirs:
        receipt_path = shard_dir / RECEIPT_FILENAME
        if not _lexists(receipt_path):
            raise PlannedMergeRefusedError(
                f"planned shard dir {shard_dir} carries no {RECEIPT_FILENAME}"
            )
        try:
            receipt, receipt_sha = load_shard_receipt_with_digest(receipt_path)
        except (ShardAdmissionError, OSError, ValueError) as exc:
            raise PlannedMergeRefusedError(
                f"receipt in {shard_dir} does not strict-load: {exc}"
            ) from exc
        if receipt.shard_id in by_shard:
            raise PlannedMergeRefusedError(f"duplicate receipts for shard {receipt.shard_id}")
        # Resource uniqueness spans started receipts too (tier-2 R19
        # M1): the CI2 validator only sees adapted terminal receipts,
        # so a started+terminal pair sharing a resource would
        # otherwise publish.
        if receipt.resource_id in seen_resources:
            raise PlannedMergeRefusedError(
                f"duplicate resource {receipt.resource_id!r} across supplied receipts"
            )
        seen_resources.add(receipt.resource_id)
        receipt_digests[receipt.shard_id] = receipt_sha
        converted, problem = adapt_receipt(plan, receipt)
        if problem is not None:
            if problem.kind == "nonterminal_receipt":
                nonterminal_ids.append(receipt.shard_id)
                by_shard[receipt.shard_id] = (shard_dir, receipt)
                continue
            raise PlannedMergeRefusedError(
                f"shard {receipt.shard_id}: {problem.kind}: {problem.detail}"
            )
        assert converted is not None
        by_shard[receipt.shard_id] = (shard_dir, receipt)
        adapted.append(converted)
    try:
        dispatch = receipt_set(plan, by_shard, receipt_digests, expect_receipts)
    except (OSError, ValueError, RecursionError) as exc:
        raise PlannedMergeRefusedError(f"receipt index refused: {exc}") from exc
    reconciliation = validate_shard_receipts(plan, adapted)
    for problem in reconciliation.problems:
        if problem.kind in _INVALID_PROBLEM_KINDS:
            raise PlannedMergeRefusedError(f"{problem.kind}: {problem.detail}")
        if problem.kind == "nonterminal_receipt":
            if problem.shard_id is not None and problem.shard_id not in nonterminal_ids:
                nonterminal_ids.append(problem.shard_id)
    accepted_ids = set(reconciliation.accepted_shard_ids)
    expected_ids = {a.shard_id for a in plan.shards}
    missing_ids = sorted(expected_ids - accepted_ids)
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    # Keep a private, bounded-memory snapshot of receipt-bound input streams.
    # It is never a published artifact and does not change origin labels.
    snapshots = tempfile.TemporaryDirectory(prefix=".p11-merge-inputs-", dir=output_dir.parent)
    with snapshots as tmp:
        input_root = Path(tmp)
        cases = CaseReport() if case_junit else None
        included_payloads: dict[Path, tuple[int, dict[str, Any], Path]] = {}
        dispositions: list[dict[str, Any]] = []
        corrected: dict[str, dict[str, str]] = {}
        for shard_id in sorted(by_shard):
            shard_dir, receipt = by_shard[shard_id]
            disposition: dict[str, Any] = {
                "shard_id": shard_id,
                "state": receipt.state,
                "receipt_sha256": receipt_digests[shard_id],
                "attempt_id": receipt.attempt_id,
                "resource_id": receipt.resource_id,
                "observed_module_sha256": receipt.observed_module_sha256,
                "observed_count": receipt.observed_count,
                "observed_digest": receipt.observed_digest,
                "terminal_reason": receipt.terminal_reason,
                "public_exit_class": receipt.public_exit_class,
                "worker_exit_code": receipt.worker_exit_code,
                "outcome_count": receipt.outcome_count,
                "unaccounted_count": receipt.unaccounted_count,
                # Truncated-prefix nodes named in the bundle (tier-2 R19
                # I2), not just counted.
                "unaccounted_nodeids": sorted(receipt.unaccounted_nodeids),
            }
            if shard_id in accepted_ids:
                captured = input_root / str(shard_id)
                payload, reason = _validate_planned_artifacts(
                    plan, shard_dir, receipt, cases, captured
                )
                disposition["included"] = payload is not None
                if payload is None:
                    disposition["exclusion_reason"] = reason
                else:
                    included_payloads[shard_dir] = (shard_id, payload, captured)
            else:
                disposition["included"] = False
            dispositions.append(disposition)
        missing_nodeids = sorted(
            nodeid for shard_id in missing_ids for nodeid in plan.shards[shard_id].nodeids
        )
        excluded_ids = sorted(
            d["shard_id"] for d in dispositions if not d["included"] and d["state"] != "started"
        )
        excluded_nodeids = sorted(
            nodeid for shard_id in excluded_ids for nodeid in plan.shards[shard_id].nodeids
        )
        staging = Path(
            tempfile.mkdtemp(prefix=f".{output_dir.name}.staging-", dir=output_dir.parent)
        )
        try:
            staging.chmod(0o755)
            try:
                merged = _merge_shard_bundle(
                    list(included_payloads),
                    staging,
                    testcases_root=testcases_root,
                    planned_payloads=included_payloads,
                    corrected=corrected,
                )
            except (
                ValueError,
                OSError,
                TypeError,
                AttributeError,
                KeyError,
                IndexError,
                RecursionError,
            ) as exc:
                # Malformed hash-bound payloads must surface as the planned
                # invalid arm, never as a traceback (tier-1 CI5 important 6).
                raise PlannedMergeRefusedError(
                    f"hash-bound payload failed strict merge: {exc}"
                ) from exc
            planned = frozenset(plan.admitted)
            corrected = {_planned_name(raw, planned): each for raw, each in corrected.items()}
            if cases is not None:
                cases.correct(corrected)
            plan_block: dict[str, Any] = {
                "plan_id": plan.plan_id,
                "receipt_set": dispatch,
                "expected_pool": expected_pool(plan),
                "missing_shard_ids": missing_ids,
                "nonterminal_shard_ids": sorted(nonterminal_ids),
                "missing_nodeids": missing_nodeids,
                "excluded_shard_ids": excluded_ids,
                "excluded_nodeids": excluded_nodeids,
                "unaccounted_nodeids": sorted(
                    nodeid for d in dispositions for nodeid in d["unaccounted_nodeids"]
                ),
                "shards": dispositions,
            }
            shards_block = merged.get("shards")
            if not isinstance(shards_block, dict):
                shards_block = {}
                merged["shards"] = shards_block
            shards_block["plan"] = plan_block
            incomplete = bool(missing_ids) or any(
                d["state"] == "incomplete"
                and not (d["included"] and by_shard[d["shard_id"]][1].every_test_has_a_result)
                for d in dispositions
            )
            if plan.vector_files:
                from pkcs11_check.core.vector_receipts import (
                    vector_requirement,
                    write_vector_coverage,
                )

                try:
                    coverage = write_vector_coverage(
                        staging,
                        plan,
                        {i: (input_root / str(i), receipt) for i, (_, receipt) in by_shard.items()},
                        dispositions,
                        checks=checks,
                        observe=cases.observe_vector if cases is not None else None,
                        corrected=corrected,
                    )
                except (
                    ValueError,
                    OSError,
                    TypeError,
                    KeyError,
                    AttributeError,
                    RecursionError,
                ) as exc:
                    raise PlannedMergeRefusedError(f"vector evidence refused: {exc}") from exc
                plan_block["vector_coverage"] = coverage
                if require_vectors is not None:
                    plan_block["vector_requirement"] = vector_requirement(coverage, require_vectors)
                incomplete = incomplete or not coverage["accounting_complete"]
            if incomplete:
                summary = merged.get("summary")
                if isinstance(summary, dict):
                    summary["incomplete"] = True
            if expected_policy is not None:
                merged["expected_failures"] = review_report(
                    expected_policy, staging / "report.jsonl", merged["summary"]
                )
            review_error: str | None = None
            if expected_policy is not None and (checks is not None or cases is not None):
                review_error = review_problem(
                    merged["expected_failures"], fail_on_now_passing=fail_on_now_passing
                )
            if checks is not None:
                from pkcs11_check.core.vector_receipts import accepted_vector_measurement

                plan_block["vector_checks"] = checks.finish(
                    staging,
                    plan_block["vector_coverage"],
                    accepted=review_error is None
                    and accepted_vector_measurement(plan, plan_block, merged["summary"]),
                )
            # A failed explicit positive-retention gate cannot seed cost evidence.
            if project_vector_costs is not None:
                from pkcs11_check.core.vector_costs import project_vector_costs_v1

                plan_block["vector_cost_projection"] = project_vector_costs_v1(
                    staging, plan, project_vector_costs, plan_block, merged.get("summary")
                )
            (staging / "results.json").write_text(
                json.dumps(merged, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                errors=UNENCODABLE,
            )
            if cases is not None:
                cases.write(
                    staging / "junit.xml",
                    plan,
                    merged["summary"],
                    plan_block,
                    review_error=review_error,
                )
            # A local staging cleanup failure must not publish a new bundle.
            snapshots.cleanup()
            publish_bundle(staging, output_dir)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        return merged
