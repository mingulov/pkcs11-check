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
import sys
import tempfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from pkcs11_check import provenance as provenance_mod
from pkcs11_check.core._jsonl_extract import (
    _strip_single_module_tag as _strip_single_module_tag,
)
from pkcs11_check.core.counters_schema import (
    canonicalize_module_first,
    merge_module_first,
)
from pkcs11_check.core.file_runner import (
    extract_call_counters_from_jsonl,
    extract_coverage_from_jsonl,
    extract_quality_report_evidence_from_jsonl,
    extract_quality_report_records_from_jsonl,
    postprocess_jsonl_to_unified,
    write_quality_json_report,
)
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.report_log import (
    _ISOLATED_UNIT_REPORT_TYPE as _ISOLATED_UNIT_REPORT_TYPE,
)
from pkcs11_check.core.report_log import (
    iter_report_log_records as _iter_report_log_records,
)
from pkcs11_check.core.report_log import iter_user_properties as _iter_user_properties
from pkcs11_check.core.report_log import (
    parse_report_log_line as _parse_report_log_line,
)
from pkcs11_check.core.report_log import user_property_names as _user_property_names
from pkcs11_check.core.run_metrics import (
    RESULT_OUTCOME_KEYS,
    compute_child_subprocess_counts,
    run_is_incomplete,
    unit_is_evidence_only,
)
from pkcs11_check.core.subprocess_trace import extract_subprocess_rv_trace
from pkcs11_check.core.test_selection import CaseSelection, load_case_selection

_SUMMARY_KEYS = RESULT_OUTCOME_KEYS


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


def _promotion_attempt_scope(record: Mapping[str, Any]) -> tuple[str, int | None]:
    """Framing scope of an ``IsolatedUnitReport`` marker for segmentation.

    Mirrors ``_report_records._marker_attempt_scope`` (kept local: the
    merge must not import the report builder). Malformed fields degrade
    to the shared degenerate scope, which splits from any proven scope.
    """
    target = record.get("target")
    attempt = record.get("attempt")
    return (
        target if isinstance(target, str) else "",
        attempt if isinstance(attempt, int) and not isinstance(attempt, bool) else None,
    )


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
        tmp_path.replace(jsonl_path)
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
        if (
            not target
            or target in {"<collection>", "<lifecycle>"}
            or "::daemon-recovery-" in target
        ):
            continue
        if _unit_is_evidence_only(unit):
            continue
        selectors.add(target)
    return selectors


def _coverage_file_part(selector: str) -> str:
    """Normalized file part of a coverage selector (bare file or node)."""
    return normalize_nodeid(selector).partition("::")[0]


def _executed_nodeids(shard_dir: Path) -> set[str] | None:
    """Normalized ``::``-bearing TestReport nodeids executed by one shard.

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
                executed.add(normalize_nodeid(nodeid))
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
        if executed & union:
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
            file_part, node_part = _split_coverage_selector(normalize_nodeid(sel))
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
    known = [p["provenance"] for p in payloads if isinstance(p.get("provenance"), dict)]
    unknown = len(payloads) - len(known)
    if known:
        first_key = provenance_mod.provenance_compare_key(known[0])
        if any(provenance_mod.provenance_compare_key(p) != first_key for p in known[1:]):
            raise ValueError("shard provenance differs; refusing to merge mismatched test inputs")
        provenance_mod.check_optional_key_agreement(known)
        provenance_mod.check_test_data_include_agreement(known)
    if not known:
        return None, False
    if unknown == 0:
        merged = copy.deepcopy(known[0])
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


def _load_shard_payload(
    shard_dir: Path,
    warnings: list[str],
    *,
    testcases_root: Path | None = None,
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
    report_path = shard_dir / "report.jsonl"
    selection_path = shard_dir / "selection.json"

    sidecar_selection: CaseSelection | None = None
    if selection_path.exists():
        sidecar_selection = load_case_selection(selection_path, testcases_root=testcases_root)

    if results_path.exists():
        try:
            data = json.loads(results_path.read_text(encoding="utf-8"))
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
                if not report_path.exists():
                    warnings.append(
                        f"{shard_dir.name}: report.jsonl missing; merged JSONL, coverage, "
                        "and quality evidence will be short"
                    )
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


def merge_shard_dirs(
    shard_dirs: list[Path],
    output_dir: Path,
    *,
    testcases_root: Path | None = None,
) -> dict[str, Any]:
    """Merge the artifact directories of N shard runs into ``output_dir``.

    Each shard dir is expected to contain ``results.json`` and ``report.jsonl``
    (as produced by ``pkcs11-check test --output json``). Returns the merged
    ``results.json`` payload.
    """
    _reject_output_alias(shard_dirs, output_dir)
    payloads: list[dict[str, Any]] = []
    payload_dirs: list[Path] = []
    files_per_shard: list[int] = []
    warnings: list[str] = []
    for d in shard_dirs:
        payload = _load_shard_payload(d, warnings, testcases_root=testcases_root)
        if payload is None:
            files_per_shard.append(0)
            continue
        payloads.append(payload)
        payload_dirs.append(d)
        files_per_shard.append(len(payload.get("units", []) or []))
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
    _validate_selection_payloads(payloads, testcases_root=testcases_root, shard_dirs=payload_dirs)

    # Same gate as merge_results_payloads (shared helper, same verdict), run
    # before any output writes; a mixed merge also warns loudly here.
    _, shard_provenance_mixed = _merged_shard_provenance(payloads)
    if shard_provenance_mixed:
        warnings.append(
            "shard provenance is mixed: some shards carry no provenance, so "
            "the merged run is marked incomplete and unattributed"
        )

    output_dir.mkdir(parents=True, exist_ok=True)

    report_paths = [d / "report.jsonl" for d in shard_dirs]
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
    # Counters extract PER SHARD (fresh marker/pid provenance per source, like
    # the quality-evidence read above), never from the concatenated stream: a
    # truncated shard must not inherit its neighbour's marker, and a numeric
    # pid must not collide across shards (C3). Shards without counters data
    # (old artifacts) contribute nothing.
    shard_blocks: list[tuple[Path, dict[str, Any]]] = []
    for shard_dir in shard_dirs:
        block = extract_call_counters_from_jsonl(shard_dir / "report.jsonl")
        if block is not None:
            shard_blocks.append((shard_dir, block))
    call_counters = _merge_call_counter_blocks(shard_blocks)
    coverage_path = output_dir / "coverage.json"
    if coverage:
        coverage_path.write_text(json.dumps(coverage, indent=2) + "\n", encoding="utf-8")
    else:
        # Retire a stale sidecar when this generation has no coverage: a
        # reused output directory must answer "unavailable", never the
        # previous generation's "no loss". This runs only on the success
        # path, after every input check -- a rejected merge leaves the old
        # artifacts untouched, and unrelated files are never disturbed.
        coverage_path.unlink(missing_ok=True)

    for warning in warnings:
        print(f"[merge] WARNING: {warning}", file=sys.stderr)

    shard_meta = {
        "count": len(shard_dirs),
        "dirs": [d.name for d in shard_dirs],
        "files_per_shard": files_per_shard,
    }
    if warnings:
        shard_meta["warnings"] = list(warnings)
    merged = merge_results_payloads(
        payloads,
        coverage=coverage,
        call_counters=call_counters,
        shard_meta=shard_meta,
        incomplete_evidence=bool(warnings),
        testcases_root=testcases_root,
        shard_dirs=payload_dirs,
    )
    (output_dir / "results.json").write_text(
        json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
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
    return merged
