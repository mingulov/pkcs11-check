"""Production disabled-baseline loading helpers."""

from __future__ import annotations

import codecs
import hashlib
import json
import math
import os
import re
import statistics
import tempfile
from collections.abc import Callable, Iterable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from contextlib import suppress
from dataclasses import dataclass
from functools import cache, cached_property
from pathlib import Path
from typing import Any, Literal

from pkcs11_check.core._json_input import read_json_object
from pkcs11_check.core._run_units import _absolute_nodeid
from pkcs11_check.core.child_progress import CUT_OFF_TYPE
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.moved_tests import MovedTests, clean_path, shipped_moved_tests
from pkcs11_check.core.nodeids import get_testcases_root as get_testcases_root
from pkcs11_check.core.nodeids import normalize_nodeid, testcases_tail
from pkcs11_check.core.report_log import (
    iter_report_log_records as _iter_report_log_records,
)
from pkcs11_check.core.report_log import logical_test_vote
from pkcs11_check.core.report_log import (
    map_report_record_outcome as _map_report_record_outcome,
)


def duration_by_unit_from_results(results_path: Path) -> dict[str, float]:
    """Extract per-unit (file) wall durations from a prior ``results.json``.

    A file whose duration no clock can show has none. ValueError says why this is no such report.
    """
    units = read_json_object(results_path).get("units")
    if not isinstance(units, list) or not all(
        isinstance(unit, dict) and isinstance(unit.get("duration_s") or 0, int | float)
        for unit in units
    ):
        raise ValueError(f"{results_path} is not a results.json of pkcs11-check test")
    out: dict[str, float] = {}
    for unit in units:
        target = unit.get("target")
        if isinstance(target, str):
            # Use the file part (strip any ::nodeid) so per-test units fold in.
            file = target.split("::", 1)[0]
            try:
                took = float(unit.get("duration_s") or 0.0)
            except OverflowError:  # an integer with hundreds of digits
                took = math.inf
            out[file] = out.get(file, 0.0) + took
    return {file: took for file, took in out.items() if 0 <= took < math.inf}


# Files known to dominate wall time on transport-bound providers: the ACVP-AES
# MCT cases run ~100k chained ops (~11 min each on slow modules) and are indivisible
# at file granularity. Lacking a measured duration, they get a synthetic weight so
# the balancer ISOLATES them into separate batches instead of lumping them (which
# produces a straggler batch). Provider-agnostic: with a real oracle a measured
# duration wins (a file a provider skips stays light); on a first run a skipped
# heavy file may leave a fixed worker idle. Planned cold placement can spread
# ordinary files when LPT would give every one to the same worker.
DEFAULT_HEAVY_BASENAMES: tuple[str, ...] = (
    # AES multi-block-chained (MCT) cases: ~11 min each on transport-bound
    # providers, and other large ACVP-AES corpora.
    "test_cfb8.py",
    "test_ofb.py",
    "test_cfb128.py",
    "test_ccm.py",
    "test_cts.py",
    "test_wrap.py",
    # Recurring long poles the count-balancer would otherwise lump into one
    # straggler batch (e.g. test_parameter_validation.py ~553s on slow modules,
    # 16s elsewhere; the big Wycheproof/ACVP/DSA corpora). A curated, static,
    # provider-agnostic list — NOT measured durations (those don't transfer
    # across providers, which depend on advertised mechanisms).
    "test_parameter_validation.py",
    "test_wycheproof_ecdsa.py",
    "test_wycheproof_ecdh.py",
    "test_wycheproof_rsa.py",
    "test_acvp_rsa.py",
    "test_dsa_complete.py",
    # Full-take SLH-DSA KATs: 456 signs + 624 verifies, measured ~11-43 s
    # sampled and projecting to ~2.5-9 min full (kryoptic/bouncyhsm 0198).
    "test_acvp_slhdsa.py",
)
_HEAVY_WEIGHT_SECONDS = 660.0


def _fallback_duration(duration_by_unit: Mapping[str, float]) -> float:
    known = [d for d in duration_by_unit.values() if d > 0]
    return statistics.median(known) if known else 1.0


def estimate_unit_weights(
    units: Iterable[str],
    *,
    duration_by_unit: Mapping[str, float] | None = None,
    heavy_basenames: tuple[str, ...] | None = DEFAULT_HEAVY_BASENAMES,
) -> dict[str, float]:
    """Resolve the existing file policy once, not once per missing price.

    Measured zero beats a basename hint. The median uses all supplied
    positive values, not just names also present in this placement.
    No duration is assumed evidence that a test is applicable.
    """
    durations = duration_by_unit or {}
    heavy = set(heavy_basenames or ())
    fallback = None
    weights = {}
    for unit in units:
        if unit in durations:
            weight = max(durations[unit], 0.0)
        elif unit.rsplit("/", 1)[-1] in heavy:
            weight = _HEAVY_WEIGHT_SECONDS
        else:
            if fallback is None:
                fallback = _fallback_duration(durations)
            weight = fallback
        weights[unit] = weight
    return weights


def estimate_unit_weight(
    unit: str,
    *,
    duration_by_unit: dict[str, float] | None = None,
    heavy_basenames: tuple[str, ...] | None = DEFAULT_HEAVY_BASENAMES,
) -> float:
    """Return the balancing weight for one test-file unit."""
    return estimate_unit_weights(
        (unit,), duration_by_unit=duration_by_unit, heavy_basenames=heavy_basenames
    )[unit]


def estimate_shard_load(
    units: list[str],
    *,
    duration_by_unit: dict[str, float] | None = None,
    heavy_basenames: tuple[str, ...] | None = DEFAULT_HEAVY_BASENAMES,
) -> float:
    """Estimate a shard's total load using the same weights as ``plan_shards``."""
    positions = tuple(units)
    weights = estimate_unit_weights(
        positions, duration_by_unit=duration_by_unit, heavy_basenames=heavy_basenames
    )
    return sum(weights[unit] for unit in positions)


@dataclass(frozen=True)
class DisabledBaseline:
    """Normalized disabled-baseline contents plus a stable fingerprint."""

    source_path: Path
    disabled_nodeids: frozenset[str]
    fingerprint: str


@dataclass(frozen=True)
class DisabledSelectionPlan:
    """Final scheduled units plus per-file deselection details."""

    units: list[str]
    deselect_by_file: dict[str, set[str]]
    baseline_fingerprint: str
    matched_items: int = 0
    unresolved_moves: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, order=True)
class DisabledCandidateReviewRecord:
    """Machine-readable evidence for one disabled-test candidate."""

    artifact_dir: str
    nodeid: str
    outcome: str
    file_target: str
    unit_target: str
    unit_status: str | None
    discovery_mode: Literal["explicit", "inferred"]
    sources: tuple[str, ...]


_REQUIRED_MECHANISMS_RE = re.compile(
    r"^REQUIRED_MECHANISMS\s*=\s*\[([^\]]*)\]",
    re.MULTILINE,
)


def extract_required_mechanisms(filepath: str) -> list[str] | None:
    """Parse REQUIRED_MECHANISMS list from a Python test file (no import).

    Returns the mechanism name list, or None if the file has no declaration
    or the list is empty.
    """
    try:
        text = Path(filepath).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = _REQUIRED_MECHANISMS_RE.search(text)
    if not match:
        return None
    inner = match.group(1).strip()
    if not inner:
        return None
    names = [s.strip().strip("\"'") for s in inner.split(",") if s.strip().strip("\"'")]
    return names or None


def parse_disabled_nodeids(text: str) -> list[str]:
    """Parse exact nodeids from a comment-friendly text file."""
    nodeids: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = normalize_nodeid(line)
        if line in seen:
            continue
        nodeids.append(line)
        seen.add(line)
    return nodeids


def _baseline_fingerprint(path: Path, text: str) -> str:
    payload = f"{path.resolve()}\n{text}".encode()
    return hashlib.sha256(payload).hexdigest()


def _not_utf8(path: Path) -> str:
    text = f"disabled baseline file is not UTF-8 text: {path}"
    if path.read_bytes()[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE):
        text += ". It is UTF-16, which Windows PowerShell 5.1 writes for `>`; save it as UTF-8"
    return text


def load_disabled_baseline(path: Path | None) -> DisabledBaseline | None:
    """Load the configured disabled-baseline file. OSError says why it cannot be used."""
    if path is None:
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        msg = f"disabled baseline file not found: {path}"
        raise FileNotFoundError(msg) from exc
    except UnicodeDecodeError:
        raise OSError(_not_utf8(path)) from None
    except OSError as exc:
        why = exc.strerror or type(exc).__name__
        raise OSError(f"disabled baseline file cannot be read: {path}: {why}") from None
    nodeids = parse_disabled_nodeids(text)
    return DisabledBaseline(
        source_path=path,
        disabled_nodeids=frozenset(nodeids),
        fingerprint=_baseline_fingerprint(path, text),
    )


def auto_discover_disabled_baseline() -> Path | None:
    """Check if a disabled-tests.txt exists in the resolved data directory."""
    from pkcs11_check.testcases.data import resolve_data_dir

    candidate = resolve_data_dir() / "disabled-tests.txt"
    if candidate.is_file():
        return candidate
    return None


def _unit_file_key(unit: str) -> str:
    return str(Path(unit.split("::", 1)[0]).resolve())


def _tail_fallback_index(
    form_sets: Iterable[Iterable[str]], disabled_nodeids: set[str]
) -> set[str]:
    """``testcases/`` tails of disabled entries with no exact match anywhere (GH #128).

    Exact always wins over tail on the entry side too: an entry that exactly matched
    at least one collected form never tail-matches a same-tailed sibling elsewhere
    (e.g. the same test collected in both a source and an installed layout).
    """
    seen_forms = {form for forms in form_sets for form in forms}
    unmatched = disabled_nodeids - (seen_forms & disabled_nodeids)
    return {testcases_tail(entry) for entry in unmatched}


def _entries_without_exact_owner(
    disabled_nodeids: set[str], form_sets: Iterable[Iterable[str]]
) -> set[str]:
    """Baseline entries no collected form exactly owns.

    An entry that exactly matches one collected identity is bound to that
    owner: the physical-alias fallback must not then also remove a
    namesake in another file whose head the same spelling resolves to.
    Only entries with no exact owner may alias-match (the degraded-root
    spellings the fallback exists for).
    """
    seen_forms = {form for forms in form_sets for form in forms}
    return set(disabled_nodeids) - seen_forms


def _forms_match(
    forms: Iterable[str],
    disabled_nodeids: AbstractSet[str],
    tail_index: AbstractSet[str],
) -> bool:
    """True when equivalent node-id forms hit the baseline, exact-first (GH #128).

    The tail fallback applies only when no form matched exactly; ids without a
    ``testcases/`` segment pass through ``testcases_tail`` unchanged, so for them
    the fallback is exactly equivalent to the exact comparison (never over-matches).
    """
    form_set = set(forms)
    if form_set & disabled_nodeids:
        return True
    return any(testcases_tail(form) in tail_index for form in form_set)


@dataclass(frozen=True)
class DisabledMatcher:
    """Prepared disabled-baseline decision over one full selection (S44).

    Exact-first with the ``testcases/``-rooted tail fallback (GH #128) plus
    the physical-alias fallback, frozen over the full collected form sets:
    an entry that exactly owns any collected identity never tail- or
    alias-matches elsewhere. The isolated planners, ``list-tests``, and
    the embedded (non-isolated) plugin share this decision so every mode
    excludes identically.
    """

    disabled: frozenset[str]
    tail_index: frozenset[str]
    alias_entries: frozenset[str]
    #: ``(entry, new file)`` for entries of a moved file that name no collected test there.
    unresolved_moves: tuple[tuple[str, str], ...] = ()

    @cached_property
    def _aliases_by_tail(self) -> dict[str, tuple[str, ...]]:
        # The physical fallback first requires an exact suffix. Preserve
        # iteration order within each bucket, including embedded '::' and
        # literal backslashes in parameter IDs. Cache no filesystem facts.
        buckets: dict[str, list[str]] = {}
        for entry in self.alias_entries:
            buckets.setdefault(entry.partition("::")[2], []).append(entry)
        return {key: tuple(entries) for key, entries in buckets.items()}

    def matches(self, forms: Iterable[str], *, file_key: str, tail: str) -> bool:
        """True when the item's forms or proven identity hit the baseline."""
        form_list = list(forms)
        if _forms_match(form_list, self.disabled, self.tail_index):
            return True
        if not self.alias_entries:
            return False
        return _disabled_set_matches_file(self._aliases_by_tail.get(tail, ()), file_key, tail)


def moved_old_path(moved: MovedTests, root: Path) -> Callable[[str], str | None]:
    """Read the path of a disabled entry as the old place of a moved file, in any spelling."""
    old_files = {(root.parent / old).resolve(): old for old in moved.files}

    def old_path(head: str) -> str | None:
        for path in (head, f"testcases/{head}"):
            if moved.new_file(path) is not None:
                return clean_path(path)
        return next((old_files[p] for p in _candidate_files(head, root) if p in old_files), None)

    return old_path


def _follow_moved_entries(
    disabled_nodeids: set[str], form_sets: list[set[str]]
) -> tuple[set[str], tuple[tuple[str, str], ...]]:
    """New spellings for entries of moved files, and the entries that have none.

    An entry whose old path is still collected keeps its owner. When the new
    file exists but is not part of this selection, there is nothing to exclude
    and nothing to report. An entry is read in every way that found the file at
    its old place: also below ``testcases/`` and relative to other directories.
    """
    moved = shipped_moved_tests()
    if not moved.files:
        return set(), ()
    root = get_testcases_root()
    old_path = cache(moved_old_path(moved, root))  # thousands of entries can name one file

    waiting = {}
    for entry in _entries_without_exact_owner(disabled_nodeids, form_sets):
        head, sep, case = entry.partition("::")
        if (path := old_path(head)) is not None:
            waiting[entry] = f"{path}{sep}{case}"
    if not waiting:
        return set(), ()
    tails = {testcases_tail(form) for forms in form_sets for form in forms}
    files = {tail.partition("::")[0] for tail in tails}
    found: set[str] = set()
    unresolved: list[tuple[str, str]] = []
    for entry, old_nodeid in sorted(waiting.items()):
        old_tail = testcases_tail(old_nodeid)
        old_file = old_tail.partition("::")[0]
        new_file = moved.files[old_file]
        new_entry = moved.new_nodeid(old_nodeid)
        # Another file, for example one of the user, can have a test at the old path.
        elsewhere = old_tail in tails
        if elsewhere and (root.parent / old_file).is_file():
            continue
        if new_entry is not None and testcases_tail(new_entry) in tails:
            found.add(new_entry)
        elif not elsewhere and (new_file in files or not (root.parent / new_file).is_file()):
            unresolved.append((entry, new_file))
    return found, tuple(unresolved)


def prepare_disabled_matcher(
    disabled_nodeids: set[str], form_sets: Iterable[Iterable[str]]
) -> DisabledMatcher:
    """Freeze the exact-first + tail + alias decision over the full selection.

    ``form_sets`` carries every collected identity form (raw plus canonical
    per item, plus the ``::``-unit forms the planner schedules): fallback
    eligibility freezes once over all of them, never per shard or per file.
    Every mode gets here, so this is also where an entry follows its moved file.
    """
    normalized = {normalize_nodeid(nodeid) for nodeid in disabled_nodeids}
    materialized = [set(forms) for forms in form_sets]
    moved_entries, unresolved_moves = _follow_moved_entries(normalized, materialized)
    normalized |= moved_entries
    return DisabledMatcher(
        disabled=frozenset(normalized),
        tail_index=frozenset(_tail_fallback_index(materialized, normalized)),
        alias_entries=frozenset(_entries_without_exact_owner(normalized, materialized)),
        unresolved_moves=unresolved_moves,
    )


def prepare_selection_matcher(
    disabled_nodeids: set[str],
    item_forms: Iterable[tuple[str, str]],
    units: Iterable[str] | None = None,
) -> DisabledMatcher:
    """Freeze the S44 disabled decision over collected forms plus scheduled units.

    Single owner of the freeze rule shared by the isolated plan builder, the
    M3b gate, and ``list-tests``: every collected identity form (raw plus
    canonical per item) plus the ``::``-unit forms the planner schedules
    freeze once through :func:`prepare_disabled_matcher`, never per shard
    or per file. A ``::`` unit backed by a collected item adds nothing (its
    canonical and raws are already item forms); a stale resume unit's exact
    hit still owns its entry out of the tail and alias fallbacks (CX8a,
    pinned). ``list-tests`` passes no units: it lists from fresh collection,
    so its freeze covers exactly the collected forms.
    """
    pairs = list(item_forms)
    raw_by_canonical: dict[str, set[str]] = {}
    for raw, canonical in pairs:
        raw_by_canonical.setdefault(canonical, set()).add(raw)
    index_sets: list[set[str]] = [{raw, canonical} for raw, canonical in pairs]
    for unit in units or ():
        if "::" in unit:
            canonical_unit = normalize_nodeid(unit)
            index_sets.append({canonical_unit} | raw_by_canonical.get(canonical_unit, set()))
    return prepare_disabled_matcher(disabled_nodeids, index_sets)


def build_disabled_selection_plan(
    *,
    units: list[str],
    disabled_nodeids: set[str],
    baseline_fingerprint: str,
    collected_items: list[CollectedPytestItem] | None,
) -> DisabledSelectionPlan:
    """Build the scheduled unit list and per-unit deselect mapping.

    A unit is a file, a class or function of a file, or one test. The first
    three keep their enabled tests and list the disabled ones in
    ``deselect_by_file`` under the unit; without an enabled test they are dropped.

    ``disabled_nodeids`` may arrive in either separator form. Every comparison below is
    made in normalized (forward-slash) space, so normalize the incoming set here rather
    than trusting the caller to have done it: the production path happens to normalize in
    ``parse_disabled_nodeids``, which made this an invisible unenforced precondition, and
    any future source of disabled node-ids (a resume state file, a manifest, a new flag)
    would silently match nothing on Windows.

    Matching is exact-first with a ``testcases/``-rooted tail fallback (GH #128): on a
    pip install, collected ids are absolute site-packages paths, so the documented
    ``src/`` entry form never matches exactly -- reducing both sides to
    ``testcases/...::...`` lets one baseline file work for both layouts. An entry that
    exactly matched anywhere never tail-matches elsewhere (exact always wins), and the
    physical-alias fallback below likewise only sees entries no collected form owns.
    ``matched_items`` counts every collected item (test units plus file members,
    including fully excluded files) the baseline removed. The decision itself
    is shared with ``list-tests`` through :func:`prepare_selection_matcher`
    (S44), so the listing matches what ``test`` runs.
    """
    planned_units: list[str] = []
    deselect_by_file: dict[str, set[str]] = {}
    matched_items = 0

    items_by_file: dict[str, list[tuple[str, str]]] = {}
    raw_nodeids_by_unit: dict[str, set[str]] = {}
    item_forms: list[tuple[str, str]] = []
    if collected_items is not None:
        for item in collected_items:
            file_key = str(Path(item.file_path).resolve())
            raw_nodeid = normalize_nodeid(item.nodeid)
            canonical_nodeid = normalize_nodeid(_absolute_nodeid(file_key, item.nodeid))
            items_by_file.setdefault(file_key, []).append((raw_nodeid, canonical_nodeid))
            raw_nodeids_by_unit.setdefault(canonical_nodeid, set()).add(raw_nodeid)
            item_forms.append((raw_nodeid, canonical_nodeid))
    matcher = prepare_selection_matcher(disabled_nodeids, item_forms, units)

    for unit in units:
        file_key = _unit_file_key(unit)
        unit_nodeids = items_by_file.get(file_key)
        if "::" in unit:
            canonical_nodeid = normalize_nodeid(unit)
            selector = canonical_nodeid.partition("::")[2]
            if matcher.matches(
                (canonical_nodeid, *raw_nodeids_by_unit.get(canonical_nodeid, set())),
                file_key=file_key,
                tail=selector,
            ):
                matched_items += 1
                continue
            if canonical_nodeid in raw_nodeids_by_unit:
                planned_units.append(unit)
                continue
            # A class or function target runs several tests, like a file does.
            unit_nodeids = [
                forms
                for forms in unit_nodeids or ()
                if forms[0].partition("::")[2].startswith((f"{selector}::", f"{selector}["))
            ]
        if not unit_nodeids:
            planned_units.append(unit)
            continue

        disabled_for_unit = {
            raw_nodeid
            for raw_nodeid, canonical_nodeid in unit_nodeids
            if matcher.matches(
                (raw_nodeid, canonical_nodeid),
                file_key=file_key,
                tail=raw_nodeid.partition("::")[2],
            )
        }
        matched_items += len(disabled_for_unit)
        if len(disabled_for_unit) == len(unit_nodeids):
            continue
        if disabled_for_unit:
            deselect_by_file[unit] = disabled_for_unit
        planned_units.append(unit)

    return DisabledSelectionPlan(
        units=planned_units,
        deselect_by_file=deselect_by_file,
        baseline_fingerprint=baseline_fingerprint,
        matched_items=matched_items,
        unresolved_moves=matcher.unresolved_moves,
    )


def all_matched_items_disabled(
    collected_items: list[CollectedPytestItem] | None,
    disabled_nodeids: set[str],
    *,
    units: Iterable[str] | None = None,
) -> bool:
    """True when every collected (post-filter) item is disabled.

    The M3b gate: a selection matched tests, units remain scheduled (a
    targeted file with zero matched nodes is still a unit), yet the
    disabled baseline removed everything runnable -- running on would
    be vacuous. Mirrors the plan builder's exact-first raw/canonical
    comparison with its ``testcases/`` tail fallback (GH #128);
    ``None``/empty input (manifest path, no match) is never M3b.
    ``units`` feeds the tail index the same ``::``-unit forms the plan
    builder sees, so a stale resume unit's exact hit excludes the entry
    here too (CX8a); the all-check still covers collected items only.
    """
    if not collected_items or not disabled_nodeids:
        return False
    item_forms: list[tuple[str, str]] = []
    identity_keys: list[tuple[str, str]] = []
    for item in collected_items:
        file_key = str(Path(item.file_path).resolve())
        raw_nodeid = normalize_nodeid(item.nodeid)
        canonical_nodeid = normalize_nodeid(_absolute_nodeid(file_key, item.nodeid))
        item_forms.append((raw_nodeid, canonical_nodeid))
        identity_keys.append((file_key, raw_nodeid.partition("::")[2]))
    matcher = prepare_selection_matcher(disabled_nodeids, item_forms, units)
    return all(
        matcher.matches(forms, file_key=file_key, tail=tail)
        for forms, (file_key, tail) in zip(item_forms, identity_keys)
    )


def _load_report_log_records(path: Path) -> list[dict[str, object]]:
    return list(_iter_report_log_records(path))


def _collect_report_evidence(
    records: Iterable[dict[str, object]],
) -> tuple[dict[str, set[str]], dict[str, dict[str, set[str]]]]:
    """Map each nodeid to its distinct observed report-log outcomes.

    Phase-aware: every setup/call/teardown observation is normalized with the
    shared mapper, so a setup skip with ``wasxfail`` (even ``""``) reads
    ``xfailed`` and repeats keep each distinct outcome instead of only the
    latest call. Fixture phases follow the same rule as the logical report
    records: a passing fixture phase is not a test observation and adds
    nothing, while a failed one reads ``error``. Collector handling is
    unchanged: only a failed collector is a candidate error.
    """
    outcomes: dict[str, set[str]] = {}
    phases_by_file: dict[str, dict[str, set[str]]] = {}

    for record in records:
        report_type = str(record.get("$report_type", "TestReport"))
        when = str(record.get("when", ""))
        if report_type == "CollectReport":
            # Only a failed collector is a candidate error: a passed or
            # skipped collection is clean collection, not a test error.
            nodeid = str(record.get("nodeid", "")).strip()
            if nodeid and str(record.get("outcome", "")) == "failed":
                outcomes.setdefault(nodeid, set()).add("error")
            continue
        if report_type not in ("TestReport", CUT_OFF_TYPE):
            continue

        nodeid = str(record.get("nodeid", "")).strip()
        if not nodeid:
            continue
        if report_type == CUT_OFF_TYPE:
            when = "setup"  # it was running when its process ended
        if when:
            file_target = nodeid.split("::", 1)[0]
            phases_by_file.setdefault(file_target, {}).setdefault(nodeid, set()).add(when)
        if report_type == CUT_OFF_TYPE or when not in {"setup", "call", "teardown"}:
            continue
        vote = logical_test_vote(when, _map_report_record_outcome(record))
        if vote is not None:
            outcomes.setdefault(nodeid, set()).add(vote)

    return outcomes, phases_by_file


def _identify_culprit_for_file(
    phases_by_file: dict[str, dict[str, set[str]]],
    file_target: str,
) -> str | None:
    phases = phases_by_file.get(file_target, {})
    for nodeid, node_phases in phases.items():
        if "teardown" not in node_phases and "setup" in node_phases:
            return nodeid
    return None


def _load_results_units(path: Path) -> list[dict[str, object]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return []
    units = payload.get("units", []) if isinstance(payload, dict) else []
    return [unit for unit in units if isinstance(unit, dict)]


def _collect_results_test_nodeids(
    units: list[dict[str, object]],
    *,
    outcomes: set[str],
) -> tuple[set[str], set[tuple[str, str]]]:
    candidates: set[str] = set()
    explicit_special_units: set[tuple[str, str]] = set()

    for unit in units:
        target = str(unit.get("target", "")).strip()
        tests = unit.get("tests", [])
        if not isinstance(tests, list):
            continue
        for record in tests:
            if not isinstance(record, dict):
                continue
            nodeid = str(record.get("nodeid", "")).strip()
            outcome = str(record.get("outcome", "")).strip()
            if not nodeid or not outcome:
                continue
            if outcome in outcomes:
                candidates.add(nodeid)
            if target and outcome in {"crashed", "timeout"}:
                explicit_special_units.add((target, outcome))

    return candidates, explicit_special_units


def _add_review_record(
    review_map: dict[tuple[str, str, str], dict[str, object]],
    *,
    artifact_dir: Path,
    nodeid: str,
    outcome: str,
    file_target: str,
    unit_target: str,
    unit_status: str | None,
    source: str,
    discovery_mode: Literal["explicit", "inferred"],
) -> None:
    key = (str(artifact_dir), nodeid, outcome)
    record = review_map.get(key)
    if record is None:
        review_map[key] = {
            "artifact_dir": str(artifact_dir),
            "nodeid": nodeid,
            "outcome": outcome,
            "file_target": file_target,
            "unit_target": unit_target,
            "unit_status": unit_status,
            "discovery_mode": discovery_mode,
            "sources": {source},
        }
        return

    sources = record.get("sources")
    if isinstance(sources, set):
        sources.add(source)
    if discovery_mode == "explicit":
        record["discovery_mode"] = "explicit"
    if unit_status is not None:
        record["unit_status"] = unit_status


def _record_sources(record: dict[str, object]) -> tuple[str, ...]:
    """Coerce a review_map record's ``sources`` field into a sorted tuple."""
    raw = record.get("sources")
    if raw is None or not isinstance(raw, (set, list, tuple)):
        return ()
    return tuple(sorted(str(source) for source in raw))


def collect_disabled_candidate_review_records(
    artifact_dirs: list[Path],
    *,
    outcomes: set[str],
) -> tuple[list[DisabledCandidateReviewRecord], list[str]]:
    """Collect machine-readable disabled-candidate evidence plus review notes."""
    review_map: dict[tuple[str, str, str], dict[str, object]] = {}
    manual_review: set[str] = set()

    for artifact_dir in artifact_dirs:
        report_nodeids, report_phases = _collect_report_evidence(
            _iter_report_log_records(artifact_dir / "report.jsonl")
        )
        results_units = _load_results_units(artifact_dir / "results.json")
        _, explicit_special_units = _collect_results_test_nodeids(
            results_units,
            outcomes=outcomes,
        )

        for nodeid, observed in report_nodeids.items():
            for outcome in sorted(observed):
                if outcome not in outcomes:
                    continue
                file_target = nodeid.split("::", 1)[0]
                _add_review_record(
                    review_map,
                    artifact_dir=artifact_dir,
                    nodeid=nodeid,
                    outcome=outcome,
                    file_target=file_target,
                    unit_target=file_target,
                    unit_status=None,
                    source="report.jsonl",
                    discovery_mode="explicit",
                )

        for unit in results_units:
            target = str(unit.get("target", "")).strip()
            status = str(unit.get("status", "")).strip() or None
            tests = unit.get("tests", [])
            if not isinstance(tests, list):
                continue
            for record in tests:
                if not isinstance(record, dict):
                    continue
                nodeid = str(record.get("nodeid", "")).strip()
                outcome = str(record.get("outcome", "")).strip()
                if not nodeid or outcome not in outcomes:
                    continue
                _add_review_record(
                    review_map,
                    artifact_dir=artifact_dir,
                    nodeid=nodeid,
                    outcome=outcome,
                    file_target=nodeid.split("::", 1)[0],
                    unit_target=target or nodeid.split("::", 1)[0],
                    unit_status=status,
                    source="results.tests",
                    discovery_mode="explicit",
                )

        if outcomes & {"crashed", "timeout"}:
            for unit in results_units:
                status = str(unit.get("status", "")).strip()
                target = str(unit.get("target", "")).strip()
                if status not in outcomes or not target:
                    continue
                if (target, status) in explicit_special_units:
                    continue
                culprit = _identify_culprit_for_file(report_phases, target)
                if culprit is not None:
                    _add_review_record(
                        review_map,
                        artifact_dir=artifact_dir,
                        nodeid=culprit,
                        outcome=status,
                        file_target=culprit.split("::", 1)[0],
                        unit_target=target,
                        unit_status=status,
                        source="results.status+report.jsonl",
                        discovery_mode="inferred",
                    )
                else:
                    manual_review.add(
                        f"{artifact_dir}: {status} unit {target} requires manual review"
                    )

    review_records: list[DisabledCandidateReviewRecord] = [
        DisabledCandidateReviewRecord(
            artifact_dir=str(record["artifact_dir"]),
            nodeid=str(record["nodeid"]),
            outcome=str(record["outcome"]),
            file_target=str(record["file_target"]),
            unit_target=str(record["unit_target"]),
            unit_status=(
                str(record["unit_status"]) if record.get("unit_status") is not None else None
            ),
            discovery_mode=str(record["discovery_mode"]),  # type: ignore[arg-type]
            sources=_record_sources(record),
        )
        for _, record in sorted(review_map.items())
    ]
    return review_records, sorted(manual_review)


def collect_disabled_candidates(
    artifact_dirs: list[Path],
    *,
    outcomes: set[str],
) -> tuple[list[str], list[str]]:
    """Collect exact nodeid candidates and manual-review notes from artifacts."""
    records, manual_review = collect_disabled_candidate_review_records(
        artifact_dirs,
        outcomes=outcomes,
    )
    candidates = sorted({record.nodeid for record in records})
    return candidates, manual_review


def write_deselect_file(nodeids: Iterable[str]) -> Path:
    """Materialize an exact-nodeid deselect file for pytest/plugin use."""
    unique_sorted = sorted({nodeid for nodeid in nodeids if nodeid})
    fd, raw_path = tempfile.mkstemp(prefix="pkcs11-check-deselect-", suffix=".txt")
    path = Path(raw_path)
    try:
        os.close(fd)
        fd = -1
        path.write_text("".join(f"{nodeid}\n" for nodeid in unique_sorted), encoding="utf-8")
    except BaseException:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)
        with suppress(OSError):
            path.unlink(missing_ok=True)
        raise
    return path


@dataclass(frozen=True)
class CaseSelection:
    """Validated selection manifest for one exact case batch."""

    schema: int
    plan_id: str
    batch_id: str
    source: str
    source_collection_count: int
    source_collection_sha256: str
    nodeids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "plan_id": self.plan_id,
            "batch_id": self.batch_id,
            "source": self.source,
            "source_collection_count": self.source_collection_count,
            "source_collection_sha256": self.source_collection_sha256,
            "nodeids": list(self.nodeids),
        }

    def canonical_json(self) -> str:
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )

    @classmethod
    def from_dict(
        cls,
        data: Any,
        *,
        disabled_nodeids: Iterable[str] | None = None,
        testcases_root: Path | None = None,
    ) -> CaseSelection:
        """Validate and construct a CaseSelection from a manifest dictionary."""
        return _validate_selection_manifest_dict(
            data,
            disabled_nodeids=disabled_nodeids,
            testcases_root=testcases_root,
        )


_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DRIVE_LETTER_RE = re.compile(r"^[a-zA-Z]:")


def compute_collection_sha256(nodeids: Iterable[str]) -> str:
    """Compute SHA-256 over canonical JSON of the sorted unique node IDs."""
    canonical_list = sorted(set(nodeids))
    canonical_bytes = json.dumps(
        canonical_list,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def compute_batch_id(
    *,
    source: str,
    source_collection_count: int,
    source_collection_sha256: str,
    nodeids: Iterable[str],
) -> str:
    """Compute SHA-256 over canonical JSON for one exact case batch."""
    payload = {
        "nodeids": sorted(set(nodeids)),
        "source": source,
        "source_collection_count": source_collection_count,
        "source_collection_sha256": source_collection_sha256,
    }
    canonical_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def _validate_source_path(source: str, root: Path) -> Path:
    if not isinstance(source, str) or not source or source != source.strip():
        raise ValueError(f"invalid source path: {source!r}")
    if "\\" in source:
        raise ValueError(f"source path must use forward slashes: {source!r}")
    if source.startswith("/"):
        raise ValueError(f"source path must not be absolute: {source!r}")
    if _DRIVE_LETTER_RE.match(source):
        raise ValueError(f"source path must not contain a drive letter: {source!r}")
    parts = source.split("/")
    if any(p in {"..", ".", ""} for p in parts):
        raise ValueError(f"source path must not contain '.' or '..': {source!r}")

    resolved_root = root.resolve()
    target_path = (root / source).resolve()
    if not target_path.is_relative_to(resolved_root):
        raise ValueError(f"source escapes testcase root: {source!r}")
    if not target_path.is_file():
        raise ValueError(f"source does not resolve to a regular file: {source!r}")
    return target_path


def _candidate_files(head: str, root: Path) -> Iterator[Path]:
    """Every file that the path of a disabled entry can mean, in any spelling."""
    norm_head = head.replace("\\", "/")
    # Relative to the testcases root
    candidates = [root / norm_head]
    if Path(head).is_absolute():
        candidates.append(Path(head))
    # Slash-less absolute path (e.g. 'usr/lib/.../testcases/test_encrypt.py')
    candidates.append(Path("/" + norm_head))
    # Relative to project / repo root (walk up from root)
    candidates.extend(parent / norm_head for parent in root.parents if parent != parent.parent)
    # Relative to CWD
    candidates.append(Path(head))
    for candidate in candidates:
        with suppress(OSError):
            yield candidate.resolve()


def _resolve_candidate_file(head: str, expected_file: Path, root: Path) -> Path | None:
    return expected_file if expected_file in _candidate_files(head, root) else None


def _disabled_entry_matches_file(entry: str, item_file: str, item_tail: str) -> bool:
    """Whether a disabled-baseline entry names the item's proven identity.

    Same test tail plus an entry head resolving to the item's file, in
    ANY head spelling (relative, bare, absolute, backslashed): the
    spelling-insensitive fallback behind literal matching. Collection
    under a degraded root spells the same test differently at
    planning time (directory target) and in the child (file target),
    so literal comparison alone would silently run a disabled test.
    """
    head, sep, tail = normalize_nodeid(entry).partition("::")
    if not sep or not head or tail != item_tail:
        return False
    try:
        expected = Path(item_file).resolve()
    except OSError:
        return False
    try:
        root = get_testcases_root().resolve()
    except (OSError, ValueError):
        root = Path.cwd()
    return _resolve_candidate_file(head, expected, root) == expected


def _disabled_set_matches_file(entries: Iterable[str], item_file: str, item_tail: str) -> bool:
    """Whether any baseline entry names the item's proven identity."""
    return any(_disabled_entry_matches_file(entry, item_file, item_tail) for entry in entries)


def load_case_selection(
    path: Path | str,
    *,
    disabled_nodeids: Iterable[str] | None = None,
    testcases_root: Path | None = None,
) -> CaseSelection:
    """Load and validate an exact case batch selection manifest."""
    manifest_path = Path(path)
    if not manifest_path.is_file():
        raise FileNotFoundError(f"selection manifest file not found: {manifest_path}")

    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in selection manifest {manifest_path}: {exc}") from exc
    except RecursionError as exc:
        raise ValueError(f"selection manifest {manifest_path} is nested too deeply") from exc

    return CaseSelection.from_dict(
        data,
        disabled_nodeids=disabled_nodeids,
        testcases_root=testcases_root,
    )


def _validate_selection_manifest_dict(
    data: Any,
    *,
    disabled_nodeids: Iterable[str] | None = None,
    testcases_root: Path | None = None,
) -> CaseSelection:
    if not isinstance(data, dict):
        raise ValueError(
            f"selection manifest root must be a JSON object, got {type(data).__name__}"
        )

    required_keys = {
        "schema",
        "plan_id",
        "batch_id",
        "source",
        "source_collection_count",
        "source_collection_sha256",
        "nodeids",
    }
    manifest_keys = set(data.keys())
    missing_keys = required_keys - manifest_keys
    if missing_keys:
        raise ValueError(f"missing required keys in selection manifest: {sorted(missing_keys)}")
    unknown_keys = manifest_keys - required_keys
    if unknown_keys:
        raise ValueError(f"unknown keys in selection manifest: {sorted(unknown_keys)}")

    # Schema
    schema = data["schema"]
    if isinstance(schema, bool) or not isinstance(schema, int):
        raise ValueError(f"schema must be an integer, got {type(schema).__name__}")
    if schema != 1:
        raise ValueError(f"unsupported selection schema version: {schema}")

    # plan_id
    plan_id = data["plan_id"]
    if not isinstance(plan_id, str) or not _HEX_SHA256_RE.match(plan_id):
        raise ValueError(f"invalid plan_id (expected 64-char lowercase hex): {plan_id!r}")

    # source
    root = (testcases_root or get_testcases_root()).resolve()
    source = data["source"]
    expected_file = _validate_source_path(source, root)

    # source_collection_sha256
    source_collection_sha256 = data["source_collection_sha256"]
    if not isinstance(source_collection_sha256, str) or not _HEX_SHA256_RE.match(
        source_collection_sha256
    ):
        raise ValueError(
            "invalid source_collection_sha256 (expected 64-char lowercase hex): "
            f"{source_collection_sha256!r}"
        )

    # source_collection_count
    source_collection_count = data["source_collection_count"]
    if isinstance(source_collection_count, bool) or not isinstance(source_collection_count, int):
        raise ValueError(
            "source_collection_count must be an integer, "
            f"got {type(source_collection_count).__name__}"
        )
    if source_collection_count <= 0:
        raise ValueError(f"source_collection_count must be positive, got {source_collection_count}")

    # nodeids
    raw_nodeids = data["nodeids"]
    if not isinstance(raw_nodeids, list) or isinstance(raw_nodeids, (str, bytes)):
        raise ValueError(f"nodeids must be a list of strings, got {type(raw_nodeids).__name__}")
    if not raw_nodeids:
        raise ValueError("nodeids must not be empty")

    nodeids: list[str] = []
    seen_nodeids: set[str] = set()
    for nid in raw_nodeids:
        if not isinstance(nid, str):
            raise ValueError(f"nodeid item must be a string, got {type(nid).__name__}")
        if nid in seen_nodeids:
            raise ValueError(f"duplicate nodeid in selection manifest: {nid!r}")
        seen_nodeids.add(nid)

        head, sep, tail = nid.partition("::")
        if not sep or not head or not tail:
            raise ValueError(
                f"malformed nodeid (must contain '::' with non-empty head and tail): {nid!r}"
            )
        if head != source:
            raise ValueError(
                f"mixed source in nodeid: {head!r} does not match manifest source {source!r}"
            )
        nodeids.append(nid)

    if source_collection_count < len(nodeids):
        raise ValueError(
            f"source_collection_count ({source_collection_count}) cannot be less than "
            f"selected nodeids count ({len(nodeids)})"
        )

    # batch_id validation
    batch_id = data["batch_id"]
    if not isinstance(batch_id, str) or not _HEX_SHA256_RE.match(batch_id):
        raise ValueError(f"invalid batch_id (expected 64-char lowercase hex): {batch_id!r}")
    expected_batch_id = compute_batch_id(
        source=source,
        source_collection_count=source_collection_count,
        source_collection_sha256=source_collection_sha256,
        nodeids=nodeids,
    )
    if batch_id != expected_batch_id:
        raise ValueError(f"batch_id mismatch: expected {expected_batch_id}, got {batch_id}")

    # disabled baseline intersection check
    if disabled_nodeids is not None:
        disabled_portable: set[str] = set()
        for d in disabled_nodeids:
            d_norm = normalize_nodeid(d)
            d_head, d_sep, d_tail = d_norm.partition("::")
            if not d_sep or not d_tail:
                continue
            resolved = _resolve_candidate_file(d_head, expected_file, root)
            if resolved == expected_file:
                disabled_portable.add(f"{source}::{d_tail}")
            else:
                disabled_portable.add(d_norm)

        intersect = {
            nid
            for nid in nodeids
            if nid in disabled_portable or normalize_nodeid(nid) in disabled_portable
        }
        if intersect:
            raise ValueError(f"selected nodeids intersect disabled baseline: {sorted(intersect)}")

    return CaseSelection(
        schema=schema,
        plan_id=plan_id,
        batch_id=batch_id,
        source=source,
        source_collection_count=source_collection_count,
        source_collection_sha256=source_collection_sha256,
        nodeids=tuple(nodeids),
    )


def portable_nodeid(
    source: str,
    collected_nodeid: str,
    *,
    testcases_root: Path | None = None,
) -> str:
    """Convert a collected pytest item node-id to a testcase-root-relative portable node-id.

    Replaces only the path head before the first ``::`` with the given manifest ``source``,
    preserving the test and parameter identity after ``::`` byte-for-byte.
    """
    head, sep, tail = collected_nodeid.partition("::")
    if not sep or not head or not tail:
        raise ValueError(f"malformed collected nodeid: {collected_nodeid!r}")

    root = (testcases_root or get_testcases_root()).resolve()
    expected_file = _validate_source_path(source, root)

    # A literal head names precisely the source we just validated for
    # this row. Resolve alternate spellings; never cache across rows.
    if head != source and _resolve_candidate_file(head, expected_file, root) != expected_file:
        raise ValueError(
            f"collected nodeid source {head!r} does not match manifest source {source!r} "
            f"(expected file: {expected_file})"
        )

    return f"{source}{sep}{tail}"
