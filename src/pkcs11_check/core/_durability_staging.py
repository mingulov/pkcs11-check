"""Durability staging/barrier leaf (unit a of the durability split).

Resume-barrier staging and sealing: barrier lock acquisition and release
(process + thread gates), seal/unseal, layout ensure, staging snapshot
stash/peek, barrier staging write/load/discard, attestations, heal-ledger
and fold-witness value types, and the publication-occurrence and
aggregate-cover helpers. Imports only stdlib plus the unit-c and unit-b
leaves (absolute ``_durability_io`` / ``_durability_proc`` imports for
the 25 shared names); never the facade.

Private module: external importers use ``_counters_durability`` (the facade),
which re-exports every non-state name below with is-identity. The 4
barrier/snapshot state globals stay leaf-only by design (single owner,
never copy-rebound through the facade).
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
import time
import warnings
from collections.abc import Collection, Container, Iterable, Mapping
from pathlib import Path
from typing import Any, BinaryIO, Literal, NamedTuple, NotRequired, TypedDict, TypeGuard
from uuid import uuid4

from pkcs11_check.core._durability_io import (
    PROBE_FILE_SUFFIX,
    SPAWN_FILE_PREFIX,
    CounterPersistenceError,
    _extractor_accepted_partial_key,
    _honored_conflict_text,
    _HonoredRecoveries,
    _is_nonneg_int,
    _is_sha256_hex,
    _json_loads_evidence,
    _list_evidence_files,
    _loss_keyset,
    _parse_probe_flat_row,
    _path_state,
    _publication_digest,
    _read_json_evidence,
    _read_json_evidence_digested,
    _record_valid_loss_keys,
    _recovery_keyset,
    _staged_records_in_publication_order,
    _tmp_base_str,
    _tmp_delta_eligible,
    _tmp_stamp_clash,
    _warn_honored_cover_conflict,
)
from pkcs11_check.core._durability_proc import _parse_spawn_filename, _spawn_entry_valid
from pkcs11_check.core._run_guard import guard_path_for, try_lock_file, unlock_file
from pkcs11_check.core.counters_schema import (
    LOST_REPORT_TYPE,
    PARTIAL_ALLOWED_KEYS,
    PARTIAL_REPORT_TYPE,
    PARTIAL_REQUIRED_KEYS,
    REGISTRY_DIRNAME,
    ensure_five_buckets,
    is_legacy_buckets_block,
    is_lost_key,
    is_lost_record,
    is_module_first_block,
    is_probe_seq,
    is_receipt,
    is_role,
    is_worker_uuid,
    key_violations,
    normalize_legacy_to_module_first,
    wrap_module_first,
)
from pkcs11_check.core.report_log import REPORT_TYPE_KEY

SEAL_FILENAME = "SEALED"


ATTESTATIONS_FILE_PREFIX = "attestations-"


ATTESTATIONS_FILE_SUFFIX = ".jsonl"


#: Resume-barrier staging: the collected plan persisted (atomically) before
#: any source file is consumed, so a controller death between the barrier
#: and its application loses nothing. Matches no collector/sweep glob.
BARRIER_STAGING_FILENAME = "barrier-staging.json"


def _barrier_lock_path(root: Path | str) -> Path:
    """Lock file guarding one counters root's barrier passes (#88R44-[C]r4).

    The F-038 guard convention applied to the root directory: the
    file sits in the root's parent, so its inode survives the
    root's deletion. Never raises.
    """
    return guard_path_for(Path(root))


def _is_authoritative_staged_record(record: Any) -> bool:
    """Whether a staged record proves the evidence behind a uuid claim (#88R12-3).

    Only extractor-acceptable barrier records authorize suppression: a
    partial needs the partial key shape with valid values (mirroring
    the extractor's own acceptance: exact ``truncated``, valid uuid,
    usable total, well-formed round, one valid counters shape, and
    valid pid/role/probes_lost when present), and a loss needs the
    loss schema with a valid worker uuid. A bare dict with a tag --
    or the right keys with garbage values the extractor would reject
    -- proves nothing (#88R13-1). The discriminator is type-checked
    first: an unhashable tag degrades, never raises. Never raises.
    """
    if not isinstance(record, dict):
        return False
    report_type = record.get(REPORT_TYPE_KEY)
    if not isinstance(report_type, str):
        return False
    if report_type == PARTIAL_REPORT_TYPE:
        if key_violations(record, allowed=PARTIAL_ALLOWED_KEYS, required=PARTIAL_REQUIRED_KEYS):
            return False
        if record.get("truncated") is not True:
            return False
        if not is_worker_uuid(record.get("worker_uuid")):
            return False
        total = record.get("total_calls")
        if not _is_nonneg_int(total):
            return False
        if "run_id" in record:
            run_id = record.get("run_id")
            if not isinstance(run_id, str) or not run_id:
                return False
        has_buckets = "buckets" in record
        has_modules = "by_module" in record
        if has_buckets == has_modules:
            return False
        assert isinstance(total, int)
        if has_buckets:
            if not is_legacy_buckets_block({"total_calls": total, "buckets": record["buckets"]}):
                return False
        elif not is_module_first_block({"total_calls": total, "by_module": record["by_module"]}):
            return False
        if "pid" in record and not _is_nonneg_int(record.get("pid")):
            return False
        role = record.get("role")
        if role is not None and not is_role(role):
            return False
        return _is_nonneg_int(record.get("probes_lost", 0))
    if report_type == LOST_REPORT_TYPE:
        return is_lost_record(record) and is_worker_uuid(record.get("worker_uuid"))
    return False


FenceOutcome = Literal["fenced", "unresolved"]


def ensure_layout(root: Path | str) -> Path:
    """Create the counters dir + registrations subdir (idempotent).

    Raises:
        CounterPersistenceError: When the layout cannot be created.
    """
    resolved = Path(root)
    try:
        (resolved / REGISTRY_DIRNAME).mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise CounterPersistenceError(f"cannot create counters dir {resolved}: {exc}") from exc
    return resolved


def is_sealed(root: Path | str) -> bool:
    """Whether the admission barrier is sealed (post-seal producers rejected).

    An unreadable seal reads sealed (#88R24-1): admission proceeds
    only on a proven-absent seal, never on a fault.
    """
    return _path_state(Path(root) / SEAL_FILENAME) != "missing"


def seal(root: Path | str, *, reason: str = "") -> Path:
    """Seal the admission barrier (idempotent; first seal wins).

    Raises:
        CounterPersistenceError: When the seal cannot be written.
    """
    resolved = ensure_layout(root)
    path = resolved / SEAL_FILENAME
    if _path_state(path) == "present":
        return path
    # A missing seal proceeds to the O_EXCL create below (the real
    # arbiter); an unreadable one falls through to it too, where
    # FileExistsError still wins first-seal and any other OSError
    # raises typed (#88R24-1 -- the fast path never leaks raw).
    payload = json.dumps({"sealed": True, "timestamp": time.time(), "reason": reason})
    try:
        fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        return path
    except OSError as exc:
        raise CounterPersistenceError(f"cannot seal counters dir {resolved}: {exc}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
    except OSError as exc:
        raise CounterPersistenceError(f"cannot seal counters dir {resolved}: {exc}") from exc
    return path


def unseal(root: Path | str) -> None:
    """Lift the admission barrier (idempotent; missing seal is a no-op).

    Raises:
        CounterPersistenceError: When the seal cannot be removed.
    """
    path = Path(root) / SEAL_FILENAME
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        raise CounterPersistenceError(f"cannot unseal counters dir {Path(root)}: {exc}") from exc


#: Live per-root barrier locks held by this process (#88R44-[C]r3):
#: resolved root string -> held lock handle. The registry pairs
#: acquisition (at barrier entry) with release (at seal release,
#: which every post-seal exit funnels through).
_BARRIER_LOCKS: dict[str, BinaryIO] = {}


#: In-process gates for the same roots: OS locks are
#: process-scoped, so same-process threads need their own
#: exclusion (two threaded barriers would interleave
#: read-decide-write exactly like two processes). The meta lock
#: guards gate creation only; acquisition order is always
#: meta -> gate -> file lock, and gates are never reentrant, so
#: nesting fails fast instead of deadlocking. Fork inherits gate
#: state: a child forked mid-hold refuses loudly (never hangs),
#: and production never forks around a barrier.
_BARRIER_THREAD_META = threading.Lock()


_BARRIER_THREAD_GATES: dict[str, threading.Lock] = {}


def try_acquire_barrier_lock(root: Path | str) -> str | None:
    """Take the per-root resume-barrier lock once, non-blocking (#88R44-[C]r3).

    Returns the hold token (pass it back unmodified to
    :func:`release_barrier_lock`), or None when another process or
    thread holds it, or when this thread already does (a nested
    barrier is a bug, and fails loud like contention). Raises
    OSError when the lock file cannot be created or opened --
    distinct from contention, so the caller can voice "cannot lock"
    apart from "another barrier holds". Resolution faults
    normalize to OSError at their source (#88R44-[C]r9, both
    resolves #88R44-[C]r10): resolving a symlink loop raises
    RuntimeError even non-strict on Python 3.12, so callers
    catching OSError would otherwise escape.
    Two layers: an in-process gate per root (OS locks cannot see
    threads) plus the OS file lock (cross-process, never stale).
    The gate releases on every exit without a token transfer
    (#88R44-[C]r9): leaking it would make every later acquisition
    in the process falsely refuse as contention. The root
    canonicalizes once here, and the release consumes the token
    without re-resolving: re-resolving at release leaks the hold
    whenever the name's resolution changed mid-hold (a relocated
    symlink unlinked under it, a rename) -- the release would miss
    its own registry entry and strand the gate (#88R44-[C]r5).
    """
    try:
        key = str(Path(root).resolve(strict=False))
    except RuntimeError as exc:
        raise OSError(f"cannot resolve barrier lock root {root}: {exc}") from exc
    with _BARRIER_THREAD_META:
        gate = _BARRIER_THREAD_GATES.setdefault(key, threading.Lock())
    if not gate.acquire(blocking=False):
        return None
    transferred = False
    try:
        try:
            lock_path = _barrier_lock_path(Path(key))
        except RuntimeError as exc:
            raise OSError(f"cannot resolve barrier guard path for {key}: {exc}") from exc
        handle = try_lock_file(
            lock_path,
            marker=b"pkcs11-check barrier guard\n",
        )
        if handle is None:
            return None
        _BARRIER_LOCKS[key] = handle
        transferred = True
        return key
    finally:
        if not transferred:
            gate.release()


def release_barrier_lock(token: str | None) -> None:
    """Release a :func:`try_acquire_barrier_lock` hold by token. Never raises.

    A None token (failed acquisition) is a silent no-op, so callers
    can release unconditionally in a finally.
    """
    if token is None:
        return
    handle = _BARRIER_LOCKS.pop(token, None)
    if handle is None:
        return
    try:
        unlock_file(handle)
    finally:
        with _BARRIER_THREAD_META:
            gate = _BARRIER_THREAD_GATES.get(token)
        if gate is not None:
            with contextlib.suppress(RuntimeError):
                gate.release()


def _ledger_block(record: dict[str, Any]) -> dict[str, Any]:
    """Return the module-first counters view of a selected session record (#88R41-6).

    Mirrors the extractor's module-first conversion
    (``_parse_counters_block``): module-first records pass through
    untouched (their ledgers stay byte-identical), while strict-valid
    legacy buckets-first records normalize under the ``""`` module so
    both counter shapes build identical ledger volumes for identical
    counts. A record that normalizes to nothing reads empty (fail
    closed: no cover claimed, the veto holds). Never raises.
    """
    if "by_module" in record:
        return record
    if "buckets" not in record:
        return {"by_module": {}}
    normalized = normalize_legacy_to_module_first(
        {"total_calls": record.get("total_calls"), "buckets": record.get("buckets")}
    )
    if normalized is None:
        return {"by_module": {}}
    by_module = normalized.get("by_module")
    if not isinstance(by_module, dict):
        return {"by_module": {}}
    return {"by_module": by_module}


def _unkeyed_remainder(record: dict[str, Any]) -> int | None:
    """Unkeyed loss remainder of a session/staged record, extractor-faithful (#88R41-3).

    Exactly ``max(0, probes_lost - len(valid_unique_lost_keys))``
    with the extractor's key validator + dedup (see
    :func:`_record_valid_loss_keys`): duplicate or malformed keys
    leave the remainder intact. An absent scalar reads 0 (the partial
    shape); a present-but-unusable scalar reads None (fail closed:
    unprovable cover holds). Never raises.
    """
    scalar = record.get("probes_lost", 0)
    if not _is_nonneg_int(scalar):
        return None
    assert isinstance(scalar, int)
    return max(0, scalar - len(_record_valid_loss_keys(record)))


def _recordless_target_valid(spec: Any) -> bool:
    """Whether one bound recordless target is well-formed (#88R44-G7)."""
    if not isinstance(spec, Mapping):
        return False
    if not _is_sha256_hex(spec.get("digest")):
        return False
    kind = spec.get("kind")
    if kind not in ("probe", "other"):
        return False
    probes = spec.get("probes")
    if not isinstance(probes, list):
        return False
    if kind == "probe" and not probes:
        return False
    if kind == "other" and probes:
        return False
    return all(
        isinstance(item, Mapping)
        and is_worker_uuid(item.get("worker_uuid"))
        and is_probe_seq(item.get("probe_seq"))
        for item in probes
    )


def _format_unbound_blockers(unbound: Collection[str]) -> str:
    """Render unbound-sidecar paths for a stall voice (#88R44-[A]r18).

    Empty when nothing is unbound (callers keep their legacy
    voice then); otherwise the sorted paths, capped with a count.
    """
    names = sorted(unbound)
    if not names:
        return ""
    shown = ", ".join(names[:3])
    if len(names) > 3:
        shown += f", +{len(names) - 3} more"
    return shown


_UNBOUND_STALL_EXIT = (
    "exit: verify against independent evidence which side is authoritative "
    "(provider records, sibling files, operator log) without overwriting "
    "any identity, then either restore the verified binding (readability, "
    "or rename to match an established live family) or archive the "
    "unresolved collision together "
    "with its affected probes and markers outside the counters directory, "
    "then rerun"
)


def _valid_receipts(value: Any) -> list[dict[str, Any]]:
    """Return the well-formed receipts from a sidecar/journal receipts list."""
    if not isinstance(value, list):
        return []
    return [
        {"worker_uuid": entry["worker_uuid"], "probe_seq": entry["probe_seq"]}
        for entry in value
        if is_receipt(entry)
    ]


def _receipt_keys(value: Any) -> set[tuple[str, int]]:
    """Return the well-formed receipt keys from a receipts list."""
    return {(entry["worker_uuid"], entry["probe_seq"]) for entry in _valid_receipts(value)}


def _probe_rows_to_block(rows: list[Any]) -> dict[str, Any] | None:
    """Render flat probe rows as a module-first block under ``test``, else None.

    Recovery attribution: the parent's active bucket at ingest time is
    unknowable post-hoc, and probes launch from test bodies, so orphan
    traffic folds under ``test`` (provisioning-spawned orphans recover
    here too: the live bucket is unknowable post-hoc). Row validation
    mirrors the live ingest parser (garbage rows skipped, never fatal);
    None when no row parses.
    """
    from pkcs11_check.raw.api import ckm_name
    from pkcs11_check.raw.rv import ckr_name

    entries: dict[tuple[str, str], int] = {}
    exits: dict[tuple[str, str, int], int] = {}
    entry_mech: dict[tuple[str, str, int], int] = {}
    exit_mech: dict[tuple[str, str, int, int], int] = {}
    for row in rows:
        parsed = _parse_probe_flat_row(row)
        if parsed is None:
            continue
        module, fn, rv, count, mech = parsed
        entries[(module, fn)] = entries.get((module, fn), 0) + count
        if rv is not None:
            exits[(module, fn, rv)] = exits.get((module, fn, rv), 0) + count
        if mech is not None:
            entry_mech[(module, fn, mech)] = entry_mech.get((module, fn, mech), 0) + count
            if rv is not None:
                key = (module, fn, rv, mech)
                exit_mech[key] = exit_mech.get(key, 0) + count
    if not entries:
        return None
    modules: dict[str, dict[str, Any]] = {}
    for (module, fn), calls in entries.items():
        bucket = modules.setdefault(module, {"test": {"calls": 0, "by_fn": {}}})["test"]
        bucket["calls"] += calls
        target = bucket["by_fn"].setdefault(fn, {"calls": 0, "by_rv": {}})
        target["calls"] += calls
    for (module, fn, rv), count in exits.items():
        by_rv: dict[str, Any] = modules[module]["test"]["by_fn"][fn]["by_rv"]
        leaf = by_rv.get(str(rv))
        if leaf is None:
            by_rv[str(rv)] = {"name": ckr_name(rv), "count": count}
        else:
            leaf["count"] += count
    for (module, fn, mech), calls in entry_mech.items():
        target = modules[module]["test"]["by_fn"][fn]
        by_mech = target.setdefault("by_mechanism", {})
        by_mech[f"0x{mech:08x}"] = {"name": ckm_name(mech), "calls": calls, "by_rv": {}}
    for (module, fn, rv, mech), count in exit_mech.items():
        target = modules[module]["test"]["by_fn"][fn]
        entry = target.setdefault("by_mechanism", {}).setdefault(
            f"0x{mech:08x}", {"name": ckm_name(mech), "calls": 0, "by_rv": {}}
        )
        leaf = entry["by_rv"].get(str(rv))
        if leaf is None:
            entry["by_rv"][str(rv)] = {"name": ckr_name(rv), "count": count}
        else:
            leaf["count"] += count
    uniform = {module: ensure_five_buckets(buckets) for module, buckets in modules.items()}
    block = wrap_module_first(uniform)
    assert is_module_first_block(block)
    return block


class _DeferProducerError(Exception):
    """Quiescence deferral: this pass cannot decide this producer (#88R3).

    Raised when a stamped probe writer is alive but unfenceable (no
    verified termination possible), or when evidence the decision
    needs is unreadable (#88R4-F1: an I/O fault that must retry, never
    a torn file): the caller retains the whole producer state (no
    records, no consume) so a later pass collects parent and probe
    coherently. Carries the producer uuid, the live writer pid (None
    for I/O deferrals), and the unreadable file name for the warning.
    Reason ``"outstanding"`` names unflushed spawn children (pid when
    the first one carries a usable pid, else None). ``unit`` carries a
    validated sidecar unit for deferrals raised before adoption (the
    orphan loop cannot re-read it without racing the writer); it stays
    out of the ``args`` tuple so existing constructions match.
    ``coverage_kind`` names the actual coverage behind a
    coverage-voiced deferral (see :func:`_orphan_coverage_kind`):
    the divergent/rewrite voices select on it instead of hardcoding
    "marker coverage" (#88R44-[A]r3). Same ``args`` rule as ``unit``.
    ``unbound`` carries the census's unbound-sidecar paths for
    incomplete-discovery deferrals, so the voice names the
    blocking file (#88R44-[A]r18). Same ``args`` rule.
    """

    def __init__(
        self,
        uuid: str,
        pid: int | None,
        source: str = "",
        reason: str = "",
        *,
        unit: str | None = None,
        coverage_kind: str | None = None,
        unbound: Collection[str] | None = None,
    ) -> None:
        super().__init__(uuid, pid, source, reason)
        self.uuid = uuid
        self.pid = pid
        self.source = source
        self.reason = reason
        self.unit = unit
        self.coverage_kind = coverage_kind
        self.unbound = unbound

    @property
    def detail(self) -> str:
        """Human-readable deferral cause for the warning."""
        if self.reason == "outstanding":
            if self.pid is not None:
                return f"unflushed probe child (pid {self.pid}) still live"
            return "unflushed probe children outstanding"
        if self.reason == "live-writer":
            if self.pid is not None:
                return f"live sidecar writer (pid {self.pid}) still running"
            return f"writer liveness undecidable ({self.source or 'unknown file'})"
        if self.pid is not None:
            return f"live probe writer (pid {self.pid}) unfenceable"
        if self.reason == "rewrite":
            kind = self.coverage_kind or "marker"
            return f"rewrite newer than {kind} coverage ({self.source or 'unknown file'})"
        if self.reason == "unpublished":
            return (
                "marker-covered returns lack a checkpoint publication "
                f"({self.source or 'unknown file'})"
            )
        if self.reason == "unpublished-checkpoint":
            return (
                "checkpoint-covered returns lack a checkpoint publication "
                f"({self.source or 'unknown file'})"
            )
        if self.reason == "unpublished-claim":
            return (
                "session-claimed returns lack a covering publication "
                f"({self.source or 'unknown file'})"
            )
        if self.reason == "unproved-version":
            return (
                "probe versions lack version proof against the winning publication "
                f"({self.source or 'unknown file'})"
            )
        if self.reason == "divergent":
            kind = self.coverage_kind or "marker"
            return f"divergent rewrites under {kind} coverage ({self.source or 'unknown file'})"
        if self.reason == "quarantine":
            return (
                f"quarantine archival failed ({self.source or 'unknown file'}); originals retained"
            )
        if self.reason == "changed":
            return f"evidence changed during collection ({self.source or 'unknown file'})"
        if self.reason == "enum":
            return f"tmp listing failed under {self.source or 'unknown file'}"
        if self.reason == "enum-probe":
            return f"probe listing failed under {self.source or 'unknown file'}"
        if self.reason == "enum-spawn":
            return f"spawn listing failed under {self.source or 'unknown file'}"
        if self.reason == "enum-marker":
            return f"marker listing failed under {self.source or 'unknown file'}"
        if self.reason == "incomplete-discovery":
            base = (
                f"legacy identity needs a complete producer scan ({self.source or 'unknown file'})"
            )
            blocked = _format_unbound_blockers(self.unbound or ())
            if blocked:
                return f"{base}; blocked by unbound evidence: {blocked}; {_UNBOUND_STALL_EXIT}"
            return base
        if self.reason == "committed-session":
            return f"cleanup retry needs the committed session ({self.source or 'unknown file'})"
        if self.reason == "contradiction":
            return f"sidecar body contradicts its filename ({self.source or 'unknown file'})"
        if self.reason == "unidentified-body":
            return f"sidecar body lacks identity ({self.source or 'unknown file'})"
        if self.source:
            return f"unreadable evidence ({self.source})"
        return "unreadable evidence"


def _keys_to_wire(keys: set[tuple[str, int]] | frozenset[tuple[str, int]]) -> list[dict[str, Any]]:
    """Render a key set as sorted wire dicts (deterministic order)."""
    return [{"parent_uuid": parent, "probe_seq": seq} for parent, seq in sorted(keys)]


def _producer_tmp_gates_clean(
    payload: Any,
    *,
    uuid: str,
    run_id: str,
    unit: str,
    attempt: int,
    pid: int,
    committed_seq: int,
) -> bool:
    """Whether a rewrite-tmp payload gates for replay (#88R6-1).

    Single predicate shared by candidate gating and the quarantine
    veto: a quarantine vetoes only evidence that would gate today
    (same writer, run, unit, attempt, pid, window, and a valid
    block) -- stale quarantines from another incarnation bind
    nothing. Dual-form bodies never gate (#88R39-6b): the replay and
    its binder account the in_progress arm only, so a counters arm
    would bind while its returns drop silently. Honest producer
    writers emit in_progress and never counters (see the sidecar
    flush in call_counters), so no honest tmp refuses -- and a
    dual-form quarantine binds nothing, exactly like any other
    evidence that would not gate today.
    """
    if not isinstance(payload, dict):
        return False
    if payload.get("worker_uuid") != uuid:
        return False
    if payload.get("run_id") != run_id:
        return False
    if payload.get("unit") != unit:
        return False
    tmp_attempt = payload.get("attempt")
    if type(tmp_attempt) is not int or tmp_attempt != attempt:
        return False
    tmp_pid = payload.get("pid")
    if type(tmp_pid) is not int or tmp_pid != pid:
        return False
    tmp_seq = payload.get("journal_seq")
    if not _is_nonneg_int(tmp_seq) or tmp_seq != committed_seq:
        return False
    if payload.get("counters") is not None:
        return False
    return is_module_first_block(payload.get("in_progress"))


def _probe_tmp_gates_clean(
    payload: Any,
    *,
    child_uuid: str,
    seq: int,
    identity: dict[str, Any],
    producer_run: str | None,
    producer_unit: str | None,
    orphan_pid: int | None,
    orphan_birth: int | None,
    producer_uuid: str,
) -> bool:
    """Whether a probe rewrite-tmp payload gates for replay (#88R6-1).

    Single predicate shared by candidate gating and the quarantine
    veto (same writer, seq, stamps, incarnation, and a row list).
    Dual-form bodies never gate (#88R39-6b): the replay adopts the
    counters rows only, so an in_progress arm would bind while its
    returns drop silently. Refusal (not a second accounting path)
    is the minimal fail-closed answer -- honest probe writers emit
    counters and never in_progress (see write_probe_sidecar), so no
    honest tmp refuses, and a refused tmp stays unlisted (retained
    and loud at prune) instead of binding.
    """
    if not isinstance(payload, dict):
        return False
    if payload.get("worker_uuid") != child_uuid:
        return False
    tmp_seq = payload.get("probe_seq")
    if type(tmp_seq) is not int or tmp_seq != seq:
        return False
    if _tmp_stamp_clash(
        payload,
        identity,
        producer_run,
        producer_unit,
        orphan_pid,
        orphan_birth,
        producer_uuid,
    ):
        return False
    if payload.get("in_progress") is not None:
        return False
    return isinstance(payload.get("counters"), list)


def _block_returns_diff(merged_prog: Any, committed_prog: Any) -> dict[tuple[str, ...], int]:
    """Per-(module, bucket, fn, rv) returns a replay would add (#88R3)."""
    diff: dict[tuple[str, ...], int] = {}
    if not isinstance(merged_prog, dict) or not isinstance(committed_prog, dict):
        return diff
    merged_modules = merged_prog.get("by_module", {})
    committed_modules = committed_prog.get("by_module", {})
    if not isinstance(merged_modules, dict) or not isinstance(committed_modules, dict):
        return diff
    for module, merged_module in merged_modules.items():
        if not isinstance(module, str) or not isinstance(merged_module, dict):
            continue
        own_module = committed_modules.get(module, {})
        if not isinstance(own_module, dict):
            continue
        merged_buckets = merged_module.get("buckets", {})
        own_buckets = own_module.get("buckets", {})
        if not isinstance(merged_buckets, dict) or not isinstance(own_buckets, dict):
            continue
        for bucket, merged_bucket in merged_buckets.items():
            if not isinstance(bucket, str) or not isinstance(merged_bucket, dict):
                continue
            own_bucket = own_buckets.get(bucket, {})
            if not isinstance(own_bucket, dict):
                continue
            merged_fns = merged_bucket.get("by_fn", {})
            own_fns = own_bucket.get("by_fn", {})
            if not isinstance(merged_fns, dict) or not isinstance(own_fns, dict):
                continue
            for fn, merged_leaf in merged_fns.items():
                if not isinstance(fn, str):
                    continue
                own_leaf = own_fns.get(fn, {})
                merged_rv = merged_leaf.get("by_rv", {}) if isinstance(merged_leaf, dict) else {}
                own_rv = own_leaf.get("by_rv", {}) if isinstance(own_leaf, dict) else {}
                if not isinstance(merged_rv, dict) or not isinstance(own_rv, dict):
                    continue
                for rv, merged_item in merged_rv.items():
                    merged_count = (
                        merged_item.get("count") if isinstance(merged_item, dict) else None
                    )
                    own_item = own_rv.get(rv)
                    own_count = own_item.get("count") if isinstance(own_item, dict) else 0
                    if _is_nonneg_int(merged_count) and _is_nonneg_int(own_count):
                        assert isinstance(merged_count, int) and isinstance(own_count, int)
                        if merged_count > own_count:
                            diff[(module, bucket, fn, str(rv))] = merged_count - own_count
    return diff


def _block_entries_diff(merged_prog: Any, committed_prog: Any) -> dict[tuple[str, ...], int]:
    """Per-(module, bucket, fn) entries a replay would add (#88R39-A1).

    The entries half of the delta cover contract (the Rev-2 "cover =
    per-key returns + entries ledger"): same traversal as
    :func:`_block_returns_diff`, but each leaf contributes its
    ``calls`` volume (every entry, returned or still in flight)
    instead of its per-RV returns. Malformed leaves read empty.
    """
    diff: dict[tuple[str, ...], int] = {}
    if not isinstance(merged_prog, dict) or not isinstance(committed_prog, dict):
        return diff
    merged_modules = merged_prog.get("by_module", {})
    committed_modules = committed_prog.get("by_module", {})
    if not isinstance(merged_modules, dict) or not isinstance(committed_modules, dict):
        return diff
    for module, merged_module in merged_modules.items():
        if not isinstance(module, str) or not isinstance(merged_module, dict):
            continue
        own_module = committed_modules.get(module, {})
        if not isinstance(own_module, dict):
            continue
        merged_buckets = merged_module.get("buckets", {})
        own_buckets = own_module.get("buckets", {})
        if not isinstance(merged_buckets, dict) or not isinstance(own_buckets, dict):
            continue
        for bucket, merged_bucket in merged_buckets.items():
            if not isinstance(bucket, str) or not isinstance(merged_bucket, dict):
                continue
            own_bucket = own_buckets.get(bucket, {})
            if not isinstance(own_bucket, dict):
                continue
            merged_fns = merged_bucket.get("by_fn", {})
            own_fns = own_bucket.get("by_fn", {})
            if not isinstance(merged_fns, dict) or not isinstance(own_fns, dict):
                continue
            for fn, merged_leaf in merged_fns.items():
                if not isinstance(fn, str):
                    continue
                own_leaf = own_fns.get(fn, {})
                merged_calls = merged_leaf.get("calls") if isinstance(merged_leaf, dict) else None
                own_calls = own_leaf.get("calls", 0) if isinstance(own_leaf, dict) else 0
                if _is_nonneg_int(merged_calls) and _is_nonneg_int(own_calls):
                    assert isinstance(merged_calls, int) and isinstance(own_calls, int)
                    if merged_calls > own_calls:
                        diff[(module, bucket, fn)] = merged_calls - own_calls
    return diff


def _empty_aggregate_cover() -> dict[str, Any]:
    """A fresh empty aggregate cover: no publication proves any volume (#88R42-2)."""
    return {"returns": {}, "entries": {}, "scalar": 0, "remainder": 0}


def _publication_aggregate_volumes(record: dict[str, Any]) -> dict[str, Any] | None:
    """Normalized aggregate volumes of one effective publication (#88R42-2).

    Returns ``{"returns", "entries", "scalar", "remainder"}``: per-key
    returns and per-leaf entries through :func:`_ledger_block` (both
    counter shapes normalize, #88R41-6), the loss scalar, and the R41-3
    unkeyed remainder (``max(0, probes_lost - valid-unique)`` with the
    extractor's key validator, #88R42-6). None when the scalar is
    unusable (fail closed: unprovable cover holds). The caller owns
    selection and authorization -- this reads volumes only. Never
    raises.
    """
    returns = _block_returns_diff(_ledger_block(record), {"by_module": {}})
    entries = _block_entries_diff(_ledger_block(record), {"by_module": {}})
    scalar = record.get("probes_lost", 0)
    if not _is_nonneg_int(scalar):
        return None
    remainder = _unkeyed_remainder(record)
    if remainder is None:
        return None
    assert isinstance(scalar, int)
    return {"returns": returns, "entries": entries, "scalar": scalar, "remainder": remainder}


def _staged_winner_scope_covers(
    record: dict[str, Any],
    frame: Any,
    scope: tuple[str, int],
) -> bool:
    """Whether the staged winner's own scope authorizes cover for a retry (#88R43-F2).

    The winner's effective scope is its own ``(unit, attempt)``: both
    must be usable (a non-empty string unit, a non-negative int
    attempt -- bools rejected), and the unit must agree with the
    winner's publication frame (the staged-records unit key) where
    one is available (a string frame; the emitter stamps both from
    the same unit, so disagreement is tampering or corruption). That
    effective scope must equal the retry's ``(unit, attempt)``: a
    sibling unit's or attempt's evidence never spends this
    publication's cover, and sessionless retries -- which no session
    scope gates -- are protected by this gate alone. Fail closed:
    any unusable or disagreeing framing grants no cover. Never
    raises.
    """
    unit = record.get("unit")
    attempt = record.get("attempt")
    if not isinstance(unit, str) or not unit:
        return False
    if not _is_nonneg_int(attempt):
        return False
    assert isinstance(attempt, int)
    if isinstance(frame, str) and unit != frame:
        return False
    return (unit, attempt) == scope


def _effective_staged_aggregate_cover(
    staged_records: dict[str, Any],
    uuid: str,
    run_id: str,
    sessions: set[tuple[str, str]],
    void_runs: Container[tuple[str, str]] | None = None,
    scope: tuple[str, int] | None = None,
) -> dict[str, Any]:
    """First-winner staged aggregate for one ``(run, uuid)`` (#88R42-2).

    The counts twin of :func:`_effective_staged_receipt_cover`: the
    winner per ``(run, uuid)`` is the FIRST extractor-accepted partial
    in publication order (the shared R41-5 selection --
    :func:`_staged_records_in_publication_order` plus
    :func:`_extractor_accepted_partial_key` -- never a second
    implementation), and the cleanup AUTHORITY gate
    (:func:`_is_authoritative_staged_record`) applies to that SAME
    winner: a later strict-valid duplicate can never replace it (it
    unfolds at extraction, so its volumes prove nothing). A
    session-superseded or lenient-voided run contributes nothing (its
    counts died at extraction; the qualified session covers instead),
    and a missing winner contributes nothing. ``""`` is the implicit
    round, matched exactly like any run (a stamped retry never reads
    an unstamped winner and vice versa -- no cross-run union, no
    unscoped cover). Volumes normalize through :func:`_ledger_block`
    (#88R41-6) with the R41-3 remainder (#88R42-6 keys). When
    ``scope`` (the retry's ``(unit, attempt)``) is given, the
    winner's OWN effective scope must agree with it
    (:func:`_staged_winner_scope_covers`, #88R43-F2): selection
    stays first-accepted (scope-filtering before selection could
    promote a skipped duplicate), and a scope mismatch or unusable
    winner framing contributes nothing. ``None`` preserves the
    pinned selection-only behavior; every production caller passes
    the retry's scope. Never raises.
    """
    if not isinstance(uuid, str) or not isinstance(run_id, str):
        return _empty_aggregate_cover()
    key = (run_id, uuid)
    if key in sessions:
        return _empty_aggregate_cover()
    if void_runs is not None and key in void_runs:
        return _empty_aggregate_cover()
    for frame, record in _staged_records_in_publication_order(staged_records):
        accepted = _extractor_accepted_partial_key(record)
        if accepted is None or accepted != key:
            continue
        # The first accepted partial decides -- return either way, so a
        # later duplicate (strict-valid or not) never replaces it.
        if not _is_authoritative_staged_record(record):
            return _empty_aggregate_cover()
        if scope is not None and not _staged_winner_scope_covers(record, frame, scope):
            return _empty_aggregate_cover()
        volumes = _publication_aggregate_volumes(record)
        if volumes is None:
            return _empty_aggregate_cover()
        return volumes
    return _empty_aggregate_cover()


def _session_aggregate_cover(
    session_winners: Mapping[tuple[str, str], dict[str, Any]],
    uuid: str,
    run_id: str,
) -> dict[str, Any]:
    """Strict-winner session aggregate for one ``(run, uuid)`` (#88R42-2).

    The session arm of :func:`_effective_aggregate_cover`: the SAME
    first-accepted strict winner every other session-derived claim
    reads (the shared #88R40-3 selection plus the strict
    ``is_session_record`` authorization -- the authority gate for this
    namespace), normalized exactly like a staged winner. A missing
    winner contributes nothing. Never raises.
    """
    if not isinstance(uuid, str) or not isinstance(run_id, str):
        return _empty_aggregate_cover()
    winner = session_winners.get((run_id, uuid))
    if not isinstance(winner, dict):
        return _empty_aggregate_cover()
    volumes = _publication_aggregate_volumes(winner)
    if volumes is None:
        return _empty_aggregate_cover()
    return volumes


def _effective_aggregate_cover(
    staged_records: dict[str, Any],
    uuid: str,
    run_id: str,
    sessions: set[tuple[str, str]],
    session_winners: Mapping[tuple[str, str], dict[str, Any]],
    void_runs: Container[tuple[str, str]] | None = None,
    scope: tuple[str, int] | None = None,
) -> dict[str, Any]:
    """One effective publication's aggregate for a retry's own ``(run, uuid)`` (#88R42-2).

    The single publication a retry may spend as aggregate authority:
    the strict session when one supersedes for this ``(run, uuid)``
    (extraction folds the session and skips the staged partial, so the
    partial contributes NO cover), else the staged first-winner, else
    nothing (void runs and missing publications prove no volume).
    Session XOR staged -- never a union, never cross-run: a sibling
    run's volume never covers this run's gap. The session arm keeps
    its own scope gates (the committed agreement gate, the veto);
    the staged arm additionally requires the winner's own scope to
    agree with the retry's ``scope`` when given (#88R43-F2).
    Selection stays the shared R41-5 / R40-3 selectors. Never raises.
    """
    if isinstance(uuid, str) and isinstance(run_id, str) and (run_id, uuid) in sessions:
        return _session_aggregate_cover(session_winners, uuid, run_id)
    return _effective_staged_aggregate_cover(
        staged_records, uuid, run_id, sessions, void_runs, scope=scope
    )


#: One witnessed folded byte: ``(publication, run, parent, unit, attempt,
#: child, seq, digest)`` — the publication's canonical digest, its own
#: scope, the exact folded child receipt, and one folded byte digest
#: (orphan or replayed rewrite, #88R42-4).
_FoldWitness = tuple[str, str, str, str, int, str, int, str]


#: One witnessed folded byte, occurrence-bound: ``(publication,
#: occurrence, run, parent, unit, attempt, child, seq, digest)`` — the
#: unbound shape plus the establishing publication's immutable
#: occurrence identity (stamped at the staging write, #88R43-F5).
_BoundFoldWitness = tuple[str, str, str, str, str, int, str, int, str]


#: Either witness shape: fresh mints are unbound; staged, carried, and
#: loaded witnesses are bound (#88R43-F5).
_AnyFoldWitness = _FoldWitness | _BoundFoldWitness


def _is_publication_occurrence(value: Any) -> bool:
    """Whether ``value`` is a well-formed publication occurrence identity (#88R43-F5)."""
    return (
        isinstance(value, str)
        and len(value) == 32
        and all(char in "0123456789abcdef" for char in value)
    )


def _new_publication_occurrence() -> str:
    """Mint a publication occurrence identity (uuid4 hex; randomness only, no I/O)."""
    return uuid4().hex


class _ParsedFoldWitness(NamedTuple):
    """One fold-witness tuple split into its nine proof slots (#88R43-F5)."""

    publication: Any
    occurrence: str | None
    run: Any
    parent: Any
    unit: Any
    attempt: Any
    child: Any
    seq: Any
    digest: Any


def _parse_fold_witness_entry(entry: Any) -> _ParsedFoldWitness | None:
    """Split one fold-witness tuple into its nine proof slots, else None (#88R43-F5).

    Accepts the R42-4 unbound shape (8 slots, occurrence None) and the
    R43-F5 bound shape (9 slots, occurrence second); anything else reads
    None (fail closed: an unshaped entry binds no proof). The occurrence
    slot validates strictly (a bound entry naming a malformed identity
    proves nothing); every other slot passes through for the existing
    use-site checks (unchanged behavior). Never raises.
    """
    if not isinstance(entry, tuple):
        return None
    occurrence: str | None
    if len(entry) == 8:
        occurrence = None
        publication, run, parent, unit, attempt, child, seq, digest = (
            entry[0],
            entry[1],
            entry[2],
            entry[3],
            entry[4],
            entry[5],
            entry[6],
            entry[7],
        )
    elif len(entry) == 9:
        if not _is_publication_occurrence(entry[1]):
            return None
        occurrence = entry[1]
        publication, run, parent, unit, attempt, child, seq, digest = (
            entry[0],
            entry[2],
            entry[3],
            entry[4],
            entry[5],
            entry[6],
            entry[7],
            entry[8],
        )
    else:
        return None
    return _ParsedFoldWitness(
        publication, occurrence, run, parent, unit, attempt, child, seq, digest
    )


#: Heal-ledger pool identity: the effective publication's canonical
#: digest + the scope it proves for (#88R43-F7).
_HealPoolKey = tuple[str, str, str, str, int]


class _HealSpend(NamedTuple):
    """One recorded heal spend: healed parent, proved version, volumes (#88R43-F7)."""

    parent: tuple[str, int]
    child: tuple[str, int]
    returns: dict[tuple[str, ...], int]
    entries: dict[tuple[str, ...], int]


def _fresh_block_uncovered(blocks: Any, cover: Any, entries_cover: Any = None) -> bool:
    """Whether fresh blocks carry counts no durable cover accounts for (#88R39-8).

    Each block's full returns (via :func:`_block_returns_diff` against an
    empty baseline, exactly like the cover builders) compare per key
    against ``cover`` ``{(module, bucket, fn, rv): count}``: covered
    means every key's fresh count sits within the published volume, so
    covered-equal passes and any excess (or any novel key) holds.
    The entries half (#88R39-A1) compares the same way: each block's
    full per-leaf ``calls`` (via :func:`_block_entries_diff`) against
    ``entries_cover`` ``{(module, bucket, fn): calls}``, so an
    entries-only reunion (returned counts identical, calls grown)
    holds instead of consuming evidence no ledger accounts for.
    Malformed blocks read empty; a malformed cover reads as empty
    cover (fail closed: unprovable cover holds); malformed cover
    values read as zero. ``entries_cover=None`` preserves the legacy
    returns-only verdict (unit-pinned); every barrier call site
    passes both halves. Never raises.
    """
    if not isinstance(blocks, (list, tuple)):
        return False
    if not isinstance(cover, dict):
        cover = {}
    for block in blocks:
        for key, count in _block_returns_diff(block, {"by_module": {}}).items():
            have = cover.get(key, 0)
            if not _is_nonneg_int(have):
                have = 0
            if count > have:
                return True
    if entries_cover is None:
        return False
    if not isinstance(entries_cover, dict):
        entries_cover = {}
    for block in blocks:
        for key, count in _block_entries_diff(block, {"by_module": {}}).items():
            have = entries_cover.get(key, 0)
            if not _is_nonneg_int(have):
                have = 0
            if count > have:
                return True
    return False


def _malformed_loss_absorbed(
    *,
    malformed_count: Any,
    raw_scalar: Any,
    valid_unique_count: int,
    effective_remainder: Any,
) -> bool:
    """Whether malformed raw keys absorb into proved unattributed volume (#88R43-F8).

    DUAL condition, BOTH required before a malformed-carrying source
    may delete: (a) LOCAL FIT -- the malformed count sits inside the
    source's own unkeyed remainder (``max(0, raw_scalar -
    valid_unique)``; each malformed consumes one unit of unattributed
    volume); (b) DURABLE ACCOUNTING -- that remainder survives in the
    effective publication (``effective_remainder``, the emitted +
    staged remainder per the R43-F3a writer formula) or is
    independently proved there. A zero count absorbs vacuously (no
    claim, no proof needed); an unquantifiable count (missing,
    mistyped, boolean, or negative), an unusable raw scalar, or an
    unproved effective remainder absorbs nothing -- the source
    retains for adjudication. Both binders consult this SAME helper,
    so replay and committed can never disagree; the committed path
    additionally holds every positive remainder (it supplies no
    durable remainder proof). Never raises.
    """
    if not _is_nonneg_int(malformed_count):
        return False
    assert isinstance(malformed_count, int)
    if malformed_count == 0:
        return True
    if not _is_nonneg_int(raw_scalar):
        return False
    assert isinstance(raw_scalar, int)
    local_remainder = max(0, raw_scalar - valid_unique_count)
    if malformed_count > local_remainder:
        return False
    if not _is_nonneg_int(effective_remainder):
        return False
    assert isinstance(effective_remainder, int)
    return local_remainder <= effective_remainder


def _warn_live_claimant_refused(
    path: str, keys: set[tuple[str, int]], labeled: Mapping[tuple[str, int], str]
) -> None:
    """Warn loudly for a refused live-claimant release (#88R42-5).

    Names the keys, each cancelling recovery, the missing proof (the
    byte-bound sidecar is not retained this pass and no verified
    recovery covers the keys), and the operator exit: correct the
    authoritative report and the active recoveries from the preserved
    evidence, then rerun. Silent when clean. Never raises.
    """
    if not keys:
        return
    warnings.warn(
        f"rewrite tmp {Path(path).name} holds {len(keys)} loss key(s) cancelled by "
        f"{_honored_conflict_text(keys, labeled)}: live-claimant release refused "
        f"(sidecar {Path(_tmp_base_str(path)).name} not retained this pass and no "
        "verified recovery); to resolve, correct the authoritative report and the "
        "active recoveries from the preserved evidence, then rerun",
        UserWarning,
        stacklevel=3,
    )


def _bind_accounted_tmp_digests(
    reports: list[dict[str, Any]],
    emitted: list[dict[str, Any]],
    delta_emitted: Iterable[tuple[str, int]],
    staged: dict[str, set[tuple[str, int]]],
    staged_cover: dict[str, Any],
    staged_targets: dict[str, str],
    emission_form: str,
    digests: dict[str, str] | None,
    bound_out: set[str] | None = None,
    published: Mapping[str, str] | None = None,
    void: bool = False,
    delta_recovered: Iterable[tuple[str, int]] = (),
    honored: _HonoredRecoveries | None = None,
    proved_heals: Collection[tuple[str, int]] | None = None,
    sidecar_survives: bool = False,
) -> None:
    """Promote replayed-tmp digests with final-accounting authority (#88R34-1).

    Replay reports but never binds: a digest becomes cleanup authority
    only when durable evidence accounts for the tmp's whole content, or
    the tmp is proved debris. Dropped returns veto regardless of
    aggregate cover (a replay refusal is window- and population-aware
    in a way counts are not, #88R36-2). Full emission binds on durable
    aggregate cover; delta emission binds only tmp-authorized digests
    (bound by a publishing pass and staged byte-identical) or
    duplicates of a proved-published checkpoint whose staged records
    cover every field (``published`` maps checkpoint paths to the
    exact baseline bytes a staged full emission folded; a staged
    pathname alone proves identity, never publication, #88R38-3).
    A duplicate additionally requires all-eligible replay (no
    return-bearing leaf refused, #88R39-2): a retry must not silently
    discard evidence diverging from a published checkpoint. Vacuous
    when the tmp bears no returns (loss-only convergence); the full
    branch ignores eligibility (first sight trusts admission
    semantics: an uncommitted entry must not be reported).
    Full loss and scalar sit inside durable loss; full coverage sits
    inside durable receipts only (loss keys never cover a suppression
    claim, #88R35-2). ``delta_emitted`` is the EFFECTIVE emitted
    ORPHAN set (orphan keys the delta record actually added,
    #88R40-4): proposed-but-unwritten keys never bind, so a delta
    that suppresses or withholds its keys retains their sources for
    a publishing pass. ``delta_recovered`` is the EFFECTIVE emitted
    RECOVERY set, kept SEPARATE (#88R41-5): a recovery records a
    heal, not loss cover -- orphan keys cover losses, recovered
    keys don't. A key in both sets nets to healed (the extractor
    discards recoveries after all folds, order-independently), so
    the overlap covers nothing either: same-pass heals subtract
    from same-pass loss (full-emitted and delta alike), and a tmp
    whose loss is named only by a recovery holds. Loss cover is
    honored cover (#88R42-5): ``honored`` carries the producer's
    own-run extractor-honored recoveries (prior report plus staging,
    per-run exactly like the extractor's cancellation), and every
    honored key subtracts from durable loss -- a re-emitted orphan
    a standing recovery cancels covers nothing, however loudly the
    audit record names it. A key honored in another run only keeps
    its cover (recoveries cancel per-run).
    The tightened live-claimant rule (delta form only, replacing
    #88R41-FIX F5-1 (b)) releases uncovered loss in exactly two
    cases: the keys prove genuinely healed this pass (``proved_heals``
    -- the route's R42-4/R42-7 verdict material, so the tmp is
    redundant however the sidecar fares), or every uncovered key is
    staged-healed in the same run AND still claimed by the live
    sidecar (the report's ``committed_loss``) AND that same
    byte-bound sidecar is guaranteed to survive cleanup
    (``sidecar_survives`` -- verified retention this pass, never
    assumed). Keys the live sidecar does not claim hold as
    sole-borne; keys whose sidecar consumes without their loss
    publishing hold too, loudly naming the key, the cancelling
    recovery, and the operator exit (correct the authoritative
    report and the active recoveries from the preserved evidence).
    Ambiguous legacy heals (no verified recovery witness) hold
    without converging -- an accepted liveness wart, documented on
    the hold warning.
    Staged orphan keys durably cover loss (accepted staged records
    union-always at extraction, #88R39-5 precedent): a tmp covered
    only by them binds instead of holding forever. Failed replay
    gates never bind. Malformed raw keys absorb only into a proved
    remainder (#88R43-F8): the count must fit the source's own
    unkeyed remainder AND that remainder must survive in the
    effective publication (emitted + staged); otherwise the source
    retains for adjudication. Binding assigns (replay wins,
    #88R15-3) and records the path in ``bound_out`` when given (the
    barrier's staging predicate stages bound tmps only, #88R38-2).
    None discards. When ``void`` runs, candidates never bind: the emission
    is a fresh partial extraction will skip under a strict-failing
    winner, so it mints no cleanup proof (#88R41-2); proved debris
    still binds (debris is not evidence). Never raises.
    """
    if digests is None:
        return
    emitted_returns: dict[tuple[str, ...], int] = {}
    emitted_loss: set[tuple[str, int]] = set()
    emitted_healed: set[tuple[str, int]] = set()
    emitted_scalar = 0
    emitted_receipts: set[tuple[str, int]] = set()
    for record in emitted:
        if not isinstance(record, dict):
            continue
        for key, count in _block_returns_diff(record, {"by_module": {}}).items():
            emitted_returns[key] = emitted_returns.get(key, 0) + count
        emitted_loss |= _loss_keyset(record)
        emitted_healed |= _recovery_keyset(record, owner=record.get("worker_uuid"))
        scalar = record.get("probes_lost")
        if _is_nonneg_int(scalar):
            assert isinstance(scalar, int)
            emitted_scalar = max(emitted_scalar, scalar)
        emitted_receipts |= _receipt_keys(record.get("receipts"))
    delta_loss: set[tuple[str, int]] = set()
    for delta_key in delta_emitted:
        if (
            isinstance(delta_key, tuple)
            and len(delta_key) == 2
            and isinstance(delta_key[0], str)
            and type(delta_key[1]) is int
        ):
            delta_loss.add((delta_key[0], delta_key[1]))
    delta_healed: set[tuple[str, int]] = set()
    for healed_key in delta_recovered:
        if (
            isinstance(healed_key, tuple)
            and len(healed_key) == 2
            and isinstance(healed_key[0], str)
            and type(healed_key[1]) is int
        ):
            delta_healed.add((healed_key[0], healed_key[1]))
    if not isinstance(staged, dict):
        staged = {}
    staged_lost = staged.get("lost", set())
    if not isinstance(staged_lost, set):
        staged_lost = set()
    staged_orphan = staged.get("orphan", set())
    if not isinstance(staged_orphan, set):
        staged_orphan = set()
    staged_healed = staged.get("recovered", set())
    if not isinstance(staged_healed, set):
        staged_healed = set()
    if isinstance(honored, _HonoredRecoveries):
        honored_labeled: Mapping[tuple[str, int], str] = honored.labeled
        own_staged_healed = set(honored.staged)
    else:
        # No run-stamped map (unit-level callers only -- every
        # production route threads the shared helper): the run-blind
        # staged set subtracts conservatively instead of vanishing.
        honored_labeled = {key: "staged recovery (run unstamped)" for key in staged_healed}
        own_staged_healed = set(staged_healed)
    honored_keys = set(honored_labeled)
    proved_healed: set[tuple[str, int]] = set()
    if isinstance(proved_heals, Collection):
        for candidate in proved_heals:
            if (
                isinstance(candidate, tuple)
                and len(candidate) == 2
                and isinstance(candidate[0], str)
                and type(candidate[1]) is int
            ):
                proved_healed.add((candidate[0], candidate[1]))
    durable_loss = (
        (emitted_loss - emitted_healed) | (delta_loss - delta_healed) | staged_lost | staged_orphan
    ) - honored_keys
    # Receipts and loss keys are separate namespaces (#88R35-2): only
    # an emitted or staged receipt proves a suppression claim. Deltas
    # carry keys, never receipts.
    staged_receipts = staged_cover.get("receipts", set())
    if not isinstance(staged_receipts, set):
        staged_receipts = set()
    durable_coverage = emitted_receipts | staged_receipts
    # Effective durable cover (#88R35-1): staged-prior records prove
    # publication exactly like this pass's emission (per-key max, never
    # summed: a retry's records overlap the staged ones). The committed
    # file alone never suffices (working copy, not durable publication).
    cover_returns = staged_cover.get("returns", {})
    if not isinstance(cover_returns, dict):
        cover_returns = {}
    durable_returns = dict(emitted_returns)
    for key, count in cover_returns.items():
        if _is_nonneg_int(count):
            durable_returns[key] = max(durable_returns.get(key, 0), count)
    cover_scalar = staged_cover.get("scalar", 0)
    durable_scalar = (
        max(emitted_scalar, cover_scalar) if _is_nonneg_int(cover_scalar) else emitted_scalar
    )
    # Effective unkeyed remainder (#88R43-F8): the emitted records'
    # writer-formula remainders plus the staged winner's remainder
    # (already void-aware); the malformed dual condition's durable
    # leg. None when no usable remainder proves anything.
    emitted_remainders = [
        remainder
        for record in emitted
        if isinstance(record, dict)
        for remainder in [_unkeyed_remainder(record)]
        if remainder is not None
    ]
    staged_remainder = staged_cover.get("remainder", 0)
    proven = [*emitted_remainders]
    if _is_nonneg_int(staged_remainder):
        assert isinstance(staged_remainder, int)
        proven.append(staged_remainder)
    durable_remainder = max(proven) if proven else None
    for report in reports:
        if not isinstance(report, dict):
            continue
        path = report.get("path")
        digest = report.get("digest")
        if not isinstance(path, str) or not isinstance(digest, str):
            continue
        verdict = report.get("verdict")
        if verdict == "debris":
            digests[str(path)] = digest
            if bound_out is not None:
                bound_out.add(str(path))
            continue
        if verdict != "candidate":
            continue
        if void:
            # A skipped fresh partial mints no cleanup proof
            # (#88R41-2): the candidate's source holds for a
            # covering pass instead of binding through it.
            continue
        if report.get("discarded"):
            # The journal adjudication subsumed the snapshot: its
            # content never published, so nothing binds it.
            continue
        if report.get("loss_hold"):
            # Unproved multi-side loss overlap (#88R44-G4): the replay
            # published the fail-closed union but the competing sources
            # stay for adjudication (the replay warned, naming the
            # ambiguity and the exit).
            continue
        dropped = report.get("dropped")
        if not isinstance(dropped, dict) or dropped:
            continue
        full_returns = report.get("full_returns")
        if not isinstance(full_returns, dict):
            continue
        if emission_form == "delta":
            if staged_targets.get(path) != digest:
                # No prior pass authorized this exact tmp: only a
                # duplicate of a proved-published checkpoint whose
                # staged records cover every field converges here.
                # The base must match a publication proof
                # byte-identically: a staged pathname proves
                # identity, never publication, and a staged
                # aggregate can coincide with unpublished returns
                # (#88R37-3/#88R38-3).
                if not _tmp_delta_eligible(report):
                    # A refused return-bearing leaf diverges from the
                    # published checkpoint in a way counts cannot see
                    # (population, RV-subset, novel-module); the retry
                    # holds it instead of consuming it (#88R39-2).
                    continue
                vector = report.get("vector")
                staged_returns = staged_cover.get("returns", {})
                base = _tmp_base_str(path)
                proved = published.get(base) if published is not None else None
                if (
                    not isinstance(vector, dict)
                    or vector
                    or proved is None
                    or digests.get(base) != proved
                    or not isinstance(staged_returns, dict)
                    or any(
                        staged_returns.get(key, 0) < count for key, count in full_returns.items()
                    )
                ):
                    continue
        elif any(durable_returns.get(key, 0) < count for key, count in full_returns.items()):
            continue
        full_loss = report.get("full_loss")
        if not isinstance(full_loss, set):
            continue
        raw_uncovered = full_loss - (durable_loss | honored_keys)
        uncovered = full_loss - durable_loss
        refused = False
        if uncovered and emission_form == "delta":
            # Tightened live-claimant rule (#88R42-5, replacing
            # #88R41-FIX F5-1 (b)): a retry releases uncovered loss
            # only when the keys prove genuinely healed this pass
            # (the route's R42-4/R42-7 verdict material -- the tmp
            # is redundant however the sidecar fares, staged or
            # fresh, live-claimed or not), else when every
            # uncovered key is BOTH staged-healed in the same run
            # (a fresh heal is not yet durable, so first-sight
            # full never consults this arm) AND still claimed by
            # the live sidecar (the committed pre-replay body)
            # AND that same byte-bound sidecar is guaranteed to
            # survive cleanup (verified retention this pass --
            # its consumption without K publishing honored
            # releases nothing). Anything else holds loudly: a
            # sole-borne key, or a live-claimed key whose sidecar
            # consumes, keeps its source for a covering pass.
            if uncovered <= proved_healed:
                uncovered = set()
            else:
                live_claimed = report.get("committed_loss")
                if isinstance(live_claimed, set) and uncovered <= (
                    own_staged_healed & live_claimed
                ):
                    if sidecar_survives:
                        uncovered = set()
                    else:
                        _warn_live_claimant_refused(str(path), uncovered, honored_labeled)
                        refused = True
        if uncovered:
            if not refused:
                growth = uncovered - raw_uncovered
                if growth:
                    _warn_honored_cover_conflict(str(path), growth, honored_labeled)
            continue
        full_scalar = report.get("full_scalar")
        if full_scalar is not None and durable_scalar < full_scalar:
            continue
        malformed_loss = report.get("malformed_loss", 0)
        if not _malformed_loss_absorbed(
            malformed_count=malformed_loss,
            raw_scalar=full_scalar,
            valid_unique_count=len(full_loss),
            effective_remainder=durable_remainder,
        ):
            # Malformed raw keys absorb only into a proved remainder
            # (#88R43-F8): the count must fit the source's own unkeyed
            # remainder AND that remainder must survive in the
            # effective publication (emitted + staged, per the R43-F3a
            # writer formula). Otherwise the source retains for
            # adjudication (replay already warned, naming the entries).
            continue
        full_coverage = report.get("full_coverage")
        if not isinstance(full_coverage, set) or not full_coverage <= durable_coverage:
            continue
        digests[str(path)] = digest
        if bound_out is not None:
            bound_out.add(str(path))


def _read_spawn_file_records(
    root: Path, uuid: str
) -> list[tuple[Path, dict[str, Any] | None, str | None]]:
    """Read + validate one producer's child-side spawn files (#88R23-1).

    Returns ``[(path, entry-or-None, digest-or-None)]``: ``None`` entry
    marks a torn/unreadable/malformed file (fail closed: outstanding);
    the digest binds validated bytes for cleanup authorization.
    Readable files route by content: another ``parent_uuid`` skips
    silently (its own producer's pass owns it), so renaming a record
    cannot misroute it. Content-mute files (torn, unreadable, or a
    missing/mistyped ``parent_uuid``) cannot prove foreign, so they
    scope by filename hint instead (#88R24-2): only the pass whose
    uuid matches the filename prefix defers on them (a shared prefix
    defers every colliding producer, conservatively); unparsable
    names attribute to nobody (honest writers mint fixed-shape
    names).

    Raises:
        _DeferProducerError: When the spawn dir itself cannot be
            listed (callers reunite-or-retain instead of consuming
            through hidden launches).
    """
    candidates = _list_evidence_files(root, SPAWN_FILE_PREFIX, PROBE_FILE_SUFFIX)
    if candidates is None:
        # An unlistable spawn dir defers the producer (#88R24-1/2):
        # proceeding blind would publish through a hidden launch.
        raise _DeferProducerError(uuid, None, source=root.name, reason="enum-spawn")

    def _hinted_owner(path: Path) -> bool:
        parsed = _parse_spawn_filename(path.name)
        return parsed is not None and uuid.startswith(parsed[0])

    records: list[tuple[Path, dict[str, Any] | None, str | None]] = []
    for path in candidates:
        status, payload, digest = _read_json_evidence_digested(path)
        if status == "gone":
            continue
        if status != "ok" or not isinstance(payload, dict):
            if _hinted_owner(path):
                records.append((path, None, None))
            continue
        if payload.get("parent_uuid") != uuid:
            if is_worker_uuid(payload.get("parent_uuid")):
                continue
            if _hinted_owner(path):
                records.append((path, None, None))
            continue
        if not _spawn_entry_valid(payload):
            records.append((path, None, None))
            continue
        records.append((path, payload, digest))
    return records


def _raise_for_dual_form_sidecar(
    sidecar_path: Path, sidecar: Any | None, uuid: str, unit: str | None
) -> None:
    """Refuse a producer sidecar carrying a counters arm (#88R39-6c).

    Honest producer writers emit in_progress and never counters (see
    the sidecar flush in call_counters), and tmp replay cannot inject
    one (gated rewrites are counters-free, #88R39-6b), so any counters
    arm here is dishonest evidence -- and the gap folds the
    in_progress arm only, so proceeding would publish one arm while
    the other's returns vanish, then consume the sidecar over the
    loss. Raises unit-carrying ``_DeferProducerError`` (retain + loud
    warn + the barrier holds for a coherent retry), mirroring the
    body-mismatch refusal. Missing, torn, and single-form sidecars
    pass through. Never returns normally when refused.
    """
    if not isinstance(sidecar, dict):
        return
    if sidecar.get("counters") is None:
        return
    raise _DeferProducerError(
        uuid,
        None,
        source=sidecar_path.name,
        reason="dual-form",
        unit=unit,
    )


def _targets_to_wire(
    targets: Collection[tuple[str, str]],
    target_runs: Mapping[str, str] | None,
) -> list[dict[str, str]]:
    """Render staged cleanup targets, persisting adjudicated runs (#88R44-F4).

    Each target rides as ``{"path", "sha256"}`` plus its adjudicated
    ``"run"`` when one is known (a truthy string): digest + run then
    read from one snapshot on retry, so an unstamped adoptee revokes
    under its routing run instead of its bytes' ``""``. Unattributed
    targets omit the key (legacy shape, byte-stable); a mistyped or
    empty run omits it too (fail closed to the carrier bytes on
    retry). Never raises.
    """
    runs = target_runs if isinstance(target_runs, Mapping) else {}
    wire: list[dict[str, str]] = []
    for target_path, digest in sorted(set(targets)):
        entry = {"path": target_path, "sha256": digest}
        run = runs.get(target_path)
        if isinstance(run, str) and run:
            entry["run"] = run
        wire.append(entry)
    return wire


def _write_barrier_staging(
    root: Path,
    cache_records: dict[str, list[dict[str, Any]]],
    consumed: int,
    collected: Collection[str],
    targets: Collection[tuple[str, str]],
    skip_held: Collection[str] = (),
    disposition: Mapping[str, str] | None = None,
    held_tmps: Collection[str] = (),
    published: Collection[tuple[str, str, str]] = (),
    witnesses: Collection[_AnyFoldWitness] = (),
    recordless: Mapping[str, Mapping[str, Any]] | None = None,
    heal_ledger: Mapping[_HealPoolKey, list[_HealSpend]] | None = None,
    cleanup_honored: Mapping[str, Collection[tuple[str, int]]] | None = None,
    heal_ledger_poisoned_raw: Any = None,
    target_runs: Mapping[str, str] | None = None,
    written_gen_out: list[tuple[int, int, int, int]] | None = None,
) -> bool:
    """Persist the collected barrier plan atomically (never raises).

    ``collected`` carries the worker uuids whose evidence this barrier
    took into consumption: a retry finishes their cleanup without
    adjudicating (and re-emitting) the evidence again (#88R9-4).
    ``targets`` carries the exact adjudicated probe cleanup targets as
    ``(path, sha256)`` pairs: a retry adopts only listed, byte-identical
    slots, never newly discovered ones (#88R11-6). ``target_runs``
    carries each target's adjudicated run when known (#88R44-F4): the
    run persists on the target's own record, so digest + run + earn
    cover read from one snapshot on retry. Unattributed targets omit
    the key (legacy shape, byte-stable). ``written_gen_out`` collects
    the landed generation (dev, ino, mtime_ns, size) when our inode
    verifiably won the name (#88R44-C); a raced or faulted stat
    appends nothing and the generation gate holds. ``held_tmps``
    carries rewrite-tmp paths preserved unadjudicated: a retry retains
    and holds them instead of pruning under a usable baseline
    (#88R33-1). ``skip_held``
    carries the uuids whose parents a skip retained for a live writer:
    a retry reunites them (never skip-adopts) so the association
    survives until the writer exits (#88R14-1). ``disposition`` maps
    each collected uuid to its routing (``"committed"`` or ``"gap"``):
    a retry honors the committed-vs-gap decision instead of
    re-deriving it from a possibly absent prior (#88R28-1/#88R28-2).
    ``published`` carries ``(uuid, path, sha256)`` checkpoint proofs:
    sidecar snapshots a staged full emission folded, which a delta
    duplicate matches byte-identically before binding through cover
    (#88R38-3). ``witnesses`` carries flat fold-witness tuples (see
    :func:`_fold_witness_entries`): one entry per folded byte, grouped
    by publication + receipt on the wire. Each entry rides the SAME
    atomic write as the publication that establishes it, so a witness
    never outlives its publication (#88R42-4). Fresh entries arrive
    unbound and the write binds each to its publication occurrence:
    the write stamps every staged partial with its immutable
    ``publication_occurrence`` identity (stable across passes,
    preserved on carries) and resolves each unbound entry to the
    unique staged publication with its digest + scope. An unbound
    entry with zero or several matching publications drops loudly
    (fail closed — an ambiguous association proves nothing), as
    does a malformed entry; carried (already bound) entries ride
    through untouched. Stamping is conditional: identities exist
    to bind proofs, so a witness-free write stages its records
    exactly as shaped; stamping mutates the live plan records, so
    the file mirrors the plan exactly (#88R43-F5).
    ``recordless`` carries
    the recordless-cleanup publication identities keyed by uuid (see
    :func:`_recordless_entry_for_session`): each entry rides the SAME
    atomic write as the cleanup targets it authorizes, so the
    identity never outlives its cleanup (#88R42-1).
    ``heal_ledger`` carries the pass's heal spends by pool (see
    :func:`_heal_ledger_to_wire`): the carried ledger plus this
    pass's newly published spends ride the SAME atomic write as the
    records that establish them, so a spend never outlives its
    staging (#88R43-F7). ``heal_ledger_poisoned_raw`` carries the
    original corrupt field value when the pass loaded poisoned: it
    rewrites verbatim instead of the computed spends, so an
    uncorrected retry holds again instead of self-clearing
    (#88R44-F8). ``cleanup_honored`` carries the earn-time
    honored cover per cleanup target (see
    :func:`_cleanup_honored_for_targets`): each entry rides the
    SAME atomic write as the digest it qualifies, so a digest
    never outlives its earn cover (#88R43-F6b). Always staged
    (empty when nothing was ever honored): an absent field reads
    legacy, never known-empty.
    """
    # Occurrence stamping (#88R43-F5): every staged partial carries
    # the immutable identity of its publication occurrence. Stamping
    # is conditional (identities exist to bind proofs, so a
    # witness-free write stages its records exactly as shaped) and
    # live (the file mirrors the plan exactly). Present valid
    # identities persist untouched (carries stay stable across
    # passes); absent identities stamp fresh; present-but-invalid
    # identities restamp (their witnesses never matched, so the
    # restamp loses no proof — it only heals the shape).
    restamped = 0
    publications: list[tuple[str, str, str, str, int, str]] = []
    if witnesses and isinstance(cache_records, dict):
        for per_unit in cache_records.values():
            if not isinstance(per_unit, list):
                continue
            for record in per_unit:
                if not isinstance(record, dict):
                    continue
                if record.get(REPORT_TYPE_KEY) != PARTIAL_REPORT_TYPE:
                    continue
                if not _is_publication_occurrence(record.get("publication_occurrence")):
                    if "publication_occurrence" in record:
                        restamped += 1
                    record["publication_occurrence"] = _new_publication_occurrence()
                occurrence = record["publication_occurrence"]
                assert isinstance(occurrence, str)
                digest = _publication_digest(record)
                run = record.get("run_id", "")
                parent = record.get("worker_uuid")
                unit = record.get("unit", "")
                attempt = record.get("attempt")
                # The candidate gate mirrors _fold_witness_entries'
                # record gate exactly (only a publication that could
                # have minted the entry may adopt it).
                if (
                    digest is None
                    or not isinstance(run, str)
                    or not is_worker_uuid(parent)
                    or not isinstance(unit, str)
                    or type(attempt) is not int
                ):
                    continue
                assert isinstance(parent, str)
                assert isinstance(attempt, int)
                publications.append((digest, run, parent, unit, attempt, occurrence))
    if restamped:
        warnings.warn(
            f"counter barrier staging in {root} restamped {restamped} staged "
            "publication(s) with invalid occurrence identities; "
            "their carried witnesses prove nothing",
            UserWarning,
            stacklevel=2,
        )
    # Witness binding (#88R43-F5): carried (bound) entries ride
    # through; each fresh (unbound) entry resolves to the UNIQUE
    # staged publication with its digest + scope. Zero or several
    # matches drop the entry loudly (fail closed — an ambiguous
    # association proves nothing); malformed entries drop the same
    # way (the writer never raises on proof material).
    bound: list[_BoundFoldWitness] = []
    dropped_unresolved = 0
    dropped_malformed = 0
    for item in witnesses:
        parsed = _parse_fold_witness_entry(item)
        if parsed is None:
            dropped_malformed += 1
            continue
        if parsed.occurrence is not None:
            bound.append(
                (
                    parsed.publication,
                    parsed.occurrence,
                    parsed.run,
                    parsed.parent,
                    parsed.unit,
                    parsed.attempt,
                    parsed.child,
                    parsed.seq,
                    parsed.digest,
                )
            )
            continue
        if type(parsed.attempt) is not int:
            dropped_unresolved += 1
            continue
        matches = [
            occurrence
            for digest, run, parent, unit, attempt, occurrence in publications
            if digest == parsed.publication
            and run == parsed.run
            and parent == parsed.parent
            and unit == parsed.unit
            and attempt == parsed.attempt
        ]
        if len(matches) != 1:
            dropped_unresolved += 1
            continue
        bound.append(
            (
                parsed.publication,
                matches[0],
                parsed.run,
                parsed.parent,
                parsed.unit,
                parsed.attempt,
                parsed.child,
                parsed.seq,
                parsed.digest,
            )
        )
    if dropped_unresolved or dropped_malformed:
        warnings.warn(
            f"counter barrier staging in {root} dropped "
            f"{dropped_unresolved + dropped_malformed} fold witness(es) "
            f"({dropped_unresolved} without a unique staged publication, "
            f"{dropped_malformed} malformed); affected redeliveries hold "
            "without proof",
            UserWarning,
            stacklevel=2,
        )
    grouped: dict[tuple[str, str, str, str, str, int, str, int], set[str]] = {}
    for item in bound:
        key = (item[0], item[1], item[2], item[3], item[4], item[5], item[6], item[7])
        grouped.setdefault(key, set()).add(item[8])
    witness_wire = [
        {
            "publication": publication,
            "occurrence": occurrence,
            "run": run,
            "parent": parent,
            "unit": unit,
            "attempt": attempt,
            "child": child,
            "seq": seq,
            "digests": sorted(digests),
        }
        for coords, digests in sorted(grouped.items())
        for (publication, occurrence, run, parent, unit, attempt, child, seq) in (coords,)
    ]
    honored_wire: dict[str, list[dict[str, Any]]] = {}
    for honored_path, honored_keys in sorted((cleanup_honored or {}).items()):
        if not isinstance(honored_path, str):
            continue
        try:
            pairs = {
                (parent, seq)
                for parent, seq in honored_keys
                if isinstance(parent, str) and type(seq) is int
            }
        except (TypeError, ValueError):
            continue
        honored_wire[honored_path] = _keys_to_wire(pairs)
    path = root / BARRIER_STAGING_FILENAME
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    try:
        tmp.write_text(
            json.dumps(
                {
                    "cache_records": cache_records,
                    "consumed": consumed,
                    "collected_uuids": sorted(set(collected)),
                    "cleanup_targets": _targets_to_wire(targets, target_runs),
                    "skip_held_uuids": sorted(set(skip_held)),
                    "disposition": {
                        uuid: value for uuid, value in sorted((disposition or {}).items())
                    },
                    "held_tmps": sorted(set(held_tmps)),
                    "published_checkpoints": [
                        {"uuid": proof_uuid, "path": proof_path, "sha256": proof_digest}
                        for proof_uuid, proof_path, proof_digest in sorted(set(published))
                    ],
                    "fold_witnesses": witness_wire,
                    "recordless_cleanup": {
                        uuid: dict(entry) for uuid, entry in sorted((recordless or {}).items())
                    },
                    "heal_ledger": _heal_ledger_wire_value(heal_ledger_poisoned_raw, heal_ledger),
                    "cleanup_honored": honored_wire,
                }
            ),
            encoding="utf-8",
        )
        tmp_st = tmp.stat()
        tmp_id = (tmp_st.st_dev, tmp_st.st_ino)
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    if written_gen_out is not None:
        # Report the landed generation only when our inode won the
        # name (#88R44-C): another pass's replace between ours and
        # this stat leaves the out-param empty, and the generation
        # gate holds conservatively before any destructive use.
        try:
            landed = path.stat()
        except OSError:
            pass
        else:
            if (landed.st_dev, landed.st_ino) == tmp_id:
                written_gen_out.append(
                    (landed.st_dev, landed.st_ino, landed.st_mtime_ns, landed.st_size)
                )
    for leftover in root.glob(f"{BARRIER_STAGING_FILENAME}.tmp-*"):
        try:
            leftover.unlink()
        except OSError:
            pass
    return True


#: Single-read snapshot slot for barrier staging (#88R43-F5, multi-view
#: #88R44-F4): the raw bytes of the last successful staging content
#: read, keyed by path plus the stat identity (mtime_ns + size)
#: observed at stash time. :func:`_load_barrier_staging` stashes;
#: every same-file alongside loader (witnesses, recordless, honored,
#: ledger, target runs) peeks when the path still stats identical, so
#: records + all views derive from ONE atomic read in the seal-held
#: barrier -- a fault between two reads can never split authority
#: from claims. A path mismatch, a stat mismatch (rewritten,
#: unlinked, or faulted file), or a direct loader call without a
#: preceding staging load misses, and the loader reads the file
#: itself exactly as before -- the slot only ever serves bytes the
#: staging loader just read, never older ones. Never holds non-"ok"
#: reads. A mid-pass rewrite still pairs versions (peek misses and
#: the loader reads fresh): the seal plus single-threaded barrier
#: admit no in-model writer, so only an operator-hostile rewrite
#: reaches that residual.
_STAGING_SNAPSHOT_SLOT: dict[str, Any] = {}


def _stash_staging_snapshot(path: Path, raw: Any) -> None:
    """Stash one successful staging content read for the witness loader (#88R43-F5).

    Single slot (latest read wins): the barrier loads staging for one
    root at a time, so one slot covers the production pairing. An
    unstattable file stashes nothing (the witness loader reads fresh
    instead). Never raises.
    """
    try:
        stat = path.stat()
    except OSError:
        return
    _STAGING_SNAPSHOT_SLOT.clear()
    _STAGING_SNAPSHOT_SLOT.update(
        {
            "path": str(path),
            "mtime_ns": stat.st_mtime_ns,
            "size": stat.st_size,
            "raw": raw,
        }
    )


def _peek_staging_snapshot(path: Path) -> tuple[bool, Any]:
    """Serve the stashed staging snapshot for ``path``, else a miss (#88R44-F4).

    Returns ``(True, raw)`` only when the slot names this exact path
    AND the file still stats identical (same mtime_ns + size): any
    rewrite, unlink, or fault between the two loads misses, and the
    alongside loader reads the file itself. Multi-use (a hit never
    pops, so every same-file view serves one stashed read) and
    self-clearing on mismatch, so a rewritten file never serves
    stale bytes to a later view. Never raises.
    """
    if _STAGING_SNAPSHOT_SLOT.get("path") != str(path):
        return (False, None)
    try:
        stat = path.stat()
    except OSError:
        _STAGING_SNAPSHOT_SLOT.clear()
        return (False, None)
    if (
        _STAGING_SNAPSHOT_SLOT.get("mtime_ns") != stat.st_mtime_ns
        or _STAGING_SNAPSHOT_SLOT.get("size") != stat.st_size
    ):
        _STAGING_SNAPSHOT_SLOT.clear()
        return (False, None)
    return (True, _STAGING_SNAPSHOT_SLOT.get("raw"))


class _StagingSnapshot(NamedTuple):
    """One pass-local barrier-staging read: status, payload, generation (#88R44-C).

    ``status`` mirrors :func:`_read_json_evidence` (``"missing"``,
    ``"unreadable"``, ``"torn"``, ``"ok"``); ``raw`` carries the parsed
    payload on ``"ok"`` else None. ``gen`` is the fd-pinned identity
    ``(st_dev, st_ino, st_mtime_ns, st_size)`` of the bytes read, or
    None when the file was missing: the barrier parses every view
    from ``raw`` and refuses before any destructive use when the live
    generation no longer matches (a concurrent pass restaged, retired,
    or created the file). The seal is admission control, not a mutex
    -- two resume processes can both pass it -- so the generation
    gate, not the seal, serializes staging-derived destruction.
    """

    status: str
    raw: Any
    gen: tuple[int, int, int, int] | None


def _read_barrier_snapshot(root: Path) -> _StagingSnapshot:
    """Read barrier staging once, fd-pinned to its generation (#88R44-C).

    Opens the staging file and fstats the open descriptor before and
    after the read: the bytes are provably from the returned
    generation (an atomic replace swaps inodes, so a racing replace
    can only yield complete old-or-new bytes, never a mix). An
    fstat mismatch (in-place external mutation mid-read) retries,
    like any transient fault, up to 3 attempts; then the read maps
    to ``"unreadable"`` and the barrier refuses without its memory
    (same handling as unreadable staging). Never raises.
    """
    path = root / BARRIER_STAGING_FILENAME
    for _attempt in range(3):
        try:
            fd = os.open(str(path), os.O_RDONLY)
        except FileNotFoundError:
            return _StagingSnapshot("missing", None, None)
        except OSError:
            continue
        try:
            try:
                first = os.fstat(fd)
                chunks: list[bytes] = []
                while True:
                    buf = os.read(fd, 65536)
                    if not buf:
                        break
                    chunks.append(buf)
                second = os.fstat(fd)
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass
        except OSError:
            continue
        before = (first.st_dev, first.st_ino, first.st_mtime_ns, first.st_size)
        after = (second.st_dev, second.st_ino, second.st_mtime_ns, second.st_size)
        if before != after:
            continue
        try:
            text = b"".join(chunks).decode("utf-8")
        except ValueError:
            return _StagingSnapshot("torn", None, after)
        try:
            raw = _json_loads_evidence(text)
        except ValueError:
            return _StagingSnapshot("torn", None, after)
        return _StagingSnapshot("ok", raw, after)
    return _StagingSnapshot("unreadable", None, None)


def _staging_generation_changed(root: Path, gen: tuple[int, int, int, int] | None) -> bool:
    """Whether the staging file differs from a snapshot generation (#88R44-C).

    Compares the live (dev, ino, mtime_ns, size) identity: replaced,
    rewritten, created, or deleted files all read changed. A stat
    fault reads changed (fail closed: unknown is not unchanged).
    Never raises.
    """
    try:
        current = os.stat(root / BARRIER_STAGING_FILENAME)
    except FileNotFoundError:
        return gen is not None
    except OSError:
        return True
    return (current.st_dev, current.st_ino, current.st_mtime_ns, current.st_size) != gen


def _records_metadata_valid(records: Any, consumed: Any) -> TypeGuard[dict[Any, Any]]:
    """Whether staging carries well-formed records metadata (#88R44-F8r6).

    Shared by the staging loader (refuse-vs-load) and the
    heal-ledger view (poison-vs-budget), so the barrier and collect
    always agree on what counts as damaged staging: ``cache_records``
    must be a dict of per-unit lists and ``consumed`` an int. Absent
    fields read malformed (every writer stages both; only the
    heal-ledger field itself is validly absent on legacy staging).
    Narrows ``records`` to a dict (validity implies dict-ness).
    """
    return (
        isinstance(records, dict)
        and all(isinstance(per_unit, list) for per_unit in records.values())
        and isinstance(consumed, int)
    )


def _load_barrier_staging(
    root: Path,
    *,
    _snapshot: _StagingSnapshot | None = None,
    _damaged_out: list[bool] | None = None,
) -> tuple[
    dict[str, list[dict[str, Any]]],
    int,
    frozenset[str],
    frozenset[tuple[str, str]],
    frozenset[str],
    dict[str, str],
    frozenset[str],
    frozenset[tuple[str, str, str]],
]:
    """Load retained staging (records, consumed, collected, targets, holds, disposition, tmps,
    proofs).

    Absent reads empty. Torn or misshapen staging warns loudly and
    the damaged bytes are PRESERVED for adjudication (atomic writes
    make this corruption-only; the file may hold the only copy of
    staged evidence, so the barrier refuses until the operator
    restores the verified records or deletes the file once its loss
    is adjudicated -- no automatic forgiveness on any pass,
    #88R44-F8r5). Non-object cache
    entries skip loudly at load (#88R42-8): each per-unit list keeps
    its object entries (valid siblings publish on their own merits)
    while nulls, scalars, and nested lists warn once and never reach
    the authority scans or ``cache_records``. A malformed
    ``collected_uuids`` list degrades leniently to empty (pre-key
    staging behaves exactly as before). A malformed ``cleanup_targets``
    list degrades to empty with a loud warning (probe adoption
    disables for the pass); an absent list reads empty silently
    (pre-targets staging adopts nothing until re-staged). A malformed
    ``skip_held_uuids`` list degrades to empty with a loud warning
    (skip-holds are not trusted from corrupt staging); absent reads
    empty silently.

    Raises:
        CounterPersistenceError: When the staging file is unreadable
            (fail-closed: the barrier refuses without its memory
            rather than discarding maybe-valid staged state as torn)
            (#88R24-1).

    Single-read snapshot (#88R43-F5, multi-view #88R44-F4): a
    successful content read also stashes the raw staging bytes for
    every same-file alongside loader, so records + all views derive
    from ONE atomic read; the stash never changes what this loader
    returns. When ``_snapshot`` is given (the barrier's pass-local
    read, #88R44-C), every view parses from its bytes without
    touching the file: no slot traffic. Damaged staging never
    unlinks (#88R44-F8r5): the loader reports it through
    ``_damaged_out`` so the barrier refuses without its memory
    instead of forgiving.
    """
    path = root / BARRIER_STAGING_FILENAME
    if _snapshot is not None:
        status, raw = _snapshot.status, _snapshot.raw
    else:
        staging_state = _path_state(path)
        if staging_state == "missing":
            return {}, 0, frozenset(), frozenset(), frozenset(), {}, frozenset(), frozenset()
        if staging_state == "unreadable":
            raise CounterPersistenceError(f"cannot read barrier staging {path}: I/O fault")
        status, raw = _read_json_evidence(path)
        if status == "ok":
            _stash_staging_snapshot(path, raw)
    if status == "missing":
        return {}, 0, frozenset(), frozenset(), frozenset(), {}, frozenset(), frozenset()
    if status == "gone":
        return {}, 0, frozenset(), frozenset(), frozenset(), {}, frozenset(), frozenset()
    if status == "unreadable":
        raise CounterPersistenceError(f"cannot read barrier staging {path}: I/O fault")
    unshaped_top = status != "torn" and not isinstance(raw, dict)
    if status == "torn" or not isinstance(raw, dict):
        raw = None
    records = raw.get("cache_records") if isinstance(raw, dict) else None
    consumed = raw.get("consumed") if isinstance(raw, dict) else 0
    if not _records_metadata_valid(records, consumed):
        # Damaged staging is preserved, never unlinked (#88R44-F8r5):
        # the file may hold the only copy of staged evidence, and
        # its death would prove no spend vanished. The empty return
        # withholds authority; the flag makes the barrier refuse.
        if status == "torn":
            damage = "is torn"
        elif unshaped_top:
            damage = "is not an object"
        else:
            damage = "has malformed staged records"
        warnings.warn(
            f"counter barrier staging {path} {damage}; staged records unreadable, "
            "damaged bytes preserved for adjudication; exit: restore the verified "
            "records from the preserved file, or delete it once its loss is "
            "adjudicated (starting a fresh budget)",
            UserWarning,
            stacklevel=2,
        )
        if _damaged_out is not None:
            _damaged_out.append(True)
        return {}, 0, frozenset(), frozenset(), frozenset(), {}, frozenset(), frozenset()
    cleaned: dict[str, list[dict[str, Any]]] = {}
    dropped = 0
    for unit, per_unit in records.items():
        kept = [entry for entry in per_unit if isinstance(entry, dict)]
        dropped += len(per_unit) - len(kept)
        cleaned[unit] = kept
    if dropped:
        warnings.warn(
            f"counter barrier staging {path} has {dropped} malformed cache record(s); "
            "skipped entries carry no evidence",
            UserWarning,
            stacklevel=2,
        )
    records = cleaned
    collected: frozenset[str] = frozenset()
    claimed_clean = True
    if isinstance(raw, dict):
        claimed = raw.get("collected_uuids", [])
        if isinstance(claimed, list) and all(isinstance(uuid, str) for uuid in claimed):
            collected = frozenset(claimed)
        elif "collected_uuids" in raw:
            # Every present-but-malformed field warns: only an absent
            # list reads clean (pre-key staging behaves as before).
            # A falsy-malformed value degrades the same loud way as a
            # truthy one (#88R10-4b).
            claimed_clean = False
            warnings.warn(
                f"counter barrier staging {path} has a malformed collected_uuids list; "
                "retried producers may re-emit already-staged records",
                UserWarning,
                stacklevel=2,
            )
    assert isinstance(records, dict) and isinstance(consumed, int)
    if claimed_clean and isinstance(raw, dict) and "collected_uuids" in raw:
        if consumed != len(collected):
            # The writer stages consumed == len(collected_uuids)
            # exactly (both count the same collected population), so a
            # mismatch is corruption and warns loudly. Suppression
            # itself stays per-uuid (staged evidence or session behind
            # each claim): degrading the whole set on a count mismatch
            # would re-emit valid staged records a second time, while
            # unmentioned claims still drop at validation (#88R10-4b).
            warnings.warn(
                f"counter barrier staging {path} claims {len(collected)} collected uuids "
                "for a consumed count of "
                f"{consumed}; per-uuid evidence still decides suppression",
                UserWarning,
                stacklevel=2,
            )
    targets: frozenset[tuple[str, str]] = frozenset()
    if isinstance(raw, dict) and "cleanup_targets" in raw:
        claimed_targets = raw["cleanup_targets"]
        if isinstance(claimed_targets, list) and all(
            isinstance(entry, dict)
            and isinstance(entry.get("path"), str)
            and isinstance(entry.get("sha256"), str)
            and len(entry["sha256"]) == 64
            and all(char in "0123456789abcdef" for char in entry["sha256"])
            for entry in claimed_targets
        ):
            targets = frozenset((entry["path"], entry["sha256"]) for entry in claimed_targets)
        else:
            warnings.warn(
                f"counter barrier staging {path} has malformed cleanup_targets; "
                "probe adoption disabled for this pass",
                UserWarning,
                stacklevel=2,
            )
    skip_held: frozenset[str] = frozenset()
    if isinstance(raw, dict) and "skip_held_uuids" in raw:
        claimed_held = raw["skip_held_uuids"]
        if isinstance(claimed_held, list) and all(isinstance(uuid, str) for uuid in claimed_held):
            skip_held = frozenset(claimed_held)
        else:
            warnings.warn(
                f"counter barrier staging {path} has malformed skip_held_uuids; "
                "skip-holds not trusted from this staging",
                UserWarning,
                stacklevel=2,
            )
    disposition: dict[str, str] = {}
    if isinstance(raw, dict) and "disposition" in raw:
        claimed_disp = raw["disposition"]
        if (
            isinstance(claimed_disp, dict)
            and all(isinstance(uuid, str) for uuid in claimed_disp)
            and all(value in ("committed", "gap") for value in claimed_disp.values())
        ):
            disposition = dict(claimed_disp)
        else:
            warnings.warn(
                f"counter barrier staging {path} has a malformed disposition map; "
                "cleanup retries reunite instead of suppressing",
                UserWarning,
                stacklevel=2,
            )
    held_tmps: frozenset[str] = frozenset()
    if isinstance(raw, dict) and "held_tmps" in raw:
        claimed_tmps = raw["held_tmps"]
        if isinstance(claimed_tmps, list) and all(isinstance(entry, str) for entry in claimed_tmps):
            held_tmps = frozenset(claimed_tmps)
        else:
            warnings.warn(
                f"counter barrier staging {path} has malformed held_tmps; "
                "preserved rewrites not trusted from this staging",
                UserWarning,
                stacklevel=2,
            )
    published: frozenset[tuple[str, str, str]] = frozenset()
    if isinstance(raw, dict) and "published_checkpoints" in raw:
        claimed_proofs = raw["published_checkpoints"]
        if isinstance(claimed_proofs, list) and all(
            isinstance(entry, dict)
            and isinstance(entry.get("uuid"), str)
            and isinstance(entry.get("path"), str)
            and isinstance(entry.get("sha256"), str)
            and len(entry["sha256"]) == 64
            and all(char in "0123456789abcdef" for char in entry["sha256"])
            for entry in claimed_proofs
        ):
            published = frozenset(
                (entry["uuid"], entry["path"], entry["sha256"]) for entry in claimed_proofs
            )
        else:
            warnings.warn(
                f"counter barrier staging {path} has malformed published_checkpoints; "
                "delta duplicates hold without proof",
                UserWarning,
                stacklevel=2,
            )
    return records, consumed, collected, targets, skip_held, disposition, held_tmps, published


def _load_barrier_witnesses(
    root: Path, *, _snapshot: _StagingSnapshot | None = None
) -> frozenset[_BoundFoldWitness]:
    """Load staged fold witnesses as flat proof tuples (#88R42-4, occurrence-bound #88R43-F5).

    One tuple per witnessed byte: ``(publication, occurrence, run,
    parent, unit, attempt, child, seq, digest)`` — the R43-F5 bound
    shape. The barrier loads these alongside (never inside)
    :func:`_load_barrier_staging`, so the staging tuple keeps its
    pinned arity; the verdict consults them only for the effective
    winner's publication occurrence (see
    :func:`_staged_winner_witness_digests`), so a skipped duplicate's
    witness authorizes nothing.

    READ PATH (single snapshot, #88R43-F5, multi-view #88R44-F4):
    this loader first tries the snapshot
    :func:`_load_barrier_staging` stashed from its own content read
    (stat-validated, multi-use); on a hit both views derive from ONE
    atomic read, so a fault between two reads can never split
    authority from claims. On a miss (a direct call, a rewritten
    file, an unstashed status) it reads the file itself, exactly as
    before. When ``_snapshot`` is given (the barrier's pass-local
    read, #88R44-C), the view parses from its bytes without touching
    the file at all, so concurrent restages cannot pair views.

    An absent field or a missing file reads empty silently
    (pre-witness staging proves nothing); torn reads empty silently
    (the staging loader owns torn narration and the file); unreadable
    warns loudly and reads empty (fail closed — the staging loader
    refuses first, so this is race-only); a malformed field — now
    including entries without a well-formed ``occurrence`` — warns
    loudly and reads empty (fail closed: no witness proves from
    corrupt staging). Never raises.
    """
    path = root / BARRIER_STAGING_FILENAME
    if _snapshot is not None:
        status, raw = _snapshot.status, _snapshot.raw
    else:
        hit, slot_raw = _peek_staging_snapshot(path)
        if hit:
            status, raw = "ok", slot_raw
        elif _path_state(path) == "missing":
            status, raw = "missing", None
        else:
            status, raw = _read_json_evidence(path)
    if status == "missing":
        return frozenset()
    if status in ("gone", "torn") or not isinstance(raw, dict):
        return frozenset()
    if status == "unreadable":
        warnings.warn(
            f"counter barrier staging {path} has unreadable fold witnesses; "
            "legacy redeliveries hold without proof for this pass",
            UserWarning,
            stacklevel=2,
        )
        return frozenset()
    if "fold_witnesses" not in raw:
        return frozenset()
    claimed_witnesses = raw["fold_witnesses"]
    if not isinstance(claimed_witnesses, list) or not all(
        isinstance(entry, dict)
        and _is_sha256_hex(entry.get("publication"))
        and _is_publication_occurrence(entry.get("occurrence"))
        and isinstance(entry.get("run"), str)
        and is_worker_uuid(entry.get("parent"))
        and isinstance(entry.get("unit"), str)
        and type(entry.get("attempt")) is int
        and is_worker_uuid(entry.get("child"))
        and is_probe_seq(entry.get("seq"))
        and isinstance(entry.get("digests"), list)
        and len(entry["digests"]) > 0
        and all(_is_sha256_hex(digest) for digest in entry["digests"])
        for entry in claimed_witnesses
    ):
        warnings.warn(
            f"counter barrier staging {path} has malformed fold_witnesses; "
            "legacy redeliveries hold without proof for this pass",
            UserWarning,
            stacklevel=2,
        )
        return frozenset()
    flattened: set[_BoundFoldWitness] = set()
    for entry in claimed_witnesses:
        assert isinstance(entry, dict)
        publication = entry["publication"]
        occurrence = entry["occurrence"]
        run = entry["run"]
        parent = entry["parent"]
        unit = entry["unit"]
        attempt = entry["attempt"]
        child = entry["child"]
        seq = entry["seq"]
        assert isinstance(publication, str)
        assert isinstance(occurrence, str)
        assert isinstance(run, str)
        assert isinstance(parent, str)
        assert isinstance(unit, str)
        assert type(attempt) is int
        assert isinstance(child, str)
        assert isinstance(seq, int)
        for digest in entry["digests"]:
            assert isinstance(digest, str)
            flattened.add((publication, occurrence, run, parent, unit, attempt, child, seq, digest))
    return frozenset(flattened)


def _load_barrier_attestations(
    root: Path,
) -> dict[tuple[str, str, str], dict[tuple[str, int], str]]:
    """Load staged probe attestations keyed by (run, uuid, publication) (#88R44-G7).

    One record per session emission that folded probes: ``{"run_id",
    "worker_uuid", "publication", "attestations": [{worker_uuid,
    probe_seq, digest}]}``. Files are per-worker append-only logs, so
    concurrent emitters never interleave. Same-key lines must agree:
    an identical re-emission is harmless (same proof twice), but a
    same-key line with different per-probe content is an aliased
    emission (two equal-content publications attesting different
    probes) -- the key drops loudly and proves nothing (#88R44-F6b).
    An explicit empty line contradicts a proved one (#88R44-F6r2):
    every engaged emission logs, so a single entry proves a unique
    emission and a proof-less winner can no longer borrow it. Files
    predating explicit empty lines may still hide a skipped emission
    behind a single entry (legacy residual: the borrow then rests on
    target byte-identity alone).
    Malformed lines and misfiled records skip with one summary warning
    (fail closed: usable proofs still load); enumeration or read faults
    read empty the same way. Never raises.
    """
    out: dict[tuple[str, str, str], dict[tuple[str, int], str]] = {}
    dropped_keys: set[tuple[str, str, str]] = set()
    paths = _list_evidence_files(root, ATTESTATIONS_FILE_PREFIX, ATTESTATIONS_FILE_SUFFIX)
    if paths is None:
        warnings.warn(
            f"counter attestations under {root} unlistable (I/O fault); "
            "replacement proofs unavailable for this pass",
            UserWarning,
            stacklevel=2,
        )
        return {}
    skipped = 0
    for path in paths:
        stem = path.name[len(ATTESTATIONS_FILE_PREFIX) : -len(ATTESTATIONS_FILE_SUFFIX)]
        if not is_worker_uuid(stem):
            skipped += 1
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            skipped += 1
            continue
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                skipped += 1
                continue
            if not isinstance(record, dict):
                skipped += 1
                continue
            run = record.get("run_id", "")
            worker = record.get("worker_uuid")
            publication = record.get("publication")
            items = record.get("attestations")
            if (
                not isinstance(run, str)
                or worker != stem
                or not _is_sha256_hex(publication)
                or not isinstance(items, list)
            ):
                skipped += 1
                continue
            assert isinstance(publication, str)
            line_map: dict[tuple[str, int], str] = {}
            for item in items:
                if not isinstance(item, dict):
                    skipped += 1
                    continue
                child = item.get("worker_uuid")
                seq = item.get("probe_seq")
                digest = item.get("digest")
                if not (is_worker_uuid(child) and is_probe_seq(seq) and _is_sha256_hex(digest)):
                    skipped += 1
                    continue
                assert isinstance(child, str) and isinstance(seq, int)
                assert isinstance(digest, str)
                line_map[(child, seq)] = digest
            key = (run, worker, publication)
            if key in dropped_keys:
                continue
            prior = out.get(key)
            if prior is None:
                out[key] = line_map
            elif prior != line_map:
                warnings.warn(
                    f"counter attestations under {root} alias publication {publication[:16]}…: "
                    "same-key emissions attest different probes; the key proves nothing",
                    UserWarning,
                    stacklevel=2,
                )
                del out[key]
                dropped_keys.add(key)
    if skipped:
        warnings.warn(
            f"counter attestations under {root} skipped {skipped} malformed line(s); "
            "usable proofs still load",
            UserWarning,
            stacklevel=2,
        )
    return out


def _load_barrier_recordless_cleanup(
    root: Path, *, _snapshot: _StagingSnapshot | None = None
) -> dict[str, dict[str, Any]]:
    """Load staged recordless-cleanup publication identities, keyed by uuid (#88R42-1).

    One entry per collected uuid whose cleanup a committed pass staged
    without records: ``{"run", "unit", "attempt", "counts",
    "probes_lost", "lost_keys", "receipts", "publication",
    "targets"}`` naming the authorizing publication's identity,
    scope, normalized cover, receipt set, canonical digest (#88R43-F1),
    and bound cleanup targets (#88R44-G7). The retry re-establishes
    cleanup authority by matching the entry against the committed
    report on disk, never by re-guessing from filename hints. Loaded
    alongside (never inside) :func:`_load_barrier_staging`, so the
    staging tuple keeps its pinned arity; the view derives from the
    staging loader's own read via the shared snapshot slot
    (#88R44-F4), or from the barrier's pass-local ``_snapshot``
    without touching the file (#88R44-C). An absent field or a
    missing file reads empty silently (pre-identity staging takes
    the legacy path); torn reads empty silently (the staging loader
    owns torn narration and the file); unreadable warns loudly and
    reads empty (fail closed -- the staging loader refuses first, so
    this is race-only); a malformed field warns loudly and reads
    empty, and malformed entries drop with one summary warning (fail
    closed: an unprovable identity authorizes nothing). Never raises.
    """
    path = root / BARRIER_STAGING_FILENAME
    if _snapshot is not None:
        status, raw = _snapshot.status, _snapshot.raw
    else:
        hit, slot_raw = _peek_staging_snapshot(path)
        if hit:
            status, raw = "ok", slot_raw
        elif _path_state(path) == "missing":
            status, raw = "missing", None
        else:
            status, raw = _read_json_evidence(path)
    if status == "missing":
        return {}
    if status in ("gone", "torn") or not isinstance(raw, dict):
        return {}
    if status == "unreadable":
        warnings.warn(
            f"counter barrier staging {path} has unreadable recordless cleanup; "
            "recordless retries hold without proof for this pass",
            UserWarning,
            stacklevel=2,
        )
        return {}
    if "recordless_cleanup" not in raw:
        return {}
    claimed = raw["recordless_cleanup"]
    if not isinstance(claimed, dict) or not all(isinstance(key, str) for key in claimed):
        warnings.warn(
            f"counter barrier staging {path} has malformed recordless_cleanup; "
            "recordless retries hold without proof for this pass",
            UserWarning,
            stacklevel=2,
        )
        return {}
    entries: dict[str, dict[str, Any]] = {}
    dropped = 0
    for uuid, entry in claimed.items():
        run = entry.get("run") if isinstance(entry, dict) else None
        unit = entry.get("unit") if isinstance(entry, dict) else None
        attempt = entry.get("attempt") if isinstance(entry, dict) else None
        counts = entry.get("counts") if isinstance(entry, dict) else None
        probes_lost = entry.get("probes_lost") if isinstance(entry, dict) else None
        lost_keys = entry.get("lost_keys") if isinstance(entry, dict) else None
        receipts = entry.get("receipts") if isinstance(entry, dict) else None
        publication = entry.get("publication") if isinstance(entry, dict) else None
        targets = entry.get("targets") if isinstance(entry, dict) else None
        if (
            not is_worker_uuid(uuid)
            or not isinstance(entry, dict)
            or not (isinstance(run, str) and run)
            or not (isinstance(unit, str) and unit)
            or type(attempt) is not int
            or attempt < 0
            or not is_module_first_block(counts)
            or type(probes_lost) is not int
            or probes_lost < 0
            or not isinstance(lost_keys, list)
            or not all(is_lost_key(key) for key in lost_keys)
            or not isinstance(receipts, list)
            or not all(is_receipt(item) for item in receipts)
            or not _is_sha256_hex(publication)
            or not isinstance(targets, dict)
            or not all(
                isinstance(path, str) and bool(path) and _recordless_target_valid(spec)
                for path, spec in targets.items()
            )
        ):
            dropped += 1
            continue
        assert isinstance(run, str)
        assert isinstance(unit, str)
        assert type(attempt) is int
        assert isinstance(counts, dict)
        assert type(probes_lost) is int
        assert isinstance(lost_keys, list)
        assert isinstance(receipts, list)
        assert isinstance(publication, str)
        assert isinstance(targets, dict)
        entries[uuid] = {
            "run": run,
            "unit": unit,
            "attempt": attempt,
            "counts": counts,
            "probes_lost": probes_lost,
            "lost_keys": lost_keys,
            "receipts": receipts,
            "publication": publication,
            "targets": targets,
        }
    if dropped:
        warnings.warn(
            f"counter barrier staging {path} has {dropped} malformed recordless "
            "cleanup entry(ies); unprovable identities authorize nothing",
            UserWarning,
            stacklevel=2,
        )
    return entries


def _load_barrier_cleanup_honored(
    root: Path, *, _snapshot: _StagingSnapshot | None = None
) -> dict[str, frozenset[tuple[str, int]]]:
    """Load staged earn-time honored cover per cleanup target (#88R43-F6b).

    ``{path: [{parent_uuid, probe_seq}]}``: the loss keys the
    run-wide honored cover canceled when each cleanup target's
    digest was earned (read against the effective staged
    publication, carried plus fresh -- a recovery co-staged with
    the digest was known at earn). The shortcut recheck subtracts
    these from the CURRENT honored cover, so only newly-canceled
    keys hold.
    Present-but-empty entries stay (earn known, nothing honored);
    only a missing entry reads legacy (earn unknown -- the recheck
    earns empty, #88R43-B-LB-5). Loaded alongside
    (never inside) :func:`_load_barrier_staging`, so the staging
    tuple keeps its pinned arity; the view derives from the staging
    loader's own read via the shared snapshot slot (#88R44-F4), or
    from the barrier's pass-local ``_snapshot`` without touching the
    file (#88R44-C), so a fault between the reads can never pair one
    version's digests with another version's earn-time cover. An
    absent field or a
    missing file reads empty silently (legacy staging earns
    nothing); torn reads empty silently (the staging loader owns
    torn narration and the file); unreadable warns loudly and reads
    empty (fail closed -- the staging loader refuses first, so this
    is race-only); a malformed field warns loudly and reads empty,
    and malformed entries drop with one summary warning (fail
    closed: an unprovable earn cover holds on any current honored
    key through the legacy fallback). Never raises.
    """
    path = root / BARRIER_STAGING_FILENAME
    if _snapshot is not None:
        status, raw = _snapshot.status, _snapshot.raw
    else:
        hit, slot_raw = _peek_staging_snapshot(path)
        if hit:
            status, raw = "ok", slot_raw
        elif _path_state(path) == "missing":
            status, raw = "missing", None
        else:
            status, raw = _read_json_evidence(path)
    if status == "missing":
        return {}
    if status in ("gone", "torn") or not isinstance(raw, dict):
        return {}
    if status == "unreadable":
        warnings.warn(
            f"counter barrier staging {path} has unreadable cleanup_honored; "
            "shortcut retries hold without earn cover for this pass",
            UserWarning,
            stacklevel=2,
        )
        return {}
    if "cleanup_honored" not in raw:
        return {}
    claimed = raw["cleanup_honored"]
    if not isinstance(claimed, dict) or not all(isinstance(key, str) for key in claimed):
        warnings.warn(
            f"counter barrier staging {path} has malformed cleanup_honored; "
            "shortcut retries hold without earn cover for this pass",
            UserWarning,
            stacklevel=2,
        )
        return {}
    entries: dict[str, frozenset[tuple[str, int]]] = {}
    dropped = 0
    for target_path, keys in claimed.items():
        if not isinstance(keys, list) or not all(is_lost_key(key) for key in keys):
            dropped += 1
            continue
        assert isinstance(keys, list)
        entries[target_path] = frozenset((key["parent_uuid"], key["probe_seq"]) for key in keys)
    if dropped:
        warnings.warn(
            f"counter barrier staging {path} has {dropped} malformed cleanup_honored "
            "entry(ies); unprovable earn covers hold through the legacy fallback",
            UserWarning,
            stacklevel=2,
        )
    return entries


def _load_barrier_target_runs(
    root: Path, *, _snapshot: _StagingSnapshot | None = None
) -> dict[str, str]:
    """Load staged cleanup targets' adjudicated runs, keyed by path (#88R44-F4).

    One entry per cleanup target whose staged record persists the run
    reunion attributed when the target was staged: an unstamped probe
    publishes in its routing parent's named run while its bytes stamp
    ``""``, so revocation would otherwise miss that run's recovery --
    including on a resumed pass where no reunion runs for the adopted
    probe at all. Read from the same snapshot as the digests, so
    digest + run + earn-time cover never pair across versions. An
    omitted run reads absent silently (legacy staging and
    unattributed targets fall back to the carrier bytes); a
    present-but-mistyped run drops with one summary warning (fail
    closed to the bytes). The caller matches each run against the
    staged digest before revoking on it, so an evolved target never
    revokes under a stale run. Never raises.
    """
    path = root / BARRIER_STAGING_FILENAME
    if _snapshot is not None:
        status, raw = _snapshot.status, _snapshot.raw
    else:
        hit, slot_raw = _peek_staging_snapshot(path)
        if hit:
            status, raw = "ok", slot_raw
        elif _path_state(path) == "missing":
            status, raw = "missing", None
        else:
            status, raw = _read_json_evidence(path)
    if status == "missing":
        return {}
    if status in ("gone", "torn") or not isinstance(raw, dict):
        return {}
    if status == "unreadable":
        warnings.warn(
            f"counter barrier staging {path} has unreadable target runs; "
            "revocation falls back to carrier bytes for this pass",
            UserWarning,
            stacklevel=2,
        )
        return {}
    claimed = raw.get("cleanup_targets")
    if not isinstance(claimed, list):
        return {}
    runs: dict[str, str] = {}
    dropped = 0
    for entry in claimed:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            continue
        run = entry.get("run")
        if run is None:
            continue
        if not isinstance(run, str):
            dropped += 1
            continue
        runs[entry["path"]] = run
    if dropped:
        warnings.warn(
            f"counter barrier staging {path} has {dropped} malformed target run(s); "
            "revocation falls back to carrier bytes for those targets",
            UserWarning,
            stacklevel=2,
        )
    return runs


def _heal_ledger_to_wire(
    spends: Mapping[_HealPoolKey, list[_HealSpend]] | None,
) -> list[dict[str, Any]]:
    """Render heal-ledger spends as the ``heal_ledger`` staging section (#88R43-F7).

    One entry per pool (publication digest + run/producer/unit/attempt)
    with its ``spent`` list (healed parent, proved version, returns
    rows plus entries rows -- the :func:`_probe_volumes_to_wire`
    shapes). Pools sort by key, spends by (parent, child), rows by
    leaf, so staging bytes are deterministic. Malformed spends drop
    (defensive-only: callers record constructor-made spends); None or
    malformed input renders empty. Never raises.
    """
    wire: list[dict[str, Any]] = []
    if not isinstance(spends, Mapping):
        return wire
    for pool in sorted(spends, key=repr):
        if (
            not isinstance(pool, tuple)
            or len(pool) != 5
            or not _is_sha256_hex(pool[0])
            or not isinstance(pool[1], str)
            or not is_worker_uuid(pool[2])
            or not isinstance(pool[3], str)
            or type(pool[4]) is not int
        ):
            continue
        entries: list[dict[str, Any]] = []
        claimed = spends[pool]
        if not isinstance(claimed, list):
            continue
        for spend in sorted(claimed, key=repr):
            if not isinstance(spend, _HealSpend):
                continue
            if not (
                is_worker_uuid(spend.parent[0])
                and is_probe_seq(spend.parent[1])
                and is_worker_uuid(spend.child[0])
                and is_probe_seq(spend.child[1])
            ):
                continue
            rows: list[dict[str, Any]] = []
            for leaf in sorted(spend.returns, key=repr):
                count = spend.returns[leaf]
                if (
                    isinstance(leaf, tuple)
                    and len(leaf) == 4
                    and all(isinstance(bit, str) for bit in leaf)
                    and _is_nonneg_int(count)
                ):
                    module, bucket, fn, rv = leaf
                    rows.append(
                        {
                            "module": module,
                            "bucket": bucket,
                            "fn": fn,
                            "rv": rv,
                            "count": count,
                        }
                    )
            calls: list[dict[str, Any]] = []
            for leaf in sorted(spend.entries, key=repr):
                total = spend.entries[leaf]
                if (
                    isinstance(leaf, tuple)
                    and len(leaf) == 3
                    and all(isinstance(bit, str) for bit in leaf)
                    and _is_nonneg_int(total)
                ):
                    module, bucket, fn = leaf
                    calls.append({"module": module, "bucket": bucket, "fn": fn, "calls": total})
            entries.append(
                {
                    "parent_uuid": spend.parent[0],
                    "parent_seq": spend.parent[1],
                    "child_uuid": spend.child[0],
                    "child_seq": spend.child[1],
                    "returns": rows,
                    "entries": calls,
                }
            )
        publication, run, producer, unit, attempt = pool
        wire.append(
            {
                "publication": publication,
                "run": run,
                "producer": producer,
                "unit": unit,
                "attempt": attempt,
                "spent": entries,
            }
        )
    return wire


def _heal_ledger_spend_from_wire(entry: Any) -> _HealSpend | None:
    """One wire spend entry back to a :class:`_HealSpend`, else None (#88R43-F7).

    Strict: valid parent/child identities plus well-shaped returns
    (4-tuple leaves) and entries (3-tuple leaves) rows; duplicate
    rows take per-row MAX (a torn staging duplicating rows must not
    inflate spends -- fail closed); zero rows drop (spending nothing
    is spending nothing, matching :func:`_heal_spend_volumes`, so
    dedup never misses on them). Anything else reads None (the
    loader drops the entry loudly and poisons the pass). Never raises.
    """
    if not isinstance(entry, dict):
        return None
    parent_uuid = entry.get("parent_uuid")
    parent_seq = entry.get("parent_seq")
    child_uuid = entry.get("child_uuid")
    child_seq = entry.get("child_seq")
    if not (
        is_worker_uuid(parent_uuid)
        and is_probe_seq(parent_seq)
        and is_worker_uuid(child_uuid)
        and is_probe_seq(child_seq)
    ):
        return None
    returns: dict[tuple[str, ...], int] = {}
    raw_returns = entry.get("returns", [])
    if not isinstance(raw_returns, list):
        return None
    for row in raw_returns:
        if not isinstance(row, dict):
            return None
        module, bucket, fn, rv, count = (
            row.get("module"),
            row.get("bucket"),
            row.get("fn"),
            row.get("rv"),
            row.get("count"),
        )
        if (
            not isinstance(module, str)
            or not isinstance(bucket, str)
            or not isinstance(fn, str)
            or not isinstance(rv, str)
            or not _is_nonneg_int(count)
        ):
            return None
        assert isinstance(count, int)
        if count:
            rleaf = (module, bucket, fn, rv)
            returns[rleaf] = max(returns.get(rleaf, 0), count)
    calls: dict[tuple[str, ...], int] = {}
    raw_entries = entry.get("entries", [])
    if not isinstance(raw_entries, list):
        return None
    for row in raw_entries:
        if not isinstance(row, dict):
            return None
        module, bucket, fn, total = (
            row.get("module"),
            row.get("bucket"),
            row.get("fn"),
            row.get("calls"),
        )
        if (
            not isinstance(module, str)
            or not isinstance(bucket, str)
            or not isinstance(fn, str)
            or not _is_nonneg_int(total)
        ):
            return None
        assert isinstance(total, int)
        if total:
            eleaf = (module, bucket, fn)
            calls[eleaf] = max(calls.get(eleaf, 0), total)
    assert isinstance(parent_uuid, str)
    assert isinstance(parent_seq, int)
    assert isinstance(child_uuid, str)
    assert isinstance(child_seq, int)
    return _HealSpend((parent_uuid, parent_seq), (child_uuid, child_seq), returns, calls)


#: Explicit-null heal ledger, presence-separate-from-value (#88R44-F8r2).
#: The loader hands this back (never None) for a JSON null field so
#: the writer preserves the null verbatim instead of reading "no
#: poison to preserve" and self-clearing.
_HEAL_LEDGER_NULL: Any = object()


def _heal_ledger_wire_value(poisoned_raw: Any, ledger: Any) -> Any:
    """Staging value for the heal ledger: preserved poison or fresh wire (#88R44-F8r2).

    A preserved explicit null stays null; any other preserved raw
    value rewrites verbatim; absent poison (None) serializes the live
    ledger. Never raises.
    """
    if poisoned_raw is _HEAL_LEDGER_NULL:
        return None
    if poisoned_raw is not None:
        return poisoned_raw
    return _heal_ledger_to_wire(ledger)


def _load_barrier_heal_ledger(
    root: Path, *, _snapshot: _StagingSnapshot | None = None
) -> tuple[dict[_HealPoolKey, list[_HealSpend]], bool, Any]:
    """Load staged heal-ledger spends plus the poison flag (#88R43-F7).

    Returns ``(spends, poisoned, raw)``: per-pool recorded spends,
    whether this pass must withhold every ledger-gated heal, and the
    original field value for poison preservation (None unless
    poisoned with a readable field; an explicit JSON null hands back
    the ``_HEAL_LEDGER_NULL`` sentinel instead of None, so presence
    stays separate from value and the writer preserves the null
    verbatim). Loaded alongside (never inside)
    :func:`_load_barrier_staging`, so the staging tuple keeps its
    pinned arity; the view derives from the staging loader's own
    read via the shared snapshot slot (#88R44-F4).

    An absent field or a missing file reads empty silently
    (pre-ledger staging starts a fresh budget; its accepted
    recoveries still reserve by key through the honored set); torn
    warns loudly and poisons (#88R44-F8r4, no-forgiveness
    #88R44-F8r5: undecodable bytes cannot establish an empty budget;
    damaged staging stays on disk and the barrier refuses until the
    operator restores or adjudicates it, so every pass holds -- the
    R4 once-then-forgives rule was refuted: application can publish
    independently while retaining staging, so the torn bytes' death
    proves no spend vanished); a present-but-non-object file warns
    loudly and poisons the same way (#88R44-F8r5: unshaped bytes are
    corruption, not an empty budget); present-but-malformed records
    metadata poisons too (#88R44-F8r6: a missing ledger field on
    misshapen staging is corruption, not a valid legacy absence --
    same shared rule the barrier refuses by); unreadable warns
    loudly and poisons (fail closed -- the staging loader refuses
    first, so this is race-only). A
    malformed field or entry warns loudly, drops the malformed
    entries, keeps the valid spends, and POISONS the pass (fail
    closed: unlike proof material, a spend record's absence permits,
    so corruption must deny explicitly -- valid spends still resume
    next pass). The poison persists across passes (#88R44-F8): the
    barrier rewrites the raw field verbatim until verified repair,
    so an uncorrected retry holds again instead of self-clearing.
    Never raises.
    """
    path = root / BARRIER_STAGING_FILENAME
    if _snapshot is not None:
        status, raw = _snapshot.status, _snapshot.raw
    else:
        hit, slot_raw = _peek_staging_snapshot(path)
        if hit:
            status, raw = "ok", slot_raw
        elif _path_state(path) == "missing":
            status, raw = "missing", None
        else:
            status, raw = _read_json_evidence(path)
    if status == "missing":
        return {}, False, None
    if status == "unreadable":
        # Unreadability decides before shape (#88R44-F8r3): the
        # non-dict branch below would launder ("unreadable", None)
        # into an empty, unpoisoned budget (None is not a dict), so
        # collect would spend against a ledger it never read --
        # recoveries emitted, markers removed, no warning. The
        # staging loader already orders this way; the ledger view
        # matches it.
        warnings.warn(
            f"counter barrier staging {path} has unreadable heal ledger; "
            "heals hold without a budget for this pass; exit: restore "
            "access to the verified spends before retrying",
            UserWarning,
            stacklevel=2,
        )
        return {}, True, None
    if status == "torn":
        # Torn bytes are present but undecodable (#88R44-F8r4): like
        # unreadable, they cannot establish an empty budget -- a
        # spend record's absence permits, so corruption must deny
        # explicitly. Collect has no staging loader to own the torn
        # file, so the ledger view poisons here (fail closed); the
        # barrier refuses until adjudicated, so every pass holds
        # (no-forgiveness #88R44-F8r5).
        warnings.warn(
            f"counter barrier staging {path} has a torn heal ledger; "
            "ledger-gated heals hold without a budget for this pass; exit: restore "
            "the verified spends from the preserved evidence, or delete the torn "
            "file once its loss is adjudicated (starting a fresh budget)",
            UserWarning,
            stacklevel=2,
        )
        return {}, True, None
    if status == "gone":
        return {}, False, None
    if not isinstance(raw, dict):
        # A present, readable, valid-JSON non-object (#88R44-F8r5):
        # present-but-unshaped bytes cannot establish an empty
        # budget (a spend record's absence permits, so corruption
        # must deny explicitly) -- the same treatment as torn bytes.
        warnings.warn(
            f"counter barrier staging {path} is not an object; "
            "ledger-gated heals hold without a budget for this pass; exit: restore "
            "the verified spends from the preserved evidence, or delete the damaged "
            "file once its loss is adjudicated (starting a fresh budget)",
            UserWarning,
            stacklevel=2,
        )
        return {}, True, None
    if not _records_metadata_valid(raw.get("cache_records"), raw.get("consumed")):
        # Present-but-malformed enclosing metadata (#88R44-F8r6): a
        # missing ledger field on misshapen staging is corruption,
        # not a valid legacy absence -- the barrier refuses these
        # bytes (same shared rule), so collect must not spend an
        # empty budget against them. Only well-formed staging
        # without the field reads legacy-empty below.
        warnings.warn(
            f"counter barrier staging {path} has malformed staged records; "
            "ledger-gated heals hold without a budget for this pass; exit: restore "
            "the verified spends from the preserved evidence, or delete the damaged "
            "file once its loss is adjudicated (starting a fresh budget)",
            UserWarning,
            stacklevel=2,
        )
        return {}, True, None
    if "heal_ledger" not in raw:
        return {}, False, None
    claimed = raw["heal_ledger"]
    if claimed is None:
        warnings.warn(
            f"counter barrier staging {path} has a malformed heal ledger; "
            "heals hold without a budget for this pass",
            UserWarning,
            stacklevel=2,
        )
        return {}, True, _HEAL_LEDGER_NULL
    if not isinstance(claimed, list):
        warnings.warn(
            f"counter barrier staging {path} has a malformed heal ledger; "
            "heals hold without a budget for this pass",
            UserWarning,
            stacklevel=2,
        )
        return {}, True, claimed
    spends: dict[_HealPoolKey, list[_HealSpend]] = {}
    dropped = 0
    for item in claimed:
        if not isinstance(item, dict):
            dropped += 1
            continue
        publication = item.get("publication")
        run = item.get("run")
        producer = item.get("producer")
        unit = item.get("unit")
        attempt = item.get("attempt")
        spent = item.get("spent", [])
        if (
            not _is_sha256_hex(publication)
            or not isinstance(run, str)
            or not is_worker_uuid(producer)
            or not isinstance(unit, str)
            or type(attempt) is not int
            or not isinstance(spent, list)
        ):
            dropped += 1
            continue
        assert isinstance(publication, str)
        assert isinstance(run, str)
        assert isinstance(producer, str)
        assert isinstance(unit, str)
        assert isinstance(attempt, int)
        pool: _HealPoolKey = (publication, run, producer, unit, attempt)
        for wire_spend in spent:
            parsed = _heal_ledger_spend_from_wire(wire_spend)
            if parsed is None:
                dropped += 1
                continue
            spends.setdefault(pool, []).append(parsed)
    if dropped:
        warnings.warn(
            f"counter barrier staging {path} has {dropped} malformed heal ledger "
            "entry(ies); heals hold without a budget for this pass",
            UserWarning,
            stacklevel=2,
        )
        return spends, True, claimed
    return spends, False, None


def discard_barrier_staging(root: Path | str) -> bool:
    """Remove applied/superseded barrier staging (never raises)."""
    try:
        (Path(root) / BARRIER_STAGING_FILENAME).unlink(missing_ok=True)
    except OSError:
        return False
    return True


def discard_barrier_staging_if(
    root: Path | str, expected_gen: tuple[int, int, int, int] | None
) -> bool:
    """Remove barrier staging only when its generation still matches (#88R44-[C]r3).

    Application retires the staging its own barrier wrote: a newer
    generation (a rival barrier restaged between barrier and
    application) stays for the next barrier instead of losing its
    generation silently, and an already-missing file retires
    trivially. A stat fault refuses (fail closed: unknown is not
    unchanged), as does a mistyped expected generation (structural
    inequality never matches). Silent (the caller voices a
    refusal); never raises.
    """
    path = Path(root)
    if _path_state(path / BARRIER_STAGING_FILENAME) == "missing":
        return True
    if _staging_generation_changed(path, expected_gen):
        return False
    return discard_barrier_staging(path)


class CountersBarrierPlan(TypedDict, total=True):
    """Resume-barrier plan produced by :func:`prepare_resume`.

    All keys but ``conflict_units`` are set at construction;
    ``conflict_units`` is recorded while a persistent counter conflict
    holds, absent when nothing holds, and dropped by the
    stale-generation refusal. Threaded through the CLI and the
    file runner; every consumer annotates it instead of
    ``dict[str, Any]`` so key drift fails at typecheck time.
    """

    barrier_ok: bool
    fenced: list[str]
    unresolved: list[str]
    retained_uuids: list[str]
    skipped_units: list[str]
    skipped_live: list[str]
    cache_records: dict[str, list[dict[str, Any]]]
    collected_runs: list[str]
    consumed: int
    counters_dir: str
    cleanup_held: list[str]
    staging_gen: tuple[int, int, int, int] | None
    conflict_units: NotRequired[dict[str, str]]


def _release_barrier_seal(root: Path, barrier_lock_token: str | None) -> None:
    """Release the resume barrier seal, warning loudly when stuck (#88R24-1).

    Shared by the success path and the fail-closed refusal paths so a
    barrier that stops early never leaves reruns blocked behind it.
    Also releases the per-root barrier lock (#88R44-[C]r3): every
    post-seal exit funnels through the barrier finally, so the lock
    always pairs with its acquisition (the pre-seal exits release,
    or never acquire, directly). The token releases by captured
    identity, never by re-resolved path (#88R44-[C]r5). Never raises.
    """
    try:
        unseal(root)
    except CounterPersistenceError as exc:
        warnings.warn(f"counter resume barrier stuck sealed ({exc})", UserWarning, stacklevel=2)
    finally:
        release_barrier_lock(barrier_lock_token)
