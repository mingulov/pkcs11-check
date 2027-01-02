"""Process-global PKCS#11 call counters with bucket attribution (fw#73).

Every ``C_*`` call through the loaded module is counted here: entry increments
the call count, exit records the ``CK_RV``. A call that crashes the process
inside the module therefore counts with no RV (``sum(by_rv) <= calls``).

Attribution is two-level: a process-global PHASE (set by the pytest
setup/call/teardown hooks, which are sequential, so phases never nest) plus a
thread-local REGION stack (``counted_bucket``). The active bucket is the
calling thread's innermost region, else the phase -- so overlapping regions in
other threads never misattribute this thread's calls, while worker threads
still inherit the phase. Entry/exit pairs additionally bind the exit to the
bucket captured at entry, so a mid-call bucket switch cannot split one call
across two buckets.

Identity is two more axes: every call carries the MODULE id bound to the
handle it passed through (``RawPKCS11`` binds its lib path before the first
loader C call; direct ``record_*`` calls without a handle count under the
``""`` unknown module, never inferred), and every record carries the process
``worker_uuid`` minted here (allocation only; durable registration is Task 3).
Core keys are ``(module, bucket, fn)`` / ``(module, bucket, fn, rv)`` and the
serialized shape is module-first.

This module is the ONLY owner of counter state. It must import nothing from
``pkcs11_check.raw.api`` (that module imports this one at the ``_call`` choke
point); ``ckr_name`` is imported lazily inside the serializer.
``counters_schema`` and ``_counters_durability`` are safe to import (stdlib
plus schema only, no cycles).

Durability (rc2 Task 3): when ``PKCS11_CHECK_COUNTERS_DIR`` is set, the
first provider call self-registers this process (registry file + birth
token), and evidence flushes to a sidecar/journal pair every K calls, at
test-window boundaries, and at exit — all under this module's lock with a
dirty flag covering every evidence mutation. Without the env var every
durability entry point is inert. A sealed dir or an I/O failure raises
``CounterPersistenceError`` out of the recording call, blocking provider
entry rather than silently undercounting; a failed K flush rolls back
the just-admitted call, so a provider call that never ran leaves no
trace in the session either.
"""

from __future__ import annotations

import atexit
import json
import os
import warnings
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from threading import RLock, local
from typing import Any, Protocol

from pkcs11_check.core._counters_durability import (
    COUNTERS_ATTEMPT_ENV,
    COUNTERS_FLUSH_K_ENV,
    COUNTERS_ROLE_ENV,
    COUNTERS_UNIT_ENV,
    FLUSH_WINDOW_K,
    PROBE_PARENT_ENV,
    PROBE_SEQ_ENV,
    PROBE_SIDECAR_ENV,
    SIDECAR_SUFFIX,
    SPAWN_FILE_PREFIX,
    WAL_SEGMENT_INFIX,
    WAL_SEGMENT_SUFFIX,
    CounterPersistenceError,
    Registration,
    append_journal,
    birth_token_for_pid,
    durability_dir,
    probe_sidecar_identity_from_env,
    register_worker,
    write_probe_sidecar,
    write_sidecar_atomic,
)
from pkcs11_check.core._jsonl_append import AppendError, JsonlAppender, cached_pid
from pkcs11_check.core.counters_schema import (
    MAX_MECH_ID,
    UNKNOWN_MODULE,
    ensure_five_buckets,
    is_birth_token,
    is_lost_key,
    is_module_first_block,
    is_probe_seq,
    is_receipt,
    is_worker_uuid,
    mint_filename_nonce,
    mint_worker_uuid,
)

BUCKETS: tuple[str, ...] = ("test", "setup_teardown", "session_provisioning", "module_init")
DEFAULT_BUCKET = "session_provisioning"

CALL_COUNTERS_REPORT_TYPE = "CallCountersReport"
CALL_COUNTERS_PROPERTY = "pkcs11_call_counters"
ISOLATION_ENV = "PKCS11_CHECK_ISOLATION"
RUN_ID_ENV = "PKCS11_CHECK_RUN_ID"


class _ThreadState(local):
    """Per-thread counter attribution state (a region stack per thread)."""

    def __init__(self) -> None:
        self.regions: list[str] = []


_lock = RLock()
_state = _ThreadState()
_entry_counts: Counter[tuple[str, str, str]] = Counter()
_exit_counts: Counter[tuple[str, str, str, int]] = Counter()
#: Per-mechanism attribution (#87 item 1): parallel to the entry/exit
#: counters, keyed with the CKM int. A call contributes here only when its
#: mechanism was captured (mech=None stays unattributed), so these sums
#: reconcile as a SUBSET of the fn totals, never above. Admitted, rolled
#: back, snapshotted, flattened, and ingested alongside the plain keys.
_entry_mech_counts: Counter[tuple[str, str, str, int]] = Counter()
_exit_mech_counts: Counter[tuple[str, str, str, int, int]] = Counter()
_phase_name: str = DEFAULT_BUCKET
#: Keyed losses ``(accounting_parent_uuid, probe_seq)``: probes noted lost
#: with identity. Recovery removes the key; ``probes_lost()`` derives the
#: total as keyed + unkeyed so the two can never drift apart.
_lost_keys: set[tuple[str, int]] = set()
#: Unkeyed losses: notes without identity plus legacy scalar remainders.
#: Never heals (nothing to cancel against); sources dedupe at ingest.
_unkeyed_lost = 0
#: Ingested child-payload sources ``(parent_uuid, probe_seq)``: a repeat
#: ingest adds nothing (idempotent).
_ingested_sources: set[tuple[str, int]] = set()
#: Admitted-but-undurable evidence after a failed return/mutation checkpoint
#: (``{"checkpoint": kind, "unit": str, "attempt": int}``), else None. Entries
#: never set it (they roll back instead); it clears only when a sidecar flush
#: or journal append durably covers the retained evidence. A marker surviving
#: to session emission forces counter-specific incomplete. Fork children
#: inherit it like ``_dirty`` (their first covering flush clears it). No
#: sidecar leg exists by construction: a failed flush cannot persist a
#: marker to the file it failed to write, and a dead producer is already
#: structurally incomplete via its partial+lost records.
_persistence_pending: dict[str, Any] | None = None
_worker_uuid: str | None = None
_worker_uuid_pid: int | None = None
_registration: Registration | None = None
_registration_pid: int | None = None
_dirty = False
#: Whether something waits for a snapshot that the windows of the tests do not carry.
_only_in_snapshot = False
_pending_calls = 0
#: Effective sidecar flush cadence (None until first read, then cached for
#: the process; children inherit via env, so a normal run is consistent).
_flush_k_cache: int | None = None
#: Own-pid birth token cache: (pid, token). A birth id never changes for
#: a live pid, so re-reading /proc per flush is pure waste; the pid key
#: keeps fork children correct (they recompute), and ``reset_for_tests``
#: clears it. Only for OUR pid -- liveness checks on OTHER pids must read
#: fresh (a dead pid's None must never be served after pid reuse).
_birth_token_cache: tuple[int, int | None] | None = None
#: Whether the probe-slot degraded-mode warning already fired this process.
_probe_flush_warned = False
#: Live WAL sink for WAL-role registrations (None otherwise). Fork
#: children re-register with a fresh sink, never reusing this fd (the
#: registration pid guard routes them there).
_wal_sink: WalSink | None = None
#: Roles that journal every unit (D1); all other registered roles keep
#: K-window snapshots, and probe children use slots.
_WAL_ROLES = ("unit", "retry", "confirmation")
#: Whether the WAL degraded-mode warnings already fired this process.
_wal_clear_warned = False
_wal_covered_warned = False
_wal_rotation_warned = False
#: Set after a failed windows-journal append: the next append heals the torn
#: tail with a newline prefix so the superset window parses (M3).
_journal_heal_newline = False
#: (child uuid, seq) pairs absorbed via sidecar fallback, pending delete.
#: Persisted with the checkpoint (same flush as the absorbed counts), so a
#: parent death between fallback persistence and sidecar deletion suppresses
#: the retained orphan instead of double-folding it (codex RC4-R1-2).
#: Distinct from ``_receipts`` (claimed folds with detail rows); consumed
#: pairs never earn rows.
_consumed_probes: set[tuple[str, int]] = set()
_receipts: set[tuple[str, int]] = set()
#: Launched probe children ``{"probe_seq", "slot", "pid", "birth_token?"}``,
#: in spawn order. Durable (flushed at spawn): postmortem collection
#: defers while any entry is unflushed with a live writer, so a first
#: flush landing between passes cannot fold into a retry whose counts
#: first-wins already discarded (#88R22-4). Absorbs prune by seq.
_spawned_children: list[dict[str, Any]] = []
#: Admitted folded-probe sidecar digests ``{(child_uuid, probe_seq): sha256}``:
#: the exact sidecar bytes each folded exit coverage was written against,
#: attested by the session emitter (#88R44-G7). In-memory only (the emitter
#: runs in the ingesting process); a crash before emission attests nothing.
_folded_probe_digests: dict[tuple[str, int], str] = {}
_probe_seq = 0
_inprog_entry: Counter[tuple[str, str, str]] = Counter()
_inprog_exit: Counter[tuple[str, str, str, int]] = Counter()
_inprog_entry_mech: Counter[tuple[str, str, str, int]] = Counter()
_inprog_exit_mech: Counter[tuple[str, str, str, int, int]] = Counter()
_journal_len = 0
_atexit_installed = False


def _get_worker_uuid_locked() -> str:
    """Mint-or-return the producer identity; caller must hold ``_lock``."""
    global _worker_uuid, _worker_uuid_pid
    pid = cached_pid()
    if _worker_uuid is None or _worker_uuid_pid != pid:
        _worker_uuid = mint_worker_uuid()
        _worker_uuid_pid = pid
    return _worker_uuid


def get_worker_uuid() -> str:
    """Return the process-scoped producer identity, minting it once (Task 1 helper).

    Allocation only: no filesystem or registry I/O happens here (durable
    registration is Task 3). Fork-safe via a pid guard -- a forked child that
    never minted mints its own, and a child inheriting a minted value remints
    on first use, so two processes never share an identity.
    """
    with _lock:
        return _get_worker_uuid_locked()


def _current_bucket_locked() -> str:
    """Return the active bucket; caller must hold ``_lock`` for the phase read."""
    if _state.regions:
        return _state.regions[-1]
    return _phase_name


def current_bucket() -> str:
    """Return the calling thread's innermost region, else the global phase."""
    if _state.regions:
        return _state.regions[-1]
    with _lock:
        return _phase_name


def _uses_wal_locked() -> bool:
    """Whether this process persists per-unit WAL lines. Holds ``_lock``."""
    return (
        _registration is not None
        and _registration_pid == cached_pid()
        and _registration.role in _WAL_ROLES
    )


def _open_wal_sink_locked(registration: Registration) -> WalSink:
    """Create the WAL sink for a fresh registration. Holds ``_lock``."""
    name = registration.sidecar_path.name
    stem = name[: -len(SIDECAR_SUFFIX)] if name.endswith(SIDECAR_SUFFIX) else name
    try:
        return WalSink(
            directory=registration.sidecar_path.parent,
            stem=stem,
            units_cap=WAL_SEGMENT_UNITS_CAP,
            bytes_cap=WAL_SEGMENT_BYTES_CAP,
        )
    except OSError as exc:
        raise CounterPersistenceError(f"cannot open WAL for {stem}: {exc}") from exc


def _ensure_registered_locked() -> Registration | None:
    """Register this process when durability is engaged; caller holds ``_lock``.

    Returns the registration, or None when disengaged. A forked child
    (pid mismatch) re-registers with a fresh identity and fresh evidence
    files, never touching the parent's. Raises ``CounterPersistenceError``
    when sealed or on invalid identity inputs / I/O failure.
    """
    global _registration, _registration_pid, _atexit_installed, _wal_sink
    global _journal_len, _pending_calls, _unkeyed_lost, _dirty, _persistence_pending
    global _wal_covered_warned
    root = durability_dir()
    if root is None:
        return None
    # Resolve the flush cadence on every engaged call, before any evidence
    # is admitted: a garbage setting must warn (or raise, under -W error)
    # before admission, never after, or a warnings-as-errors run would keep
    # phantom counts for a provider call that never ran (codex R1). Cached,
    # so the steady state costs one global read.
    _effective_flush_k_locked()
    pid = cached_pid()
    if _registration is not None and _registration_pid == pid:
        return _registration
    attempt_raw = os.environ.get(COUNTERS_ATTEMPT_ENV, "0")
    try:
        attempt = int(attempt_raw)
    except ValueError:
        raise CounterPersistenceError(f"invalid {COUNTERS_ATTEMPT_ENV}: {attempt_raw!r}") from None
    if _registration is not None:
        # Fork (M6): a fresh lineage. Accumulated evidence state resets
        # (the parent owns the pre-fork evidence and publishes it); the
        # parent's sink closes, never reused across the fork. Keyed
        # losses stay (identities dedup); the unkeyed scalar resets
        # with the rest (a kept scalar would double-count).
        _inprog_entry.clear()
        _inprog_exit.clear()
        _inprog_entry_mech.clear()
        _inprog_exit_mech.clear()
        _journal_len = 0
        _pending_calls = 0
        _spawned_children.clear()
        _receipts.clear()
        _consumed_probes.clear()
        _unkeyed_lost = 0
        _persistence_pending = None
        _dirty = False
        if _wal_sink is not None:
            _wal_sink.close()
            _wal_sink = None
    registration = register_worker(
        root,
        run_id=os.environ.get(RUN_ID_ENV, ""),
        unit=os.environ.get(COUNTERS_UNIT_ENV, "") or "<in-process>",
        attempt=attempt,
        role=os.environ.get(COUNTERS_ROLE_ENV, "") or "unit",
        isolation=os.environ.get(ISOLATION_ENV, "") or "unknown",
        worker_uuid=_get_worker_uuid_locked(),
        pid=pid,
    )
    _registration = registration
    _registration_pid = pid
    if not _atexit_installed:
        _atexit_installed = True
        atexit.register(_exit_flush)
    if registration.role in _WAL_ROLES:
        try:
            _wal_sink = _open_wal_sink_locked(registration)
        except CounterPersistenceError as exc:
            # Degrade to snapshot-carried admissions (warn once): the
            # provider keeps running exactly (K=1 snapshots) while the
            # WAL is unavailable, instead of blocking on a sick sink.
            _wal_sink = None
            if not _wal_covered_warned:
                _wal_covered_warned = True
                warnings.warn(
                    f"WAL unavailable ({exc}); snapshots carry evidence",
                    UserWarning,
                    stacklevel=2,
                )
    try:
        _flush_locked()
    except CounterPersistenceError:
        # H1: no line lands before a snapshot does. Block entries until
        # one does: the next entry retries the flush in recovery.
        _set_pending_locked("entry")
        raise
    return registration


def ensure_registered() -> dict[str, Any] | None:
    """Register this process when durability is engaged; return its identity.

    Returns None when disengaged. Raises ``CounterPersistenceError`` when
    sealed or on I/O failure (provider entry stays blocked).
    """
    with _lock:
        registration = _ensure_registered_locked()
        return _registration_info_locked() if registration is not None else None


def _registration_info_locked() -> dict[str, Any] | None:
    """Return the current registration identity; caller must hold ``_lock``."""
    if _registration is None or _registration_pid != cached_pid():
        return None
    return {
        "worker_uuid": _registration.worker_uuid,
        "pid": _registration.pid,
        "run_id": _registration.run_id,
        "unit": _registration.unit,
        "attempt": _registration.attempt,
        "role": _registration.role,
        "registry_path": str(_registration.registry_path),
        "sidecar_path": str(_registration.sidecar_path),
        "journal_path": str(_registration.journal_path),
    }


def registration_info() -> dict[str, Any] | None:
    """Return the current registration identity, or None (no side effects)."""
    with _lock:
        return _registration_info_locked()


def _own_birth_token_locked() -> int | None:
    """Own-pid birth token, cached per pid. Caller holds ``_lock``.

    Only non-``None`` tokens are cached: a ``None`` (transient fault)
    must be re-read next flush rather than served stale.
    """
    global _birth_token_cache
    pid = cached_pid()
    if _birth_token_cache is not None and _birth_token_cache[0] == pid:
        return _birth_token_cache[1]
    token = birth_token_for_pid(pid)
    if token is not None:
        _birth_token_cache = (pid, token)
    return token


WAL_SEGMENT_UNITS_CAP = 4096
WAL_SEGMENT_BYTES_CAP = 1 << 20


def wal_segment_name(stem: str, index: int) -> str:
    """Segment file name for a producer ``stem`` and rotation ``index``."""
    return f"{stem}{WAL_SEGMENT_INFIX}{index}{WAL_SEGMENT_SUFFIX}"


class EvidenceSink(Protocol):
    """Persistence backend for admitted evidence units.

    ``WalSink`` appends per-unit lines; the snapshot backend keeps
    today's windowed snapshots. Callers hold ``_lock``; implementations
    must never lock. ``persist`` raising :class:`CounterPersistenceError`
    drives the existing rollback/pending machinery unchanged.
    """

    def persist(
        self, kind: str, fields: Mapping[str, Any], epoch: int, *, calls: int = 1
    ) -> None: ...
    def close(self) -> None: ...


_WAL_HOT_KINDS = frozenset({"entry", "exit"})
_WAL_BULK_KINDS = frozenset({"ingest", "lost", "spawn"})
_WAL_KINDS = _WAL_HOT_KINDS | _WAL_BULK_KINDS
_WAL_RESERVED_FIELDS = frozenset({"seq", "epoch", "kind"})
_WAL_HOT_FIELDS = frozenset({"module", "bucket", "fn", "mech", "rv"})


class WalSink(EvidenceSink):
    """Append-only per-unit WAL segments (fast K-1 path).

    One JSON line per admitted unit; snapshots stay pure checkpoints
    written by the caller. Rotation at the unit/byte caps. A failed
    append that wrote partial bytes poisons the tail: further appends
    raise until :meth:`note_snapshot` records a checkpoint past the
    poisoned seq (zero-byte failures reuse the seq, no poison).
    """

    def __init__(
        self,
        *,
        directory: Path | str,
        stem: str,
        units_cap: int = WAL_SEGMENT_UNITS_CAP,
        bytes_cap: int = WAL_SEGMENT_BYTES_CAP,
    ) -> None:
        self._directory = Path(directory)
        self._stem = stem
        self._units_cap = units_cap
        self._bytes_cap = bytes_cap
        self._segment_index = 0
        self._appender = JsonlAppender(self._segment_path(0))
        self._next_seq = 0
        self._seg_units = 0
        self._seg_bytes = 0
        self._poison_seq: int | None = None
        self._seg_starts: dict[int, int] = {0: 0}
        self._prefix_cache: dict[tuple[Any, ...], str] = {}

    @property
    def poisoned(self) -> bool:
        """Whether the tail is poisoned (a checkpoint must land first)."""
        return self._poison_seq is not None

    @property
    def committed_seq(self) -> int:
        """Highest contiguously durable seq (-1 when nothing landed)."""
        return self._next_seq - 1

    @property
    def coverage_seq(self) -> int:
        """Count covered for a snapshot taken now (past any poison).

        Marks count covered seqs ``[0, mark)`` (zero snapshot: 0);
        replay starts at the mark.
        """
        if self._poison_seq is not None:
            return self._poison_seq + 1
        return self._next_seq

    def persist(self, kind: str, fields: Mapping[str, Any], epoch: int, *, calls: int = 1) -> None:
        """Append one unit line. ``calls`` is accepted for the protocol."""
        if self._poison_seq is not None:
            raise CounterPersistenceError(
                f"WAL tail poisoned at seq {self._poison_seq}: snapshot required"
            )
        line = self._encode(kind, fields, self._next_seq, epoch)
        try:
            written = self._appender.append_line(line)
        except AppendError as exc:
            if exc.bytes_written > 0:
                self._poison_seq = self._next_seq
            raise CounterPersistenceError(f"WAL append failed: {exc}") from exc
        self._next_seq += 1
        self._seg_units += 1
        self._seg_bytes += written

    def rotation_due(self) -> bool:
        """Whether the current segment reached either rotation cap."""
        return self._seg_units >= self._units_cap or self._seg_bytes >= self._bytes_cap

    def rotate(self) -> None:
        """Open the next segment. Refuses while poisoned (snapshot first).

        Opens the new segment before closing the old one: a failed
        rotation leaves the sink appending to the current segment
        instead of stranding it on a closed fd.
        """
        if self._poison_seq is not None:
            raise CounterPersistenceError("WAL poisoned: snapshot required before rotation")
        fresh = JsonlAppender(self._segment_path(self._segment_index + 1))
        self._appender.close()
        self._segment_index += 1
        self._seg_starts[self._segment_index] = self._next_seq
        self._appender = fresh
        self._seg_units = 0
        self._seg_bytes = 0

    def checkpoint_clear(self, mark: int) -> None:
        """Delete segments fully below ``mark`` (never the current one).

        A segment sitting entirely at or below the mark is debris the
        mark proves, never a conflict (L1): the first failed delete
        stops the sweep (warn once; the next checkpoint retries), so
        the survivors stay a contiguous run instead of a gappy index
        set that would read as a conflict. The open segment is always
        kept (deleting it would strand the appender on an unlinked
        file).
        """
        global _wal_clear_warned
        for index in sorted(self._seg_starts):
            if index >= self._segment_index:
                continue
            next_start = self._seg_starts.get(index + 1, self._next_seq)
            if next_start > mark:
                continue
            try:
                self._segment_path(index).unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                if not _wal_clear_warned:
                    _wal_clear_warned = True
                    warnings.warn(
                        f"WAL checkpoint clear failed for {self._stem}: {exc}; "
                        "covered segments retained",
                        UserWarning,
                        stacklevel=2,
                    )
                break
            self._seg_starts.pop(index, None)

    def note_snapshot(self, wal_seq: int) -> None:
        """Record a checkpoint covering ``[0, wal_seq)``.

        Clears poison strictly below the mark and resumes the stream
        past it: a retried line must take a fresh seq, or the mark
        would swallow it as covered. Clearing rotates to a fresh
        segment (M1(e)): the torn tail stays the physical end of its
        segment, never glued onto a retried line. If the rotation
        fails the sink stays poisoned and the caller retries later.
        """
        if self._poison_seq is not None and wal_seq > self._poison_seq:
            poisoned_at = self._poison_seq
            self._poison_seq = None
            self._next_seq = max(self._next_seq, wal_seq)
            try:
                self.rotate()
            except (CounterPersistenceError, OSError) as exc:
                self._poison_seq = poisoned_at
                raise CounterPersistenceError(f"WAL rotation failed after poison: {exc}") from exc

    def close(self) -> None:
        self._appender.close()

    def _segment_path(self, index: int) -> Path:
        return self._directory / wal_segment_name(self._stem, index)

    def _encode(self, kind: str, fields: Mapping[str, Any], seq: int, epoch: int) -> str:
        if kind not in _WAL_KINDS:
            raise ValueError(f"unknown WAL kind: {kind!r}")
        if kind in _WAL_HOT_KINDS:
            return self._encode_hot(kind, fields, seq, epoch)
        record: dict[str, Any] = {"seq": seq, "epoch": epoch, "kind": kind}
        for key, value in fields.items():
            if key in _WAL_RESERVED_FIELDS:
                raise ValueError(f"WAL field {key!r} collides with a reserved name")
            record[key] = value
        return json.dumps(record)

    def _encode_hot(self, kind: str, fields: Mapping[str, Any], seq: int, epoch: int) -> str:
        try:
            module = fields["module"]
            bucket = fields["bucket"]
            fn = fields["fn"]
        except KeyError as exc:
            raise ValueError(f"WAL {kind} line misses required field: {exc}") from exc
        has_rv = "rv" in fields
        if kind == "entry" and has_rv:
            raise ValueError("WAL entry line must not carry rv")
        if kind == "exit" and not has_rv:
            raise ValueError("WAL exit line misses required field: 'rv'")
        for field in fields:
            if field not in _WAL_HOT_FIELDS:
                extra = sorted(set(fields) - _WAL_HOT_FIELDS)
                raise ValueError(f"WAL {kind} line has unexpected fields: {extra}")
        mech = fields.get("mech")
        key = (kind, module, bucket, fn, mech)
        prefix = self._prefix_cache.get(key)
        if prefix is None:
            static: dict[str, Any] = {
                "kind": kind,
                "module": module,
                "bucket": bucket,
                "fn": fn,
            }
            if mech is not None:
                static["mech"] = mech
            prefix = json.dumps(static)[1:-1]
            self._prefix_cache[key] = prefix
        line = f'{{"seq":{seq},"epoch":{epoch},{prefix}'
        if has_rv:
            rv = fields["rv"]
            if type(rv) is not int:
                raise ValueError(f"WAL {kind} line rv must be int, got {type(rv).__name__}")
            line += f',"rv":{rv}'
        return line + "}"


def _flush_locked() -> None:
    """Write the in-progress snapshot; caller holds ``_lock`` (whole-transaction).

    No-op unless registered in this pid. Raises ``CounterPersistenceError``
    on I/O failure (the old sidecar stays intact; dirty stays set so the
    evidence is retried by the next flush). A successful write covers every
    retained kind, so it also clears the pending-persistence marker. On WAL
    roles the snapshot doubles as the WAL checkpoint: it stamps the marks
    and clears covered segments (preflight snapshots carry no marks).
    """
    global _dirty, _pending_calls, _persistence_pending, _only_in_snapshot
    if _registration is None or _registration_pid != cached_pid():
        return
    if durability_dir() is None:
        return
    sink = _wal_sink if _uses_wal_locked() else None
    wal_mark: int | None = None
    payload = {
        "worker_uuid": _registration.worker_uuid,
        "run_id": _registration.run_id,
        "unit": _registration.unit,
        "attempt": _registration.attempt,
        "pid": _registration.pid,
        # Attribution stamp for registryless adoption (robustness N1):
        # a torn registry with a surviving sidecar recovers these.
        "role": _registration.role,
        "isolation": _registration.isolation,
        "journal_seq": _journal_len,
        # Live refs are safe: the lock is held and _serialize never mutates.
        "in_progress": _serialize(
            _inprog_entry,
            _inprog_exit,
            _inprog_entry_mech,
            _inprog_exit_mech,
        ),
        "receipts": [{"worker_uuid": uuid, "probe_seq": seq} for uuid, seq in sorted(_receipts)],
        "consumed_probes": [
            {"worker_uuid": uuid, "probe_seq": seq} for uuid, seq in sorted(_consumed_probes)
        ],
        "probes_lost": len(_lost_keys) + _unkeyed_lost,
        "lost_keys": [
            {"parent_uuid": parent, "probe_seq": seq} for parent, seq in sorted(_lost_keys)
        ],
    }
    # Birth bind for verified liveness (#88R31-4): the barrier's
    # unreadable-registry fallback verifies (pid, birth) against the
    # live process. Omitted when unverifiable (macOS), so legacy
    # shapes stay byte-identical there; the fallback then refuses
    # instead of deferring (identity unprovable).
    birth = _own_birth_token_locked()
    if birth is not None:
        payload["birth_token"] = birth
    if _spawned_children:
        payload["spawned_children"] = [dict(entry) for entry in _spawned_children]
    if sink is not None:
        wal_mark = sink.coverage_seq
        payload["wal_seq"] = wal_mark
    write_sidecar_atomic(_registration.sidecar_path, payload)
    if sink is not None:
        assert wal_mark is not None
        sink.note_snapshot(wal_mark)
        sink.checkpoint_clear(wal_mark)
    _dirty = False
    _only_in_snapshot = False
    _pending_calls = 0
    # This flush covered every retained kind (counts, receipts, loss scalar).
    _persistence_pending = None


def flush_counters() -> bool:
    """Flush the in-progress snapshot when dirty; return whether it wrote.

    Never registers (best-effort persistence, no side effects beyond the
    sidecar): False when disengaged, unregistered, fork-guarded, or clean.
    Raises ``CounterPersistenceError`` on I/O failure.
    """
    with _lock:
        if durability_dir() is None:
            return False
        if _registration is None or _registration_pid != cached_pid():
            return False
        if not _dirty:
            return False
        _flush_locked()
        return True


def _exit_flush() -> None:
    """Best-effort exit flush for the atexit backstop (loud, never raises)."""
    try:
        with _lock:
            if durability_dir() is None:
                return
            if _registration is None or _registration_pid != cached_pid():
                return
            if not _dirty:
                return
            _flush_locked()
    except CounterPersistenceError as exc:
        warnings.warn(f"call-counter exit flush failed: {exc}", UserWarning, stacklevel=2)


def _effective_flush_k_locked() -> int:
    """Return the cached sidecar flush cadence; caller holds ``_lock``.

    Split out so the hot path adds no lock acquisition (ingest holds
    the counters lock exactly once per transaction); external callers
    use :func:`effective_flush_k`, which takes it. Same global lock
    either way, so the garbage warning fires exactly once per process
    even under threads.
    """
    global _flush_k_cache
    if _flush_k_cache is not None:
        return _flush_k_cache
    raw = os.environ.get(COUNTERS_FLUSH_K_ENV, "").strip()
    if not raw:
        _flush_k_cache = FLUSH_WINDOW_K
        return _flush_k_cache
    try:
        parsed = int(raw)
    except ValueError:
        parsed = 0
    if parsed < 1:
        warnings.warn(
            f"invalid {COUNTERS_FLUSH_K_ENV}={raw!r}: expected a positive int; "
            "falling back to 1 (exact)",
            UserWarning,
            stacklevel=2,
        )
        # Deliberately the literal 1, not the default: a typo must
        # err toward more evidence, never less.
        _flush_k_cache = 1
        return _flush_k_cache
    _flush_k_cache = parsed
    return _flush_k_cache


def effective_flush_k() -> int:
    """Return the sidecar flush cadence for this process (cached).

    ``PKCS11_CHECK_COUNTERS_FLUSH_K`` sets how many evidence units
    accumulate before a SnapshotSink (preflight) sidecar snapshot
    persists; unset means ``FLUSH_WINDOW_K`` (1, exact). WAL roles
    ignore it (every unit journals); probe children pin to 1. Garbage
    (non-int, < 1) warns loudly once per process and falls back to 1 --
    the safe direction is exactness, and a perf-knob typo must not brick
    runs the way an identity typo must. Read once per process (children
    inherit via env); ``reset_for_tests`` clears the cache.
    """
    with _lock:
        return _effective_flush_k_locked()


def _probe_slot_seq() -> int | None:
    """Return this probe child's assigned seqno, else None. Holds ``_lock``."""
    try:
        seq = int(os.environ.get(PROBE_SEQ_ENV, ""))
    except (TypeError, ValueError):
        return None
    return seq if seq >= 0 else None


def _flush_probe_slot_locked() -> None:
    """Persist flattened counters to the assigned probe slot. Holds ``_lock``.

    Best-effort by design: counter plumbing must never break provider
    stimulus, so a failure warns once per process and keeps counting in
    memory (the exit coverage write still folds via TMPDIR). Called on
    every mark (pinned 1), so a persistently broken slot is retried on
    every change until one lands.
    """
    global _probe_flush_warned
    slot = os.environ.get(PROBE_SIDECAR_ENV, "")
    seq = _probe_slot_seq()
    if not slot or seq is None:
        return
    try:
        write_probe_sidecar(
            slot,
            worker_uuid=get_worker_uuid(),
            probe_seq=seq,
            counters=flatten_current(),
            lost_keys=[
                {"parent_uuid": uuid, "probe_seq": seq_no} for uuid, seq_no in sorted(_lost_keys)
            ]
            or None,
            identity=probe_sidecar_identity_from_env(os.environ),
            finalized=False,
            probes_lost=probes_lost(),
            pid=cached_pid(),
            birth=_own_birth_token_locked(),
        )
    except (OSError, TypeError, ValueError) as exc:
        if not _probe_flush_warned:
            _probe_flush_warned = True
            try:
                warnings.warn(
                    f"probe sidecar slot unwritable ({slot}): {exc}; counting continues in memory",
                    UserWarning,
                    stacklevel=2,
                )
            except Warning:
                # Best-effort stays best-effort even under -W error:
                # stimulus must flow. The degradation stays visible as
                # a missing sidecar (parent notes the loss).
                pass


def _mark_dirty_locked(calls: int = 0) -> None:
    """Mark evidence mutated. Holds ``_lock``.

    WAL roles persist per admission and only need the dirty flag here
    (snapshots checkpoint at rotation/exit); other registered roles
    keep the K window; probe children flush their slot on every mark
    (pinned 1: probes are where crashes are designed to happen).
    """
    global _dirty, _pending_calls
    _dirty = True
    if _registration is not None and _registration_pid == cached_pid():
        if _registration.role not in _WAL_ROLES:
            _pending_calls += calls
            if _pending_calls >= _effective_flush_k_locked():
                _flush_locked()
    elif os.environ.get(PROBE_SIDECAR_ENV):
        # Disengaged probe child with an assigned slot: persist the
        # flattened snapshot on every mark, so a mid-run kill leaves
        # foldable evidence (fw#73 lost-probe recovery). The slot
        # is read fresh every mark (never cached): a fork child unsets
        # it and must stop flushing immediately. A leaked slot in a
        # registered process is ignored: the registration wins.
        _flush_probe_slot_locked()


def _warn_wal_covered_once(detail: str) -> None:
    """Voice a WAL fault the snapshots absorbed (once per process)."""
    global _wal_covered_warned
    if _wal_covered_warned:
        return
    _wal_covered_warned = True
    warnings.warn(
        f"WAL {detail}; snapshots cover the evidence",
        UserWarning,
        stacklevel=2,
    )


def _persist_unit_locked(kind: str, fields: dict[str, Any], *, covered_proceed: bool) -> None:
    """Persist one WAL line, checkpointing and retrying once. Holds ``_lock``.

    WAL roles only; callers route other roles elsewhere. The append is
    the commit point (H2): on failure a best-effort checkpoint lands
    (clearing any poison past its mark). ``covered_proceed`` (post-commit
    records only: the provider already ran, so the unit must be retained)
    then returns without retrying when the checkpoint landed -- the
    snapshot carries the unit, and a retry would count it twice (F2);
    otherwise the line retries once with a fresh seq. Entries always
    raise on a failed retry (D2: a call that never ran must never be
    admitted). Without a sink (creation failed at registration) the
    snapshot carries the unit instead.
    """
    global _dirty, _only_in_snapshot
    _dirty = True
    if kind in ("lost", "spawn"):
        _only_in_snapshot = True
    sink = _wal_sink if _uses_wal_locked() else None
    if sink is None:
        _flush_locked()
        return
    try:
        sink.persist(kind, fields, _journal_len)
        return
    except CounterPersistenceError:
        pass
    checkpoint_ok = True
    try:
        _flush_locked()
    except CounterPersistenceError:
        checkpoint_ok = False
    if covered_proceed and checkpoint_ok:
        _warn_wal_covered_once("append failed")
        return
    sink.persist(kind, fields, _journal_len)
    _warn_wal_covered_once("append failed once, retry landed")


def _absorb_rotation_locked() -> None:
    """Rotate and checkpoint when the segment hit its caps. Holds ``_lock``.

    WAL roles only, called after admission: the checkpoint's mark must
    cover a snapshot that already contains the just-persisted line,
    never one admitted after it. Failures after the append never raise
    (H2): they warn once and the rotation defers to a later admission,
    because no evidence is lost.
    """
    global _wal_rotation_warned
    sink = _wal_sink if _uses_wal_locked() else None
    if sink is None or not sink.rotation_due():
        return
    try:
        if sink.poisoned:
            _flush_locked()
        sink.rotate()
        _flush_locked()
    except (CounterPersistenceError, OSError) as exc:
        if not _wal_rotation_warned:
            _wal_rotation_warned = True
            warnings.warn(
                f"WAL rotation deferred ({exc}); retrying on a later admission",
                UserWarning,
                stacklevel=2,
            )
        return


def _unadmit(counter: Counter[Any], key: Any) -> None:
    """Remove one just-admitted count, dropping keys that were absent (holds ``_lock``)."""
    counter[key] -= 1
    if counter[key] <= 0:
        counter.pop(key, None)


@contextmanager
def _rollback_admission(
    entry_key: tuple[str, str, str] | None,
    exit_key: tuple[str, str, str, int] | None,
    entry_mech_key: tuple[str, str, str, int] | None = None,
) -> Iterator[None]:
    """Roll back just-admitted counts if the dirty-mark flush fails (holds ``_lock``).

    Entries only: the provider never ran, so unadmitting is honest. Returns,
    direct calls, and ingests must NOT use this guard (their traffic already
    happened); they retain and mark pending instead. The caller admits the
    counts first, then marks dirty inside this guard: a
    ``CounterPersistenceError`` from the K-boundary flush decrements exactly
    the just-admitted counts (global and in-progress alike) and restores the
    pending window, while ``_dirty`` stays set so the earlier evidence is
    retried by the next flush. When earlier units were already pending
    (only at K>1 -- K=1 returns the window to zero after every mark),
    the failure additionally marks persistence pending: the retained
    window is real admitted traffic the sidecar lacks, so the
    status must say so, and later entries block up front in
    recovery instead of admitting, failing, and rolling back per
    boundary. The error re-raises: the provider call never
    ran (the record precedes it), so the session must not show it either.
    Anything other than the persistence error propagates with the admission
    kept. Read under the same lock hold as the admission, so no other thread
    can interleave a counter mutation between the two.
    """
    global _pending_calls
    pending_before = _pending_calls
    admitted_inprog = _registration is not None
    try:
        yield
    except CounterPersistenceError:
        _pending_calls = pending_before
        if entry_key is not None:
            _unadmit(_entry_counts, entry_key)
            if admitted_inprog:
                _unadmit(_inprog_entry, entry_key)
        if exit_key is not None:
            _unadmit(_exit_counts, exit_key)
            if admitted_inprog:
                _unadmit(_inprog_exit, exit_key)
        if entry_mech_key is not None:
            _unadmit(_entry_mech_counts, entry_mech_key)
            if admitted_inprog:
                _unadmit(_inprog_entry_mech, entry_mech_key)
        if pending_before > 0:
            _set_pending_locked("entry")
        raise


def _set_pending_locked(checkpoint: str) -> None:
    """Mark admitted evidence undurable after a failed checkpoint. Holds ``_lock``.

    ``checkpoint`` is the failed kind (``"return"``, ``"direct"``,
    ``"ingest"``, ``"note"``, ``"entry"``). Entries call this only when
    earlier units were already pending (K>1): the just-admitted entry
    rolls back (the provider never ran), but the retained earlier
    window must still block the provider until the writer heals.
    Every other record path calls it when its flush fails, keeping
    the real traffic admitted. No-op when unregistered (an
    unregistered mark never attempts a flush, so nothing failed).
    """
    global _persistence_pending
    if _registration is None:
        return
    _persistence_pending = {
        "checkpoint": checkpoint,
        "unit": _registration.unit,
        "attempt": _registration.attempt,
    }


def _recover_pending_locked() -> None:
    """Retry persistence for marked evidence; block while undurable. Holds ``_lock``.

    Entry-only pre-check (call after ``_ensure_registered_locked``): a
    surviving marker retries the covering flush first, and while the writer
    is still broken the entry raises WITHOUT admitting, so the provider
    never runs on unrecordable evidence. A covering flush clears the marker
    (see :func:`_flush_locked`) and the entry proceeds. When the retry
    covers nothing (a flush that cannot write in this process), the entry
    stays blocked: fail closed, never silently unmarked.
    """
    if _persistence_pending is None:
        return
    try:
        _flush_locked()
    except CounterPersistenceError as exc:
        raise CounterPersistenceError(
            "counter persistence still failing; retained evidence undurable, "
            f"provider entry blocked: {exc}"
        ) from exc
    if _persistence_pending is not None:
        raise CounterPersistenceError(
            "counter persistence pending and unrecoverable in this process; provider entry blocked"
        )


@contextmanager
def _phase(name: str) -> Iterator[None]:
    """Set the process-global phase bucket, restoring the previous on exit.

    Internal: the pytest phase hooks attribute through this. Phases never
    nest (hooks are sequential), so a single global with save/restore
    suffices; worker threads inherit the phase, while a thread-local
    ``counted_bucket`` region still wins within its own thread.
    """
    if name not in BUCKETS:
        raise ValueError(f"unknown call-counter bucket: {name!r}")
    global _phase_name
    with _lock:
        previous = _phase_name
        _phase_name = name
    try:
        yield
    finally:
        with _lock:
            _phase_name = previous


@contextmanager
def counted_bucket(name: str) -> Iterator[None]:
    """Attribute this thread's calls in the body to ``name`` (a region).

    Regions nest per thread, restore on exit (even on exception), and win
    over the process-global phase within their own thread only; overlapping
    regions in other threads are isolated and cannot pop each other's frames.
    """
    if name not in BUCKETS:
        raise ValueError(f"unknown call-counter bucket: {name!r}")
    _state.regions.append(name)
    try:
        yield
    finally:
        _state.regions.pop()


def _resolve_bucket_locked(bucket: str | None) -> str:
    """Return the explicit bucket (validated) or the active one (holds ``_lock``)."""
    if bucket is not None:
        if bucket not in BUCKETS:
            raise ValueError(f"unknown call-counter bucket: {bucket!r}")
        return bucket
    return _current_bucket_locked()


def _resolve_module(module: str) -> str:
    """Return the module id, failing loud on a non-string (a caller bug, not wire data)."""
    if not isinstance(module, str):
        raise ValueError(f"invalid call-counter module: {module!r}")
    return module


def _resolve_mech(mech: int | None) -> int | None:
    """Return the CKM mechanism id, failing loud on a mistyped value.

    None means unattributed (not a mechanism call, or the struct was
    unreadable); bools, negatives, and above-64-bit ids are caller bugs,
    never wire data (a longer key would fail its whole block closed).
    """
    if mech is None:
        return None
    if not isinstance(mech, int) or isinstance(mech, bool) or mech < 0 or mech > MAX_MECH_ID:
        raise ValueError(f"invalid call-counter mechanism: {mech!r}")
    return mech


def record_call(
    fn: str,
    *,
    bucket: str | None = None,
    module: str = UNKNOWN_MODULE,
    mech: int | None = None,
) -> None:
    """Count one entry into the PKCS#11 function ``fn``.

    Attributed to ``bucket`` when given (validated like ``counted_bucket``),
    else to the calling thread's active bucket. ``module`` is the id bound to
    the handle the call passed through; the default ``""`` marks calls with
    no handle (never inferred to a real module). ``mech`` is the CKM int for
    mechanism calls (validated non-negative int); None leaves the call
    unattributed in ``by_mechanism`` (a subset of the fn totals). When
    durability is engaged the call self-registers first (raising
    ``CounterPersistenceError`` when sealed or on I/O failure, blocking
    provider entry) and recovers any pending-persistence marker (retrying
    the covering flush; while the writer is still broken the entry raises
    without admitting). WAL roles journal the entry line before admitting
    (nothing is admitted until the line lands, so a failed append needs
    no un-admit); other registered roles K-flush under a rollback guard
    (strong exception guarantee): the provider never ran, so the session
    must not show the call either.
    """
    module_id = _resolve_module(module)
    mech_id = _resolve_mech(mech)
    if bucket is not None and bucket not in BUCKETS:
        raise ValueError(f"unknown call-counter bucket: {bucket!r}")
    with _lock:
        target = _resolve_bucket_locked(bucket)
        _ensure_registered_locked()
        _recover_pending_locked()
        key = (module_id, target, fn)
        mech_key = (module_id, target, fn, mech_id) if mech_id is not None else None
        wal = _uses_wal_locked()
        lined = wal and _wal_sink is not None
        if lined:
            fields: dict[str, Any] = {"module": module_id, "bucket": target, "fn": fn}
            if mech_id is not None:
                fields["mech"] = mech_id
            _persist_unit_locked("entry", fields, covered_proceed=False)
        _entry_counts[key] += 1
        if _registration is not None:
            _inprog_entry[key] += 1
        if mech_key is not None:
            _entry_mech_counts[mech_key] += 1
            if _registration is not None:
                _inprog_entry_mech[mech_key] += 1
        if lined:
            _absorb_rotation_locked()
        else:
            with _rollback_admission(entry_key=key, exit_key=None, entry_mech_key=mech_key):
                if wal:
                    # Sinkless fallback: snapshot-carried (K=1-forced);
                    # a failed flush rolls the entry back.
                    _flush_locked()
                else:
                    _mark_dirty_locked(calls=1)


def record_return(
    fn: str,
    rv: int,
    *,
    bucket: str | None = None,
    module: str = UNKNOWN_MODULE,
    mech: int | None = None,
) -> None:
    """Count one return from ``fn`` with ``rv`` (same bucket rule as entry).

    Call sites that pair with :func:`record_call` must capture the bucket
    once at entry and pass it to both halves, so a mid-call bucket switch
    cannot land the entry and the RV in different buckets. The module halves
    must likewise match: entry and exit of one call always share a handle,
    and so must the mechanism halves. WAL roles journal the exit line on
    every return; other roles fill the K window like an entry. A failed
    flush RETAINS the just-admitted exit — the provider already returned,
    so rolling back would hide real traffic — marks the undurable
    evidence pending, and raises.
    """
    module_id = _resolve_module(module)
    mech_id = _resolve_mech(mech)
    if bucket is not None and bucket not in BUCKETS:
        raise ValueError(f"unknown call-counter bucket: {bucket!r}")
    with _lock:
        target = _resolve_bucket_locked(bucket)
        _ensure_registered_locked()
        key = (module_id, target, fn, rv)
        _exit_counts[key] += 1
        if _registration is not None:
            _inprog_exit[key] += 1
        if mech_id is not None:
            mech_key = (module_id, target, fn, rv, mech_id)
            _exit_mech_counts[mech_key] += 1
            if _registration is not None:
                _inprog_exit_mech[mech_key] += 1
        try:
            if _uses_wal_locked():
                fields: dict[str, Any] = {
                    "module": module_id,
                    "bucket": target,
                    "fn": fn,
                    "rv": rv,
                }
                if mech_id is not None:
                    fields["mech"] = mech_id
                _persist_unit_locked("exit", fields, covered_proceed=True)
                _absorb_rotation_locked()
            else:
                _mark_dirty_locked(calls=1)
        except CounterPersistenceError:
            _set_pending_locked("return")
            raise


def record_direct_call(
    fn: str,
    rv: int,
    *,
    bucket: str | None = None,
    module: str = UNKNOWN_MODULE,
    mech: int | None = None,
) -> None:
    """Count a call made outside the ``_call`` choke point (entry + exit together).

    Post-hoc counting: the provider already ran, so unlike :func:`record_call`
    a failed flush RETAINS both halves (rolling back would hide real traffic),
    marks the undurable evidence pending, and raises. Direct calls ride the
    snapshot only (no WAL line, so a crash can never strand half a call
    the provider already finished): every direct call forces a synchronous
    snapshot when registered.
    """
    module_id = _resolve_module(module)
    mech_id = _resolve_mech(mech)
    if bucket is not None and bucket not in BUCKETS:
        raise ValueError(f"unknown call-counter bucket: {bucket!r}")
    with _lock:
        target = _resolve_bucket_locked(bucket)
        _ensure_registered_locked()
        entry_key = (module_id, target, fn)
        exit_key = (module_id, target, fn, rv)
        _entry_counts[entry_key] += 1
        _exit_counts[exit_key] += 1
        if _registration is not None:
            _inprog_entry[entry_key] += 1
            _inprog_exit[exit_key] += 1
        if mech_id is not None:
            entry_mech_key = (module_id, target, fn, mech_id)
            exit_mech_key = (module_id, target, fn, rv, mech_id)
            _entry_mech_counts[entry_mech_key] += 1
            _exit_mech_counts[exit_mech_key] += 1
            if _registration is not None:
                _inprog_entry_mech[entry_mech_key] += 1
                _inprog_exit_mech[exit_mech_key] += 1
        try:
            _mark_dirty_locked(calls=1)
            if _registration is not None and _registration_pid == cached_pid():
                _flush_locked()
                _absorb_rotation_locked()
        except CounterPersistenceError:
            _set_pending_locked("direct")
            raise


def _serialize(
    entry: Counter[tuple[str, str, str]] | dict[tuple[str, str, str], int],
    exits: Counter[tuple[str, str, str, int]] | dict[tuple[str, str, str, int], int],
    entry_mech: Counter[tuple[str, str, str, int]] | dict[tuple[str, str, str, int], int],
    exit_mech: (
        Counter[tuple[str, str, str, int, int]] | dict[tuple[str, str, str, int, int], int]
    ),
) -> dict[str, Any]:
    """Render counters in the module-first shape (uniform-5 per module block).

    ``{total_calls, by_module{module: {calls, buckets}}}`` with exact totals
    at both levels; inner buckets keep the rc1 serialized contract, and
    every module block present carries all five bucket keys (zero buckets
    explicit as ``{"calls": 0, "by_fn": {}}``) while functions/RVs stay
    sparse. Functions with mechanism attribution carry
    ``by_mechanism{hex: {name, calls, by_rv}}`` (omitted when unattributed;
    a subset of the fn totals). An exit without an entry (a lone return)
    still opens its module map entry with zero calls, but the result fails
    validation; production return sites are always paired. Empty counters
    emit no module blocks at all (``{"total_calls": 0, "by_module": {}}``).
    """
    from pkcs11_check.raw.api import ckm_name
    from pkcs11_check.raw.rv import ckr_name

    by_module: dict[str, dict[str, Any]] = {}
    total = 0
    for (module, bucket, fn), calls in entry.items():
        if calls <= 0:
            continue
        total += calls
        module_block = by_module.setdefault(module, {"calls": 0, "buckets": {}})
        module_block["calls"] += calls
        bucket_block = module_block["buckets"].setdefault(bucket, {"calls": 0, "by_fn": {}})
        bucket_block["calls"] += calls
        bucket_block["by_fn"][fn] = {"calls": calls, "by_rv": {}}
    for (module, bucket, fn, rv), count in exits.items():
        if count <= 0:
            continue
        module_block = by_module.setdefault(module, {"calls": 0, "buckets": {}})
        by_fn = module_block["buckets"].setdefault(bucket, {"calls": 0, "by_fn": {}})["by_fn"]
        target = by_fn.setdefault(fn, {"calls": 0, "by_rv": {}})
        target["by_rv"][str(rv)] = {"name": ckr_name(rv), "count": count}
    for (module, bucket, fn, mech), calls in entry_mech.items():
        if calls <= 0:
            continue
        module_block = by_module.setdefault(module, {"calls": 0, "buckets": {}})
        by_fn = module_block["buckets"].setdefault(bucket, {"calls": 0, "by_fn": {}})["by_fn"]
        target = by_fn.setdefault(fn, {"calls": 0, "by_rv": {}})
        by_mech = target.setdefault("by_mechanism", {})
        by_mech[f"0x{mech:08x}"] = {"name": ckm_name(mech), "calls": calls, "by_rv": {}}
    for (module, bucket, fn, rv, mech), count in exit_mech.items():
        if count <= 0:
            continue
        module_block = by_module.setdefault(module, {"calls": 0, "buckets": {}})
        by_fn = module_block["buckets"].setdefault(bucket, {"calls": 0, "by_fn": {}})["by_fn"]
        target = by_fn.setdefault(fn, {"calls": 0, "by_rv": {}})
        mech_entry = target.setdefault("by_mechanism", {}).setdefault(
            f"0x{mech:08x}", {"name": ckm_name(mech), "calls": 0, "by_rv": {}}
        )
        mech_entry["by_rv"][str(rv)] = {"name": ckr_name(rv), "count": count}
    for module_block in by_module.values():
        module_block["buckets"] = ensure_five_buckets(module_block["buckets"])
    return {"total_calls": total, "by_module": by_module}


Snapshot = tuple[
    Counter[tuple[str, str, str]],
    Counter[tuple[str, str, str, int]],
    Counter[tuple[str, str, str, int]],
    Counter[tuple[str, str, str, int, int]],
]


def take_snapshot() -> Snapshot:
    """Return a detached copy of all counters for later ``diff_snapshots``."""
    with _lock:
        return (
            Counter(_entry_counts),
            Counter(_exit_counts),
            Counter(_entry_mech_counts),
            Counter(_exit_mech_counts),
        )


def diff_snapshots(before: Snapshot, after: Snapshot) -> dict[str, Any]:
    """Serialize the ``after - before`` delta in the module-first shape.

    Only positive deltas are reported; modules, functions, RVs, and
    mechanisms with no new calls in the window are omitted (sparse), while
    every module block present carries all five bucket keys (uniform-5,
    zero buckets explicit).
    """
    before_entry, before_exit, before_entry_mech, before_exit_mech = before
    after_entry, after_exit, after_entry_mech, after_exit_mech = after
    entry_delta = {
        key: after_entry[key] - before_entry[key]
        for key in after_entry
        if after_entry[key] - before_entry[key] > 0
    }
    exit_delta = {
        key: after_exit[key] - before_exit[key]
        for key in after_exit
        if after_exit[key] - before_exit[key] > 0
    }
    entry_mech_delta = {
        key: after_entry_mech[key] - before_entry_mech[key]
        for key in after_entry_mech
        if after_entry_mech[key] - before_entry_mech[key] > 0
    }
    exit_mech_delta = {
        key: after_exit_mech[key] - before_exit_mech[key]
        for key in after_exit_mech
        if after_exit_mech[key] - before_exit_mech[key] > 0
    }
    return _serialize(entry_delta, exit_delta, entry_mech_delta, exit_mech_delta)


def serialize_current() -> dict[str, Any]:
    """Serialize all counters recorded so far in the module-first shape."""
    with _lock:
        return _serialize(
            Counter(_entry_counts),
            Counter(_exit_counts),
            Counter(_entry_mech_counts),
            Counter(_exit_mech_counts),
        )


def flatten_current() -> list[list[str | int | None]]:
    """Flatten all counters to the child wire format.

    Rows are ``[module, fn, rv_or_None, count]`` with an optional fifth
    ``mech_or_None`` element (#87 item 1). Bucket attribution is dropped
    (the ingesting parent applies its own bucket); the module id is kept so
    absorbed traffic stays attributable and ``rv None`` marks entries that
    never returned. Sorted by module, then fn, then RV ascending with the
    unreturned row last per fn.
    """
    with _lock:
        entries: Counter[tuple[str, str]] = Counter()
        for (module, _bucket, fn), calls in _entry_counts.items():
            entries[(module, fn)] += calls
        exits: Counter[tuple[str, str, int]] = Counter()
        for (module, _bucket, fn, rv), count in _exit_counts.items():
            exits[(module, fn, rv)] += count
        entry_mech: Counter[tuple[str, str, int]] = Counter()
        for (module, _bucket, fn, mech), calls in _entry_mech_counts.items():
            entry_mech[(module, fn, mech)] += calls
        exit_mech: Counter[tuple[str, str, int, int]] = Counter()
        for (module, _bucket, fn, rv, mech), count in _exit_mech_counts.items():
            exit_mech[(module, fn, rv, mech)] += count
    # Group mech pools once: per-group dicts drain in ascending mech-id
    # order, so attribution is deterministic and linear in the rows.
    exit_pool: dict[tuple[str, str, int], dict[int, int]] = {}
    for (module, fn, rv, mech), count in exit_mech.items():
        if count > 0:
            group = exit_pool.setdefault((module, fn, rv), {})
            group[mech] = group.get(mech, 0) + count
    entry_pool: dict[tuple[str, str], dict[int, int]] = {}
    for (module, fn, mech), calls in entry_mech.items():
        if calls > 0:
            group = entry_pool.setdefault((module, fn), {})
            group[mech] = group.get(mech, 0) + calls
    typed: list[tuple[str, str, int | None, int, int | None]] = []
    # Paired halves share their mechanism (record_* contract), so a returned
    # call's mech is known exactly from its exit row; deduct it from the
    # entry pool so unreturned rows cannot inherit a returned call's mech.
    for (module, fn, rv), count in exits.items():
        remaining = count
        for mech in sorted(exit_pool.get((module, fn, rv), {})):
            use = min(exit_pool[(module, fn, rv)][mech], remaining)
            if use <= 0:
                continue
            typed.append((module, fn, rv, use, mech))
            exit_pool[(module, fn, rv)][mech] -= use
            entry_group = entry_pool.setdefault((module, fn), {})
            entry_group[mech] = entry_group.get(mech, 0) - use
            remaining -= use
        if remaining > 0:
            typed.append((module, fn, rv, remaining, None))
        entries[(module, fn)] -= count
    for (module, fn), unreturned in entries.items():
        if unreturned <= 0:
            continue
        remaining = unreturned
        for mech in sorted(entry_pool.get((module, fn), {})):
            use = min(entry_pool[(module, fn)][mech], remaining)
            if use <= 0:
                continue
            typed.append((module, fn, None, use, mech))
            entry_pool[(module, fn)][mech] -= use
            remaining -= use
        if remaining > 0:
            typed.append((module, fn, None, remaining, None))
    typed.sort(
        key=lambda item: (
            item[0],
            item[1],
            item[2] is None,
            item[2] or 0,
            item[4] is None,
            item[4] or 0,
        )
    )
    # The fifth element rides only when attributed: unattributed rows keep
    # the exact legacy 4-column bytes.
    return [
        [module, fn, rv, count] if mech is None else [module, fn, rv, count, mech]
        for module, fn, rv, count, mech in typed
    ]


def _parse_flat_rows(flat: Any) -> list[tuple[str, str, int | None, int, int | None]]:
    """Parse child wire-format rows (pure; garbage rows skipped, never raised)."""
    if not isinstance(flat, (list, tuple)):
        return []
    parsed: list[tuple[str, str, int | None, int, int | None]] = []
    for row in flat:
        if not isinstance(row, (list, tuple)):
            continue
        module: Any
        fn: Any
        rv: Any
        count: Any
        mech: Any = None
        if len(row) == 3:
            module = UNKNOWN_MODULE
            fn, rv, count = row[0], row[1], row[2]
        elif len(row) == 4:
            module, fn, rv, count = row[0], row[1], row[2], row[3]
        elif len(row) == 5:
            module, fn, rv, count, mech = row[0], row[1], row[2], row[3], row[4]
        else:
            continue
        if not isinstance(module, str):
            continue
        if not isinstance(fn, str) or not fn:
            continue
        if rv is not None and (not isinstance(rv, int) or isinstance(rv, bool) or rv < 0):
            continue
        if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            continue
        if mech is not None and (
            not isinstance(mech, int) or isinstance(mech, bool) or mech < 0 or mech > MAX_MECH_ID
        ):
            continue
        parsed.append((module, fn, rv, count, mech))
    return parsed


def _parse_lost_count(value: Any) -> int:
    """Return a propagated loss count, or 0 for garbage (never raises)."""
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        return 0
    return value


def _parse_receipts(value: Any) -> set[tuple[str, int]]:
    """Return the well-formed receipt keys from a payload value (never raises)."""
    if not isinstance(value, (list, tuple)):
        return set()
    keys: set[tuple[str, int]] = set()
    for entry in value:
        if is_receipt(entry):
            keys.add((entry["worker_uuid"], entry["probe_seq"]))
    return keys


def _parse_lost_keys(value: Any) -> set[tuple[str, int]]:
    """Return the well-formed lost keys from a payload value (never raises)."""
    if not isinstance(value, (list, tuple)):
        return set()
    keys: set[tuple[str, int]] = set()
    for entry in value:
        if is_lost_key(entry):
            keys.add((entry["parent_uuid"], entry["probe_seq"]))
    return keys


def _count_malformed_lost_keys(value: Any) -> int:
    """Count malformed lost-key items (each floors one unkeyed loss).

    Mirrors the probe-orphan reader: explicit null reads absent (the
    ingest parser's tolerance), a non-list field counts one corrupt
    blob, else each ill-formed item counts one. Never raises.
    """
    if value is None:
        return 0
    if not isinstance(value, (list, tuple)):
        return 1
    return sum(1 for entry in value if not is_lost_key(entry))


def _parse_ingest_source(value: Any) -> tuple[str, int] | None:
    """Return a well-formed ingest source ``(parent_uuid, probe_seq)``, else None."""
    if not isinstance(value, tuple) or len(value) != 2:
        return None
    parent, seq = value
    if not is_worker_uuid(parent) or not is_probe_seq(seq):
        return None
    assert isinstance(parent, str) and isinstance(seq, int)
    return (parent, seq)


def ingest_child_evidence(
    flat: Any,
    lost: Any = 0,
    receipts: Any = (),
    *,
    bucket: str | None = None,
    lost_keys: Any = (),
    source: Any = None,
    consumed_probe: Any = None,
) -> bool:
    """Merge one child's evidence atomically: counts + losses + receipts.

    ``consumed_probe`` is a validated ``(child_uuid, probe_seq)`` pair
    for a sidecar-fallback absorption: it lands in ``_consumed_probes``
    under the same lock acquisition, BEFORE any K auto-flush, so no
    checkpoint ever carries absorbed counts without their
    anti-double-fold proof (a parent death between the auto-flush and
    a later note would otherwise double-fold the retained orphan).
    Malformed rows, loss values, and receipts are ignored like any
    other garbage item; malformed lost keys instead floor unkeyed
    losses (each proves a loss without naming it, exactly what the
    unkeyed remainder means), so corrupt key metadata can never
    vanish silently (codex R7-F3).

    ONE atomic transaction under the counters lock (validate counts,
    propagated losses, keys, and receipt inserts, apply, mark dirty):
    checkpoints and flushes observe all-or-none. Returns True when the
    transaction applied, False when a repeated source dedups it away
    (#88R44-F5: callers admit side effects -- attestation digests --
    only on True, so a skipped re-ingest never advances proof past
    counts). Garbage-tolerant per item
    (a hostile row, loss value, key, or receipt never breaks the ingest);
    an explicitly unknown ``bucket`` raises ValueError like
    ``counted_bucket``. Keyed losses union (idempotent); the scalar covers
    the child's whole loss total, so the unkeyed remainder is
    ``max(0, scalar - len(keys))`` (identities win over an inconsistent
    scalar, fail closed toward incomplete), plus the malformed-key
    floor when no positive total was propagated (a positive total
    already includes every loss counted at write time). A well-formed
    ``source``
    ``(parent_uuid, probe_seq)`` makes repeat ingests of one payload a
    no-op (same source implies same payload); sourceless payloads always
    apply (no fresh-run vector re-ingests them). When durability is engaged
    the ingest self-registers first (raising ``CounterPersistenceError``
    when sealed) and K-flushes under the same acquisition. Unlike the
    ``record_*`` entry points, a failed K flush here does NOT roll back:
    child evidence is post-hoc real provider data, so it stays admitted
    (dirty, retried by the next flush) rather than undercounting calls that
    provably ran; the undurable evidence is marked pending instead.
    Loss-only and receipt-only ingests flush immediately (they count one
    window unit despite carrying zero calls).
    """
    global _unkeyed_lost, _receipts, _lost_keys
    if bucket is not None and bucket not in BUCKETS:
        raise ValueError(f"unknown call-counter bucket: {bucket!r}")
    parsed = _parse_flat_rows(flat)
    lost_count = _parse_lost_count(lost)
    receipt_keys = _parse_receipts(receipts)
    key_set = _parse_lost_keys(lost_keys)
    malformed_keys = _count_malformed_lost_keys(lost_keys)
    src = _parse_ingest_source(source)
    consumed_key = _parse_ingest_source(consumed_probe)
    with _lock:
        target = _resolve_bucket_locked(bucket)
        _ensure_registered_locked()
        if src is not None and src in _ingested_sources:
            return False
        for module, fn, rv, count, mech in parsed:
            _entry_counts[(module, target, fn)] += count
            if _registration is not None:
                _inprog_entry[(module, target, fn)] += count
            if rv is not None:
                _exit_counts[(module, target, fn, rv)] += count
                if _registration is not None:
                    _inprog_exit[(module, target, fn, rv)] += count
            if mech is not None:
                _entry_mech_counts[(module, target, fn, mech)] += count
                if _registration is not None:
                    _inprog_entry_mech[(module, target, fn, mech)] += count
                if rv is not None:
                    _exit_mech_counts[(module, target, fn, rv, mech)] += count
                    if _registration is not None:
                        _inprog_exit_mech[(module, target, fn, rv, mech)] += count
        _lost_keys |= key_set
        # Without a positive total nothing was ever counted inside
        # it, so each malformed item floors one unkeyed loss on its
        # own (a positive total already includes them: the remainder
        # carries them, never the bump too).
        _unkeyed_lost += max(0, lost_count - len(key_set)) + (
            malformed_keys if lost_count == 0 else 0
        )
        _receipts |= receipt_keys
        if consumed_key is not None:
            _consumed_probes.add(consumed_key)
        if src is not None:
            _ingested_sources.add(src)
        if (
            parsed
            or lost_count
            or receipt_keys
            or key_set
            or malformed_keys
            or consumed_key is not None
        ):
            try:
                if _uses_wal_locked():
                    if parsed or receipt_keys or consumed_key is not None:
                        _persist_unit_locked(
                            "ingest",
                            {
                                "bucket": target,
                                "units": [list(row) for row in parsed],
                                "receipts": [
                                    {"worker_uuid": uuid, "probe_seq": seq}
                                    for uuid, seq in sorted(receipt_keys)
                                ],
                                "consumed": (
                                    [
                                        {
                                            "worker_uuid": consumed_key[0],
                                            "probe_seq": consumed_key[1],
                                        }
                                    ]
                                    if consumed_key is not None
                                    else []
                                ),
                            },
                            covered_proceed=True,
                        )
                    unkeyed_delta = max(0, lost_count - len(key_set)) + (
                        malformed_keys if lost_count == 0 else 0
                    )
                    if key_set or unkeyed_delta:
                        _persist_unit_locked(
                            "lost",
                            {
                                "keys": [
                                    {"parent_uuid": parent, "probe_seq": seq}
                                    for parent, seq in sorted(key_set)
                                ],
                                "unkeyed": unkeyed_delta,
                            },
                            covered_proceed=True,
                        )
                    _absorb_rotation_locked()
                else:
                    units = sum(count for _, _, _, count, _ in parsed) if parsed else 1
                    _mark_dirty_locked(calls=units)
            except CounterPersistenceError:
                _set_pending_locked("ingest")
                raise
        return True


def ingest_child_counts(flat: list[Any], *, bucket: str | None = None) -> None:
    """Merge child wire-format rows into the globals under ``bucket`` (or active).

    Only ``[module, fn, rv_or_None, count]`` rows (with an optional fifth
    ``mech_or_None`` element) with a str module, a non-empty str fn, a
    None-or-non-negative-int rv (bools rejected), a positive int count, and
    a None-or-non-negative-int mech are applied; legacy 3-column
    ``[fn, rv, count]`` rows fold under the ``""`` unknown module, and every
    other shape (including a non-list/tuple payload) is ignored without
    raising. A negative rv is garbage per-row, never folded: serializing one
    would emit a ``"-1"`` RV key the extractor rejects whole-record,
    discarding valid traffic. An explicitly unknown ``bucket`` raises
    ValueError like ``counted_bucket``. Applies through
    :func:`ingest_child_evidence` (one lock acquisition).
    """
    ingest_child_evidence(flat, 0, (), bucket=bucket)


def note_lost_probe(*, parent_uuid: Any = None, probe_seq: Any = None) -> None:
    """Record one probe child whose counters could not be recovered.

    With a well-formed ``(parent_uuid, probe_seq)`` identity the loss is
    keyed (duplicates collapse to one); otherwise it lands unkeyed (never
    heals, never breaks the caller). Self-registers first like the
    record_* paths (a loss note is a zero-call mutation, so an engaged
    but fresh process must still persist it); sealed raises before
    anything is admitted. A failed flush retains the loss, marks it
    pending, and raises (never silently dropped).
    """
    global _unkeyed_lost
    key: tuple[str, int] | None = None
    if (
        parent_uuid is not None
        and probe_seq is not None
        and is_worker_uuid(parent_uuid)
        and is_probe_seq(probe_seq)
    ):
        assert isinstance(parent_uuid, str) and isinstance(probe_seq, int)
        key = (parent_uuid, probe_seq)
    with _lock:
        _ensure_registered_locked()
        if key is not None:
            _lost_keys.add(key)
        else:
            _unkeyed_lost += 1
        try:
            if _uses_wal_locked():
                _persist_unit_locked(
                    "lost",
                    {
                        "keys": (
                            [{"parent_uuid": key[0], "probe_seq": key[1]}]
                            if key is not None
                            else []
                        ),
                        "unkeyed": 0 if key is not None else 1,
                    },
                    covered_proceed=True,
                )
                _absorb_rotation_locked()
            else:
                _mark_dirty_locked(calls=1)
        except CounterPersistenceError:
            _set_pending_locked("note")
            raise


def note_probe_spawned(
    *, probe_seq: Any = None, slot: Any = None, pid: Any = None, birth: Any = None
) -> None:
    """Record one launched probe child for postmortem outstanding-tracking.

    The record (seq, slot path, pid, birth when known) persists
    immediately: a supervisor killed before its child flushes must
    still leave the launch attributable, or a first flush landing
    between collection passes folds into a retry that discards it
    (#88R22-4). Malformed arguments raise ``ValueError`` (a dropped
    record would silently reopen that hole -- fail fast, never
    degrade). Disengaged processes record nothing. A failed flush
    retains the record, marks it pending, and raises (the caller
    must not spawn).
    """
    if not is_probe_seq(probe_seq):
        raise ValueError(f"bad probe_seq for spawn record: {probe_seq!r}")
    if not isinstance(slot, str) or not slot:
        raise ValueError(f"bad slot for spawn record: {slot!r}")
    if type(pid) is not int or pid <= 0:
        raise ValueError(f"bad pid for spawn record: {pid!r}")
    if birth is not None and not is_birth_token(birth):
        raise ValueError(f"bad birth token for spawn record: {birth!r}")
    assert isinstance(probe_seq, int) and isinstance(slot, str) and isinstance(pid, int)
    entry: dict[str, Any] = {"probe_seq": probe_seq, "slot": slot, "pid": pid}
    if birth is not None:
        entry["birth_token"] = birth
    global _dirty
    with _lock:
        if durability_dir() is None or _registration is None:
            return
        _spawned_children.append(entry)
        _dirty = True
        try:
            if _uses_wal_locked():
                _persist_unit_locked("spawn", dict(entry), covered_proceed=True)
                _absorb_rotation_locked()
            else:
                _flush_locked()
        except CounterPersistenceError:
            _set_pending_locked("note")
            raise


def note_own_probe_spawn() -> str | None:
    """Record this probe child's own launch before it does anything (#88R23-1).

    The child announces itself (parent uuid, assigned seq, slot path,
    own pid + birth) in an atomic ``spawn-<parent8>-<seq>-<nonce>.json``
    file next to its slot, FIRST -- before any provider call -- so a
    supervisor that dies before its parent-side note flushes still
    leaves the launch attributable: reunion waits for the child
    instead of publishing through it and stranding its later flush.
    Returns the record path. Disengaged processes (no probe sidecar
    env: manual runs, custom probes) record nothing. Malformed spawn
    env raises ``ValueError`` and a failed write raises
    ``CounterPersistenceError``: an unrecordable launch must not run
    (fail closed, loud -- the probe crashes at startup instead of
    executing unattributed).
    """
    slot = os.environ.get(PROBE_SIDECAR_ENV, "")
    if not slot:
        return None
    seq_raw = os.environ.get(PROBE_SEQ_ENV, "")
    try:
        seq = int(seq_raw)
    except (TypeError, ValueError):
        raise ValueError(f"bad probe_seq for own spawn record: {seq_raw!r}") from None
    if not is_probe_seq(seq):
        raise ValueError(f"bad probe_seq for own spawn record: {seq_raw!r}")
    parent = os.environ.get(PROBE_PARENT_ENV, "")
    if not is_worker_uuid(parent):
        raise ValueError(f"bad parent_uuid for own spawn record: {parent!r}")
    assert isinstance(parent, str)
    pid = cached_pid()
    birth = birth_token_for_pid(pid)
    payload: dict[str, Any] = {
        "parent_uuid": parent,
        "probe_seq": seq,
        "slot": slot,
        "pid": pid,
    }
    if birth is not None:
        payload["birth_token"] = birth
    payload.update(probe_sidecar_identity_from_env(os.environ))
    payload["parent_uuid"] = parent
    counters_dir = Path(slot).parent
    nonce = mint_filename_nonce()
    path = counters_dir / f"{SPAWN_FILE_PREFIX}{parent[:8]}-{seq}-{nonce}.json"
    write_sidecar_atomic(path, payload)
    return str(path)


def forget_probe_spawn(probe_seq: int) -> None:
    """Drop spawn records absorbed (or terminally settled) for one seqno.

    Lazy like other prunes: the drop rides the next flush, and a
    crash before it leaves stale records that the death check still
    resolves (absorbed children have exited). Never raises.
    """
    global _dirty
    with _lock:
        kept = [entry for entry in _spawned_children if entry.get("probe_seq") != probe_seq]
        if len(kept) != len(_spawned_children):
            _spawned_children[:] = kept
            _dirty = True


def note_folded_probe_digest(*, child_uuid: Any, probe_seq: Any, digest: Any) -> None:
    """Record one folded probe's attested sidecar digest (#88R44-G7).

    Called in the same transaction as the counters ingest, after the
    receipt validated: the exact sidecar bytes the exit coverage was
    written against, keyed by the validated receipt. The session
    emitter attests these alongside the session publication.
    Malformed arguments raise ``ValueError`` (fail fast: only
    validated ingest calls).
    """
    if not is_worker_uuid(child_uuid):
        raise ValueError(f"bad child_uuid for folded digest: {child_uuid!r}")
    if not is_probe_seq(probe_seq):
        raise ValueError(f"bad probe_seq for folded digest: {probe_seq!r}")
    if not isinstance(digest, str) or not digest:
        raise ValueError(f"bad digest for folded digest: {digest!r}")
    assert isinstance(child_uuid, str) and isinstance(probe_seq, int)
    assert isinstance(digest, str)
    with _lock:
        _folded_probe_digests[(child_uuid, probe_seq)] = digest


def folded_probe_digests() -> dict[tuple[str, int], str]:
    """Snapshot the admitted folded-probe digests (emitter reads once)."""
    with _lock:
        return dict(_folded_probe_digests)


def add_lost_probes(n: Any) -> None:
    """Add ``n`` child-side losses propagated through a coverage payload.

    Garbage-tolerant like :func:`ingest_child_counts`: anything that is not a
    positive ``int`` (bools included) is ignored without raising, so a hostile
    payload value can never break the ingest path (garbage parses out before
    registration, so it stays silent even when sealed). Real losses
    self-register first like the record_* paths; sealed raises before
    anything is admitted. A failed flush retains the losses, marks them
    pending, and raises.
    """
    global _unkeyed_lost
    with _lock:
        lost_count = _parse_lost_count(n)
        if lost_count:
            _ensure_registered_locked()
            _unkeyed_lost += lost_count
            try:
                if _uses_wal_locked():
                    _persist_unit_locked(
                        "lost", {"keys": [], "unkeyed": lost_count}, covered_proceed=True
                    )
                    _absorb_rotation_locked()
                else:
                    _mark_dirty_locked(calls=1)
            except CounterPersistenceError:
                _set_pending_locked("note")
                raise


def probes_lost() -> int:
    """Return the number of probe children with unrecoverable counters.

    Derived as keyed + unkeyed so the two can never drift apart.
    """
    with _lock:
        return len(_lost_keys) + _unkeyed_lost


def lost_probe_keys() -> list[dict[str, Any]]:
    """Return the live keyed-loss set as sorted ``{parent_uuid, probe_seq}`` dicts."""
    with _lock:
        return [{"parent_uuid": parent, "probe_seq": seq} for parent, seq in sorted(_lost_keys)]


def persistence_pending() -> bool:
    """Whether admitted counter evidence is still undurable.

    True after a failed return/mutation checkpoint until a sidecar flush or
    journal append durably covers the retained evidence. Session emission
    reads this: a surviving marker forces counter-specific incomplete.
    """
    with _lock:
        return _persistence_pending is not None


def pending_marker() -> dict[str, Any] | None:
    """Return the pending-persistence marker for session emission, else None.

    The marker carries the failed checkpoint kind plus unit/attempt
    identity (a copy; mutating it affects nothing).
    """
    with _lock:
        return dict(_persistence_pending) if _persistence_pending is not None else None


def assign_probe_seq() -> int:
    """Assign the next folded-probe sequence number for this process (0-based).

    The parent assigns one seqno per probe launch and the child echoes it in
    its coverage receipt; the parent accepts the receipt only on an exact
    match. Pure in-memory counter (no registration, never raises).
    """
    global _probe_seq
    with _lock:
        seq = _probe_seq
        _probe_seq += 1
        return seq


def probes_started() -> int:
    """How many probe processes this one has started. Their calls are not seen here."""
    return _probe_seq


def current_receipts() -> list[dict[str, Any]]:
    """Return the folded-probe receipts accumulated so far (sorted, detached)."""
    with _lock:
        return [{"worker_uuid": uuid, "probe_seq": seq} for uuid, seq in sorted(_receipts)]


def current_consumed() -> list[dict[str, Any]]:
    """Return the consumed fallback-absorption proofs so far (sorted, detached).

    Same shape as :func:`current_receipts`, disjoint meaning: these
    suppress retained orphans at collection but never earn detail
    rows. Teardown entries snapshot the window-scoped delta.
    """
    with _lock:
        return [{"worker_uuid": uuid, "probe_seq": seq} for uuid, seq in sorted(_consumed_probes)]


def publish_test_window(nodeid: str, block: Mapping[str, Any] | None = None) -> None:
    """Publish one test window to the journal and reset the in-progress tail.

    No-op when disengaged. Otherwise appends ``(nodeid, block, receipts)``
    to the journal FIRST, then resets the in-progress accumulator and
    boundary-flushes (carrying the new journal length), so any crash
    interleaving stays sound: journaled-but-unflushed windows subsume the
    stale snapshot (the collector's older-mark arm folds the journal and
    excludes it). A failed append leaves the baseline unadvanced (nothing is
    eagerly cleared) and any pending marker set. A successful append covers
    all retained evidence, so it clears a pre-existing marker even when the
    boundary sidecar flush then fails (that failure still raises,
    fail-visible, but sets no marker: the journal leg already covers the
    evidence). An explicit block carries the caller's scope (the plugin
    passes per-test deltas); the writer never widens it, because a retry
    window must not carry another test's counts (the collector skips
    windows by committed report entry, so a widened window would
    double-count). Duplicate-seq collapse needs no containment for the
    same reason: a failed test's entry commits to the line-buffered
    report log before the next publish can run (the CLI always sets
    --report-log), so the dropped phantom's counts are already carried;
    without a report log the collapse still voices conflict. Raises
    ``CounterPersistenceError`` when sealed or on I/O failure, ValueError on
    a caller-bug block/nodeid.
    """
    global _journal_len, _dirty, _persistence_pending, _journal_heal_newline
    if durability_dir() is None:
        return
    if not isinstance(nodeid, str) or not nodeid:
        raise ValueError(f"invalid test window nodeid: {nodeid!r}")
    with _lock:
        registration = _ensure_registered_locked()
        assert registration is not None
        if block is None:
            # Live refs are safe: the lock is held and _serialize never mutates.
            window = _serialize(
                _inprog_entry,
                _inprog_exit,
                _inprog_entry_mech,
                _inprog_exit_mech,
            )
        else:
            if not is_module_first_block(block):
                raise ValueError(f"invalid test window block for {nodeid!r}")
            window = {"total_calls": block["total_calls"], "by_module": block["by_module"]}
        try:
            append_journal(
                registration.journal_path,
                {
                    "nodeid": nodeid,
                    "seq": _journal_len,
                    "block": window,
                    "receipts": [
                        {"worker_uuid": uuid, "probe_seq": seq} for uuid, seq in sorted(_receipts)
                    ],
                    # The anti-double-fold proof rides with the counts:
                    # a death between this append and the boundary
                    # sidecar replacement below must still suppress the
                    # retained orphan (codex RC4-R2).
                    "consumed_probes": [
                        {"worker_uuid": uuid, "probe_seq": seq}
                        for uuid, seq in sorted(_consumed_probes)
                    ],
                },
                heal_prefix=_journal_heal_newline,
            )
        except CounterPersistenceError:
            _journal_heal_newline = True
            raise
        except OSError as exc:
            _journal_heal_newline = True
            raise CounterPersistenceError(f"cannot publish test window {nodeid}: {exc}") from exc
        _journal_heal_newline = False
        _journal_len += 1
        # The append covered every retained kind: clear any marker even
        # though the boundary flush below may still fail (journal leg).
        has_failed = _persistence_pending is not None
        _persistence_pending = None
        _inprog_entry.clear()
        _inprog_exit.clear()
        _inprog_entry_mech.clear()
        _inprog_exit_mech.clear()
        _dirty = True
        # The journal has the window now. The older snapshot and the lines of the calls carry
        # its number, so the collector leaves them out (see above), and the next snapshot
        # comes after some more windows, when a segment is full, or at the end. What is known
        # of helper processes is in no window, and neither is what could not be written.
        is_due = _journal_len % _WINDOWS_PER_SNAPSHOT == 0
        if is_due or has_failed or _only_in_snapshot or not _uses_wal_locked():
            _flush_locked()


#: So many windows of tests go to the journal before the whole snapshot is written again.
_WINDOWS_PER_SNAPSHOT = 64


def reset_for_tests() -> None:
    """Clear counters, phase, regions, losses, identity, receipts, and durability."""
    global _unkeyed_lost, _phase_name, _worker_uuid, _worker_uuid_pid
    global _registration, _registration_pid, _dirty, _pending_calls, _probe_seq, _journal_len
    global _persistence_pending, _flush_k_cache, _probe_flush_warned
    global _birth_token_cache
    global _consumed_probes
    global _wal_sink, _only_in_snapshot
    global _wal_clear_warned, _wal_covered_warned, _wal_rotation_warned
    global _journal_heal_newline
    with _lock:
        _entry_counts.clear()
        _exit_counts.clear()
        _entry_mech_counts.clear()
        _exit_mech_counts.clear()
        _phase_name = DEFAULT_BUCKET
        _lost_keys.clear()
        _unkeyed_lost = 0
        _ingested_sources.clear()
        _spawned_children.clear()
        _folded_probe_digests.clear()
        _persistence_pending = None
        _worker_uuid = None
        _worker_uuid_pid = None
        _registration = None
        _registration_pid = None
        _dirty = False
        _only_in_snapshot = False
        _pending_calls = 0
        _flush_k_cache = None
        _birth_token_cache = None
        _probe_flush_warned = False
        _consumed_probes.clear()
        _receipts.clear()
        _probe_seq = 0
        _inprog_entry.clear()
        _inprog_exit.clear()
        _inprog_entry_mech.clear()
        _inprog_exit_mech.clear()
        _journal_len = 0
        if _wal_sink is not None:
            _wal_sink.close()
            _wal_sink = None
        _wal_clear_warned = False
        _wal_covered_warned = False
        _wal_rotation_warned = False
        _journal_heal_newline = False
    _state.regions.clear()


__all__ = [
    "BUCKETS",
    "CALL_COUNTERS_PROPERTY",
    "CALL_COUNTERS_REPORT_TYPE",
    "DEFAULT_BUCKET",
    "ISOLATION_ENV",
    "RUN_ID_ENV",
    "Snapshot",
    "CounterPersistenceError",
    "add_lost_probes",
    "assign_probe_seq",
    "counted_bucket",
    "current_bucket",
    "current_consumed",
    "current_receipts",
    "diff_snapshots",
    "ensure_registered",
    "flatten_current",
    "flush_counters",
    "get_worker_uuid",
    "ingest_child_counts",
    "ingest_child_evidence",
    "lost_probe_keys",
    "note_lost_probe",
    "pending_marker",
    "persistence_pending",
    "probes_lost",
    "probes_started",
    "publish_test_window",
    "record_call",
    "record_direct_call",
    "record_return",
    "registration_info",
    "reset_for_tests",
    "serialize_current",
    "take_snapshot",
]
