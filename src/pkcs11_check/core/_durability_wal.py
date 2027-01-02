"""Durability WAL/journal leaf (unit f of the durability split).

WAL segment read/merge/fold: segment discovery and strict reads, halves
merger with gap extras, line accumulation and folding, journal-window
validation, checkpoint recording, sidecar-owner census and attestation,
registry-body verdicts, and the malformed-loss warning helpers. Imports
only stdlib plus the unit-a and unit-c leaves (absolute
``_durability_staging`` / ``_durability_io`` imports for the 17 shared
names); never the facade.

Private module: external importers use ``_counters_durability`` (the facade),
which re-exports every name below with is-identity.
"""

from __future__ import annotations

import hashlib
import os
import stat
import time
import warnings
from collections import Counter
from contextlib import suppress
from pathlib import Path
from typing import Any, Literal, NamedTuple

from pkcs11_check.core._durability_io import (
    _MISSING_ERRNOS,
    JOURNAL_SUFFIX,
    SIDECAR_SUFFIX,
    PathState,
    _evidence_relkey,
    _is_nonneg_int,
    _json_loads_evidence,
    _list_evidence_files,
    _OwnerCensus,
    _read_json_evidence,
    _read_json_evidence_digested,
    read_registry_file,
)
from pkcs11_check.core._durability_staging import (
    _block_entries_diff,
    _block_returns_diff,
    _DeferProducerError,
    _receipt_keys,
    _valid_receipts,
)
from pkcs11_check.core.counters_schema import (
    BUCKETS_5,
    BUCKETS_RC1,
    MAX_MECH_ID,
    REGISTRY_DIRNAME,
    ensure_five_buckets,
    is_birth_token,
    is_lost_key,
    is_module_first_block,
    is_registry_content,
    is_worker_uuid,
    parse_registry_filename,
)


def _sidecar_attested_owner(name: str, status: str, sidecar: Any | None) -> str | None:
    """Body uuid one sidecar read attests, else None (#88R44-[A]r22).

    THE sidecar consistency rule, shared by the census scan and
    the deletion-time reread (Codex R21-2: the reread's private
    copy rejected claimless valid bodies the census trusted, so
    a rival the scan saw vanished at the witness consult). A
    valid body with no contradictory filename claim attests its
    owner; anything else -- unreadable, torn, unparseable, or a
    filename/body mismatch -- attests nobody. Never raises.
    """
    if status != "ok" or not (
        isinstance(sidecar, dict) and is_worker_uuid(sidecar.get("worker_uuid"))
    ):
        return None
    body = sidecar["worker_uuid"]
    assert isinstance(body, str)
    claimed = _uuid_from_evidence_name(name)
    if claimed is not None and claimed != body:
        return None
    return body


def _owner_census(root: Path) -> _OwnerCensus:
    """Scan producer identities, tracking fault scope (#88R44-[A]r16).

    Same scan as the legacy ``_known_producer_uuids`` (same voices,
    same uuid set): registries plus sidecar-only owners, content
    authoritative. Faults record their scope instead of only a
    global bit. Cause kinds (#88R44-[A]r19): ``"torn"`` bytes prove
    non-evidence (garbage validates for nobody -- attribution
    still waits for the claimed owner, but disposition never
    holds for them); ``"opaque"`` bytes (unreadable, ownerless,
    contradictory) could heal into a rival. Registries and
    sidecars share the status split, and opaque files of either
    kind stay global: a rename plus a read fault composes for
    registries exactly like sidecars (#88R44-[A]r20 withdraws the
    R19 filename bound -- only positive torn bytes stay
    prefix-scoped). Readable
    filename/body contradictions count their body for completeness
    but are never trusted for deletion, and always flag globally
    with a named voice. Callers defer per-prefix instead of
    stalling unrelated producers on distant debris.
    """
    uuids: set[str] = set()
    trusted: set[str] = set()
    trusted_by: set[tuple[str, str]] = set()
    degraded: dict[str, set[tuple[str, str, str]]] = {}
    inventory_failed = False
    identity_unbound = False
    unbound: set[str] = set()

    def _degrade(prefix: str, key: str, claimed: str, kind: str) -> None:
        degraded.setdefault(prefix, set()).add((key, claimed, kind))

    def _degrade_claimed(path: Path, claimed: str | None, kind: str) -> None:
        # Unplaceable names skip silently (#88R28-5); the caller
        # flags globally when the cause needs it.
        if claimed is not None:
            _degrade(claimed[:8], _evidence_relkey(root, path), claimed, kind)

    def _degrade_opaque(path: Path, claimed: str | None) -> None:
        # Opaque-fault triage (#88R44-[A]r19): a directory is never
        # evidence (a name-valid squatter degrades like torn bytes,
        # since a body can never arrive there; an unplaceable name
        # skips silently). An opaque file always flags global
        # (voiced): a rename plus a read fault composes for
        # registries exactly like sidecars (#88R44-[A]r20), so no
        # filename claim scopes opaque bytes. The claim still
        # degrades for disposition exclusion when placeable.
        if _is_dir(path):
            if claimed is not None:
                _degrade(claimed[:8], _evidence_relkey(root, path), claimed, "torn")
            return
        _flag_unbound(path)
        _degrade_claimed(path, claimed, "opaque")

    def _flag_unbound(path: Path) -> None:
        nonlocal identity_unbound
        identity_unbound = True
        unbound.add(_evidence_relkey(root, path))

    def _is_dir(path: Path) -> bool:
        try:
            return path.is_dir()
        except OSError:
            return False

    reg_dir = root / REGISTRY_DIRNAME
    reg_state = _path_is_dir(reg_dir)
    if reg_state == "unreadable":
        # An unreadable registry dir contributes nothing, loudly
        # (#88R24-1): downstream ambiguity checks fail conservative
        # on the incomplete set (no uuid proves unambiguous).
        warnings.warn(
            f"producer registry dir {reg_dir} is unreadable; identity scan degraded",
            UserWarning,
            stacklevel=2,
        )
        inventory_failed = True
    elif reg_state == "present":
        # Fault-aware listing: pathlib glob swallows readdir faults,
        # which would silently hide colliding producers (#88R26-2).
        registry_paths = _list_evidence_files(reg_dir, "", ".json")
        if registry_paths is None:
            warnings.warn(
                f"producer registry dir {reg_dir} unlistable; identity scan degraded",
                UserWarning,
                stacklevel=2,
            )
            inventory_failed = True
        else:
            for registry_path in registry_paths:
                # Validator first (the shared seam: mocks and callers
                # read through it), then a status split for anything
                # it rejects (#88R44-[A]r20: the status read's own
                # bytes classify coherently, so a heal between the
                # two reads counts instead of misfiling as torn).
                content = read_registry_file(registry_path)
                if content is not None:
                    uuids.add(content["worker_uuid"])
                    trusted.add(content["worker_uuid"])
                    trusted_by.add((content["worker_uuid"], _evidence_relkey(root, registry_path)))
                    continue
                status, payload = _read_json_evidence(registry_path)
                if status == "gone":
                    # Mid-scan deletion race: another pass owns the
                    # deletion's correctness, but this scan cannot
                    # see what vanished -- stay global (self-clearing).
                    _flag_unbound(registry_path)
                elif status == "torn":
                    # Torn bytes prove non-evidence; an unplaceable
                    # name skips silently (#88R28-5).
                    claimed = parse_registry_filename(registry_path.name)
                    if claimed is not None:
                        _degrade(
                            claimed[:8],
                            _evidence_relkey(root, registry_path),
                            claimed,
                            "torn",
                        )
                elif status == "unreadable":
                    # Opaque registries stay global (#88R44-[A]r20:
                    # a rename plus a read fault composes exactly
                    # like the sidecar case, so the R19 filename
                    # bound is withdrawn -- only positive torn
                    # bytes stay prefix-scoped).
                    _degrade_opaque(registry_path, parse_registry_filename(registry_path.name))
                else:
                    body_uuid = payload.get("worker_uuid") if isinstance(payload, dict) else None
                    filename_claim = parse_registry_filename(registry_path.name)
                    if (
                        filename_claim is not None
                        and is_registry_content(payload)
                        and body_uuid == filename_claim
                    ):
                        uuids.add(filename_claim)
                        trusted.add(filename_claim)
                        trusted_by.add((filename_claim, _evidence_relkey(root, registry_path)))
                    elif is_worker_uuid(body_uuid) and (
                        filename_claim is None or body_uuid != filename_claim
                    ):
                        # Readable contradiction (renamed registry,
                        # Claude-3): the body counts but nothing is
                        # trusted, and attribution waits globally.
                        assert isinstance(body_uuid, str)
                        uuids.add(body_uuid)
                        _flag_unbound(registry_path)
                        _degrade_claimed(registry_path, filename_claim, "opaque")
                    elif filename_claim is None:
                        # Unplaceable invalid content: nothing to scope.
                        continue
                    else:
                        # Parseable but schema-invalid: non-evidence.
                        _degrade(
                            filename_claim[:8],
                            _evidence_relkey(root, registry_path),
                            filename_claim,
                            "torn",
                        )
    sidecar_paths = _list_evidence_files(root, "", SIDECAR_SUFFIX)
    if sidecar_paths is None:
        warnings.warn(
            f"producer sidecar listing under {root} unlistable; identity scan degraded",
            UserWarning,
            stacklevel=2,
        )
        inventory_failed = True
    else:
        for sidecar_path in sidecar_paths:
            status, sidecar = _read_json_evidence(sidecar_path)
            if status == "gone":
                # Mid-scan deletion race (see registries above).
                _flag_unbound(sidecar_path)
            elif status == "torn":
                # Torn bytes are provably not evidence
                # (#88R44-[A]r18): garbage validates for nobody, so
                # it hides no owner and raises no attribution
                # uncertainty. Unplaceable names skip silently
                # (#88R44-[A]r19: same R28-5 rule as registries --
                # no UUID means no sweep claim, so no stall).
                claimed = _uuid_from_evidence_name(sidecar_path.name)
                if claimed is not None:
                    _degrade(claimed[:8], _evidence_relkey(root, sidecar_path), claimed, "torn")
            elif not (isinstance(sidecar, dict) and is_worker_uuid(sidecar.get("worker_uuid"))):
                # Opaque identity (unreadable body, or readable
                # bytes without one): could belong to anyone, so
                # attribution waits globally (#88R44-[A]r17), voiced
                # with the blocking path. No journal corroboration
                # (#88R44-[A]r19 reverts R18: a rename onto a
                # colliding stem defeats presence checks with a
                # single fault -- nothing short of bytes binds
                # opaque bytes).
                _degrade_opaque(sidecar_path, _uuid_from_evidence_name(sidecar_path.name))
            else:
                # Valid body with a uuid: the shared attestation
                # rule decides (validity is established above, so
                # the helper refuses only on a filename/body
                # contradiction).
                owner = _sidecar_attested_owner(sidecar_path.name, status, sidecar)
                if owner is None:
                    # Readable filename/body contradiction, same rule
                    # (#88R44-[A]r17): the body counts (authoritative)
                    # but nothing is trusted, so attribution waits
                    # for the contradiction to resolve.
                    _flag_unbound(sidecar_path)
                    claimed = _uuid_from_evidence_name(sidecar_path.name)
                    if claimed is not None:
                        _degrade_claimed(sidecar_path, claimed, "opaque")
                else:
                    trusted.add(owner)
                    trusted_by.add((owner, _evidence_relkey(root, sidecar_path)))
                uuids.add(sidecar["worker_uuid"])
    return _OwnerCensus(
        uuids=frozenset(uuids),
        degraded={prefix: frozenset(causes) for prefix, causes in degraded.items()},
        inventory_failed=inventory_failed,
        identity_unbound=identity_unbound,
        unbound=frozenset(unbound),
        trusted=frozenset(trusted),
        trusted_by=frozenset(trusted_by),
    )


def _checkpoint_recorded_returns(
    sidecar: Any | None, journal_lines: list[str]
) -> dict[tuple[str, str, str], int]:
    """Per-(module, fn, rv) returns the parent checkpoint recorded (#88R43-F10).

    Union of the sidecar ``in_progress`` snapshot and every valid
    journal window: any appearance proves the producer genuinely
    recorded the return, so a marker claiming its absorb suppresses
    honestly. Bucket-agnostic (a live absorb lands in the parent's
    active bucket, unknowable post-hoc) and history-wide (a committed
    window's counts live on in its JSONL entry, still published).
    Malformed shapes read empty (fail closed: unrecorded). Never
    raises.
    """
    recorded: dict[tuple[str, str, str], int] = {}
    blocks: list[Any] = []
    if isinstance(sidecar, dict):
        blocks.append(sidecar.get("in_progress"))
    windows, _conflict = _valid_journal_windows(journal_lines)
    blocks.extend(window["block"] for window in windows)
    for block in blocks:
        for leaf, count in _block_returns_diff(block, {"by_module": {}}).items():
            if len(leaf) != 4:
                continue
            key = (leaf[0], leaf[2], leaf[3])
            recorded[key] = recorded.get(key, 0) + count
    return recorded


def _checkpoint_recorded_entries(
    sidecar: Any | None, journal_lines: list[str]
) -> dict[tuple[str, str], int]:
    """Per-(module, fn) entries the parent checkpoint recorded (#88R43-F10g).

    Twin of :func:`_checkpoint_recorded_returns`: union of the sidecar
    ``in_progress`` snapshot and every valid journal window, bucket-agnostic
    (same live-bucket rationale -- a live absorb lands in the parent's
    active bucket, unknowable post-hoc). Malformed shapes read empty (fail
    closed: unrecorded). Never raises.
    """
    recorded: dict[tuple[str, str], int] = {}
    blocks: list[Any] = []
    if isinstance(sidecar, dict):
        blocks.append(sidecar.get("in_progress"))
    windows, _conflict = _valid_journal_windows(journal_lines)
    blocks.extend(window["block"] for window in windows)
    for block in blocks:
        for leaf, count in _block_entries_diff(block, {"by_module": {}}).items():
            if len(leaf) != 3:
                continue
            key = (leaf[0], leaf[2])
            recorded[key] = recorded.get(key, 0) + count
    return recorded


def _wal_suppression_cover(
    wal_segs: list[tuple[int, list[str]]] | None,
    sidecar: Any | None,
    journal_lines: list[str],
) -> tuple[set[tuple[str, int]], dict[tuple[str, str, str], int], dict[tuple[str, str], int]]:
    """(keys, returns, entries) the WAL tail proves for suppression (B1).

    A retained orphan carrying a proved key suppresses instead of
    folding twice, and its volumes must sit in the proved returns and
    entries like any checkpoint cover. Bucket-agnostic sums over the
    folded tail (same live-bucket rationale as the checkpoint twins);
    unmarked sidecars and empty tails prove nothing. Malformed-loss
    warnings stay silent here: the gap's own fold voices them.
    """
    keys: set[tuple[str, int]] = set()
    returns: dict[tuple[str, str, str], int] = {}
    entries: dict[tuple[str, str], int] = {}
    if not wal_segs or not isinstance(sidecar, dict):
        return keys, returns, entries
    wal_mark = sidecar.get("wal_seq")
    journal_mark = sidecar.get("journal_seq")
    if not _is_nonneg_int(wal_mark) or not _is_nonneg_int(journal_mark):
        return keys, returns, entries
    assert isinstance(wal_mark, int) and isinstance(journal_mark, int)
    n = len(_valid_journal_windows(journal_lines)[0])
    tail, _ = _parse_wal_tail(wal_segs, wal_seq=wal_mark, journal_seq=journal_mark, n=n)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        acc = _accumulate_wal_lines(tail)
    for rec in tail:
        if rec["kind"] == "ingest":
            keys |= _receipt_keys(rec.get("receipts"))
            keys |= _receipt_keys(rec.get("consumed"))
    for (module, _bucket, fn, rv), count in acc.halves.exits.items():
        rkey = (module, fn, str(rv))
        returns[rkey] = returns.get(rkey, 0) + count
    for (module, _bucket, fn), count in acc.halves.entry.items():
        ekey = (module, fn)
        entries[ekey] = entries.get(ekey, 0) + count
    return keys, returns, entries


def _valid_journal_windows(journal_lines: list[str]) -> tuple[list[dict[str, Any]], bool]:
    """Split journal lines into (content-valid windows, parse conflict).

    Tears only flag (an unparseable tail is the benign crash-mid-append
    shape; anything else unparseable, or a parseable line with invalid
    window content, flags conflict while valid lines still fold).
    Windows sharing an int ``seq`` collapse to the last one with a
    conflict voice: a failed append never advances the length, so a
    repeated seq is a torn-then-healed phantom plus its retry. The
    retry contains the phantom on accumulator windows; on explicit
    per-test deltas it does not, and needs nothing: the phantom's
    nodeid has a committed report entry carrying its counts. The
    writer only produces back-to-back repeats with rising
    seqs, so a non-adjacent repeat (3, 4, 3) is corruption, not a heal;
    it still collapses keep-last with a conflict voice (deliberate: the
    voice names it, and folding both copies would double-count either
    way). Lines without an int seq never collapse (legacy).
    """
    windows: list[dict[str, Any]] = []
    conflict = False
    for index, line in enumerate(journal_lines):
        try:
            parsed = _json_loads_evidence(line)
        except ValueError:
            parsed = None
        if not isinstance(parsed, dict):
            if index != len(journal_lines) - 1:
                conflict = True
            continue
        if not isinstance(parsed.get("nodeid"), str) or not parsed.get("nodeid"):
            conflict = True
            continue
        if not is_module_first_block(parsed.get("block")):
            conflict = True
            continue
        windows.append(parsed)
    collapsed: list[dict[str, Any]] = []
    seen_seqs: set[int] = set()
    for window in reversed(windows):
        seq = window.get("seq")
        if _is_nonneg_int(seq):
            assert isinstance(seq, int)
            if seq in seen_seqs:
                conflict = True
                continue
            seen_seqs.add(seq)
        collapsed.append(window)
    collapsed.reverse()
    return collapsed, conflict


_WAL_LINE_KINDS = frozenset({"entry", "exit", "ingest", "lost", "spawn"})


#: Buckets a WAL line may carry: exactly the live admission set (==
#: ``call_counters.BUCKETS``; preflight persists via snapshots, never
#: per-unit lines). Pinned against drift by
#: ``test_wal_buckets_match_live_admission``.
_WAL_LIVE_BUCKETS = frozenset(BUCKETS_RC1)


#: Buckets the halves merger may emit: the serialized contract.
_WAL_SERIAL_BUCKETS = frozenset(BUCKETS_5)


def _valid_wal_line(rec: Any) -> dict[str, Any] | None:
    """Validate one parsed WAL record; None when malformed (fail closed).

    Envelope shape only (kind, seq/epoch, required keys, JSON types);
    semantic checks (uuid shapes, row contents) happen at fold time.
    Strict on purpose: writer and reader ship together and sidecars are
    ephemeral, so an unknown shape is corruption, never the future.
    """
    if not isinstance(rec, dict):
        return None
    kind = rec.get("kind")
    if kind not in _WAL_LINE_KINDS:
        return None
    if not _is_nonneg_int(rec.get("seq")) or not _is_nonneg_int(rec.get("epoch")):
        return None
    if kind in ("entry", "exit"):
        # Module is any string ("" marks handle-less calls, UNKNOWN_MODULE);
        # bucket is the live admission set; fn is non-empty (mirrors
        # record_call/record_return, which admit exactly these).
        if not isinstance(rec.get("module"), str):
            return None
        if rec.get("bucket") not in _WAL_LIVE_BUCKETS:
            return None
        if not isinstance(rec.get("fn"), str) or not rec["fn"]:
            return None
        if "mech" in rec and (not _is_nonneg_int(rec["mech"]) or rec["mech"] > MAX_MECH_ID):
            return None
        if kind == "exit":
            if not _is_nonneg_int(rec.get("rv")):
                return None
        elif "rv" in rec:
            return None
        if set(rec) - {"seq", "epoch", "kind", "module", "bucket", "fn", "mech", "rv"}:
            return None
    elif kind == "ingest":
        if rec.get("bucket") not in _WAL_LIVE_BUCKETS:
            return None
        if not isinstance(rec.get("units"), list):
            return None
        if not isinstance(rec.get("receipts"), list):
            return None
        if not isinstance(rec.get("consumed"), list):
            return None
        if set(rec) - {"seq", "epoch", "kind", "bucket", "units", "receipts", "consumed"}:
            return None
    elif kind == "lost":
        if not isinstance(rec.get("keys"), list):
            return None
        if not _is_nonneg_int(rec.get("unkeyed")):
            return None
        if set(rec) - {"seq", "epoch", "kind", "keys", "unkeyed"}:
            return None
    elif kind == "spawn":
        if not _is_nonneg_int(rec.get("probe_seq")):
            return None
        if not isinstance(rec.get("slot"), str) or not rec["slot"]:
            return None
        if type(rec.get("pid")) is not int or rec["pid"] <= 0:
            return None
        if "birth_token" in rec and not is_birth_token(rec["birth_token"]):
            return None
        if set(rec) - {"seq", "epoch", "kind", "probe_seq", "slot", "pid", "birth_token"}:
            return None
    return rec


def _parse_wal_tail(
    segments: list[tuple[int, list[str]]],
    *,
    wal_seq: int | None,
    journal_seq: int | None,
    n: int,
) -> tuple[list[dict[str, Any]], bool]:
    """Validate WAL segments to (foldable tail lines, conflict) (M1).

    One stream, contiguous by seq from ``wal_seq`` across segments
    in filename-index order; epoch non-decreasing. Epoch arms key on
    the snapshot's ``journal_seq`` mark and ``n``, the valid window
    count: below the mark skips silently (snapshot-covered);
    ``journal_seq <= epoch < n`` skips silently (windows-covered);
    ``epoch == n`` folds; anything below ``journal_seq`` (M1(d):
    impossible honestly above the mark) or above ``n`` conflicts
    while valid lines still fold (windows philosophy). A torn tail
    is benign only at a segment's physical end.
    """
    if not segments:
        return [], False
    if not _is_nonneg_int(wal_seq) or not _is_nonneg_int(journal_seq):
        return [], True
    assert isinstance(wal_seq, int) and isinstance(journal_seq, int)
    conflict = False
    indices = sorted(idx for idx, _ in segments)
    if indices != list(range(indices[0], indices[0] + len(indices))):
        conflict = True
    ordered: list[dict[str, Any]] = []
    for _, lines in sorted(segments):
        for pos, raw in enumerate(lines):
            try:
                parsed: Any = _json_loads_evidence(raw)
            except ValueError:
                if pos != len(lines) - 1:
                    conflict = True
                continue
            if _valid_wal_line(parsed) is None:
                conflict = True
                continue
            ordered.append(parsed)
    fold: list[dict[str, Any]] = []
    expected = wal_seq
    last_epoch: int | None = None
    for rec in ordered:
        seq = rec["seq"]
        assert isinstance(seq, int)
        if seq < wal_seq:
            continue
        if seq < expected:
            conflict = True
            continue
        if seq > expected:
            conflict = True
        epoch = rec["epoch"]
        assert isinstance(epoch, int)
        if last_epoch is not None and epoch < last_epoch:
            conflict = True
            continue
        if epoch > n or epoch < journal_seq:
            conflict = True
            continue
        if epoch < n:
            last_epoch = epoch
            expected = seq + 1
            continue
        fold.append(rec)
        last_epoch = epoch
        expected = seq + 1
    return fold, conflict


class _WalFold(NamedTuple):
    """One WAL tail folded: counts block plus metadata channels."""

    block: dict[str, Any] | None
    receipts: list[dict[str, Any]]
    loss_keys: list[dict[str, str]]
    unkeyed: int
    spawned: list[dict[str, Any]]
    consumed: list[dict[str, Any]]
    conflict: bool


class _WalHalves(NamedTuple):
    """WAL count halves: entries and exits accumulated separately."""

    entry: Counter[tuple[str, str, str]]
    exits: Counter[tuple[str, str, str, int]]
    entry_mech: Counter[tuple[str, str, str, int]]
    exit_mech: Counter[tuple[str, str, str, int, int]]


class _WalAccumulation(NamedTuple):
    """One WAL tail accumulated: halves plus metadata channels."""

    halves: _WalHalves
    receipts: list[dict[str, Any]]
    loss_keys: list[dict[str, str]]
    unkeyed: int
    spawned: list[dict[str, Any]]
    consumed: list[dict[str, Any]]
    conflict: bool


def _accumulate_wal_lines(lines: list[dict[str, Any]]) -> _WalAccumulation:
    """Accumulate validated WAL lines to halves + metadata (B1/M1).

    Entry/exit lines accumulate count halves; ingest rows reuse the
    canonical flat-row rules; receipts/consumed reuse the receipt
    validator (length mismatch conflicts); malformed loss keys floor
    to unkeyed per R7-F3 (warned once); spawn records pass through.
    """
    from pkcs11_check.core.call_counters import (  # lazy: call_counters imports this module
        _parse_flat_rows,
    )

    entry: Counter[tuple[str, str, str]] = Counter()
    exits: Counter[tuple[str, str, str, int]] = Counter()
    entry_mech: Counter[tuple[str, str, str, int]] = Counter()
    exit_mech: Counter[tuple[str, str, str, int, int]] = Counter()
    receipts_out: list[dict[str, Any]] = []
    loss_keys_out: list[dict[str, str]] = []
    unkeyed = 0
    spawned_out: list[dict[str, Any]] = []
    consumed_out: list[dict[str, Any]] = []
    malformed_keys: list[Any] = []
    conflict = False
    for rec in lines:
        kind = rec["kind"]
        if kind == "entry":
            m, b, f = rec["module"], rec["bucket"], rec["fn"]
            entry[(m, b, f)] += 1
            if rec.get("mech") is not None:
                entry_mech[(m, b, f, rec["mech"])] += 1
        elif kind == "exit":
            m, b, f, rv = rec["module"], rec["bucket"], rec["fn"], rec["rv"]
            exits[(m, b, f, rv)] += 1
            if rec.get("mech") is not None:
                exit_mech[(m, b, f, rv, rec["mech"])] += 1
        elif kind == "ingest":
            bucket = rec["bucket"]
            units = rec["units"]
            struct_ok = all(isinstance(row, (list, tuple)) and len(row) == 5 for row in units)
            parsed = _parse_flat_rows(units)
            if not struct_ok or len(parsed) != len(units):
                conflict = True
            for module, fn, rv, count, mech in parsed:
                entry[(module, bucket, fn)] += count
                if rv is not None:
                    exits[(module, bucket, fn, rv)] += count
                if mech is not None:
                    entry_mech[(module, bucket, fn, mech)] += count
                    if rv is not None:
                        exit_mech[(module, bucket, fn, rv, mech)] += count
            valid_receipts = _valid_receipts(rec["receipts"])
            if len(valid_receipts) != len(rec["receipts"]):
                conflict = True
            receipts_out.extend(valid_receipts)
            valid_consumed = _valid_receipts(rec["consumed"])
            if len(valid_consumed) != len(rec["consumed"]):
                conflict = True
            consumed_out.extend(valid_consumed)
        elif kind == "lost":
            for key in rec["keys"]:
                if is_lost_key(key):
                    loss_keys_out.append(
                        {"parent_uuid": key["parent_uuid"], "probe_seq": key["probe_seq"]}
                    )
                else:
                    malformed_keys.append(key)
            unkeyed += rec["unkeyed"]
        elif kind == "spawn":
            spawned_out.append(
                {k: rec[k] for k in ("probe_seq", "slot", "pid", "birth_token") if k in rec}
            )
        else:
            conflict = True
    if malformed_keys:
        unkeyed += _warn_malformed_loss_keys(malformed_keys, context="wal tail")
    return _WalAccumulation(
        _WalHalves(entry, exits, entry_mech, exit_mech),
        receipts_out,
        loss_keys_out,
        unkeyed,
        spawned_out,
        consumed_out,
        conflict,
    )


def _wal_fn_cell(gap: dict[str, Any], module: str, bucket: str, fn: str) -> dict[str, Any] | None:
    """The fn cell for one halves key, else None (no entry evidenced)."""
    by_fn = (
        gap.get("by_module", {}).get(module, {}).get("buckets", {}).get(bucket, {}).get("by_fn", {})
    )
    cell = by_fn.get(fn)
    return cell if isinstance(cell, dict) else None


def _wal_rv_total(by_rv: dict[str, Any]) -> int:
    """Sum one ``by_rv`` map's counts (validated shape)."""
    total = 0
    for row in by_rv.values():
        count = row.get("count", 0) if isinstance(row, dict) else 0
        if isinstance(count, int) and not isinstance(count, bool):
            total += count
    return total


def _merge_wal_halves(gap: dict[str, Any], halves: _WalHalves) -> bool:
    """Merge WAL halves into a module-first block; True when conflicted.

    Entries add calls (always fit, creating cells); exits spend the
    room the entries evidenced (fn calls minus RV rows): an exit whose
    entry sits in the snapshot joins its cell with no double count,
    while a lone exit (entry nowhere evidenced, or room exhausted by
    contradiction) drops and conflicts. Mechanism halves follow the
    same rule per mech cell, and each mech RV row must additionally
    fit inside the fn's own row for that code (the exit's fn RV lands
    first, so consistent evidence always fits). Buckets, names, and
    ids re-check the serialized contract so the merged block stays
    valid by construction; new modules gain the uniform five buckets.
    """
    from pkcs11_check.raw.api import ckm_name
    from pkcs11_check.raw.rv import ckr_name

    conflict = False
    created_modules: set[str] = set()
    by_module = gap.setdefault("by_module", {})

    def _key_ok(module: object, bucket: object, fn: object) -> bool:
        return (
            isinstance(module, str)
            and bucket in _WAL_SERIAL_BUCKETS
            and isinstance(fn, str)
            and bool(fn)
        )

    for (module, bucket, fn), calls in halves.entry.items():
        if calls <= 0:
            continue
        if not _key_ok(module, bucket, fn):
            conflict = True
            continue
        assert isinstance(module, str) and isinstance(bucket, str) and isinstance(fn, str)
        if module not in by_module:
            created_modules.add(module)
        module_block = by_module.setdefault(module, {"calls": 0, "buckets": {}})
        bucket_block = module_block["buckets"].setdefault(bucket, {"calls": 0, "by_fn": {}})
        fn_cell = bucket_block["by_fn"].setdefault(fn, {"calls": 0, "by_rv": {}})
        fn_cell["calls"] += calls
        bucket_block["calls"] += calls
        module_block["calls"] += calls
        gap["total_calls"] += calls
    for (module, bucket, fn, rv), count in halves.exits.items():
        if count <= 0:
            continue
        if not _key_ok(module, bucket, fn) or not _is_nonneg_int(rv):
            conflict = True
            continue
        assert isinstance(module, str) and isinstance(bucket, str) and isinstance(fn, str)
        assert isinstance(rv, int)
        fn_cell = _wal_fn_cell(gap, module, bucket, fn)
        if fn_cell is None:
            conflict = True
            continue
        room = fn_cell["calls"] - _wal_rv_total(fn_cell["by_rv"])
        fit = min(count, room) if room > 0 else 0
        if fit <= 0:
            conflict = True
            continue
        rv_row = fn_cell["by_rv"].setdefault(str(rv), {"name": ckr_name(rv), "count": 0})
        rv_row["count"] += fit
        if fit < count:
            conflict = True
    for (module, bucket, fn, mech), calls in halves.entry_mech.items():
        if calls <= 0:
            continue
        if not _key_ok(module, bucket, fn) or not _is_nonneg_int(mech) or mech > MAX_MECH_ID:
            conflict = True
            continue
        assert isinstance(module, str) and isinstance(bucket, str) and isinstance(fn, str)
        assert isinstance(mech, int)
        fn_cell = _wal_fn_cell(gap, module, bucket, fn)
        if fn_cell is None:
            # Entry-mech always rides an entry line: a missing cell is
            # corruption, never a lone half.
            conflict = True
            continue
        by_mech = fn_cell.setdefault("by_mechanism", {})
        mech_cell = by_mech.setdefault(
            f"0x{mech:08x}", {"name": ckm_name(mech), "calls": 0, "by_rv": {}}
        )
        mech_cell["calls"] += calls
    for (module, bucket, fn, rv, mech), count in halves.exit_mech.items():
        if count <= 0:
            continue
        if (
            not _key_ok(module, bucket, fn)
            or not _is_nonneg_int(rv)
            or not _is_nonneg_int(mech)
            or mech > MAX_MECH_ID
        ):
            conflict = True
            continue
        assert isinstance(module, str) and isinstance(bucket, str) and isinstance(fn, str)
        assert isinstance(rv, int) and isinstance(mech, int)
        fn_cell = _wal_fn_cell(gap, module, bucket, fn)
        mech_cell = (fn_cell.get("by_mechanism", {}) if fn_cell is not None else {}).get(
            f"0x{mech:08x}"
        )
        if fn_cell is None or not isinstance(mech_cell, dict):
            conflict = True
            continue
        fn_code_row = fn_cell["by_rv"].get(str(rv), {})
        fn_code_count = fn_code_row.get("count", 0) if isinstance(fn_code_row, dict) else 0
        mech_code_sum = 0
        for other in fn_cell.get("by_mechanism", {}).values():
            if not isinstance(other, dict):
                continue
            other_row = other.get("by_rv", {}).get(str(rv), {})
            other_count = other_row.get("count", 0) if isinstance(other_row, dict) else 0
            if isinstance(other_count, int) and not isinstance(other_count, bool):
                mech_code_sum += other_count
        mech_room = mech_cell["calls"] - _wal_rv_total(mech_cell["by_rv"])
        code_room = fn_code_count - mech_code_sum
        fit = min(count, mech_room, code_room) if min(mech_room, code_room) > 0 else 0
        if fit <= 0:
            conflict = True
            continue
        rv_row = mech_cell["by_rv"].setdefault(str(rv), {"name": ckr_name(rv), "count": 0})
        rv_row["count"] += fit
        if fit < count:
            conflict = True
    for module in created_modules:
        module_block = by_module.get(module)
        if isinstance(module_block, dict):
            module_block["buckets"] = ensure_five_buckets(module_block["buckets"])
    return conflict


def _fold_wal_lines(lines: list[dict[str, Any]]) -> _WalFold:
    """Fold validated WAL lines to counts + metadata (B1/M1).

    Accumulates halves, then merges them into an empty block: the same
    merger the gap uses against its snapshot, so lone exits conflict
    and drop here exactly as they would with no snapshot to join.
    """
    acc = _accumulate_wal_lines(lines)
    gap: dict[str, Any] = {"total_calls": 0, "by_module": {}}
    merge_conflict = _merge_wal_halves(gap, acc.halves)
    block = gap if gap["total_calls"] > 0 else None
    return _WalFold(
        block,
        acc.receipts,
        acc.loss_keys,
        acc.unkeyed,
        acc.spawned,
        acc.consumed,
        acc.conflict or merge_conflict,
    )


WAL_SEGMENT_INFIX = ".wal-"


WAL_SEGMENT_SUFFIX = ".jsonl"


_WAL_ABSENT: Any = object()


def _wal_segment_index(name: str, stem: str | None) -> int | None:
    """Segment index for a WAL filename, else None (never raises).

    With ``stem`` the name must be exactly
    ``{stem}.wal-<digits>.jsonl`` (the enumerator's view); with None
    any stem matches (the consume classifier's view).
    """
    if not name.endswith(WAL_SEGMENT_SUFFIX):
        return None
    core = name[: -len(WAL_SEGMENT_SUFFIX)]
    if stem is not None:
        prefix = stem + WAL_SEGMENT_INFIX
        if not core.startswith(prefix):
            return None
        digits = core[len(prefix) :]
    else:
        head, sep, digits = core.rpartition(WAL_SEGMENT_INFIX)
        if not sep or not head:
            return None
    if not digits or not digits.isascii() or not digits.isdigit():
        return None
    try:
        return int(digits)
    except ValueError:
        return None


def _wal_segments_for_sidecar(sidecar_path: Path, uuid: str) -> list[tuple[int, Path]]:
    """List ``(index, path)`` WAL segments beside a sidecar, index-sorted.

    Literal name matching (never glob: hostile stems must not widen
    the scan); foreign spellings pass through silently like
    garbage-named sidecars. A missing directory reads as no segments
    (most producers never rotate); a proven-persistent listing fault
    defers the producer (hidden evidence must never publish through).
    """
    name = sidecar_path.name
    stem = name[: -len(SIDECAR_SUFFIX)] if name.endswith(SIDECAR_SUFFIX) else name
    directory = sidecar_path.parent
    attempts = 0
    while True:
        try:
            with os.scandir(directory) as entries:
                found = [
                    (index, Path(entry.path))
                    for entry in entries
                    if (index := _wal_segment_index(entry.name, stem)) is not None
                ]
        except FileNotFoundError:
            return []
        except NotADirectoryError:
            return []
        except OSError:
            attempts += 1
            if attempts >= 3:
                raise _DeferProducerError(uuid, None, source=str(directory)) from None
            time.sleep(0.001)
            continue
        except ValueError:
            return []
        found.sort(key=lambda item: item[0])
        return found


def _wal_covered_through(
    wal_segs: list[tuple[int, list[str]]],
    wal_seq: int,
    journal_seq: int,
    journal_lines: list[str],
) -> tuple[int, dict[int, int]]:
    """(coverage end, calls by seq) of the proved WAL prefix (B1 tmp rule).

    Walks the ordered tail from the mark: foldable and windows-covered
    lines advance contiguity; a seq gap, a corrupt line (M1(d) or future
    epoch), a malformed ingest row, or a torn middle ends the proved
    prefix -- a tmp past it holds for adjudication instead of deleting
    on a partial proof. The per-seq call counts (1 per entry, row sums
    per ingest, 0 for metadata) let callers check content, not just
    position: a tmp may carry snapshot-only counts (direct calls ride
    no lines) past an otherwise-covered mark.
    """
    from pkcs11_check.core.call_counters import (  # lazy: call_counters imports this module
        _parse_flat_rows,
    )

    n = len(_valid_journal_windows(journal_lines)[0])
    # The fold drops windows-covered lines, so walk the ordered stream
    # directly (twin of the loop in _parse_wal_tail with
    # break-instead-of-voice semantics): covered means folded or
    # windows-covered ([journal_seq, n)).
    ordered: list[dict[str, Any]] = []
    for _, lines in sorted(wal_segs):
        for pos, raw in enumerate(lines):
            try:
                parsed: Any = _json_loads_evidence(raw)
            except ValueError:
                if pos != len(lines) - 1:
                    break
                continue
            if _valid_wal_line(parsed) is None:
                break
            ordered.append(parsed)
    end = wal_seq
    calls_by_seq: dict[int, int] = {}
    last_epoch: int | None = None
    for rec in ordered:
        seq = rec["seq"]
        if seq < wal_seq:
            continue
        if seq != end:
            break
        epoch = rec["epoch"]
        if last_epoch is not None and epoch < last_epoch:
            break
        if epoch > n or epoch < journal_seq:
            break
        kind = rec["kind"]
        if kind == "entry":
            calls_by_seq[seq] = 1
        elif kind == "ingest":
            parsed = _parse_flat_rows(rec["units"])
            if len(parsed) != len(rec["units"]):
                break
            calls_by_seq[seq] = sum(count for _, _, _, count, _ in parsed)
        last_epoch = epoch
        end = seq + 1
    return end, calls_by_seq


def _wal_seg_paths_quiet(sidecar_path: Path) -> list[Path]:
    """WAL segment paths beside a sidecar; [] on any fault (never raises).

    For consume/retain/veto lists, which must never fail their caller:
    the read path already deferred before any consume, so a fault here
    only strands segments for a later sweep (their counts published).
    """
    try:
        return [path for _, path in _wal_segments_for_sidecar(sidecar_path, "")]
    except (OSError, ValueError, _DeferProducerError):
        return []


def _has_bad_last_line(sidecar_path: Path) -> bool:
    """Whether the last line of the log of a process cannot be read.

    It was cut off, or something wrote over it. The fold leaves it out without a word, so a call
    or a return can be missing.
    """
    for path in _wal_seg_paths_quiet(sidecar_path)[-1:]:
        with suppress(OSError):
            lines, _, cut_off = path.read_bytes().rpartition(b"\n")
            if cut_off or not lines:
                return bool(cut_off)
            last = lines.rpartition(b"\n")[2].decode("utf-8", errors="replace")
            try:
                return _valid_wal_line(_json_loads_evidence(last)) is None
            except ValueError:
                return True
    return False


def _read_wal_segments_strict(
    seg_paths: list[tuple[int, Path]], uuid: str, digests: dict[str, str] | None
) -> list[tuple[int, list[str]]]:
    """Read WAL segments to ``(index, lines)`` plus digest binds (#88R27-3).

    Same contract as :func:`_read_journal_lines_strict` per segment: a
    listed-then-vanished segment drops its index (a non-tail hole
    conflicts at parse; a vanished tail reads as a rotation that never
    landed, like a deleted journal); only a proven-persistent read
    fault defers the producer.
    """
    out: list[tuple[int, list[str]]] = []
    for index, seg_path in seg_paths:
        attempts = 0
        while True:
            try:
                data = seg_path.read_bytes()
            except FileNotFoundError:
                break
            except OSError:
                attempts += 1
                if attempts >= 3:
                    raise _DeferProducerError(uuid, None, source=seg_path.name) from None
                time.sleep(0.001)
                continue
            except ValueError:
                break
            text = data.decode("utf-8", errors="replace")
            lines = text.splitlines()
            if data and not data.endswith(b"\n") and lines:
                # The writer's final newline is the commit byte (F4): an
                # unterminated last line is torn even when it parses
                # (a complete-JSON-minus-newline phantom must not fold).
                lines.pop()
            out.append((index, [line for line in lines if line.strip()]))
            if digests is not None:
                digests.setdefault(str(seg_path), hashlib.sha256(data).hexdigest())
            break
    return out


def _merge_wal_gap_extras(
    sidecar: dict[str, Any],
    *,
    loss_keys: list[dict[str, str]],
    unkeyed_lost: int,
    spawned: list[dict[str, Any]],
    consumed: list[dict[str, Any]],
) -> bool:
    """Merge WAL metadata channels into the working sidecar; True when conflicted.

    Downstream readers (loss remainder, spawn deferral, orphan adoption)
    then see one coherent snapshot covering the mark and the tail. Empty
    channels touch nothing; garbage fields fail closed per channel: lost
    keys replace silently (a non-list field already reads absent, #88R42-6);
    the loss scalar and consumed probes replace and conflict (the conflict
    is the voice); spawn records skip and conflict (the garbage already
    defers, so the replacement would lift a fail-closed hold).
    """
    conflict = False
    if loss_keys:
        existing = sidecar.get("lost_keys", _WAL_ABSENT)
        if existing is _WAL_ABSENT:
            sidecar["lost_keys"] = list(loss_keys)
        elif isinstance(existing, (list, tuple)):
            sidecar["lost_keys"] = [*existing, *loss_keys]
        else:
            # A non-list field reads absent for extraction (#88R42-6),
            # silently: it granted nothing, so the WAL keys replace it.
            sidecar["lost_keys"] = list(loss_keys)
    if unkeyed_lost:
        existing = sidecar.get("probes_lost", _WAL_ABSENT)
        if existing is _WAL_ABSENT:
            sidecar["probes_lost"] = unkeyed_lost
        elif _is_nonneg_int(existing):
            assert isinstance(existing, int)
            sidecar["probes_lost"] = existing + unkeyed_lost
        else:
            sidecar["probes_lost"] = unkeyed_lost
            conflict = True
    if spawned:
        existing = sidecar.get("spawned_children", _WAL_ABSENT)
        if existing is _WAL_ABSENT:
            sidecar["spawned_children"] = list(spawned)
        elif isinstance(existing, (list, tuple)):
            sidecar["spawned_children"] = [*existing, *spawned]
        else:
            conflict = True
    if consumed:
        existing = sidecar.get("consumed_probes", _WAL_ABSENT)
        if existing is _WAL_ABSENT:
            sidecar["consumed_probes"] = list(consumed)
        elif isinstance(existing, (list, tuple)):
            sidecar["consumed_probes"] = [*existing, *consumed]
        else:
            sidecar["consumed_probes"] = list(consumed)
            conflict = True
    return conflict


def _path_is_dir(path: Path | str) -> PathState:
    """Whether a path is a directory, faults distinguished (#88R24-1).

    Same tri-state as :func:`_path_state`, but ``present`` additionally
    requires directory-ness (a file where a directory belongs reads
    ``missing``: callers skip it exactly as before). The stat follows
    symlinks like the pre-tri-state ``Path.is_dir`` did: a link to a
    directory reads present, a link to a file or a broken link reads
    missing, a loop reads missing (ELOOP), and a link into an
    unreadable directory reads unreadable (#88R25-7). Single stat, so
    no check-then-act gap. Never raises.
    """
    try:
        mode = os.stat(path).st_mode
    except OSError as exc:
        if exc.errno in _MISSING_ERRNOS:
            return "missing"
        return "unreadable"
    except ValueError:
        return "missing"
    return "present" if stat.S_ISDIR(mode) else "missing"


def _malformed_loss_entries(raw: Any) -> list[Any]:
    """Raw key-list entries the extractor's validator rejects (#88R42-6).

    A non-list field reads no entries (absent for extraction, never a
    key claim). Never raises.
    """
    if not isinstance(raw, list):
        return []
    return [entry for entry in raw if not is_lost_key(entry)]


def _warn_malformed_loss_keys(raw: Any, *, context: str) -> int:
    """Warn loudly naming malformed entries in a raw key list (#88R42-6).

    Returns the malformed count (0 silently when clean). Strict
    harvest drops these entries everywhere; the warn keeps the drop
    loud and names the entries so forensics can find them. The
    caller retains the source while any loss stays unaccounted.
    Never raises.
    """
    malformed = _malformed_loss_entries(raw)
    if not malformed:
        return 0
    shown = ", ".join(repr(entry) for entry in malformed[:3])
    if len(malformed) > 3:
        shown += f", +{len(malformed) - 3} more"
    warnings.warn(
        f"{context} carries {len(malformed)} malformed lost key(s) "
        f"(extraction ignores them): {shown}",
        UserWarning,
        stacklevel=3,
    )
    return len(malformed)


def _raise_for_sidecar_body_mismatch(
    sidecar_path: Path, body: Any | None, uuid: str, unit: str | None
) -> None:
    """Refuse a sidecar body that misidentifies its producer (#88R35-7/#88R36-5).

    A recognized filename with a body naming another producer (or
    nothing at all) must not publish under the authoritative uuid:
    raises unit-carrying ``_DeferProducerError`` (a rerun
    re-establishes the evidence) instead of skipping silently or
    misfolding corrupt counts. Missing, torn, and garbage-named
    sidecars pass through (existing debris behavior). Never returns
    normally when mismatched.
    """
    if not isinstance(body, dict):
        return
    if _uuid_from_evidence_name(sidecar_path.name) is None:
        return
    body_uuid = body.get("worker_uuid")
    if body_uuid == uuid:
        return
    raise _DeferProducerError(
        uuid,
        None,
        source=sidecar_path.name,
        reason="contradiction" if is_worker_uuid(body_uuid) else "unidentified-body",
        unit=unit,
    )


def _uuid_from_evidence_name(name: str) -> str | None:
    """Return the producer uuid bound by a sidecar/journal/WAL filename, else None."""
    for suffix in (SIDECAR_SUFFIX, JOURNAL_SUFFIX):
        if name.endswith(suffix):
            stem = name[: -len(suffix)]
            candidate = stem.split("-", 1)[0]
            return candidate if is_worker_uuid(candidate) else None
    if _wal_segment_index(name, None) is not None:
        stem = name.rpartition(WAL_SEGMENT_INFIX)[0]
        candidate = stem.split("-", 1)[0]
        return candidate if is_worker_uuid(candidate) else None
    return None


#: Veto verdicts for a registry sidecar body (#88R36-5/#88R38-5).
_BodyVerdict = Literal["ok", "mismatch", "unreadable"]


def _registry_body_verdict(sidecar_path: Path, uuid: str) -> tuple[_BodyVerdict, str | None]:
    """Veto verdict for a registry sidecar body, plus its digest (#88R36-5/#88R38-5/#88R39-4).

    ``"mismatch"`` for a recognized filename whose present dict body
    names another producer (or nothing at all); ``"unreadable"`` when
    the body persistently fails to read (an I/O fault never proves
    debris, and a stat-present file can still be body-unreadable --
    THAT is the hole a stat-guarded unlink cannot see); ``"ok"``
    otherwise (missing, torn, garbage-named: existing debris and
    fault paths handle them). Read-based, never :func:`_path_state`,
    so shield lookups keep their order. The digest binds the exact
    bytes the verdict read (None when no bytes bound), so removal
    re-verifies the veto-checked body instead of trusting a stale
    read (#88R39-4). A path that cannot even be hashed (a hostile or
    corrupt registry field smuggling null bytes) vetoes as
    ``"unreadable"``: unopenable bytes never authorize deletion.
    Never raises.
    """
    try:
        status, body, digest = _read_json_evidence_digested(sidecar_path)
    except ValueError:
        return ("unreadable", None)
    if status == "unreadable":
        return ("unreadable", None)
    if _uuid_from_evidence_name(sidecar_path.name) is None:
        return ("ok", digest)
    if status != "ok" or not isinstance(body, dict):
        return ("ok", digest)
    if body.get("worker_uuid") != uuid:
        return ("mismatch", digest)
    return ("ok", digest)


def _consistent_sidecar_owner(path: Path) -> str | None:
    """Body uuid of an attesting sidecar, else None (#88R44-[A]r21).

    Fresh read through the SHARED attestation rule (#88R44-[A]r22,
    Codex R21-2 -- the private copy used to reject claimless
    valid bodies the census trusted): deletion re-reads the
    basis instead of trusting the scan. Never raises.
    """
    status, sidecar = _read_json_evidence(path)
    return _sidecar_attested_owner(path.name, status, sidecar)


def _owner_evidence_survives(root: Path, census: _OwnerCensus, uuid: str) -> bool:
    """Whether clean evidence still attests one uuid (#88R44-[A]r21, Codex R20-2).

    Re-reads every trust-basis file instead of trusting the
    scan: a basis replaced between scan and deletion no longer
    attests, even when the census still lists its owner. A probe
    check alone cannot catch owner-evidence changes, so deletion
    verifies its own basis. Registries must validate; sidecars
    must parse with a matching body uuid. Uncounted owners skip
    the scan outright (#88R44-[A]r23, Codex R22-5): every
    trust-basis owner is added to the census uuids at the same
    three construction sites, so no basis can attest an owner
    the census never saw. Never raises.
    """
    if uuid not in census.uuids:
        return False
    for owner, key in census.trusted_by:
        if owner != uuid:
            continue
        path = root / key
        if key.startswith(f"{REGISTRY_DIRNAME}/"):
            content = read_registry_file(path)
            if content is not None and content["worker_uuid"] == uuid:
                return True
        elif _consistent_sidecar_owner(path) == uuid:
            return True
    return False
