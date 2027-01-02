"""The WAL of the call counters: one line for each call, in segments (see call_counters)."""

from __future__ import annotations

import json
import warnings
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Protocol

from pkcs11_check.core._durability_io import CounterPersistenceError
from pkcs11_check.core._durability_wal import WAL_SEGMENT_INFIX, WAL_SEGMENT_SUFFIX
from pkcs11_check.core._jsonl_append import AppendError, JsonlAppender

WAL_SEGMENT_UNITS_CAP = 4096
WAL_SEGMENT_BYTES_CAP = 1 << 20
_wal_clear_warned = False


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
        self._appender = self._new_segment(0)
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

    def persist_ready(self, rest: str, epoch: int) -> bool:
        """Append a line of which only the numbers at its beginning are missing.

        Returns `rotation_due`.
        """
        if self._poison_seq is not None:
            raise CounterPersistenceError(
                f"WAL tail poisoned at seq {self._poison_seq}: snapshot required"
            )
        seq = self._next_seq
        try:
            written = self._appender.append_ready(
                f'{{"seq":{seq},"epoch":{epoch},{rest}'.encode("ascii")
            )
        except AppendError as exc:
            if exc.bytes_written > 0:
                self._poison_seq = seq
            raise CounterPersistenceError(f"WAL append failed: {exc}") from exc
        self._next_seq = seq + 1
        self._seg_units = units = self._seg_units + 1
        self._seg_bytes = size = self._seg_bytes + written
        return units >= self._units_cap or size >= self._bytes_cap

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
        fresh = self._new_segment(self._segment_index + 1)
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

    def _new_segment(self, index: int) -> JsonlAppender:
        """The file of a segment. It is never a part of the memory of this process.

        Each line leaves the process with a write, and the entry does so before its call. A
        module that then writes where it must not cannot change what is said about it.
        """
        return JsonlAppender(self._segment_path(index))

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


class ReadyLine:
    """What is the same in every call of one function, worked out at the first of them.

    ``rest`` is its line for the WAL without the numbers in front (see ``WalSink._encode_hot``).
    """

    __slots__ = ("key", "mech_key", "rest")

    def __init__(
        self, module: str, bucket: str, fn: str, mech: int | None, rv: int | None = None
    ) -> None:
        returned = () if rv is None else (rv,)
        self.key: Any = (module, bucket, fn, *returned)
        self.mech_key: Any = None if mech is None else (*self.key, mech)
        kind = "entry" if rv is None else "exit"
        line: dict[str, Any] = {"kind": kind, "module": module, "bucket": bucket, "fn": fn}
        if mech is not None:
            line["mech"] = mech
        self.rest = json.dumps(line)[1:-1] + ("}\n" if rv is None else f',"rv":{rv}}}\n')
