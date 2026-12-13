"""Unit tests for the counter WAL writer (WalSink + line encoding)."""

from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
import warnings
from pathlib import Path
from unittest import mock

import pytest

from pkcs11_check.core._counters_durability import CounterPersistenceError
from pkcs11_check.core.call_counters import WalSink

HOSTILE_STRINGS = [
    'C_Sign"; DROP TABLE x; --',
    "fn\\with\\backslashes",
    "ünïcödé-µ",
    'quote"inside',
    "tab\there",
    "brace}{colon:",
    "0x00001081",
    "",
    "A" * 300,
]


def _sink(tmp_path: Path, **kwargs) -> WalSink:
    return WalSink(directory=tmp_path, stem="wkr-nonce", **kwargs)


def test_append_entry_exit_lines_with_seq_and_epoch(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    try:
        sink.persist("entry", {"module": "m", "bucket": "test", "fn": "C_Sign"}, epoch=0)
        sink.persist("exit", {"module": "m", "bucket": "test", "fn": "C_Sign", "rv": 0}, epoch=0)
        assert sink.committed_seq == 1
    finally:
        sink.close()
    lines = (tmp_path / "wkr-nonce.wal-0.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first, second = (json.loads(line) for line in lines)
    assert (first["seq"], first["epoch"], first["kind"]) == (0, 0, "entry")
    assert (second["seq"], second["epoch"], second["kind"]) == (1, 0, "exit")
    assert second["rv"] == 0


def test_unknown_kind_raises(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    try:
        with pytest.raises(ValueError, match="unknown WAL kind"):
            sink.persist("direct", {"module": "m", "bucket": "t", "fn": "C_X"}, epoch=0)
    finally:
        sink.close()


def test_hot_line_unexpected_field_raises(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    try:
        with pytest.raises(ValueError, match="unexpected fields"):
            sink.persist(
                "entry",
                {"module": "m", "bucket": "t", "fn": "C_X", "bogus": 1},
                epoch=0,
            )
    finally:
        sink.close()


def test_encoded_lines_roundtrip_hostile_strings(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    expect: list[dict] = []
    try:
        for i, fn in enumerate(HOSTILE_STRINGS):
            fields = {"module": f"mod/{i}", "bucket": "test", "fn": fn}
            sink.persist("entry", fields, epoch=0)
            expect.append({"seq": i, "epoch": 0, "kind": "entry", **fields})
    finally:
        sink.close()
    raw = (tmp_path / "wkr-nonce.wal-0.jsonl").read_bytes()
    assert b"\r" not in raw
    lines = raw.decode("utf-8").splitlines()
    assert len(lines) == len(expect)
    for line, want in zip(lines, expect):
        assert json.loads(line) == want


def test_rotation_opens_new_segment(tmp_path: Path) -> None:
    sink = _sink(tmp_path, units_cap=3)
    try:
        sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_A"}, epoch=0)
        assert not sink.rotation_due()
        sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_B"}, epoch=0)
        assert not sink.rotation_due()
        sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_C"}, epoch=0)
        assert sink.rotation_due()
        sink.rotate()
        assert not sink.rotation_due()
        sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_D"}, epoch=0)
        assert sink.committed_seq == 3
    finally:
        sink.close()
    seg0 = (tmp_path / "wkr-nonce.wal-0.jsonl").read_text(encoding="utf-8").splitlines()
    seg1 = (tmp_path / "wkr-nonce.wal-1.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(seg0) == 3 and len(seg1) == 1
    assert json.loads(seg1[0])["seq"] == 3


def test_failed_append_poison_blocks_until_checkpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_write = os.write
    calls = 0

    def partial_then_fail(fd: int, data: bytes) -> int:
        nonlocal calls
        calls += 1
        if calls == 2:
            return real_write(fd, data[:10])
        if calls == 3:
            raise OSError(errno.EIO, "injected fault")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", partial_then_fail)
    sink = _sink(tmp_path)
    try:
        sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_A"}, epoch=0)
        assert sink.committed_seq == 0
        with pytest.raises(CounterPersistenceError):
            sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_B"}, epoch=0)
        with pytest.raises(CounterPersistenceError):
            sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_C"}, epoch=0)
        sink.note_snapshot(0)
        with pytest.raises(CounterPersistenceError):
            sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_B"}, epoch=0)
        sink.note_snapshot(2)
        sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_D"}, epoch=0)
        assert sink.committed_seq == 2
    finally:
        sink.close()


def test_failed_append_zero_bytes_reuses_seq(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_write = os.write
    calls = 0

    def fail_once(fd: int, data: bytes) -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError(errno.EIO, "injected fault")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", fail_once)
    sink = _sink(tmp_path)
    try:
        with pytest.raises(CounterPersistenceError):
            sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_A"}, epoch=0)
        sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_A"}, epoch=0)
        assert sink.committed_seq == 0
    finally:
        sink.close()
    (line,) = (tmp_path / "wkr-nonce.wal-0.jsonl").read_text(encoding="utf-8").splitlines()
    assert json.loads(line)["fn"] == "C_A"


def test_op_count_pin_one_write_no_reopen_no_dumps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_write, real_open, real_dumps = os.write, os.open, json.dumps
    counts = {"write": 0, "open": 0, "dumps": 0}

    def counting_write(fd: int, data: bytes) -> int:
        counts["write"] += 1
        return real_write(fd, data)

    def counting_open(*args, **kwargs):  # type: ignore[no-untyped-def]
        counts["open"] += 1
        return real_open(*args, **kwargs)

    def counting_dumps(*args, **kwargs):  # type: ignore[no-untyped-def]
        counts["dumps"] += 1
        return real_dumps(*args, **kwargs)

    sink = _sink(tmp_path)
    try:
        sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_Sign"}, epoch=0)
        monkeypatch.setattr(os, "write", counting_write)
        monkeypatch.setattr(os, "open", counting_open)
        monkeypatch.setattr(json, "dumps", counting_dumps)
        for _ in range(50):
            sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_Sign"}, epoch=0)
        assert counts == {"write": 50, "open": 0, "dumps": 0}
    finally:
        sink.close()


def test_bulk_kinds_roundtrip_as_full_lines(tmp_path: Path) -> None:
    sink = _sink(tmp_path)
    try:
        sink.persist(
            "ingest",
            {"units": [{"fn": "C_Sign", "calls": 4}], "receipts": [], "consumed": []},
            epoch=1,
        )
        sink.persist("lost", {"parent_uuid": "u" * 32, "probe_seq": 7}, epoch=1)
        sink.persist("spawn", {"worker_uuid": "v" * 32, "probe_seq": 7, "slot": "s"}, epoch=1)
    finally:
        sink.close()
    lines = (tmp_path / "wkr-nonce.wal-0.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    kinds = [json.loads(line) for line in lines]
    assert [rec["kind"] for rec in kinds] == ["ingest", "lost", "spawn"]
    assert [rec["seq"] for rec in kinds] == [0, 1, 2]
    assert kinds[0]["units"] == [{"fn": "C_Sign", "calls": 4}]
    assert kinds[1]["probe_seq"] == 7


def test_rotate_while_poisoned_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.core._counters_durability import CounterPersistenceError

    real_write = os.write
    calls = 0

    def partial_then_fail(fd: int, data: bytes) -> int:
        nonlocal calls
        calls += 1
        if calls == 2:
            return real_write(fd, data[:10])
        if calls == 3:
            raise OSError(errno.EIO, "injected fault")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", partial_then_fail)
    sink = _sink(tmp_path)
    try:
        sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_A"}, epoch=0)
        with pytest.raises(CounterPersistenceError):
            sink.persist("entry", {"module": "m", "bucket": "t", "fn": "C_B"}, epoch=0)
        with pytest.raises(CounterPersistenceError):
            sink.rotate()
        sink.note_snapshot(2)
        sink.rotate()
    finally:
        sink.close()


def _wline(seq: int, epoch: int, kind: str, **fields) -> str:
    rec = {"seq": seq, "epoch": epoch, "kind": kind}
    rec.update(fields)
    return json.dumps(rec)


def _entry(seq: int, epoch: int, fn: str = "C_Sign") -> str:
    return _wline(seq, epoch, "entry", module="m", bucket="test", fn=fn)


class TestWalReplay:
    """Collector WAL replay: parse, arms, fold (M1)."""

    def test_empty_wal_is_silent_noop(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        lines, conflict = durability._parse_wal_tail([], wal_seq=None, journal_seq=0, n=0)
        assert lines == [] and conflict is False

    def test_clean_tail_folds_in_order(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [
            (
                0,
                [
                    _entry(0, 0),
                    _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
                    _entry(2, 0),
                ],
            )
        ]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is False
        assert [ln["seq"] for ln in lines] == [0, 1, 2]

    def test_torn_tail_last_segment_is_benign(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 0), '{"seq": 1, "epoch": 0, "kind": "ent'])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is False
        assert [ln["seq"] for ln in lines] == [0]

    def test_torn_middle_conflicts_and_folds_valid(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 0), "NOT JSON {{{", _entry(2, 0)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is True
        assert [ln["seq"] for ln in lines] == [0, 2]

    def test_seq_gap_conflicts_and_folds_valid(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 0), _entry(5, 0)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is True
        assert [ln["seq"] for ln in lines] == [0, 5]

    def test_missing_segment_file_conflicts(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 0)]), (2, [_entry(1, 0)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is True
        assert [ln["seq"] for ln in lines] == [0, 1]

    def test_epoch_below_n_skipped_silently(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 0), _entry(1, 1), _entry(2, 2)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=2)
        assert conflict is False
        assert [ln["seq"] for ln in lines] == [2]

    def test_epoch_above_n_conflicts_and_skips(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 5)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=2)
        assert conflict is True
        assert lines == []

    def test_epoch_below_snapshot_seq_conflicts(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 0)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=1, n=2)
        assert conflict is True
        assert lines == []

    def test_epoch_at_snapshot_seq_below_n_skips(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 1), _entry(1, 2)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=1, n=2)
        assert conflict is False
        assert [ln["seq"] for ln in lines] == [1]

    def test_missing_journal_seq_with_lines_conflicts(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 0)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=None, n=0)
        assert conflict is True
        assert lines == []

    def test_unterminated_parseable_tail_drops(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability

        seg = tmp_path / "s.wal-0.jsonl"
        seg.write_bytes((_entry(0, 0) + "\n" + _entry(1, 0)).encode("utf-8"))
        got = durability._read_wal_segments_strict([(0, seg)], "u", None)
        assert len(got) == 1 and got[0][0] == 0
        assert got[0][1] == [_entry(0, 0)]

    def test_terminated_tail_keeps_all(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability

        seg = tmp_path / "s.wal-0.jsonl"
        seg.write_text(_entry(0, 0) + "\n" + _entry(1, 0) + "\n", encoding="utf-8")
        got = durability._read_wal_segments_strict([(0, seg)], "u", None)
        assert len(got[0][1]) == 2

    def test_epoch_decrease_conflicts_and_skips(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 2), _entry(1, 1)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=2)
        assert conflict is True
        assert [ln["seq"] for ln in lines] == [0]

    def test_lines_below_mark_skipped(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 0), _entry(1, 0), _entry(2, 0)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=2, journal_seq=0, n=0)
        assert conflict is False
        assert [ln["seq"] for ln in lines] == [2]

    def test_missing_mark_with_lines_conflicts_and_folds_nothing(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 0)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=None, journal_seq=0, n=0)
        assert conflict is True
        assert lines == []

    def test_malformed_line_conflicts_and_folds_valid(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        bad = _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign")
        segs = [(0, [_entry(0, 0), bad, _entry(2, 0)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is True
        assert [ln["seq"] for ln in lines] == [0, 2]

    def test_unknown_kind_conflicts_and_skips(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_entry(0, 0), _wline(1, 0, "teleport", module="m")])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is True
        assert [ln["seq"] for ln in lines] == [0]


def _wexit(seq: int, epoch: int, rv: int, fn: str = "C_Sign") -> str:
    return _wline(seq, epoch, "exit", module="m", bucket="test", fn=fn, rv=rv)


class TestWalFold:
    """WAL tail fold: lines to counts, loss, spawn, receipts (M1/B1)."""

    def test_entry_exit_fold_to_block_cells(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        lines = [
            json.loads(_entry(0, 0)),
            json.loads(_entry(1, 0)),
            json.loads(_wexit(2, 0, 0)),
            json.loads(_wexit(3, 0, 7)),
        ]
        folded = durability._fold_wal_lines(lines)
        assert folded.conflict is False
        assert folded.block is not None
        assert folded.block["total_calls"] == 2
        fn = folded.block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Sign"]
        assert fn["calls"] == 2
        assert fn["by_rv"]["0"]["count"] == 1
        assert fn["by_rv"]["7"]["count"] == 1

    def test_mech_lines_fold_to_mechanism_cells(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        lines = [
            json.loads(_wline(0, 0, "entry", module="m", bucket="test", fn="C_E", mech=0x1081)),
            json.loads(
                _wline(1, 0, "exit", module="m", bucket="test", fn="C_E", rv=0, mech=0x1081)
            ),
        ]
        folded = durability._fold_wal_lines(lines)
        assert folded.conflict is False
        assert folded.block is not None
        assert folded.block["total_calls"] == 1
        fn = folded.block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_E"]
        mech = fn["by_mechanism"]["0x00001081"]
        assert mech["calls"] == 1
        assert mech["by_rv"]["0"]["count"] == 1

    def test_ingest_rows_fold_with_receipts_and_consumed(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        units = [["m", "C_Sign", 0, 3, None], ["m", "C_Sign", None, 2, None]]
        receipts = [{"worker_uuid": "c" * 32, "probe_seq": 4}]
        consumed = [{"worker_uuid": "d" * 32, "probe_seq": 5}]
        lines = [
            json.loads(
                _wline(
                    0, 0, "ingest", bucket="test", units=units, receipts=receipts, consumed=consumed
                )
            )
        ]
        folded = durability._fold_wal_lines(lines)
        assert folded.conflict is False
        assert folded.block is not None
        assert folded.block["total_calls"] == 5
        assert folded.receipts == receipts
        assert folded.consumed == [{"worker_uuid": "d" * 32, "probe_seq": 5}]

    def test_malformed_ingest_row_conflicts_and_folds_valid(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        units = [["m", "C_Sign", 0, 3, None], ["bogus"]]
        lines = [
            json.loads(_wline(0, 0, "ingest", bucket="test", units=units, receipts=[], consumed=[]))
        ]
        folded = durability._fold_wal_lines(lines)
        assert folded.conflict is True
        assert folded.block is not None
        assert folded.block["total_calls"] == 3

    def test_lost_keys_union_and_unkeyed_sum(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        lines = [
            json.loads(
                _wline(
                    0,
                    0,
                    "lost",
                    keys=[{"parent_uuid": "a" * 32, "probe_seq": 1}],
                    unkeyed=2,
                )
            ),
            json.loads(
                _wline(
                    1,
                    0,
                    "lost",
                    keys=[{"parent_uuid": "b" * 32, "probe_seq": 2}],
                    unkeyed=0,
                )
            ),
        ]
        folded = durability._fold_wal_lines(lines)
        assert folded.conflict is False
        assert folded.block is None
        assert folded.unkeyed == 2
        assert {(k["parent_uuid"], k["probe_seq"]) for k in folded.loss_keys} == {
            ("a" * 32, 1),
            ("b" * 32, 2),
        }

    def test_malformed_lost_key_floors_to_unkeyed(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        lines = [
            json.loads(
                _wline(0, 0, "lost", keys=[{"parent_uuid": "nope", "probe_seq": 1}], unkeyed=0)
            )
        ]
        folded = durability._fold_wal_lines(lines)
        assert folded.conflict is False
        assert folded.loss_keys == []
        assert folded.unkeyed == 1

    def test_spawn_lines_append(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        rec = {"probe_seq": 4, "slot": "s", "pid": 4242}
        lines = [json.loads(_wline(0, 0, "spawn", **rec))]
        folded = durability._fold_wal_lines(lines)
        assert folded.conflict is False
        assert folded.spawned == [rec]

    def test_empty_fold_yields_no_block(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        folded = durability._fold_wal_lines([])
        assert folded.conflict is False
        assert folded.block is None
        assert folded.receipts == [] and folded.unkeyed == 0


def _gap_sidecar(wal_seq: int | None = 0, journal_seq: int | None = 0, **extra: object) -> dict:
    sidecar: dict = {"in_progress": {"total_calls": 0, "by_module": {}}}
    if wal_seq is not None:
        sidecar["wal_seq"] = wal_seq
    if journal_seq is not None:
        sidecar["journal_seq"] = journal_seq
    sidecar.update(extra)
    return sidecar


class TestGapWalWiring:
    """Dead-producer gap folds the WAL tail past the snapshot mark (M1)."""

    def test_wal_tail_counts_add_to_snapshot(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=0)
        segs = [
            (
                0,
                [
                    _entry(0, 0),
                    _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
                ],
            )
        ]
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is False
        assert gap.included is True
        assert gap.block is not None
        assert gap.block["total_calls"] == 1

    def test_wal_below_mark_skipped(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=2)
        segs = [
            (
                0,
                [
                    _entry(0, 0),
                    _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
                    _wline(2, 0, "entry", module="m", bucket="test", fn="C_New"),
                    _wline(3, 0, "exit", module="m", bucket="test", fn="C_New", rv=0),
                ],
            )
        ]
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is False
        assert gap.block is not None
        assert gap.block["total_calls"] == 1
        fns = gap.block["by_module"]["m"]["buckets"]["test"]["by_fn"]
        assert set(fns) == {"C_New"}

    def test_wal_receipts_loss_spawn_consumed_returned(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=0)
        units = [["m", "C_Sign", 0, 3, None]]
        receipts = [{"worker_uuid": "c" * 32, "probe_seq": 4}]
        consumed = [{"worker_uuid": "d" * 32, "probe_seq": 5}]
        segs = [
            (
                0,
                [
                    _wline(
                        0,
                        0,
                        "ingest",
                        bucket="test",
                        units=units,
                        receipts=receipts,
                        consumed=consumed,
                    ),
                    _wline(
                        1,
                        0,
                        "lost",
                        keys=[{"parent_uuid": "e" * 32, "probe_seq": 6}],
                        unkeyed=2,
                    ),
                    _wline(2, 0, "spawn", probe_seq=7, slot="s", pid=4242),
                ],
            )
        ]
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is False
        assert gap.receipts == receipts
        assert gap.consumed == consumed
        assert gap.spawned == [{"probe_seq": 7, "slot": "s", "pid": 4242}]
        assert gap.loss_keys == [{"parent_uuid": "e" * 32, "probe_seq": 6}]
        assert gap.unkeyed_lost == 2

    def test_missing_wal_mark_with_segments_conflicts_snapshot_folds(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=None)
        segs = [(0, [_entry(0, 0)])]
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is True
        # Zero counts: no partial, only the lost record (legacy contract).
        assert gap.block is None
        assert gap.receipts == [] and gap.unkeyed_lost == 0

    def test_missing_journal_seq_with_segments_conflicts(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=0, journal_seq=None)
        segs = [(0, [_entry(0, 0)])]
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is True
        assert gap.block is None

    def test_wal_conflict_continues_with_valid_counts(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=0)
        segs = [(0, [_entry(0, 0), "NOT JSON {{{", _entry(2, 0)])]
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is True
        assert gap.block is not None
        assert gap.block["total_calls"] == 2

    def test_no_wal_segs_legacy_extras_empty(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=None, journal_seq=None)
        gap = durability._gap_for_producer(sidecar, [], set(), "u")
        assert gap.conflict is False
        # Zero counts: no partial, only the lost record (legacy contract).
        assert gap.block is None
        assert gap.receipts == []
        assert gap.loss_keys == [] and gap.unkeyed_lost == 0
        assert gap.spawned == [] and gap.consumed == []


def _snap_block(
    entries: int = 0,
    exits: int = 0,
    entry_mech: int = 0,
    fn: str = "C_Sign",
    rv: int = 0,
    mech: int = 0x1081,
) -> dict:
    """A snapshot block via the production serializer (valid by build)."""
    from pkcs11_check.core.call_counters import _serialize

    key = ("m", "test", fn)
    entry = {key: entries} if entries else {}
    exit_rows = {(key[0], key[1], key[2], rv): exits} if exits else {}
    mech_rows = {(key[0], key[1], key[2], mech): entry_mech} if entry_mech else {}
    return _serialize(entry, exit_rows, mech_rows, {})


class TestWalParserMirror:
    """The WAL parser admits exactly what live admission emits."""

    def test_wal_buckets_match_live_admission(self) -> None:
        from pkcs11_check.core.call_counters import BUCKETS
        from pkcs11_check.core.counters_schema import BUCKETS_RC1

        assert frozenset(BUCKETS_RC1) == frozenset(BUCKETS)

    def test_empty_module_accepted(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_wline(0, 0, "entry", module="", bucket="test", fn="C_X")])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is False
        assert [ln["seq"] for ln in lines] == [0]

    def test_bad_bucket_rejected(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_wline(0, 0, "entry", module="m", bucket="nope", fn="C_X")])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is True
        assert lines == []

    def test_preflight_bucket_rejected(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_wline(0, 0, "entry", module="m", bucket="preflight", fn="C_X")])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is True
        assert lines == []

    def test_negative_rv_rejected(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [(0, [_wline(0, 0, "exit", module="m", bucket="test", fn="C_X", rv=-1)])]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is True
        assert lines == []

    def test_huge_mech_rejected(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        segs = [
            (
                0,
                [
                    _wline(
                        0,
                        0,
                        "entry",
                        module="m",
                        bucket="test",
                        fn="C_X",
                        mech=0xFFFFFFFFFFFFFFFF + 1,
                    )
                ],
            )
        ]
        lines, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
        assert conflict is True
        assert lines == []


class TestWalHalvesMerge:
    """Exits join snapshot cells by room; lone halves conflict and drop."""

    def test_lone_exit_conflicts_and_drops(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        lines = [json.loads(_wexit(0, 0, 0))]
        folded = durability._fold_wal_lines(lines)
        assert folded.conflict is True
        assert folded.block is None

    def test_entry_only_folds_valid_call(self) -> None:
        from pkcs11_check.core import _counters_durability as durability
        from pkcs11_check.core.counters_schema import is_module_first_block

        lines = [json.loads(_entry(0, 0))]
        folded = durability._fold_wal_lines(lines)
        assert folded.conflict is False
        assert folded.block is not None
        assert folded.block["total_calls"] == 1
        assert is_module_first_block(folded.block)
        fn = folded.block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Sign"]
        assert fn == {"calls": 1, "by_rv": {}}

    def test_bad_bucket_halves_conflict_and_drop(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        lines = [json.loads(_wline(0, 0, "entry", module="m", bucket="t", fn="C_X"))]
        folded = durability._fold_wal_lines(lines)
        assert folded.conflict is True
        assert folded.block is None

    def test_exit_joins_snapshot_cell_without_double_count(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=1, in_progress=_snap_block(entries=1))
        segs = [(0, [_wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0)])]
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is False
        assert gap.block is not None
        assert gap.block["total_calls"] == 1
        fn = gap.block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Sign"]
        assert fn["calls"] == 1
        assert fn["by_rv"]["0"]["count"] == 1

    def test_exit_beyond_room_conflicts_and_keeps_fitting(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=1, in_progress=_snap_block(entries=1, exits=1))
        segs = [(0, [_wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0)])]
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is True
        assert gap.block is not None
        assert gap.block["total_calls"] == 1
        fn = gap.block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Sign"]
        assert fn["by_rv"]["0"]["count"] == 1

    def test_mech_exit_joins_snapshot_mech_cell(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=1, in_progress=_snap_block(entries=1, entry_mech=1))
        segs = [
            (
                0,
                [
                    _wline(
                        1,
                        0,
                        "exit",
                        module="m",
                        bucket="test",
                        fn="C_Sign",
                        rv=0,
                        mech=0x1081,
                    )
                ],
            )
        ]
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is False
        assert gap.block is not None
        fn = gap.block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Sign"]
        assert fn["by_rv"]["0"]["count"] == 1
        assert fn["by_mechanism"]["0x00001081"]["by_rv"]["0"]["count"] == 1

    def test_boundary_kill_folds_window_once_skips_covered_lines(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        # Death between the journal append and the boundary snapshot:
        # the journal holds the window while the sidecar still marks
        # the previous one. The window's WAL lines must skip (covered),
        # never fold twice. wal_epoch is stale ballast the n-basis
        # ignores (it is what made the old basis misfire).
        sidecar = _gap_sidecar(
            wal_seq=0,
            journal_seq=0,
            in_progress={"total_calls": 0, "by_module": {}},
            wal_epoch=0,
        )
        window = {
            "nodeid": "a.py::t1",
            "block": _snap_block(entries=1, exits=1),
            "receipts": [],
        }
        segs = [
            (
                0,
                [
                    _entry(0, 0),
                    _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
                ],
            )
        ]
        gap = durability._gap_for_producer(sidecar, [json.dumps(window)], set(), "u", wal_segs=segs)
        assert gap.conflict is False
        assert gap.block is not None
        assert gap.block["total_calls"] == 1
        fn = gap.block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Sign"]
        assert fn["by_rv"]["0"]["count"] == 1

    def test_mech_exit_without_mech_room_drops_mech_keeps_fn(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _gap_sidecar(wal_seq=1, in_progress=_snap_block(entries=1))
        segs = [
            (
                0,
                [
                    _wline(
                        1,
                        0,
                        "exit",
                        module="m",
                        bucket="test",
                        fn="C_Sign",
                        rv=0,
                        mech=0x1081,
                    )
                ],
            )
        ]
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is True
        assert gap.block is not None
        fn = gap.block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Sign"]
        assert fn["by_rv"]["0"]["count"] == 1
        assert "by_mechanism" not in fn


_WAL_UUID = "d" * 31 + "0"


def _wal_sidecar_path(root: Path, uuid: str = _WAL_UUID) -> Path:
    return root / f"{uuid}-nonce1.partial.json"


class TestWalSegmentFiles:
    """Segment enumeration, strict read, and family membership."""

    def test_enumerator_lists_sorted_segments(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _wal_sidecar_path(tmp_path)
        (tmp_path / f"{_WAL_UUID}-nonce1.wal-2.jsonl").write_text("a\n", encoding="utf-8")
        (tmp_path / f"{_WAL_UUID}-nonce1.wal-0.jsonl").write_text("b\n", encoding="utf-8")
        (tmp_path / f"{_WAL_UUID}-nonce1.wal-abc.jsonl").write_text("x\n", encoding="utf-8")
        (tmp_path / "foreign.jsonl").write_text("y\n", encoding="utf-8")
        found = durability._wal_segments_for_sidecar(sidecar, _WAL_UUID)
        assert [(index, path.name) for index, path in found] == [
            (0, f"{_WAL_UUID}-nonce1.wal-0.jsonl"),
            (2, f"{_WAL_UUID}-nonce1.wal-2.jsonl"),
        ]

    def test_enumerator_missing_dir_empty(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = tmp_path / "gone" / "x.partial.json"
        assert durability._wal_segments_for_sidecar(sidecar, _WAL_UUID) == []

    def test_enumerator_scan_fault_defers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import _counters_durability as durability

        def _raise(*args: object, **kwargs: object) -> object:
            raise OSError("EACCES")

        monkeypatch.setattr(os, "scandir", _raise)
        with pytest.raises(durability._DeferProducerError):
            durability._wal_segments_for_sidecar(_wal_sidecar_path(tmp_path), _WAL_UUID)

    def test_strict_read_returns_lines_and_binds_digests(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability

        seg = tmp_path / "s.wal-0.jsonl"
        seg.write_text(_entry(0, 0) + "\n\n" + _entry(1, 0) + "\n", encoding="utf-8")
        digests: dict[str, str] = {}
        got = durability._read_wal_segments_strict([(0, seg)], _WAL_UUID, digests)
        assert len(got) == 1 and got[0][0] == 0
        assert len(got[0][1]) == 2
        assert str(seg) in digests

    def test_strict_read_vanished_segment_skipped(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability

        seg = tmp_path / "s.wal-1.jsonl"
        got = durability._read_wal_segments_strict([(1, seg)], _WAL_UUID, None)
        assert got == []

    def test_strict_read_persistent_fault_defers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import _counters_durability as durability

        seg = tmp_path / "s.wal-0.jsonl"
        seg.write_text("x\n", encoding="utf-8")

        def _raise(self: object) -> object:
            raise OSError("EIO")

        monkeypatch.setattr(Path, "read_bytes", _raise)
        with pytest.raises(durability._DeferProducerError):
            durability._read_wal_segments_strict([(0, seg)], _WAL_UUID, None)

    def test_producer_files_include_segments(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _wal_sidecar_path(tmp_path)
        seg = tmp_path / f"{_WAL_UUID}-nonce1.wal-0.jsonl"
        seg.write_text("x\n", encoding="utf-8")
        content = {"worker_uuid": _WAL_UUID, "sidecar": str(sidecar)}
        files = durability._producer_files(content, tmp_path / "r.json")
        assert seg in files

    def test_producer_files_without_segments_legacy(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sidecar = _wal_sidecar_path(tmp_path)
        content = {"worker_uuid": _WAL_UUID, "sidecar": str(sidecar)}
        files = durability._producer_files(content, tmp_path / "r.json")
        assert len(files) == 3

    def test_gap_none_sidecar_voices_wal(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        gap = durability._gap_for_producer(None, [], set(), "u", wal_segs=[(0, ["x"])])
        assert gap.conflict is True
        assert gap.block is None

    def test_gap_none_sidecar_empty_segments_silent(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        gap = durability._gap_for_producer(None, [], set(), "u", wal_segs=[(0, [])])
        assert gap.conflict is False
        assert gap.block is None


class TestWalGapExtras:
    """WAL metadata merges into the working sidecar (fail-closed)."""

    def _merge(self, sidecar: dict, **extras: object) -> bool:
        from pkcs11_check.core import _counters_durability as durability

        params: dict = {"loss_keys": [], "unkeyed_lost": 0, "spawned": [], "consumed": []}
        params.update(extras)
        return durability._merge_wal_gap_extras(sidecar, **params)

    def test_clean_merge(self) -> None:
        sidecar: dict = {}
        conflict = self._merge(
            sidecar,
            loss_keys=[{"parent_uuid": "e" * 32, "probe_seq": 1}],
            unkeyed_lost=2,
            spawned=[{"probe_seq": 3, "slot": "s", "pid": 99}],
            consumed=[{"worker_uuid": "f" * 32, "probe_seq": 4}],
        )
        assert conflict is False
        assert sidecar["lost_keys"] == [{"parent_uuid": "e" * 32, "probe_seq": 1}]
        assert sidecar["probes_lost"] == 2
        assert sidecar["spawned_children"] == [{"probe_seq": 3, "slot": "s", "pid": 99}]
        assert sidecar["consumed_probes"] == [{"worker_uuid": "f" * 32, "probe_seq": 4}]

    def test_adds_to_existing(self) -> None:
        sidecar: dict = {
            "lost_keys": [{"parent_uuid": "a" * 32, "probe_seq": 0}],
            "probes_lost": 5,
            "spawned_children": [{"probe_seq": 0, "slot": "o", "pid": 1}],
            "consumed_probes": [{"worker_uuid": "b" * 32, "probe_seq": 0}],
        }
        conflict = self._merge(
            sidecar,
            loss_keys=[{"parent_uuid": "e" * 32, "probe_seq": 1}],
            unkeyed_lost=2,
            spawned=[{"probe_seq": 3, "slot": "s", "pid": 99}],
            consumed=[{"worker_uuid": "f" * 32, "probe_seq": 4}],
        )
        assert conflict is False
        assert len(sidecar["lost_keys"]) == 2
        assert sidecar["probes_lost"] == 7
        assert len(sidecar["spawned_children"]) == 2
        assert len(sidecar["consumed_probes"]) == 2

    def test_garbage_lost_keys_silently_replaced(self) -> None:
        sidecar: dict = {"lost_keys": {"bogus": True}}
        conflict = self._merge(sidecar, loss_keys=[{"parent_uuid": "e" * 32, "probe_seq": 1}])
        assert conflict is False
        assert sidecar["lost_keys"] == [{"parent_uuid": "e" * 32, "probe_seq": 1}]

    def test_garbage_scalar_replaced_with_conflict(self) -> None:
        for garbage in ("x", None, [1]):
            sidecar: dict = {"probes_lost": garbage}
            conflict = self._merge(sidecar, unkeyed_lost=3)
            assert conflict is True
            assert sidecar["probes_lost"] == 3

    def test_garbage_spawned_skipped_with_conflict(self) -> None:
        sidecar: dict = {"spawned_children": {"bogus": True}}
        conflict = self._merge(sidecar, spawned=[{"probe_seq": 3, "slot": "s", "pid": 99}])
        assert conflict is True
        assert sidecar["spawned_children"] == {"bogus": True}

    def test_garbage_consumed_replaced_with_conflict(self) -> None:
        sidecar: dict = {"consumed_probes": 42}
        conflict = self._merge(sidecar, consumed=[{"worker_uuid": "f" * 32, "probe_seq": 4}])
        assert conflict is True
        assert sidecar["consumed_probes"] == [{"worker_uuid": "f" * 32, "probe_seq": 4}]

    def test_empty_extras_touch_nothing(self) -> None:
        sidecar: dict = {"probes_lost": 5}
        conflict = self._merge(sidecar)
        assert conflict is False
        assert sidecar == {"probes_lost": 5}


def _plant_wal_producer(root: Path, uuid: str, lines: list[str]) -> dict[str, Path]:
    """Plant registry + sidecar + one WAL segment for a dead producer."""
    from pkcs11_check.core import _counters_durability as durability

    proc = subprocess.Popen(
        [sys.executable, "-c", "pass"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pid = proc.pid
    birth = durability.birth_token_for_pid(pid)
    proc.wait(timeout=30)
    reg_dir = root / "registrations"
    reg_dir.mkdir(parents=True, exist_ok=True)
    sidecar = root / f"{uuid}-nonce1.partial.json"
    content = {
        "worker_uuid": uuid,
        "run_id": "R1",
        "unit": "a.py",
        "attempt": 0,
        "pid": pid,
        "role": "unit",
        "timestamp": 1234.5,
        "sidecar": str(sidecar),
        "birth_token": birth if birth is not None else 0,
        "isolation": "file",
    }
    registry = reg_dir / f"{uuid}.json"
    registry.write_text(json.dumps(content), encoding="utf-8")
    sidecar.write_text(
        json.dumps(
            {
                "worker_uuid": uuid,
                "run_id": "R1",
                "unit": "a.py",
                "attempt": 0,
                "pid": pid,
                "in_progress": {"total_calls": 0, "by_module": {}},
                "receipts": [],
                "journal_seq": 0,
                "wal_seq": 0,
            }
        ),
        encoding="utf-8",
    )
    seg = root / f"{uuid}-nonce1.wal-0.jsonl"
    seg.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return {"registry": registry, "sidecar": sidecar, "seg": seg}


def test_dead_producer_collects_wal_tail(tmp_path: Path) -> None:
    """End to end: a dead producer's WAL tail lands in its partial."""
    from pkcs11_check.core import _counters_durability as durability

    root = tmp_path / "counters"
    root.mkdir()
    lines = [
        _entry(0, 0),
        _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
    ]
    planted = _plant_wal_producer(root, _WAL_UUID, lines)
    content = json.loads(Path(planted["registry"]).read_text(encoding="utf-8"))
    if durability.verify_producer(content) != "dead":
        pytest.skip(f"planted pid {content.get('pid')} recycled before the pass")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        records, _consumed, _skipped, _tmps, _checkpoint, _block, _held = (
            durability._collect_dead_producer(
                content,
                set(),
                _WAL_UUID,
                "ok",
                root=root,
                census=durability._OwnerCensus(frozenset({_WAL_UUID}), {}, False),
                claims={},
            )
        )
    partials = [
        record
        for record in records
        if record.get("$report_type") == "CallCountersPartial"
        and record.get("worker_uuid") == _WAL_UUID
    ]
    assert len(partials) == 1
    assert partials[0]["total_calls"] == 1
    fn = partials[0]["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Sign"]
    assert fn["by_rv"]["0"]["count"] == 1


def _plant_wal_producer_with_tmp(
    root: Path, uuid: str, lines: list[str], tmp_inprog: dict, tmp_wal_seq: int
) -> dict[str, Path]:
    """Plant registry + sidecar + WAL segment + one rewrite tmp."""
    planted = _plant_wal_producer(root, uuid, lines)
    sidecar_path = Path(planted["sidecar"])
    sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
    sidecar["journal_seq"] = 0
    sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
    tmp_path = sidecar_path.parent / f"{sidecar_path.name}.tmp-1"
    tmp_path.write_text(
        json.dumps(
            {
                "worker_uuid": uuid,
                "run_id": "R1",
                "unit": "a.py",
                "attempt": 0,
                "pid": sidecar["pid"],
                "journal_seq": 0,
                "wal_seq": tmp_wal_seq,
                "in_progress": tmp_inprog,
                "receipts": [],
            }
        ),
        encoding="utf-8",
    )
    planted["tmp"] = tmp_path
    return planted


def _collect_one_dead_producer(root: Path, planted: dict[str, Path], uuid: str):
    from pkcs11_check.core import _counters_durability as durability

    content = json.loads(Path(planted["registry"]).read_text(encoding="utf-8"))
    if durability.verify_producer(content) != "dead":
        pytest.skip(f"planted pid {content.get('pid')} recycled before the pass")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return durability._collect_dead_producer(
            content,
            set(),
            uuid,
            "ok",
            root=root,
            census=durability._OwnerCensus(frozenset({uuid}), {}, False),
            claims={},
        )


def _plant_wal_probe_orphan(root: Path, parent_uuid: str, child_uuid: str) -> Path:
    """Plant a retained probe orphan (4 calls) under a dead writer."""
    path = root / f"probe-{parent_uuid[:8]}-0-feedface.json"
    path.write_text(
        json.dumps(
            {
                "worker_uuid": child_uuid,
                "probe_seq": 0,
                "counters": [["m", "C_Login", 0, 4]],
                "pid": 2**31 - 1,
            }
        ),
        encoding="utf-8",
    )
    return path


def test_wal_receipt_suppresses_retained_orphan(tmp_path: Path) -> None:
    """B1: a WAL receipt proves durability, so the orphan suppresses (4, never 8)."""
    from pkcs11_check.core import _counters_durability as durability

    root = tmp_path / "counters"
    root.mkdir()
    child = "b" * 32
    lines = [
        _wline(
            0,
            0,
            "ingest",
            bucket="test",
            units=[["m", "C_Login", 0, 4, None]],
            receipts=[{"worker_uuid": child, "probe_seq": 0}],
            consumed=[],
        )
    ]
    _plant_wal_producer(root, _WAL_UUID, lines)
    _plant_wal_probe_orphan(root, _WAL_UUID, child)
    child_jsonl = tmp_path / "child.jsonl"
    child_jsonl.write_text(
        "".join(
            json.dumps(rec) + "\n"
            for rec in [
                {"$report_type": "SessionStart"},
                {"$report_type": "IsolatedUnitReport", "target": "a.py", "attempt": 0},
            ]
        ),
        encoding="utf-8",
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        records = durability.collect_unit(
            root, unit="a.py", child_jsonl=child_jsonl, status="crashed", returncode=-9
        )
    partials = [r for r in records if r.get("$report_type") == "CallCountersPartial"]
    assert len(partials) == 1
    assert partials[0]["total_calls"] == 4


class TestWalSweepIdentity:
    """M7: WAL segments attribute to owners and sweep as debris when orphaned."""

    def test_uuid_from_segment_name(self) -> None:
        from pkcs11_check.core import _counters_durability as durability

        uuid = "e" * 32
        assert durability._uuid_from_evidence_name(f"{uuid}-nonce.wal-0.jsonl") == uuid
        assert durability._uuid_from_evidence_name(f"{uuid}-nonce.wal-12.jsonl") == uuid
        assert durability._uuid_from_evidence_name("junk.wal-0.jsonl") is None
        assert durability._uuid_from_evidence_name(f"{uuid}-nonce.wal-x.jsonl") is None

    def test_orphan_segment_sweeps_shielded_retains(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability

        root = tmp_path / "counters"
        (root / "registrations").mkdir(parents=True)
        orphan_uuid = "e" * 32
        orphan = root / f"{orphan_uuid}-nonce.wal-0.jsonl"
        orphan.write_text("{}\n", encoding="utf-8")
        kept_uuid = "f" * 32
        (root / "registrations" / f"{kept_uuid}.json").write_text(
            json.dumps(
                {
                    "worker_uuid": kept_uuid,
                    "run_id": "R1",
                    "unit": "a.py",
                    "attempt": 0,
                    "pid": 2**31 - 1,
                    "role": "unit",
                    "isolation": "file",
                    "timestamp": 1.0,
                    "sidecar": str(root / f"{kept_uuid}-nonce.partial.json"),
                    "birth_token": 0,
                }
            ),
            encoding="utf-8",
        )
        (root / f"{kept_uuid}-nonce.partial.json").write_text("{}", encoding="utf-8")
        kept = root / f"{kept_uuid}-nonce.wal-0.jsonl"
        kept.write_text("{}\n", encoding="utf-8")
        report = durability.sweep_orphans(root, current_run="R1")
        assert not orphan.exists()
        assert kept.exists()
        assert report["removed"] >= 1

    def test_retained_uuid_shields_orphan_segment(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability

        root = tmp_path / "counters"
        (root / "registrations").mkdir(parents=True)
        uuid = "e" * 32
        seg = root / f"{uuid}-nonce.wal-0.jsonl"
        seg.write_text("{}\n", encoding="utf-8")
        durability.sweep_orphans(root, current_run="R1", retain_uuids=frozenset({uuid}))
        assert seg.exists()


class TestWalTmpReplayOff:
    """B1: WAL lineages never replay tmp returns (mark decides)."""

    def test_covered_tmp_is_debris_no_conflict(self, tmp_path: Path) -> None:
        from pkcs11_check.core.call_counters import _serialize

        root = tmp_path / "counters"
        root.mkdir()
        key = ("m", "test", "C_Sign")
        committed_inprog = _serialize({key: 2}, {(key[0], key[1], key[2], 0): 1}, {}, {})
        tmp_inprog = _serialize({key: 2}, {(key[0], key[1], key[2], 0): 2}, {}, {})
        lines = [
            _entry(0, 0),
            _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
            _wline(2, 0, "entry", module="m", bucket="test", fn="C_Sign"),
            _wline(3, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
        ]
        planted = _plant_wal_producer_with_tmp(root, _WAL_UUID, lines, tmp_inprog, 4)
        sidecar_path = Path(planted["sidecar"])
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
        sidecar["in_progress"] = committed_inprog
        sidecar["wal_seq"] = 3
        sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
        records, _consumed, _skipped, tmps, _checkpoint, _block, _held = _collect_one_dead_producer(
            root, planted, _WAL_UUID
        )
        partials = [r for r in records if r.get("$report_type") == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 2
        fn = partials[0]["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Sign"]
        assert fn["by_rv"]["0"]["count"] == 2
        lost = [r for r in records if r.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "ok"
        assert any(rep.get("verdict") == "debris" for rep in tmps)

    def test_snapshot_only_counts_hold_tmp(self, tmp_path: Path) -> None:
        from pkcs11_check.core.call_counters import _serialize

        root = tmp_path / "counters"
        root.mkdir()
        key = ("m", "test", "C_Sign")
        committed_inprog = _serialize({key: 1}, {(key[0], key[1], key[2], 0): 1}, {}, {})
        direct = ("m", "test", "C_Login")
        tmp_inprog = _serialize(
            {key: 1, direct: 1},
            {(key[0], key[1], key[2], 0): 1, (direct[0], direct[1], direct[2], 0): 1},
            {},
            {},
        )
        lines = [
            _entry(0, 0),
            _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
        ]
        planted = _plant_wal_producer_with_tmp(root, _WAL_UUID, lines, tmp_inprog, 2)
        sidecar_path = Path(planted["sidecar"])
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
        sidecar["in_progress"] = committed_inprog
        sidecar["wal_seq"] = 2
        sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
        records, _consumed, _skipped, tmps, _checkpoint, _block, _held = _collect_one_dead_producer(
            root, planted, _WAL_UUID
        )
        lost = [r for r in records if r.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "conflict"
        assert any(rep.get("verdict") == "refused" for rep in tmps)

    def test_ingest_covered_tmp_is_debris(self, tmp_path: Path) -> None:
        from pkcs11_check.core.call_counters import _serialize

        root = tmp_path / "counters"
        root.mkdir()
        key = ("m", "test", "C_Sign")
        committed_inprog = _serialize({key: 1}, {(key[0], key[1], key[2], 0): 1}, {}, {})
        tmp_inprog = _serialize({key: 4}, {(key[0], key[1], key[2], 0): 4}, {}, {})
        lines = [
            _entry(0, 0),
            _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
            _wline(
                2,
                0,
                "ingest",
                bucket="test",
                units=[["m", "C_Sign", 0, 3, None]],
                receipts=[],
                consumed=[],
            ),
        ]
        planted = _plant_wal_producer_with_tmp(root, _WAL_UUID, lines, tmp_inprog, 3)
        sidecar_path = Path(planted["sidecar"])
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
        sidecar["in_progress"] = committed_inprog
        sidecar["wal_seq"] = 2
        sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
        records, _consumed, _skipped, tmps, _checkpoint, _block, _held = _collect_one_dead_producer(
            root, planted, _WAL_UUID
        )
        partials = [r for r in records if r.get("$report_type") == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 4
        lost = [r for r in records if r.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "ok"
        assert any(rep.get("verdict") == "debris" for rep in tmps)

    def test_tmp_past_tail_calls_holds(self, tmp_path: Path) -> None:
        from pkcs11_check.core.call_counters import _serialize

        root = tmp_path / "counters"
        root.mkdir()
        key = ("m", "test", "C_Sign")
        committed_inprog = _serialize({key: 1}, {(key[0], key[1], key[2], 0): 1}, {}, {})
        tmp_inprog = _serialize({key: 5}, {(key[0], key[1], key[2], 0): 5}, {}, {})
        lines = [
            _entry(0, 0),
            _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
            _wline(
                2,
                0,
                "ingest",
                bucket="test",
                units=[["m", "C_Sign", 0, 3, None]],
                receipts=[],
                consumed=[],
            ),
        ]
        planted = _plant_wal_producer_with_tmp(root, _WAL_UUID, lines, tmp_inprog, 3)
        sidecar_path = Path(planted["sidecar"])
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
        sidecar["in_progress"] = committed_inprog
        sidecar["wal_seq"] = 2
        sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
        records, _consumed, _skipped, tmps, _checkpoint, _block, _held = _collect_one_dead_producer(
            root, planted, _WAL_UUID
        )
        lost = [r for r in records if r.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "conflict"
        assert any(rep.get("verdict") == "refused" for rep in tmps)

    def test_uncovered_tmp_refused_and_conflicts(self, tmp_path: Path) -> None:
        from pkcs11_check.core.call_counters import _serialize

        root = tmp_path / "counters"
        root.mkdir()
        key = ("m", "test", "C_Sign")
        committed_inprog = _serialize({key: 1}, {(key[0], key[1], key[2], 0): 1}, {}, {})
        tmp_inprog = _serialize({key: 1}, {(key[0], key[1], key[2], 0): 1}, {}, {})
        lines = [
            _entry(0, 0),
            _wline(1, 0, "exit", module="m", bucket="test", fn="C_Sign", rv=0),
        ]
        planted = _plant_wal_producer_with_tmp(root, _WAL_UUID, lines, tmp_inprog, 99)
        sidecar_path = Path(planted["sidecar"])
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
        sidecar["in_progress"] = committed_inprog
        sidecar["wal_seq"] = 2
        sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
        records, _consumed, _skipped, tmps, _checkpoint, _block, _held = _collect_one_dead_producer(
            root, planted, _WAL_UUID
        )
        lost = [r for r in records if r.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "conflict"
        assert any(rep.get("verdict") == "refused" for rep in tmps)


class TestWalSinkCheckpoint:
    """Poison visibility, checkpoint clearing, and the O1 phantom."""

    def test_poisoned_property(self, tmp_path: Path) -> None:
        sink = _sink(tmp_path)
        try:
            assert sink.poisoned is False
            real_write = os.write
            calls = 0

            def _fail_after_partial(fd: int, data: bytes) -> int:
                nonlocal calls
                calls += 1
                if calls == 1:
                    return real_write(fd, data[:-1])
                if calls == 2:
                    raise OSError(errno.ENOSPC, "injected full disk")
                return real_write(fd, data)

            with mock.patch.object(os, "write", _fail_after_partial):
                with pytest.raises(Exception):
                    sink.persist("entry", {"module": "m", "bucket": "test", "fn": "P"}, epoch=0)
            assert sink.poisoned is True
            sink.note_snapshot(1)
            assert sink.poisoned is False
        finally:
            sink.close()

    def test_checkpoint_clear_deletes_covered_keeps_current(self, tmp_path: Path) -> None:
        sink = WalSink(directory=tmp_path, stem="w", units_cap=2)
        try:
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "A"}, epoch=0)
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "B"}, epoch=0)
            assert sink.rotation_due() is True
            sink.rotate()
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "C"}, epoch=0)
            seg0 = tmp_path / "w.wal-0.jsonl"
            seg1 = tmp_path / "w.wal-1.jsonl"
            assert seg0.exists() and seg1.exists()
            sink.checkpoint_clear(2)
            assert not seg0.exists()
            assert seg1.exists()
        finally:
            sink.close()

    def test_checkpoint_clear_keeps_partially_covered(self, tmp_path: Path) -> None:
        sink = WalSink(directory=tmp_path, stem="w", units_cap=2)
        try:
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "A"}, epoch=0)
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "B"}, epoch=0)
            sink.rotate()
            sink.checkpoint_clear(1)
            assert (tmp_path / "w.wal-0.jsonl").exists()
        finally:
            sink.close()

    def test_checkpoint_clear_delete_failure_nonfatal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        call_counters.reset_for_tests()
        sink = WalSink(directory=tmp_path, stem="w", units_cap=1)
        try:
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "A"}, epoch=0)
            sink.rotate()

            def _refuse(self: Path, *args: object, **kwargs: object) -> None:
                raise OSError(errno.EACCES, "injected AV hold")

            monkeypatch.setattr(Path, "unlink", _refuse)
            with pytest.warns(UserWarning, match="checkpoint clear"):
                sink.checkpoint_clear(1)
            assert (tmp_path / "w.wal-0.jsonl").exists()
            with warnings.catch_warnings():
                warnings.simplefilter("error")
                sink.checkpoint_clear(1)
        finally:
            sink.close()
            call_counters.reset_for_tests()

    def test_checkpoint_clear_stops_at_first_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import _counters_durability as durability

        sink = WalSink(directory=tmp_path, stem="w", units_cap=1)
        try:
            for fn in ("A", "B", "C", "D"):
                sink.persist("entry", {"module": "m", "bucket": "test", "fn": fn}, epoch=0)
                sink.rotate()
            real_unlink = Path.unlink

            def _fail_first(self: Path, *args: object, **kwargs: object) -> None:
                if self.name == "w.wal-0.jsonl":
                    raise OSError(errno.EACCES, "injected AV hold")
                real_unlink(self, *args, **kwargs)

            monkeypatch.setattr(Path, "unlink", _fail_first)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                sink.checkpoint_clear(4)
            for index in range(4):
                assert (tmp_path / f"w.wal-{index}.jsonl").exists()
            segs = []
            for index in range(4):
                path = tmp_path / f"w.wal-{index}.jsonl"
                segs.append((index, path.read_text(encoding="utf-8").splitlines()))
            _, conflict = durability._parse_wal_tail(segs, wal_seq=0, journal_seq=0, n=0)
            assert conflict is False
        finally:
            sink.close()

    def test_rotate_open_failure_keeps_old_segment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        real_appender = call_counters.JsonlAppender
        calls = 0

        def _fail_once(*args: object, **kwargs: object) -> object:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError(errno.EACCES, "injected rotation refusal")
            return real_appender(*args, **kwargs)

        monkeypatch.setattr(call_counters, "JsonlAppender", _fail_once)
        sink = _sink(tmp_path)
        try:
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "A"}, epoch=0)
            with pytest.raises(OSError):
                sink.rotate()
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "B"}, epoch=0)
            assert sink.committed_seq == 1
            assert (tmp_path / "wkr-nonce.wal-0.jsonl").exists()
            assert not (tmp_path / "wkr-nonce.wal-1.jsonl").exists()
        finally:
            sink.close()

    def test_poison_clear_rotates_and_retry_folds(self, tmp_path: Path) -> None:
        from pkcs11_check.core import _counters_durability as durability
        from pkcs11_check.core.call_counters import _serialize

        sink = _sink(tmp_path)
        try:
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "A"}, epoch=0)
            real_write = os.write
            calls = 0

            def _partial_then_fail(fd: int, data: bytes) -> int:
                nonlocal calls
                calls += 1
                if calls == 1:
                    return real_write(fd, data[:-1])
                if calls == 2:
                    raise OSError(errno.ENOSPC, "injected full disk")
                return real_write(fd, data)

            with mock.patch.object(os, "write", _partial_then_fail):
                with pytest.raises(Exception):
                    sink.persist("entry", {"module": "m", "bucket": "test", "fn": "B"}, epoch=0)
            assert sink.poisoned is True
            sink.note_snapshot(2)
            assert sink.poisoned is False
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "C"}, epoch=0)
        finally:
            sink.close()
        seg1 = tmp_path / "wkr-nonce.wal-1.jsonl"
        assert seg1.exists()
        key = ("m", "test", "A")
        sidecar = _gap_sidecar(
            wal_seq=2, journal_seq=0, in_progress=_serialize({key: 1}, {}, {}, {})
        )
        segs = []
        for index in (0, 1):
            path = tmp_path / f"wkr-nonce.wal-{index}.jsonl"
            segs.append((index, path.read_text(encoding="utf-8").splitlines()))
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is False
        assert gap.block is not None
        assert gap.block["total_calls"] == 2

    def test_poison_clear_rotation_failure_stays_poisoned(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import _counters_durability as durability
        from pkcs11_check.core import call_counters

        sink = _sink(tmp_path)
        try:
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "A"}, epoch=0)
            real_write = os.write
            calls = 0

            def _partial_then_fail(fd: int, data: bytes) -> int:
                nonlocal calls
                calls += 1
                if calls == 1:
                    return real_write(fd, data[:-1])
                if calls == 2:
                    raise OSError(errno.ENOSPC, "injected full disk")
                return real_write(fd, data)

            with mock.patch.object(os, "write", _partial_then_fail):
                with pytest.raises(Exception):
                    sink.persist("entry", {"module": "m", "bucket": "test", "fn": "B"}, epoch=0)
            assert sink.poisoned is True

            def _refuse(*args: object, **kwargs: object) -> object:
                raise OSError(errno.EACCES, "injected rotation refusal")

            with monkeypatch.context() as scoped:
                scoped.setattr(call_counters, "JsonlAppender", _refuse)
                with pytest.raises(durability.CounterPersistenceError):
                    sink.note_snapshot(2)
                assert sink.poisoned is True
                with pytest.raises(durability.CounterPersistenceError, match="poisoned"):
                    sink.persist("entry", {"module": "m", "bucket": "test", "fn": "X"}, epoch=0)
        finally:
            sink.close()

    def test_partial_bytes_poison_and_resume_past(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core._counters_durability import CounterPersistenceError

        real_write = os.write
        calls = 0

        def n_minus_1_then_enospc(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_write(fd, data[:-1])
            if calls == 2:
                raise OSError(errno.ENOSPC, "injected full disk")
            return real_write(fd, data)

        monkeypatch.setattr(os, "write", n_minus_1_then_enospc)
        sink = _sink(tmp_path)
        try:
            with pytest.raises(CounterPersistenceError):
                sink.persist("entry", {"module": "m", "bucket": "test", "fn": "A"}, epoch=0)
            assert sink.poisoned is True
            with pytest.raises(CounterPersistenceError, match="poisoned"):
                sink.persist("entry", {"module": "m", "bucket": "test", "fn": "B"}, epoch=0)
            # A checkpoint at least at the attempted index discards the
            # phantom whether or not it parses; the stream resumes past it.
            sink.note_snapshot(1)
            assert sink.poisoned is False
            sink.persist("entry", {"module": "m", "bucket": "test", "fn": "C"}, epoch=0)
            assert sink.committed_seq == 1
        finally:
            sink.close()
        from pkcs11_check.core import _counters_durability as durability

        segs = []
        for index in (0, 1):
            path = tmp_path / f"wkr-nonce.wal-{index}.jsonl"
            strict = durability._read_wal_segments_strict([(index, path)], "u", None)
            segs.extend(strict)
        sidecar = _gap_sidecar(wal_seq=1, journal_seq=0)
        gap = durability._gap_for_producer(sidecar, [], set(), "u", wal_segs=segs)
        assert gap.conflict is False
        assert gap.block is not None
        assert gap.block["total_calls"] == 1
        fns = gap.block["by_module"]["m"]["buckets"]["test"]["by_fn"]
        assert set(fns) == {"C"}


@pytest.fixture
def wal_engaged(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from pkcs11_check.core import _counters_durability as durability
    from pkcs11_check.core import call_counters

    call_counters.reset_for_tests()
    root = tmp_path / "counters"
    monkeypatch.setenv(durability.COUNTERS_DIR_ENV, str(root))
    monkeypatch.setenv(durability.COUNTERS_UNIT_ENV, "a.py")
    monkeypatch.setenv(durability.COUNTERS_ATTEMPT_ENV, "0")
    monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "unit")
    monkeypatch.setenv(call_counters.RUN_ID_ENV, "R1")
    yield root
    call_counters.reset_for_tests()
    monkeypatch.undo()


def _wal_sidecar() -> dict:
    from pkcs11_check.core import call_counters

    info = call_counters.registration_info()
    assert info is not None
    path = Path(info["sidecar_path"])
    assert path.exists()
    return json.loads(path.read_text(encoding="utf-8"))


def _wal_seg_lines(stem_index: int = 0) -> list[dict]:
    from pkcs11_check.core import call_counters

    info = call_counters.registration_info()
    assert info is not None
    sidecar = Path(info["sidecar_path"])
    stem = sidecar.name[: -len(".partial.json")]
    seg = sidecar.parent / f"{stem}.wal-{stem_index}.jsonl"
    assert seg.exists()
    return [json.loads(line) for line in seg.read_text(encoding="utf-8").splitlines()]


def _wal_seg_exists(stem_index: int) -> bool:
    from pkcs11_check.core import call_counters

    info = call_counters.registration_info()
    assert info is not None
    sidecar = Path(info["sidecar_path"])
    stem = sidecar.name[: -len(".partial.json")]
    return (sidecar.parent / f"{stem}.wal-{stem_index}.jsonl").exists()


class TestWalLiveLifecycle:
    """Registration, roles, marks, rotation, and fork (H1/D1/M6)."""

    def test_registration_writes_zero_snapshot_with_marks(self, wal_engaged: Path) -> None:
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        snap = _wal_sidecar()
        assert snap["in_progress"] == {"total_calls": 0, "by_module": {}}
        assert snap["journal_seq"] == 0
        assert snap["wal_seq"] == 0
        assert "wal_epoch" not in snap
        assert _wal_seg_exists(0)

    @pytest.mark.parametrize("role", ["unit", "retry", "confirmation"])
    def test_worker_roles_journal_lines_not_snapshots(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch, role: str
    ) -> None:
        from pkcs11_check.core import _counters_durability as durability
        from pkcs11_check.core import call_counters

        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, role)
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        call_counters.record_return("C_Login", 0, module="m")
        lines = _wal_seg_lines(0)
        assert [(ln["seq"], ln["kind"]) for ln in lines] == [(0, "entry"), (1, "exit")]
        assert lines[1]["rv"] == 0
        snap = _wal_sidecar()
        assert snap["wal_seq"] == 0
        assert snap["in_progress"]["total_calls"] == 0

    def test_entry_exit_carry_full_fields(self, wal_engaged: Path) -> None:
        from pkcs11_check.core import call_counters

        with call_counters.counted_bucket("test"):
            call_counters.record_call("C_Encrypt", module="m", mech=0x1081)
            call_counters.record_return("C_Encrypt", 0, module="m", mech=0x1081)
        entry, exit = _wal_seg_lines(0)
        assert (entry["module"], entry["bucket"], entry["fn"], entry["mech"]) == (
            "m",
            "test",
            "C_Encrypt",
            0x1081,
        )
        assert "rv" not in entry
        assert (exit["rv"], exit["mech"]) == (0, 0x1081)

    def test_worker_ignores_k(self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from pkcs11_check.core import _counters_durability as durability
        from pkcs11_check.core import call_counters

        monkeypatch.setenv(durability.COUNTERS_FLUSH_K_ENV, "20")
        call_counters.reset_for_tests()
        for _ in range(3):
            call_counters.record_call("C_Login", module="m")
        assert len(_wal_seg_lines(0)) == 3
        assert _wal_sidecar()["wal_seq"] == 0

    def test_preflight_snapshot_window_no_wal(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import _counters_durability as durability
        from pkcs11_check.core import call_counters

        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        snap = _wal_sidecar()
        assert snap["in_progress"]["total_calls"] == 1
        assert "wal_seq" not in snap
        assert not _wal_seg_exists(0)

    def test_preflight_k3_window(self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from pkcs11_check.core import _counters_durability as durability
        from pkcs11_check.core import call_counters

        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        monkeypatch.setenv(durability.COUNTERS_FLUSH_K_ENV, "3")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        call_counters.record_call("C_Login", module="m")
        assert _wal_sidecar()["in_progress"]["total_calls"] == 0
        call_counters.record_call("C_Login", module="m")
        assert _wal_sidecar()["in_progress"]["total_calls"] == 3

    def test_probe_child_pin_one_ignores_k(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import _counters_durability as durability
        from pkcs11_check.core import call_counters

        call_counters.reset_for_tests()
        slot = tmp_path / "probe-sidecar.json"
        with monkeypatch.context() as scoped:
            scoped.delenv(durability.COUNTERS_DIR_ENV, raising=False)
            scoped.setenv(durability.PROBE_SIDECAR_ENV, str(slot))
            scoped.setenv(durability.PROBE_SEQ_ENV, "0")
            scoped.setenv(durability.PROBE_PARENT_ENV, "p" * 32)
            scoped.setenv(durability.PROBE_RUN_ENV, "R1")
            scoped.setenv(durability.PROBE_UNIT_ENV, "a.py")
            scoped.setenv(durability.PROBE_ATTEMPT_ENV, "0")
            scoped.setenv(durability.PROBE_ROLE_ENV, "unit")
            scoped.setenv(durability.PROBE_ISOLATION_ENV, "file")
            scoped.setenv(durability.COUNTERS_FLUSH_K_ENV, "100")
            call_counters.reset_for_tests()
            try:
                call_counters.record_call("C_Login", module="m")
                assert slot.exists()
                payload = json.loads(slot.read_text(encoding="utf-8"))
                assert payload["counters"] == [["m", "C_Login", None, 1]]
                assert call_counters.registration_info() is None
            finally:
                call_counters.reset_for_tests()

    def test_rotation_checkpoints_and_clears(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        monkeypatch.setattr(call_counters, "WAL_SEGMENT_UNITS_CAP", 2)
        call_counters.reset_for_tests()
        for _ in range(2):
            call_counters.record_call("C_Login", module="m")
        assert not _wal_seg_exists(0)
        assert len(_wal_seg_lines(1)) == 0
        snap = _wal_sidecar()
        assert snap["wal_seq"] == 2
        assert snap["in_progress"]["total_calls"] == 2
        call_counters.record_call("C_Login", module="m")
        assert len(_wal_seg_lines(1)) == 1
        call_counters.record_call("C_Login", module="m")
        assert not _wal_seg_exists(1)
        assert len(_wal_seg_lines(2)) == 0
        snap = _wal_sidecar()
        assert snap["wal_seq"] == 4
        assert snap["in_progress"]["total_calls"] == 4

    def test_fork_reregisters_fresh_lineage(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        call_counters.publish_test_window("test_a")
        call_counters.record_call("C_Login", module="m")
        call_counters.note_probe_spawned(probe_seq=0, slot="s", pid=os.getpid())
        call_counters.note_lost_probe()
        old_info = call_counters.registration_info()
        assert old_info is not None
        real_getpid = os.getpid
        try:
            with monkeypatch.context() as scoped:
                scoped.setattr(os, "getpid", lambda: real_getpid() + 100000)
                call_counters.record_call("C_Login", module="m")
                new_info = call_counters.registration_info()
                assert new_info is not None
                assert new_info["sidecar_path"] != old_info["sidecar_path"]
                assert _wal_seg_exists(0)
                snap = _wal_sidecar()
                assert snap["in_progress"]["total_calls"] == 0
                assert snap["journal_seq"] == 0
                assert snap["wal_seq"] == 0
                assert "spawned_children" not in snap
                assert snap["probes_lost"] == 0
                assert len(_wal_seg_lines(0)) == 1
        finally:
            call_counters.reset_for_tests()


class TestWalRareOps:
    """Ingest, loss, spawn, and direct admissions on WAL roles."""

    def test_ingest_emits_ingest_then_lost(self, wal_engaged: Path) -> None:
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        applied = call_counters.ingest_child_evidence(
            [["m", "C_Sign", 0, 2, None]],
            1,
            [{"worker_uuid": "c" * 32, "probe_seq": 4}],
            bucket="test",
            lost_keys=[{"parent_uuid": "e" * 32, "probe_seq": 6}],
            source=("f" * 32, 7),
            consumed_probe=("d" * 32, 5),
        )
        assert applied is True
        lines = _wal_seg_lines(0)
        assert [ln["kind"] for ln in lines] == ["ingest", "lost"]
        ingest, lost = lines
        assert ingest["units"] == [["m", "C_Sign", 0, 2, None]]
        assert ingest["receipts"] == [{"worker_uuid": "c" * 32, "probe_seq": 4}]
        assert ingest["consumed"] == [{"worker_uuid": "d" * 32, "probe_seq": 5}]
        assert lost["keys"] == [{"parent_uuid": "e" * 32, "probe_seq": 6}]
        assert lost["unkeyed"] == 0

    def test_ingest_repeat_source_emits_nothing(self, wal_engaged: Path) -> None:
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        kwargs: dict = {
            "bucket": "test",
            "source": ("f" * 32, 7),
        }
        assert call_counters.ingest_child_evidence([["m", "C_Sign", 0, 1, None]], **kwargs) is True
        assert call_counters.ingest_child_evidence([["m", "C_Sign", 0, 1, None]], **kwargs) is False
        assert len(_wal_seg_lines(0)) == 1

    def test_note_lost_keyed_and_unkeyed(self, wal_engaged: Path) -> None:
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        call_counters.note_lost_probe(parent_uuid="e" * 32, probe_seq=6)
        call_counters.note_lost_probe()
        keyed, unkeyed = _wal_seg_lines(0)
        assert keyed["keys"] == [{"parent_uuid": "e" * 32, "probe_seq": 6}]
        assert keyed["unkeyed"] == 0
        assert unkeyed["keys"] == [] and unkeyed["unkeyed"] == 1

    def test_add_lost_probes_line(self, wal_engaged: Path) -> None:
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        call_counters.add_lost_probes(3)
        (line,) = _wal_seg_lines(0)
        assert line["kind"] == "lost"
        assert line["keys"] == [] and line["unkeyed"] == 3

    def test_ingest_malformed_floor_lands_as_lost_line(self, wal_engaged: Path) -> None:
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        call_counters.ingest_child_evidence(
            [], 0, [], lost_keys=[{"bogus": 1}], source=("b" * 32, 0)
        )
        assert call_counters.probes_lost() == 1
        (line,) = _wal_seg_lines(0)
        assert line["kind"] == "lost"
        assert line["keys"] == [] and line["unkeyed"] == 1


def _break_wal_appends(monkeypatch: pytest.MonkeyPatch) -> None:
    def _enospc(fd: int, data: bytes) -> int:
        raise OSError(errno.ENOSPC, "injected full disk")

    monkeypatch.setattr(os, "write", _enospc)


def _break_snapshots(monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.core import _counters_durability as durability
    from pkcs11_check.core import call_counters

    def _broken(path: object, payload: object) -> None:
        raise durability.CounterPersistenceError("disk full")

    monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken)


def _collect_live_producer(root: Path) -> tuple[dict, dict]:
    """Kill the live registration on paper (dead pid) and collect it."""
    from pkcs11_check.core import _counters_durability as durability
    from pkcs11_check.core import call_counters

    info = call_counters.registration_info()
    assert info is not None
    regs = list(root.joinpath("registrations").glob("*.json"))
    assert len(regs) == 1
    for path in (regs[0], Path(info["sidecar_path"])):
        body = json.loads(path.read_text(encoding="utf-8"))
        body["pid"] = 2**31 - 1
        path.write_text(json.dumps(body), encoding="utf-8")
    content = json.loads(regs[0].read_text(encoding="utf-8"))
    uuid = content["worker_uuid"]
    assert durability.verify_producer(content) == "dead"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        records, *_ = durability._collect_dead_producer(
            content,
            set(),
            uuid,
            "killed",
            root=root,
            census=durability._OwnerCensus(frozenset({uuid}), {}, False),
            claims={},
        )
    partials = [r for r in records if r.get("$report_type") == "CallCountersPartial"]
    lost = [r for r in records if r.get("$report_type") == "CallCountersLost"]
    assert len(partials) == 1 and len(lost) == 1
    return partials[0], lost[0]


class TestWalFaultPaths:
    """H2: commit ordering, covered faults, deferred rotation."""

    def test_entry_wal_fault_raises_without_admitting(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import _counters_durability as durability
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        _break_wal_appends(monkeypatch)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_call("C_Login", module="m")
        assert call_counters.serialize_current()["total_calls"] == 0
        assert call_counters.persistence_pending() is False

    def test_entry_transient_fault_recovers_via_retry(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        real_write = os.write
        calls = 0

        def _fail_once(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.ENOSPC, "injected full disk")
            return real_write(fd, data)

        monkeypatch.setattr(os, "write", _fail_once)
        with pytest.warns(UserWarning, match="WAL"):
            call_counters.record_call("C_Login", module="m")
        assert call_counters.serialize_current()["total_calls"] == 1
        assert len(_wal_seg_lines(0)) == 1
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            call_counters.record_call("C_Login", module="m")

    def test_return_covered_by_snapshot_proceeds(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        call_counters.record_call("C_Login", module="m")
        _break_wal_appends(monkeypatch)
        with pytest.warns(UserWarning, match="WAL"):
            call_counters.record_return("C_Login", 0, module="m")
        assert call_counters.serialize_current()["total_calls"] == 1
        assert call_counters.persistence_pending() is False
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            call_counters.record_return("C_Login", 0, module="m")

    def test_covered_postcommit_does_not_retry(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        call_counters.record_call("C_Login", module="m")
        assert len(_wal_seg_lines(0)) == 1
        real_write = os.write
        calls = 0

        def _fail_once(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.ENOSPC, "injected full disk")
            return real_write(fd, data)

        monkeypatch.setattr(os, "write", _fail_once)
        # The checkpoint covers the return, so no retry line may land:
        # a retry would double-count against the snapshot (F2).
        with pytest.warns(UserWarning, match="WAL"):
            call_counters.record_return("C_Login", 0, module="m")
        assert len(_wal_seg_lines(0)) == 1
        snap = _wal_sidecar()["in_progress"]
        assert snap["total_calls"] == 1
        cells = [
            fn
            for bucket in snap["by_module"]["m"]["buckets"].values()
            for fn in bucket["by_fn"].values()
        ]
        assert len(cells) == 1
        assert cells[0]["by_rv"]["0"]["count"] == 1

    def test_transient_exit_collects_once(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        call_counters.record_call("C_Login", module="m")
        real_write = os.write
        calls = 0

        def _fail_once(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.ENOSPC, "injected full disk")
            return real_write(fd, data)

        monkeypatch.setattr(os, "write", _fail_once)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            call_counters.record_return("C_Login", 0, module="m")
        partial, lost = _collect_live_producer(wal_engaged)
        assert partial["total_calls"] == 1
        assert lost["end_state"] == "killed"

    def test_transient_ingest_collects_once(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        real_write = os.write
        calls = 0

        def _fail_once(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.ENOSPC, "injected full disk")
            return real_write(fd, data)

        monkeypatch.setattr(os, "write", _fail_once)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            applied = call_counters.ingest_child_evidence(
                [["m", "C_Sign", 0, 5, None]], bucket="test", source=("b" * 32, 0)
            )
        assert applied is True
        partial, lost = _collect_live_producer(wal_engaged)
        assert partial["total_calls"] == 5
        assert lost["end_state"] == "killed"

    def test_retry_after_failed_checkpoint_lands(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        call_counters.record_call("C_Login", module="m")
        real_write = os.write
        calls = 0

        def _fail_once(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.ENOSPC, "injected full disk")
            return real_write(fd, data)

        monkeypatch.setattr(os, "write", _fail_once)
        _break_snapshots(monkeypatch)
        with pytest.warns(UserWarning, match="WAL"):
            call_counters.record_return("C_Login", 0, module="m")
        assert len(_wal_seg_lines(0)) == 2
        assert call_counters.persistence_pending() is False

    def test_both_broken_return_retains_pends_and_raises(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import _counters_durability as durability
        from pkcs11_check.core import call_counters

        call_counters.record_call("C_Login", module="m")
        _break_wal_appends(monkeypatch)
        _break_snapshots(monkeypatch)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_return("C_Login", 0, module="m")
        flat = call_counters.flatten_current()
        assert sum(row[3] for row in flat if row[1] == "C_Login") == 1
        assert call_counters.persistence_pending() is True

    def test_append_never_clears_pending(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        real_write = os.write
        call_counters.record_call("C_Login", module="m")
        _break_wal_appends(monkeypatch)
        _break_snapshots(monkeypatch)
        with pytest.raises(Exception):
            call_counters.record_return("C_Login", 0, module="m")
        assert call_counters.persistence_pending() is True
        monkeypatch.setattr(os, "write", real_write)
        call_counters.record_return("C_Login", 0, module="m")
        assert call_counters.persistence_pending() is True

    def test_rotation_checkpoint_failure_defers(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        monkeypatch.setattr(call_counters, "WAL_SEGMENT_UNITS_CAP", 2)
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        _break_snapshots(monkeypatch)
        with pytest.warns(UserWarning, match="rotation"):
            call_counters.record_call("C_Login", module="m")
        assert call_counters.serialize_current()["total_calls"] == 2
        assert _wal_seg_exists(0)

    def test_sink_none_snapshot_carried(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        real_open = os.open

        def _refuse_wal(path: object, *args: object, **kwargs: object) -> int:
            name = os.fspath(path)
            text = name.decode() if isinstance(name, bytes) else name
            if ".wal-" in text:
                raise OSError(errno.EACCES, "injected WAL refusal")
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr(os, "open", _refuse_wal)
        with pytest.warns(UserWarning, match="WAL unavailable"):
            call_counters.ensure_registered()
        call_counters.record_call("C_Login", module="m")
        assert _wal_sidecar()["in_progress"]["total_calls"] == 1
        assert "wal_seq" not in _wal_sidecar()
        assert not _wal_seg_exists(0)

    def test_journal_failed_append_heals_with_newline(
        self, wal_engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import call_counters

        call_counters.record_call("C_Login", module="m")
        real_write = os.write
        calls = 0

        def _partial_then_fail(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_write(fd, data[: len(data) // 2])
            if calls == 2:
                raise OSError(errno.ENOSPC, "injected full disk")
            return real_write(fd, data)

        monkeypatch.setattr(os, "write", _partial_then_fail)
        before = call_counters.take_snapshot()
        window = call_counters.diff_snapshots(before, call_counters.take_snapshot())
        with pytest.raises(Exception):
            call_counters.publish_test_window("a.py::t1", window)
        monkeypatch.setattr(os, "write", real_write)
        call_counters.publish_test_window("a.py::t2", window)
        info = call_counters.registration_info()
        assert info is not None
        raw = Path(info["journal_path"]).read_bytes()
        assert raw.count(b"\n") == 2
        first, second = raw.split(b"\n")[:2]
        with pytest.raises(Exception):
            json.loads(first)
        assert json.loads(second)["nodeid"] == "a.py::t2"
        from pkcs11_check.core import _counters_durability as durability

        windows, torn_conflict = durability._valid_journal_windows(raw.decode("utf-8").splitlines())
        assert [w["nodeid"] for w in windows] == ["a.py::t2"]
        assert torn_conflict is True

    def test_spawn_line_no_forced_snapshot(self, wal_engaged: Path) -> None:
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        call_counters.note_probe_spawned(probe_seq=4, slot="s", pid=4242)
        (line,) = _wal_seg_lines(0)
        assert line["kind"] == "spawn"
        assert line["probe_seq"] == 4 and line["slot"] == "s" and line["pid"] == 4242
        assert _wal_sidecar()["wal_seq"] == 0

    def test_direct_forces_snapshot_no_lines(self, wal_engaged: Path) -> None:
        from pkcs11_check.core import call_counters

        call_counters.ensure_registered()
        call_counters.record_direct_call("C_Login", 0, module="m")
        assert _wal_seg_lines(0) == []
        snap = _wal_sidecar()
        assert snap["in_progress"]["total_calls"] == 1
        assert snap["wal_seq"] == 0
