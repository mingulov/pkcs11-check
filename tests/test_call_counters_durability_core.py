"""Durability core theme: unit-level durability mechanics.

Split verbatim from ``test_call_counters_durability.py``: registration,
flush, journal, loss-ledger, mark-rule, extraction, K-cadence,
retain/rollback, transient-retry, isolation-stamp, platform and process
tests plus the core-homed helpers they use.
"""

from __future__ import annotations

import ctypes
import errno
import json
import os
import re
import signal
import subprocess
import sys
import warnings
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core import call_counters
from pkcs11_check.core import counters_schema as schema
from pkcs11_check.core._jsonl_extract import extract_call_counters_from_jsonl
from tests._counters_fixtures import _session_record
from tests._durability_fakes import (
    _RUN,
    _UUID_A,
    _UUID_B,
    _broken_writer,
    _counts_block,
    _dead_pid_with_birth,
    _lost_key,
    _lost_record,
    _marker,
    _partial_record,
    _plant_probe_orphan,
    _plant_producer,
    _probeid_identity,
    _read_sidecar,
    _record_calls,
    _test_entry,
    _test_report,
    _write_jsonl,
    patch_durability,
)
from tests._durability_fakes import disengaged as disengaged
from tests._durability_fakes import engaged as engaged

# NOTE: the `X as X` fixture imports above are deliberate
# re-exports — `engaged`/`disengaged` must be module-level names so pytest
# injects them into the test params below. (isort keeps as-imports split.)


# --------------------------------------------------------------------------
# Registration + admission barrier
# --------------------------------------------------------------------------


class TestRegistration:
    def test_first_provider_call_registers_self_describing_file(self, engaged: Path) -> None:
        call_counters.record_call("C_Initialize")
        registries = list((engaged / "registrations").glob("*.json"))
        assert len(registries) == 1
        content = json.loads(registries[0].read_text(encoding="utf-8"))
        assert schema.is_registry_content(content) is True
        assert content["run_id"] == _RUN
        assert content["unit"] == "a.py"
        assert content["attempt"] == 0
        assert content["pid"] == os.getpid()
        assert content["role"] == "unit"
        assert Path(content["sidecar"]).parent == engaged
        assert schema.is_secret_free(content) is True

    def test_disengaged_records_nothing(self, disengaged: None, tmp_path: Path) -> None:
        _record_calls(25)
        assert call_counters.ensure_registered() is None
        assert call_counters.flush_counters() is False
        assert list(tmp_path.iterdir()) == []

    def test_sealed_registration_blocks_provider_entry_then_releases(self, engaged: Path) -> None:
        durability.seal(engaged, reason="resume-fence-test")
        assert durability.is_sealed(engaged) is True
        with pytest.raises(call_counters.CounterPersistenceError):
            call_counters.record_call("C_Login")
        with pytest.raises(call_counters.CounterPersistenceError):
            call_counters.record_direct_call("C_Login", 0)
        # No registry was created for the rejected producer.
        assert list((engaged / "registrations").glob("*.json")) == []
        # Release: removing the seal admits the producer again.
        durability.unseal(engaged)
        call_counters.record_call("C_Login")
        assert len(list((engaged / "registrations").glob("*.json"))) == 1

    def test_registration_io_failure_is_loud_and_blocks(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _denied(*args: Any, **kwargs: Any) -> Any:
            raise PermissionError("denied")

        monkeypatch.setattr(os, "open", _denied)
        with pytest.raises(call_counters.CounterPersistenceError):
            call_counters.record_call("C_Login")

    def test_counter_persistence_error_lives_on_call_counters(self) -> None:
        assert issubclass(call_counters.CounterPersistenceError, Exception)
        assert call_counters.CounterPersistenceError is durability.CounterPersistenceError

    def test_torn_registry_reads_as_absent(self, engaged: Path) -> None:
        reg_dir = durability.ensure_layout(engaged) / "registrations"
        torn = reg_dir / f"{_UUID_A}.json"
        torn.write_text('{"worker_uuid": "abc', encoding="utf-8")
        assert durability.read_registry_file(torn) is None
        mistyped = reg_dir / f"{_UUID_B}.json"
        mistyped.write_text(json.dumps({"worker_uuid": _UUID_B}), encoding="utf-8")
        assert durability.read_registry_file(mistyped) is None

    def test_fork_child_remints_and_never_reuses_parent_sidecar(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        _record_calls(3)
        # K=1: already flushed; the explicit flush is a clean no-op.
        assert call_counters.flush_counters() is False
        info = call_counters.registration_info()
        assert info is not None
        parent_sidecar = Path(info["sidecar_path"])
        assert parent_sidecar.exists()
        parent_uuid = info["worker_uuid"]
        # Simulate a fork: the child pid must re-register with a fresh identity
        # and must never flush into (or overwrite) the parent's sidecar.
        monkeypatch.setattr(os, "getpid", lambda: 424242)
        assert call_counters.flush_counters() is False
        before = parent_sidecar.read_bytes()
        call_counters.record_call("C_ChildCall")
        child_info = call_counters.registration_info()
        assert child_info is not None
        assert child_info["worker_uuid"] != parent_uuid
        assert Path(child_info["sidecar_path"]) != parent_sidecar
        assert parent_sidecar.read_bytes() == before


# --------------------------------------------------------------------------
# Flusher: K cadence + boundary + exit, dirty flag, atomic replace
# --------------------------------------------------------------------------


class TestFlusher:
    def test_k1_flush_cadence_every_record(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        # K=1 (rc3 Area A): every entry AND every return persists; there is
        # no below-K window anymore. Each step reads the disk, not globals.
        call_counters.record_call("C_Login", module="m")
        info = call_counters.registration_info()
        assert info is not None
        sidecar = Path(info["sidecar_path"])
        assert sidecar.exists()
        first = json.loads(sidecar.read_text(encoding="utf-8"))
        assert first["in_progress"]["total_calls"] == 1
        call_counters.record_return("C_Login", 0, module="m")
        second = json.loads(sidecar.read_text(encoding="utf-8"))
        assert second["in_progress"]["total_calls"] == 1
        assert _sidecar_by_fn(second, "m", "C_Login")["by_rv"]["0"]["count"] == 1
        _record_calls(2)
        third = json.loads(sidecar.read_text(encoding="utf-8"))
        assert third["in_progress"]["total_calls"] == 3

    def test_dirty_flag_skips_clean_flush(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        # K=1: records auto-flush, so the tree is clean after every record
        # and an explicit flush is a no-op. Dirt only survives a failed
        # flush (see the retain/repair tests); the True arm lives there.
        for _ in range(10):
            call_counters.record_call("C_Login")
        info = call_counters.registration_info()
        assert info is not None
        sidecar = Path(info["sidecar_path"])
        before = sidecar.read_bytes()
        assert call_counters.flush_counters() is False
        assert sidecar.read_bytes() == before
        call_counters.record_call("C_OneMore")
        assert call_counters.flush_counters() is False
        assert sidecar.read_bytes() != before

    def test_boundary_publish_moves_window_to_journal(self, engaged: Path) -> None:
        before = call_counters.take_snapshot()
        _record_calls(3)
        window = call_counters.diff_snapshots(before, call_counters.take_snapshot())
        call_counters.publish_test_window("a.py::test_one", window)
        info = call_counters.registration_info()
        assert info is not None
        journal = Path(info["journal_path"])
        lines = journal.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["nodeid"] == "a.py::test_one"
        assert entry["block"]["total_calls"] == 3
        # No eager clear of the globals: the window is derived, counters stay
        # cumulative, and the next window starts from the new baseline.
        assert call_counters.serialize_current()["total_calls"] == 3
        sidecar = json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8"))
        assert sidecar["in_progress"]["total_calls"] == 0
        _record_calls(2)
        call_counters.flush_counters()
        sidecar = json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8"))
        assert sidecar["in_progress"]["total_calls"] == 2

    def test_exit_flush_writes_pending_tail(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        # K=1: the tail is already current, so the exit flush is a clean
        # no-op — but it still recovers dirt retained by a failed flush.
        _record_calls(3)
        info = call_counters.registration_info()
        assert info is not None
        sidecar = Path(info["sidecar_path"])
        assert json.loads(sidecar.read_text(encoding="utf-8"))["in_progress"]["total_calls"] == 3
        call_counters._exit_flush()
        assert json.loads(sidecar.read_text(encoding="utf-8"))["in_progress"]["total_calls"] == 3
        call_counters.record_call("C_Tail", module="m")
        original = call_counters.write_sidecar_atomic
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_return("C_Tail", 0, module="m")
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", original)
        call_counters._exit_flush()
        on_disk = json.loads(sidecar.read_text(encoding="utf-8"))
        assert on_disk["in_progress"]["total_calls"] == 4
        assert _sidecar_by_fn(on_disk, "m", "C_Tail")["by_rv"]["0"]["count"] == 1
        assert call_counters.persistence_pending() is False

    def test_atomic_replace_keeps_old_sidecar_on_failure(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        _record_calls(10)
        info = call_counters.registration_info()
        assert info is not None
        sidecar = Path(info["sidecar_path"])
        before = sidecar.read_bytes()

        def _boom(*args: Any, **kwargs: Any) -> Any:
            raise OSError("disk on fire")

        monkeypatch.setattr(os, "replace", _boom)
        # K=1: the record itself attempts the flush, so it raises (rolling
        # the entry back); the old sidecar stays intact, no tmp litter.
        with pytest.raises(call_counters.CounterPersistenceError):
            call_counters.record_call("C_OneMore")
        assert call_counters.serialize_current()["total_calls"] == 10
        assert sidecar.read_bytes() == before
        assert list(engaged.glob("*.tmp-*")) == []

    def test_sidecar_staging_names_carry_fresh_nonce_per_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B5c pin: staging tmps are never pid-predictable (D6 re-check).

        The run-owned-dir model stays 1.x, but the plantable-name half of
        D6 is already closed on this line: every staging tmp carries a
        fresh random nonce, so a sibling process cannot pre-position a
        symlink at the next staging path.
        """
        seen: list[str] = []
        real_replace = os.replace

        def _record(src: object, dst: object) -> None:
            seen.append(Path(str(src)).name)
            real_replace(src, dst)  # type: ignore[arg-type]

        monkeypatch.setattr(os, "replace", _record)
        target = tmp_path / "w.json"
        for seq in range(5):
            durability.write_sidecar_atomic(target, {"seq": seq})
        assert len(seen) == 5
        assert len(set(seen)) == 5, seen
        for name in seen:
            assert re.fullmatch(r"w\.json\.tmp-\d+-[0-9a-f]{8}", name) is not None, name

    def test_failed_publish_keeps_window_in_progress(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _record_calls(4)
        before = call_counters.take_snapshot()
        _record_calls(2)
        window = call_counters.diff_snapshots(before, call_counters.take_snapshot())

        def _boom(*args: Any, **kwargs: Any) -> Any:
            raise OSError("journal full")

        monkeypatch.setattr(call_counters, "append_journal", _boom)
        with pytest.raises(call_counters.CounterPersistenceError):
            call_counters.publish_test_window("a.py::test_flaky", window)
        # The baseline did not advance: the next publish still covers all 6.
        info = call_counters.registration_info()
        assert info is not None
        assert not Path(info["journal_path"]).exists()
        later = call_counters.take_snapshot()
        full = call_counters.diff_snapshots(before, later)
        assert full["total_calls"] == 2
        assert call_counters.serialize_current()["total_calls"] == 6

    def test_sidecar_journal_payloads_are_secret_free(self, engaged: Path) -> None:
        _record_calls(3, fn="C_SetPIN")
        before = call_counters.take_snapshot()
        _record_calls(7, fn="C_Login")
        window = call_counters.diff_snapshots(before, call_counters.take_snapshot())
        call_counters.publish_test_window("a.py::test_pins", window)
        call_counters.flush_counters()
        info = call_counters.registration_info()
        assert info is not None
        sidecar = json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8"))
        assert schema.find_secret_keys(sidecar) == ()
        journal = Path(info["journal_path"]).read_text(encoding="utf-8")
        for line in journal.splitlines():
            assert schema.find_secret_keys(json.loads(line)) == ()


# --------------------------------------------------------------------------
# Atomic ingest transaction (validate -> merge -> receipt -> dirty, one lock)
# --------------------------------------------------------------------------


class _CountingLock:
    """RLock wrapper counting acquisitions (RLock methods are read-only)."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.acquisitions = 0

    def acquire(self, *args: Any, **kwargs: Any) -> Any:
        self.acquisitions += 1
        return self.inner.acquire(*args, **kwargs)

    def release(self) -> Any:
        return self.inner.release()

    def __enter__(self) -> Any:
        self.acquire()
        return self

    def __exit__(self, *args: Any) -> bool:
        self.release()
        return False


class TestIngestTransaction:
    def test_ingest_takes_the_counters_lock_once(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        counting = _CountingLock(call_counters._lock)
        monkeypatch.setattr(call_counters, "_lock", counting)
        flat = [["m", "C_Login", 0, 2]]
        call_counters.ingest_child_evidence(flat, 1, [{"worker_uuid": _UUID_A, "probe_seq": 4}])
        assert counting.acquisitions == 1
        assert call_counters.serialize_current()["total_calls"] == 2
        assert call_counters.probes_lost() == 1
        assert call_counters.current_receipts() == [{"worker_uuid": _UUID_A, "probe_seq": 4}]

    def test_ingest_garbage_items_never_poison_valid_channels(self, engaged: Path) -> None:
        flat = [
            ["m", "C_Login", 0, 2],
            ["m", "", 0, 5],
            ["m", "C_Bad", -1, 3],
            "garbage-row",
        ]
        call_counters.ingest_child_evidence(
            flat,
            "not-a-count",  # type: ignore[arg-type]
            [
                {"worker_uuid": _UUID_A, "probe_seq": 1},
                {"worker_uuid": "bogus", "probe_seq": 2},
                {"probe_seq": 3},
            ],
        )
        assert call_counters.serialize_current()["total_calls"] == 2
        assert call_counters.probes_lost() == 0
        assert call_counters.current_receipts() == [{"worker_uuid": _UUID_A, "probe_seq": 1}]

    def test_legacy_ingest_entry_points_stay_single_lock(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        counting = _CountingLock(call_counters._lock)
        monkeypatch.setattr(call_counters, "_lock", counting)
        call_counters.ingest_child_counts([["C_Login", 0, 3]])
        assert counting.acquisitions == 1
        counting.acquisitions = 0
        call_counters.add_lost_probes(2)
        assert counting.acquisitions == 1
        assert call_counters.serialize_current()["total_calls"] == 3
        assert call_counters.probes_lost() == 2


# --------------------------------------------------------------------------
# Extractor: partial/lost fold, keyed staging, precedence, scope rebase
# --------------------------------------------------------------------------


class TestExtractorDurability:
    def test_partial_without_pid_folds_counts_but_names_no_row(self, tmp_path: Path) -> None:
        record = _partial_record()
        del record["pid"]
        assert schema.is_sidecar_partial(record) is True
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0), record],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["complete"] is False
        assert payload["by_process"] == []
        assert list(payload["by_round"]) == [_RUN]

    def test_malformed_partial_and_lost_are_ignored(self, tmp_path: Path) -> None:
        bad_partial = _partial_record(total_calls=999)
        assert schema.is_sidecar_partial(bad_partial) is False
        bad_lost = _lost_record(worker_uuid="not-a-uuid")
        del bad_lost["pid"]
        assert schema.is_lost_record(bad_lost) is False
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                bad_partial,
                bad_lost,
                _session_record(100, _counts_block(10), extra={"run_id": _RUN}),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["total_calls"] == 10
        assert payload["complete"] is True
        assert "lost_processes" not in payload

    def test_authoritative_supersedes_partial_with_receipt_union(self, tmp_path: Path) -> None:
        session = _session_record(
            100,
            _counts_block(10),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "receipts": [
                    {"worker_uuid": _UUID_A, "probe_seq": 1},
                    {"worker_uuid": _UUID_A, "probe_seq": 2},
                ],
            },
        )
        assert schema.is_session_record(session) is True
        partial = _partial_record(
            receipts=[
                {"worker_uuid": _UUID_A, "probe_seq": 2},
                {"worker_uuid": _UUID_A, "probe_seq": 3},
            ]
        )
        assert schema.is_sidecar_partial(partial) is True
        # Both input orders in ONE scope (the real crash-replay shape: a
        # parent crash between commit and consume re-collects the sidecar
        # into the session's own scope): the authoritative session wins.
        # Folded rows follow inclusion, not staging: the superseded
        # partial's receipt 3 earns no row (its counts died to
        # supersede); the session's own 1 and 2 still do (codex R2-F2).
        for records in (
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                partial,
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                partial,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        ):
            jsonl = _write_jsonl(tmp_path / "report.jsonl", records)
            payload = extract_call_counters_from_jsonl(jsonl)
            assert payload is not None
            assert payload["total_calls"] == 10
            assert payload["complete"] is True
            assert payload["probes_detail"] == [
                {"worker_uuid": _UUID_A, "probe_seq": 1, "status": "folded"},
                {"worker_uuid": _UUID_A, "probe_seq": 2, "status": "folded"},
            ]
            assert payload["by_round"][_RUN]["probes_detail"] == payload["probes_detail"]

    def test_staged_partial_covers_its_segment(self, tmp_path: Path) -> None:
        # No TestReports at all: the staged partial is consulted (its group
        # covers the marked segment positionally), so the segment reads as a
        # truncated partial group rather than a C2b empty group. Content-based
        # C2b interplay (decoys, reordered streams) is Task 5's scope.
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0), _partial_record()],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["complete"] is False
        assert list(payload["by_round"]) == [_RUN]
        assert payload["by_round"][_RUN]["total_calls"] == 5
        assert payload["by_round"][_RUN]["complete"] is False

    def test_conflicting_terminals_become_conflict(self, tmp_path: Path) -> None:
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _lost_record(),
                _lost_record(end_state="timeout"),
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["complete"] is False
        assert payload["lost_processes"] == [
            {
                "worker_uuid": _UUID_A,
                "pid": 100,
                "end_state": "conflict",
                "scope_index": 1,
                "run_id": _RUN,
                "unit": "a.py",
                "attempt": 0,
            }
        ]

    def test_duplicate_partials_fold_first_wins(self, tmp_path: Path) -> None:
        # A crash between collection append and consume re-collects the same
        # partial: extractor first-wins keeps it counted exactly once.
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _partial_record(),
                _partial_record(),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["complete"] is False
        assert payload["by_process"] == [
            {
                "pid": 100,
                "isolation": "unknown",
                "total_calls": 5,
                "complete": False,
                "worker_uuid": _UUID_A,
                "truncated": True,
            }
        ]

    def test_duplicate_terminals_deduplicate(self, tmp_path: Path) -> None:
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _lost_record(),
                _lost_record(),
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert len(payload["lost_processes"]) == 1
        assert payload["lost_processes"][0]["end_state"] == "crashed"

    def test_scope_index_rebased_at_assembly(self, tmp_path: Path) -> None:
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _lost_record(scope_index=99),
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["lost_processes"][0]["scope_index"] == 1

    def test_lost_without_run_id_lands_in_implicit_round(self, tmp_path: Path) -> None:
        record = _lost_record()
        del record["run_id"]
        assert schema.is_lost_record(record) is True
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0), record],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["complete"] is False
        assert list(payload["by_round"]) == [""]
        assert "run_id" not in payload["lost_processes"][0]
        assert payload["by_round"][""]["lost_processes"] == payload["lost_processes"]


# --------------------------------------------------------------------------
# Runner wiring: spawn env, cache collection, recovery supplements, merge
# --------------------------------------------------------------------------


class TestRunnerWiring:
    def test_spawn_env_attempts_match_observation_numbering(self) -> None:
        from pkcs11_check.core._run_units import FileRunState
        from pkcs11_check.core.file_runner import (
            _append_process_observation,
            _counters_child_env,
        )

        state = FileRunState(units=["a.py"], fingerprint="fp", results=[])
        base = {durability.COUNTERS_DIR_ENV: "/tmp/counters"}
        first = _counters_child_env(state, base, "a.py", "unit")
        assert first[durability.COUNTERS_ATTEMPT_ENV] == "0"
        _append_process_observation(
            state, {"termination": {"kind": "exit"}}, target="a.py", role="unit"
        )
        second = _counters_child_env(state, base, "a.py", "unit")
        assert second[durability.COUNTERS_ATTEMPT_ENV] == "1"
        retry = _counters_child_env(state, base, "a.py", "retry")
        assert retry[durability.COUNTERS_ATTEMPT_ENV] == "0"
        assert retry[durability.COUNTERS_UNIT_ENV] == "a.py"
        assert retry[durability.COUNTERS_ROLE_ENV] == "retry"
        assert durability.COUNTERS_DIR_ENV in retry

    def test_spawn_env_disengaged_passes_through(self) -> None:
        from pkcs11_check.core._run_units import FileRunState
        from pkcs11_check.core.file_runner import _counters_child_env

        state = FileRunState(units=["a.py"], fingerprint="fp", results=[])
        assert _counters_child_env(state, {}, "a.py", "unit") == {}

    def test_cache_attempt_collects_dead_producer_counters_only(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core import file_runner as file_runner_mod
        from pkcs11_check.core.file_runner import _cache_attempt_report

        monkeypatch.setenv(durability.COUNTERS_DIR_ENV, str(engaged))
        # Pin the run-resolved dir too: a previous run in this process may
        # have left the module global pointing at a deleted tmp dir.
        monkeypatch.setattr(file_runner_mod, "_ACTIVE_COUNTERS_DIR", engaged)
        pid, birth = _dead_pid_with_birth()
        _plant_producer(engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5))
        state_file = tmp_path / "state.json"
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                {
                    "$report_type": "TestReport",
                    "nodeid": "a.py::test_first",
                    "when": "setup",
                    "outcome": "passed",
                },
            ],
        )
        detail, verified = _cache_attempt_report(
            state_file=state_file,
            unit="a.py",
            jsonl_path=child,
            detail=None,
            status="crashed",
            returncode=-11,
            session_exitstatus=None,
        )
        assert verified is True
        assert detail is None, "counters collection never touches the verdict detail"
        from pkcs11_check.core._report_records import _report_record_cache_path
        from pkcs11_check.core.report_log import iter_report_log_records

        cached = list(iter_report_log_records(_report_record_cache_path(state_file, "a.py")))
        types = [rec.get("$report_type") for rec in cached]
        assert "CallCountersPartial" in types
        assert "CallCountersLost" in types
        payload = extract_call_counters_from_jsonl(_report_record_cache_path(state_file, "a.py"))
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["complete"] is False

    def test_recovery_supplements_fold_the_archived_attempt(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        from pkcs11_check.core._report_records import (
            _report_record_cache_path,
            _write_unit_report_record_cache_from_jsonl_paths,
        )

        _ = engaged  # fixture engages durability (env + clean counters)
        state_file = tmp_path / "state.json"
        archived = _session_record(
            111, _counts_block(4), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        path = durability.write_recovery_supplements(state_file, "a.py", [archived])
        assert path is not None and path.exists()
        rerun = _write_jsonl(
            tmp_path / "rerun.jsonl",
            [
                {"$report_type": "SessionStart"},
                _session_record(
                    222, _counts_block(3), extra={"worker_uuid": _UUID_B, "run_id": _RUN}
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        _write_unit_report_record_cache_from_jsonl_paths(state_file, "a.py", [path, rerun])
        payload = extract_call_counters_from_jsonl(_report_record_cache_path(state_file, "a.py"))
        assert payload is not None
        assert payload["total_calls"] == 7
        assert payload["complete"] is True

    def test_merge_carries_lost_processes_and_probes_detail(self, tmp_path: Path) -> None:
        from pkcs11_check.core.merge import _merge_call_counter_blocks

        left_jsonl = _write_jsonl(
            tmp_path / "left.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0), _lost_record()],
        )
        right_jsonl = _write_jsonl(
            tmp_path / "right.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("b.py", 0),
                _session_record(
                    200,
                    _counts_block(6),
                    extra={
                        "worker_uuid": _UUID_B,
                        "run_id": _RUN,
                        "receipts": [{"worker_uuid": _UUID_B, "probe_seq": 0}],
                    },
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        left = extract_call_counters_from_jsonl(left_jsonl)
        right = extract_call_counters_from_jsonl(right_jsonl)
        assert left is not None and right is not None
        merged = _merge_call_counter_blocks(
            [(tmp_path / "shard-a", left), (tmp_path / "shard-b", right)]
        )
        assert merged is not None
        assert merged["total_calls"] == 6
        assert merged["complete"] is False
        assert merged["lost_processes"] == [
            {
                "worker_uuid": _UUID_A,
                "pid": 100,
                "end_state": "crashed",
                "scope_index": 1,
                "run_id": _RUN,
                "unit": "a.py",
                "attempt": 0,
                "shard": "shard-a",
            }
        ]
        assert merged["probes_detail"] == [
            {"worker_uuid": _UUID_B, "probe_seq": 0, "status": "folded"}
        ]
        assert merged["by_round"][f"shard-a/{_RUN}"]["lost_processes"] == [
            {key: value for key, value in merged["lost_processes"][0].items() if key != "shard"}
        ]
        # Deterministic across merge orders.
        flipped = _merge_call_counter_blocks(
            [(tmp_path / "shard-b", right), (tmp_path / "shard-a", left)]
        )
        assert json.dumps(merged, sort_keys=True) == json.dumps(flipped, sort_keys=True)


# --------------------------------------------------------------------------
# Healthy path: totals byte-identical apart from added identity fields
# --------------------------------------------------------------------------


class TestHealthyPath:
    def test_engaged_session_record_matches_disengaged_plus_identity(self, engaged: Path) -> None:
        from pkcs11_check import _plugin_counters as plugin_counters

        _record_calls(12)
        engaged_record = plugin_counters.build_session_record()
        uuid = engaged_record["worker_uuid"]
        assert schema.is_worker_uuid(uuid) is True
        call_counters.reset_for_tests()
        engaged_record.pop("worker_uuid")
        engaged_record.pop("run_id")
        # Rebuild the identical traffic disengaged for a byte comparison.
        import os as _os

        saved_dir = _os.environ.pop(durability.COUNTERS_DIR_ENV, None)
        saved_run = _os.environ.pop(call_counters.RUN_ID_ENV, None)
        try:
            _record_calls(12)
            bare_record = plugin_counters.build_session_record()
        finally:
            if saved_dir is not None:
                _os.environ[durability.COUNTERS_DIR_ENV] = saved_dir
            if saved_run is not None:
                _os.environ[call_counters.RUN_ID_ENV] = saved_run
        bare_uuid = bare_record.pop("worker_uuid")
        assert schema.is_worker_uuid(bare_uuid) is True
        assert "run_id" not in bare_record
        assert engaged_record["total_calls"] == bare_record["total_calls"] == 12
        assert engaged_record["by_module"] == bare_record["by_module"]
        assert engaged_record["probes_lost"] == bare_record["probes_lost"] == 0

    def test_session_record_carries_folded_receipts(self, engaged: Path) -> None:
        from pkcs11_check import _plugin_counters as plugin_counters

        call_counters.ingest_child_evidence(
            [["m", "C_Login", 0, 2]], 0, [{"worker_uuid": _UUID_A, "probe_seq": 4}]
        )
        record = plugin_counters.build_session_record()
        assert schema.is_session_record(record) is True
        assert record["receipts"] == [{"worker_uuid": _UUID_A, "probe_seq": 4}]

    def test_per_test_entry_carries_window_receipts(self, engaged: Path) -> None:
        from types import SimpleNamespace

        import pytest as _pytest

        from pkcs11_check import _plugin_counters as plugin_counters

        item: Any = SimpleNamespace(
            path=Path("/repo/src/pkcs11_check/testcases/test_x.py"),
            nodeid="src/pkcs11_check/testcases/test_x.py::test_y",
            stash=_pytest.Stash(),
            config=SimpleNamespace(
                getoption=lambda name, default=None: {"p11_module": "/tmp/fake.so"}.get(
                    name, default
                )
            ),
        )
        setup_gen = plugin_counters.pytest_runtest_setup(item)
        next(setup_gen)
        try:
            setup_gen.send(None)
        except StopIteration:
            pass
        call_counters.ingest_child_evidence(
            [["m", "C_Login", 0, 1]], 0, [{"worker_uuid": _UUID_A, "probe_seq": 7}]
        )
        teardown_gen = plugin_counters.pytest_runtest_teardown(item, None)
        next(teardown_gen)
        try:
            teardown_gen.send(None)
        except StopIteration:
            pass
        entry = item.stash[plugin_counters._ENTRY_KEY]
        assert schema.is_test_entry(entry) is True
        assert entry["receipts"] == [{"worker_uuid": _UUID_A, "probe_seq": 7}]

    def test_plugin_publish_failure_warns_without_failing_the_test(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        import pytest as _pytest

        from pkcs11_check import _plugin_counters as plugin_counters

        def _boom(*args: Any, **kwargs: Any) -> Any:
            raise durability.CounterPersistenceError("disk gone")

        monkeypatch.setattr(plugin_counters, "publish_test_window", _boom)
        item: Any = SimpleNamespace(
            path=Path("/repo/src/pkcs11_check/testcases/test_x.py"),
            nodeid="src/pkcs11_check/testcases/test_x.py::test_y",
            stash=_pytest.Stash(),
            config=SimpleNamespace(
                getoption=lambda name, default=None: {"p11_module": "/tmp/fake.so"}.get(
                    name, default
                )
            ),
        )
        setup_gen = plugin_counters.pytest_runtest_setup(item)
        next(setup_gen)
        try:
            setup_gen.send(None)
        except StopIteration:
            pass
        teardown_gen = plugin_counters.pytest_runtest_teardown(item, None)
        next(teardown_gen)
        with pytest.warns(UserWarning, match="counter"):
            try:
                teardown_gen.send(None)
            except StopIteration:
                pass
        assert plugin_counters._ENTRY_KEY in item.stash


class TestRunSpecificCountersDir:
    """N-C3: each fresh series gets its own counters dir; no cross-run leaks."""

    def test_run_dir_helper_is_suffixed_sibling(self, tmp_path: Path) -> None:
        from pkcs11_check.core._counters_durability import counters_run_dir_for_state

        state_file = tmp_path / ".pkcs11-check-isolation-state.json"
        assert counters_run_dir_for_state(state_file, "abc123ef") == state_file.with_name(
            ".pkcs11-check-isolation-state.json.counters.abc123ef"
        )

    def test_reset_retires_previous_dir_and_legacy_canonical(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core._counters_durability import counters_dir_for_state
        from pkcs11_check.core._run_state import save_run_state
        from pkcs11_check.core._run_units import FileRunState
        from pkcs11_check.core.file_runner import _reset_fresh_run_artifacts

        state_file = tmp_path / "state.json"
        previous = tmp_path / "state.json.counters.deadbeef"
        (previous / "registrations").mkdir(parents=True)
        (previous / "stale.partial.json").write_text("{}", encoding="utf-8")
        save_run_state(
            state_file,
            FileRunState(units=["a.py"], fingerprint="fp", results=[], counters_dir=str(previous)),
        )
        canonical = counters_dir_for_state(state_file)
        canonical.mkdir(parents=True)
        (canonical / "legacy.partial.json").write_text("{}", encoding="utf-8")
        current = tmp_path / "state.json.counters.live1234"
        current.mkdir(parents=True)
        (current / "sentinel").write_text("x", encoding="utf-8")
        monkeypatch.setenv(durability.COUNTERS_DIR_ENV, str(current))
        _reset_fresh_run_artifacts(state_file, None)
        assert not previous.exists(), "abandoned series dir goes with its state"
        assert not canonical.exists(), "legacy canonical dir is retired"
        assert (current / "sentinel").exists(), "the live dir is never touched"

    def test_reset_never_signals_live_producer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core._run_state import save_run_state
        from pkcs11_check.core._run_units import FileRunState
        from pkcs11_check.core.file_runner import _reset_fresh_run_artifacts

        state_file = tmp_path / "state.json"
        previous = tmp_path / "state.json.counters.deadbeef"
        previous.mkdir(parents=True)
        monkeypatch.setenv(durability.COUNTERS_DIR_ENV, str(tmp_path / "new.counters.1"))
        live = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            birth = durability.birth_token_for_pid(live.pid)
            _plant_producer(
                previous, uuid=_UUID_A, pid=live.pid, birth=birth, in_progress=_counts_block(5)
            )
            save_run_state(
                state_file,
                FileRunState(
                    units=["a.py"], fingerprint="fp", results=[], counters_dir=str(previous)
                ),
            )
            _reset_fresh_run_artifacts(state_file, None)
            assert not previous.exists()
            assert live.poll() is None, "fresh reset abandons files; it never signals"
        finally:
            if live.poll() is None:
                live.kill()
                live.wait(timeout=30)

    def test_collect_unit_skips_foreign_run_registry(self, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        root = tmp_path / "counters"
        planted = _plant_producer(
            root,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OTHER-RUN",
            in_progress=_counts_block(5),
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            root,
            unit="a.py",
            child_jsonl=child,
            status="passed",
            returncode=0,
            current_run=_RUN,
        )
        assert records == []
        assert Path(planted["registry"]).exists(), "foreign-run files are retained"
        control = durability.collect_unit(
            root,
            unit="a.py",
            child_jsonl=child,
            status="passed",
            returncode=0,
            current_run="OTHER-RUN",
        )
        assert control != []

    def test_reset_spares_hostile_lookalike_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core.file_runner import _reset_fresh_run_artifacts

        state_file = tmp_path / "state.json"
        state_file.write_text("{}", encoding="utf-8")
        hostile = tmp_path / "state.json.counters.backup"
        hostile.mkdir()
        (hostile / "sentinel").write_text("x", encoding="utf-8")
        current = tmp_path / "state.json.counters.live1234"
        current.mkdir()
        monkeypatch.setenv(durability.COUNTERS_DIR_ENV, str(current))
        with pytest.warns(UserWarning, match="left in place"):
            _reset_fresh_run_artifacts(state_file, None)
        assert (hostile / "sentinel").exists()

    def test_reset_silently_keeps_guard_locks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R44-[C]r5-minor: sibling barrier-lock files are not lookalikes."""
        import warnings

        from pkcs11_check.core.file_runner import _reset_fresh_run_artifacts

        state_file = tmp_path / "state.json"
        state_file.write_text("{}", encoding="utf-8")
        guard = tmp_path / "state.json.counters.lock"
        guard.write_text("pkcs11-check barrier guard\n", encoding="utf-8")
        current = tmp_path / "state.json.counters.live1234"
        current.mkdir()
        monkeypatch.setenv(durability.COUNTERS_DIR_ENV, str(current))
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            _reset_fresh_run_artifacts(state_file, None)
        assert guard.exists(), "the guard inode stays in place"
        texts = [str(found.message) for found in seen]
        assert not any("no allocated form" in text for text in texts), texts

    @pytest.mark.parametrize("name", ["state.json.counters.json", "state.json.counters-of-monday"])
    def test_reset_says_nothing_about_an_output_named_like_counters(
        self, tmp_path: Path, name: str
    ) -> None:
        """A counters home is a folder: an output and its guard lock are files."""
        import warnings

        from pkcs11_check.core._run_guard import run_artifact_guard
        from pkcs11_check.core._run_units import IsolatedReportConfig
        from pkcs11_check.core.file_runner import (
            _reset_fresh_run_artifacts,
            _run_artifact_guard_paths,
        )

        state_file = tmp_path / "state.json"
        output = tmp_path / name
        config = IsolatedReportConfig(output_format="json", output_path=output)
        output.write_text("{}", encoding="utf-8")
        with run_artifact_guard(*_run_artifact_guard_paths(state_file, config)):
            assert (tmp_path / f"{name}.lock").is_file()
            with warnings.catch_warnings(record=True) as seen:
                warnings.simplefilter("always")
                assert _reset_fresh_run_artifacts(state_file, config)
        assert [str(found.message) for found in seen] == []
        assert (tmp_path / f"{name}.lock").is_file()


# --------------------------------------------------------------------------
# Batch 2 (rc2 review findings C3/C4/C6/I4)
# --------------------------------------------------------------------------


def _race_seal_between_check_and_create(
    monkeypatch: pytest.MonkeyPatch,
) -> list[list[str]]:
    """Patch ensure_layout so the barrier seals+enumerates mid-registration.

    The wrapper delegates to the real layout builder, then lands the seal
    file and snapshots the registrations dir (the barrier's enumeration)
    before ``register_worker`` publishes its O_EXCL registry file. Returns
    the snapshots taken (one per ensure_layout call).
    """
    real_ensure_layout = durability.ensure_layout
    snapshots: list[list[str]] = []

    def _racing_ensure_layout(root: Path | str) -> Path:
        out = real_ensure_layout(root)
        seal_path = Path(root) / durability.SEAL_FILENAME
        seal_path.write_text(json.dumps({"sealed": True}), encoding="utf-8")
        snapshots.append(sorted(p.name for p in (Path(root) / "registrations").iterdir()))
        return out

    patch_durability(monkeypatch, "ensure_layout", _racing_ensure_layout)
    return snapshots


def _register_self(root: Path) -> durability.Registration:
    return durability.register_worker(
        root,
        run_id=_RUN,
        unit="a.py",
        attempt=0,
        role="unit",
        isolation="file",
        worker_uuid=_UUID_A,
        pid=os.getpid(),
    )


class TestLateRegistrationRace:
    """C3: publish-then-recheck closes the seal race in register_worker."""

    def test_seal_between_check_and_create_unlinks_and_blocks(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        snapshots = _race_seal_between_check_and_create(monkeypatch)
        with pytest.raises(durability.CounterPersistenceError, match="seal"):
            _register_self(engaged)
        # The late registry was published, then retracted: no trace remains.
        assert list((engaged / "registrations").glob("*.json")) == []
        assert snapshots == [[]], "barrier snapshot predates our publish"

    def test_barrier_sees_no_trace_of_late_registrant(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _race_seal_between_check_and_create(monkeypatch)
        with pytest.raises(durability.CounterPersistenceError, match="seal"):
            _register_self(engaged)
        plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["cache_records"] == {}
        assert plan["fenced"] == []
        assert plan["unresolved"] == []
        assert durability.is_sealed(engaged) is False


class TestPidfdTerminate:
    """C6: pidfd re-verification + narrowed signal excepts."""

    def test_recycled_pid_between_open_and_signal_is_not_signaled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(os, "pidfd_open", lambda pid, flags: 999, raising=False)

        def _explode(fd: int, sig: int) -> None:
            raise AssertionError("must not signal a recycled incarnation")

        monkeypatch.setattr(signal, "pidfd_send_signal", _explode, raising=False)
        patch_durability(monkeypatch, "_linux_starttime", lambda pid: 777)
        closes: list[int] = []
        monkeypatch.setattr(os, "close", lambda fd: closes.append(fd))
        assert durability._terminate_pidfd(424242, 776, 5.0) is True
        assert closes == [999]

    def test_pidfd_open_lookup_error_is_fenced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _gone(pid: int, flags: int) -> int:
            raise ProcessLookupError(pid)

        monkeypatch.setattr(os, "pidfd_open", _gone, raising=False)
        assert durability._terminate_pidfd(424242, 776, 5.0) is True

    def test_pidfd_open_eperm_is_unresolved(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _denied(pid: int, flags: int) -> int:
            raise PermissionError("denied")

        monkeypatch.setattr(os, "pidfd_open", _denied, raising=False)
        assert durability._terminate_pidfd(424242, 776, 5.0) is False

    def test_pidfd_open_enosys_is_unresolved(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _no_syscall(pid: int, flags: int) -> int:
            raise OSError(errno.ENOSYS, "Function not implemented")

        monkeypatch.setattr(os, "pidfd_open", _no_syscall, raising=False)
        assert durability._terminate_pidfd(424242, 776, 5.0) is False

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="pidfd fencing is Linux-only")
    def test_pidfd_signal_eperm_is_unresolved(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(os, "pidfd_open", lambda pid, flags: 999, raising=False)
        patch_durability(monkeypatch, "_linux_starttime", lambda pid: 776)

        def _denied(fd: int, sig: int) -> None:
            raise PermissionError("denied")

        monkeypatch.setattr(signal, "pidfd_send_signal", _denied, raising=False)
        closes: list[int] = []
        monkeypatch.setattr(os, "close", lambda fd: closes.append(fd))
        assert durability._terminate_pidfd(424242, 776, 5.0) is False
        assert closes == [999]

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="pidfd fencing is Linux-only")
    def test_pidfd_signal_lookup_error_is_fenced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(os, "pidfd_open", lambda pid, flags: 999, raising=False)
        patch_durability(monkeypatch, "_linux_starttime", lambda pid: 776)

        def _gone(fd: int, sig: int) -> None:
            raise ProcessLookupError(fd)

        monkeypatch.setattr(signal, "pidfd_send_signal", _gone, raising=False)
        closes: list[int] = []
        monkeypatch.setattr(os, "close", lambda fd: closes.append(fd))
        assert durability._terminate_pidfd(424242, 776, 5.0) is True
        assert closes == [999]

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="pidfd fencing is Linux-only")
    def test_terminate_pidfd_kills_real_child(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            assert durability._terminate_pidfd(proc.pid, birth, 10.0) is True
            assert proc.wait(timeout=30) is not None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="pidfd fencing is Linux-only")
    def test_pidfd_undead_child_with_proc_eperm_is_unresolved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R3: a /proc fault never reports a running process fenced."""
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            signaled: list[int] = []

            def _no_kill(fd: int, sig: int) -> None:
                signaled.append(fd)

            monkeypatch.setattr(signal, "pidfd_send_signal", _no_kill, raising=False)
            real_open = open
            proc_reads = 0

            def _eperm_proc(*args: Any, **kwargs: Any) -> Any:
                nonlocal proc_reads
                if str(args[0]).startswith("/proc/"):
                    proc_reads += 1
                    if proc_reads > 1:
                        raise PermissionError("injected /proc EPERM")
                return real_open(*args, **kwargs)

            monkeypatch.setattr("builtins.open", _eperm_proc)
            assert durability._terminate_pidfd(proc.pid, birth, 0.2) is False
            assert signaled, "birth re-read must succeed so the wait is exercised"
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="pidfd fencing is Linux-only")
    def test_pidfd_exited_live_child_is_false(self) -> None:
        """#88R3: the pidfd wait reads live as unresolved, dead as fenced."""
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            fd = os.pidfd_open(proc.pid, 0)
            try:
                assert durability._pidfd_exited(fd, 0.0) is False
            finally:
                os.close(fd)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="pidfd fencing is Linux-only")
    def test_pidfd_exited_bad_fd_is_unresolved(self) -> None:
        """#88R3: a poll failure never reports fenced."""
        assert durability._pidfd_exited(-1, 0.0) is False

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="pidfd fencing is Linux-only")
    def test_pidfd_exited_closed_fd_is_unresolved(self) -> None:
        """#88R3F7: POLLNVAL (not exit readiness) never reports fenced."""
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            fd = os.pidfd_open(proc.pid, 0)
            os.close(fd)
            assert durability._pidfd_exited(fd, 0.0) is False
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)


class _FakeKernel32:
    """Scriptable kernel32 double behind the _kernel32 seam."""

    def __init__(
        self,
        *,
        open_result: int = 0xABCD,
        creation: int = 9876543210,
        get_times_ok: bool = True,
        terminate_ok: bool = True,
        wait_result: int = 0,
        wait_results: list[int] | None = None,
        last_error: int = 0,
    ) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self._open_result = open_result
        self._creation = creation
        self._get_times_ok = get_times_ok
        self._terminate_ok = terminate_ok
        self._wait_result = wait_result
        self._wait_results = list(wait_results) if wait_results is not None else []
        self._last_error = last_error

    def OpenProcess(  # noqa: N802 - mirrors the Win32 API name
        self, access: int, inherit: bool, pid: int
    ) -> int:
        self.calls.append(("OpenProcess", access, inherit, pid))
        return self._open_result

    def GetProcessTimes(  # noqa: N802 - mirrors the Win32 API name
        self, handle: int, creation_ptr: Any, *rest: Any
    ) -> bool:
        self.calls.append(("GetProcessTimes", handle))
        if not self._get_times_ok:
            return False
        ctypes.cast(
            creation_ptr, ctypes.POINTER(ctypes.c_ulonglong)
        ).contents.value = self._creation
        return True

    def TerminateProcess(  # noqa: N802 - mirrors the Win32 API name
        self, handle: int, code: int
    ) -> bool:
        self.calls.append(("TerminateProcess", handle, code))
        return self._terminate_ok

    def WaitForSingleObject(  # noqa: N802 - mirrors the Win32 API name
        self, handle: int, timeout_ms: int
    ) -> int:
        self.calls.append(("WaitForSingleObject", handle, timeout_ms))
        if self._wait_results:
            return self._wait_results.pop(0)
        return self._wait_result

    def CloseHandle(  # noqa: N802 - mirrors the Win32 API name
        self, handle: int
    ) -> bool:
        self.calls.append(("CloseHandle", handle))
        return True

    def GetLastError(self) -> int:  # noqa: N802 - mirrors the Win32 API name
        self.calls.append(("GetLastError",))
        return self._last_error

    def terminated(self) -> bool:
        return any(call[0] == "TerminateProcess" for call in self.calls)


class TestWindowsKernel32:
    """I4: one kernel32 declaration site; access-denied never reads dead."""

    def test_helper_declares_pointer_sized_handles(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: dict[str, Any] = {}

        class _FakeFunc:
            def __init__(self) -> None:
                self.argtypes: Any = None
                self.restype: Any = None

        class _FakeDLL:
            def __init__(self) -> None:
                for entry_point in (
                    "OpenProcess",
                    "GetProcessTimes",
                    "TerminateProcess",
                    "CloseHandle",
                    "WaitForSingleObject",
                    "GetLastError",
                ):
                    setattr(self, entry_point, _FakeFunc())

        def _factory(name: str, *, use_last_error: bool) -> _FakeDLL:
            seen["name"] = name
            seen["use_last_error"] = use_last_error
            return _FakeDLL()

        monkeypatch.setattr(ctypes, "WinDLL", _factory, raising=False)
        kernel32 = durability._kernel32()
        assert seen == {"name": "kernel32", "use_last_error": True}
        assert kernel32.OpenProcess.restype is ctypes.c_void_p
        assert kernel32.OpenProcess.argtypes == [ctypes.c_uint, ctypes.c_bool, ctypes.c_uint]
        assert kernel32.GetProcessTimes.restype is ctypes.c_bool
        assert kernel32.TerminateProcess.restype is ctypes.c_bool
        assert kernel32.CloseHandle.restype is ctypes.c_bool
        assert kernel32.WaitForSingleObject.restype == ctypes.c_uint
        assert kernel32.GetLastError.restype == ctypes.c_uint

    def test_pid_exists_access_denied_reads_alive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = _FakeKernel32(open_result=0, last_error=5)
        monkeypatch.setattr(durability.sys, "platform", "win32")
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._pid_exists(424242) is True

    def test_pid_exists_not_found_reads_dead(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = _FakeKernel32(open_result=0, last_error=87)
        monkeypatch.setattr(durability.sys, "platform", "win32")
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._pid_exists(424242) is False

    def test_pid_exists_unrepresentable_never_reaches_windows(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R26-5: out-of-range pids never reach OpenProcess (no wrap-to-dead)."""
        fake = _FakeKernel32(open_result=0, last_error=87)
        monkeypatch.setattr(durability.sys, "platform", "win32")
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._pid_exists(2**32) is True
        assert durability._pid_exists(2**63) is True
        assert fake.calls == []

    def test_pid_exists_open_handle_closes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = _FakeKernel32(open_result=0xABCD, wait_result=258)
        monkeypatch.setattr(durability.sys, "platform", "win32")
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._pid_exists(424242) is True
        assert ("CloseHandle", 0xABCD) in fake.calls

    def test_pid_exists_terminated_handle_reads_dead(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """#88R31-WIN2: a signaled (terminated) handle reads dead, not alive."""
        fake = _FakeKernel32(open_result=0xABCD, wait_result=0)
        monkeypatch.setattr(durability.sys, "platform", "win32")
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._pid_exists(424242) is False
        assert ("CloseHandle", 0xABCD) in fake.calls

    def test_pid_exists_failed_wait_reads_alive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """#88R31-WIN2: a failed liveness wait stays alive-conservative."""
        fake = _FakeKernel32(open_result=0xABCD, wait_result=0xFFFFFFFF)
        monkeypatch.setattr(durability.sys, "platform", "win32")
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._pid_exists(424242) is True
        assert ("CloseHandle", 0xABCD) in fake.calls

    def test_windows_creation_time_round_trips(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = _FakeKernel32(creation=123456789012345)
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._windows_creation_time(424242) == 123456789012345
        assert ("CloseHandle", 0xABCD) in fake.calls

    @pytest.mark.parametrize(
        "wait_result,creation,expected",
        [
            (258, 9876543210, True),
            (0, 9876543210, False),
            (0xFFFFFFFF, 9876543210, False),
            (258, 1111111111, False),
        ],
        ids=["running", "terminated", "failed-wait", "mismatch"],
    )
    def test_windows_running_proven_needs_pinned_timeout(
        self, monkeypatch: pytest.MonkeyPatch, wait_result: int, creation: int, expected: bool
    ) -> None:
        """#88R36-7: only a pinned matching birth plus WAIT_TIMEOUT proves life."""
        fake = _FakeKernel32(creation=creation, wait_result=wait_result)
        monkeypatch.setattr(durability.sys, "platform", "win32")
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._incarnation_running_proven(424242, 9876543210) is expected
        assert ("CloseHandle", 0xABCD) in fake.calls
        access = next(call[1] for call in fake.calls if call[0] == "OpenProcess")
        assert access & 0x00100000, "the proof pins with SYNCHRONIZE access"

    def test_windows_running_proven_open_failure_is_unproved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-7: a failed open proves nothing, never life."""
        fake = _FakeKernel32(open_result=0, last_error=5)
        monkeypatch.setattr(durability.sys, "platform", "win32")
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._incarnation_running_proven(424242, 9876543210) is False

    def test_windows_creation_time_open_failure_is_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = _FakeKernel32(open_result=0, last_error=5)
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._windows_creation_time(424242) is None

    def test_terminate_handle_access_denied_is_unresolved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = _FakeKernel32(open_result=0, last_error=5)
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._terminate_handle(424242, 9876543210, 5.0) is False
        assert fake.terminated() is False

    def test_terminate_handle_not_found_is_fenced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = _FakeKernel32(open_result=0, last_error=87)
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._terminate_handle(424242, 9876543210, 5.0) is True
        assert fake.terminated() is False

    def test_terminate_handle_recycled_incarnation_not_signaled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = _FakeKernel32(creation=111)
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._terminate_handle(424242, 222, 5.0) is True
        assert fake.terminated() is False
        assert ("CloseHandle", 0xABCD) in fake.calls

    def test_terminate_handle_terminate_failure_is_unresolved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Refused terminate on a RUNNING process stays unresolved; the
        # pre-check wait must report it running (0x102), not signaled.
        fake = _FakeKernel32(creation=222, terminate_ok=False, wait_result=0x102)
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._terminate_handle(424242, 222, 5.0) is False

    def test_terminate_handle_wait_timeout_is_unresolved(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = _FakeKernel32(creation=222, wait_result=0x102)
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._terminate_handle(424242, 222, 5.0) is False

    def test_terminate_handle_happy_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = _FakeKernel32(creation=222, wait_results=[0x102, 0])
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._terminate_handle(424242, 222, 5.0) is True
        assert fake.terminated() is True

    def test_terminate_handle_signaled_skips_signal(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """#88R32-sigkill: an already-exited handle proves death without signaling."""
        fake = _FakeKernel32(creation=222)
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._terminate_handle(424242, 222, 5.0) is True
        assert fake.terminated() is False
        assert ("CloseHandle", 0xABCD) in fake.calls

    def test_terminate_handle_failed_signal_with_exit_is_fenced(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R32-sigkill: the wait verifies the goal, not the signal call."""
        fake = _FakeKernel32(creation=222, terminate_ok=False, wait_results=[0x102, 0])
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._terminate_handle(424242, 222, 5.0) is True
        assert fake.terminated() is True
        assert ("CloseHandle", 0xABCD) in fake.calls

    def test_get_process_times_receives_no_null_out_pointers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """GetProcessTimes writes all four out-params: NULL would AV (CI windows)."""

        class _StrictKernel32(_FakeKernel32):
            def GetProcessTimes(  # noqa: N802 - mirrors the Win32 API name
                self, handle: int, creation_ptr: Any, *rest: Any
            ) -> bool:
                if any(ptr is None for ptr in rest):
                    raise OSError("exception: access violation writing 0x0000000000000000")
                return super().GetProcessTimes(handle, creation_ptr, *rest)

        fake = _StrictKernel32()
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._windows_creation_time(424242) == 9876543210

    def test_terminate_reverify_receives_no_null_out_pointers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The fence re-verify honors the same no-NULL rule (CI windows)."""

        class _StrictKernel32(_FakeKernel32):
            def GetProcessTimes(  # noqa: N802 - mirrors the Win32 API name
                self, handle: int, creation_ptr: Any, *rest: Any
            ) -> bool:
                if any(ptr is None for ptr in rest):
                    raise OSError("exception: access violation writing 0x0000000000000000")
                return super().GetProcessTimes(handle, creation_ptr, *rest)

        # Running-then-exited: the fence must signal (exercising the
        # out-pointers) rather than short-circuit on a signaled handle.
        fake = _StrictKernel32(creation=222, wait_results=[0x102, 0])
        patch_durability(monkeypatch, "_kernel32", lambda: fake)
        assert durability._terminate_handle(424242, 222, 5.0) is True
        assert fake.terminated() is True


def _rv_total(flat: list[list[Any]], rv: int | None) -> int:
    """Sum wire-row counts for one RV (None = entries that never returned)."""
    return sum(int(row[3]) for row in flat if row[2] == rv)


# --------------------------------------------------------------------------
# C5: K-boundary rollback (record_* raises before the provider runs)
# --------------------------------------------------------------------------


class TestKBoundaryRollback:
    def test_k_boundary_write_failure_leaves_provider_and_counters_unchanged(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # K=1: every admission is a K boundary. Break the writer before the
        # first call: the entry raises before the provider runs and rolls
        # back the just-admitted counts (strong exception guarantee). The
        # direct-call arm moved to TestRetainNotRollback: post-hoc counts
        # retain, they never roll back. K-window mechanics live on
        # SnapshotSink roles (preflight) only; workers journal.
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        provider_calls = 0

        def provider() -> int:
            nonlocal provider_calls
            provider_calls += 1
            return 0

        original = call_counters.write_sidecar_atomic
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_call("C_Login")
            provider()  # Unreachable: the record raises first.
        assert provider_calls == 0, "the call never reached the provider"
        current = call_counters.serialize_current()
        assert current["total_calls"] == 0, "entry rolled back"
        flat = call_counters.flatten_current()
        assert _rv_total(flat, 0) == 0, "no exits admitted"
        assert _rv_total(flat, None) == 0
        info = call_counters.registration_info()
        assert info is not None
        sidecar = Path(info["sidecar_path"])
        assert not sidecar.exists(), "the failed K flush leaves no durable trace"
        assert call_counters.persistence_pending() is True, (
            "failed registration pends until a snapshot lands"
        )
        assert call_counters.flush_counters() is False, "nothing admitted, nothing to flush"
        # Still broken: the next entry blocks up front in recovery (the
        # pending registration retries its snapshot and fails again).
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_call("C_Login")
        # Repairing the writer lets the call land, flushed immediately.
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", original)
        call_counters.record_call("C_Login")
        provider()
        call_counters.record_return("C_Login", 0)
        assert provider_calls == 1
        assert call_counters.serialize_current()["total_calls"] == 1
        assert json.loads(sidecar.read_text(encoding="utf-8"))["in_progress"]["total_calls"] == 1, (
            "retry flushes immediately under K=1"
        )

    def test_record_return_retry_failure_retains_exit_and_marks_pending(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # rc3 Area A flips this contract: a return whose flush fails KEEPS
        # its exit (the provider already returned — rolling back would hide
        # real traffic) and marks the undurable evidence pending. There is
        # no re-record: the exit was never unadmitted. K-window mechanics
        # live on SnapshotSink roles (preflight) only; workers journal.
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.ensure_registered()
        original = call_counters.write_sidecar_atomic
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        # Post-hoc child evidence still admits without rollback by design.
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.ingest_child_evidence([["m", "C_Login", 0, 10]])
        assert call_counters.serialize_current()["total_calls"] == 10
        assert call_counters.persistence_pending() is True
        # A return now retries the failed flush; its own exit is retained.
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_return("C_Done", 0)
        flat = call_counters.flatten_current()
        assert _rv_total(flat, 0) == 11, "the retried exit stays admitted"
        assert sum(int(row[3]) for row in flat if row[1] == "C_Done") == 1
        # Repair: the next entry covers everything (marker clears) and the
        # retained exit lands exactly once — never re-recorded.
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", original)
        call_counters.record_call("C_Next")
        assert call_counters.persistence_pending() is False
        flat = call_counters.flatten_current()
        assert _rv_total(flat, 0) == 11
        assert sum(int(row[3]) for row in flat if row[1] == "C_Done") == 1

    def test_record_entry_retry_failure_marks_pending_over_open_window(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # K>1: two units admitted without flushing (window open),
        # then the writer breaks and the next entry hits the K
        # boundary. The entry rolls back (provider never ran) AND
        # the failure marks persistence pending over the retained
        # earlier window: the sidecar lacks real admitted traffic,
        # so the status must say so, and the following entries
        # block up front in recovery instead of churning
        # admit-fail-rollback per boundary. K-window mechanics live on
        # SnapshotSink roles (preflight) only; workers journal.
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        monkeypatch.setenv(durability.COUNTERS_FLUSH_K_ENV, "3")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login")
        call_counters.record_return("C_Login", 0)
        assert call_counters.persistence_pending() is False
        provider_calls = 0

        def provider() -> int:
            nonlocal provider_calls
            provider_calls += 1
            return 0

        original = call_counters.write_sidecar_atomic
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_call("C_Done")
            provider()  # Unreachable: the record raises first.
        assert provider_calls == 0, "the boundary call never reached the provider"
        assert call_counters.persistence_pending() is True, "retained window marked"
        assert call_counters.serialize_current()["total_calls"] == 1, "entry rolled back"
        with pytest.raises(durability.CounterPersistenceError, match="provider entry blocked"):
            call_counters.record_call("C_Blocked")
            provider()  # Unreachable: recovery blocks up front.
        assert provider_calls == 0, "still blocked, nothing admitted"
        assert call_counters.serialize_current()["total_calls"] == 1
        # Repair: recovery covers the retained window, the marker
        # clears, and the window lands exactly once.
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", original)
        call_counters.record_call("C_Healed")
        provider()
        assert provider_calls == 1
        assert call_counters.persistence_pending() is False
        assert call_counters.serialize_current()["total_calls"] == 2


# --------------------------------------------------------------------------
# I2: stale losses reconcile against validated authority
# --------------------------------------------------------------------------


class TestLostReconciliation:
    def test_authoritative_session_heals_stale_loss(self, tmp_path: Path) -> None:
        session = _session_record(
            100, _counts_block(10), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        assert schema.is_session_record(session) is True
        orders = (
            [session, _partial_record(), _lost_record()],
            [_lost_record(), _partial_record(), session],
            [_partial_record(), _lost_record(), session],
        )
        for records in orders:
            jsonl = _write_jsonl(
                tmp_path / "report.jsonl",
                [
                    {"$report_type": "SessionStart"},
                    _marker("a.py", 0),
                    *records,
                    {"$report_type": "SessionFinish", "exitstatus": 0},
                ],
            )
            payload = extract_call_counters_from_jsonl(jsonl)
            assert payload is not None
            assert payload["total_calls"] == 10
            assert payload["complete"] is True
            assert "lost_processes" not in payload, "the stale loss is healed"
            assert payload["by_process"] == [
                {
                    "pid": 100,
                    "isolation": "file",
                    "total_calls": 10,
                    "complete": True,
                    "worker_uuid": _UUID_A,
                }
            ]

    def test_healed_producer_plus_unrelated_loss_stays_incomplete(self, tmp_path: Path) -> None:
        session = _session_record(
            100, _counts_block(10), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        assert schema.is_session_record(session) is True
        unrelated = _lost_record(worker_uuid=_UUID_B, pid=200, unit="b.py")
        for records in (
            [session, _partial_record(), _lost_record(), unrelated],
            [unrelated, _lost_record(), _partial_record(), session],
        ):
            jsonl = _write_jsonl(
                tmp_path / "report.jsonl",
                [
                    {"$report_type": "SessionStart"},
                    _marker("a.py", 0),
                    *records,
                    {"$report_type": "SessionFinish", "exitstatus": 0},
                ],
            )
            payload = extract_call_counters_from_jsonl(jsonl)
            assert payload is not None
            assert payload["total_calls"] == 10
            assert payload["complete"] is False
            assert [entry["worker_uuid"] for entry in payload["lost_processes"]] == [_UUID_B], (
                "only the independent loss survives"
            )

    def test_pid_only_loss_never_healed_by_session(self, tmp_path: Path) -> None:
        session = _session_record(
            100, _counts_block(10), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        assert schema.is_session_record(session) is True
        pid_only = _lost_record()
        del pid_only["worker_uuid"]
        assert schema.is_lost_record(pid_only) is True
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                pid_only,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["total_calls"] == 10
        assert payload["complete"] is False
        assert payload["lost_processes"] == [
            {
                "pid": 100,
                "end_state": "crashed",
                "scope_index": 1,
                "run_id": _RUN,
                "unit": "a.py",
                "attempt": 0,
            }
        ]

    def test_loss_in_other_round_not_healed(self, tmp_path: Path) -> None:
        session = _session_record(
            100, _counts_block(10), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        assert schema.is_session_record(session) is True
        other_round = _lost_record(run_id="R2")
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                other_round,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["total_calls"] == 10
        assert payload["complete"] is False
        assert payload["by_round"][_RUN]["complete"] is True
        assert payload["by_round"]["R2"]["complete"] is False
        assert [entry["worker_uuid"] for entry in payload["lost_processes"]] == [_UUID_A]


# --------------------------------------------------------------------------
# Area A (rc3): K=1 cadence — every record persists immediately
# --------------------------------------------------------------------------


def _sidecar_by_fn(on_disk: dict[str, Any], module: str, fn: str) -> dict[str, Any]:
    """Find one function's block in an on-disk sidecar payload (any bucket)."""
    modules = on_disk["in_progress"]["by_module"]
    assert module in modules
    for bucket_block in modules[module]["buckets"].values():
        by_fn = bucket_block.get("by_fn", {})
        if fn in by_fn:
            return by_fn[fn]
    raise AssertionError(f"{fn} missing from on-disk module {module!r}")


class TestK1Cadence:
    """Exact-cadence behavior (the conftest pin holds K=1 here)."""

    def test_every_entry_flushes_immediately(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        on_disk = _read_sidecar()
        assert on_disk["in_progress"]["total_calls"] == 1
        assert call_counters.flush_counters() is False

    def test_every_return_flushes_immediately(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        call_counters.record_return("C_Login", 0, module="m")
        # The RV is durable before any next call runs: a kill here keeps
        # the return. Read the sidecar, never the globals.
        on_disk = _read_sidecar()
        assert on_disk["in_progress"]["total_calls"] == 1
        assert _sidecar_by_fn(on_disk, "m", "C_Login")["by_rv"]["0"]["count"] == 1
        assert call_counters.flush_counters() is False

    def test_direct_call_flushes_immediately(self, engaged: Path) -> None:
        call_counters.record_direct_call("C_Login", 0, module="m")
        on_disk = _read_sidecar()
        assert on_disk["in_progress"]["total_calls"] == 1
        assert _sidecar_by_fn(on_disk, "m", "C_Login")["by_rv"]["0"]["count"] == 1

    def test_note_lost_probe_flushes_scalar_immediately(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        call_counters.note_lost_probe()
        assert _read_sidecar().get("probes_lost") == 1
        assert call_counters.flush_counters() is False

    def test_add_lost_probes_flushes_scalar_immediately(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        call_counters.add_lost_probes(3)
        assert _read_sidecar().get("probes_lost") == 3
        assert call_counters.flush_counters() is False

    def test_receipt_only_ingest_persists_receipts_immediately(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        receipt = {"worker_uuid": _UUID_B, "probe_seq": 0}
        call_counters.ingest_child_evidence([], 0, [receipt])
        assert receipt in _read_sidecar()["receipts"]
        assert call_counters.flush_counters() is False

    def test_loss_only_ingest_flushes_immediately(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        call_counters.ingest_child_evidence([], 2, [])
        assert _read_sidecar().get("probes_lost") == 2
        assert call_counters.flush_counters() is False

    def test_zero_call_mutation_flush_failure_is_loud(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.note_lost_probe()
        # Retained, marked, and loud: the loss is not silently dropped.
        assert call_counters.probes_lost() == 1
        assert call_counters.persistence_pending() is True

    def test_repeated_publish_flush_failure_then_success_converges(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The journal leg covers retained evidence even when the sidecar
        # leg fails: a failed publish-flush raises (fail-visible) but sets
        # no pending marker, and a later success converges the mark.
        monkeypatch.setattr(call_counters, "_WINDOWS_PER_SNAPSHOT", 1)
        original = call_counters.write_sidecar_atomic
        for nodeid in ("a.py::t1", "a.py::t2"):
            before = call_counters.take_snapshot()
            _record_calls(1)
            window = call_counters.diff_snapshots(before, call_counters.take_snapshot())
            monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
            with pytest.raises(durability.CounterPersistenceError):
                call_counters.publish_test_window(nodeid, window)
            monkeypatch.setattr(call_counters, "write_sidecar_atomic", original)
            assert call_counters.persistence_pending() is False
        before = call_counters.take_snapshot()
        _record_calls(1)
        window = call_counters.diff_snapshots(before, call_counters.take_snapshot())
        call_counters.publish_test_window("a.py::t3", window)
        info = call_counters.registration_info()
        assert info is not None
        journal_lines = Path(info["journal_path"]).read_text(encoding="utf-8").splitlines()
        assert len(journal_lines) == 3
        assert _read_sidecar()["journal_seq"] == 3
        assert call_counters.persistence_pending() is False


# --------------------------------------------------------------------------
# Area A (rc3): retain-not-rollback + pending-failure protocol
# --------------------------------------------------------------------------


class TestRetainNotRollback:
    def test_failed_return_flush_retains_exit_and_sets_pending(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        call_counters.record_return("C_Login", 0, module="m")
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_return("C_Done", 0, module="m")
        # The provider already returned: the exit stays admitted (never
        # rolled back), and the undurable evidence is marked pending.
        flat = call_counters.flatten_current()
        assert _rv_total(flat, 0) == 2
        assert sum(int(row[3]) for row in flat if row[1] == "C_Done") == 1
        assert call_counters.persistence_pending() is True

    def test_pending_marker_blocks_next_entry_until_recovered(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        original = call_counters.write_sidecar_atomic
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_return("C_Login", 0, module="m")
        assert call_counters.persistence_pending() is True
        # The next entry retries persistence first and blocks while the
        # writer is still broken: the provider never runs, nothing admits.
        provider_calls = 0
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_call("C_Blocked", module="m")
            provider_calls += 1  # Unreachable: the record raises first.
        assert provider_calls == 0
        assert call_counters.serialize_current()["total_calls"] == 1
        assert call_counters.persistence_pending() is True
        # Repair: the next entry recovers (retry covers, marker clears)
        # and the blocked call lands exactly once.
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", original)
        call_counters.record_call("C_Blocked", module="m")
        assert call_counters.persistence_pending() is False
        assert call_counters.serialize_current()["total_calls"] == 2
        assert _read_sidecar()["in_progress"]["total_calls"] == 2

    def test_failed_direct_flush_retains_both_halves(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Direct calls count post-hoc: the provider RAN before the record,
        # so a failed flush retains (never rolls back) and marks pending.
        provider_calls = 0
        call_counters.ensure_registered()
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            provider_calls += 1
            call_counters.record_direct_call("C_Login", 0, module="m")
        assert provider_calls == 1
        current = call_counters.serialize_current()
        assert current["total_calls"] == 1
        flat = call_counters.flatten_current()
        assert _rv_total(flat, 0) == 1
        assert call_counters.persistence_pending() is True

    def test_entry_failure_still_rolls_back_and_blocks(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # K=1: every admission is a K boundary. A failed entry flush rolls
        # back (the provider never ran) and sets no marker: nothing is
        # retained, so nothing is pending.
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.ensure_registered()
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        provider_calls = 0
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_call("C_Login", module="m")
            provider_calls += 1  # Unreachable: the record raises first.
        assert provider_calls == 0
        assert call_counters.serialize_current()["total_calls"] == 0
        assert call_counters.persistence_pending() is False

    def test_publish_clears_preexisting_marker_via_journal_leg(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        original = call_counters.write_sidecar_atomic
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_return("C_Login", 0, module="m")
        assert call_counters.persistence_pending() is True
        # A publish whose append lands covers the retained evidence: the
        # marker clears even though this publish's own sidecar leg fails.
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", original)
        before = call_counters.take_snapshot()
        window = call_counters.diff_snapshots(before, call_counters.take_snapshot())
        call_counters.publish_test_window("a.py::t1", window)
        assert call_counters.persistence_pending() is False

    def test_publish_clears_marker_despite_failing_boundary_flush(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        # The journal leg covers retained evidence: the append clears the
        # marker even though this publish's own sidecar flush then fails
        # (fail-visible, no new marker); a later healthy publish converges.
        call_counters.record_call("C_Login", module="m")
        original = call_counters.write_sidecar_atomic
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_return("C_Login", 0, module="m")
        assert call_counters.persistence_pending() is True
        before = call_counters.take_snapshot()
        window = call_counters.diff_snapshots(before, call_counters.take_snapshot())
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.publish_test_window("a.py::t1", window)
        assert call_counters.persistence_pending() is False
        info = call_counters.registration_info()
        assert info is not None
        assert len(Path(info["journal_path"]).read_text(encoding="utf-8").splitlines()) == 1
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", original)
        before = call_counters.take_snapshot()
        _record_calls(1)
        window = call_counters.diff_snapshots(before, call_counters.take_snapshot())
        call_counters.publish_test_window("a.py::t2", window)
        assert _read_sidecar()["journal_seq"] == 2
        assert call_counters.persistence_pending() is False

    def test_repaired_evidence_recovers_exactly(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        original = call_counters.write_sidecar_atomic
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_return("C_Login", 0, module="m")
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", original)
        call_counters.record_call("C_Next", module="m")
        call_counters.record_return("C_Next", 0, module="m")
        # No re-record, no double count, no loss: on-disk equals memory.
        on_disk = _read_sidecar()
        assert on_disk["in_progress"]["total_calls"] == 2
        assert _sidecar_by_fn(on_disk, "m", "C_Login")["by_rv"]["0"]["count"] == 1
        assert _sidecar_by_fn(on_disk, "m", "C_Next")["by_rv"]["0"]["count"] == 1
        assert call_counters.serialize_current()["total_calls"] == 2


# --------------------------------------------------------------------------
# Area A (rc3): surviving marker forces counter-specific incomplete
# --------------------------------------------------------------------------


class TestPendingMarkerEmission:
    def test_surviving_marker_forces_session_incomplete(self, tmp_path: Path) -> None:
        session = _session_record(
            100,
            _counts_block(10),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "persistence_pending": {"checkpoint": "return", "unit": "a.py", "attempt": 0},
            },
        )
        assert schema.is_session_record(session) is True
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        # The counts are present and exact — but durability degraded, so
        # the counters read incomplete with the persistence reason shown.
        assert payload["total_calls"] == 10
        assert payload["complete"] is False
        assert payload["by_round"][_RUN]["complete"] is False
        rows = payload["by_process"]
        assert rows and all(row["complete"] is False for row in rows)
        assert all(row.get("persistence_pending") is True for row in rows)

    def test_failed_unit_without_marker_keeps_complete_counters(self, tmp_path: Path) -> None:
        # R3-2 regression pin: counter completeness derives from the
        # persistence marker, never from generic unit status. An ordinary
        # provider failure with clean persistence keeps complete counters.
        session = _session_record(
            100, _counts_block(10), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        assert schema.is_session_record(session) is True
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 1},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["total_calls"] == 10
        assert payload["complete"] is True

    def test_malformed_marker_reads_as_pending_not_clean(self, tmp_path: Path) -> None:
        session = _session_record(
            100,
            _counts_block(10),
            extra={"worker_uuid": _UUID_A, "run_id": _RUN, "persistence_pending": "bogus"},
        )
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        # Fail closed: an unreadable marker cannot prove clean persistence.
        assert payload["total_calls"] == 10
        assert payload["complete"] is False

    def test_live_marker_reaches_session_record(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        # End to end through the real emission path: a failed return at
        # the tail (no next entry to block) rides to the session record.
        from pkcs11_check._plugin_counters import build_session_record

        call_counters.record_call("C_Login", module="m")
        monkeypatch.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.record_return("C_Login", 0, module="m")
        assert call_counters.persistence_pending() is True
        session = build_session_record()
        assert session["persistence_pending"]["checkpoint"] == "return"
        assert session["total_calls"] == 1


# --------------------------------------------------------------------------
# Area A (rc3): validated-count mark rule
# --------------------------------------------------------------------------


def _block_fn_count(block: dict[str, Any], module: str, fn: str) -> int:
    """Sum one function's calls across all buckets of a module-first block."""
    total = 0
    for bucket_block in block["by_module"][module]["buckets"].values():
        entry = bucket_block.get("by_fn", {}).get(fn)
        if entry is not None:
            total += entry["calls"]
    return total


def _collect_dead(engaged: Path, tmp_path: Path, name: str = "child.jsonl") -> list[dict[str, Any]]:
    child = _write_jsonl(
        tmp_path / name,
        [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
    )
    return durability.collect_unit(
        engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
    )


class TestMarkRule:
    def test_older_mark_folds_all_valid_and_excludes_stale(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Multi-publish crash: two publishes' sidecar flushes failed, so the
        # journal ran ahead (3 valid windows, mark still 1). The stale
        # snapshot is subsumed by journal[1] (failed appends never reset),
        # so the gap folds every valid window and excludes the snapshot:
        # 3+4+5, with fn_A exactly once (no double count, no under-count).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(3, fn="C_A"),
            journal=[
                {"nodeid": "a.py::t1", "block": _counts_block(3, fn="C_A"), "receipts": []},
                {"nodeid": "a.py::t2", "block": _counts_block(4, fn="C_B"), "receipts": []},
                {"nodeid": "a.py::t3", "block": _counts_block(5, fn="C_C"), "receipts": []},
            ],
            journal_seq=1,
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 12
        assert _block_fn_count(records[0], "m", "C_A") == 3
        assert _block_fn_count(records[0], "m", "C_B") == 4
        assert _block_fn_count(records[0], "m", "C_C") == 5
        assert records[1]["end_state"] == "crashed"

    def test_newer_mark_is_conflict_without_partial(self, engaged: Path, tmp_path: Path) -> None:
        # Pin-as-is: a vanished append (mark ahead of the journal) stays a
        # corruption conflict with a lost record only.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2),
            journal=[{"nodeid": "a.py::t1", "block": _counts_block(3), "receipts": []}],
            journal_seq=5,
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == ["CallCountersLost"]
        assert records[0]["end_state"] == "conflict"

    def test_mark_without_journal_is_conflict_without_partial(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # A nonzero mark with no journal file means every append vanished
        # (deleted/truncated journal): corruption, lost record only.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2),
            journal_seq=3,
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == ["CallCountersLost"]
        assert records[0]["end_state"] == "conflict"

    def test_newer_mark_with_scalar_emits_loss_partial_plus_conflict(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # The newer-mark arm drops counts, but the sidecar scalar (no window-
        # overlap ambiguity: it never lived in any journal window) still
        # flows as a zero-call loss partial beside the conflict.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2),
            journal=[{"nodeid": "a.py::t1", "block": _counts_block(3), "receipts": []}],
            journal_seq=5,
            probes_lost=3,
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 0
        assert records[0]["probes_lost"] == 3
        assert records[1]["end_state"] == "conflict"

    def test_self_heal_failed_append_recovers_all_plus_conflict(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Pin-as-is: [A, torn-failed-B, C] with seq=2. B's append raised
        # loudly at runtime (no reset), C's superset window recovered B's
        # calls, and the tear still flags conflict. Everything folds.
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Tail"),
            journal=[
                {"nodeid": "a.py::t1", "block": _counts_block(3), "receipts": []},
                {"nodeid": "a.py::t3", "block": _counts_block(4), "receipts": []},
            ],
        )
        lines = planted["journal"].read_text(encoding="utf-8").splitlines()
        planted["journal"].write_text(
            lines[0] + "\n{" + '"nodeid": "a.py::t2", "block": ' + "\n" + lines[1] + "\n",
            encoding="utf-8",
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 9
        assert records[1]["end_state"] == "conflict"


# --------------------------------------------------------------------------
# Area A (rc3): loss-scalar pipeline (sidecar → partial → extract)
# --------------------------------------------------------------------------


class TestLossScalarPipeline:
    def test_dead_producer_scalar_folds_into_partial(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            probes_lost=3,
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 5
        assert records[0]["probes_lost"] == 3

    def test_partial_scalar_folds_into_extract_totals(self, tmp_path: Path) -> None:
        partial = _partial_record(worker_uuid=_UUID_A, run_id=_RUN, attempt=0, probes_lost=3)
        partial.update(_counts_block(5))
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                partial,
                _lost_record(),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["probes_lost"] == 3
        assert payload["complete"] is False

    def test_committed_producer_scalar_not_double_folded(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # Pin-as-is guard: when the session is authoritative, a stale
        # sidecar scalar must never inflate the loss total.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            probes_lost=7,
        )
        session = _session_record(
            pid,
            _counts_block(5),
            extra={"worker_uuid": _UUID_A, "run_id": _RUN, "probes_lost": 1},
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0), session],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
        )
        report = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                *records,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(report)
        assert payload is not None
        assert payload["total_calls"] == 5
        assert payload["probes_lost"] == 1

    def test_mistyped_scalar_is_conflict_not_counts(self, engaged: Path, tmp_path: Path) -> None:
        # Fail closed: an unreadable loss scalar conflicts loudly instead
        # of inventing (or silently dropping) a loss count.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            probes_lost="bogus",
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 5
        assert records[0].get("probes_lost", 0) == 0
        assert records[1]["end_state"] == "conflict"

    def test_zero_call_scalar_still_emits_loss_partial(self, engaged: Path, tmp_path: Path) -> None:
        # A producer with no calls but real losses still emits its scalar:
        # dropping it would silently under-count losses.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(0),
            probes_lost=2,
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 0
        assert records[0]["probes_lost"] == 2


# --------------------------------------------------------------------------
# Area A (rc3): bounded transient retry inside persistence writes
# --------------------------------------------------------------------------


class TestTransientWriteRetry:
    def test_sidecar_transient_failure_absorbed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls = 0
        real_replace = os.replace

        def _flaky(src: Any, dst: Any) -> None:
            nonlocal calls
            calls += 1
            if calls < 3:
                raise OSError(errno.EAGAIN, "try again")
            real_replace(src, dst)

        monkeypatch.setattr(os, "replace", _flaky)
        durability.write_sidecar_atomic(tmp_path / "s.json", {"a": 1})
        assert json.loads((tmp_path / "s.json").read_text(encoding="utf-8")) == {"a": 1}
        assert calls == 3

    def test_sidecar_permanent_failure_raises_fast(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls = 0

        def _denied(src: Any, dst: Any) -> None:
            nonlocal calls
            calls += 1
            raise OSError(errno.ENOSPC, "no space left")

        monkeypatch.setattr(os, "replace", _denied)
        with pytest.raises(durability.CounterPersistenceError):
            durability.write_sidecar_atomic(tmp_path / "s.json", {"a": 1})
        assert calls == 1, "permanent errors never retry"

    def test_sidecar_persistent_transient_raises_bounded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls = 0

        def _always_busy(src: Any, dst: Any) -> None:
            nonlocal calls
            calls += 1
            raise OSError(errno.EAGAIN, "busy")

        monkeypatch.setattr(os, "replace", _always_busy)
        with pytest.raises(durability.CounterPersistenceError):
            durability.write_sidecar_atomic(tmp_path / "s.json", {"a": 1})
        assert calls == 3, "transient errors retry boundedly, then raise"

    def test_journal_transient_open_failure_absorbed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A transient open failure (the win32-AV shape) retries the whole
        # open: nothing landed, so nothing can duplicate.
        real_open = os.open
        calls = 0

        def _flaky_open(path: Any, flags: int, mode: int = 0o666) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.EAGAIN, "try again")
            return real_open(path, flags, mode)

        monkeypatch.setattr(os, "open", _flaky_open)
        journal = tmp_path / "w.windows.jsonl"
        durability.append_journal(journal, {"nodeid": "a.py::t1", "block": _counts_block(2)})
        assert calls == 2
        assert journal.read_text(encoding="utf-8").count("a.py::t1") == 1

    def test_record_absorbs_transient_os_replace_failure(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        calls = 0
        real_replace = os.replace

        def _flaky(src: Any, dst: Any) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.EAGAIN, "try again")
            real_replace(src, dst)

        monkeypatch.setattr(os, "replace", _flaky)
        call_counters.record_call("C_Login")
        assert call_counters.persistence_pending() is False
        assert _read_sidecar()["in_progress"]["total_calls"] == 1

    def test_transient_predicate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        is_transient = durability._is_transient_write_error
        # Both halves force the platform: on real Windows sys.platform is
        # already "win32", which would flip the POSIX EACCES assert below.
        monkeypatch.setattr(sys, "platform", "linux")
        assert is_transient(OSError(errno.EAGAIN, "try again")) is True
        assert is_transient(OSError(errno.EWOULDBLOCK, "would block")) is True
        assert is_transient(OSError(errno.ENOSPC, "no space")) is False
        assert is_transient(OSError(errno.EACCES, "denied")) is False
        monkeypatch.setattr(sys, "platform", "win32")
        assert is_transient(OSError(errno.EACCES, "denied")) is True
        assert is_transient(OSError(errno.EPERM, "denied")) is True
        assert is_transient(OSError(errno.ENOSPC, "no space")) is False

    # -- M7: rename-over-existing fallback for filesystems refusing it (vboxsf) --

    def test_sidecar_eperm_uses_unlink_replace_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "s.json"
        target.write_text(json.dumps({"old": True}), encoding="utf-8")
        real_replace = os.replace
        calls = 0

        def _vboxsf(src: Any, dst: Any) -> None:
            nonlocal calls
            calls += 1
            if os.path.exists(dst):
                raise OSError(errno.EPERM, "Operation not permitted")
            real_replace(src, dst)

        monkeypatch.setattr(os, "replace", _vboxsf)
        patch_durability(monkeypatch, "_replace_fallback_warned", False)
        with pytest.warns(UserWarning, match="fallback"):
            durability.write_sidecar_atomic(target, {"a": 1})
        assert json.loads(target.read_text(encoding="utf-8")) == {"a": 1}
        assert calls >= 2
        assert list(tmp_path.glob("*.tmp-*")) == []

    def test_sidecar_plain_write_leg_when_replace_impossible(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "s.json"
        target.write_text(json.dumps({"old": True}), encoding="utf-8")

        def _always_eperm(src: Any, dst: Any) -> None:
            raise OSError(errno.EPERM, "Operation not permitted")

        monkeypatch.setattr(os, "replace", _always_eperm)
        patch_durability(monkeypatch, "_replace_fallback_warned", False)
        with pytest.warns(UserWarning, match="fallback"):
            durability.write_sidecar_atomic(target, {"a": 1})
        assert json.loads(target.read_text(encoding="utf-8")) == {"a": 1}
        assert list(tmp_path.glob("*.tmp-*")) == []

    def test_replace_fallback_returns_false_when_all_fail(self, tmp_path: Path) -> None:
        missing = tmp_path / "nope" / "s.json"
        assert durability._replace_with_fallback(tmp_path / "t.tmp-1", missing, "{}") is False

    def test_sidecar_fallback_failure_stays_loud(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _always_eperm(src: Any, dst: Any) -> None:
            raise OSError(errno.EPERM, "Operation not permitted")

        monkeypatch.setattr(os, "replace", _always_eperm)
        patch_durability(monkeypatch, "_replace_with_fallback", lambda *a: False)
        with pytest.raises(durability.CounterPersistenceError):
            durability.write_sidecar_atomic(tmp_path / "s.json", {"a": 1})

    def test_sidecar_unreadable_destination_refuses_without_bare_escape(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """F2b: read+stat EACCES refuses via CounterPersistenceError (no tmp left)."""
        target = tmp_path / "s.json"
        target.write_text(json.dumps({"old": True}), encoding="utf-8")

        def _always_eperm(src: Any, dst: Any) -> None:
            raise OSError(errno.EPERM, "Operation not permitted")

        monkeypatch.setattr(os, "replace", _always_eperm)

        def _raise_eacces(self: Path, *args: Any, **kwargs: Any) -> Any:
            raise PermissionError(errno.EACCES, "Permission denied")

        monkeypatch.setattr(Path, "read_bytes", _raise_eacces)
        monkeypatch.setattr(Path, "exists", _raise_eacces)

        with pytest.raises(durability.CounterPersistenceError):
            durability.write_sidecar_atomic(target, {"a": 1})
        assert list(tmp_path.glob("*.tmp-*")) == []
        assert json.loads(target.read_text(encoding="utf-8")) == {"old": True}

    def test_sidecar_total_failure_restores_committed_snapshot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "s.json"
        target.write_text(json.dumps({"old": True}), encoding="utf-8")

        def _always_eperm(src: Any, dst: Any) -> None:
            raise OSError(errno.EPERM, "Operation not permitted")

        real_open = open

        def _no_target_write(path: Any, *args: Any, **kwargs: Any) -> Any:
            mode = args[0] if args else kwargs.get("mode", "")
            if str(path) == str(target) and "w" in str(mode):
                raise OSError(errno.ENOSPC, "no space left")
            return real_open(path, *args, **kwargs)

        real_unlink = Path.unlink
        unlinked: list[str] = []

        def _spy_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            unlinked.append(str(self))
            real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(os, "replace", _always_eperm)
        monkeypatch.setattr("builtins.open", _no_target_write)
        monkeypatch.setattr(Path, "unlink", _spy_unlink)
        with pytest.raises(durability.CounterPersistenceError):
            durability.write_sidecar_atomic(target, {"a": 1})
        assert str(target) in unlinked, "fallback deleted the committed file"
        assert json.loads(target.read_text(encoding="utf-8")) == {"old": True}
        assert list(tmp_path.glob("*.tmp-*")) == []

    def test_sidecar_unreadable_old_refuses_destructive_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "s.json"
        target.write_text(json.dumps({"old": True}), encoding="utf-8")
        real_read_bytes = Path.read_bytes
        unlinked: list[str] = []

        def _unreadable(self: Path) -> bytes:
            if str(self) == str(target):
                raise OSError(errno.EACCES, "denied")
            return real_read_bytes(self)

        def _always_eperm(src: Any, dst: Any) -> None:
            raise OSError(errno.EPERM, "Operation not permitted")

        real_unlink = Path.unlink

        def _spy_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            unlinked.append(str(self))
            real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", _unreadable)
        monkeypatch.setattr(Path, "unlink", _spy_unlink)
        monkeypatch.setattr(os, "replace", _always_eperm)
        with pytest.raises(durability.CounterPersistenceError):
            durability.write_sidecar_atomic(target, {"a": 1})
        assert str(target) not in unlinked, "unstashable snapshot must not be deleted"
        assert json.loads(target.read_text(encoding="utf-8")) == {"old": True}

    def test_replace_fallback_warns_once_per_process(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        patch_durability(monkeypatch, "_replace_fallback_warned", False)

        def _always_eperm(src: Any, dst: Any) -> None:
            raise OSError(errno.EPERM, "Operation not permitted")

        monkeypatch.setattr(os, "replace", _always_eperm)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            durability.write_sidecar_atomic(tmp_path / "a.json", {"a": 1})
            durability.write_sidecar_atomic(tmp_path / "b.json", {"b": 2})
        assert len([w for w in caught if "fallback" in str(w.message)]) == 1

    def test_probe_sidecar_eperm_falls_back(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "probe-aaaaaaaa-0-bead1234.json"
        target.write_text(json.dumps({"old": True}), encoding="utf-8")

        def _always_eperm(src: Any, dst: Any) -> None:
            raise OSError(errno.EPERM, "Operation not permitted")

        monkeypatch.setattr(os, "replace", _always_eperm)
        patch_durability(monkeypatch, "_replace_fallback_warned", False)
        with pytest.warns(UserWarning, match="fallback"):
            durability.write_probe_sidecar(
                target,
                worker_uuid=_UUID_A,
                probe_seq=0,
                counters=[{"total_calls": 5}],
                finalized=True,
            )
        assert json.loads(target.read_text(encoding="utf-8"))["counters"] == [{"total_calls": 5}]
        assert list(tmp_path.glob("*.tmp-*")) == []

    def test_mark_consumed_eperm_renames_via_unlink(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sidecar = tmp_path / "probe-aaaaaaaa-0-bead1234.json"
        sidecar.write_text(json.dumps({"v": 1}), encoding="utf-8")
        stale = tmp_path / "probe-consumed-aaaaaaaa-0-bead1234.json"
        stale.write_text(json.dumps({"stale": True}), encoding="utf-8")
        real_replace = os.replace

        def _vboxsf(src: Any, dst: Any) -> None:
            if os.path.exists(dst):
                raise OSError(errno.EPERM, "Operation not permitted")
            real_replace(src, dst)

        monkeypatch.setattr(os, "replace", _vboxsf)
        patch_durability(monkeypatch, "_replace_fallback_warned", False)
        with pytest.warns(UserWarning, match="fallback"):
            marked = durability.mark_probe_consumed(sidecar)
        assert marked == stale
        assert json.loads(stale.read_text(encoding="utf-8")) == {"v": 1}
        assert not sidecar.exists()

    def test_mark_consumed_fallback_failure_preserves_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sidecar = tmp_path / "probe-aaaaaaaa-0-bead1234.json"
        sidecar.write_text(json.dumps({"v": 1}), encoding="utf-8")
        stale = tmp_path / "probe-consumed-aaaaaaaa-0-bead1234.json"
        stale.write_text(json.dumps({"stale": True}), encoding="utf-8")

        def _always_eperm(src: Any, dst: Any) -> None:
            raise OSError(errno.EPERM, "Operation not permitted")

        monkeypatch.setattr(os, "replace", _always_eperm)
        with pytest.raises(durability.CounterPersistenceError):
            durability.mark_probe_consumed(sidecar)
        assert json.loads(sidecar.read_text(encoding="utf-8")) == {"v": 1}
        assert json.loads(stale.read_text(encoding="utf-8")) == {"stale": True}

    def test_journal_partial_write_completes_exactly_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Faithful POSIX fakes: short writes return counts (no error); a
        # raising write accepts zero bytes. A failed attempt retries only
        # the unwritten remainder, never the whole line, so no duplicate
        # window can land (close cannot complete an unbuffered write).
        real_write = os.write
        calls = 0

        def _flaky_write(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_write(fd, data[:10])
            if calls == 2:
                raise OSError(errno.EAGAIN, "try again")
            return real_write(fd, data)

        monkeypatch.setattr(os, "write", _flaky_write)
        journal = tmp_path / "w.windows.jsonl"
        durability.append_journal(journal, {"nodeid": "a.py::t1", "block": _counts_block(2)})
        lines = journal.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert json.loads(lines[0])["nodeid"] == "a.py::t1"

    def test_journal_close_error_after_landing_does_not_duplicate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Bytes that left the process are page-cache durable (this module's
        # whole scope), so a close error after a complete write is success:
        # retrying would duplicate the window, and raising would make the
        # next publish double-count via its superset window.
        real_close = os.close
        calls = 0

        def _flaky_close(fd: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.EIO, "close commit failed")
            real_close(fd)

        monkeypatch.setattr(os, "close", _flaky_close)
        journal = tmp_path / "w.windows.jsonl"
        durability.append_journal(journal, {"nodeid": "a.py::t1", "block": _counts_block(2)})
        assert calls == 1, "no retry on close errors"
        lines = journal.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert json.loads(lines[0])["nodeid"] == "a.py::t1"

    def test_journal_permanent_write_failure_raises_without_landing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Pin-as-is guard: a permanent write failure raises at once (no
        # retry, nothing landed) so the publish-level superset self-heals.
        def _denied(fd: int, data: bytes) -> int:
            raise OSError(errno.ENOSPC, "no space left")

        monkeypatch.setattr(os, "write", _denied)
        journal = tmp_path / "w.windows.jsonl"
        with pytest.raises(durability.CounterPersistenceError):
            durability.append_journal(journal, {"nodeid": "a.py::t1", "block": _counts_block(2)})
        assert journal.read_text(encoding="utf-8") == ""


# --------------------------------------------------------------------------
# Area D (rc3): isolation/role on worker partials + lost
# --------------------------------------------------------------------------


class TestRegistryIsolationStamp:
    def test_registration_records_isolation_env(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(call_counters.ISOLATION_ENV, "file")
        call_counters.record_call("C_Login")
        registries = sorted((engaged / "registrations").glob("*.json"))
        assert len(registries) == 1
        content = json.loads(registries[0].read_text(encoding="utf-8"))
        assert content.get("isolation") == "file"
        assert schema.is_registry_content(content) is True

    def test_registration_defaults_isolation_unknown(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(call_counters.ISOLATION_ENV, raising=False)
        call_counters.record_call("C_Login")
        registries = sorted((engaged / "registrations").glob("*.json"))
        assert len(registries) == 1
        content = json.loads(registries[0].read_text(encoding="utf-8"))
        assert content.get("isolation") == "unknown"
        assert schema.is_registry_content(content) is True


class TestPartialLostAttribution:
    def test_dead_producer_records_carry_role_and_isolation(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            role="retry",
            isolation="file",
            in_progress=_counts_block(5),
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["role"] == "retry"
        assert records[0]["isolation"] == "file"
        assert records[1]["role"] == "retry"
        assert records[1]["isolation"] == "file"
        assert schema.is_sidecar_partial(records[0]) is True
        assert schema.is_lost_record(records[1]) is True

    def test_default_attribution_stays_omitted(self, engaged: Path, tmp_path: Path) -> None:
        # Pin-as-is guard: default attribution stays omitted (absent reads
        # as the default), so default-shaped records are byte-stable.
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            isolation="unknown",
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert "role" not in records[0]
        assert "isolation" not in records[0]
        assert "role" not in records[1]
        assert "isolation" not in records[1]

    def test_isolation_less_registry_adopts_orphan_without_attribution(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        # A registry without the required stamp reads as absent, but the
        # evidence is not lost: the sidecar adopts through the orphan path
        # (attribution honestly unknown).
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            isolation=None,
        )
        records = _collect_dead(engaged, tmp_path)
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert records[0]["total_calls"] == 5
        assert "role" not in records[0]
        assert "isolation" not in records[0]
        assert "role" not in records[1]
        assert "isolation" not in records[1]

    def test_partial_role_and_isolation_reach_rows(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            role="retry",
            isolation="file",
            in_progress=_counts_block(5),
        )
        collected = _collect_dead(engaged, tmp_path, name="child.jsonl")
        report = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                *collected,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(report)
        assert payload is not None
        assert payload["complete"] is False
        rows = payload["by_process"]
        assert len(rows) == 1
        assert rows[0]["isolation"] == "file"
        assert rows[0]["role"] == "retry"
        assert rows[0]["truncated"] is True

    def test_committed_partial_carries_role_and_isolation(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            role="retry",
            isolation="file",
            in_progress=_counts_block(9),
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0)
        session = _session_record(
            pid, _counts_block(13), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        # R44-G1G2 (b): the committed route holds instead of
        # publishing -- the orphan's advance is unproved, so no partial
        # stages to carry the attribution; the stamped parent holds
        # with it (carriage stays pinned on the winning route by the
        # dead-producer test above).
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == [], "the hold publishes nothing -- no partial"
        texts = [str(item.message) for item in seen]
        assert any(
            "unproved probe version" in text and "winning publication" in text for text in texts
        ), texts
        assert orphan.exists(), "the held orphan survives"
        assert planted["sidecar"].exists(), "its stamped parent holds with it"
        assert planted["registry"].exists(), "the attribution stamp survives"


class TestLostAttributionOutput:
    def test_lost_processes_entries_carry_role_and_isolation(self, tmp_path: Path) -> None:
        lost = _lost_record(role="retry", isolation="file")
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                lost,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["complete"] is False
        entries = payload["lost_processes"]
        assert len(entries) == 1
        assert entries[0]["role"] == "retry"
        assert entries[0]["isolation"] == "file"

    def test_malformed_lost_role_skips_record(self, tmp_path: Path) -> None:
        # A distinct uuid proves the skip is the malformation (not healing:
        # a well-formed claim here would anchor an entry).
        session = _session_record(
            100, _counts_block(10), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        lost = _lost_record(worker_uuid=_UUID_B, pid=200, role="janitor", isolation="file")
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                lost,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        assert payload["total_calls"] == 10
        # Fail closed like sessions: a forged attribution tag must not fold.
        assert "lost_processes" not in payload

    def test_malformed_lost_isolation_tolerated(self, tmp_path: Path) -> None:
        # Pin-as-is guard: isolation is informational everywhere, so a
        # mistyped value drops the key, never the record.
        lost = _lost_record(role="retry", isolation=123)
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                lost,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        entries = payload["lost_processes"]
        assert len(entries) == 1
        assert entries[0]["role"] == "retry"
        assert "isolation" not in entries[0]


# --------------------------------------------------------------------------
# Area F (rc3): live loss ledger (keyed + unkeyed, derived total)
# --------------------------------------------------------------------------


class TestLiveLossLedger:
    def test_note_with_identity_is_keyed(self, engaged: Path) -> None:
        call_counters.note_lost_probe(parent_uuid=_UUID_A, probe_seq=3)
        assert call_counters.lost_probe_keys() == [_lost_key(_UUID_A, 3)]
        assert call_counters.probes_lost() == 1

    def test_note_without_identity_is_unkeyed(self, engaged: Path) -> None:
        call_counters.note_lost_probe()
        assert call_counters.lost_probe_keys() == []
        assert call_counters.probes_lost() == 1

    def test_note_mixed_identity_falls_back_to_unkeyed(self, engaged: Path) -> None:
        call_counters.note_lost_probe(parent_uuid=_UUID_A)
        call_counters.note_lost_probe(probe_seq=3)
        call_counters.note_lost_probe(parent_uuid="bogus", probe_seq=1)
        call_counters.note_lost_probe(parent_uuid=_UUID_A, probe_seq=-1)
        call_counters.note_lost_probe(parent_uuid=_UUID_A, probe_seq=True)
        assert call_counters.lost_probe_keys() == []
        assert call_counters.probes_lost() == 5

    def test_duplicate_key_counts_once(self, engaged: Path) -> None:
        call_counters.note_lost_probe(parent_uuid=_UUID_A, probe_seq=3)
        call_counters.note_lost_probe(parent_uuid=_UUID_A, probe_seq=3)
        assert call_counters.lost_probe_keys() == [_lost_key(_UUID_A, 3)]
        assert call_counters.probes_lost() == 1

    def test_probes_lost_derived_total(self, engaged: Path) -> None:
        call_counters.note_lost_probe(parent_uuid=_UUID_A, probe_seq=1)
        call_counters.note_lost_probe(parent_uuid=_UUID_A, probe_seq=2)
        call_counters.note_lost_probe()
        call_counters.add_lost_probes(2)
        assert len(call_counters.lost_probe_keys()) == 2
        assert call_counters.probes_lost() == 5

    def test_reset_clears_ledger(self, engaged: Path) -> None:
        call_counters.note_lost_probe(parent_uuid=_UUID_A, probe_seq=1)
        call_counters.note_lost_probe()
        call_counters.reset_for_tests()
        assert call_counters.lost_probe_keys() == []
        assert call_counters.probes_lost() == 0


# --------------------------------------------------------------------------
# Area F (rc3): ingest ledger (union + source-scoped idempotency)
# --------------------------------------------------------------------------


class TestIngestLedger:
    def test_ingest_unions_keys_and_remainder(self, engaged: Path) -> None:
        call_counters.ingest_child_evidence(
            [["m", "C_Login", 0, 6]],
            5,
            [],
            lost_keys=[_lost_key(_UUID_A, 1), _lost_key(_UUID_A, 2)],
            source=(_UUID_B, 0),
        )
        assert sorted(
            (key["parent_uuid"], key["probe_seq"]) for key in call_counters.lost_probe_keys()
        ) == [(_UUID_A, 1), (_UUID_A, 2)]
        # Scalar-anchored: 5 total − 2 keyed = 3 unkeyed.
        assert call_counters.probes_lost() == 5
        assert call_counters.serialize_current()["total_calls"] == 6

    def test_ingest_duplicate_source_adds_nothing(self, engaged: Path) -> None:
        kwargs: dict[str, Any] = {
            "lost_keys": [_lost_key(_UUID_A, 1)],
            "source": (_UUID_B, 0),
        }
        call_counters.ingest_child_evidence([["m", "C_Login", 0, 6]], 3, [], **kwargs)
        call_counters.ingest_child_evidence([["m", "C_Login", 0, 6]], 3, [], **kwargs)
        assert call_counters.serialize_current()["total_calls"] == 6
        assert call_counters.probes_lost() == 3
        assert len(call_counters.lost_probe_keys()) == 1

    def test_ingest_legacy_scalar_is_unkeyed(self, engaged: Path) -> None:
        call_counters.ingest_child_evidence([["m", "C_Login", 0, 6]], 4, [])
        assert call_counters.lost_probe_keys() == []
        assert call_counters.probes_lost() == 4

    def test_ingest_clamps_keys_over_scalar(self, engaged: Path) -> None:
        # Inconsistent child: identities win (fail closed toward
        # incomplete), the scalar never pulls the total below them.
        call_counters.ingest_child_evidence(
            [],
            1,
            [],
            lost_keys=[_lost_key(_UUID_A, 1), _lost_key(_UUID_A, 2), _lost_key(_UUID_A, 3)],
            source=(_UUID_B, 0),
        )
        assert len(call_counters.lost_probe_keys()) == 3
        assert call_counters.probes_lost() == 3

    def test_ingest_skips_malformed_keys_itemwise(self, engaged: Path) -> None:
        call_counters.ingest_child_evidence(
            [],
            5,
            [],
            lost_keys=[
                _lost_key(_UUID_A, 1),
                {"parent_uuid": "bogus", "probe_seq": 2},
                {"parent_uuid": _UUID_A},
                "garbage",
                _lost_key(_UUID_A, 3),
            ],
            source=(_UUID_B, 0),
        )
        assert len(call_counters.lost_probe_keys()) == 2
        # Scalar-anchored total conserved: 5 − 2 keyed = 3 unkeyed.
        assert call_counters.probes_lost() == 5

    def test_ingest_malformed_only_marks_dirty(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        # First-tier R7: the malformed floor mutates the ledger, so a
        # malformed-only ingest must mark dirty like every sibling
        # bump path -- otherwise a crash before the next dirty event
        # loses the floored loss with no trace.
        call_counters.ingest_child_evidence(
            [],
            0,
            [],
            lost_keys=[{"bogus": 1}],
            source=(_UUID_B, 0),
        )
        assert call_counters.probes_lost() == 1
        info = call_counters.registration_info()
        assert info is not None
        sidecar = json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8"))
        assert sidecar["probes_lost"] == 1

    def test_ingest_unknown_source_never_skips(self, engaged: Path) -> None:
        # Documents the residual: sourceless payloads cannot dedupe, so
        # repeats accumulate (no fresh-run vector re-ingests them).
        call_counters.ingest_child_evidence([["m", "C_Login", 0, 6]], 3, [])
        call_counters.ingest_child_evidence([["m", "C_Login", 0, 6]], 3, [])
        assert call_counters.serialize_current()["total_calls"] == 12
        assert call_counters.probes_lost() == 6

    def test_ingest_invalid_source_treated_as_unknown(self, engaged: Path) -> None:
        call_counters.ingest_child_evidence([["m", "C_Login", 0, 6]], 3, [], source=("bogus", 0))
        assert call_counters.serialize_current()["total_calls"] == 6
        assert call_counters.probes_lost() == 3


# --------------------------------------------------------------------------
# Area F (rc3): loss emission (sidecar + session carry keys)
# --------------------------------------------------------------------------


class TestLossEmission:
    def test_sidecar_carries_keys(self, engaged: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.record_call("C_Login", module="m")
        call_counters.note_lost_probe(parent_uuid=_UUID_A, probe_seq=1)
        call_counters.note_lost_probe()
        on_disk = _read_sidecar()
        assert on_disk["lost_keys"] == [_lost_key(_UUID_A, 1)]
        assert on_disk["probes_lost"] == 2

    def test_session_emission_carries_keys(self, engaged: Path) -> None:
        from pkcs11_check._plugin_counters import build_session_record

        call_counters.record_call("C_Login", module="m")
        call_counters.note_lost_probe(parent_uuid=_UUID_A, probe_seq=1)
        call_counters.note_lost_probe()
        session = build_session_record()
        assert session["lost_keys"] == [_lost_key(_UUID_A, 1)]
        assert session["probes_lost"] == 2
        assert schema.is_session_record(session) is True

    def test_empty_keys_omitted_on_wire(self, engaged: Path) -> None:
        # Pin-as-is guard: keyless sessions stay byte-stable.
        from pkcs11_check._plugin_counters import build_session_record

        call_counters.record_call("C_Login", module="m")
        session = build_session_record()
        assert "lost_keys" not in session
        assert session["probes_lost"] == 0


# --------------------------------------------------------------------------
# Area F (rc3): extractor ledger (supersede, union, clamp, legacy)
# --------------------------------------------------------------------------


def _extract_report(records: list[dict[str, Any]], tmp_path: Path) -> dict[str, Any] | None:
    jsonl = _write_jsonl(
        tmp_path / "report.jsonl",
        [
            {"$report_type": "SessionStart"},
            _marker("a.py", 0),
            *records,
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    return extract_call_counters_from_jsonl(jsonl)


class TestExtractorLedger:
    def test_session_keys_derive_total(self, tmp_path: Path) -> None:
        session = _session_record(
            100,
            _counts_block(10),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "probes_lost": 5,
                "lost_keys": [_lost_key(_UUID_A, 1), _lost_key(_UUID_A, 2)],
            },
        )
        assert schema.is_session_record(session) is True
        payload = _extract_report([session], tmp_path)
        assert payload is not None
        assert payload["total_calls"] == 10
        assert payload["probes_lost"] == 5
        assert payload["complete"] is False
        assert payload["probes_detail"] == [
            {"worker_uuid": _UUID_A, "probe_seq": 1, "status": "lost"},
            {"worker_uuid": _UUID_A, "probe_seq": 2, "status": "lost"},
        ]

    def test_session_supersedes_partial_keys_both_orders(self, tmp_path: Path) -> None:
        session = _session_record(
            100,
            _counts_block(10),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "probes_lost": 1,
                "lost_keys": [_lost_key(_UUID_A, 9)],
            },
        )
        partial = _partial_record(
            worker_uuid=_UUID_A,
            run_id=_RUN,
            attempt=0,
            probes_lost=5,
            lost_keys=[_lost_key(_UUID_A, 1), _lost_key(_UUID_A, 2)],
        )
        partial.update(_counts_block(4))
        for records in ([session, partial], [partial, session]):
            payload = _extract_report(records, tmp_path)
            assert payload is not None
            assert payload["total_calls"] == 10, "session counts win"
            assert payload["probes_lost"] == 1, "session keys win"
            assert payload["complete"] is False
            assert payload["probes_detail"] == [
                {"worker_uuid": _UUID_A, "probe_seq": 9, "status": "lost"}
            ], "superseded partial keys never surface"

    def test_mixed_keyed_unkeyed(self, tmp_path: Path) -> None:
        keyed = _session_record(
            100,
            _counts_block(10),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "probes_lost": 5,
                "lost_keys": [_lost_key(_UUID_A, 1), _lost_key(_UUID_A, 2)],
            },
        )
        unkeyed = _session_record(200, _counts_block(7), extra={"run_id": _RUN, "probes_lost": 4})
        payload = _extract_report([keyed, unkeyed], tmp_path)
        assert payload is not None
        assert payload["total_calls"] == 17
        assert payload["probes_lost"] == 9
        assert payload["complete"] is False
        # Only keyed losses get detail rows; unkeyed fold into the total.
        assert payload["probes_detail"] == [
            {"worker_uuid": _UUID_A, "probe_seq": 1, "status": "lost"},
            {"worker_uuid": _UUID_A, "probe_seq": 2, "status": "lost"},
        ]

    def test_legacy_scalar_never_heals(self, tmp_path: Path) -> None:
        session = _session_record(
            100, _counts_block(10), extra={"worker_uuid": _UUID_A, "run_id": _RUN, "probes_lost": 5}
        )
        recovered = _partial_record(
            worker_uuid=_UUID_A,
            run_id=_RUN,
            attempt=0,
            recovered_keys=[_lost_key(_UUID_A, 1)],
        )
        recovered.update(_counts_block(0))
        payload = _extract_report([session, recovered], tmp_path)
        assert payload is not None
        # Scalar-only losses have no identity to cancel: the total stands.
        # Pin-as-is shape (identical pre/post): guards recovery against
        # ever touching unkeyed totals.
        assert payload["probes_lost"] == 5
        assert payload["complete"] is False
        assert "probes_detail" not in payload

    def test_clamp_keys_over_scalar(self, tmp_path: Path) -> None:
        session = _session_record(
            100,
            _counts_block(10),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "probes_lost": 1,
                "lost_keys": [_lost_key(_UUID_A, 1), _lost_key(_UUID_A, 2)],
            },
        )
        payload = _extract_report([session], tmp_path)
        assert payload is not None
        # Inconsistent producer: identities win (fail closed toward
        # incomplete), the scalar never pulls below them.
        assert payload["probes_lost"] == 2
        assert payload["complete"] is False
        assert payload["probes_detail"] == [
            {"worker_uuid": _UUID_A, "probe_seq": 1, "status": "lost"},
            {"worker_uuid": _UUID_A, "probe_seq": 2, "status": "lost"},
        ]

    def test_uuidless_duplicate_replaces(self, tmp_path: Path) -> None:
        session = _session_record(100, _counts_block(10), extra={"run_id": _RUN, "probes_lost": 5})
        payload = _extract_report([session, dict(session)], tmp_path)
        assert payload is not None
        # Same scope twice is a torn-append retry: losses counted once.
        # (Counts still sum for uuid-less repeats: pre-existing behavior,
        # out of the loss-ledger scope.)
        assert payload["total_calls"] == 20
        assert payload["probes_lost"] == 5

    def test_uuidless_distinct_scopes_sum(self, tmp_path: Path) -> None:
        first = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(100, _counts_block(10), extra={"run_id": _RUN, "probes_lost": 5}),
                {"$report_type": "SessionStart"},
                _marker("b.py", 0),
                _session_record(100, _counts_block(7), extra={"run_id": _RUN, "probes_lost": 4}),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(first)
        assert payload is not None
        assert payload["total_calls"] == 17
        assert payload["probes_lost"] == 9


# --------------------------------------------------------------------------
# Area F (rc3): orphan recovery (recovered_keys subtract exactly once)
# --------------------------------------------------------------------------


class TestOrphanRecovery:
    def test_gap_keys_net_against_adopted_orphan(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        parent = call_counters.get_worker_uuid()
        _plant_producer(
            engaged,
            uuid=parent,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            probes_lost=1,
            lost_keys=[_lost_key(parent, 0)],
        )
        _plant_probe_orphan(engaged, parent_uuid=parent, seq=0)
        collected = _collect_dead(engaged, tmp_path, name="child.jsonl")
        partials = [rec for rec in collected if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        # The gap carries both the live-claimed key and the orphan recovery.
        assert partials[0]["lost_keys"] == [_lost_key(parent, 0)]
        assert partials[0]["recovered_keys"] == [_lost_key(parent, 0)]
        report = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                *collected,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(report)
        assert payload is not None
        # Net zero losses — but the producer is dead, so truncated shape
        # keeps the run honestly incomplete.
        assert payload["probes_lost"] == 0
        assert payload["complete"] is False

    def test_seq_mismatch_suppresses_recovery(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        parent = call_counters.get_worker_uuid()
        _plant_producer(
            engaged,
            uuid=parent,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            probes_lost=1,
            lost_keys=[_lost_key(parent, 0)],
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=parent, seq=0)
        content = json.loads(orphan.read_text(encoding="utf-8"))
        content["probe_seq"] = 7
        orphan.write_text(json.dumps(content), encoding="utf-8")
        collected = _collect_dead(engaged, tmp_path, name="child.jsonl")
        partials = [rec for rec in collected if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        # Counts still fold best-effort, but a filename/content mismatch
        # must not cancel a loss claim (fail closed toward incomplete).
        assert "recovered_keys" not in partials[0]
        report = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                *collected,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(report)
        assert payload is not None
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False

    def test_marker_orphan_emits_recovery(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        parent = call_counters.get_worker_uuid()
        _plant_producer(
            engaged,
            uuid=parent,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            probes_lost=1,
            lost_keys=[_lost_key(parent, 0)],
        )
        orphan = _plant_probe_orphan(engaged, parent_uuid=parent, seq=0)
        marker = orphan.with_name(orphan.name.replace("probe-", "probe-consumed-", 1))
        orphan.rename(marker)
        collected = _collect_dead(engaged, tmp_path, name="child.jsonl")
        partials = [rec for rec in collected if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["recovered_keys"] == [_lost_key(parent, 0)]
        report = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                *collected,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(report)
        assert payload is not None
        assert payload["probes_lost"] == 0
        assert payload["complete"] is False

    def test_adopted_orphan_keys_union_into_gap(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        parent = call_counters.get_worker_uuid()
        _plant_producer(engaged, uuid=parent, pid=pid, birth=birth, in_progress=_counts_block(5))
        _plant_probe_orphan(engaged, parent_uuid=parent, seq=0, lost_keys=[_lost_key(_UUID_B, 4)])
        collected = _collect_dead(engaged, tmp_path, name="child.jsonl")
        partials = [rec for rec in collected if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        # The orphan's own keyed losses ride the gap partial separately from
        # the gap set (union-always: fresh info no session could hold).
        assert partials[0]["orphan_keys"] == [_lost_key(_UUID_B, 4)]
        assert "lost_keys" not in partials[0]
        report = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                *collected,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(report)
        assert payload is not None
        assert payload["probes_lost"] == 1
        assert payload["complete"] is False

    def test_committed_orphan_keys_union_despite_supersede(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        parent = call_counters.get_worker_uuid()
        planted = _plant_producer(
            engaged, uuid=parent, pid=pid, birth=birth, in_progress=_counts_block(9)
        )
        orphan = _plant_probe_orphan(
            engaged, parent_uuid=parent, seq=0, lost_keys=[_lost_key(_UUID_B, 4)]
        )
        session = _session_record(
            pid, _counts_block(13), extra={"worker_uuid": parent, "run_id": _RUN}
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        # R44-F7: the orphan's advance is unproved, so the hold
        # strips its receipt/heal/cleanup grants -- but its valid
        # nested key publishes via the keys-only claim (withholding it
        # would hide a known loss for a proof that never arrives
        # spontaneously). The loss claim rides the report AND the
        # retained orphan (loud via the hold voice).
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert len(records) == 1, "the hold converges with a keys-only claim"
        assert _lost_key(_UUID_B, 4) in records[0].get("orphan_keys", []), "keys flow"
        assert records[0].get("receipts", []) == [], "no receipt grant"
        assert records[0].get("recovered_keys", []) == [], "no heal grant"
        texts = [str(item.message) for item in seen]
        assert any(
            "unproved probe version" in text and "winning publication" in text for text in texts
        ), texts
        assert orphan.exists(), "the held orphan survives"
        assert planted["sidecar"].exists(), "its parent holds with it"
        report = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                *records,
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(report)
        assert payload is not None
        assert payload["total_calls"] == 13, "session counts win"
        # R44-F7: the report carries the flowing key beside the session
        # counts -- the known loss reads fail-visible, not hidden.
        assert payload["probes_lost"] == 1, "the flowing key claims in-report"
        assert payload["complete"] is False


# --------------------------------------------------------------------------
# Area F (rc3): probes_detail with lost rows (legacy prefix-stable)
# --------------------------------------------------------------------------


class TestProbesDetailLost:
    def test_lost_rows_follow_folded(self, tmp_path: Path) -> None:
        session = _session_record(
            100,
            _counts_block(10),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "probes_lost": 1,
                "receipts": [{"worker_uuid": _UUID_B, "probe_seq": 0}],
                "lost_keys": [_lost_key(_UUID_A, 1)],
            },
        )
        payload = _extract_report([session], tmp_path)
        assert payload is not None
        assert payload["probes_detail"] == [
            {"worker_uuid": _UUID_B, "probe_seq": 0, "status": "folded"},
            {"worker_uuid": _UUID_A, "probe_seq": 1, "status": "lost"},
        ]

    def test_folded_only_shape_unchanged(self, tmp_path: Path) -> None:
        # Pin-as-is guard: receipts without losses render exactly as before.
        session = _session_record(
            100,
            _counts_block(10),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "receipts": [{"worker_uuid": _UUID_B, "probe_seq": 0}],
            },
        )
        payload = _extract_report([session], tmp_path)
        assert payload is not None
        assert payload["probes_detail"] == [
            {"worker_uuid": _UUID_B, "probe_seq": 0, "status": "folded"}
        ]


# --------------------------------------------------------------------------
# Area F (rc3): zero rows for evidenced-but-moduleless pids
# --------------------------------------------------------------------------


class TestZeroRows:
    def test_end_states_only_pid_gets_module_less_row(self, tmp_path: Path) -> None:
        lost = _lost_record(worker_uuid=_UUID_B, pid=200, role="retry", isolation="file")
        payload = _extract_report([lost], tmp_path)
        assert payload is not None
        assert payload["complete"] is False
        assert payload["by_process"] == [
            {
                "pid": 200,
                "isolation": "file",
                "total_calls": 0,
                "complete": False,
                "worker_uuid": _UUID_B,
                "role": "retry",
                "end_state": "crashed",
            }
        ]

    def test_clean_zero_session_renders_complete_row(self, tmp_path: Path) -> None:
        # fw#78 item 5: a ran-zero session renders its row (complete) so it
        # reads distinctly from a missing process.
        session = _session_record(
            100, _counts_block(0), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        payload = _extract_report([session], tmp_path)
        assert payload is not None
        assert payload["total_calls"] == 0
        assert payload["complete"] is True
        assert payload["by_process"] == [
            {
                "pid": 100,
                "isolation": "file",
                "total_calls": 0,
                "complete": True,
                "worker_uuid": _UUID_A,
            }
        ]

    def test_zero_call_session_with_loss_gets_row(self, tmp_path: Path) -> None:
        session = _session_record(
            100,
            _counts_block(0),
            extra={"worker_uuid": _UUID_A, "run_id": _RUN, "probes_lost": 3},
        )
        payload = _extract_report([session], tmp_path)
        assert payload is not None
        assert payload["complete"] is False
        assert payload["by_process"] == [
            {
                "pid": 100,
                "isolation": "file",
                "total_calls": 0,
                "complete": False,
                "worker_uuid": _UUID_A,
                "probes_lost": 3,
            }
        ]

    def test_module_less_fallback_used_forces_incomplete(self, tmp_path: Path) -> None:
        # B3: the module-less complete formula's fallback_used arm --
        # a ran-zero pid with a session in one scope and fallback
        # evidence in another reads incomplete, never complete. (The
        # zero-count entry is synthetic -- the production writer omits
        # claimless zeros -- but foreign evidence can carry the shape,
        # and the arm must hold regardless.)
        jsonl = _write_jsonl(
            tmp_path / "report.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    100, _counts_block(0), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
                ),
                {"$report_type": "SessionStart"},
                _marker("b.py", 0),
                _test_report(
                    "b.py::t1",
                    "teardown",
                    _test_entry(
                        100, _counts_block(0), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
                    ),
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        payload = extract_call_counters_from_jsonl(jsonl)
        assert payload is not None
        rows = [row for row in payload["by_process"] if row["pid"] == 100]
        assert len(rows) == 1
        assert rows[0]["total_calls"] == 0
        assert rows[0]["complete"] is False

    def test_module_less_session_with_end_states_forces_incomplete(self, tmp_path: Path) -> None:
        # B3: the module-less complete formula's end_states arm for a
        # session-backed pid -- a ran-zero session with a reconciled
        # crash disposition reads incomplete.
        session = _session_record(
            100, _counts_block(0), extra={"worker_uuid": _UUID_A, "run_id": _RUN}
        )
        lost = _lost_record()
        del lost["worker_uuid"]
        assert schema.is_lost_record(lost) is True
        payload = _extract_report([session, lost], tmp_path)
        assert payload is not None
        assert payload["complete"] is False
        assert payload["by_process"] == [
            {
                "pid": 100,
                "isolation": "file",
                "total_calls": 0,
                "complete": False,
                "worker_uuid": _UUID_A,
                "end_state": "crashed",
            }
        ]

    def test_module_less_session_with_marker_forces_incomplete(self, tmp_path: Path) -> None:
        # B3: the module-less complete formula's persistence arm -- a
        # durability-degraded ran-zero pid reads incomplete with the
        # reason shown (the module-row twin is pinned elsewhere).
        session = _session_record(
            100,
            _counts_block(0),
            extra={
                "worker_uuid": _UUID_A,
                "run_id": _RUN,
                "persistence_pending": {"checkpoint": "return", "unit": "a.py", "attempt": 0},
            },
        )
        assert schema.is_session_record(session) is True
        payload = _extract_report([session], tmp_path)
        assert payload is not None
        assert payload["complete"] is False
        assert payload["by_process"] == [
            {
                "pid": 100,
                "isolation": "file",
                "total_calls": 0,
                "complete": False,
                "worker_uuid": _UUID_A,
                "persistence_pending": True,
            }
        ]

    def test_probes_lost_repeats_on_each_module_row(self, tmp_path: Path) -> None:
        # B3: pid-level losses repeat on EACH of the pid's rows
        # (do-not-sum), so per-pid reconciliation never under-reads.
        m1 = _counts_block(5, module="m1")["by_module"]["m1"]
        m2 = _counts_block(5, module="m2")["by_module"]["m2"]
        session = _session_record(
            100,
            {"total_calls": 10, "by_module": {"m1": m1, "m2": m2}},
            extra={"worker_uuid": _UUID_A, "run_id": _RUN, "probes_lost": 2},
        )
        assert schema.is_session_record(session) is True
        payload = _extract_report([session], tmp_path)
        assert payload is not None
        assert payload["complete"] is False
        rows = payload["by_process"]
        assert len(rows) == 2
        assert all(row.get("probes_lost") == 2 for row in rows)

    def test_strip_tolerates_mixed_rows(self) -> None:
        from pkcs11_check.core._jsonl_extract import _strip_single_module_tag

        single = [
            {"pid": 100, "module": "m", "total_calls": 5},
            {"pid": 200, "total_calls": 0},
        ]
        assert _strip_single_module_tag(single) == [
            {"pid": 100, "total_calls": 5},
            {"pid": 200, "total_calls": 0},
        ]
        multi = [
            {"pid": 100, "module": "m1", "total_calls": 5},
            {"pid": 200, "total_calls": 0},
            {"pid": 300, "module": "m2", "total_calls": 7},
        ]
        assert _strip_single_module_tag(multi) == multi


# --------------------------------------------------------------------------
# Area F (rc3): conflict-adjacent partial folding (pinned as-is)
# --------------------------------------------------------------------------


class TestConflictExtractAsIs:
    def test_conflict_pair_folds_loud(self, tmp_path: Path) -> None:
        partial = _partial_record(worker_uuid=_UUID_A, run_id=_RUN, attempt=0)
        partial.update(_counts_block(5))
        lost = _lost_record(end_state="conflict")
        payload = _extract_report([partial, lost], tmp_path)
        assert payload is not None
        # Approximate counts fold; the conflict marker keeps them loud.
        assert payload["total_calls"] == 5
        assert payload["complete"] is False
        assert payload["lost_processes"][0]["end_state"] == "conflict"


# --------------------------------------------------------------------------
# Area B (rc3): content-exact orphan reunion (F3)
# --------------------------------------------------------------------------


class TestContentExactReunion:
    def test_ambiguity_healed_by_content_match(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        first = "a" * 31 + "0"
        second = "a" * 31 + "1"
        _plant_producer(engaged, uuid=first, pid=pid, birth=birth, in_progress=_counts_block(5))
        _plant_producer(engaged, uuid=second, pid=pid, birth=birth, in_progress=_counts_block(7))
        orphan = _plant_probe_orphan(
            engaged, parent_uuid=first, seq=0, identity=_probeid_identity(first)
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        by_producer = {rec["worker_uuid"]: rec for rec in records if "total_calls" in rec}
        assert by_producer[first]["total_calls"] == 9, "orphan reunited by full identity"
        assert by_producer[second]["total_calls"] == 7, "sibling untouched"
        assert not orphan.exists(), "adopted orphan consumes"

    def test_legacy_ambiguous_retained_and_warned(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        first = "a" * 31 + "0"
        second = "a" * 31 + "1"
        _plant_producer(engaged, uuid=first, pid=pid, birth=birth, in_progress=_counts_block(5))
        _plant_producer(engaged, uuid=second, pid=pid, birth=birth, in_progress=_counts_block(7))
        orphan = _plant_probe_orphan(engaged, parent_uuid=first, seq=0)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        with pytest.warns(UserWarning, match="ambiguous"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
        assert sorted(rec["total_calls"] for rec in records if "total_calls" in rec) == [5, 7]
        assert orphan.exists(), "unattributable legacy orphan stays for a later pass"

    def test_cross_run_orphan_skipped(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        _plant_producer(engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5))
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            identity=_probeid_identity(_UUID_A, run_id="R-prior"),
        )
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        with pytest.warns(UserWarning, match="cross-run"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
        assert [rec["total_calls"] for rec in records if "total_calls" in rec] == [5]
        assert orphan.exists(), "stale-run evidence stays for the barrier, never misfolds"

    def test_mid_pass_orphan_excluded_from_this_pass(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Pin-as-is guard: adoption snapshots the directory (glob list), so
        # a sidecar landing mid-pass waits for the next pass (TOCTOU-safe).
        pid, birth = _dead_pid_with_birth()
        parent = call_counters.get_worker_uuid()
        _plant_producer(engaged, uuid=parent, pid=pid, birth=birth, in_progress=_counts_block(5))
        _plant_probe_orphan(engaged, parent_uuid=parent, seq=0)
        real_parse = durability._parse_probe_orphan_payload
        planted: list[bool] = []

        def _planting_parse(data: Any) -> Any:
            if not planted:
                planted.append(True)
                _plant_probe_orphan(engaged, parent_uuid=parent, seq=1)
            return real_parse(data)

        patch_durability(monkeypatch, "_parse_probe_orphan_payload", _planting_parse)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        assert planted == [True]
        assert [rec["total_calls"] for rec in records if "total_calls" in rec] == [9]
        leftovers = sorted(p.name for p in engaged.glob("probe-*.json") if "consumed" not in p.name)
        assert len(leftovers) == 1 and "-1-" in leftovers[0]


class TestStaleProducerSidecarFilter:
    def test_cross_run_sidecar_skipped_and_warned(self, engaged: Path, tmp_path: Path) -> None:
        # Torn registry (deleted) + valid sidecar from a prior run: the
        # sidecar must not fold into this run (the barrier owns prior runs).
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="R-prior",
            in_progress=_counts_block(5),
        )
        Path(planted["registry"]).unlink()
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        with pytest.warns(UserWarning, match="cross-run"):
            records = durability.collect_unit(
                engaged,
                unit="a.py",
                child_jsonl=child,
                status="crashed",
                returncode=-9,
                current_run=_RUN,
            )
        assert [rec for rec in records if "total_calls" in rec] == []
        assert Path(planted["sidecar"]).exists(), "stale evidence retained, never misfolded"

    def test_cross_unit_sidecar_skipped_and_warned(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            unit="b.py",
            in_progress=_counts_block(5),
        )
        Path(planted["registry"]).unlink()
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        with pytest.warns(UserWarning, match="cross-unit"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
        assert [rec for rec in records if "total_calls" in rec] == []
        assert Path(planted["sidecar"]).exists()


class TestTornSidecarRoleRecovery:
    def test_flush_payload_carries_role_and_isolation(self, engaged: Path) -> None:
        # Robustness N1: the sidecar carries the registration's
        # attribution stamp so registryless adoption recovers it.
        call_counters.record_call("C_Login", module="m")
        sidecar = _read_sidecar()
        assert sidecar["role"] == "unit"
        assert sidecar["isolation"] == "unknown"

    def test_torn_sidecar_recovers_role_and_isolation(self, engaged: Path, tmp_path: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        Path(planted["registry"]).unlink()
        sidecar_path = Path(planted["sidecar"])
        content = json.loads(sidecar_path.read_text(encoding="utf-8"))
        content["role"] = "preflight"
        content["isolation"] = "file"
        sidecar_path.write_text(json.dumps(content), encoding="utf-8")
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["role"] == "preflight"
        assert partials[0]["isolation"] == "file"
        lost = [rec for rec in records if rec["$report_type"] == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["role"] == "preflight"
        assert lost[0]["isolation"] == "file"


class TestLossNoteSelfRegistration:
    def test_note_lost_probe_registers_first(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        # Codex CX5: a loss note is a zero-call mutation, so it
        # self-registers like record_* -- otherwise an engaged but
        # fresh process would lose the evidence on death.
        call_counters.note_lost_probe()
        assert list((engaged / "registrations").glob("*.json")) != []
        assert _read_sidecar()["probes_lost"] == 1

    def test_add_lost_probes_registers_first(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.add_lost_probes(2)
        assert list((engaged / "registrations").glob("*.json")) != []
        assert _read_sidecar()["probes_lost"] == 2

    def test_note_lost_probe_sealed_raises_before_admitting(self, engaged: Path) -> None:
        durability.seal(engaged, reason="test")
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.note_lost_probe()
        assert call_counters.probes_lost() == 0

    def test_add_lost_probes_garbage_stays_silent_when_sealed(self, engaged: Path) -> None:
        # Garbage parses out before registration: a hostile payload
        # value can never break ingest, even when sealed.
        durability.seal(engaged, reason="test")
        call_counters.add_lost_probes("garbage")
        assert list((engaged / "registrations").glob("*.json")) == []


class TestEvidenceContainment:
    """M8: planted evidence paths never delete outside the counters root."""

    def test_consume_refuses_outside_paths(self, tmp_path: Path) -> None:
        root = tmp_path / "counters"
        root.mkdir()
        victim = tmp_path / "victim.txt"
        victim.write_text("do not delete", encoding="utf-8")
        decoy = tmp_path / "victim.txt.tmp-9"
        decoy.write_text("do not delete", encoding="utf-8")
        inside = root / "evidence.json"
        inside.write_text("{}", encoding="utf-8")
        with pytest.warns(UserWarning, match="not inside the counters root"):
            held = durability._consume_producer_files([victim, inside], root=root)
        assert victim.exists() and decoy.exists()
        assert victim in held
        assert not inside.exists()

    def test_consume_refuses_counters_root_itself(self, tmp_path: Path) -> None:
        root = tmp_path / "counters"
        root.mkdir()
        with pytest.warns(UserWarning, match="not inside the counters root"):
            held = durability._consume_producer_files([root], root=root)
        assert root.is_dir()
        assert held == [root]

    def test_sweep_retains_planted_outside_sidecar(self, engaged: Path, tmp_path: Path) -> None:
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=12345,
            birth=999,
            run_id=_RUN,
            in_progress=_counts_block(1),
        )
        outside = tmp_path / "victim.txt"
        outside.write_text("do not delete", encoding="utf-8")
        reg_path = Path(planted["registry"])
        content = json.loads(reg_path.read_text(encoding="utf-8"))
        content["sidecar"] = str(outside)
        reg_path.write_text(json.dumps(content), encoding="utf-8")
        with pytest.warns(UserWarning, match="not inside the counters root"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert outside.exists()
        assert not reg_path.exists()
        assert swept["removed"] >= 1

    def test_sweep_refuses_linked_registrations_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "counters"
        root.mkdir()
        outside = tmp_path / "victim"
        outside.mkdir()
        (outside / "package.json").write_text('{"name": "x"}', encoding="utf-8")
        link = root / "registrations"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError:
            pytest.skip("symlinks unavailable")
        with pytest.warns(UserWarning, match="not inside the counters root"):
            swept = durability.sweep_orphans(root, current_run=_RUN)
        assert (outside / "package.json").exists()
        assert swept["removed"] == 0


class TestFlushMicroOpts:
    """D micro-opts: flush-path savings that must not change behavior."""

    def test_serialize_does_not_mutate_inputs(self) -> None:
        entry = {("m", "test", "C_Sign"): 3}
        exits = {("m", "test", "C_Sign", 0): 3}
        entry_mech: dict = {}
        exit_mech: dict = {}
        before = (dict(entry), dict(exits), dict(entry_mech), dict(exit_mech))
        call_counters._serialize(entry, exits, entry_mech, exit_mech)
        assert (dict(entry), dict(exits), dict(entry_mech), dict(exit_mech)) == before

    def test_birth_token_read_once_per_pid(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reads: list[int] = []

        def counting(pid: int) -> int | None:
            reads.append(pid)
            return 424242

        monkeypatch.setattr(call_counters, "birth_token_for_pid", counting)
        assert call_counters._own_birth_token_locked() == 424242
        assert call_counters._own_birth_token_locked() == 424242
        assert reads == [os.getpid()]
        assert call_counters._birth_token_cache == (os.getpid(), 424242)

    def test_birth_token_recomputes_after_pid_change(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reads: list[int] = []

        def counting(pid: int) -> int | None:
            reads.append(pid)
            return 424242

        monkeypatch.setattr(call_counters, "birth_token_for_pid", counting)
        call_counters._own_birth_token_locked()
        assert len(reads) == 1
        call_counters._birth_token_cache = (99999999, 12345)
        assert call_counters._own_birth_token_locked() == 424242
        assert len(reads) == 2
        assert call_counters._birth_token_cache == (os.getpid(), 424242)

    def test_birth_token_cache_cleared_on_reset(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(call_counters, "birth_token_for_pid", lambda pid: 424242)
        call_counters._own_birth_token_locked()
        assert call_counters._birth_token_cache is not None
        call_counters.reset_for_tests()
        assert call_counters._birth_token_cache is None

    def test_birth_token_none_is_not_cached(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reads: list[int] = []

        def none_token(pid: int) -> int | None:
            reads.append(pid)
            return None

        monkeypatch.setattr(call_counters, "birth_token_for_pid", none_token)
        assert call_counters._own_birth_token_locked() is None
        assert call_counters._own_birth_token_locked() is None
        assert len(reads) == 2
        assert call_counters._birth_token_cache is None


def _window(nodeid: str, n: int, seq: int | None) -> str:
    rec: dict[str, Any] = {"nodeid": nodeid, "block": _counts_block(n), "receipts": []}
    if seq is not None:
        rec["seq"] = seq
    return json.dumps(rec)


def _delta_block(before: call_counters.Snapshot) -> dict[str, Any]:
    """Per-test delta block in the shape the pytest plugin publishes."""
    delta = call_counters.diff_snapshots(before, call_counters.take_snapshot())
    return {"total_calls": delta["total_calls"], "by_module": delta["by_module"]}


def _collect_dead_records(
    engaged: Path, info: dict[str, Any], committed_nodeids: frozenset[str] = frozenset()
) -> list[dict[str, Any]]:
    """Kill the live registration on paper, then collect it.

    ``committed_nodeids`` are the tests whose report entries landed: the
    collector skips their windows (production always commits the failed
    test's entry before the next publish can run).
    """
    dead = 2**31 - 1
    regs = list(engaged.joinpath("registrations").glob("*.json"))
    assert len(regs) == 1
    for path in (regs[0], Path(info["sidecar_path"])):
        body = json.loads(path.read_text(encoding="utf-8"))
        body["pid"] = dead
        path.write_text(json.dumps(body), encoding="utf-8")
    content = json.loads(regs[0].read_text(encoding="utf-8"))
    uuid = content["worker_uuid"]
    assert durability.verify_producer(content) == "dead"
    records, *_ = durability._collect_dead_producer(
        content,
        {(uuid, nodeid) for nodeid in committed_nodeids},
        uuid,
        "killed",
        root=engaged,
        census=durability._OwnerCensus(frozenset({uuid}), {}, False),
        claims={},
    )
    return records


class TestJournalSeqCollapse:
    """Duplicate window seqs (failed append + heal) keep the last only."""

    def test_dup_seq_keeps_last_and_conflicts(self) -> None:
        lines = [_window("a.py::t1", 2, 3), _window("a.py::t2", 5, 3)]
        windows, conflict = durability._valid_journal_windows(lines)
        assert conflict is True
        assert [w["nodeid"] for w in windows] == ["a.py::t2"]

    def test_legacy_no_seq_never_collapses(self) -> None:
        lines = [_window("a.py::t1", 2, None), _window("a.py::t2", 5, None)]
        windows, conflict = durability._valid_journal_windows(lines)
        assert conflict is False
        assert [w["nodeid"] for w in windows] == ["a.py::t1", "a.py::t2"]

    def test_triple_dup_keeps_last(self) -> None:
        lines = [
            _window("a.py::t1", 2, 3),
            _window("a.py::t2", 5, 3),
            _window("a.py::t3", 7, 3),
        ]
        windows, conflict = durability._valid_journal_windows(lines)
        assert conflict is True
        assert [w["nodeid"] for w in windows] == ["a.py::t3"]

    def test_distinct_seqs_accumulate(self) -> None:
        lines = [_window("a.py::t1", 2, 0), _window("a.py::t2", 5, 1)]
        windows, conflict = durability._valid_journal_windows(lines)
        assert conflict is False
        assert [w["nodeid"] for w in windows] == ["a.py::t1", "a.py::t2"]

    def test_publish_stamps_window_seq(self, engaged: Path) -> None:
        call_counters.record_call("C_Login", module="m")
        call_counters.publish_test_window("a.py::t1")
        call_counters.record_call("C_Login", module="m")
        call_counters.publish_test_window("a.py::t2")
        info = call_counters.registration_info()
        assert info is not None
        raw = Path(info["journal_path"]).read_text(encoding="utf-8").splitlines()
        assert [json.loads(line)["seq"] for line in raw] == [0, 1]

    def test_healed_phantom_folds_once_voiced(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        call_counters.record_call("C_Login", module="m")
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

        monkeypatch.setattr(os, "write", _partial_then_fail)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.publish_test_window("a.py::t1")
        monkeypatch.setattr(os, "write", real_write)
        call_counters.publish_test_window("a.py::t2")
        info = call_counters.registration_info()
        assert info is not None
        records = _collect_dead_records(engaged, info)
        partials = [r for r in records if r.get("$report_type") == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 1
        lost = [r for r in records if r.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "conflict"

    def test_explicit_block_retry_folds_with_committed_entry(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Twin of the phantom e2e on the production explicit-block path.

        The plugin passes per-test deltas and commits t1's report entry
        even when its publish fails: the collector then skips t1's
        nodeid, so the gap holds exactly t2's window -- keep-last
        collapse drops the phantom without losing anything (tier-2 R1:
        widening the retry window instead would double-count t1 here).
        """
        baseline = call_counters.take_snapshot()
        call_counters.record_call("C_Login", module="m")
        block1 = _delta_block(baseline)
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

        monkeypatch.setattr(os, "write", _partial_then_fail)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.publish_test_window("a.py::t1", block1)
        monkeypatch.setattr(os, "write", real_write)
        baseline2 = call_counters.take_snapshot()
        call_counters.record_call("C_Login", module="m")
        call_counters.publish_test_window("a.py::t2", _delta_block(baseline2))
        info = call_counters.registration_info()
        assert info is not None
        records = _collect_dead_records(engaged, info, frozenset({"a.py::t1"}))
        partials = [r for r in records if r.get("$report_type") == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 1
        lost = [r for r in records if r.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "conflict"

    def test_explicit_block_zero_byte_failure_folds_with_committed_entry(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A publish that writes nothing still folds exactly (tier-2 R1 twin).

        With t1's entry committed (the production shape: the report log
        flushes every line, and a failed report write aborts the session
        before any later publish can run), the gap holds exactly t2's
        delta-only window -- no loss, no double count, no conflict.
        """
        baseline = call_counters.take_snapshot()
        call_counters.record_call("C_Login", module="m")
        block1 = _delta_block(baseline)
        real_append = call_counters.append_journal
        calls = 0

        def _fail_first(*args: Any, **kwargs: Any) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.ENOSPC, "injected full disk")
            real_append(*args, **kwargs)

        monkeypatch.setattr(call_counters, "append_journal", _fail_first)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.publish_test_window("a.py::t1", block1)
        baseline2 = call_counters.take_snapshot()
        call_counters.record_call("C_Login", module="m")
        call_counters.publish_test_window("a.py::t2", _delta_block(baseline2))
        info = call_counters.registration_info()
        assert info is not None
        records = _collect_dead_records(engaged, info, frozenset({"a.py::t1"}))
        partials = [r for r in records if r.get("$report_type") == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 1

    def test_collapse_keeps_mark_aligned_tail_folds(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Collapse keeps the window count at the sidecar mark, so the tail folds.

        Without collapse the healed phantom inflates the window count
        past the mark, and the older-mark arm drops the post-retry
        in-progress tail; with collapse the count matches the mark and
        the tail folds beside the retry window (tier-2 N1).
        """
        baseline = call_counters.take_snapshot()
        call_counters.record_call("C_Login", module="m")
        block1 = _delta_block(baseline)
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

        monkeypatch.setattr(os, "write", _partial_then_fail)
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.publish_test_window("a.py::t1", block1)
        monkeypatch.setattr(os, "write", real_write)
        baseline2 = call_counters.take_snapshot()
        call_counters.record_call("C_Login", module="m")
        call_counters.publish_test_window("a.py::t2", _delta_block(baseline2))
        call_counters.record_call("C_Logout", module="m")
        assert call_counters.flush_counters() is True
        info = call_counters.registration_info()
        assert info is not None
        records = _collect_dead_records(engaged, info, frozenset({"a.py::t1"}))
        partials = [r for r in records if r.get("$report_type") == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 2
        lost = [r for r in records if r.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "conflict"


class TestDurabilityDirCache:
    """The parsed counters dir tracks the env value, never stale."""

    def test_cache_tracks_env_flips(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(durability.COUNTERS_DIR_ENV, "/tmp/dir-a")
        assert durability.durability_dir() == Path("/tmp/dir-a")
        monkeypatch.setenv(durability.COUNTERS_DIR_ENV, "/tmp/dir-b")
        assert durability.durability_dir() == Path("/tmp/dir-b")
        monkeypatch.delenv(durability.COUNTERS_DIR_ENV)
        assert durability.durability_dir() is None
        monkeypatch.setenv(durability.COUNTERS_DIR_ENV, "/tmp/dir-a")
        assert durability.durability_dir() == Path("/tmp/dir-a")

    def test_whitespace_only_is_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(durability.COUNTERS_DIR_ENV, "   ")
        assert durability.durability_dir() is None
