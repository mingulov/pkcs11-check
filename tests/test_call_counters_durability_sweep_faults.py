"""Durability fault-malformed theme: fault tolerance + malformed-input refusal.

Split verbatim from ``test_call_counters_durability.py``: the fault-malformed
methods of ``TestSweepAndFence`` in source order. Sweep-only helpers
stay in the big file (imported).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from tests._counters_fixtures import _session_record
from tests._durability_fakes import (
    _RUN,
    _UUID_A,
    _UUID_B,
    _collect_crashed88,
    _counts_block,
    _dead_pid_with_birth,
    _f2_identity,
    _marker,
    _plant_probe_orphan,
    _plant_probe_tmp,
    _plant_producer,
    _probe_tmp_payload,
    _write_jsonl,
    patch_durability,
    patch_durability_object,
)
from tests._durability_fakes import engaged as engaged
from tests.test_call_counters_durability import (
    _committed_child,
    _fault_read_always,
    _fn_leaf,
    _live_sleeper,
    _plant_tmp,
    _tmp_payload,
)

# NOTE: the `X as X` fixture import above is a deliberate
# re-export - `engaged` must be a module-level name so pytest injects it
# into the test params below. (isort keeps as-imports split.)
# NOTE: sweep-only helpers live in the big file (they
# serve staying sweep tops/classes too), hence the import above; fakes
# holds cross-theme names only.


# --------------------------------------------------------------------------
# Fault tolerance + malformed-input refusal
# --------------------------------------------------------------------------


class TestSweepAndFence:
    def test_unreadable_registry_shields_before_body_verdict(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-5: the registry shield precedes any body verdict."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        registry_path = Path(planted["registry"])
        sidecar_path = Path(planted["sidecar"])
        real_state = durability._path_state
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes
        body_reads: list[str] = []

        def _flaky_state(path: Any) -> Any:
            if str(path) == str(registry_path):
                return "unreadable"
            return real_state(path)

        def _fault_registry(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == registry_path.name:
                raise PermissionError("injected registry EPERM")
            if self.name == sidecar_path.name:
                body_reads.append("read")
            return real_read_text(self, *args, **kwargs)

        def _fault_registry_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == registry_path.name:
                raise PermissionError("injected registry EPERM")
            if self.name == sidecar_path.name:
                body_reads.append("read")
            return real_read_bytes(self, *args, **kwargs)

        patch_durability(monkeypatch, "_path_state", _flaky_state)
        monkeypatch.setattr(Path, "read_text", _fault_registry)
        monkeypatch.setattr(Path, "read_bytes", _fault_registry_bytes)
        with pytest.warns(UserWarning, match="shielded"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert swept["removed"] == 0
        assert body_reads == [], "the shield short-circuits before any body read"
        assert sidecar_path.exists()
        assert registry_path.exists()

    def test_list_tmp_paths_surfaces_faults(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R7-4: tmp enumeration distinguishes empty, missing, and faulty."""
        assert durability._list_tmp_paths(tmp_path / "nope", "x.tmp-") == []
        (tmp_path / "a.partial.json.tmp-1").write_text("{}", encoding="utf-8")
        got = durability._list_tmp_paths(tmp_path, "a.partial.json.tmp-")
        assert got is not None and [path.name for path in got] == ["a.partial.json.tmp-1"]
        assert durability._list_tmp_paths(tmp_path, "b.partial.json.tmp-") == []
        real_scandir = os.scandir

        def _eacces(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) == str(tmp_path):
                raise PermissionError("injected scandir EACCES")
            return real_scandir(path, *args, **kwargs)

        monkeypatch.setattr(os, "scandir", _eacces)
        assert durability._list_tmp_paths(tmp_path, "a.partial.json.tmp-") is None

    def test_inconsistent_staging_claim_recollects_fresh(self, engaged: Path) -> None:
        """#88R10-4b: a uuid claimed with no staged evidence re-emits loudly."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps({"cache_records": {}, "consumed": 0, "collected_uuids": [_UUID_A]}),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning) as record:
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert any("re-collect as fresh" in str(w.message) for w in record.list)
        assert sum(len(records) for records in plan["cache_records"].values()) > 0
        assert not Path(planted["registry"]).exists()
        assert not Path(planted["sidecar"]).exists()
        restaged = json.loads(staging.read_text(encoding="utf-8"))
        assert restaged["consumed"] == 1
        assert restaged["collected_uuids"] == [_UUID_A]

    @pytest.mark.parametrize("bad", [{}, 0, "", [None], {"x": 1}])
    def test_falsy_malformed_collected_uuids_warns(self, engaged: Path, bad: object) -> None:
        """#88R10-4b: every present-but-malformed uuid list warns (falsy too)."""
        engaged.mkdir(parents=True, exist_ok=True)
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staged_records = {"a.py": [{"worker_uuid": _UUID_A, "note": 1}]}
        staging.write_text(
            json.dumps({"cache_records": staged_records, "consumed": 1, "collected_uuids": bad}),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="malformed collected_uuids"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert plan["cache_records"] == staged_records

    def test_absent_collected_uuids_reads_clean(self, engaged: Path, tmp_path: Path) -> None:
        """#88R10-4b: pre-key staging (no uuid list) applies without uuid warns."""
        import warnings

        engaged.mkdir(parents=True, exist_ok=True)
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staged_records = {"a.py": [{"worker_uuid": _UUID_A, "note": 1}]}
        staging.write_text(
            json.dumps({"cache_records": staged_records, "consumed": 1}),
            encoding="utf-8",
        )
        with warnings.catch_warnings(record=True) as record:
            warnings.simplefilter("always")
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert plan["cache_records"] == staged_records
        assert not any(
            "collected_uuids" in str(w.message)
            or "re-collect as fresh" in str(w.message)
            or "per-uuid evidence" in str(w.message)
            for w in record
        )

    def test_count_mismatch_keeps_per_uuid_suppression(self, engaged: Path) -> None:
        """#88R10-4b: a lying count warns but staged evidence still suppresses."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        staged_records = {
            "a.py": [
                {
                    "$report_type": "CallCountersPartial",
                    "worker_uuid": _UUID_A,
                    "truncated": True,
                    "total_calls": 0,
                    "by_module": {},
                }
            ]
        }
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps(
                {
                    "cache_records": staged_records,
                    "consumed": 5,
                    "collected_uuids": [_UUID_A],
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning) as record:
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert any("per-uuid evidence still decides" in str(w.message) for w in record.list)
        assert not any("re-collect as fresh" in str(w.message) for w in record.list)
        assert plan["cache_records"] == staged_records
        assert not Path(planted["registry"]).exists()
        assert not Path(planted["sidecar"]).exists()

    def test_bare_dict_staged_record_authorizes_nothing(self, engaged: Path) -> None:
        """#88R11-5: suppression needs schema-shaped records, not bare dicts."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps(
                {
                    "cache_records": {"a.py": [{"worker_uuid": _UUID_A}]},
                    "consumed": 1,
                    "collected_uuids": [_UUID_A],
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="re-collect as fresh"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert sum(len(records) for records in plan["cache_records"].values()) > 1
        assert not Path(planted["registry"]).exists()
        assert not Path(planted["sidecar"]).exists()

    def test_list_valued_worker_uuid_never_crashes(self, engaged: Path) -> None:
        """#88R11-5: a malformed uuid field degrades, never raises."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps(
                {
                    "cache_records": {
                        "a.py": [
                            {
                                "$report_type": "CallCountersPartial",
                                "worker_uuid": [_UUID_A],
                            }
                        ]
                    },
                    "consumed": 1,
                    "collected_uuids": [_UUID_A],
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="re-collect as fresh"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert sum(len(records) for records in plan["cache_records"].values()) > 1
        assert not Path(planted["registry"]).exists()
        assert not Path(planted["sidecar"]).exists()
        again = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert again["barrier_ok"] is True, "the seal never sticks"

    def test_tag_only_staged_record_authorizes_nothing(self, engaged: Path) -> None:
        """#88R12-3: a tag without the schema proves no evidence."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps(
                {
                    "cache_records": {
                        "a.py": [
                            {
                                "$report_type": "CallCountersPartial",
                                "worker_uuid": _UUID_A,
                            }
                        ]
                    },
                    "consumed": 1,
                    "collected_uuids": [_UUID_A],
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="re-collect as fresh"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert sum(len(records) for records in plan["cache_records"].values()) > 1
        assert not Path(planted["registry"]).exists()
        assert not Path(planted["sidecar"]).exists()

    def test_list_valued_report_type_never_crashes(self, engaged: Path) -> None:
        """#88R12-3: a malformed discriminator degrades, never raises."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps(
                {
                    "cache_records": {"a.py": [{"$report_type": [], "worker_uuid": _UUID_A}]},
                    "consumed": 1,
                    "collected_uuids": [_UUID_A],
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="re-collect as fresh"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert sum(len(records) for records in plan["cache_records"].values()) > 1
        assert not Path(planted["registry"]).exists()
        assert not Path(planted["sidecar"]).exists()
        again = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert again["barrier_ok"] is True, "the seal never sticks"

    def test_value_garbage_partial_authorizes_nothing(self, engaged: Path) -> None:
        """#88R13-1: right keys with extractor-rejected values prove nothing."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps(
                {
                    "cache_records": {
                        "a.py": [
                            {
                                "$report_type": "CallCountersPartial",
                                "worker_uuid": _UUID_A,
                                "truncated": True,
                                "total_calls": "bad",
                                "by_module": {},
                            }
                        ]
                    },
                    "consumed": 1,
                    "collected_uuids": [_UUID_A],
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="re-collect as fresh"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert sum(len(records) for records in plan["cache_records"].values()) > 1
        assert not Path(planted["registry"]).exists()
        assert not Path(planted["sidecar"]).exists()

    def test_corrupt_consumed_count_self_heals(self, engaged: Path) -> None:
        """#88R11-5: the staged count recomputes from the validated union."""
        import warnings

        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        staged_records = {
            "a.py": [
                {
                    "$report_type": "CallCountersPartial",
                    "worker_uuid": _UUID_A,
                    "truncated": True,
                    "total_calls": 0,
                    "by_module": {},
                }
            ]
        }
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps(
                {
                    "cache_records": staged_records,
                    "consumed": 42,
                    "collected_uuids": [_UUID_A],
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="per-uuid evidence still decides"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert plan["cache_records"] == staged_records
        assert plan["consumed"] == 1
        restaged = json.loads(staging.read_text(encoding="utf-8"))
        assert restaged["consumed"] == 1
        assert restaged["collected_uuids"] == [_UUID_A]
        with warnings.catch_warnings(record=True) as record:
            warnings.simplefilter("always")
            again = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert again["barrier_ok"] is True
        assert again["cache_records"] == staged_records
        assert not any("per-uuid evidence still decides" in str(w.message) for w in record)

    def test_unstamped_staged_probe_retained_loud(self, engaged: Path) -> None:
        """#88R10-4c: adoption needs a verifiable writer stamp."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        probe = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=None,
            birth=None,
        )
        with pytest.warns(UserWarning, match="no verifiable writer"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert second["cache_records"] == first["cache_records"]
        assert probe.exists()

    def test_regular_file_hash_contracts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R27-4: fd-verified hashing binds regular files only."""
        import hashlib
        import threading

        plain = tmp_path / "regular.json"
        plain.write_text("{}", encoding="utf-8")
        assert durability._sha256_regular_file_hex(plain) == hashlib.sha256(b"{}").hexdigest()
        assert durability._sha256_regular_file_hex(tmp_path / "gone.json") is None
        assert durability._sha256_regular_file_hex(tmp_path) is None
        real_fstat = os.fstat

        def _flaky_fstat(fd: int) -> Any:
            raise OSError("injected fstat EIO")

        monkeypatch.setattr(os, "fstat", _flaky_fstat)
        assert durability._sha256_regular_file_hex(plain) is None
        monkeypatch.setattr(os, "fstat", real_fstat)
        if sys.platform == "win32":
            return
        fifo = tmp_path / "pipe.tmp-1"
        os.mkfifo(fifo)
        done: list[bool] = []

        def _hash() -> None:
            done.append(durability._sha256_regular_file_hex(fifo) is None)

        worker = threading.Thread(target=_hash, daemon=True)
        worker.start()
        worker.join(timeout=15)
        assert done == [True], "hashing a FIFO returns None instead of blocking"

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO semantics")
    def test_carry_ignores_raced_stat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R27-4: carry never trusts a stat (a swap cannot plant a block)."""
        import stat
        import threading

        fifo = tmp_path / "probe-aaaaaaaa-0-feedface.json.tmp-9"
        os.mkfifo(fifo)

        class _AlwaysRegular:
            st_mode = stat.S_IFREG | 0o644

        def _lying_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
            return _AlwaysRegular()

        monkeypatch.setattr(os, "stat", _lying_stat)
        done: list[bool] = []

        def _carry() -> None:
            done.append(durability._staged_target_carries(fifo, "0" * 64))

        worker = threading.Thread(target=_carry, daemon=True)
        worker.start()
        worker.join(timeout=15)
        assert done == [True], "a stat/open race must not block carry"

    def test_incomplete_discovery_defers_legacy_producer(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R27-2: a withheld legacy orphan defers its producer (no stranding)."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        pid_o, birth_o = _dead_pid_with_birth()
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            pid=pid_o,
            birth=birth_o,
        )
        reg_dir = engaged / durability.REGISTRY_DIRNAME
        real_glob = Path.glob
        real_scandir = os.scandir
        fired: list[str] = []

        def _flaky_glob(self: Path, pattern: Any, *args: Any, **kwargs: Any) -> Any:
            if str(self) == str(reg_dir) and not fired:
                fired.append(str(self))
                return iter([])
            return real_glob(self, pattern, *args, **kwargs)

        def _flaky_scandir(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) == str(reg_dir) and not fired:
                fired.append(str(path))
                raise PermissionError("injected readdir EACCES")
            return real_scandir(path, *args, **kwargs)

        monkeypatch.setattr(Path, "glob", _flaky_glob)
        monkeypatch.setattr(os, "scandir", _flaky_scandir)
        with pytest.warns(UserWarning, match="deferred"):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert fired, "the fault must hit the identity scan"
        assert plan1["barrier_ok"] is True
        assert _UUID_A in plan1["unresolved"]
        assert Path(planted["registry"]).exists()
        assert orphan.exists()
        # Pass 2 healed: parent and orphan collect coherently.
        plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan2["barrier_ok"] is True
        partials = [
            rec
            for rec in plan2["cache_records"]["a.py"]
            if rec["$report_type"] == "CallCountersPartial"
        ]
        assert sum(rec["total_calls"] for rec in partials) == 3
        assert not orphan.exists()

    def test_evolved_cleanup_retry_defers_without_session(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R28-2: evolved cleanup evidence waits for its session authority."""
        import unittest.mock as mock
        import warnings

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
            journal=[{"nodeid": "a.py::t1", "block": _counts_block(4), "receipts": []}],
        )
        marker = engaged / f"probe-consumed-{_UUID_A[:8]}-0-feedface.json"
        pid_m, birth_m = _dead_pid_with_birth()
        marker.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": 0,
                    "counters": [["m", "C_Digest", 0, 1]],
                    "parent_uuid": _UUID_A,
                    "run_id": _RUN,
                    "unit": "a.py",
                    "pid": pid_m,
                    "birth_token": birth_m,
                    "finalized": False,
                }
            ),
            encoding="utf-8",
        )
        prior = _write_jsonl(
            tmp_path / "prior.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(2, fn="C_Digest"),
                    extra={
                        "worker_uuid": _UUID_A,
                        "run_id": _RUN,
                        "receipts": [{"worker_uuid": _UUID_B, "probe_seq": 0}],
                    },
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        parents = {
            str(Path(planted["registry"])),
            str(Path(planted["sidecar"])),
            str(Path(planted["journal"])),
        }
        real_unlink = Path.unlink

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if str(self) in parents:
                raise OSError("injected parent unlink failure")
            return real_unlink(self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _flaky_unlink):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan1["barrier_ok"] is True
        assert plan1["cache_records"] == {}
        assert parents <= set(plan1["cleanup_held"])
        # Pass 2 without the prior: the sidecar evolved and a new
        # finalized orphan landed. Gap fallback would falsely heal;
        # the committed disposition defers for its session instead.
        sidecar = Path(planted["sidecar"])
        with sidecar.open("a", encoding="utf-8") as fh:
            fh.write("\n")
        pid_o, birth_o = _dead_pid_with_birth()
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=1,
            counters=[["m", "C_Digest", 2, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid_o,
            birth=birth_o,
        )
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan2["barrier_ok"] is True
        assert _UUID_A in plan2["unresolved"], "no gap fallback on committed silence"
        assert any("deferred" in str(w.message) for w in seen)
        assert orphan.exists()
        assert sidecar.exists()
        assert not any(rec for rec in plan2["cache_records"].get("a.py", []))
        # Pass 3 with the prior restored: committed reunion converges.
        plan3 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan3["barrier_ok"] is True
        assert _UUID_A not in plan3["unresolved"]

    def test_unreadable_committed_sidecar_defers(self, engaged: Path, tmp_path: Path) -> None:
        """#88R28-2 as amended by #88R33-2: the wait stages, then converges on heal.

        R28-2 held that nothing stages when nothing is decided, but the
        session already decided the route (committed) -- only the fold
        deferred. Staging the wait keeps a later sessionless pass from
        gap-healing committed evidence (#88R32-2).
        """
        import unittest.mock as mock

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
            journal=[{"nodeid": "a.py::t1", "block": _counts_block(4), "receipts": []}],
        )
        prior = _write_jsonl(
            tmp_path / "prior.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(2, fn="C_Digest"),
                    extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        sidecar = Path(planted["sidecar"])
        real_read = Path.read_bytes
        real_unlink = Path.unlink

        def _flaky_read(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self == sidecar:
                raise OSError("injected sidecar unreadable")
            return real_read(self, *args, **kwargs)

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if self == sidecar:
                raise OSError("injected sidecar unlink failure")
            return real_unlink(self, *args, **kwargs)

        staging = engaged / durability.BARRIER_STAGING_FILENAME
        with mock.patch.object(Path, "read_bytes", _flaky_read):
            with mock.patch.object(Path, "unlink", _flaky_unlink):
                with pytest.warns(UserWarning, match="deferred"):
                    plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan1["barrier_ok"] is True
        assert _UUID_A in plan1["unresolved"]
        assert sidecar.exists()
        assert Path(planted["registry"]).exists()
        assert staging.exists(), "the session-authorized wait stages for the retry"
        staged1 = json.loads(staging.read_text(encoding="utf-8"))
        assert staged1["disposition"].get(_UUID_A) == "committed"
        # Healed retry converges through the committed route.
        plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan2["barrier_ok"] is True
        assert _UUID_A not in plan2["unresolved"]
        assert plan2["cache_records"] == {}
        assert not sidecar.exists()
        assert not Path(planted["registry"]).exists()

    def test_stripped_records_never_suppress_collection(self, engaged: Path) -> None:
        """#88R28-1/#88R29-1: recordless legacy staging defers, never suppresses."""
        import hashlib

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        # A staging that claims collection with genuine digests but no
        # records and no disposition (stripped or foreign): byte
        # identity alone must not skip collection.
        targets = []
        for key in ("registry", "sidecar"):
            path = Path(planted[key])
            targets.append(
                {
                    "path": str(path),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                }
            )
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps(
                {
                    "cache_records": {},
                    "consumed": 1,
                    "collected_uuids": [_UUID_A],
                    "cleanup_targets": targets,
                    "skip_held_uuids": [],
                }
            ),
            encoding="utf-8",
        )
        plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        # No silent suppression (the R28-1 loss) and no gap fallback
        # (which would falsely heal committed-legacy evidence): the
        # producer waits for its authorizing session instead.
        assert _UUID_A in plan["unresolved"]
        assert plan["cache_records"] == {}
        assert Path(planted["registry"]).exists()
        assert Path(planted["sidecar"]).exists()
        assert staging.exists(), "deferral preserves staging for the retry"

    def test_proved_absent_paths_skip_prune_and_unlink(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R30-4: proved-absent paths never prune or unlink (late ghosts survive)."""
        import unittest.mock as mock

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        prior = _write_jsonl(
            tmp_path / "prior.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(2, fn="C_Digest"),
                    extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        parents = {str(Path(planted["registry"])), str(Path(planted["sidecar"]))}
        journal = Path(planted["journal"])
        assert not journal.exists()
        real_unlink = Path.unlink

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if str(self) in parents:
                raise OSError("injected parent unlink failure")
            return real_unlink(self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _flaky_unlink):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan1["barrier_ok"] is True
        assert plan1["cache_records"] == {}
        real_path_state = durability._path_state
        real_consume = durability._consume_producer_files
        consuming = False
        ghosted: list[str] = []
        pruned: list[str] = []
        unlinked: list[str] = []
        real_prune = durability._prune_sidecar_tmps
        real_unlink2 = Path.unlink

        def _consume_then_delegate(*args: Any, **kwargs: Any) -> Any:
            nonlocal consuming
            consuming = True
            try:
                return real_consume(*args, **kwargs)
            finally:
                consuming = False

        def _ghost_after_check(path: Path) -> str:
            # Simulate a ghost landing after the consume-time absence
            # check: the check sees "missing" while the bytes exist.
            if consuming and not ghosted and path == journal:
                ghosted.append("journal")
                journal.write_text(
                    '{"nodeid": "x", "block": {}, "receipts": []}\n', encoding="utf-8"
                )
                return "missing"
            return real_path_state(path)

        def _record_prune(path: Path, *args: Any, **kwargs: Any) -> Any:
            pruned.append(str(path))
            return real_prune(path, *args, **kwargs)

        def _record_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            unlinked.append(str(self))
            return real_unlink2(self, *args, **kwargs)

        monkeypatch.setattr(durability, "_consume_producer_files", _consume_then_delegate)
        patch_durability(monkeypatch, "_path_state", _ghost_after_check)
        patch_durability(monkeypatch, "_prune_sidecar_tmps", _record_prune)
        monkeypatch.setattr(Path, "unlink", _record_unlink)
        plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert ghosted == ["journal"]
        assert plan2["barrier_ok"] is True
        assert journal.exists(), "a ghost landing after the proof is never unlinked"
        assert str(journal) not in pruned, "proved-absent paths are never pruned"
        assert str(journal) not in unlinked, "proved-absent paths are never unlinked"

    def test_unreadable_orphan_sidecar_defers_and_reserves(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R29-6 as amended by #88R30-5: an unreadable registryless sidecar
        with no trusted unit refuses admission (never silently skips).

        As amended by #88R44-G1G2: the healed retry holds instead of
        converging -- the orphan's advance publishes nowhere, so the
        committed route withholds (B still resolves; the hold is scoped).
        """
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        pid_b, birth_b = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_B,
            pid=pid_b,
            birth=birth_b,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        pid_o, birth_o = _dead_pid_with_birth()
        marker = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid_o,
            birth=birth_o,
        )
        prior = _write_jsonl(
            tmp_path / "prior.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(2, fn="C_Digest"),
                    extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        real_read_bytes = Path.read_bytes
        blocked = True

        def _flaky_read(self: Path, *args: Any, **kwargs: Any) -> Any:
            if blocked and self == sidecar:
                raise OSError("injected sidecar unreadable")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", _flaky_read)
        with pytest.warns(UserWarning, match="unit unidentifiable; refusing"):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan1["barrier_ok"] is False
        assert _UUID_A in plan1["unresolved"]
        assert sidecar.exists()
        swept = durability.sweep_orphans(
            engaged,
            current_run="run-now",
            collected_runs=frozenset(plan1["collected_runs"]),
            retain_uuids=frozenset(plan1["unresolved"] + plan1["retained_uuids"]),
        )
        assert sidecar.exists(), "sweep keeps deferred evidence"
        assert marker.exists()
        assert swept["removed"] == 0
        # R44-G1G2 (b): the healed retry HOLDS -- the orphan's advance
        # past the recorded version publishes nowhere (no staged cover
        # or witness), so Rev-2 forbids the committed-route convergence.
        import warnings

        blocked = False
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan2["barrier_ok"] is True
        assert _UUID_A in plan2["unresolved"]
        texts = [str(item.message) for item in seen]
        assert any(
            "unproved probe version" in text and "winning publication" in text for text in texts
        ), texts
        assert all(
            rec.get("worker_uuid") != _UUID_A
            for recs in plan2["cache_records"].values()
            for rec in recs
        ), "the hold stages nothing for the unproved producer"
        assert _UUID_B not in plan2["unresolved"], "the hold is scoped: B resolves"
        assert sidecar.exists(), "the held sidecar survives"
        assert marker.exists(), "the held orphan survives"

    def test_strict_retry_holds_replaced_journal(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R30-4: strict retries verify per-path (swaps hold, never delete)."""
        import unittest.mock as mock

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
            journal=[{"nodeid": "a.py::t1", "block": _counts_block(4), "receipts": []}],
        )
        prior = _write_jsonl(
            tmp_path / "prior.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(2, fn="C_Digest"),
                    extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        journal = Path(planted["journal"])
        parents = {
            str(Path(planted["registry"])),
            str(Path(planted["sidecar"])),
            str(journal),
        }
        real_unlink = Path.unlink

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if str(self) in parents:
                raise OSError("injected parent unlink failure")
            return real_unlink(self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _flaky_unlink):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan1["barrier_ok"] is True
        assert plan1["cache_records"] != {}
        real_adopt = durability._adopted_staged_probe_targets
        swapped: list[str] = []

        def _swap_then_delegate(*args: Any, **kwargs: Any) -> Any:
            # Between routing and unlink: plant a new valid window the
            # staged digest never saw.
            if not swapped:
                swapped.append("journal")
                with journal.open("a", encoding="utf-8") as fh:
                    fh.write('{"nodeid": "a.py::t2", "block": {}, "receipts": []}\n')
            return real_adopt(*args, **kwargs)

        monkeypatch.setattr(durability, "_adopted_staged_probe_targets", _swap_then_delegate)
        with pytest.warns(UserWarning, match="changed since adjudication"):
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert swapped == ["journal"]
        assert plan2["barrier_ok"] is True
        assert journal.exists(), "replacement bytes are held, never deleted"
        assert str(journal) in plan2["cleanup_held"]
        assert _UUID_A in plan2["retained_uuids"]

    def test_unreadable_orphan_sidecar_refuses_barrier(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R30-5: an undecidable orphan refuses admission (live unit never eligible)."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            Path(planted["registry"]).unlink()
            sidecar = Path(planted["sidecar"])
            with monkeypatch.context() as m:
                fired = _fault_read_always(m, sidecar)
                with pytest.warns(UserWarning, match="unit unidentifiable; refusing"):
                    plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert fired, "the read fault must engage"
            assert plan["barrier_ok"] is False
            assert _UUID_A in plan["unresolved"]
            assert sidecar.exists(), "undecidable evidence is retained, never consumed"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_unreadable_sidecar_defers_unit_from_registry(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R30-5: a mid-pass registry names the deferred unit (rerun skipped)."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            registry_path = Path(planted["registry"])
            registry_content = registry_path.read_text(encoding="utf-8")
            registry_path.unlink()
            sidecar = Path(planted["sidecar"])
            real_adopt = durability._adopt_orphan_sidecar
            rescued: list[str] = []

            def _rescue_then_delegate(*args: Any, **kwargs: Any) -> Any:
                # A registry landing between the main loop and the
                # orphan adopt: the adopt still defers (the sidecar is
                # unreadable) but the unit resolves from the registry.
                if not rescued:
                    rescued.append("registry")
                    registry_path.write_text(registry_content, encoding="utf-8")
                return real_adopt(*args, **kwargs)

            monkeypatch.setattr(durability, "_adopt_orphan_sidecar", _rescue_then_delegate)
            with monkeypatch.context() as m:
                fired = _fault_read_always(m, sidecar)
                with pytest.warns(UserWarning, match="deferred"):
                    plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert fired, "the read fault must engage"
            assert rescued == ["registry"]
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert plan["skipped_units"] == ["a.py"]
            assert sidecar.exists(), "deferred evidence is retained, never consumed"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_healed_unit_leaves_skipped_while_history_reports(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R30-6: skips derive from this pass; staged losses still report."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc_a = _live_sleeper()
        proc_b = _live_sleeper()
        try:
            birth_a = durability.birth_token_for_pid(proc_a.pid)
            birth_b = durability.birth_token_for_pid(proc_b.pid)
            if birth_a is None or birth_b is None:
                pytest.skip("birth tokens unavailable on this platform")
            _plant_producer(
                engaged,
                uuid=_UUID_A,
                unit="a.py",
                pid=proc_a.pid,
                birth=birth_a,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            _plant_producer(
                engaged,
                uuid=_UUID_B,
                unit="b.py",
                pid=proc_b.pid,
                birth=birth_b,
                in_progress=_counts_block(3, fn="C_Digest"),
            )
            real_birth = durability.birth_token_for_pid
            faulted = {proc_a.pid, proc_b.pid}

            def _faulty_birth(pid: int) -> int | None:
                if pid in faulted:
                    return None
                return real_birth(pid)

            monkeypatch.setattr(durability, "birth_token_for_pid", _faulty_birth)
            with pytest.warns(UserWarning, match="unverifiable|unresolved"):
                plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan1["barrier_ok"] is True
            assert plan1["skipped_units"] == ["a.py", "b.py"]
            proc_a.terminate()
            proc_a.wait(timeout=15)
            faulted.remove(proc_a.pid)
            with pytest.warns(UserWarning, match="unverifiable|unresolved"):
                plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan2["barrier_ok"] is True
            assert _UUID_A not in plan2["unresolved"]
            assert _UUID_B in plan2["unresolved"]
            assert plan2["skipped_units"] == ["b.py"]
            staged = [
                rec
                for rec in plan2["cache_records"]["a.py"]
                if rec.get("end_state") == "unresolved"
            ]
            assert staged, "historical losses still report after the heal"
            assert any(rec.get("total_calls") == 2 for rec in plan2["cache_records"]["a.py"]), (
                "the healed producer's calls recover"
            )
        finally:
            for proc in (proc_a, proc_b):
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=15)

    def test_validated_committed_retry_defers_without_session(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R30-1: staged publication authority never authorizes a sessionless fence.

        As amended by #88R44-G1G2: pass 1 holds instead of staging
        (the unproved route grants no staged authority); pass 2 still
        must not fence without the committed session.
        """
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            pid, _ = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            marker = engaged / f"probe-consumed-{_UUID_A[:8]}-0-feedface.json"
            marker.write_text(
                json.dumps(
                    {
                        "worker_uuid": _UUID_B,
                        "probe_seq": 0,
                        "counters": [["m", "C_Digest", 0, 1]],
                        "parent_uuid": _UUID_A,
                        "run_id": _RUN,
                        "unit": "a.py",
                        "pid": proc.pid,
                        "birth_token": birth,
                    }
                ),
                encoding="utf-8",
            )
            pid_o, birth_o = _dead_pid_with_birth()
            _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=1,
                counters=[["m", "C_Digest", 0, 1]],
                identity=_f2_identity(_UUID_A),
                pid=pid_o,
                birth=birth_o,
            )
            prior = _write_jsonl(
                tmp_path / "prior.jsonl",
                [
                    {"$report_type": "SessionStart"},
                    _marker("a.py", 0),
                    _session_record(
                        pid,
                        _counts_block(2, fn="C_Digest"),
                        extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                    ),
                    {"$report_type": "SessionFinish", "exitstatus": 0},
                ],
            )
            # R44-G1G2 (b): pass 1 HOLDS -- the seq-1 orphan advance is
            # unproved (no staged cover or witness), so no claim-only
            # partial stages; the missing-session guard still owns pass 2.
            import warnings

            with warnings.catch_warnings(record=True) as seen:
                warnings.simplefilter("always")
                plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
            assert plan1["barrier_ok"] is True
            assert proc.poll() is None, "pass 1 keeps the live writer"
            assert _UUID_A in plan1["unresolved"]
            assert plan1["cache_records"].get("a.py", []) == [], (
                "pass 1 stages no claim-only partial on the unproved route"
            )
            texts = [str(item.message) for item in seen]
            assert any(
                "unproved probe version" in text and "winning publication" in text for text in texts
            ), texts
            # Pass 2 without the prior: staged publication authority
            # must not bypass the missing-session guard into a fence.
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan2["barrier_ok"] is True
            assert _UUID_A in plan2["unresolved"]
            assert proc.poll() is None, "no SIGKILL without the committed session"
            assert marker.exists()
            assert Path(planted["registry"]).exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_validated_committed_orphan_retry_defers_without_session(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R30-1: the registryless retry waits for its session too.

        As amended by #88R44-G1G2: pass 1 holds instead of staging
        (the unproved route grants no staged authority); pass 2 still
        must not fence without the committed session.
        """
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            pid, _ = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            Path(planted["registry"]).unlink()
            marker = engaged / f"probe-consumed-{_UUID_A[:8]}-0-feedface.json"
            marker.write_text(
                json.dumps(
                    {
                        "worker_uuid": _UUID_B,
                        "probe_seq": 0,
                        "counters": [["m", "C_Digest", 0, 1]],
                        "parent_uuid": _UUID_A,
                        "run_id": _RUN,
                        "unit": "a.py",
                        "pid": proc.pid,
                        "birth_token": birth,
                    }
                ),
                encoding="utf-8",
            )
            pid_o, birth_o = _dead_pid_with_birth()
            _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=1,
                counters=[["m", "C_Digest", 0, 1]],
                identity=_f2_identity(_UUID_A),
                pid=pid_o,
                birth=birth_o,
            )
            prior = _write_jsonl(
                tmp_path / "prior.jsonl",
                [
                    {"$report_type": "SessionStart"},
                    _marker("a.py", 0),
                    _session_record(
                        pid,
                        _counts_block(2, fn="C_Digest"),
                        extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                    ),
                    {"$report_type": "SessionFinish", "exitstatus": 0},
                ],
            )
            # R44-G1G2 (b): pass 1 HOLDS -- the seq-1 orphan advance is
            # unproved (no staged cover or witness), so no claim-only
            # partial stages; the missing-session guard still owns pass 2.
            import warnings

            with warnings.catch_warnings(record=True) as seen:
                warnings.simplefilter("always")
                plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
            assert plan1["barrier_ok"] is True
            assert proc.poll() is None, "pass 1 keeps the live writer"
            assert _UUID_A in plan1["unresolved"]
            assert plan1["cache_records"].get("a.py", []) == [], (
                "pass 1 stages no claim-only partial on the unproved route"
            )
            texts = [str(item.message) for item in seen]
            assert any(
                "unproved probe version" in text and "winning publication" in text for text in texts
            ), texts
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan2["barrier_ok"] is True
            assert _UUID_A in plan2["unresolved"]
            assert proc.poll() is None, "no SIGKILL without the committed session"
            assert marker.exists()
            assert Path(planted["sidecar"]).exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_strict_retry_holds_replaced_registry(self, engaged: Path, tmp_path: Path) -> None:
        """#88R30-4/I1: an evolved registry holds on strict retry (never silently consumed)."""
        import unittest.mock as mock

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        prior = _write_jsonl(
            tmp_path / "prior.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(2, fn="C_Digest"),
                    extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        registry = Path(planted["registry"])
        sidecar = Path(planted["sidecar"])
        parents = {str(registry), str(sidecar)}
        real_unlink = Path.unlink

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if str(self) in parents:
                raise OSError("injected parent unlink failure")
            return real_unlink(self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _flaky_unlink):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan1["barrier_ok"] is True
        assert plan1["cache_records"] == {}
        staging_path = engaged / durability.BARRIER_STAGING_FILENAME
        assert staging_path.exists(), "cleanup-pending staging records the retry"
        content = json.loads(registry.read_text(encoding="utf-8"))
        content["timestamp"] = 9999.0
        registry.write_text(json.dumps(content), encoding="utf-8")
        with pytest.warns(UserWarning, match="changed since adjudication"):
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan2["barrier_ok"] is True
        assert registry.exists(), "replacement bytes are held, never deleted"
        assert str(registry) in plan2["cleanup_held"]
        assert _UUID_A in plan2["retained_uuids"]

    def test_strict_retry_holds_replaced_sidecar_registryless(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R30-4/I1: an evolved sidecar holds on the registryless strict retry."""
        import unittest.mock as mock

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        prior = _write_jsonl(
            tmp_path / "prior.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(2, fn="C_Digest"),
                    extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        real_unlink = Path.unlink

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if self == sidecar:
                raise OSError("injected sidecar unlink failure")
            return real_unlink(self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _flaky_unlink):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan1["barrier_ok"] is True
        assert plan1["cache_records"] == {}
        staging_path = engaged / durability.BARRIER_STAGING_FILENAME
        assert staging_path.exists(), "cleanup-pending staging records the retry"
        content = json.loads(sidecar.read_text(encoding="utf-8"))
        content["in_progress"] = _counts_block(9, fn="C_Finalize")
        sidecar.write_text(json.dumps(content), encoding="utf-8")
        with pytest.warns(UserWarning, match="changed since adjudication"):
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan2["barrier_ok"] is True
        assert sidecar.exists(), "replacement bytes are held, never deleted"
        assert str(sidecar) in plan2["cleanup_held"]
        assert _UUID_A in plan2["retained_uuids"]

    def test_strict_retry_holds_never_staged_ghost(self, engaged: Path, tmp_path: Path) -> None:
        """#88R30-4/I2: a ghost under digested staging holds (never legacy-consumed)."""
        import unittest.mock as mock

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        prior = _write_jsonl(
            tmp_path / "prior.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(2, fn="C_Digest"),
                    extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        registry = Path(planted["registry"])
        sidecar = Path(planted["sidecar"])
        journal = Path(planted["journal"])
        assert not journal.exists()
        parents = {str(registry), str(sidecar)}
        real_unlink = Path.unlink

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if str(self) in parents:
                raise OSError("injected parent unlink failure")
            return real_unlink(self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _flaky_unlink):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan1["barrier_ok"] is True
        assert plan1["cache_records"] == {}
        journal.write_text('{"nodeid": "x", "block": {}, "receipts": []}\n', encoding="utf-8")
        with pytest.warns(UserWarning, match="never staged; held"):
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan2["barrier_ok"] is True
        assert journal.exists(), "an unstaged ghost is held, never consumed"
        assert str(journal) in plan2["cleanup_held"]
        assert registry.exists() and sidecar.exists(), "the ghost pins its family"
        assert _UUID_A in plan2["retained_uuids"]
        swept = durability.sweep_orphans(
            engaged,
            current_run="run-now",
            collected_runs=frozenset(plan2["collected_runs"]),
            retain_uuids=frozenset(plan2["unresolved"] + plan2["retained_uuids"]),
        )
        assert swept["removed"] == 0
        assert journal.exists(), "sweep keeps the held ghost family"
        with pytest.warns(UserWarning, match="never staged; held"):
            plan3 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan3["barrier_ok"] is True
        assert journal.exists(), "retries re-hold the ghost"
        assert str(journal) in plan3["cleanup_held"]
        assert registry.exists() and sidecar.exists()

    def test_unreadable_registry_defers_live_unit_from_sidecar(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R31-I3: an unreadable registry defers its live unit via the sidecar."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            registry = Path(planted["registry"])
            with monkeypatch.context() as m:
                fired = _fault_read_always(m, registry)
                with pytest.warns(UserWarning, match="unit resolved from sidecar"):
                    plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert fired, "the read fault must engage"
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert plan["skipped_units"] == ["a.py"]
            assert plan["skipped_live"] == ["a.py"]
            assert proc.poll() is None, "deferral never fences"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_unreadable_registry_and_sidecar_refuses(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R31-I3: no trusted unit anywhere refuses admission."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            registry = Path(planted["registry"])
            sidecar = Path(planted["sidecar"])
            with monkeypatch.context() as m:
                fired_reg = _fault_read_always(m, registry)
                fired_car = _fault_read_always(m, sidecar)
                with pytest.warns(UserWarning, match="unit unidentifiable; refusing"):
                    plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert fired_reg and fired_car, "both read faults must engage"
            assert plan["barrier_ok"] is False
            assert _UUID_A in plan["unresolved"]
            assert registry.exists() and sidecar.exists()
            assert proc.poll() is None, "refusal never fences"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_torn_registry_defers_live_unit_from_sidecar(self, engaged: Path) -> None:
        """#88R31-I3: a torn registry shielding a live sidecar defers its unit."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            Path(planted["registry"]).write_text("{torn", encoding="utf-8")
            with pytest.warns(UserWarning, match="unit resolved from sidecar"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert plan["skipped_units"] == ["a.py"]
            assert proc.poll() is None, "deferral never fences"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_unreadable_registry_dead_producer_refuses(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R31-4: death behind an unreadable registry is unverifiable; refuse.

        Overrules the R31-I3 fail-open wait: the authoritative liveness
        record is hidden, so a live producer with stale sidecars is
        indistinguishable from a dead one -- waiting silently leaves
        the live unit eligible to rerun.
        """
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        registry = Path(planted["registry"])
        sidecar = Path(planted["sidecar"])
        with monkeypatch.context() as m:
            fired = _fault_read_always(m, registry)
            with pytest.warns(UserWarning, match="unit unidentifiable; refusing"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert fired, "the read fault must engage"
        assert plan["barrier_ok"] is False
        assert _UUID_A in plan["unresolved"]
        assert plan["skipped_units"] == []
        assert registry.exists() and sidecar.exists()

    @pytest.mark.parametrize("faults", [1, 2])
    def test_transient_registry_fault_heals_and_processes(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch, faults: int
    ) -> None:
        """#88R31-4: a transient registry fault retries; the producer is never silently skipped."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            registry = Path(planted["registry"])
            Path(planted["sidecar"]).unlink()
            real_read_bytes = Path.read_bytes
            attempts: list[str] = []

            def _flaky_first(self: Path, *args: Any, **kwargs: Any) -> bytes:
                if str(self) == str(registry) and len(attempts) < faults:
                    attempts.append("fault")
                    raise PermissionError("injected transient EACCES")
                return real_read_bytes(self, *args, **kwargs)

            monkeypatch.setattr(Path, "read_bytes", _flaky_first)
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert attempts == ["fault"] * faults, "the transient fault must engage"
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["fenced"], "the healed producer is processed, never skipped"
            assert proc.poll() is not None, "a live producer is fenced"
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)

    def test_unreadable_registry_ignores_foreign_and_stale_sidecars(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R31-4: impersonating sidecars never supply the deferred unit; refuse."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        registry = Path(planted["registry"])
        Path(planted["sidecar"]).unlink()
        proc = _live_sleeper()
        try:
            live_birth = durability.birth_token_for_pid(proc.pid)
            (engaged / f"{_UUID_A}-aaa.partial.json").write_text(
                json.dumps(
                    {
                        "worker_uuid": _UUID_A,
                        "unit": "b.py",
                        "pid": pid,
                        "birth_token": 424243,
                        "run_id": _RUN,
                    }
                ),
                encoding="utf-8",
            )
            (engaged / f"{_UUID_A}-zzz.partial.json").write_text(
                json.dumps(
                    {
                        "worker_uuid": "f" * 32,
                        "unit": "x.py",
                        "pid": proc.pid,
                        "birth_token": live_birth,
                        "run_id": _RUN,
                    }
                ),
                encoding="utf-8",
            )
            with monkeypatch.context() as m:
                fired = _fault_read_always(m, registry)
                with pytest.warns(UserWarning, match="unit unidentifiable; refusing"):
                    plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert fired, "the read fault must engage"
            assert plan["barrier_ok"] is False
            assert _UUID_A in plan["unresolved"]
            assert plan["skipped_units"] == [], "no misdirected deferral"
            assert proc.poll() is None, "refusal never fences"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_torn_registry_with_only_foreign_sidecar_refuses(self, engaged: Path) -> None:
        """#88R31-4: a torn registry with no attributable sidecar refuses."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).write_text("{torn", encoding="utf-8")
        Path(planted["sidecar"]).unlink()
        proc = _live_sleeper()
        try:
            live_birth = durability.birth_token_for_pid(proc.pid)
            (engaged / f"{_UUID_A}-m.partial.json").write_text(
                json.dumps(
                    {
                        "worker_uuid": "f" * 32,
                        "unit": "x.py",
                        "pid": proc.pid,
                        "birth_token": live_birth,
                        "run_id": _RUN,
                    }
                ),
                encoding="utf-8",
            )
            with pytest.warns(UserWarning, match="unit unidentifiable; refusing"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is False
            assert _UUID_A in plan["unresolved"]
            assert proc.poll() is None, "refusal never fences"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_unreadable_registry_vetoes_split_live_evidence(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R32-3: an unreadable sidecar vetoes a live unit from elsewhere; refuse.

        The orphan loop would refuse anyway (the hidden sidecar is
        unreadable), so the veto itself is pinned on the I3 voice: no
        misdirected "resolved from sidecar" deferral may fire.
        """
        import warnings

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        registry = Path(planted["registry"])
        hidden = Path(planted["sidecar"])
        proc = _live_sleeper()
        try:
            live_birth = durability.birth_token_for_pid(proc.pid)
            (engaged / f"{_UUID_A}-zzz.partial.json").write_text(
                json.dumps(
                    {
                        "worker_uuid": _UUID_A,
                        "unit": "b.py",
                        "pid": proc.pid,
                        "birth_token": live_birth,
                        "run_id": _RUN,
                    }
                ),
                encoding="utf-8",
            )
            with monkeypatch.context() as m:
                fired_reg = _fault_read_always(m, registry)
                fired_hidden = _fault_read_always(m, hidden)
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always")
                    plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert fired_reg and fired_hidden, "both read faults must engage"
            texts = [str(item.message) for item in caught]
            assert any("unit unidentifiable; refusing" in text for text in texts)
            assert not any("unit resolved from sidecar" in text for text in texts), (
                "the split evidence vetoes the narration; no misdirected deferral"
            )
            assert plan["barrier_ok"] is False
            assert _UUID_A in plan["unresolved"]
            assert plan["skipped_units"] == []
            assert proc.poll() is None, "refusal never fences"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_unreadable_registry_vetoes_unitless_live_evidence(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R32-3: a unit-less live sidecar vetoes a unit from elsewhere; refuse."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        registry = Path(planted["registry"])
        unitless = Path(planted["sidecar"])
        proc_a = _live_sleeper()
        proc_b = _live_sleeper()
        try:
            birth_a = durability.birth_token_for_pid(proc_a.pid)
            content = json.loads(unitless.read_text(encoding="utf-8"))
            content.pop("unit", None)
            content["pid"] = proc_a.pid
            content["birth_token"] = birth_a
            unitless.write_text(json.dumps(content), encoding="utf-8")
            birth_b = durability.birth_token_for_pid(proc_b.pid)
            (engaged / f"{_UUID_A}-zzz.partial.json").write_text(
                json.dumps(
                    {
                        "worker_uuid": _UUID_A,
                        "unit": "b.py",
                        "pid": proc_b.pid,
                        "birth_token": birth_b,
                        "run_id": _RUN,
                    }
                ),
                encoding="utf-8",
            )
            with monkeypatch.context() as m:
                fired = _fault_read_always(m, registry)
                with pytest.warns(UserWarning, match="unit unidentifiable; refusing"):
                    plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert fired, "the read fault must engage"
            assert plan["barrier_ok"] is False
            assert _UUID_A in plan["unresolved"]
            assert plan["skipped_units"] == [], "no misdirected deferral"
            assert proc_a.poll() is None and proc_b.poll() is None
        finally:
            proc_a.terminate()
            proc_a.wait(timeout=15)
            proc_b.terminate()
            proc_b.wait(timeout=15)

    def test_torn_registry_with_pidless_sidecar_refuses(self, engaged: Path) -> None:
        """#88R32-3: a pid-less sidecar is undecidable; never published as dead."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).write_text("{torn", encoding="utf-8")
        sidecar = Path(planted["sidecar"])
        content = json.loads(sidecar.read_text(encoding="utf-8"))
        content.pop("pid", None)
        content.pop("birth_token", None)
        sidecar.write_text(json.dumps(content), encoding="utf-8")
        proc = _live_sleeper()
        try:
            with pytest.warns(UserWarning, match="unit unidentifiable; refusing"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is False
            assert _UUID_A in plan["unresolved"]
            assert sidecar.exists(), "undecidable evidence is retained, never consumed"
            for records in plan["cache_records"].values():
                assert all(rec.get("total_calls", 0) != 2 for rec in records), (
                    "undecidable calls never publish"
                )
            assert proc.poll() is None, "refusal never fences"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_bare_basename_launch_never_fences(self, engaged: Path) -> None:
        """#88R36-1: a bare-basename launch is hold-only evidence for fences."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            dead, _ = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=dead,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            slot = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, pid=None, birth=None)
            sidecar_path = Path(planted["sidecar"])
            payload = json.loads(sidecar_path.read_text(encoding="utf-8"))
            payload["spawned_children"] = [
                {"probe_seq": 0, "slot": slot.name, "pid": proc.pid, "birth_token": birth}
            ]
            sidecar_path.write_text(json.dumps(payload), encoding="utf-8")
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert slot.exists()
            assert proc.poll() is None, "a bare basename never authorizes a fence"
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)

    def test_regular_file_hash_matches_read_bytes_with_crlf(self, tmp_path: Path) -> None:
        """#88R31-WIN3: fd-verified hashing reads binary (no CRLF translation)."""
        target = tmp_path / "victim.windows.jsonl"
        target.write_bytes(b'{"a": 1}\r\n{"b": 2}\r\n')
        import hashlib

        assert (
            durability._sha256_regular_file_hex(target)
            == hashlib.sha256(target.read_bytes()).hexdigest()
        )

    def test_strict_retry_never_stages_ghost_exhibits(self, engaged: Path, tmp_path: Path) -> None:
        """#88R31-1: ghost exhibits never stage, and pin their family."""
        import unittest.mock as mock

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        sidecar = Path(planted["sidecar"])
        sidecar.unlink()
        prior = _write_jsonl(
            tmp_path / "prior.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(2, fn="C_Digest"),
                    extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        registry = Path(planted["registry"])
        real_unlink = Path.unlink

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if self == registry:
                raise OSError("injected registry unlink failure")
            return real_unlink(self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _flaky_unlink):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan1["barrier_ok"] is True
        assert registry.exists(), "pass 1 holds the registry for retry"
        ghost = {
            "worker_uuid": _UUID_A,
            "run_id": _RUN,
            "unit": "a.py",
            "attempt": 0,
            "pid": pid,
            "role": "unit",
            "timestamp": 1234.5,
            "sidecar": str(sidecar),
            "birth_token": 424243,
            "isolation": "file",
            "journal_seq": 0,
            "in_progress": _counts_block(7, fn="C_Digest"),
        }
        sidecar.write_text(json.dumps(ghost), encoding="utf-8")
        staging_path = engaged / durability.BARRIER_STAGING_FILENAME
        with pytest.warns(UserWarning, match="never staged; held"):
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan2["barrier_ok"] is True
        assert sidecar.exists(), "the ghost is held, never consumed"
        assert str(sidecar) in plan2["cleanup_held"]
        assert registry.exists(), "the ghost pins its family"
        staged2 = json.loads(staging_path.read_text(encoding="utf-8"))
        staged_paths = {target["path"] for target in staged2["cleanup_targets"]}
        assert str(sidecar) not in staged_paths, "ghost exhibits never stage"
        with pytest.warns(UserWarning, match="never staged; held"):
            plan3 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan3["barrier_ok"] is True
        assert sidecar.exists(), "retries re-hold the ghost, never consume it"
        assert str(sidecar) in plan3["cleanup_held"]
        assert registry.exists()
        for records in plan3["cache_records"].values():
            assert all(rec.get("total_calls", 0) != 7 for rec in records), (
                "unadjudicated calls never publish"
            )

    def test_proved_absent_ghost_pins_family_and_never_stages(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R32-1: a ghost landing after the absence proof holds its family unstaged."""
        import unittest.mock as mock

        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        sidecar = Path(planted["sidecar"])
        sidecar.unlink()
        prior = _write_jsonl(
            tmp_path / "prior.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                _session_record(
                    pid,
                    _counts_block(2, fn="C_Digest"),
                    extra={"worker_uuid": _UUID_A, "run_id": _RUN},
                ),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        registry = Path(planted["registry"])
        real_unlink = Path.unlink

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if self == registry:
                raise OSError("injected registry unlink failure")
            return real_unlink(self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _flaky_unlink):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan1["barrier_ok"] is True
        assert registry.exists(), "pass 1 holds the registry for retry"
        ghost = {
            "worker_uuid": _UUID_A,
            "run_id": _RUN,
            "unit": "a.py",
            "attempt": 0,
            "pid": pid,
            "role": "unit",
            "timestamp": 1234.5,
            "sidecar": str(sidecar),
            "birth_token": 424243,
            "isolation": "file",
            "journal_seq": 0,
            "in_progress": _counts_block(7, fn="C_Digest"),
        }
        real_verify = durability._verify_strict_retry_files
        planted_late: list[str] = []

        def _plant_after_absence(*args: Any, **kwargs: Any) -> Any:
            result = real_verify(*args, **kwargs)
            if str(sidecar) in result[2] and not planted_late:
                sidecar.write_text(json.dumps(ghost), encoding="utf-8")
                planted_late.append("ghost")
            return result

        staging_path = engaged / durability.BARRIER_STAGING_FILENAME
        with patch_durability_object(
            durability, "_verify_strict_retry_files", _plant_after_absence
        ):
            with pytest.warns(UserWarning, match="appeared after being proved absent"):
                plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert planted_late == ["ghost"], "the ghost must land after the proof"
        assert plan2["barrier_ok"] is True
        assert sidecar.exists(), "the ghost is held, never consumed"
        assert str(sidecar) in plan2["cleanup_held"]
        assert registry.exists(), "the proved-absent hold pins its family"
        staged2 = json.loads(staging_path.read_text(encoding="utf-8"))
        staged_paths = {target["path"] for target in staged2["cleanup_targets"]}
        assert str(sidecar) not in staged_paths, "proved-absent exhibits never stage"
        with pytest.warns(UserWarning, match="never staged; held"):
            plan3 = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan3["barrier_ok"] is True
        assert sidecar.exists(), "the retry re-holds the ghost as unstaged"
        assert str(sidecar) in plan3["cleanup_held"]
        assert registry.exists()
        for records in plan3["cache_records"].values():
            assert all(rec.get("total_calls", 0) != 7 for rec in records), (
                "unadjudicated calls never publish"
            )

    def test_incomplete_discovery_withholds_legacy_attribution(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R26-2/#88R27-2: a faulted scan defers instead of misattributing."""
        uuid_b = "aaaaaaaa" + "b" * 24
        pid_a, birth_a = _dead_pid_with_birth()
        planted_a = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid_a,
            birth=birth_a,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        pid_b, birth_b = _dead_pid_with_birth()
        planted_b = _plant_producer(
            engaged,
            uuid=uuid_b,
            pid=pid_b,
            birth=birth_b,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted_b["sidecar"]).unlink(missing_ok=True)
        Path(planted_b["journal"]).unlink(missing_ok=True)
        pid_o, birth_o = _dead_pid_with_birth()
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=uuid_b,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            pid=pid_o,
            birth=birth_o,
        )
        reg_dir = engaged / durability.REGISTRY_DIRNAME
        real_glob = Path.glob
        real_scandir = os.scandir
        fired: list[str] = []

        def _flaky_glob(self: Path, pattern: Any, *args: Any, **kwargs: Any) -> Any:
            # A readdir EACCES inside glob yields [] (proven against a
            # chmod-000 dir: glob swallows, iterdir raises). Fault the
            # identity scan's listing once, whichever lister it uses;
            # the main inventory still sees the healed dir.
            if str(self) == str(reg_dir) and not fired:
                fired.append(str(self))
                return iter([])
            return real_glob(self, pattern, *args, **kwargs)

        def _flaky_scandir(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) == str(reg_dir) and not fired:
                fired.append(str(path))
                raise PermissionError("injected readdir EACCES")
            return real_scandir(path, *args, **kwargs)

        monkeypatch.setattr(Path, "glob", _flaky_glob)
        monkeypatch.setattr(os, "scandir", _flaky_scandir)
        with pytest.warns(UserWarning, match="ambiguous|incomplete|deferred"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert fired, "the fault must hit the identity scan"
        assert plan["barrier_ok"] is True
        assert _UUID_A in plan["unresolved"], "withhold-then-publish would strand"
        assert orphan.exists(), "no attribution on incomplete discovery"
        assert Path(planted_a["registry"]).exists()
        # Healed retry: the true prefix collision still withholds B's
        # orphan from A, but A itself collects and converges. Both
        # collider registries pin as ambiguity evidence (#88R44-[A]r4):
        # consuming either would let a later retry resolve the held
        # orphan as a false unique match.
        plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan2["barrier_ok"] is True
        partials = [
            rec
            for rec in plan2["cache_records"]["a.py"]
            if rec["$report_type"] == "CallCountersPartial"
        ]
        assert sum(rec["total_calls"] for rec in partials) == 2
        assert Path(planted_a["registry"]).exists(), "A's registry pins while held"
        assert Path(planted_b["registry"]).exists(), "B's registry pins while held"
        assert orphan.exists()

    def test_evolved_listed_slot_retained(self, engaged: Path) -> None:
        """#88R11-6: a listed slot that changed since staging never adopts."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        probe = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        assert not probe.exists(), "unheld targets converge immediately"
        evolved = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 9]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        with pytest.warns(UserWarning, match="not a staged cleanup target"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert second["cache_records"] == first["cache_records"]
        assert evolved.exists(), "evolved bytes void the staged digest"

    def test_torn_marker_hold_blocks_same_seq_heal(self, engaged: Path, tmp_path: Path) -> None:
        """#88R20-2: an undecidable marker's hold blocks its seq conservatively."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows = [["m", "C_Digest", 0, 1]]
        torn = engaged / f"probe-consumed-{_UUID_A[:8]}-0-tttt4444.json"
        torn.write_text("{torn", encoding="utf-8")
        slot_t = engaged / f"probe-{_UUID_A[:8]}-0-tttt4444.json"
        tmp = _plant_probe_tmp(slot_t, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        clean_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            nonce="cccc3333",
            counters=[list(row) for row in rows],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        clean = clean_src.with_name(clean_src.name.replace("probe-", "probe-consumed-", 1))
        clean_src.rename(clean)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="unresolved rewrite"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert clean.exists(), "the unknown receipt may be this one"
        assert torn.exists(), "the unadjudicated tmp holds its marker"
        assert tmp.exists()
        assert Path(planted["registry"]).exists()

    def test_garbage_rows_break_coherence(self, engaged: Path, tmp_path: Path) -> None:
        """#88R21-6: malformed rows never read as an empty snapshot."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        empty_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            nonce="aaaa1111",
            counters=[],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        empty = empty_src.with_name(empty_src.name.replace("probe-", "probe-consumed-", 1))
        empty_src.rename(empty)
        midrun = json.loads(empty.read_text(encoding="utf-8"))
        midrun["finalized"] = False
        empty.write_text(json.dumps(midrun), encoding="utf-8")
        garbage_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            nonce="bbbb2222",
            counters=[["m", "C_Digest", 0, True]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        garbage = garbage_src.with_name(garbage_src.name.replace("probe-", "probe-consumed-", 1))
        garbage_src.rename(garbage)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="contradictory"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert empty.exists()
        assert garbage.exists()
        assert Path(planted["registry"]).exists()

    def test_garbage_baseline_blocks_suppression_heal(self, engaged: Path, tmp_path: Path) -> None:
        """#88R22-6: corrupt baselines wait instead of proving recovery."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows = [["m", "C_Digest", 0, 1]]
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        baseline = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows] + [["m", "C_Digest", 0, True]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="malformed"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert marker.exists()
        assert baseline.exists(), "the corrupt baseline waits for forensics"
        assert Path(planted["registry"]).exists()

    def test_garbage_tmp_rewrite_is_refused(self, engaged: Path, tmp_path: Path) -> None:
        """#88R22-6: malformed rewrites never replay into proof."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows = [["m", "C_Digest", 0, 1]]
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        tmp = _plant_probe_tmp(
            orphan,
            _probe_tmp_payload(
                _UUID_B, 0, [list(row) for row in rows] + [["m", "C_Digest", 0, True]]
            ),
        )
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="malformed"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert marker.exists(), "the refused rewrite blocks the reconcile"
        assert orphan.exists(), "the refused rewrite holds its baseline"
        assert tmp.exists()
        assert Path(planted["registry"]).exists()

    def test_malformed_scalar_breaks_coherence(self, engaged: Path, tmp_path: Path) -> None:
        """#88R22-6: loss-scalar validity joins the coherence fingerprint."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        clean_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            nonce="aaaa1111",
            counters=[],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        clean = clean_src.with_name(clean_src.name.replace("probe-", "probe-consumed-", 1))
        clean_src.rename(clean)
        midrun = json.loads(clean.read_text(encoding="utf-8"))
        midrun["finalized"] = False
        clean.write_text(json.dumps(midrun), encoding="utf-8")
        dirty_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            nonce="bbbb2222",
            counters=[],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        dirty = dirty_src.with_name(dirty_src.name.replace("probe-", "probe-consumed-", 1))
        dirty_src.rename(dirty)
        payload = json.loads(dirty.read_text(encoding="utf-8"))
        payload["probes_lost"] = True
        dirty.write_text(json.dumps(payload), encoding="utf-8")
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="contradictory"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert clean.exists()
        assert dirty.exists()
        assert Path(planted["registry"]).exists()

    def test_direct_heal_rechecks_evidence_validity(self, engaged: Path, tmp_path: Path) -> None:
        """#88R23-5: replay-discovered garbage stops a direct heal too."""
        pid, _ = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows = [["m", "C_Digest", 0, 1]]
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        baseline = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        assert baseline == slot
        # A garbage-only rewrite tmp: unparseable rows never hold the
        # marker turn (they carry no returns), so the marker goes
        # direct -- but the orphan loop's replay refuses the tmp and
        # dirties the receipt before finalization runs.
        _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, True]]))
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        with pytest.warns(UserWarning, match="malformed evidence"):
            durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
            )
        assert marker.exists(), "a dirtied receipt must not heal direct"

    def test_rewrite_tmp_mistyped_scalar_refuses_replay(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R23-5: a tmp with a corrupt loss scalar replays nothing."""
        pid, _ = _dead_pid_with_birth()
        parent_block = _counts_block(3, fn="C_Digest")
        parent_block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]["by_rv"] = {
            "0": {"name": "CKR_OK", "count": 2}
        }
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=parent_block,
        )
        rows = [["m", "C_Digest", None, 1]]
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        baseline = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        assert baseline == slot
        # Rows identical to the baseline (no advancement, so no
        # rewrite hold) but a mistyped loss scalar: the tmp is corrupt,
        # so it must refuse like garbage rows instead of replaying
        # silently while its scalar drops.
        tmp_payload = _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows])
        tmp_payload["probes_lost"] = True
        _plant_probe_tmp(slot, tmp_payload)
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        with pytest.warns(UserWarning, match="malformed"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
            )
        assert marker.exists(), "a scalar-tainted tmp must not authorize a heal"
        for rec in records:
            if rec.get("$report_type") == "CallCountersPartial":
                assert rec.get("in_flight") == [
                    {"module": "m", "bucket": "test", "fn": "C_Digest", "count": 1}
                ], "refused rows stay pending, never adopted"

    def test_producer_tmp_mistyped_scalar_flags_conflict(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R23-5: a producer tmp with a corrupt scalar replays nothing."""
        pid, birth = _dead_pid_with_birth()
        parent_block = _counts_block(3, fn="C_Digest")
        parent_block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]["by_rv"] = {
            "0": {"name": "CKR_OK", "count": 2}
        }
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=parent_block,
        )
        advanced = _counts_block(3, fn="C_Digest")
        tmp_payload = _tmp_payload(_UUID_A, advanced, pid=pid)
        tmp_payload["probes_lost"] = True
        _plant_tmp(Path(planted["sidecar"]), tmp_payload)
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        with pytest.warns(UserWarning, match="malformed loss scalar"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
            )
        lost = [rec for rec in records if rec.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "conflict", "tainted replay flags conflict"
        partials = [rec for rec in records if rec.get("$report_type") == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["in_flight"] == [
            {"module": "m", "bucket": "test", "fn": "C_Digest", "count": 1}
        ], "committed wins; the tmp's returns stay pending"

    def test_malformed_skip_held_degrades_loudly(self, engaged: Path) -> None:
        """#88R14-1: corrupt skip-holds are not trusted (loud empty)."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps(
                {
                    "cache_records": {
                        "a.py": [
                            {
                                "$report_type": "CallCountersPartial",
                                "worker_uuid": _UUID_A,
                                "truncated": True,
                                "total_calls": 0,
                                "by_module": {},
                            }
                        ]
                    },
                    "consumed": 1,
                    "collected_uuids": [_UUID_A],
                    "cleanup_targets": [],
                    "skip_held_uuids": "garbage",
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="malformed skip_held_uuids"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert not Path(planted["registry"]).exists(), "empty hold skips adopt"
        assert not Path(planted["sidecar"]).exists()

    def test_malformed_cleanup_targets_disable_adoption(self, engaged: Path) -> None:
        """#88R11-6: malformed targets fail closed with a loud warning."""
        pid, birth = _dead_pid_with_birth()
        probe = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        staging = engaged / durability.BARRIER_STAGING_FILENAME
        staging.write_text(
            json.dumps(
                {
                    "cache_records": {
                        "a.py": [
                            {
                                "$report_type": "CallCountersPartial",
                                "worker_uuid": _UUID_A,
                                "truncated": True,
                                "total_calls": 0,
                                "by_module": {},
                            }
                        ]
                    },
                    "consumed": 1,
                    "collected_uuids": [_UUID_A],
                    "cleanup_targets": "garbage",
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="malformed cleanup_targets"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert probe.exists()

    def test_deep_json_reads_as_torn(self, engaged: Path) -> None:
        """#88R4-REG2: decoder-limit nesting never escapes evidence reads."""
        engaged.mkdir(parents=True, exist_ok=True)
        deep = "[" * 100_000 + "]" * 100_000
        victim = engaged / "deep.json"
        victim.write_text(deep, encoding="utf-8")
        assert durability.read_json_file(victim) is None
        assert durability._read_json_evidence(victim) == ("torn", None)
        assert durability._parse_registry_content(f"{_UUID_A}.json", deep) is None

    def test_deep_json_tmp_pruned_as_torn(self, engaged: Path) -> None:
        """#88R4-REG2: decoder-limit nesting never escapes tmp pruning."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
        )
        sidecar = Path(planted["sidecar"])
        deep = "[" * 100_000 + "]" * 100_000
        tmp = _plant_tmp(sidecar, None, raw=deep)
        removed, retained, hold = durability._prune_sidecar_tmps(sidecar, root=engaged)
        assert (removed, retained, hold) == (1, 0, False)
        assert not tmp.exists()

    def test_deep_json_journal_line_skipped(self, engaged: Path) -> None:
        """#88R4-REG2: a decoder-limit journal window reads as torn."""
        pid, birth = _dead_pid_with_birth()
        deep = "[" * 100_000 + "]" * 100_000
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(1, fn="C_Digest"),
        )
        journal = Path(planted["journal"])
        journal.write_text(deep + "\n", encoding="utf-8")
        records = _collect_crashed88(engaged, engaged / "child.jsonl")
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert _fn_leaf(partials[0], "C_Digest")["calls"] == 1

    @pytest.mark.parametrize("bad_birth", ["unreadable", -1, True], ids=["str", "negative", "bool"])
    def test_malformed_birth_defers_live_producer(self, engaged: Path, bad_birth: Any) -> None:
        """#88R34-4: a malformed birth stamp proves neither life nor death."""
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            Path(planted["registry"]).unlink()
            sidecar = Path(planted["sidecar"])
            payload = json.loads(sidecar.read_text(encoding="utf-8"))
            payload["birth_token"] = bad_birth
            sidecar.write_text(json.dumps(payload), encoding="utf-8")
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"], "a live writer defers, never adopts"
            assert proc.poll() is None, "the live writer survives"
            assert sidecar.exists(), "deferred evidence is never consumed"
            assert all(
                record.get("worker_uuid") != _UUID_A
                for per_unit in plan["cache_records"].values()
                for record in per_unit
            ), "nothing publishes under a live writer"
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=30)

    @pytest.mark.parametrize("bad_birth", ["unreadable", -1, True], ids=["str", "negative", "bool"])
    def test_malformed_birth_sweep_retains_live_producer(
        self, engaged: Path, bad_birth: Any
    ) -> None:
        """#88R34-4: sweep run-credit never removes a live malformed-birth writer."""
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2),
                journal=[{"nodeid": "a.py::x", "block": _counts_block(7)}],
            )
            Path(planted["registry"]).unlink()
            sidecar = Path(planted["sidecar"])
            payload = json.loads(sidecar.read_text(encoding="utf-8"))
            payload["birth_token"] = bad_birth
            sidecar.write_text(json.dumps(payload), encoding="utf-8")
            swept = durability.sweep_orphans(
                engaged, current_run="new", collected_runs=frozenset({_RUN})
            )
            assert proc.poll() is None
            assert sidecar.exists(), "a live writer's sidecar survives run credit"
            assert swept == {"removed": 0, "retained": 2}
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=30)

    def test_malformed_body_uuid_refuses_without_trusted_unit(self, engaged: Path) -> None:
        """#88R35-7: a malformed body uuid is unresolved evidence, never skipped."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        payload = json.loads(sidecar.read_text(encoding="utf-8"))
        payload["worker_uuid"] = "invalid"
        sidecar.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.warns(UserWarning, match="refusing"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is False, "no trusted unit narrows a rerun"
        assert _UUID_A in plan["unresolved"], "the filename uuid names the hold"
        assert sidecar.exists(), "unresolved evidence is never consumed"
        with pytest.warns(UserWarning, match="retained"):
            swept = durability.sweep_orphans(
                engaged, current_run="new", collected_runs=frozenset({_RUN})
            )
        assert sidecar.exists(), "sweep withholds credit from malformed bodies"
        assert swept["removed"] == 0

    def test_torn_body_keeps_debris_behavior(self, engaged: Path) -> None:
        """#88R35-7: torn (non-dict) bodies keep converging, never refusing."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        sidecar.write_text('{"worker_uuid": "torn', encoding="utf-8")
        plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True, "torn debris never refuses admission"
