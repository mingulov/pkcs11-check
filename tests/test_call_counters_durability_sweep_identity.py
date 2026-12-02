"""Durability spawn-identity-registry theme: spawn records, identity, incarnation.

Split verbatim from ``test_call_counters_durability.py``: the
spawn-identity-registry methods of ``TestSweepAndFence`` in source order.
Sweep-only helpers
stay in the big file (imported); shared planters are duplicated
byte-identical per needing file (see NOTE).
"""

from __future__ import annotations

import errno
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core import call_counters
from pkcs11_check.core._jsonl_extract import extract_call_counters_from_jsonl
from tests._counters_fixtures import _session_record
from tests._durability_fakes import (
    _RUN,
    _UUID_A,
    _UUID_B,
    _collect_crashed88,
    _counts_block,
    _dead_pid_with_birth,
    _fake_popen_factory,
    _marker,
    _plant_probe_orphan,
    _plant_probe_tmp,
    _plant_producer,
    _probe_tmp_payload,
    _probeid_identity,
    _write_jsonl,
    patch_durability,
)
from tests._durability_fakes import engaged as engaged
from tests.test_call_counters_durability import (
    _committed_child,
    _fault_scandir_always,
    _live_sleeper,
    _require_dead_producer,
)

# NOTE: the `X as X` fixture import above is a deliberate
# re-export - `engaged` must be a module-level name so pytest injects it
# into the test params below. (isort keeps as-imports split.)
# NOTE: sweep-only helpers live in the big file (they
# serve staying sweep tops/classes too), hence the import above; fakes
# holds cross-theme names only.


# --------------------------------------------------------------------------
# Spawn-identity-registry: spawn records, identity, incarnation
# --------------------------------------------------------------------------


class TestSweepAndFence:
    def test_terminate_verified_rejects_unrepresentable_pid(self) -> None:
        """#88R26-4: fencing never feeds an unrepresentable pid to a backend."""
        assert durability._terminate_verified(2**32, 424243, 0.0) is False
        assert durability._terminate_verified(2**63, 424243, 0.0) is False

    def test_identity_scan_ignores_non_registry_names(self, engaged: Path) -> None:
        """#88R28-5: entries that cannot validate never poison completeness."""
        pid, _ = _dead_pid_with_birth()
        _plant_producer(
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
        stray = engaged / durability.REGISTRY_DIRNAME / "stray.json"
        stray.mkdir()
        uuids, complete = durability._known_producer_uuids(engaged)
        assert complete is True
        assert uuids == {_UUID_A}
        plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert _UUID_A not in plan["unresolved"]
        partials = [
            rec
            for rec in plan["cache_records"]["a.py"]
            if rec["$report_type"] == "CallCountersPartial"
        ]
        assert sum(rec["total_calls"] for rec in partials) == 3
        assert not orphan.exists()

    def test_identity_scan_torn_registry_stays_incomplete(self, engaged: Path) -> None:
        """#88R28-5: a name-valid but unreadable registry still poisons."""
        pid, _ = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        uuid_b = "aaaaaaaa" + "b" * 24
        torn = engaged / durability.REGISTRY_DIRNAME / f"{uuid_b}.json"
        torn.write_text("{torn", encoding="utf-8")
        uuids, complete = durability._known_producer_uuids(engaged)
        assert complete is False
        assert _UUID_A in uuids

    # NOTE: shared planter, duplicated byte-identical in
    # durability + sweep_identity; edit all copies together.
    def _plant_held_cleanup_pass(self, engaged: Path, tmp_path: Path) -> tuple[Any, Any, Any]:
        """Pass 1 of the R28-3 dances: committed silence + held parents."""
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
        return planted, prior, parents

    def test_scan_cannot_overwrite_retry_proof(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R28-3: informational scans never overwrite proved digests."""
        planted, _, _ = self._plant_held_cleanup_pass(engaged, tmp_path)
        sidecar = Path(planted["sidecar"])
        real_adopt_sidecar = durability._adopt_orphan_sidecar
        swapped: list[str] = []

        def _swap_then_delegate(*args: Any, **kwargs: Any) -> Any:
            # Between the registry-loop proof and the sidecar scan: the
            # scan must not authorize these replacement bytes.
            if not swapped:
                swapped.append("sidecar")
                payload = json.loads(sidecar.read_text(encoding="utf-8"))
                payload["in_progress"]["total_calls"] = 99
                sidecar.write_text(json.dumps(payload), encoding="utf-8")
            return real_adopt_sidecar(*args, **kwargs)

        monkeypatch.setattr(durability, "_adopt_orphan_sidecar", _swap_then_delegate)
        _require_dead_producer(planted)
        with pytest.warns(UserWarning, match="changed since adjudication"):
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert swapped == ["sidecar"]
        assert plan2["barrier_ok"] is True
        assert sidecar.exists(), "replacement bytes are held, never deleted"
        assert str(sidecar) in plan2["cleanup_held"]

    @pytest.mark.parametrize("fault_liveness", [False, True], ids=["healthy", "eio"])
    def test_registryless_live_producer_defers_and_survives_sweep(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch, fault_liveness: bool
    ) -> None:
        """#88R33-3: a live registryless producer defers, skips, and keeps its files."""
        if fault_liveness and sys.platform == "win32":
            pytest.skip("POSIX kill-errno semantics")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            planted_a = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
                journal=[{"nodeid": "a.py::x", "block": _counts_block(7, fn="C_Digest")}],
            )
            Path(planted_a["registry"]).unlink()
            sidecar_a = Path(planted_a["sidecar"])
            journal_a = Path(planted_a["journal"])
            pid_b, birth_b = _dead_pid_with_birth()
            _plant_producer(
                engaged,
                uuid=_UUID_B,
                unit="b.py",
                pid=pid_b,
                birth=birth_b,
                in_progress=_counts_block(5),
            )
            hits: list[int] = []
            if fault_liveness:
                real_kill = os.kill

                def _eio(target: int, sig: int) -> None:
                    if target == proc.pid and sig == 0:
                        hits.append(target)
                        raise OSError(errno.EIO, "unverifiable pid")
                    return real_kill(target, sig)

                monkeypatch.setattr(os, "kill", _eio)
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            if fault_liveness:
                assert hits, "the EIO fault must engage"
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert "a.py" in plan["skipped_units"], "the live unit is not eligible"
            assert _UUID_A in plan["retained_uuids"]
            swept = durability.sweep_orphans(
                engaged,
                current_run="R2",
                collected_runs=frozenset(plan["collected_runs"]),
                retain_uuids=frozenset(plan["unresolved"] + plan["retained_uuids"]),
            )
            assert swept["removed"] == 0
            assert swept["retained"] >= 2
            assert sidecar_a.exists() and journal_a.exists()
            assert proc.poll() is None
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_registryless_live_sidecar_defers_with_its_unit(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R33-3: quiescence defers (never silently pends) a live orphan."""
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            Path(planted["registry"]).unlink()
            sidecar = Path(planted["sidecar"])
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert plan["skipped_units"] == ["a.py"]
            assert _UUID_A in plan["retained_uuids"]
            assert sidecar.exists()
            assert proc.poll() is None
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_resolve_deferred_unit_prefers_registry_narrows_conflicts(self, tmp_path: Path) -> None:
        """#88R33-3: carried units fill registry gaps; conflicts refuse."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            tmp_path,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        reg_dir = Path(planted["registry"]).parent
        resolve = durability._resolve_deferred_unit
        assert resolve(reg_dir, _UUID_A, "a.py") == "a.py"
        assert resolve(reg_dir, _UUID_A, None) == "a.py"
        assert resolve(reg_dir, _UUID_A, "b.py") is None
        Path(planted["registry"]).unlink()
        assert resolve(reg_dir, _UUID_A, "a.py") == "a.py"
        assert resolve(reg_dir, _UUID_A, None) is None
        Path(planted["registry"]).write_text("{torn", encoding="utf-8")
        assert resolve(reg_dir, _UUID_A, "a.py") == "a.py"

    def test_spawn_record_foreign_directory_never_fences(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R34-6: a launch naming another directory's slot resolves nothing."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        pid, parent_birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=parent_birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        slot = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, pid=None, birth=None)
        other = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(other.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            foreign_dir = tmp_path / "foreign"
            foreign_dir.mkdir()
            foreign = foreign_dir / slot.name
            foreign.write_bytes(slot.read_bytes())
            self._plant_spawn_file(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                pid=other.pid,
                birth=birth,
                slot=foreign,
            )
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert slot.exists(), "undecidable evidence is retained, never consumed"
            assert foreign.exists()
            assert other.poll() is None, "the stranger survives"
        finally:
            if other.poll() is None:
                other.terminate()
            other.wait(timeout=15)

    def test_spawn_record_stale_birth_never_overrides_snapshot(self, engaged: Path) -> None:
        """#88R34-6: a disagreeing launch stamp resolves nothing."""
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None or birth < 1:
                pytest.skip("birth tokens unavailable on this platform")
            pid, parent_birth = _dead_pid_with_birth()
            _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=parent_birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            slot = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, pid=None, birth=birth)
            self._plant_spawn_file(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                pid=proc.pid,
                birth=birth - 1,
                slot=slot,
            )
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert slot.exists(), "undecidable evidence is retained, never consumed"
            assert proc.poll() is None, "no fence without birth agreement"
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)

    def test_probe_spawn_identity_resolution_rules(self, tmp_path: Path) -> None:
        """#88R33-4: spawn-record matching is unique-or-nothing, slot-verified."""
        resolve = durability._probe_spawn_identity
        slot_name = f"probe-{_UUID_A[:8]}-0-feedface.json"
        other_slot = f"probe-{_UUID_A[:8]}-0-deadbeef.json"
        assert resolve(tmp_path, _UUID_A, 0, slot_name, None) is None
        live_pid, live_birth = 424242, 9876543210
        self._plant_spawn_file(
            tmp_path,
            parent_uuid=_UUID_A,
            seq=0,
            pid=live_pid,
            birth=live_birth,
            slot=tmp_path / slot_name,
        )
        assert resolve(tmp_path, _UUID_A, 0, slot_name, None) == (live_pid, live_birth, True)
        assert resolve(tmp_path, _UUID_A, 1, slot_name, None) is None
        assert resolve(tmp_path, _UUID_A, 0, other_slot, None) is None
        self._plant_spawn_file(
            tmp_path,
            parent_uuid=_UUID_A,
            seq=0,
            pid=live_pid + 1,
            birth=111,
            slot=tmp_path / slot_name,
            nonce="bead02",
        )
        assert resolve(tmp_path, _UUID_A, 0, slot_name, None) is None

    def test_spawn_slot_identity_table(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R34-6: slot spellings resolve by full-path identity, never basename."""
        root = tmp_path / "run" / "counters"
        root.mkdir(parents=True)
        name = f"probe-{_UUID_A[:8]}-0-feedface.json"
        rule = durability._spawn_slot_in_root
        assert rule(root, str(root / name)) == name
        assert rule(root, str(tmp_path / "other" / name)) is None
        assert rule(root, name) == name
        # Trailing-suffix matching is gone (#88R36-1): relatives resolve
        # only by exact reader-cwd parentage, never by dirname suffix.
        assert rule(root, f"run/counters/{name}") is None
        assert rule(root, f"counters/{name}") is None
        assert rule(root, f"other/{name}") is None
        assert rule(root, f"../{name}") is None
        assert rule(root, "") is None
        assert rule(root, str(root)) is None
        # Outstanding checks re-anchor legacy spellings the same way.
        slot = root / name
        slot.write_text("{}", encoding="utf-8")
        dead, dead_birth = _dead_pid_with_birth()
        assert durability._pid_dead_proven(dead)
        monkeypatch.chdir(tmp_path)
        flushed = {"slot": f"run/counters/{name}", "pid": dead, "birth_token": dead_birth}
        assert durability._entry_unflushed(flushed, root) is False
        foreign = {"slot": f"other/{name}", "pid": dead, "birth_token": dead_birth}
        assert durability._entry_unflushed(foreign, root) is True

    def test_stamped_dead_slot_with_live_launch_withholds(self, engaged: Path) -> None:
        """#88R35-6: a live launch vetoes a dead-stamped snapshot."""
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            dead, _ = _dead_pid_with_birth()
            _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=dead,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            slot = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, pid=dead, birth=None)
            self._plant_spawn_file(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                pid=proc.pid,
                birth=birth,
                slot=slot,
            )
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert slot.exists(), "conflicting writers never consume"
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)

    def test_stamped_dead_marker_with_live_launch_withholds(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R35-6: a live launch vetoes a dead-stamped marker too."""
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            dead, _ = _dead_pid_with_birth()
            _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=dead,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            marker_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_probeid_identity(_UUID_A),
                pid=dead,
                birth=None,
            )
            marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
            marker_src.rename(marker)
            slot_path = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
            launch = self._plant_spawn_file(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                pid=proc.pid,
                birth=birth,
                slot=slot_path,
            )
            child = _committed_child(tmp_path, dead, _counts_block(10))
            with pytest.warns(UserWarning, match="undecided|withheld"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert records == [], "conflicting writers never heal"
            assert marker.exists()
            assert launch.exists()
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_live_launch_never_rides_consumed_slot(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R35-6: launch cleanup checks writer liveness before riding."""
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            dead, _ = _dead_pid_with_birth()
            _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=dead,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            marker_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_probeid_identity(_UUID_A),
                pid=dead,
                birth=None,
            )
            marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
            marker_src.rename(marker)
            slot_path = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
            child = _committed_child(tmp_path, dead, _counts_block(10))
            # A launch landing after the marker turn but before launch
            # cleanup: the slot heals, then the live launch must wait
            # instead of riding the consumed slot.
            real_read_spawns = durability._read_spawn_file_records
            calls: list[str] = []
            launch_path = engaged / f"spawn-{_UUID_A[:8]}-0-bead01.json"

            def _inject_on_cleanup(root: Path, *args: Any, **kwargs: Any) -> Any:
                calls.append("read")
                if len(calls) == 2 and not launch_path.exists():
                    launch_path.write_text(
                        json.dumps(
                            {
                                "parent_uuid": _UUID_A,
                                "probe_seq": 0,
                                "slot": str(slot_path),
                                "pid": proc.pid,
                                "birth_token": birth,
                            }
                        ),
                        encoding="utf-8",
                    )
                return real_read_spawns(root, *args, **kwargs)

            patch_durability(monkeypatch, "_read_spawn_file_records", _inject_on_cleanup)
            with pytest.warns(UserWarning, match="live writer"):
                durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert len(calls) >= 2, "the injection must land mid-pass"
            assert launch_path.exists(), "a live launch never rides"
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_relative_layout_never_fences_foreign_slot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-1: a cross-directory suffix match never fences."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        run = tmp_path / "run"
        root = run / "counters"
        root.mkdir(parents=True)
        (run / "run").mkdir(parents=True)
        monkeypatch.chdir(run)
        other = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(other.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            dead, _ = _dead_pid_with_birth()
            _plant_producer(
                Path("counters"),
                uuid=_UUID_A,
                pid=dead,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            slot = _plant_probe_orphan(
                Path("counters"), parent_uuid=_UUID_A, seq=0, pid=None, birth=None
            )
            self._plant_spawn_file(
                Path("counters"),
                parent_uuid=_UUID_A,
                seq=0,
                pid=other.pid,
                birth=birth,
                slot=f"run/counters/{slot.name}",
            )
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(Path("counters"), prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert slot.exists()
            assert other.poll() is None, "a suffix match never fences a stranger"
        finally:
            if other.poll() is None:
                other.terminate()
            other.wait(timeout=15)

    def test_exact_parent_relative_resolves_for_hold(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-1: an exact-parent relative spelling resolves (hold-class)."""
        root = tmp_path / "counters"
        root.mkdir(parents=True)
        name = f"probe-{_UUID_A[:8]}-0-feedface.json"
        rule = durability._spawn_slot_in_root
        monkeypatch.chdir(tmp_path)
        assert rule(root, f"counters/{name}") == name
        assert rule(Path("counters"), f"counters/{name}") == name

    def test_relative_match_defers_fence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-1: an exact relative match holds but never fences."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        root = tmp_path / "counters"
        root.mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            dead, _ = _dead_pid_with_birth()
            _plant_producer(
                root,
                uuid=_UUID_A,
                pid=dead,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            slot = _plant_probe_orphan(root, parent_uuid=_UUID_A, seq=0, pid=None, birth=None)
            self._plant_spawn_file(
                root,
                parent_uuid=_UUID_A,
                seq=0,
                pid=proc.pid,
                birth=birth,
                slot=f"counters/{slot.name}",
            )
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(root, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert slot.exists()
            assert proc.poll() is None, "unanchored resolutions never fence"
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)

    def test_resolution_carries_fence_certainty(self, tmp_path: Path) -> None:
        """#88R38-1: resolution reports whether every merged record is anchored."""
        resolve = durability._probe_spawn_identity
        slot_name = f"probe-{_UUID_A[:8]}-0-feedface.json"
        live_pid, live_birth = 424242, 9876543210
        self._plant_spawn_file(
            tmp_path,
            parent_uuid=_UUID_A,
            seq=0,
            pid=live_pid,
            birth=live_birth,
            slot=tmp_path / slot_name,
        )
        assert resolve(tmp_path, _UUID_A, 0, slot_name, None) == (
            live_pid,
            live_birth,
            True,
        )
        self._plant_spawn_file(
            tmp_path,
            parent_uuid=_UUID_A,
            seq=0,
            pid=live_pid,
            birth=live_birth,
            slot=slot_name,
            nonce="bead02",
        )
        assert resolve(tmp_path, _UUID_A, 0, slot_name, None) == (
            live_pid,
            live_birth,
            False,
        )

    def test_spawn_slot_identity_relative_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R35-5: a cwd-relative root still anchors absolute slots; traversals die."""
        root = tmp_path / "counters"
        root.mkdir(parents=True)
        name = f"probe-{_UUID_A[:8]}-0-feedface.json"
        (root / name).write_text("{}", encoding="utf-8")
        rule = durability._spawn_slot_in_root
        monkeypatch.chdir(tmp_path)
        assert rule(Path("counters"), str(root / name)) == name
        assert rule(Path("counters"), str(tmp_path / "other" / name)) is None
        assert rule(Path("counters"), name) == name
        assert rule("counters", str(root / name)) == name
        assert rule(root, f"counters/link/../{name}") is None
        assert rule(root, str(root / "link" / ".." / name)) is None
        assert rule(tmp_path / "run" / "counters", f"run/counters/{name}") == name

    def test_spawn_births_agree_table(self) -> None:
        """#88R34-6: both-valid births must match; malformed constrains nothing."""
        agree = durability._spawn_births_agree
        assert agree(None, 5) is True
        assert agree(5, None) is True
        assert agree(5, 5) is True
        assert agree(5, 6) is False
        for bad in (-1, True, "x", 1.5):
            assert agree(bad, 5) is True, bad
            assert agree(5, bad) is True, bad

    def test_registryless_pidless_orphan_refuses(self, engaged: Path) -> None:
        """#88R32-3: a pid-less orphan without a registry is undecidable; refuse."""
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

    def test_incarnation_dead_pid_unreadable_birth_reads_dead(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R31-WIN1: without pidfd, a dead pid proves death (birth unreadable)."""
        patch_durability(monkeypatch, "_pinning_backend", lambda: None)
        patch_durability(monkeypatch, "birth_token_for_pid", lambda pid: None)
        pid, _ = _dead_pid_with_birth()
        assert durability._incarnation_alive(pid, 424243) is False
        assert durability._incarnation_alive(os.getpid(), 424243) is True

    def test_incarnation_dead_pid_matching_birth_reads_dead(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R31-WIN1: existence short-circuits before the birth compare."""
        patch_durability(monkeypatch, "_pinning_backend", lambda: None)
        patch_durability(monkeypatch, "birth_token_for_pid", lambda pid: 424243)
        pid, _ = _dead_pid_with_birth()
        assert durability._incarnation_alive(pid, 424243) is False

    def test_terminate_verified_dead_pid_without_pinning_backend(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R31-MAC1: a dead pid needs no signal on any platform."""
        patch_durability(monkeypatch, "_pinning_backend", lambda: None)
        pid, _ = _dead_pid_with_birth()
        assert durability._terminate_verified(pid, 424243, 0.1) is True
        assert durability._terminate_verified(os.getpid(), 424243, 0.1) is False

    def test_terminate_verified_io_fault_fences_via_backend(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R31-5: EIO on kill() never proves death; the backend decides."""
        if not sys.platform.startswith("linux"):
            pytest.skip("pidfd backend only")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            assert birth is not None
            real_kill = os.kill
            calls: list[str] = []

            def _eio_once(pid: int, sig: int) -> None:
                if pid == proc.pid and not calls:
                    calls.append("kill")
                    raise OSError(errno.EIO, "injected kill fault")
                return real_kill(pid, sig)

            monkeypatch.setattr(os, "kill", _eio_once)
            assert durability._terminate_verified(proc.pid, birth, 5.0) is True
            assert calls == ["kill"], "the fault must engage"
            assert proc.poll() is not None, "the backend fences; EIO proves nothing"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=15)

    def test_incarnation_io_fault_stays_alive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """#88R31-5: EIO on kill() reads alive, never dead."""
        if sys.platform == "win32":
            pytest.skip("POSIX kill-errno semantics")
        patch_durability(monkeypatch, "_pinning_backend", lambda: None)
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("needs a readable birth token")
            real_kill = os.kill
            calls: list[str] = []

            def _eio_once(pid: int, sig: int) -> None:
                if pid == proc.pid and not calls:
                    calls.append("kill")
                    raise OSError(errno.EIO, "injected kill fault")
                return real_kill(pid, sig)

            monkeypatch.setattr(os, "kill", _eio_once)
            assert durability._incarnation_alive(proc.pid, birth) is True
            assert calls == ["kill"], "the fault must engage"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_terminate_verified_invalid_pid_needs_no_signal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R31-5: an EINVAL pid value proves death (nothing to signal)."""
        if sys.platform == "win32":
            pytest.skip("POSIX kill-errno semantics")
        signals: list[str] = []
        real_kill = os.kill

        def _einval(pid: int, sig: int) -> None:
            if pid == 111111:
                raise OSError(errno.EINVAL, "invalid pid value")
            return real_kill(pid, sig)

        def _spy_send_signal(*args: Any, **kwargs: Any) -> Any:
            signals.append("signal")
            raise AssertionError("must not signal an invalid pid")

        monkeypatch.setattr(os, "kill", _einval)
        monkeypatch.setattr(signal, "pidfd_send_signal", _spy_send_signal, raising=False)
        assert durability._terminate_verified(111111, 424243, 0.1) is True
        assert signals == []

    def test_birthless_probe_eio_defers_instead_of_consuming(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R32-4: an EIO liveness fault never authorizes birthless-probe adoption."""
        pid, _ = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        proc = _live_sleeper()
        try:
            orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, pid=proc.pid)
            real_kill = os.kill

            def _eio(target: int, sig: int) -> None:
                if target == proc.pid and sig == 0:
                    raise OSError(errno.EIO, "liveness query unavailable")
                return real_kill(target, sig)

            monkeypatch.setattr(os, "kill", _eio)
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert orphan.exists(), "undecidable evidence is retained, never consumed"
            assert proc.poll() is None, "an unproven writer is never signaled"
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_registryless_sidecar_eio_retains_instead_of_adopting(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R32-4: an EIO liveness fault never authorizes orphan-sidecar adoption."""
        pid, _ = _dead_pid_with_birth()
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth if birth is not None else 424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            Path(planted["registry"]).unlink()
            sidecar = Path(planted["sidecar"])
            real_kill = os.kill

            def _eio(target: int, sig: int) -> None:
                if target == proc.pid and sig == 0:
                    raise OSError(errno.EIO, "liveness query unavailable")
                return real_kill(target, sig)

            monkeypatch.setattr(os, "kill", _eio)
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert sidecar.exists(), "undecidable evidence is retained, never consumed"
            for records in plan["cache_records"].values():
                assert all(rec.get("total_calls", 0) != 2 for rec in records), (
                    "undecidable calls never publish"
                )
            assert proc.poll() is None
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_identity_scan_reports_completeness(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R26-2: the producer scan reports whether discovery completed."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        uuids, complete = durability._known_producer_uuids(engaged)
        assert complete is True
        assert _UUID_A in uuids
        reg_dir = engaged / durability.REGISTRY_DIRNAME
        with monkeypatch.context() as m:
            fired = _fault_scandir_always(m, reg_dir)
            uuids, complete = durability._known_producer_uuids(engaged)
        assert fired, "the listing fault must engage"
        assert complete is False

    def test_listed_marker_with_unresolved_slot_retained(self, engaged: Path) -> None:
        """#88R11-2: adoption re-checks the marker's slot before deleting."""
        import hashlib

        engaged.mkdir(parents=True, exist_ok=True)
        marker = engaged / f"probe-consumed-{_UUID_A[:8]}-0-feedface.json"
        pid, birth = _dead_pid_with_birth()
        marker.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_B,
                    "probe_seq": 0,
                    "counters": [["m", "C_Digest", None, 1]],
                    "parent_uuid": _UUID_A,
                    "run_id": _RUN,
                    "unit": "a.py",
                    "pid": pid,
                    "birth_token": birth,
                }
            ),
            encoding="utf-8",
        )
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        tmp = _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]]))
        digest = hashlib.sha256(marker.read_bytes()).hexdigest()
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
                    "cleanup_targets": [{"path": str(marker), "sha256": digest}],
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="keeps an unresolved rewrite"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert marker.exists()
        assert tmp.exists()

    def test_new_slot_after_barrier_never_adopts(self, engaged: Path) -> None:
        """#88R11-6: parent-level authority cannot delete an unlisted slot."""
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
            seq=1,
            nonce="deadbeef",
            counters=[["m", "C_Digest", 0, 1]],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        tmp = _plant_probe_tmp(probe, _probe_tmp_payload(_UUID_B, 1, [["m", "C_Digest", 0, 1]]))
        with pytest.warns(UserWarning, match="not a staged cleanup target"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert second["cache_records"] == first["cache_records"]
        assert probe.exists(), "new evidence is never cleanup"
        assert tmp.exists()

    def test_unlisted_rewrite_holds_its_slot(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R12-4: a rewrite appended after staging is never deleted unread."""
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
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        real_unlink = Path.unlink
        blocked = True

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if blocked and self.name == probe.name:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        assert probe.exists()
        ghost = _plant_probe_tmp(probe, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 2]]))
        blocked = False
        with pytest.warns(UserWarning, match="unlisted rewrite"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert second["cache_records"] == first["cache_records"]
        assert probe.exists(), "the listed baseline waits with its rewrite"
        assert ghost.exists(), "the unlisted return is never deleted unread"

    def test_registry_retry_ghost_rewrite_preserved(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R13-2: a post-stage ghost is never replayed-and-discarded."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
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
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        registry = Path(planted["registry"])
        sidecar = Path(planted["sidecar"])
        held_names = {registry.name, probe.name}
        real_unlink = Path.unlink
        blocked = True

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if blocked and self.name in held_names:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        assert registry.exists()
        assert probe.exists()
        ghost = _plant_probe_tmp(probe, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 5]]))
        blocked = False
        with pytest.warns(UserWarning, match="unlisted rewrite"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert second["cache_records"] == first["cache_records"]
        assert not registry.exists(), "staged parents converge directly"
        assert not sidecar.exists()
        assert probe.exists(), "the ghost holds its whole slot"
        assert ghost.exists(), "the ghost return is never folded-and-dropped"

    def test_registryless_skip_held_reunites(self, engaged: Path, tmp_path: Path) -> None:
        """#88R15-2: skip-holds bind the orphan-sidecar path too.

        #88R44-G3 premise: the quiesced third pass no longer converges --
        the committed route gates the marker heal and the legacy session
        claims no receipt, so the family holds loudly with every file
        retained.
        """
        import warnings

        proc = _live_sleeper()
        try:
            pid, birth = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            marker_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_probeid_identity(_UUID_A),
                lost_keys=[{"parent_uuid": "c" * 32, "probe_seq": 7}],
                pid=pid,
                birth=birth,
            )
            marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
            marker_src.rename(marker)
            orphan = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_probeid_identity(_UUID_A),
                pid=proc.pid,
                birth=durability.birth_token_for_pid(proc.pid),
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
            with pytest.warns(UserWarning, match="live writer"):
                first = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
            assert first["barrier_ok"] is True
            staged = json.loads(
                (engaged / durability.BARRIER_STAGING_FILENAME).read_text(encoding="utf-8")
            )
            assert staged["skip_held_uuids"] == [_UUID_A]
            Path(planted["registry"]).unlink()
            with pytest.warns(UserWarning, match="live writer"):
                second = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
            assert second["barrier_ok"] is True
            assert Path(planted["sidecar"]).exists(), "skip-held never skip-adopts"
            assert _UUID_A in second["retained_uuids"]
            assert str(Path(planted["sidecar"])) in second["cleanup_held"]
            assert marker.exists()
            assert orphan.exists()
            proc.kill()
            assert proc.wait(timeout=30) is not None
            # #88R44-G3 premise: the quiesced reunion gates its marker
            # heal on the committed route -- the legacy session claims
            # no receipt, so the heal withholds loudly and every file
            # retains for a covering pass.
            with warnings.catch_warnings(record=True) as seen:
                warnings.simplefilter("always")
                third = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
            assert third["barrier_ok"] is True
            assert Path(planted["sidecar"]).exists(), "the held family retains"
            assert marker.exists()
            assert orphan.exists()
            texts = [str(found.message) for found in seen]
            assert any(
                "withholds recovery" in text
                and f"({_UUID_A}, 0)" in text
                and "claims no receipt" in text
                and "evidence retained" in text
                for text in texts
            ), texts
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_registryless_retry_publishes_recovery(self, engaged: Path, tmp_path: Path) -> None:
        """#88R16-1: the orphan-committed route heals like the registry one.

        #88R44-G3 premise: the quiesced retry no longer publishes --
        the committed route gates the marker heal and the legacy session
        claims no receipt, so the loss stands and every file retains.
        """
        import warnings

        proc = _live_sleeper()
        try:
            pid, birth = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            nested = {"parent_uuid": "c" * 32, "probe_seq": 7}
            marker_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_probeid_identity(_UUID_A),
                lost_keys=[nested],
                pid=pid,
                birth=birth,
            )
            marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
            marker_src.rename(marker)
            orphan = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_probeid_identity(_UUID_A),
                pid=proc.pid,
                birth=durability.birth_token_for_pid(proc.pid),
            )
            session = _session_record(
                pid,
                _counts_block(2, fn="C_Digest"),
                extra={
                    "worker_uuid": _UUID_A,
                    "run_id": _RUN,
                    "probes_lost": 1,
                    "lost_keys": [{"parent_uuid": _UUID_A, "probe_seq": 0}],
                },
            )
            prior = _write_jsonl(
                tmp_path / "prior.jsonl",
                [
                    {"$report_type": "SessionStart"},
                    _marker("a.py", 0),
                    session,
                    {"$report_type": "SessionFinish", "exitstatus": 0},
                ],
            )
            with pytest.warns(UserWarning, match="live writer"):
                first = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
            assert first["barrier_ok"] is True
            Path(planted["registry"]).unlink()
            proc.kill()
            assert proc.wait(timeout=30) is not None
            # #88R44-G3 premise: the quiesced retry gates its marker
            # heal on the committed route -- the legacy session claims
            # no receipt, so nothing publishes and every file retains.
            with warnings.catch_warnings(record=True) as seen:
                warnings.simplefilter("always")
                second = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
            assert second["barrier_ok"] is True
            deltas = [
                rec for rec in second["cache_records"].get("a.py", []) if rec.get("recovered_keys")
            ]
            assert deltas == [], "the unproved heal publishes nothing"
            assert Path(planted["sidecar"]).exists(), "the held family retains"
            assert marker.exists()
            assert orphan.exists()
            texts = [str(found.message) for found in seen]
            assert any(
                "withholds recovery" in text
                and f"({_UUID_A}, 0)" in text
                and "claims no receipt" in text
                and "evidence retained" in text
                for text in texts
            ), texts
            stream = [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                session,
                *first["cache_records"]["a.py"],
                *second["cache_records"].get("a.py", []),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ]
            payload = extract_call_counters_from_jsonl(
                _write_jsonl(tmp_path / "merged.jsonl", stream)
            )
            assert payload is not None
            assert payload["probes_lost"] == 2
            assert sorted(
                (row["worker_uuid"], row["probe_seq"], row["status"])
                for row in payload["probes_detail"]
            ) == [(_UUID_A, 0, "lost"), ("c" * 32, 7, "lost")]
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_slot_scan_never_authorizes_rejected_returns(self, engaged: Path) -> None:
        """#88R17-3: a foreign complete tmp stays unauthored even when scanned."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", None, 1]],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        probe = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", None, 1]],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        foreign = _plant_probe_tmp(
            probe,
            _probe_tmp_payload("c" * 32, 0, [["m", "C_Digest", 0, 9]], parent_uuid=_UUID_A),
        )
        plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert marker.exists(), "unresolved recovery withholds the marker"
        assert probe.exists(), "the rejected rewrite holds its slot"
        assert foreign.exists()
        assert plan["cleanup_held"] != []
        staged = json.loads(
            (engaged / durability.BARRIER_STAGING_FILENAME).read_text(encoding="utf-8")
        )
        listed = {entry["path"] for entry in staged["cleanup_targets"]}
        assert str(foreign) not in listed

    def test_spawn_same_pid_foreign_decoy_defers(self, engaged: Path, tmp_path: Path) -> None:
        """#88R34-6: contradictory same-writer launches never prove quiescence."""
        dead, dead_birth = _dead_pid_with_birth()
        if not durability._pid_dead_proven(dead):
            pytest.skip(f"planted pid {dead} recycled before the pass")
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=dead,
            birth=dead_birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        slot = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, pid=None, birth=None)
        self._plant_spawn_file(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            pid=dead,
            birth=dead_birth,
            slot=slot,
        )
        foreign_dir = tmp_path / "foreign"
        foreign_dir.mkdir()
        foreign = foreign_dir / slot.name
        foreign.write_bytes(slot.read_bytes())
        self._plant_spawn_file(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            pid=dead,
            birth=dead_birth,
            slot=foreign,
            nonce="bead02",
        )
        with pytest.warns(UserWarning, match="deferred"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert _UUID_A in plan["unresolved"]
        assert slot.exists(), "contradictory launches resolve nothing"

    def test_live_marker_holds_its_slot(self, engaged: Path, tmp_path: Path) -> None:
        """#88R18-2: a live marker's hold covers its baseline and tmps."""
        proc = _live_sleeper()
        try:
            pid, _ = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            marker_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_probeid_identity(_UUID_A),
                pid=proc.pid,
                birth=None,
            )
            marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
            marker_src.rename(marker)
            orphan = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_probeid_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
            assert orphan == slot
            tmp = slot.with_name(f"{slot.name}.tmp-4242")
            tmp.write_text("{torn", encoding="utf-8")
            child = _committed_child(tmp_path, pid, _counts_block(10))
            with pytest.warns(UserWarning, match="live writer"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert records == []
            assert proc.poll() is None
            assert Path(planted["registry"]).exists()
            assert Path(planted["sidecar"]).exists()
            assert marker.exists()
            assert orphan.exists(), "the stale baseline waits with its marker"
            assert tmp.exists(), "the slot tmp waits with its marker"
            tmp_payload = _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]])
            tmp_payload["pid"] = pid
            tmp.write_text(json.dumps(tmp_payload), encoding="utf-8")
            os.replace(tmp, slot)
            proc.kill()
            assert proc.wait(timeout=30) is not None
            with pytest.warns(UserWarning, match="rewrite newer than marker coverage"):
                retry = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert retry == []
            assert marker.exists()
            assert slot.exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_live_marker_hold_covers_torn_baseline(self, engaged: Path, tmp_path: Path) -> None:
        """#88R19-2: a torn baseline at a held slot waits with its marker.

        #88R44-G3 premise: the repaired retry no longer converges --
        the committed collect gates the marker heal and no staged
        snapshot or fold witness proves incorporation, so the heal
        withholds loudly with every file retained.
        """
        import warnings

        proc = _live_sleeper()
        try:
            pid, _ = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            marker_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_probeid_identity(_UUID_A),
                pid=proc.pid,
                birth=None,
            )
            marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
            marker_src.rename(marker)
            orphan = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_probeid_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
            assert orphan == slot
            saved = slot.read_text(encoding="utf-8")
            slot.write_text("{torn", encoding="utf-8")
            # R43-F7b: complete sessions include observed probe calls --
            # the marker's exact (m, test, C_Digest, entries 1) leaf joins
            # the session block: 10 C_Login + 1 C_Digest = 11 calls. No
            # returns leaf: the marker claims rv None (entry observed,
            # return never seen), mirrored precisely.
            block = _counts_block(10)
            block["total_calls"] = 11
            block["by_module"]["m"]["calls"] = 11
            block["by_module"]["m"]["buckets"]["test"]["calls"] = 11
            block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"] = {
                "calls": 1,
                "by_rv": {},
            }
            child = _committed_child(
                tmp_path,
                pid,
                block,
                receipts=[{"worker_uuid": _UUID_B, "probe_seq": 0}],
            )
            with pytest.warns(UserWarning, match="live writer"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert records == []
            assert proc.poll() is None
            assert slot.exists(), "the torn baseline waits with its live marker"
            assert marker.exists()
            assert Path(planted["registry"]).exists()
            assert Path(planted["sidecar"]).exists()
            slot.write_text(saved, encoding="utf-8")
            proc.kill()
            assert proc.wait(timeout=30) is not None
            # #88R44-G3 premise: the repaired retry gates its marker
            # heal -- no staged snapshot or occurrence-bound fold
            # witness proves incorporation, so the heal withholds loudly
            # and every file retains for a covering pass.
            with warnings.catch_warnings(record=True) as seen:
                warnings.simplefilter("always")
                retry = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            partials = [rec for rec in retry if rec["$report_type"] == "CallCountersPartial"]
            assert partials == [], "the unproved heal publishes nothing"
            assert marker.exists(), "the held marker retains"
            assert slot.exists(), "the repaired baseline waits with its marker"
            texts = [str(found.message) for found in seen]
            assert any(
                "withholds recovery" in text
                and f"({_UUID_A}, 0)" in text
                and "no staged snapshot or occurrence-bound fold witness binds this exact version"
                in text
                and "evidence retained" in text
                for text in texts
            ), texts
            assert any("operator adjudication" in text for text in texts), texts
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_live_slot_blocks_receipt_reconcile(self, engaged: Path, tmp_path: Path) -> None:
        """#88R19-5: a receipt-level hold survives the reconcile."""
        proc = _live_sleeper()
        try:
            pid, _ = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=424243,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            rows = [["m", "C_Digest", 0, 1]]
            first_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="aaaa1111",
                counters=[list(row) for row in rows],
                identity=_probeid_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            first = first_src.with_name(first_src.name.replace("probe-", "probe-consumed-", 1))
            first_src.rename(first)
            slot_a = engaged / f"probe-{_UUID_A[:8]}-0-aaaa1111.json"
            baseline_a = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="aaaa1111",
                counters=[list(row) for row in rows],
                identity=_probeid_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            assert baseline_a == slot_a
            rewrite = _plant_probe_tmp(
                baseline_a, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows])
            )
            second_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="bbbb2222",
                counters=[list(row) for row in rows],
                identity=_probeid_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            second = second_src.with_name(second_src.name.replace("probe-", "probe-consumed-", 1))
            second_src.rename(second)
            slot_b = engaged / f"probe-{_UUID_A[:8]}-0-bbbb2222.json"
            baseline_b = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="bbbb2222",
                counters=[list(row) for row in rows],
                identity=_probeid_identity(_UUID_A),
                pid=proc.pid,
                birth=None,
            )
            assert baseline_b == slot_b
            child = _committed_child(tmp_path, pid, _counts_block(10))
            # R44-G1G2 (b): the receipt-level hold survives, re-voiced --
            # the rewrite's replay is an unproved-route convergence, so
            # both slots hold (rewrite unpruned, suppression unconsumed)
            # instead of the live-writer withhold plus a pruned replay.
            with pytest.warns(UserWarning, match="shares its receipt with an unresolved rewrite"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert records == []
            assert first.exists(), "the pinned receipt keeps its marker"
            assert second.exists(), "the rolled-back heal un-consumes its marker"
            assert baseline_b.exists()
            assert rewrite.exists(), "the unproved replay holds its rewrite"
            assert baseline_a.exists(), "the unproved suppression stands unconsumed"
            assert Path(planted["registry"]).exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_registryless_postmortem_holds_sidecar_for_unresolved_marker(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R20-5: the orphan-sidecar dead route keeps its retry route too."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            lost_keys=[{"parent_uuid": _UUID_A, "probe_seq": 0}],
        )
        rows = [["m", "C_Digest", 0, 1]]
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        tmp = _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        Path(planted["registry"]).unlink()
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [
                {"$report_type": "SessionStart"},
                _marker("a.py", 0),
                {
                    "$report_type": "TestReport",
                    "nodeid": "a.py::test_first",
                    "when": "setup",
                    "outcome": "passed",
                },
            ],
        )
        with pytest.warns(UserWarning, match="recovery withheld"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
        assert [rec["$report_type"] for rec in records] == [
            "CallCountersPartial",
            "CallCountersLost",
        ]
        assert marker.exists()
        assert tmp.exists()
        assert Path(planted["sidecar"]).exists(), "the skip holds its sidecar"

    # NOTE: shared planter, duplicated byte-identical in
    # durability + sweep_identity; edit all copies together.
    def _plant_unflushed_spawn(self, engaged: Path, planted: dict[str, Any], proc: Any) -> None:
        """Add a live unflushed spawn record to a planted sidecar (#88R22-4)."""
        birth = durability.birth_token_for_pid(proc.pid)
        slot = engaged / "probe-aaaaaaaa-1-00000000.json"
        assert not slot.exists()
        entry: dict[str, Any] = {"probe_seq": 1, "slot": str(slot), "pid": proc.pid}
        if birth is not None:
            entry["birth_token"] = birth
        sidecar_path = Path(planted["sidecar"])
        payload = json.loads(sidecar_path.read_text(encoding="utf-8"))
        payload["spawned_children"] = [entry]
        sidecar_path.write_text(json.dumps(payload), encoding="utf-8")

    def test_unit_dead_defers_while_child_unflushed(self, engaged: Path, tmp_path: Path) -> None:
        """#88R22-4: postmortem waits for unflushed children (unit route)."""
        proc = _live_sleeper()
        try:
            pid, birth = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=birth,
                in_progress=_counts_block(5),
                lost_keys=[{"parent_uuid": _UUID_A, "probe_seq": 0}],
            )
            self._plant_unflushed_spawn(engaged, planted, proc)
            child = _write_jsonl(
                tmp_path / "child.jsonl",
                [
                    {"$report_type": "SessionStart"},
                    _marker("a.py", 0),
                    {
                        "$report_type": "TestReport",
                        "nodeid": "a.py::test_first",
                        "when": "setup",
                        "outcome": "passed",
                    },
                ],
            )
            with pytest.warns(UserWarning, match="unflushed"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
                )
            assert records == []
            assert proc.poll() is None
            assert Path(planted["registry"]).exists()
            assert Path(planted["sidecar"]).exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_registryless_dead_defers_while_child_unflushed(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R22-4: orphan postmortem waits too (unit route)."""
        proc = _live_sleeper()
        try:
            pid, birth = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=birth,
                in_progress=_counts_block(5),
                lost_keys=[{"parent_uuid": _UUID_A, "probe_seq": 0}],
            )
            self._plant_unflushed_spawn(engaged, planted, proc)
            Path(planted["registry"]).unlink()
            child = _write_jsonl(
                tmp_path / "child.jsonl",
                [
                    {"$report_type": "SessionStart"},
                    _marker("a.py", 0),
                    {
                        "$report_type": "TestReport",
                        "nodeid": "a.py::test_first",
                        "when": "setup",
                        "outcome": "passed",
                    },
                ],
            )
            with pytest.warns(UserWarning, match="unflushed"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
                )
            assert records == []
            assert proc.poll() is None
            assert Path(planted["sidecar"]).exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_registryless_barrier_holds_sidecar_for_unresolved_marker(self, engaged: Path) -> None:
        """#88R20-5: the resume orphan route retains behind a skip."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            lost_keys=[{"parent_uuid": _UUID_A, "probe_seq": 0}],
        )
        rows = [["m", "C_Digest", 0, 1]]
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        tmp = _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        Path(planted["registry"]).unlink()
        with pytest.warns(UserWarning, match="recovery withheld"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert _UUID_A in plan["retained_uuids"]
        assert str(Path(planted["sidecar"])) in plan["cleanup_held"]
        assert Path(planted["sidecar"]).exists()
        assert marker.exists()
        assert tmp.exists()

    def test_registryless_barrier_retry_holds_past_unpublished_rows(self, engaged: Path) -> None:
        """#88R20-4 as amended by #88R43-F10: the orphan dead route holds too."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            lost_keys=[{"parent_uuid": _UUID_A, "probe_seq": 0}],
        )
        rows = [["m", "C_Digest", 0, 1]]
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        Path(planted["registry"]).unlink()
        with pytest.warns(UserWarning, match="recovery withheld"):
            first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert _UUID_A in first["retained_uuids"]
        assert Path(planted["sidecar"]).exists()
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        with pytest.warns(
            UserWarning, match="marker-covered returns lack a checkpoint publication"
        ):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        # R43-F10: mirror of the dead-route reversal -- the orphan retry
        # holds past the unpublished marker-covered rows, no delta.
        assert second["barrier_ok"] is True
        assert _UUID_A in second["unresolved"]
        deltas = [
            rec for rec in second["cache_records"].get("a.py", []) if rec.get("recovered_keys")
        ]
        assert deltas == []
        assert marker.exists()
        assert orphan.exists()
        assert Path(planted["sidecar"]).exists()
        assert not Path(planted["registry"]).exists(), "the registry stays unlinked"
        sidecar_payload = json.loads(Path(planted["sidecar"]).read_text(encoding="utf-8"))
        # R43-F10: the (A, 0) loss stays claimed -- the hold heals nothing.
        assert sidecar_payload["lost_keys"] == [{"parent_uuid": _UUID_A, "probe_seq": 0}]

    def test_probe_spawn_recorded_and_forgotten(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R22-4: launches record durable spawn evidence, absorbs prune it."""
        monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "preflight")
        call_counters.reset_for_tests()
        call_counters.ensure_registered()
        info = call_counters.registration_info()
        assert info is not None
        sidecar_path = Path(info["sidecar_path"])
        call_counters.note_probe_spawned(
            probe_seq=0, slot=str(engaged / "probe-x.json"), pid=12345, birth=678
        )
        payload = json.loads(sidecar_path.read_text(encoding="utf-8"))
        assert payload["spawned_children"] == [
            {
                "probe_seq": 0,
                "slot": str(engaged / "probe-x.json"),
                "pid": 12345,
                "birth_token": 678,
            }
        ]
        call_counters.forget_probe_spawn(0)
        call_counters.record_direct_call("C_Login", 0)
        repayload = json.loads(sidecar_path.read_text(encoding="utf-8"))
        assert repayload.get("spawned_children", []) == []
        with pytest.raises(ValueError, match="probe_seq"):
            call_counters.note_probe_spawned(probe_seq=-1, slot="x", pid=1)
        call_counters.reset_for_tests()
        assert call_counters._spawned_children == []

    def test_attach_failure_reaps_without_draining(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R23-6: a failed spawn record kills and reaps, never drains pipes."""
        from pkcs11_check.testcases._probes import runner as probe_runner
        from pkcs11_check.testcases._probes.runner import run_probe

        calls: list[str] = []

        def _boom(*args: Any, **kwargs: Any) -> None:
            raise durability.CounterPersistenceError("disk full")

        factory = _fake_popen_factory(returncode=0)

        class _RecordingPopen(factory):  # type: ignore[misc,valid-type]
            def communicate(self, timeout: Any = None) -> tuple[str, str]:
                calls.append("communicate")
                return super().communicate(timeout)

            def kill(self) -> None:
                calls.append("kill")
                super().kill()

            def wait(self, timeout: Any = None) -> int:
                calls.append("wait")
                return super().wait(timeout)

        monkeypatch.setattr(subprocess, "Popen", _RecordingPopen)
        monkeypatch.setattr(probe_runner, "note_probe_spawned", _boom)
        with pytest.raises(durability.CounterPersistenceError, match="disk full"):
            run_probe("_echo", {"module_path": "/x.so"})
        # Draining after kill waits for inherited pipes (a grandchild
        # holding stdout delays EOF past the probe timeout); reaping via
        # wait() cannot hang on pipes.
        assert "kill" in calls
        assert "wait" in calls
        assert "communicate" not in calls

    def test_birthless_zombie_resolves_via_incarnation(self, engaged: Path, tmp_path: Path) -> None:
        """#88R23-7: an exited-but-unreaped child reads dead, never live."""
        if getattr(os, "pidfd_open", None) is None:
            pytest.skip("pidfd exit detection is Linux-only")
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        try:
            # Prove zombie: exited (state Z) but never waited, so the
            # pid slot is still occupied (kill(pid, 0) succeeds).
            deadline = time.monotonic() + 30
            while True:
                state = (
                    Path(f"/proc/{proc.pid}/stat")
                    .read_text(encoding="ascii")
                    .rsplit(")", 1)[1]
                    .split()[0]
                )
                if state == "Z":
                    break
                assert time.monotonic() < deadline, "child never became a zombie"
                time.sleep(0.01)
            pid, birth = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=birth,
                in_progress=_counts_block(5),
            )
            # Birthless record (birth unreadable at spawn) naming the
            # zombie; no slot file (the child never flushed).
            slot = engaged / "probe-aaaaaaaa-1-00000000.json"
            assert not slot.exists()
            entry: dict[str, Any] = {"probe_seq": 1, "slot": str(slot), "pid": proc.pid}
            sidecar_path = Path(planted["sidecar"])
            payload = json.loads(sidecar_path.read_text(encoding="utf-8"))
            payload["spawned_children"] = [entry]
            sidecar_path.write_text(json.dumps(payload), encoding="utf-8")
            child = tmp_path / "child.jsonl"
            child.write_text("", encoding="utf-8")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
            )
            assert any(rec.get("$report_type") == "CallCountersPartial" for rec in records)
            assert not Path(planted["registry"]).exists(), "no defer on a proven exit"
        finally:
            proc.wait(timeout=30)

    # NOTE: shared planter, duplicated byte-identical in
    # durability + sweep_verdicts + sweep_identity + sweep_holds; edit all copies together.
    def _plant_spawn_file(
        self,
        root: Path,
        *,
        parent_uuid: str,
        seq: int,
        pid: int,
        birth: int | None,
        slot: Path | str,
        nonce: str = "bead01",
        extra: dict[str, Any] | None = None,
    ) -> Path:
        """Plant a child-side spawn record ``spawn-<parent8>-<seq>-<nonce>.json``."""
        path = root / f"spawn-{parent_uuid[:8]}-{seq}-{nonce}.json"
        payload: dict[str, Any] = {
            "parent_uuid": parent_uuid,
            "probe_seq": seq,
            "slot": str(slot),
            "pid": pid,
        }
        if birth is not None:
            payload["birth_token"] = birth
        if extra:
            payload.update(extra)
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_spawn_file_defers_while_child_unflushed(self, engaged: Path, tmp_path: Path) -> None:
        """#88R23-1: a child-side spawn record waits out a live child."""
        proc = _live_sleeper()
        try:
            pid, birth = _dead_pid_with_birth()
            _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=birth,
                in_progress=_counts_block(5),
            )
            # No parent-side spawn record (the supervisor died before
            # its note flushed); only the child's own spawn file, whose
            # slot never landed and whose child is still running.
            slot = engaged / "probe-aaaaaaaa-1-00000000.json"
            assert not slot.exists()
            child_birth = durability.birth_token_for_pid(proc.pid)
            self._plant_spawn_file(
                engaged,
                parent_uuid=_UUID_A,
                seq=1,
                pid=proc.pid,
                birth=child_birth,
                slot=slot,
            )
            child = tmp_path / "child.jsonl"
            child.write_text("", encoding="utf-8")
            with pytest.warns(UserWarning, match="unflushed"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
                )
            assert records == [], "a live unflushed child defers reunion"
            assert (engaged / "registrations" / f"{_UUID_A}.json").exists()
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=30)

    def test_spawn_file_consumed_on_reunion(self, engaged: Path, tmp_path: Path) -> None:
        """#88R23-1: a flushed child's spawn file rides the reunion cleanup."""
        pid, birth = _dead_pid_with_birth()
        parent_block = _counts_block(3, fn="C_Digest")
        parent_block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]["by_rv"] = {
            "0": {"name": "CKR_OK", "count": 2}
        }
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=parent_block,
        )
        rows = [["m", "C_Digest", None, 1]]
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_probeid_identity(_UUID_A),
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
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        assert baseline == slot
        # No parent-side record; the child's own file names a dead child
        # whose slot landed (flushed before dying).
        dead_pid, dead_birth = _dead_pid_with_birth()
        spawn = self._plant_spawn_file(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            pid=dead_pid,
            birth=dead_birth,
            slot=slot,
        )
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert not marker.exists(), "the receipt heals with the flushed slot"
        assert not spawn.exists(), "the spawn file reunites with its slot"
        partials = [rec for rec in records if rec.get("$report_type") == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 3

    def test_spawn_file_absorbed_when_child_dies_unflushed(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R23-1: a dead unflushed child's spawn file absorbs away."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
        )
        # No parent-side record; the child's file names a dead child
        # with no slot file (killed before flushing anything).
        slot = engaged / "probe-aaaaaaaa-1-00000000.json"
        assert not slot.exists()
        dead_pid, dead_birth = _dead_pid_with_birth()
        spawn = self._plant_spawn_file(
            engaged,
            parent_uuid=_UUID_A,
            seq=1,
            pid=dead_pid,
            birth=dead_birth,
            slot=slot,
        )
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert any(rec.get("$report_type") == "CallCountersPartial" for rec in records)
        assert not spawn.exists(), "an absorbed launch leaves no residue"

    def test_spawn_file_live_defers_despite_absorbed_sidecar(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R23-1: the spawn union is fail-closed OR, never sidecar-wins."""
        proc = _live_sleeper()
        try:
            pid, birth = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=birth,
                in_progress=_counts_block(5),
            )
            # The sidecar's record already absorbed (dead child, no
            # slot) while the child's own file names a live child.
            dead_pid, dead_birth = _dead_pid_with_birth()
            slot = engaged / "probe-aaaaaaaa-1-00000000.json"
            sidecar_path = Path(planted["sidecar"])
            payload = json.loads(sidecar_path.read_text(encoding="utf-8"))
            payload["spawned_children"] = [
                {
                    "probe_seq": 1,
                    "slot": str(slot),
                    "pid": dead_pid,
                    **({"birth_token": dead_birth} if dead_birth is not None else {}),
                }
            ]
            sidecar_path.write_text(json.dumps(payload), encoding="utf-8")
            child_birth = durability.birth_token_for_pid(proc.pid)
            self._plant_spawn_file(
                engaged,
                parent_uuid=_UUID_A,
                seq=1,
                pid=proc.pid,
                birth=child_birth,
                slot=slot,
            )
            child = tmp_path / "child.jsonl"
            child.write_text("", encoding="utf-8")
            with pytest.warns(UserWarning, match="unflushed"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
                )
            assert records == [], "either source outstanding defers"
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=30)

    @pytest.mark.parametrize("shape", ["torn", "bad_types", "bad_parent"])
    def test_spawn_file_malformed_defers(self, engaged: Path, tmp_path: Path, shape: str) -> None:
        """#88R23-1: an unreadable spawn file fails closed, never skips."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
        )
        slot = engaged / "probe-aaaaaaaa-1-00000000.json"
        path = engaged / f"spawn-{_UUID_A[:8]}-1-bead01.json"
        if shape == "torn":
            path.write_text("{not valid json", encoding="utf-8")
        elif shape == "bad_types":
            path.write_text(
                json.dumps({"parent_uuid": _UUID_A, "probe_seq": "1", "slot": str(slot), "pid": 1}),
                encoding="utf-8",
            )
        else:
            path.write_text(
                json.dumps({"parent_uuid": "zzz", "probe_seq": 1, "slot": str(slot), "pid": 1}),
                encoding="utf-8",
            )
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        with pytest.warns(UserWarning, match="unflushed"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
            )
        assert records == [], f"a {shape} spawn file must defer reunion"
        assert path.exists(), "corrupt spawn evidence is retained, never consumed"

    def test_spawn_file_foreign_ignored(self, engaged: Path, tmp_path: Path) -> None:
        """#88R23-1: another producer's spawn file never blocks this one."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
        )
        slot = engaged / "probe-aaaaaaaa-1-00000000.json"
        self._plant_spawn_file(
            engaged,
            parent_uuid=_UUID_B,
            seq=1,
            pid=pid,
            birth=birth,
            slot=slot,
        )
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert any(rec.get("$report_type") == "CallCountersPartial" for rec in records)

    def test_spawn_file_foreign_named_torn_ignored(self, engaged: Path, tmp_path: Path) -> None:
        """#88R24-2: torn bytes route by filename hint, never block everyone."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
        )
        torn = engaged / "spawn-cccccccc-0-feedface.json"
        torn.write_text("{torn", encoding="utf-8")
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert any(rec.get("$report_type") == "CallCountersPartial" for rec in records)
        assert torn.exists(), "foreign debris is not ours to consume"

    def test_spawn_file_mistyped_parent_scoped_by_filename(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R24-2: a parent-mute file defers only its filename owner."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
        )
        slot = engaged / "probe-aaaaaaaa-1-00000000.json"
        foreign = engaged / "spawn-cccccccc-1-bead01.json"
        foreign.write_text(
            json.dumps({"parent_uuid": "zzz", "probe_seq": 1, "slot": str(slot), "pid": 1}),
            encoding="utf-8",
        )
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
        )
        assert any(rec.get("$report_type") == "CallCountersPartial" for rec in records)
        assert foreign.exists()

    def test_pid_representability_contracts(self) -> None:
        """#88R25-5: representability bounds + OverflowError-neutral liveness."""
        assert durability._pid_representable(1) is True
        assert durability._pid_representable(2**31 - 1) is True
        assert durability._pid_representable(0) is False
        assert durability._pid_representable(-1) is False
        assert durability._pid_representable("123") is False  # type: ignore[arg-type]
        if sys.platform == "win32":
            assert durability._pid_representable(2**31) is True
            assert durability._pid_representable(2**32) is False
        else:
            assert durability._pid_representable(2**31) is False
        assert durability._incarnation_alive(2**63, None) is True
        assert durability._pid_exists(2**63) is True
        assert durability.birth_token_for_pid(2**63) is None

    def test_path_is_dir_follows_symlinks(self, tmp_path: Path) -> None:
        """#88R25-7: the tri-state dir check follows links (0.3.0 parity)."""
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real, target_is_directory=True)
        assert durability._path_is_dir(link) == "present"
        assert durability._path_is_dir(real) == "present"
        plain = tmp_path / "file.json"
        plain.write_text("{}", encoding="utf-8")
        assert durability._path_is_dir(plain) == "missing"
        file_link = tmp_path / "file-link"
        file_link.symlink_to(plain)
        assert durability._path_is_dir(file_link) == "missing"
        broken = tmp_path / "broken"
        broken.symlink_to(tmp_path / "absent")
        assert durability._path_is_dir(broken) == "missing"
        loop_a = tmp_path / "loop-a"
        loop_b = tmp_path / "loop-b"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
        # ELOOP exists only on POSIX; Windows reports the loop through a
        # non-missing errno, so the same link reads unreadable there.
        # Both outcomes are conservative (skip-as-before vs hold/defer).
        assert durability._path_is_dir(loop_a) == (
            "missing" if sys.platform != "win32" else "unreadable"
        )

    def test_symlinked_registrations_dir_collected(self, engaged: Path, tmp_path: Path) -> None:
        """#88R25-7: a symlinked registrations dir still collects its producers."""
        pid, _ = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        reg_dir = engaged / durability.REGISTRY_DIRNAME
        moved = engaged / "registrations-real"
        reg_dir.rename(moved)
        reg_dir.symlink_to(moved, target_is_directory=True)
        records = _collect_crashed88(engaged, tmp_path / "child.jsonl")
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert partials[0]["total_calls"] == 2

    def test_registryless_barrier_defers_while_child_unflushed(self, engaged: Path) -> None:
        """#88R22-4: orphan barrier reunion waits too."""
        proc = _live_sleeper()
        try:
            pid, birth = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=birth,
                in_progress=_counts_block(5),
                lost_keys=[{"parent_uuid": _UUID_A, "probe_seq": 0}],
            )
            self._plant_unflushed_spawn(engaged, planted, proc)
            Path(planted["registry"]).unlink()
            with pytest.warns(UserWarning, match="unflushed"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert _UUID_A in plan["unresolved"]
            assert proc.poll() is None
            assert Path(planted["sidecar"]).exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_listed_prune_reads_once(self, engaged: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """#88R13-2c: listed prune verifies and classifies one read."""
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
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        tmp = _plant_probe_tmp(probe, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]]))
        real_unlink = Path.unlink
        blocked = True

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if blocked and self.name in {probe.name, tmp.name}:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        assert probe.exists()
        assert tmp.exists()
        blocked = False
        real_read_text = durability._read_text_with_retry
        text_reads = {"count": 0}

        def _counting_read_text(path: Path) -> str:
            if path.name == tmp.name:
                text_reads["count"] += 1
            return real_read_text(path)

        patch_durability(monkeypatch, "_read_text_with_retry", _counting_read_text)
        second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert text_reads["count"] == 0, "listed prune never re-reads as text"
        assert not probe.exists()
        assert not tmp.exists()

    def test_marker_slot_debris_listed_for_cleanup(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R14-4: a marker's slot tmps stage with the marker."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", None, 1]],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        tmp = slot.with_name(f"{slot.name}.tmp-4242")
        tmp.write_text("{torn", encoding="utf-8")
        real_unlink = Path.unlink
        blocked = True

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if blocked and self.name == tmp.name:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        assert marker.exists()
        assert tmp.exists()
        staged = json.loads(
            (engaged / durability.BARRIER_STAGING_FILENAME).read_text(encoding="utf-8")
        )
        listed = {entry["path"] for entry in staged["cleanup_targets"]}
        assert str(marker) in listed
        assert str(tmp) in listed, "slot debris stages with its marker"
        blocked = False
        second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert not marker.exists()
        assert not tmp.exists()

    def test_targets_absent_disables_adoption_silently(self, engaged: Path) -> None:
        """#88R11-6: pre-targets staging adopts nothing (no legacy warn)."""
        import warnings

        pid, birth = _dead_pid_with_birth()
        probe = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_probeid_identity(_UUID_A),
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
                }
            ),
            encoding="utf-8",
        )
        with warnings.catch_warnings(record=True) as record:
            warnings.simplefilter("always")
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert probe.exists()
        assert any("not a staged cleanup target" in str(w.message) for w in record)
        assert not any("cleanup_targets" in str(w.message) for w in record)

    def test_reuse_before_acquire_never_signals_a_recycled_pid(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth + 1,
                in_progress=_counts_block(5),
            )
            registry = durability.read_registry_file(planted["registry"])
            assert registry is not None
            assert durability.verify_producer(registry) == "dead"
            signaled: list[str] = []

            def _spy(*args: Any, **kwargs: Any) -> Any:
                signaled.append("signaled")
                raise AssertionError("must not signal a recycled pid")

            patch_durability(monkeypatch, "_terminate_verified", _spy)
            assert durability.fence_producer(registry) == "fenced"
            assert signaled == []
            assert proc.poll() is None, "the live unrelated process survived"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_unverifiable_producer_is_unresolved_without_signaling(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=12345,
                in_progress=_counts_block(5),
            )
            registry = durability.read_registry_file(planted["registry"])
            assert registry is not None
            patch_durability(monkeypatch, "birth_token_for_pid", lambda _pid: None)
            assert durability.verify_producer(registry) == "unknown"
            signaled: list[str] = []

            def _spy(*args: Any, **kwargs: Any) -> Any:
                signaled.append("signaled")
                raise AssertionError("must not signal an unverified producer")

            patch_durability(monkeypatch, "_terminate_verified", _spy)
            with pytest.warns(UserWarning, match="unresolved"):
                assert durability.fence_producer(registry) == "unresolved"
            assert signaled == []
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_dead_producer_fences_without_signaling(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        registry = durability.read_registry_file(planted["registry"])
        assert registry is not None
        assert durability.verify_producer(registry) == "dead"
        signaled: list[str] = []

        def _spy(*args: Any, **kwargs: Any) -> Any:
            signaled.append("signaled")
            raise AssertionError("must not signal a dead producer")

        patch_durability(monkeypatch, "_terminate_verified", _spy)
        assert durability.fence_producer(registry) == "fenced"
        assert signaled == []

    def test_incarnation_alive_treats_malformed_birth_as_missing(self) -> None:
        """#88R34-4: malformed births prove nothing; exit proof still kills."""
        proc = _live_sleeper()
        try:
            assert proc.poll() is None
            for bad in ("unreadable", -1, True, 1.5, (1,)):
                assert durability._incarnation_alive(proc.pid, bad) is True, bad
            dead_pid, _ = _dead_pid_with_birth()
            if not durability._pid_dead_proven(dead_pid):
                pytest.skip(f"planted pid {dead_pid} recycled before the check")
            for bad in ("unreadable", -1, True, None):
                assert durability._incarnation_alive(dead_pid, bad) is False, bad
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=30)

    def test_incarnation_running_proven_needs_pinned_life(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R35-8: only a pinned running observation proves life."""
        if durability._pinning_backend() != "pidfd":
            pytest.skip("pinned proof needs pidfd")
        live = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(live.pid)
            assert birth is not None
            assert durability._incarnation_running_proven(live.pid, birth) is True
            dead = subprocess.Popen([sys.executable, "-c", "pass"])
            dead.wait(timeout=30)
            assert durability._incarnation_running_proven(dead.pid, 424243) is False
            zombie = subprocess.Popen(
                [sys.executable, "-c", "pass"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                zb = durability.birth_token_for_pid(zombie.pid)
                assert zb is not None, "an unreaped zombie keeps a readable birth"
                # Wait for Z state without reaping (nobody waits here,
                # so the exit lands as an unreaped zombie deterministically).
                for _ in range(300):
                    state = (
                        Path(f"/proc/{zombie.pid}/stat")
                        .read_text(encoding="utf-8")
                        .rsplit(")", 1)[1]
                        .split()[0]
                    )
                    if state == "Z":
                        break
                    time.sleep(0.01)
                else:
                    pytest.fail("the child never reached zombie state")
                assert durability._incarnation_running_proven(zombie.pid, zb) is False
            finally:
                zombie.wait(timeout=30)

            def _eio(*args: Any, **kwargs: Any) -> Any:
                raise OSError(errno.EIO, "injected liveness-query fault")

            monkeypatch.setattr(os, "pidfd_open", _eio)
            assert durability._incarnation_running_proven(live.pid, birth) is False
        finally:
            if live.poll() is None:
                live.terminate()
                live.wait(timeout=30)

    def test_registry_committed_delta_holds_novel_returns(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R39-8b: registry committed deltas hold uncovered counts too."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        _require_dead_producer(planted)
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker_src.rename(
            marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        )
        slot0 = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        _plant_probe_tmp(slot0, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]]))
        prior = _committed_child(tmp_path, pid, _counts_block(10), name="prior.jsonl")
        with pytest.warns(UserWarning, match="unresolved rewrite"):
            first = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert first["barrier_ok"] is True
        _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        novel = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=5,
            counters=[["m", "C_Digest", 9, 3]],
            identity=_probeid_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="novelnov",
        )
        # R44-G1G2 (b): uncovered counts hold via the marker-covered
        # deferral now -- the hold reports unresolved and publishes
        # nothing, not even marginal key-only deltas.
        with pytest.warns(UserWarning, match="lack a checkpoint publication"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan["barrier_ok"] is True
        assert _UUID_A in plan["unresolved"], "the hold reports unresolved"
        assert plan["cache_records"].get("a.py", []) == [], "no delta publishes"
        deltas = [rec for rec in plan["cache_records"].get("a.py", []) if rec.get("recovered_keys")]
        assert len(deltas) == 0, "no delta publishes on the unproved route"
        _, _, _, _, holds, _, _, _ = durability._load_barrier_staging(engaged)
        assert _UUID_A in holds, "the hold stages durably for retry"
        assert novel.exists(), "novel evidence is preserved"
        assert Path(planted["sidecar"]).exists(), "the association is preserved"
        assert Path(planted["registry"]).exists(), "the registry is preserved"
        for rec in plan["cache_records"].get("a.py", []):
            assert '"9"' not in json.dumps(rec), "uncovered returns never publish"

    def test_registry_committed_sweep_validates_sidecar_body(self, engaged: Path) -> None:
        """#88R36-5: registry committed sweep withholds on a foreign body."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
        )
        sidecar = Path(planted["sidecar"])
        payload = json.loads(sidecar.read_text(encoding="utf-8"))
        payload["worker_uuid"] = _UUID_B
        sidecar.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.warns(UserWarning, match="retained"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert swept["removed"] == 0
        assert sidecar.exists()
        assert Path(planted["registry"]).exists()

    def test_registry_credit_sweep_withholds_missing_body_uuid(self, engaged: Path) -> None:
        """#88R36-5: registry run credit withholds on a missing body uuid."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        _require_dead_producer(planted)
        sidecar = Path(planted["sidecar"])
        payload = json.loads(sidecar.read_text(encoding="utf-8"))
        del payload["worker_uuid"]
        sidecar.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.warns(UserWarning, match="retained"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert swept["removed"] == 0
        assert sidecar.exists()
