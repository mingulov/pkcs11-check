"""Durability sweep theme, SF-E hold-loss-cross (v0.3.3 M1d).

Split verbatim from ``test_call_counters_durability.py``: the SF-E
methods of ``TestSweepAndFence`` in source order. Sweep-only helpers
stay in the big file (imported); shared planters are duplicated
byte-identical per needing file (see NOTE).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core._jsonl_extract import extract_call_counters_from_jsonl
from tests._counters_fixtures import _session_record
from tests._durability_fakes import (
    _RUN,
    _UUID_A,
    _UUID_B,
    _collect_crashed88,
    _counts_block,
    _dead_pid_with_birth,
    _f2_identity,
    _lost_key,
    _marker,
    _plant_probe_orphan,
    _plant_probe_tmp,
    _plant_producer,
    _probe_tmp_payload,
    _write_jsonl,
)
from tests._durability_fakes import engaged as engaged
from tests.test_call_counters_durability import (
    _committed_child,
    _entry_only_block,
    _live_sleeper,
    _require_dead_producer,
)

# NOTE (M1d split): the `X as X` fixture import above is a deliberate
# re-export - `engaged` must be a module-level name so pytest injects it
# into the test params below. (isort keeps as-imports split.)
# NOTE (M1d sweep split): sweep-only helpers live in the big file (they
# serve staying sweep tops/classes too), hence the import above; fakes
# holds cross-theme names only.


# --------------------------------------------------------------------------
# SF-E hold-loss-cross: marker holds + loss binders + cross routes
# --------------------------------------------------------------------------


class TestSweepAndFence:
    def test_parentless_probe_adopted_after_parents_gone(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R10-4c: a held probe converges on retry once its parents went."""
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
        tmp = _plant_probe_tmp(probe, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]]))
        held_names = {probe.name, tmp.name}
        real_unlink = Path.unlink
        blocked = True

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if blocked and self.name in held_names:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        assert probe.exists()
        assert tmp.exists()
        assert first["cleanup_held"] != []
        blocked = False
        second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert second["cache_records"] == first["cache_records"]
        assert not probe.exists()
        assert not tmp.exists()

    def test_two_claimant_ambiguity_with_live_writer_withholds(self, engaged: Path) -> None:
        """#88R35-6: ambiguity hides no live claimant from the veto."""
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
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
            slot = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, pid=dead, birth=None)
            self._plant_spawn_file(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                pid=dead,
                birth=dead_birth,
                slot=slot,
            )
            self._plant_spawn_file(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                pid=proc.pid,
                birth=birth,
                slot=slot,
                nonce="bead02",
            )
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert slot.exists()
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)

    def test_vanished_relative_never_fences_orphan(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-1: a record gone since resolution never upgrades to a fence."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            pid, parent_birth = _dead_pid_with_birth()
            _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=pid,
                birth=parent_birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            slot = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, pid=None, birth=None)
            # The resolution scan observed the writer (e.g. a relative
            # record); the fence re-scan observes nothing: no spawn
            # files are planted. The fence must not read the empty
            # re-scan as certain: the resolution carries certain=False.
            monkeypatch.setattr(
                durability, "_probe_spawn_identity", lambda *args: (proc.pid, birth, False)
            )
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert slot.exists()
            assert proc.poll() is None, "a vanished record never authorizes a fence"
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)

    def test_vanished_relative_never_fences_marker(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-1: the marker gate reads the resolution's certainty too."""
        if not sys.platform.startswith("linux") and sys.platform != "win32":
            pytest.skip("verified fencing needs pidfd or a process handle")
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            pid, _ = _dead_pid_with_birth()
            _plant_producer(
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
                identity=_f2_identity(_UUID_A),
                pid=None,
                birth=None,
            )
            marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
            marker_src.rename(marker)
            # Uncertain resolution (the fence re-scan observes nothing):
            # the marker gate must defer, never fence.
            monkeypatch.setattr(
                durability, "_probe_spawn_identity", lambda *args: (proc.pid, birth, False)
            )
            with pytest.warns(UserWarning, match="deferred"):
                _collect_crashed88(engaged, engaged / "child.jsonl")
            assert marker.exists()
            assert proc.poll() is None, "a vanished record never authorizes a fence"
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=30)

    def test_replayed_tmp_replacement_defers(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-4: a replayed tmp swapped under its name defers publication."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        slot = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", None, 2]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        tmp = _plant_probe_tmp(
            slot, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 2]]), pid=1001
        )
        real_revalidate = durability._revalidate_adopted_evidence
        swapped: list[str] = []

        def _swap_then_delegate(*args: Any, **kwargs: Any) -> Any:
            if not swapped:
                swapped.append("tmp")
                tmp.write_text(
                    json.dumps(_probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 5]])),
                    encoding="utf-8",
                )
            return real_revalidate(*args, **kwargs)

        monkeypatch.setattr(durability, "_revalidate_adopted_evidence", _swap_then_delegate)
        with pytest.warns(UserWarning, match="deferred"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert swapped == ["tmp"]
        assert plan["barrier_ok"] is True
        assert _UUID_A in plan["unresolved"]
        assert slot.exists() and tmp.exists()

    def test_rejected_tmp_replacement_defers(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-4: a rejected tmp swapped under its name defers publication."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        slot = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", None, 2]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        tmp = _plant_probe_tmp(
            slot, _probe_tmp_payload(_UUID_A, 0, [["m", "C_Digest", 0, 2]]), pid=1001
        )
        real_revalidate = durability._revalidate_adopted_evidence
        swapped: list[str] = []

        def _swap_then_delegate(*args: Any, **kwargs: Any) -> Any:
            if not swapped:
                swapped.append("tmp")
                tmp.write_text(
                    json.dumps(_probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 9]])),
                    encoding="utf-8",
                )
            return real_revalidate(*args, **kwargs)

        monkeypatch.setattr(durability, "_revalidate_adopted_evidence", _swap_then_delegate)
        with pytest.warns(UserWarning, match="deferred"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert swapped == ["tmp"]
        assert plan["barrier_ok"] is True
        assert _UUID_A in plan["unresolved"]
        assert slot.exists() and tmp.exists()

    def test_replayed_tmp_replacement_defers_collect(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-4: unit collection re-hashes replayed tmps too."""
        import warnings

        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        slot = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", None, 2]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        tmp = _plant_probe_tmp(
            slot, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 2]]), pid=1001
        )
        real_revalidate = durability._revalidate_adopted_evidence
        swapped: list[str] = []

        def _swap_then_delegate(*args: Any, **kwargs: Any) -> Any:
            if not swapped:
                swapped.append("tmp")
                tmp.write_text(
                    json.dumps(_probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 5]])),
                    encoding="utf-8",
                )
            return real_revalidate(*args, **kwargs)

        monkeypatch.setattr(durability, "_revalidate_adopted_evidence", _swap_then_delegate)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        # R43-FIX: the swap still lands (revalidation runs) but the held
        # orphan never adopts, so the mutation is never observed and the
        # B-LB-3 hold below -- not a deferral -- owns the outcome.
        assert swapped == ["tmp"]
        assert records == []
        assert slot.exists() and tmp.exists()
        texts = [str(found.message) for found in seen]
        # R43-FIX: the hold voice names the trigger (returns unpublished
        # by the session) and the retention.
        assert any(
            "uncovered" in text and "unpublished" in text and "evidence retained" in text
            for text in texts
        ), texts
        # R43-FIX: held, explicitly not deferred -- unconsumed evidence
        # needs no revalidation, so no deferral is recorded.
        assert not any("deferred" in text for text in texts), texts

    def test_replayed_tmp_replacement_fault_defers_collect(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R44-G9: fault sibling of test_replayed_tmp_replacement_defers_collect.

        The crashed child adopts the replayed tmp (no superseding
        session, so the F10 hold never engages); a swap injected at
        revalidation entry then defers the producer instead of
        publishing through stale evidence.
        """
        import warnings

        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        slot = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", None, 2]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        tmp = _plant_probe_tmp(
            slot, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 2]]), pid=1001
        )
        real_revalidate = durability._revalidate_adopted_evidence
        adopted_calls: list[dict[str, Any]] = []
        swapped: list[str] = []

        def _swap_then_delegate(*args: Any, **kwargs: Any) -> Any:
            adopted_calls.append(
                {
                    "worker": args[1],
                    "consumed": [str(path) for path in args[3]],
                    "digests": dict(args[4] or {}),
                }
            )
            if not swapped and args[1] == _UUID_A:
                swapped.append("tmp")
                tmp.write_text(
                    json.dumps(_probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 5]])),
                    encoding="utf-8",
                )
            return real_revalidate(*args, **kwargs)

        monkeypatch.setattr(durability, "_revalidate_adopted_evidence", _swap_then_delegate)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
            )
        # (1) ADOPTED: revalidation ran over the adopted evidence -- the
        # slot rode consumed and the tmp rode bound digests.
        mine = [call for call in adopted_calls if call["worker"] == _UUID_A]
        assert mine, "revalidation must see the adopted producer"
        assert any(str(slot) in call["consumed"] for call in mine), adopted_calls
        assert any(str(tmp) in call["digests"] for call in mine), adopted_calls
        # (2) FIRED: the hook swapped the adopted tmp and revalidation
        # observed the divergence.
        assert swapped == ["tmp"]
        texts = [str(found.message) for found in seen]
        assert any("deferred" in text for text in texts), texts
        # (3) DEFERRAL blocks authority: nothing publishes, nothing is
        # consumed, the evidence retains for a later pass.
        assert records == []
        assert slot.exists() and tmp.exists()

    def test_late_live_launch_defers_collect(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-4: a launch landing after adjudication defers publication."""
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
            launch_path = engaged / f"spawn-{_UUID_A[:8]}-0-bead01.json"
            launch_path.write_text(
                json.dumps(
                    {
                        "parent_uuid": _UUID_A,
                        "probe_seq": 0,
                        "slot": str(slot),
                        "pid": proc.pid,
                        "birth_token": birth,
                    }
                ),
                encoding="utf-8",
            )
            real_read_spawns = durability._read_spawn_file_records
            calls: list[str] = []

            def _hide_until_revalidation(root: Path, *args: Any, **kwargs: Any) -> Any:
                calls.append("read")
                if len(calls) <= 2:
                    return []
                return real_read_spawns(root, *args, **kwargs)

            monkeypatch.setattr(durability, "_read_spawn_file_records", _hide_until_revalidation)
            child = _committed_child(tmp_path, dead, _counts_block(10))
            with pytest.warns(UserWarning, match="deferred"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert len(calls) >= 3, "the launch must surface at revalidation"
            assert records == [], "late evidence never publishes blind"
            assert slot.exists()
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_late_live_launch_defers_barrier(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-4: barrier publication revalidates launches too."""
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
            launch_path = engaged / f"spawn-{_UUID_A[:8]}-0-bead01.json"
            launch_path.write_text(
                json.dumps(
                    {
                        "parent_uuid": _UUID_A,
                        "probe_seq": 0,
                        "slot": str(slot),
                        "pid": proc.pid,
                        "birth_token": birth,
                    }
                ),
                encoding="utf-8",
            )
            real_read_spawns = durability._read_spawn_file_records
            calls: list[str] = []

            def _hide_until_revalidation(root: Path, *args: Any, **kwargs: Any) -> Any:
                calls.append("read")
                if len(calls) <= 2:
                    return []
                return real_read_spawns(root, *args, **kwargs)

            monkeypatch.setattr(durability, "_read_spawn_file_records", _hide_until_revalidation)
            with pytest.warns(UserWarning, match="deferred"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert len(calls) >= 3, "the launch must surface at revalidation"
            assert plan["barrier_ok"] is True
            assert _UUID_A in plan["unresolved"]
            assert slot.exists()
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_replaced_slot_bytes_defer_collect(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-4: post-adjudication byte moves defer, even with dead writers."""
        dead, _ = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=dead,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        slot = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, pid=dead, birth=None)
        real_hash = durability._sha256_regular_file_hex
        monkeypatch.setattr(durability, "_sha256_regular_file_hex", lambda path: "0" * 64)
        child = _committed_child(tmp_path, dead, _counts_block(10))
        with pytest.warns(UserWarning, match="deferred"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert real_hash(slot) != "0" * 64, "the mock must diverge from real bytes"
        assert records == [], "moved bytes never publish"
        assert slot.exists()

    def test_unanchored_basename_launch_vetoes(self, engaged: Path, tmp_path: Path) -> None:
        """#88R36-4: a writer-cwd spelling vetoes without fence authority.

        Committed route: no outstanding check preempts, so the
        basename fallback in the veto is load-bearing here.
        """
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
                slot=f"writerdir/{slot.name}",
            )
            child = _committed_child(tmp_path, dead, _counts_block(10))
            with pytest.warns(UserWarning, match="withheld|deferred"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert records == [], "ambiguity vetoes healing"
            assert slot.exists(), "ambiguity vetoes consumption"
            assert proc.poll() is None, "ambiguity never fences"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_withheld_marker_survives_retry(self, engaged: Path) -> None:
        """#88R11-2: a withheld marker is not adoption authority."""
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
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=birth,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        tmp = _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]]))
        with pytest.warns(UserWarning, match="recovery withheld"):
            first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        assert marker.exists()
        assert tmp.exists()
        with pytest.warns(UserWarning, match="not a staged cleanup target"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert second["cache_records"] == first["cache_records"]
        assert marker.exists(), "withhold survives the retry"
        assert tmp.exists()

    def test_resolved_marker_adopts_its_debris_tmps(self, engaged: Path) -> None:
        """#88R11-2: a resolved slot converges marker and debris together."""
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
        tmp = slot.with_name(f"{slot.name}.tmp-4242")
        tmp.write_text("{torn", encoding="utf-8")
        digest = hashlib.sha256(marker.read_bytes()).hexdigest()
        tmp_digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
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
                    "cleanup_targets": [
                        {"path": str(marker), "sha256": digest},
                        {"path": str(tmp), "sha256": tmp_digest},
                    ],
                }
            ),
            encoding="utf-8",
        )
        plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert not marker.exists()
        assert not tmp.exists()

    def test_rejected_replay_read_stages_nothing(self, engaged: Path) -> None:
        """#88R16-3: a gate-rejected tmp never inherits authorization."""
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
        foreign = _plant_probe_tmp(
            probe,
            _probe_tmp_payload("c" * 32, 0, [["m", "C_Digest", 0, 9]], parent_uuid=_UUID_A),
        )
        plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert probe.exists(), "the foreign rewrite holds its slot"
        assert foreign.exists()
        assert plan["cleanup_held"] != []
        staged = json.loads(
            (engaged / durability.BARRIER_STAGING_FILENAME).read_text(encoding="utf-8")
        )
        listed = {entry["path"] for entry in staged["cleanup_targets"]}
        assert str(foreign) not in listed

    def test_orphan_committed_never_heals_uncovered(self, engaged: Path, tmp_path: Path) -> None:
        """#88R17-1: registryless committed routes never heal uncovered orphans."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=birth,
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
        Path(planted["registry"]).unlink()
        # R44-G1G2 (b): the uncovered orphan holds the whole family --
        # nothing stages, the sidecar + orphan survive, and the merge
        # reads the session alone.
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan["barrier_ok"] is True
        assert _UUID_A in plan["unresolved"]
        assert plan["cache_records"].get("a.py", []) == [], "the hold stages nothing"
        for rec in plan["cache_records"].get("a.py", []):
            assert rec.get("recovered_keys") in (None, [])
        texts = [str(item.message) for item in seen]
        assert any(
            "unproved probe version" in text and "winning publication" in text for text in texts
        ), texts
        assert Path(planted["sidecar"]).exists(), "the held sidecar survives"
        assert orphan.exists(), "the uncovered orphan survives"
        stream = [
            {"$report_type": "SessionStart"},
            _marker("a.py", 0),
            session,
            *plan["cache_records"].get("a.py", []),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ]
        payload = extract_call_counters_from_jsonl(_write_jsonl(tmp_path / "merged.jsonl", stream))
        assert payload is not None
        assert payload["total_calls"] == 2, "session supersedes the refold"
        assert payload["complete"] is False
        assert payload["probes_lost"] == 1

    def test_postmortem_marker_with_live_writer_fences(self, engaged: Path) -> None:
        """#88R17-4: postmortem fences a live marker writer before healing."""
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
            marker_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", None, 1]],
                identity=_f2_identity(_UUID_A),
                pid=proc.pid,
                birth=birth,
            )
            marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
            marker_src.rename(marker)
            records = _collect_crashed88(engaged, engaged / "child.jsonl")
            assert proc.poll() is not None, "postmortem fences first"
            partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
            assert len(partials) == 1
            assert partials[0]["recovered_keys"] == [{"parent_uuid": _UUID_A, "probe_seq": 0}]
            assert not marker.exists()
            assert not Path(planted["registry"]).exists()
            assert not Path(planted["sidecar"]).exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_withheld_marker_reconciles_after_replay(self, engaged: Path, tmp_path: Path) -> None:
        """#88R18-1: a replay-proved slot releases its marker in one pass.

        #88R44-G3 premise: the replay no longer releases the marker --
        the committed collect gates the marker heal and no staged
        snapshot or fold witness proves incorporation, so the heal
        withholds loudly with every file retained.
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
        tmp = _plant_probe_tmp(orphan, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        # R43-F7b: complete sessions include observed probe calls --
        # the marker's exact (m, test, C_Digest, rv 0, 1) leaf joins the
        # session block: 10 C_Login + 1 C_Digest = 11 calls.
        block = _counts_block(10)
        block["total_calls"] = 11
        block["by_module"]["m"]["calls"] = 11
        block["by_module"]["m"]["buckets"]["test"]["calls"] = 11
        block["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"] = {
            "calls": 1,
            "by_rv": {"0": {"name": "CKR_OK", "count": 1}},
        }
        child = _committed_child(
            tmp_path,
            pid,
            block,
            receipts=[{"worker_uuid": _UUID_B, "probe_seq": 0}],
        )
        # #88R44-G3 premise: the replay no longer releases the marker --
        # the committed collect gates the marker heal and no staged
        # snapshot or occurrence-bound fold witness proves
        # incorporation, so the heal withholds loudly and every file
        # retains for a covering pass.
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert partials == [], "the unproved heal publishes nothing"
        assert Path(planted["registry"]).exists(), "the held family retains"
        assert Path(planted["sidecar"]).exists()
        assert marker.exists(), "the marker retains for a covering pass"
        assert orphan.exists()
        assert tmp.exists()
        texts = [str(found.message) for found in seen]
        assert any("recovery withheld" in text for text in texts), texts
        assert any(
            "withholds recovery" in text
            and f"({_UUID_A}, 0)" in text
            and "no staged snapshot or occurrence-bound fold witness binds this exact version"
            in text
            and "evidence retained" in text
            for text in texts
        ), texts
        assert any("operator adjudication" in text for text in texts), texts

    def test_withheld_marker_ignores_torn_baseline(self, engaged: Path, tmp_path: Path) -> None:
        """#88R19-1: a debris-consumed baseline proves no receipt."""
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
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        slot.write_text("{torn", encoding="utf-8")
        tmp = _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="recovery withheld"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert marker.exists(), "a torn baseline proves nothing about the marker's receipt"
        assert tmp.exists()
        assert slot.exists(), "the unadjudicated tmp holds its baseline for retry"
        assert Path(planted["registry"]).exists()
        assert Path(planted["sidecar"]).exists()

    def test_withheld_marker_ignores_foreign_receipt_baseline(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R19-1: a baseline proving another receipt releases nothing."""
        import warnings

        child_c = "c" * 32
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows_b = [["m", "C_Digest", 0, 1]]
        rows_c = [["m", "C_Digest", 0, 2]]
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows_b],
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
            child_uuid=child_c,
            counters=[list(row) for row in rows_c],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        assert baseline == slot
        _plant_probe_tmp(baseline, _probe_tmp_payload(child_c, 0, [list(row) for row in rows_c]))
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        # R43-FIX: HOLD publishes no partial -- the uncovered fold waits
        # for a covering publication instead of folding silently.
        assert partials == []
        # R43-FIX: the held baseline retains with the marker (no consume).
        assert baseline.exists(), "the held baseline retains"
        assert marker.exists(), "the foreign receipt's fold proves nothing here"
        assert Path(planted["registry"]).exists()
        texts = [str(found.message) for found in seen]
        # R43-FIX: the withhold voice still fires (the reconcile stays blocked).
        assert any("recovery withheld" in text for text in texts), texts
        # R43-FIX: the B-LB-3 hold voice names the trigger (returns
        # unpublished by the session) and the retention.
        assert any(
            "uncovered" in text and "unpublished" in text and "evidence retained" in text
            for text in texts
        ), texts
        # R43-FIX: held, explicitly not deferred.
        assert not any("deferred" in text for text in texts), texts

    def test_withheld_marker_waits_for_refused_rewrite(self, engaged: Path, tmp_path: Path) -> None:
        """#88R19-1: an unadjudicated rewrite blocks the reconcile."""
        child_c = "c" * 32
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
        tmp = _plant_probe_tmp(orphan, _probe_tmp_payload(child_c, 0, [list(row) for row in rows]))
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="recovery withheld"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert marker.exists(), "the refused rewrite stays undecided"
        assert tmp.exists()
        assert Path(planted["registry"]).exists()

    def test_changed_marker_rolls_back_receipt_heal(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R19-3: a copy that withholds withdraws its receipt's heal."""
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
            rows = [["m", "C_Digest", None, 1]]
            first_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="aaaa1111",
                counters=[list(row) for row in rows],
                identity=_f2_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            first = first_src.with_name(first_src.name.replace("probe-", "probe-consumed-", 1))
            first_src.rename(first)
            second_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="ffff2222",
                counters=[list(row) for row in rows],
                identity=_f2_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            second = second_src.with_name(second_src.name.replace("probe-", "probe-consumed-", 1))
            second_src.rename(second)
            assert first.name < second.name
            live_payload = json.loads(second.read_text(encoding="utf-8"))
            live_payload["pid"] = proc.pid
            live_text = json.dumps(live_payload)
            real_read = durability._read_json_evidence_digested
            flipped = False

            def _flipping_read(path: Path) -> tuple[str, Any | None, str | None]:
                nonlocal flipped
                if path == second and not flipped:
                    flipped = True
                    second.write_text(live_text, encoding="utf-8")
                return real_read(path)

            monkeypatch.setattr(durability, "_read_json_evidence_digested", _flipping_read)
            child = _committed_child(tmp_path, pid, _counts_block(10))
            with pytest.warns(UserWarning, match="recovery withheld"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert flipped, "the mid-pass rewrite must have landed"
            assert records == []
            assert first.exists(), "the early heal rolls back with its receipt"
            assert second.exists()
            assert Path(planted["registry"]).exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_foreign_markers_cannot_hold_owned_receipt(self, engaged: Path, tmp_path: Path) -> None:
        """#88R19-4: only valid, owned markers feed receipt-level holds.

        #88R44-G3 premise: the owned copy no longer resolves either --
        the committed collect gates its marker heal and no staged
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
            rows = [["m", "C_Digest", None, 1]]
            owned_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[list(row) for row in rows],
                identity=_f2_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            owned = owned_src.with_name(owned_src.name.replace("probe-", "probe-consumed-", 1))
            owned_src.rename(owned)
            foreign_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="aaaa1111",
                counters=[list(row) for row in rows],
                identity={**_f2_identity("f" * 32), "run_id": _RUN, "unit": "a.py"},
                pid=proc.pid,
                birth=None,
            )
            foreign = engaged / f"probe-consumed-{_UUID_A}-0-aaaa1111.json"
            foreign_src.rename(foreign)
            stray_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="bbbb2222",
                counters=[list(row) for row in rows],
                identity=_f2_identity(_UUID_A, run_id="R2"),
                pid=proc.pid,
                birth=None,
            )
            stray = stray_src.with_name(stray_src.name.replace("probe-", "probe-consumed-", 1))
            stray_src.rename(stray)
            invalid_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="cccc3333",
                counters=[list(row) for row in rows],
                identity=_f2_identity(_UUID_A),
                pid=proc.pid,
                birth=None,
            )
            invalid = invalid_src.with_name(
                invalid_src.name.replace("probe-", "probe-consumed-", 1)
            )
            invalid_src.rename(invalid)
            broken = json.loads(invalid.read_text(encoding="utf-8"))
            del broken["counters"]
            invalid.write_text(json.dumps(broken), encoding="utf-8")
            # R43-F7b: complete sessions include observed probe calls --
            # the owned marker's exact (m, test, C_Digest, entries 1) leaf
            # joins the session block: 10 C_Login + 1 C_Digest = 11 calls.
            # No returns leaf: the marker claims rv None (entry observed,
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
            # #88R44-G3 premise: the owned copy gates its marker heal
            # too -- no staged snapshot or occurrence-bound fold
            # witness proves incorporation, so the heal withholds loudly
            # and the whole family retains (foreign, cross-run, and
            # even invalid debris wait with it).
            with warnings.catch_warnings(record=True) as seen:
                warnings.simplefilter("always")
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert proc.poll() is None
            partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
            assert partials == [], "the unproved heal publishes nothing"
            assert owned.exists(), "the held owned copy retains"
            assert foreign.exists(), "foreign markers retain silently"
            assert stray.exists(), "cross-run markers retain loudly"
            assert invalid.exists(), "the hold retains debris with the family"
            assert Path(planted["registry"]).exists(), "the held family retains"
            texts = [str(found.message) for found in seen]
            assert any("cross-run" in text for text in texts), texts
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

    def test_postmortem_holds_parents_for_unresolved_marker(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R19-6: an unreconciled marker keeps its retry route on the dead path."""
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
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        marker_src.rename(marker)
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        tmp = _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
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
        partial, lost = records
        assert lost["end_state"] == "killed"
        assert partial.get("recovered_keys", []) == []
        assert marker.exists()
        assert tmp.exists()
        assert Path(planted["registry"]).exists(), "the skip holds its parents"
        assert Path(planted["sidecar"]).exists()
        orphan = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        with pytest.warns(
            UserWarning, match="marker-covered returns lack a checkpoint publication"
        ):
            retry = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
            )
        # R43-F10: the retry defers instead of healing -- the C_Digest
        # rows the marker covers are published nowhere (not checkpoint,
        # not staged, not session), so a marker-only reunion would
        # delete unpublished evidence. The retry route stays open via
        # the deferral: a later effective publication converges it.
        assert retry == []
        assert marker.exists()
        assert tmp.exists()
        assert orphan.exists()
        assert Path(planted["registry"]).exists(), "the skip holds its parents"
        assert Path(planted["sidecar"]).exists()

    def test_contradictory_markers_block_reconcile(self, engaged: Path, tmp_path: Path) -> None:
        """#88R20-1: a receipt whose copies disagree never reconciles."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows_entry = [["m", "C_Digest", None, 1]]
        rows_cancel = [["m", "C_Digest", 1, 1]]  # CKR_CANCEL
        final_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            nonce="aaaa1111",
            counters=[list(row) for row in rows_entry],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        final = final_src.with_name(final_src.name.replace("probe-", "probe-consumed-", 1))
        final_src.rename(final)
        slot_a = engaged / f"probe-{_UUID_A[:8]}-0-aaaa1111.json"
        baseline = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            nonce="aaaa1111",
            counters=[list(row) for row in rows_entry],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        assert baseline == slot_a
        tmp = _plant_probe_tmp(
            baseline, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows_cancel])
        )
        live_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            nonce="bbbb2222",
            counters=[list(row) for row in rows_cancel],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        live = live_src.with_name(live_src.name.replace("probe-", "probe-consumed-", 1))
        live_src.rename(live)
        midrun = json.loads(live.read_text(encoding="utf-8"))
        midrun["finalized"] = False
        live.write_text(json.dumps(midrun), encoding="utf-8")
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="contradictory"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert final.exists()
        assert live.exists()
        assert baseline.exists()
        assert tmp.exists()
        assert Path(planted["registry"]).exists()

    def test_contradictory_markers_withdraw_direct_heal(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R20-1: a contradictory copy withdraws the early heal."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        first_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            nonce="aaaa1111",
            counters=[["m", "C_Digest", None, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        first = first_src.with_name(first_src.name.replace("probe-", "probe-consumed-", 1))
        first_src.rename(first)
        second_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            nonce="bbbb2222",
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        second = second_src.with_name(second_src.name.replace("probe-", "probe-consumed-", 1))
        second_src.rename(second)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="contradictory"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert first.exists(), "the early heal rolls back with its receipt"
        assert second.exists()
        assert Path(planted["registry"]).exists()

    def test_identical_duplicate_markers_heal_together(self, engaged: Path, tmp_path: Path) -> None:
        """#88R20-1 control: coherent duplicates resolve normally.

        #88R44-G3 premise: coherent duplicates no longer resolve --
        the committed collect gates the marker heal and no staged
        snapshot or fold witness proves incorporation, so the heal
        withholds loudly with every file retained.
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
        rows = [["m", "C_Digest", None, 1]]
        for nonce in ("aaaa1111", "bbbb2222"):
            src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce=nonce,
                counters=[list(row) for row in rows],
                identity=_f2_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            src.rename(src.with_name(src.name.replace("probe-", "probe-consumed-", 1)))
        # R43-F7b: complete sessions include observed probe calls --
        # the markers' exact (m, test, C_Digest, entries 1) leaf joins the
        # session block: 10 C_Login + 1 C_Digest = 11 calls. No returns
        # leaf: the markers claim rv None (entry observed, return never
        # seen), mirrored precisely; both duplicates carry this same
        # single leaf (one probe, one spend).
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
        # #88R44-G3 premise: coherent duplicates gate their shared
        # heal -- no staged snapshot or occurrence-bound fold witness
        # proves incorporation, so the heal withholds loudly and both
        # copies retain for a covering pass.
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert partials == [], "the unproved heal publishes nothing"
        assert len(list(engaged.glob("probe-consumed-*.json"))) == 2
        assert Path(planted["registry"]).exists(), "the held family retains"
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

    def test_contradictory_live_marker_registers_slot_hold(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R21-5: a live slot stays held even when its counts are contested."""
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
            first_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="aaaa1111",
                counters=[["m", "C_Digest", None, 1]],
                identity=_f2_identity(_UUID_A),
                pid=proc.pid,
                birth=None,
            )
            first = first_src.with_name(first_src.name.replace("probe-", "probe-consumed-", 1))
            first_src.rename(first)
            second_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="bbbb2222",
                counters=[["m", "C_Digest", 0, 1]],
                identity=_f2_identity(_UUID_A),
                pid=proc.pid,
                birth=None,
            )
            second = second_src.with_name(second_src.name.replace("probe-", "probe-consumed-", 1))
            second_src.rename(second)
            slot_b = engaged / f"probe-{_UUID_A[:8]}-0-bbbb2222.json"
            slot_b.write_text("{torn", encoding="utf-8")
            child = _committed_child(tmp_path, pid, _counts_block(10))
            with pytest.warns(UserWarning, match="contradictory"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
                )
            assert records == []
            assert proc.poll() is None
            assert first.exists()
            assert second.exists()
            assert slot_b.exists(), "the live writer may still publish here"
            assert Path(planted["registry"]).exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_identical_garbage_never_heals(self, engaged: Path, tmp_path: Path) -> None:
        """#88R21-6: agreed corruption still proves nothing."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows = [["m", "C_Digest", 0, True]]
        for nonce in ("aaaa1111", "bbbb2222"):
            src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce=nonce,
                counters=[list(row) for row in rows],
                identity=_f2_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            src.rename(src.with_name(src.name.replace("probe-", "probe-consumed-", 1)))
        child = _committed_child(tmp_path, pid, _counts_block(10))
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
        )
        assert records == []
        assert len(list(engaged.glob("probe-consumed-*.json"))) == 2
        assert Path(planted["registry"]).exists()

    def test_finalize_catches_late_torn_hold(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R21-2: a hold recorded anywhere blocks every affected heal."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows = [["m", "C_Digest", 0, 1]]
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
        torn = engaged / f"probe-consumed-{_UUID_A[:8]}-0-tttt4444.json"
        torn.write_text("{torn", encoding="utf-8")
        slot_t = engaged / f"probe-{_UUID_A[:8]}-0-tttt4444.json"
        tmp = _plant_probe_tmp(slot_t, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        real_list_tmps = durability._list_tmp_paths
        calls = 0

        def _hiding_list_tmps(directory: Path, prefix: str) -> list[Path] | None:
            nonlocal calls
            if prefix == f"{slot_t.name}.tmp-":
                calls += 1
                if calls == 1:
                    return []
            return real_list_tmps(directory, prefix)

        monkeypatch.setattr(durability, "_list_tmp_paths", _hiding_list_tmps)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="unresolved rewrite"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert calls >= 2, "the rewrite must surface mid-pass"
        assert records == []
        assert clean.exists(), "the late hold blocks the early copy"
        assert torn.exists()
        assert tmp.exists()
        assert Path(planted["registry"]).exists()

    def test_finalize_withholds_late_admitted_rewrite(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R21-2: a rewrite landing after its turn withholds at finalize."""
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
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        tmp = _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        real_list_tmps = durability._list_tmp_paths
        calls = 0

        def _hiding_list_tmps(directory: Path, prefix: str) -> list[Path] | None:
            nonlocal calls
            if prefix == f"{slot.name}.tmp-":
                calls += 1
                if calls <= 2:
                    return []
            return real_list_tmps(directory, prefix)

        monkeypatch.setattr(durability, "_list_tmp_paths", _hiding_list_tmps)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="keeps an unresolved rewrite"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert calls >= 3, "the rewrite must surface at finalize"
        assert records == []
        assert marker.exists()
        assert tmp.exists()
        assert Path(planted["registry"]).exists()

    def test_contradiction_preserves_live_writer_postmortem(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R22-5: contested groups keep their writers and evidence."""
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
                in_progress=_counts_block(5),
                lost_keys=[{"parent_uuid": _UUID_A, "probe_seq": 0}],
            )
            live_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="aaaa1111",
                counters=[["m", "C_Digest", None, 1]],
                identity=_f2_identity(_UUID_A),
                pid=proc.pid,
                birth=birth,
            )
            live = live_src.with_name(live_src.name.replace("probe-", "probe-consumed-", 1))
            live_src.rename(live)
            dead_src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce="bbbb2222",
                counters=[["m", "C_Digest", 0, 1]],
                identity=_f2_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            dead = dead_src.with_name(dead_src.name.replace("probe-", "probe-consumed-", 1))
            dead_src.rename(dead)
            slot_a = engaged / f"probe-{_UUID_A[:8]}-0-aaaa1111.json"
            slot_a.write_text("{torn", encoding="utf-8")
            tmp = _plant_probe_tmp(
                slot_a, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]])
            )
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
            with pytest.warns(UserWarning, match="contradictory"):
                records = durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-9
                )
            assert [rec["$report_type"] for rec in records] == [
                "CallCountersPartial",
                "CallCountersLost",
            ]
            assert proc.poll() is None, "contested writers are never fenced"
            assert live.exists()
            assert dead.exists()
            assert slot_a.exists()
            assert tmp.exists()
            assert Path(planted["registry"]).exists()
            assert Path(planted["sidecar"]).exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_identical_malformed_scalars_never_heal(self, engaged: Path, tmp_path: Path) -> None:
        """#88R22-6: agreed-invalid scalars still prove nothing."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        for nonce in ("aaaa1111", "bbbb2222"):
            src = _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                nonce=nonce,
                counters=[],
                identity=_f2_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            marker = src.with_name(src.name.replace("probe-", "probe-consumed-", 1))
            src.rename(marker)
            payload = json.loads(marker.read_text(encoding="utf-8"))
            payload["probes_lost"] = True
            marker.write_text(json.dumps(payload), encoding="utf-8")
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="malformed"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert len(list(engaged.glob("probe-consumed-*.json"))) == 2
        assert Path(planted["registry"]).exists()

    def test_finalize_sees_post_replay_rewrite(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R22-2: group truth finalizes after orphan reads and replay.

        As amended by #88R44-G1G2: the replay is the last tmp read (no
        post-replay surfacing exists), so the rewrite hides through
        every read -- the family still holds via the marker-covered
        route.
        """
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
        tmp = _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        real_list_tmps = durability._list_tmp_paths
        calls = 0

        def _hiding_list_tmps(directory: Path, prefix: str) -> list[Path] | None:
            nonlocal calls
            if prefix == f"{slot.name}.tmp-":
                calls += 1
                if calls <= 3:
                    return []
            return real_list_tmps(directory, prefix)

        monkeypatch.setattr(durability, "_list_tmp_paths", _hiding_list_tmps)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        # R44-G1G2 (b): the replay is the last tmp read, so no
        # post-replay surfacing exists to finalize against -- the
        # rewrite hides through every read and the family still holds
        # via the marker-covered route (hidden evidence never slips
        # through silently).
        import warnings

        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        texts = [str(item.message) for item in seen]
        assert any("unpublished by the checkpoint" in text for text in texts), texts
        assert not any("unresolved rewrite" in text for text in texts), (
            "the replay never saw the rewrite -- the mock hid every read"
        )
        assert calls == 3, "every read (observe, re-check, replay) hid the rewrite"
        assert records == []
        assert marker.exists(), "hidden evidence still withholds the family"
        assert tmp.exists()
        assert Path(planted["registry"]).exists()

    def test_vanished_rewrite_keeps_its_hold(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R22-3: observed return evidence needs a proved disposition."""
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
        tmp = _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        real_list_tmps = durability._list_tmp_paths
        calls = 0

        # R44-G1G2 (a): the committed read pattern consolidated to 3 tmp
        # listings (observe, re-check, replay); the vanish moves to the
        # last read so adjudication still observes the rewrite twice
        # before it vanishes -- same late-vanish intent, new pattern.
        def _vanishing_list_tmps(directory: Path, prefix: str) -> list[Path] | None:
            nonlocal calls
            if prefix == f"{slot.name}.tmp-":
                calls += 1
                if calls >= 3:
                    return []
            return real_list_tmps(directory, prefix)

        monkeypatch.setattr(durability, "_list_tmp_paths", _vanishing_list_tmps)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="recovery withheld"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        # R44-G1G2 (a): vanish at the last (replay) read -- reads 1-2
        # observed the rewrite, so the vanish is still late.
        assert calls >= 3, "the rewrite must vanish after adjudication"
        assert records == []
        assert marker.exists(), "a vanish is not a proof of landing"
        # R44-G1G2 (a): the vanish was observational -- the tmp survives
        # on disk, unlanded and unproven.
        assert tmp.exists(), "the vanished rewrite survives on disk"
        assert Path(planted["registry"]).exists()

    def test_early_vanish_withholds_at_withhold_check(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R22-3: a rewrite vanishing mid-turn holds instead of clearing."""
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
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        tmp = _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows]))
        real_list_tmps = durability._list_tmp_paths
        calls = 0

        def _vanishing_list_tmps(directory: Path, prefix: str) -> list[Path] | None:
            nonlocal calls
            if prefix == f"{slot.name}.tmp-":
                calls += 1
                if calls >= 2:
                    return []
            return real_list_tmps(directory, prefix)

        monkeypatch.setattr(durability, "_list_tmp_paths", _vanishing_list_tmps)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="keeps an unresolved rewrite"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert calls >= 2, "the rewrite must vanish after coverage"
        assert records == []
        assert marker.exists()
        assert tmp.exists()
        assert Path(planted["registry"]).exists()

    @pytest.mark.parametrize(
        "shape, expect_outstanding",
        [
            ("flushed_live", False),
            ("unflushed_live", True),
            ("unflushed_dead", False),
            ("unflushed_recycled", False),
            ("unflushed_birthless_live", True),
            ("unflushed_birthless_dead", False),
            ("malformed_entry", True),
            ("malformed_field", True),
            ("no_sidecar", False),
            ("no_field", False),
        ],
    )
    def test_unflushed_live_spawns_table(
        self, tmp_path: Path, shape: str, expect_outstanding: bool
    ) -> None:
        """#88R22-4: only live unflushed spawns defer postmortem."""
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            dead, dead_birth = _dead_pid_with_birth()
            slot = tmp_path / "probe-aaaaaaaa-0-0-feedface.json"
            entry: Any = {"probe_seq": 0, "slot": str(slot)}
            if shape == "flushed_live":
                slot.write_text("{}", encoding="utf-8")
                entry.update({"pid": proc.pid, "birth_token": birth})
            elif shape == "unflushed_live":
                entry.update({"pid": proc.pid, "birth_token": birth})
            elif shape == "unflushed_dead":
                entry.update({"pid": dead, "birth_token": dead_birth})
            elif shape == "unflushed_recycled":
                entry.update({"pid": proc.pid, "birth_token": (birth or 0) + 1})
            elif shape == "unflushed_birthless_live":
                entry.update({"pid": proc.pid})
            elif shape == "unflushed_birthless_dead":
                entry.update({"pid": dead})
            elif shape == "malformed_entry":
                entry = {"probe_seq": "zero"}
            if shape == "no_sidecar":
                sidecar = None
            elif shape == "malformed_field":
                sidecar = {"spawned_children": {"nope": True}}
            elif shape == "no_field":
                sidecar = {"worker_uuid": _UUID_A}
            else:
                sidecar = {"spawned_children": [entry]}
            if shape == "unflushed_recycled" and birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            outstanding = durability._unflushed_live_spawns(_UUID_A, sidecar, tmp_path)
            assert (len(outstanding) > 0) == expect_outstanding
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_aliased_torn_marker_retained_for_forensics(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R23-3: an undecidable copy of a contested slot is not debris."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows = [["m", "C_Digest", 0, 1]]
        valid_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="a1b2c3",
        )
        valid = valid_src.with_name(f"probe-consumed-{_UUID_A}-0-a1b2c3.json")
        valid_src.rename(valid)
        torn = engaged / f"probe-consumed-{_UUID_A[:8]}-0-a1b2c3.json"
        torn.write_text("{not valid json", encoding="utf-8")
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")

        def _collect() -> list[dict[str, Any]]:
            with pytest.warns(UserWarning, match="forensics"):
                return durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
                )

        _collect()
        assert torn.exists(), "the contested copy must survive pass 1"
        assert valid.exists(), "the valid copy stays frozen, not healed"
        _collect()
        assert torn.exists(), "the contest never clears by deletion"
        assert valid.exists(), "no silent heal on the emptied slot"

    def test_contested_pair_never_heals_sequentially(self, engaged: Path, tmp_path: Path) -> None:
        """#88R23-3: withheld conflicts cannot reconcile-heal one by one."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows1 = [["m", "C_Digest", 0, 1]]
        rows2 = [["m", "C_Digest", 0, 2]]
        m1src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows1],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="d4e5f6",
            child_uuid=_UUID_B,
        )
        m1 = m1src.with_name(m1src.name.replace("probe-", "probe-consumed-", 1))
        m1src.rename(m1)
        m2src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows2],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="d4e5f6",
            child_uuid="c" * 32,
        )
        m2 = m2src.with_name(f"probe-consumed-{_UUID_A}-0-d4e5f6.json")
        m2src.rename(m2)
        # A baseline plus a live rewrite tmp withhold both copies, so
        # the reconcile (not just direct finalize) must refuse them.
        slot = engaged / f"probe-{_UUID_A[:8]}-0-d4e5f6.json"
        baseline = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows1],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="d4e5f6",
            child_uuid=_UUID_B,
        )
        assert baseline == slot
        _plant_probe_tmp(slot, _probe_tmp_payload(_UUID_B, 0, [list(row) for row in rows1]))
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")

        def _collect() -> None:
            with pytest.warns(UserWarning, match="aliased slot"):
                durability.collect_unit(
                    engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
                )

        _collect()
        assert m1.exists() and m2.exists(), "pass 1 freezes both copies"
        _collect()
        assert m1.exists() and m2.exists(), "pass 2 heals neither copy"

    def test_alias_freeze_flags_conflict_durably(self, engaged: Path, tmp_path: Path) -> None:
        """#88R23-3: a frozen contest reads conflict, never clean-complete."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        rows1 = [["m", "C_Digest", 0, 1]]
        rows2 = [["m", "C_Digest", 0, 2]]
        m1src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows1],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="d4e5f6",
            child_uuid=_UUID_B,
        )
        m1 = m1src.with_name(m1src.name.replace("probe-", "probe-consumed-", 1))
        m1src.rename(m1)
        m2src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows2],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="d4e5f6",
            child_uuid="c" * 32,
        )
        m2 = m2src.with_name(f"probe-consumed-{_UUID_A}-0-d4e5f6.json")
        m2src.rename(m2)
        m3src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=1,
            counters=[list(row) for row in rows1],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="0a0b0c",
            child_uuid="d" * 32,
        )
        m3 = m3src.with_name(m3src.name.replace("probe-", "probe-consumed-", 1))
        m3src.rename(m3)
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        with pytest.warns(UserWarning, match="forensics"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
            )
        # The clean sibling still heals; the contested pair stays frozen.
        assert not m3.exists()
        assert m1.exists() and m2.exists()
        lost = [rec for rec in records if rec.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "conflict", (
            "the freeze must survive in the durable record, not just warnings"
        )

    def test_alias_freeze_flags_conflict_on_resume(self, engaged: Path) -> None:
        """#88R23-3: the resume barrier flags a frozen contest too."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        # Registryless route: the sidecar loop (not the registry loop)
        # must flag the freeze as well.
        Path(planted["registry"]).unlink()
        rows1 = [["m", "C_Digest", 0, 1]]
        rows2 = [["m", "C_Digest", 0, 2]]
        m1src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows1],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="d4e5f6",
            child_uuid=_UUID_B,
        )
        m1 = m1src.with_name(m1src.name.replace("probe-", "probe-consumed-", 1))
        m1src.rename(m1)
        m2src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows2],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="d4e5f6",
            child_uuid="c" * 32,
        )
        m2 = m2src.with_name(f"probe-consumed-{_UUID_A}-0-d4e5f6.json")
        m2src.rename(m2)
        with pytest.warns(UserWarning, match="forensics"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert m1.exists() and m2.exists()
        assert plan["barrier_ok"] is True
        cached = [
            rec
            for records in plan["cache_records"].values()
            for rec in records
            if rec.get("$report_type") == "CallCountersLost"
        ]
        assert len(cached) == 1
        assert cached[0]["end_state"] == "conflict"

    def test_alias_freeze_flags_conflict_orphan_sidecar(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R23-3: the orphan-sidecar route flags a frozen contest too."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        rows1 = [["m", "C_Digest", 0, 1]]
        rows2 = [["m", "C_Digest", 0, 2]]
        m1src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows1],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="d4e5f6",
            child_uuid=_UUID_B,
        )
        m1 = m1src.with_name(m1src.name.replace("probe-", "probe-consumed-", 1))
        m1src.rename(m1)
        m2src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[list(row) for row in rows2],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="d4e5f6",
            child_uuid="c" * 32,
        )
        m2 = m2src.with_name(f"probe-consumed-{_UUID_A}-0-d4e5f6.json")
        m2src.rename(m2)
        child = tmp_path / "child.jsonl"
        child.write_text("", encoding="utf-8")
        with pytest.warns(UserWarning, match="forensics"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
            )
        assert m1.exists() and m2.exists()
        lost = [rec for rec in records if rec.get("$report_type") == "CallCountersLost"]
        assert len(lost) == 1
        assert lost[0]["end_state"] == "conflict"

    # NOTE (M1d sweep split): shared planter, duplicated byte-identical in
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

    def test_rejected_read_never_overwrites_digest(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R14-2: first adjudicated read wins the staged digest."""
        import hashlib

        pid_a, birth_a = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid_a,
            birth=birth_a,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        pid_b, birth_b = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_B,
            pid=pid_b,
            birth=birth_b,
            unit="b.py",
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        probe = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_B,
            seq=0,
            counters=[["m", "C_Digest", None, 1]],
            identity=_f2_identity(_UUID_B, unit="b.py"),
            pid=pid_b,
            birth=birth_b,
        )
        pristine = probe.read_bytes()
        pristine_digest = hashlib.sha256(pristine).hexdigest()
        real_digested = durability._read_json_evidence_digested
        reads = {"count": 0}

        def _ghosting_read(path: Path) -> Any:
            if path.name == probe.name:
                reads["count"] += 1
                if reads["count"] > 1:
                    probe.write_text(
                        json.dumps(_probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]])),
                        encoding="utf-8",
                    )
            return real_digested(path)

        monkeypatch.setattr(durability, "_read_json_evidence_digested", _ghosting_read)
        with pytest.warns(UserWarning, match="changed since adjudication"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert probe.exists(), "the ghost never inherits the adjudication"
        staged = json.loads(
            (engaged / durability.BARRIER_STAGING_FILENAME).read_text(encoding="utf-8")
        )
        listed = {entry["path"]: entry["sha256"] for entry in staged["cleanup_targets"]}
        assert listed.get(str(probe)) == pristine_digest

    def test_contradictory_body_refuses_without_trusted_unit(self, engaged: Path) -> None:
        """#88R34-5: a filename/body contradiction refuses admission (R30-5)."""
        proc = _live_sleeper()
        try:
            birth = durability.birth_token_for_pid(proc.pid)
            if birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            # A healthy registry-backed B, collected first: the foreign
            # body UUID is already in seen when the contradiction lands
            # (registry loop runs before the orphan-sidecar loop).
            sibling_pid, sibling_birth = _dead_pid_with_birth()
            _plant_producer(
                engaged,
                uuid=_UUID_B,
                unit="b.py",
                pid=sibling_pid,
                birth=sibling_birth,
                in_progress=_counts_block(3, fn="C_Digest"),
            )
            planted = _plant_producer(
                engaged,
                uuid=_UUID_A,
                pid=proc.pid,
                birth=birth,
                in_progress=_counts_block(2),
            )
            Path(planted["registry"]).unlink()
            sidecar = Path(planted["sidecar"])
            payload = json.loads(sidecar.read_text(encoding="utf-8"))
            payload.update(worker_uuid=_UUID_B, unit="b.py")
            sidecar.write_text(json.dumps(payload), encoding="utf-8")
            with pytest.warns(UserWarning, match="refusing"):
                plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is False, "no trusted unit narrows a rerun"
            assert _UUID_A in plan["unresolved"], "the filename uuid names the hold"
            assert plan["skipped_units"] == [], "refusal narrows nothing"
            assert proc.poll() is None
            assert sidecar.exists(), "contradicted evidence is never consumed"
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=30)

    # NOTE (M1d sweep split): shared planter, duplicated byte-identical in
    # durability + sweep_holds; edit all copies together.
    def _plant_parentless_loss_tmp(
        self,
        root: Path,
        *,
        keys: list[dict[str, Any]] | None,
        scalar: int | None,
        counts: dict[str, Any] | None,
        nonce: str = "abc",
        stem: str = "nonce1",
        run_id: str = _RUN,
        unit: str = "a.py",
        attempt: int = 0,
    ) -> Path:
        """A parentless rewrite tmp carrying loss, with or without entries."""
        payload: dict[str, Any] = {
            "worker_uuid": _UUID_A,
            "run_id": run_id,
            "unit": unit,
            "attempt": attempt,
        }
        if keys is not None:
            payload["lost_keys"] = keys
        if scalar is not None:
            payload["probes_lost"] = scalar
        if counts is not None:
            payload["in_progress"] = counts
        tmp = root / f"{_UUID_A}-{stem}.partial.json.tmp-{nonce}"
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        return tmp

    def test_loss_scan_fault_defers_collect_unit(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-7: a read fault in a scan-only tmp defers, never escapes."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        # A stale-generation stem: outside the replay's
        # ``{sidecar}.tmp-`` scope, inside the loss scan's ``{uuid}-`` one.
        tmp = self._plant_parentless_loss_tmp(
            engaged,
            keys=[_lost_key(_UUID_B, 1)],
            scalar=None,
            counts=None,
            stem="nonce9",
            nonce="fault",
        )
        real_read_bytes = Path.read_bytes

        def _eperm_tmp(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == tmp.name:
                raise PermissionError("injected tmp EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", _eperm_tmp)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="deferred"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert tmp.exists()
        assert Path(planted["sidecar"]).exists()

    def test_loss_scan_fault_defers_barrier(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-7: the barrier guards its loss scan the same way."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        tmp = self._plant_parentless_loss_tmp(
            engaged,
            keys=[_lost_key(_UUID_B, 1)],
            scalar=None,
            counts=None,
            stem="nonce9",
            nonce="fault",
        )
        real_read_bytes = Path.read_bytes

        def _eperm_tmp(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == tmp.name:
                raise PermissionError("injected tmp EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", _eperm_tmp)
        prior = _committed_child(tmp_path, pid, _counts_block(10), name="prior.jsonl")
        with pytest.warns(UserWarning, match="deferred"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan["barrier_ok"] is True
        assert plan["unresolved"] == [_UUID_A]
        assert not durability.is_sealed(engaged)
        assert tmp.exists()
        assert Path(planted["sidecar"]).exists()

    def test_loss_scan_heals_on_retry(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-7: a healed scan-only tmp converges on the next pass."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        tmp = self._plant_parentless_loss_tmp(
            engaged,
            keys=[_lost_key(_UUID_B, 1)],
            scalar=None,
            counts=None,
            stem="nonce9",
            nonce="fault",
        )
        fault_on = True
        real_read_bytes = Path.read_bytes

        def _fault_once(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == tmp.name and fault_on:
                raise PermissionError("injected tmp EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", _fault_once)
        child = _committed_child(tmp_path, pid, _counts_block(10))
        with pytest.warns(UserWarning, match="deferred"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
            )
        assert records == []
        assert tmp.exists()
        fault_on = False
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert {"parent_uuid": _UUID_B, "probe_seq": 1} in partials[0].get("orphan_keys", [])
        assert not tmp.exists(), "the healed loss converges"

    def test_foreign_session_loss_never_publishes_collect(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R38-6: a stale-session tmp publishes nothing on collection."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        foreign = self._plant_parentless_loss_tmp(
            engaged,
            keys=[_lost_key(_UUID_B, 1)],
            scalar=None,
            counts=None,
            stem="nonce9",
            nonce="foreign",
            run_id="OTHER",
        )
        local = self._plant_parentless_loss_tmp(
            engaged, keys=[_lost_key(_UUID_B, 2)], scalar=None, counts=None, stem="nonce9"
        )
        child = _committed_child(tmp_path, pid, _counts_block(10))
        records = durability.collect_unit(
            engaged, unit="a.py", child_jsonl=child, status="passed", returncode=0
        )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert {"parent_uuid": _UUID_B, "probe_seq": 2} in partials[0].get("orphan_keys", []), (
            "the bound session still publishes"
        )
        assert {"parent_uuid": _UUID_B, "probe_seq": 1} not in partials[0].get("orphan_keys", [])
        assert foreign.exists(), "foreign-session evidence is preserved, never consumed"
        assert not local.exists(), "bound loss still converges"

    def test_foreign_session_loss_never_publishes_barrier(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R38-6: a stale-session tmp publishes nothing on resume either."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        foreign = self._plant_parentless_loss_tmp(
            engaged,
            keys=[_lost_key(_UUID_B, 1)],
            scalar=None,
            counts=None,
            stem="nonce9",
            nonce="foreign",
            run_id="OTHER",
        )
        local = self._plant_parentless_loss_tmp(
            engaged, keys=[_lost_key(_UUID_B, 2)], scalar=None, counts=None, stem="nonce9"
        )
        prior = _committed_child(tmp_path, pid, _counts_block(10), name="prior.jsonl")
        plan = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan["barrier_ok"] is True
        assert plan["unresolved"] == []
        partials = [
            rec
            for rec in plan["cache_records"].get("a.py", [])
            if rec.get("$report_type") == "CallCountersPartial"
        ]
        assert len(partials) == 1
        assert {"parent_uuid": _UUID_B, "probe_seq": 2} in partials[0].get("orphan_keys", []), (
            "the bound session still publishes"
        )
        assert {"parent_uuid": _UUID_B, "probe_seq": 1} not in partials[0].get("orphan_keys", [])
        assert foreign.exists(), "foreign-session evidence is preserved, never consumed"
        assert not local.exists(), "bound loss still converges"

    def test_hidden_rows_hold_parentless_tmp(self, engaged: Path, tmp_path: Path) -> None:
        """#88R38-6: return rows count even behind a zero total."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        Path(planted["registry"]).unlink()
        block = _counts_block(2, fn="C_Digest")
        block["total_calls"] = 0
        tmp = self._plant_parentless_loss_tmp(
            engaged, keys=[_lost_key(_UUID_B, 1)], scalar=None, counts=block, stem="nonce9"
        )
        prior = _committed_child(tmp_path, pid, _counts_block(10), name="prior.jsonl")
        with pytest.warns(UserWarning, match="unadjudicated tmp"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan["barrier_ok"] is True
        partials = [
            rec
            for rec in plan["cache_records"].get("a.py", [])
            if rec.get("$report_type") == "CallCountersPartial"
        ]
        assert len(partials) == 1
        assert {"parent_uuid": _UUID_B, "probe_seq": 1} in partials[0].get("orphan_keys", []), (
            "attributed loss still publishes"
        )
        assert tmp.exists(), "unaccounted counts are never deleted"

    def test_present_baseline_defers_to_replay(self, engaged: Path, tmp_path: Path) -> None:
        """#88R38-6: the parentless scan never re-adjudicates a replayed rewrite."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_entry_only_block(2),
        )
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        raw["run_id"] = "OTHER"
        raw["lost_keys"] = [_lost_key(_UUID_B, 1)]
        del raw["in_progress"]
        tmp = sidecar.with_name(sidecar.name + ".tmp-foreign")
        tmp.write_text(json.dumps(raw), encoding="utf-8")
        prior = _committed_child(tmp_path, pid, _counts_block(10), name="prior.jsonl")
        with pytest.warns(UserWarning, match="unadjudicated tmp"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan["barrier_ok"] is True
        for rec in plan["cache_records"].get("a.py", []):
            assert {"parent_uuid": _UUID_B, "probe_seq": 1} not in rec.get("orphan_keys", [])
        assert tmp.exists(), "a refused rewrite is preserved, never re-read"
        assert sidecar.exists(), "the held rewrite pins its baseline"

    # NOTE (M1d sweep split): shared planter, duplicated byte-identical in
    # durability + sweep_holds; edit all copies together.
    def _loss_bind_info(self, **overrides: Any) -> dict[str, Any]:
        info: dict[str, Any] = {
            "path": "/x/t.tmp-a",
            "digest": "d" * 64,
            "keys": {(_UUID_B, 1)},
            "scalar": None,
            "scalar_ok": True,
            "count_bearing": False,
            "has_receipts": False,
            "malformed": False,
        }
        info.update(overrides)
        return info

    def test_loss_binder_binds_clean_loss_only(self) -> None:
        """#88R38-6: clean loss-only tmps still bind."""
        held, bound = durability._bind_committed_loss_tmps(
            [self._loss_bind_info()], {(_UUID_B, 1)}, {}
        )
        assert held == []
        assert [Path(path).as_posix() for path in bound] == ["/x/t.tmp-a"]

    def test_loss_binder_holds_receipt_bearing(self) -> None:
        """#88R38-6: unaccounted receipts pin their tmp."""
        held, bound = durability._bind_committed_loss_tmps(
            [self._loss_bind_info(has_receipts=True)], {(_UUID_B, 1)}, {}
        )
        assert held == ["/x/t.tmp-a"]
        assert bound == []

    def test_loss_binder_holds_malformed(self) -> None:
        """#88R38-6: malformed content pins its tmp."""
        held, bound = durability._bind_committed_loss_tmps(
            [self._loss_bind_info(malformed=True)], {(_UUID_B, 1)}, {}
        )
        assert held == ["/x/t.tmp-a"]
        assert bound == []

    def test_parentless_scan_audits_rows_not_totals(self, tmp_path: Path) -> None:
        """#88R38-6: the scan counts rows, so counters-form returns bind nothing."""
        clean = tmp_path / f"{_UUID_A}-nonce9.partial.json.tmp-rows"
        clean.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_A,
                    "run_id": _RUN,
                    "unit": "a.py",
                    "attempt": 0,
                    "lost_keys": [_lost_key(_UUID_B, 1)],
                    "counters": [["m", "C_Digest", 0, 1]],
                }
            ),
            encoding="utf-8",
        )
        garbage = tmp_path / f"{_UUID_A}-nonce9.partial.json.tmp-garbage"
        garbage.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_A,
                    "run_id": _RUN,
                    "unit": "a.py",
                    "attempt": 0,
                    "counters": [["m"]],
                }
            ),
            encoding="utf-8",
        )
        keys, infos = durability._parentless_tmp_loss_infos(tmp_path, _UUID_A, _RUN, "a.py", 0)
        assert keys == {(_UUID_B, 1)}
        by_path = {info["path"]: info for info in infos}
        assert by_path[str(clean)]["count_bearing"] is True
        assert by_path[str(clean)]["malformed"] is False
        assert by_path[str(garbage)]["malformed"] is True

    def test_loss_binder_holds_uncovered_raw_keys(self) -> None:
        """#88R39-5: raw keys outside durable cover never bind."""
        held, bound = durability._bind_committed_loss_tmps([self._loss_bind_info()], set(), {})
        assert held == ["/x/t.tmp-a"]
        assert bound == []

    def test_loss_binder_binds_covered_raw_keys(self) -> None:
        """#88R39-5: durable-covered raw keys still bind."""
        held, bound = durability._bind_committed_loss_tmps(
            [self._loss_bind_info()], {(_UUID_B, 1)}, {}
        )
        assert held == []
        assert [Path(path).as_posix() for path in bound] == ["/x/t.tmp-a"]

    def test_dual_form_counters_returns_hold_parentless_tmp(
        self, engaged: Path, tmp_path: Path
    ) -> None:
        """#88R39-6: empty block + CKR_CANCEL counters rows hold, never consume."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_entry_only_block(2),
        )
        _require_dead_producer(planted)
        sidecar = Path(planted["sidecar"])
        tmp = sidecar.with_name(sidecar.name + ".tmp-dual")
        tmp.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_A,
                    "run_id": _RUN,
                    "unit": "a.py",
                    "attempt": 0,
                    "pid": pid,
                    "in_progress": _counts_block(0),
                    "counters": [["m", "C_Digest", 1, 1]],  # rv 1 == CKR_CANCEL
                }
            ),
            encoding="utf-8",
        )
        sidecar.unlink()
        prior = _committed_child(tmp_path, pid, _counts_block(10), name="prior.jsonl")
        with pytest.warns(UserWarning, match="unadjudicated tmp"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan["barrier_ok"] is True
        assert tmp.exists(), "dual-form returns are preserved, never consumed"
        for rec in plan["cache_records"].get("a.py", []):
            assert '"1"' not in json.dumps(rec), "held returns never publish"

    def test_counters_only_tmp_detected_without_in_progress(self, tmp_path: Path) -> None:
        """#88R39-6: counters-only return-bearing tmps stay detected (union pin)."""
        tmp = tmp_path / f"{_UUID_A}-nonce9.partial.json.tmp-iso"
        tmp.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_A,
                    "run_id": _RUN,
                    "unit": "a.py",
                    "attempt": 0,
                    "counters": [["m", "C_Digest", 1, 1]],
                }
            ),
            encoding="utf-8",
        )
        body = json.loads(tmp.read_text(encoding="utf-8"))
        assert "in_progress" not in body
        assert durability._tmp_has_return_rows(body) is True
        keys, infos = durability._parentless_tmp_loss_infos(tmp_path, _UUID_A, _RUN, "a.py", 0)
        assert keys == set()
        assert [info["path"] for info in infos] == [str(tmp)]
        assert infos[0]["count_bearing"] is True
        assert infos[0]["malformed"] is False
        held, bound = durability._bind_committed_loss_tmps(infos, set(), {})
        assert held == [str(tmp)]
        assert bound == []

    def test_dual_form_body_holds_as_malformed(self, engaged: Path, tmp_path: Path) -> None:
        """#88R39-6: dual-form bodies hold as ambiguous even without returns."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_entry_only_block(2),
        )
        _require_dead_producer(planted)
        sidecar = Path(planted["sidecar"])
        tmp = sidecar.with_name(sidecar.name + ".tmp-ambig")
        tmp.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_A,
                    "run_id": _RUN,
                    "unit": "a.py",
                    "attempt": 0,
                    "pid": pid,
                    "in_progress": _counts_block(0),
                    "counters": [["m", "C_Digest", None, 2]],
                }
            ),
            encoding="utf-8",
        )
        sidecar.unlink()
        _, infos = durability._parentless_tmp_loss_infos(engaged, _UUID_A, _RUN, "a.py", 0)
        by_path = {info["path"]: info for info in infos}
        assert by_path[str(tmp)]["count_bearing"] is False
        assert by_path[str(tmp)]["malformed"] is True
        prior = _committed_child(tmp_path, pid, _counts_block(10), name="prior.jsonl")
        with pytest.warns(UserWarning, match="unaccounted loss"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=prior)
        assert plan["barrier_ok"] is True
        assert tmp.exists(), "ambiguous bodies are preserved, never consumed"

    def test_delta_holds_novel_returns(self, engaged: Path) -> None:
        """#88R39-8: a delta never consumes counts it cannot prove covered."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
            lost_keys=[_lost_key(_UUID_A, 0)],
        )
        _require_dead_producer(planted)
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker_src.rename(
            marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        )
        slot0 = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        _plant_probe_tmp(slot0, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]]))
        with pytest.warns(UserWarning, match="unresolved rewrite"):
            first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        novel = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=5,
            counters=[["m", "C_Digest", None, 3]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
            nonce="novelnov",
        )
        novel_tmp = _plant_probe_tmp(
            novel, _probe_tmp_payload(_UUID_B, 5, [["m", "C_Digest", 9, 3]])
        )
        with pytest.warns(UserWarning, match="uncovered returns"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert _UUID_A not in second["unresolved"], "a hold is not a deferral"
        deltas = [
            rec for rec in second["cache_records"].get("a.py", []) if rec.get("recovered_keys")
        ]
        assert len(deltas) == 1, "marginal keys still publish"
        assert novel.exists() and novel_tmp.exists(), "novel evidence is preserved"
        assert Path(planted["sidecar"]).exists(), "the association is preserved"
        for rec in second["cache_records"].get("a.py", []):
            assert '"9"' not in json.dumps(rec), "uncovered returns never publish"

    def test_gap_delta_holds_replay_returns(self, engaged: Path) -> None:
        """#88R39-8d: orphan-sidecar gap deltas hold replay growth too."""
        pid, birth = _dead_pid_with_birth()
        in_progress = _counts_block(2, fn="C_Digest")
        leaf = in_progress["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]
        leaf["by_rv"]["0"]["count"] = 1  # one return still in flight
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=in_progress,
            lost_keys=[_lost_key(_UUID_A, 0)],
        )
        _require_dead_producer(planted)
        Path(planted["registry"]).unlink()
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker_src.rename(
            marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        )
        slot0 = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        _plant_probe_tmp(slot0, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]]))
        with pytest.warns(UserWarning, match="unresolved rewrite"):
            first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        sidecar = Path(planted["sidecar"])
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        grown = _counts_block(2, fn="C_Digest")
        grown_leaf = grown["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]
        grown_leaf["by_rv"] = {
            "0": {"name": "CKR_OK", "count": 1},
            "9": {"name": "CKR_SLOT_ID_INVALID", "count": 1},
        }
        replay = sidecar.with_name(sidecar.name + ".tmp-4242")
        replay.write_text(json.dumps(dict(raw, in_progress=grown)), encoding="utf-8")
        with pytest.warns(UserWarning, match="gap delta holds uncovered returns"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert _UUID_A not in second["unresolved"], "a hold is not a deferral"
        deltas = [
            rec for rec in second["cache_records"].get("a.py", []) if rec.get("recovered_keys")
        ]
        assert len(deltas) == 1, "marginal keys still publish"
        _, _, _, _, holds, _, _, _ = durability._load_barrier_staging(engaged)
        assert _UUID_A in holds, "the hold stages durably for retry"
        assert replay.exists(), "replay growth is preserved"
        assert sidecar.exists(), "the association is preserved"
        for rec in second["cache_records"].get("a.py", []):
            assert '"9"' not in json.dumps(rec), "uncovered returns never publish"

    def test_reunion_delta_holds_replay_returns(self, engaged: Path) -> None:
        """#88R39-8e: the reunion guard covers gap-riding replay growth."""
        pid, birth = _dead_pid_with_birth()
        in_progress = _counts_block(2, fn="C_Digest")
        leaf = in_progress["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]
        leaf["by_rv"]["0"]["count"] = 1  # one return still in flight
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=in_progress,
            lost_keys=[_lost_key(_UUID_A, 0)],
        )
        _require_dead_producer(planted)
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker_src.rename(
            marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        )
        slot0 = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        _plant_probe_tmp(slot0, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]]))
        with pytest.warns(UserWarning, match="unresolved rewrite"):
            first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        sidecar = Path(planted["sidecar"])
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        grown = _counts_block(2, fn="C_Digest")
        grown_leaf = grown["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]
        grown_leaf["by_rv"] = {
            "0": {"name": "CKR_OK", "count": 1},
            "9": {"name": "CKR_SLOT_ID_INVALID", "count": 1},
        }
        replay = sidecar.with_name(sidecar.name + ".tmp-4242")
        replay.write_text(json.dumps(dict(raw, in_progress=grown)), encoding="utf-8")
        with pytest.warns(UserWarning, match="reunion delta holds uncovered returns"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert _UUID_A not in second["unresolved"], "a hold is not a deferral"
        deltas = [
            rec for rec in second["cache_records"].get("a.py", []) if rec.get("recovered_keys")
        ]
        assert len(deltas) == 1, "marginal keys still publish"
        _, _, _, _, holds, _, _, _ = durability._load_barrier_staging(engaged)
        assert _UUID_A in holds, "the hold stages durably for retry"
        assert replay.exists(), "replay growth is preserved"
        assert sidecar.exists(), "the association is preserved"
        for rec in second["cache_records"].get("a.py", []):
            assert '"9"' not in json.dumps(rec), "uncovered returns never publish"

    def test_reunion_delta_holds_refused_tmp_returns(
        self, engaged: Path, recwarn: pytest.WarningsRecorder
    ) -> None:
        """#88R39-2: a retry never consumes returns the replay refused."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
            lost_keys=[_lost_key(_UUID_A, 0)],
        )
        _require_dead_producer(planted)
        marker_src = _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[["m", "C_Digest", 0, 1]],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        marker_src.rename(
            marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
        )
        slot0 = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        _plant_probe_tmp(slot0, _probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 1]]))
        with pytest.warns(UserWarning, match="unresolved rewrite"):
            first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        # Vacuous orphan (#88R44-F2r2): slot scaffolding only (the
        # marker owns this receipt); version-silent so the replay
        # coherence under test speaks alone.
        _plant_probe_orphan(
            engaged,
            parent_uuid=_UUID_A,
            seq=0,
            counters=[],
            identity=_f2_identity(_UUID_A),
            pid=pid,
            birth=None,
        )
        sidecar = Path(planted["sidecar"])
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        divergent = _counts_block(2, fn="C_Digest")
        divergent["total_calls"] = 3
        divergent["by_module"]["m"]["calls"] = 3
        divergent["by_module"]["m"]["buckets"]["test"]["calls"] = 3
        leaf = divergent["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]
        leaf["calls"] = 3  # 3 entries, 2 returns: refused, dropped-empty
        replay = sidecar.with_name(sidecar.name + ".tmp-4242")
        replay.write_text(json.dumps(dict(raw, in_progress=divergent)), encoding="utf-8")
        with pytest.warns(UserWarning, match="reunion delta holds refused returns"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert _UUID_A not in second["unresolved"], "a hold is not a deferral"
        deltas = [
            rec for rec in second["cache_records"].get("a.py", []) if rec.get("recovered_keys")
        ]
        assert len(deltas) == 1, "marginal keys still publish"
        _, _, _, _, holds, _, _, _ = durability._load_barrier_staging(engaged)
        assert _UUID_A in holds, "the hold stages durably for retry"
        assert replay.exists(), "divergent evidence is preserved"
        assert sidecar.exists(), "the association is preserved"
        replay.write_bytes(sidecar.read_bytes())
        recwarn.clear()
        third = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert third["barrier_ok"] is True
        assert not [w for w in recwarn.list if "refused returns" in str(w.message)]
        assert not replay.exists(), "the coherent rewrite converges"
        assert not sidecar.exists(), "the retry converges its parents"

    def test_orphan_committed_sweep_validates_sidecar_body(self, engaged: Path) -> None:
        """#88R36-5: orphan committed sweep withholds on a foreign body."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
        )
        Path(planted["registry"]).unlink()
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

    def test_contradictory_body_sweep_withholds_run_credit(self, engaged: Path) -> None:
        """#88R34-5: sweep never credits a run from a contradictory body."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2),
        )
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        payload = json.loads(sidecar.read_text(encoding="utf-8"))
        payload["worker_uuid"] = _UUID_B
        sidecar.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.warns(UserWarning, match="contradicts"):
            swept = durability.sweep_orphans(
                engaged, current_run="new", collected_runs=frozenset({_RUN})
            )
        assert sidecar.exists(), "contradicted evidence survives run credit"
        assert swept == {"removed": 0, "retained": 1}

    def test_tmp_only_hold_reports_without_baseline_or_records(self, engaged: Path) -> None:
        """#88R34-2: a tmp-only preservation hold reports even unstaged."""
        engaged.mkdir(parents=True, exist_ok=True)
        tmp = engaged / f"{_UUID_A}-nonce1.partial.json.tmp-returns"
        tmp.write_text(
            json.dumps(
                {
                    "worker_uuid": _UUID_A,
                    "run_id": _RUN,
                    "unit": "a.py",
                    "attempt": 0,
                    "pid": 424243,
                    "in_progress": _counts_block(2, fn="C_Digest"),
                }
            ),
            encoding="utf-8",
        )
        staging_path = engaged / durability.BARRIER_STAGING_FILENAME
        staging_path.write_text(
            json.dumps(
                {
                    "cache_records": {},
                    "consumed": 0,
                    "collected_uuids": [],
                    "cleanup_targets": [],
                    "held_tmps": [str(tmp)],
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="awaiting adjudication"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert str(tmp) in plan["cleanup_held"], "the hold rides the plan"
        assert _UUID_A in plan["retained_uuids"], "the owner skips the sweep"
        restaged = json.loads(staging_path.read_text(encoding="utf-8"))
        assert restaged["held_tmps"] == [str(tmp)], "staging keeps the hold"
        assert tmp.exists(), "nothing consumes a tmp-only hold"
