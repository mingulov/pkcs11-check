"""Durability sweep theme, SF-A sweep-verdicts (v0.3.3 M1d).

Split verbatim from ``test_call_counters_durability.py``: the SF-A
methods of ``TestSweepAndFence`` in source order. Sweep-only helpers
stay in the big file (imported); shared planters are duplicated
byte-identical per needing file (see NOTE).
"""

from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from tests._durability_fakes import (
    _RUN,
    _UUID_A,
    _UUID_B,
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
    _live_sleeper,
    _plant_tmp,
    _require_dead_producer,
    _tmp_payload,
)

# NOTE (M1d split): the `X as X` fixture import above is a deliberate
# re-export - `engaged` must be a module-level name so pytest injects it
# into the test params below. (isort keeps as-imports split.)
# NOTE (M1d sweep split): sweep-only helpers live in the big file (they
# serve staying sweep tops/classes too), hence the import above; fakes
# holds cross-theme names only.


# --------------------------------------------------------------------------
# SF-A sweep-verdicts: sweep/fence verdicts on debris and evidence
# --------------------------------------------------------------------------


class TestSweepAndFence:
    def test_sweep_is_idempotent_and_keeps_unattributed_evidence(self, engaged: Path) -> None:
        # Per-prefix deferral since #88R44-[A]r16: the torn registry
        # degrades only its own probe prefix, so the committed
        # family under a distant prefix removes on the first pass
        # while debris reaps -- then the sweep idles.
        import warnings

        pid, birth = _dead_pid_with_birth()
        committed = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        other_run = _plant_producer(
            engaged,
            uuid=_UUID_B,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        torn = engaged / "registrations" / f"{'c' * 32}.json"
        torn.write_text('{"worker_uuid": "torn', encoding="utf-8")
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            first = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert first == {"removed": 3, "retained": 2}, "debris + committed family go"
        assert not committed["registry"].exists(), "distant debris never defers"
        assert not committed["sidecar"].exists()
        assert not torn.exists()
        assert other_run["registry"].exists()
        assert other_run["sidecar"].exists()
        texts = [str(found.message) for found in seen]
        assert not any("cannot prove non-collision" in text for text in texts), texts
        second = durability.sweep_orphans(
            engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
        )
        assert second == {"removed": 0, "retained": 2}, "then idles"

    def test_sweep_defers_same_prefix_family_under_debris(self, engaged: Path) -> None:
        # Same-prefix debris still defers (#88R44-[A]r16): the torn
        # registry shares the committed producer's probe prefix, so
        # the removal waits for a clean pass -- then converges.
        import warnings

        pid, birth = _dead_pid_with_birth()
        committed = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        other_run = _plant_producer(
            engaged,
            uuid=_UUID_B,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        torn = engaged / "registrations" / f"{'a' * 8 + 'd' * 24}.json"
        torn.write_text('{"worker_uuid": "torn', encoding="utf-8")
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            first = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert first["removed"] == 1, "torn debris reaps while committed defers"
        # Per-loop tally (pre-existing convention): the deferred family
        # counts in the registry loop (2) and again in the sidecar loop
        # (1), plus the other-run family (2).
        assert first["retained"] == 5, "committed family + other-run evidence kept"
        assert committed["registry"].exists(), "same-prefix debris defers the removal"
        assert committed["sidecar"].exists()
        assert not torn.exists()
        assert other_run["registry"].exists()
        assert other_run["sidecar"].exists()
        texts = [str(found.message) for found in seen]
        assert any("cannot prove non-collision" in text for text in texts), texts
        second = durability.sweep_orphans(
            engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
        )
        assert second == {"removed": 2, "retained": 2}, "clean census converges"
        assert not committed["registry"].exists()
        assert not committed["sidecar"].exists()
        third = durability.sweep_orphans(
            engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
        )
        assert third == {"removed": 0, "retained": 2}, "then idles"

    def test_sweep_collects_runs_after_resume_collection(self, engaged: Path) -> None:
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        swept = durability.sweep_orphans(
            engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
        )
        assert swept == {"removed": 2, "retained": 0}
        assert not planted["registry"].exists()
        assert not planted["sidecar"].exists()

    def test_sweep_skips_retained_uuids(self, engaged: Path) -> None:
        """#88R3F5: barrier-retained uuids survive a collected-run sweep."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        swept = durability.sweep_orphans(
            engaged,
            current_run=_RUN,
            collected_runs=frozenset({"OLD"}),
            retain_uuids=frozenset({_UUID_A}),
        )
        assert swept["removed"] == 0
        assert planted["registry"].exists()
        assert planted["sidecar"].exists()

    def test_sweep_registry_committed_retains_unreadable_sidecar(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-5: a committed sweep never deletes a body it cannot read."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        sidecar_name = Path(planted["sidecar"]).name
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _eperm_body(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == sidecar_name:
                raise PermissionError("injected sidecar EPERM")
            return real_read_text(self, *args, **kwargs)

        def _eperm_body_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == sidecar_name:
                raise PermissionError("injected sidecar EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _eperm_body)
        monkeypatch.setattr(Path, "read_bytes", _eperm_body_bytes)
        with pytest.warns(UserWarning, match="unreadable"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert swept["removed"] == 0
        assert Path(planted["registry"]).exists()
        assert Path(planted["sidecar"]).exists()

    def test_sweep_registry_run_credit_retains_unreadable_sidecar(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-5: run credit never deletes a body it cannot read."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        sidecar_name = Path(planted["sidecar"]).name
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _eperm_body(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == sidecar_name:
                raise PermissionError("injected sidecar EPERM")
            return real_read_text(self, *args, **kwargs)

        def _eperm_body_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == sidecar_name:
                raise PermissionError("injected sidecar EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _eperm_body)
        monkeypatch.setattr(Path, "read_bytes", _eperm_body_bytes)
        with pytest.warns(UserWarning, match="unreadable"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert swept["removed"] == 0
        assert Path(planted["registry"]).exists()
        assert Path(planted["sidecar"]).exists()

    def test_sweep_orphan_committed_retains_unreadable_sidecar(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-5: the orphan committed arm withholds unreadable bodies."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        Path(planted["registry"]).unlink()
        sidecar_name = Path(planted["sidecar"]).name
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _eperm_body(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == sidecar_name:
                raise PermissionError("injected sidecar EPERM")
            return real_read_text(self, *args, **kwargs)

        def _eperm_body_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == sidecar_name:
                raise PermissionError("injected sidecar EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _eperm_body)
        monkeypatch.setattr(Path, "read_bytes", _eperm_body_bytes)
        with pytest.warns(UserWarning, match="unreadable"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert swept["removed"] == 0
        assert Path(planted["sidecar"]).exists()

    def test_sweep_orphan_run_credit_retains_unreadable_sidecar(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-5: the orphan run-credit arm keeps its unreadable verdict."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        Path(planted["registry"]).unlink()
        sidecar_name = Path(planted["sidecar"]).name
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _eperm_body(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == sidecar_name:
                raise PermissionError("injected sidecar EPERM")
            return real_read_text(self, *args, **kwargs)

        def _eperm_body_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == sidecar_name:
                raise PermissionError("injected sidecar EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _eperm_body)
        monkeypatch.setattr(Path, "read_bytes", _eperm_body_bytes)
        with pytest.warns(UserWarning, match="unreadable"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert swept["removed"] == 0
        assert Path(planted["sidecar"]).exists()

    def test_sweep_spawn_retains_unreadable_body(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R38-5: the spawn arm keeps its unreadable verdict."""
        (engaged / "registrations").mkdir(parents=True)
        dead, _ = _dead_pid_with_birth()
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        spawn = self._plant_spawn_file(
            engaged, parent_uuid=_UUID_A, seq=0, pid=dead, birth=None, slot=slot
        )
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _eperm_body(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == spawn.name:
                raise PermissionError("injected spawn EPERM")
            return real_read_text(self, *args, **kwargs)

        def _eperm_body_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == spawn.name:
                raise PermissionError("injected spawn EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _eperm_body)
        monkeypatch.setattr(Path, "read_bytes", _eperm_body_bytes)
        with pytest.warns(UserWarning, match="unreadable or invalid"):
            swept = durability.sweep_orphans(engaged, current_run=_RUN)
        assert swept["removed"] == 0
        assert spawn.exists()

    def test_sweep_spawn_filename_body_mismatch_retained(self, engaged: Path) -> None:
        """#88R38-5: a spawn file contradicting its filename is forensics."""
        (engaged / "registrations").mkdir(parents=True)
        dead, _ = _dead_pid_with_birth()
        slot = engaged / f"probe-{_UUID_A[:8]}-0-feedface.json"
        spawn = self._plant_spawn_file(
            engaged, parent_uuid=_UUID_A, seq=0, pid=dead, birth=None, slot=slot
        )
        renamed = spawn.with_name(f"spawn-{_UUID_B[:8]}-0-bead01.json")
        spawn.rename(renamed)
        with pytest.warns(UserWarning, match="contradicts its filename"):
            swept = durability.sweep_orphans(engaged, current_run=_RUN)
        assert swept["removed"] == 0
        assert renamed.exists()

    def test_resume_sweep_keeps_unreadable_evidence(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R3F5 as amended by #88R31-4: a refused barrier strands nothing for the sweep.

        Death behind an unreadable registry is unverifiable, so the
        barrier refuses (production raises before applying or
        sweeping); the manual sweep below proves defense in depth --
        retained evidence survives, and the uncollected sibling the
        refused barrier never reached survives too.
        """
        pid, birth = _dead_pid_with_birth()
        retained = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        unreached = _plant_producer(
            engaged,
            uuid=_UUID_B,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(3),
        )
        registry_name = Path(retained["registry"]).name
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _eperm_registry(self: Path, *args: Any, **kwargs: Any) -> str:
            if self.name == registry_name:
                raise PermissionError("injected registry EPERM")
            return real_read_text(self, *args, **kwargs)

        def _eperm_registry_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == registry_name:
                raise PermissionError("injected registry EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _eperm_registry)
        monkeypatch.setattr(Path, "read_bytes", _eperm_registry_bytes)
        with pytest.warns(UserWarning, match="unreadable registry"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is False
        assert plan["retained_uuids"] == [_UUID_A]
        assert _UUID_A in plan["unresolved"]
        durability.sweep_orphans(
            engaged,
            current_run=_RUN,
            collected_runs=frozenset(plan["collected_runs"]),
            retain_uuids=frozenset(plan["unresolved"] + plan["retained_uuids"]),
        )
        assert Path(retained["registry"]).exists()
        assert Path(retained["sidecar"]).exists()
        assert Path(unreached["registry"]).exists()
        assert Path(unreached["sidecar"]).exists()

    def test_sweep_skips_healed_retained_uuid(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R3F5: retention sticks even after the fault heals."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        registry_name = Path(planted["registry"]).name
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes
        blocked = True

        def _flaky_registry(self: Path, *args: Any, **kwargs: Any) -> str:
            if blocked and self.name == registry_name:
                raise PermissionError("injected registry EPERM")
            return real_read_text(self, *args, **kwargs)

        def _flaky_registry_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if blocked and self.name == registry_name:
                raise PermissionError("injected registry EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _flaky_registry)
        monkeypatch.setattr(Path, "read_bytes", _flaky_registry_bytes)
        with pytest.warns(UserWarning, match="unreadable registry"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["retained_uuids"] == [_UUID_A]
        blocked = False
        durability.sweep_orphans(
            engaged,
            current_run=_RUN,
            collected_runs=frozenset(plan["collected_runs"]),
            retain_uuids=frozenset(plan["retained_uuids"]),
        )
        assert Path(planted["registry"]).exists()
        assert Path(planted["sidecar"]).exists()

    def test_sweep_torn_registry_shields_collected_sidecar(self, engaged: Path) -> None:
        """#88R3F5: a present (even torn) registry shields its sidecar."""
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=os.getpid(),
            birth=durability.birth_token_for_pid(os.getpid()),
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        Path(planted["registry"]).write_text('{"worker_uuid": "torn', encoding="utf-8")
        swept = durability.sweep_orphans(
            engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
        )
        assert swept["removed"] == 0
        assert Path(planted["registry"]).exists()
        assert Path(planted["sidecar"]).exists()

    def test_sweep_unreadable_probe_baseline_retained(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R3F5: probe I/O failure retains the baseline and its tmp."""
        (engaged / "registrations").mkdir(parents=True, exist_ok=True)
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=3)
        tmp = _plant_probe_tmp(
            orphan,
            _probe_tmp_payload(_UUID_B, 3, [["m", "C_Digest", None, 2]]),
        )
        real_read_bytes = Path.read_bytes
        injected: list[str] = []

        def _eperm_probe(self: Path, *args: Any, **kwargs: Any) -> bytes:
            # The probe arm reads via _read_bytes_with_retry (#88R39-4
            # rework), so the injection must bite read_bytes, not
            # read_text.
            if self.name == orphan.name:
                injected.append(self.name)
                raise PermissionError("injected probe EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", _eperm_probe)
        swept = durability.sweep_orphans(engaged, current_run=_RUN)
        assert injected, "the EPERM injection must bite the baseline read"
        assert swept["removed"] == 0
        assert orphan.exists()
        assert tmp.exists()

    def test_sweep_collected_sidecar_co_deletes_tmps(self, engaged: Path) -> None:
        """#88R3F5 as amended by #88R34-2: a complete rewrite vetoes the sweep.

        The sweep cannot adjudicate (no digests, no reunion), so a
        complete rewrite retains its whole family loudly for the next
        barrier pass instead of co-deleting unadjudicated evidence.
        """
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
            journal=[{"window": 1}],
        )
        sidecar = Path(planted["sidecar"])
        Path(planted["registry"]).unlink()
        complete = _plant_tmp(
            sidecar, _tmp_payload(_UUID_A, _counts_block(1, fn="C_Digest"), pid=pid)
        )
        torn_tmp = _plant_tmp(sidecar, None, raw="torn-bytes", nonce="zzz")
        with pytest.warns(UserWarning, match="unadjudicated rewrite"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert swept["removed"] == 0
        assert sidecar.exists()
        assert complete.exists(), "unadjudicated evidence retains for the barrier"
        assert torn_tmp.exists(), "the veto retains the whole family"

    def test_sweep_torn_probe_prunes_tmps(self, engaged: Path) -> None:
        """#88R3F5: a torn probe baseline dies; complete tmps stay loudly."""
        (engaged / "registrations").mkdir(parents=True, exist_ok=True)
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=3)
        torn_tmp = _plant_probe_tmp(orphan, None, raw="torn-bytes", pid=999)
        complete = _plant_probe_tmp(
            orphan,
            _probe_tmp_payload(_UUID_B, 3, [["m", "C_Digest", 0, 2]]),
            pid=1000,
        )
        orphan.write_text('{"worker_uuid": "torn', encoding="utf-8")
        with pytest.warns(UserWarning, match="unadjudicated tmp"):
            swept = durability.sweep_orphans(engaged, current_run=_RUN)
        assert swept["removed"] == 2, "torn baseline + torn tmp"
        assert not orphan.exists()
        assert not torn_tmp.exists()
        assert complete.exists()

    def test_sweep_registry_backed_co_deletes_tmps(self, engaged: Path) -> None:
        """#88R4-F5b as amended by #88R34-2: a complete rewrite vetoes the sweep."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        sidecar = Path(planted["sidecar"])
        complete = _plant_tmp(
            sidecar, _tmp_payload(_UUID_A, _counts_block(1, fn="C_Digest"), pid=pid)
        )
        torn_tmp = _plant_tmp(sidecar, None, raw="torn-bytes", nonce="zzz")
        with pytest.warns(UserWarning, match="unadjudicated rewrite"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert swept["removed"] == 0
        assert Path(planted["registry"]).exists()
        assert sidecar.exists()
        assert complete.exists(), "unadjudicated evidence retains for the barrier"
        assert torn_tmp.exists(), "the veto retains the whole family"
        with pytest.warns(UserWarning, match="unadjudicated rewrite"):
            again = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert again["removed"] == 0, "the veto is stable across passes"

    def test_sweep_committed_co_deletes_tmps(self, engaged: Path) -> None:
        """#88R4-F5b as amended by #88R34-2: a complete rewrite vetoes the sweep."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
        )
        sidecar = Path(planted["sidecar"])
        complete = _plant_tmp(
            sidecar, _tmp_payload(_UUID_A, _counts_block(1, fn="C_Digest"), pid=pid)
        )
        with pytest.warns(UserWarning, match="unadjudicated rewrite"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert swept["removed"] == 0
        assert Path(planted["registry"]).exists()
        assert sidecar.exists()
        assert complete.exists(), "unadjudicated evidence retains for the barrier"

    def test_sweep_failed_tmp_unlink_holds_baseline(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R5-6 as amended by #88R34-2: a failed debris unlink holds for retry.

        The fault-retry shape keeps proved debris (a complete rewrite
        would veto the sweep outright instead of co-deleting).
        """
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        sidecar = Path(planted["sidecar"])
        tmp = _plant_tmp(sidecar, None, raw="torn-bytes")
        real_unlink = Path.unlink
        blocked = True

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if blocked and self.name == tmp.name:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        first = durability.sweep_orphans(
            engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
        )
        assert first["removed"] == 0
        assert Path(planted["registry"]).exists()
        assert sidecar.exists()
        assert tmp.exists()
        blocked = False
        second = durability.sweep_orphans(
            engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
        )
        assert second["removed"] == 3, "registry + sidecar + tmp"
        assert not Path(planted["registry"]).exists()
        assert not sidecar.exists()
        assert not tmp.exists()

    def test_sweep_failed_probe_tmp_unlink_holds_baseline(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R5-6: a failed probe-tmp unlink keeps the torn baseline."""
        (engaged / "registrations").mkdir(parents=True, exist_ok=True)
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=3)
        tmp = _plant_probe_tmp(orphan, None, raw="torn-bytes", pid=999)
        orphan.write_text('{"worker_uuid": "torn', encoding="utf-8")
        real_unlink = Path.unlink
        blocked = True

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if blocked and self.name == tmp.name:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        first = durability.sweep_orphans(engaged, current_run=_RUN)
        assert first["removed"] == 0
        assert orphan.exists()
        assert tmp.exists()
        blocked = False
        second = durability.sweep_orphans(engaged, current_run=_RUN)
        assert second["removed"] == 2, "torn baseline + torn tmp"
        assert not orphan.exists()
        assert not tmp.exists()

    def test_sweep_failed_tmp_counts_all_survivors(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R6-3: a mid-list unlink failure still accounts every survivor."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        sidecar = Path(planted["sidecar"])
        first = _plant_tmp(sidecar, None, raw="torn-bytes", nonce="aaa")
        middle = _plant_tmp(sidecar, None, raw="torn-bytes", nonce="mmm")
        last = _plant_tmp(sidecar, None, raw="torn-bytes", nonce="zzz")
        real_unlink = Path.unlink
        blocked = True

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if blocked and self.name == middle.name:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        swept = durability.sweep_orphans(
            engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
        )
        assert swept == {"removed": 1, "retained": 4}
        assert not first.exists()
        assert middle.exists()
        assert last.exists()
        assert Path(planted["registry"]).exists()
        assert sidecar.exists()
        blocked = False
        again = durability.sweep_orphans(
            engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
        )
        assert again == {"removed": 4, "retained": 0}
        assert not middle.exists()
        assert not last.exists()

    def test_sweep_unreadable_tmp_holds_torn_baseline(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R6-3: an unclassified tmp keeps its baseline for retry."""
        (engaged / "registrations").mkdir(parents=True, exist_ok=True)
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=3)
        tmp = _plant_probe_tmp(orphan, None, raw="torn-bytes", pid=999)
        orphan.write_text('{"worker_uuid": "torn', encoding="utf-8")
        # None on the regular-file seam the prune reads
        # (#88R44-[A]r26: classification is descriptor-verified;
        # unreadable reads None, never raises).
        real_regular = durability._read_regular_file_bytes
        blocked = True

        def _flaky_tmp(path: Path) -> bytes | None:
            if blocked and path.name == tmp.name:
                return None
            return real_regular(path)

        monkeypatch.setattr(durability, "_read_regular_file_bytes", _flaky_tmp)
        with pytest.warns(UserWarning, match="unadjudicated tmp"):
            first = durability.sweep_orphans(engaged, current_run=_RUN)
        assert first["removed"] == 0
        assert orphan.exists()
        assert tmp.exists()
        blocked = False
        second = durability.sweep_orphans(engaged, current_run=_RUN)
        assert second["removed"] == 2, "torn baseline + torn tmp"
        assert not orphan.exists()
        assert not tmp.exists()

    def test_sweep_tmp_enumeration_fault_holds_baseline(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R7-4: a tmp listing fault holds the baseline for retry."""
        (engaged / "registrations").mkdir(parents=True, exist_ok=True)
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=3)
        tmp = _plant_probe_tmp(orphan, None, raw="torn-bytes", pid=999)
        orphan.write_text('{"worker_uuid": "torn', encoding="utf-8")
        real_list = durability._list_tmp_paths
        blocked = True

        def _flaky_list(directory: Path, prefix: str) -> Any:
            if blocked:
                return None
            return real_list(directory, prefix)

        monkeypatch.setattr(durability, "_list_tmp_paths", _flaky_list)
        first = durability.sweep_orphans(engaged, current_run=_RUN)
        assert first["removed"] == 0
        assert orphan.exists()
        assert tmp.exists()
        blocked = False
        second = durability.sweep_orphans(engaged, current_run=_RUN)
        assert second["removed"] == 2, "torn baseline + torn tmp"
        assert not orphan.exists()
        assert not tmp.exists()

    def test_consume_honors_prune_hold(
        self, engaged: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R8-4: consumption keeps a baseline its tmps hold."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(1, fn="C_Digest"),
        )
        sidecar = Path(planted["sidecar"])
        tmp = _plant_tmp(sidecar, _tmp_payload(_UUID_A, _counts_block(1, fn="C_Digest"), pid=pid))
        real_unlink = Path.unlink

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if self.name == tmp.name:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        child = _write_jsonl(
            tmp_path / "child.jsonl",
            [{"$report_type": "SessionStart"}, _marker("a.py", 0)],
        )
        with pytest.warns(UserWarning, match="unadjudicated tmp"):
            records = durability.collect_unit(
                engaged, unit="a.py", child_jsonl=child, status="crashed", returncode=-11
            )
        partials = [rec for rec in records if rec["$report_type"] == "CallCountersPartial"]
        assert len(partials) == 1
        assert not Path(planted["registry"]).exists()
        assert sidecar.exists(), "held baseline stays discoverable for retry"
        assert tmp.exists()

    def test_sweep_finishes_held_cleanup(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R8-4 as amended by #88R34-2: a healed sweep finishes debris cleanup.

        The heal-retry shape keeps proved debris (a complete rewrite
        would veto the sweep outright instead of co-deleting).
        """
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(1, fn="C_Digest"),
        )
        sidecar = Path(planted["sidecar"])
        tmp = _plant_tmp(sidecar, None, raw="torn-bytes")
        Path(planted["registry"]).unlink()
        real_unlink = Path.unlink
        blocked = True

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if blocked and self.name == tmp.name:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        first = durability.sweep_orphans(
            engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
        )
        assert first["removed"] == 0
        assert sidecar.exists()
        assert tmp.exists()
        blocked = False
        second = durability.sweep_orphans(
            engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
        )
        assert second == {"removed": 2, "retained": 0}
        assert not sidecar.exists()
        assert not tmp.exists()

    def test_consumed_counts_newly_staged_only(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R10-4b: held retries never inflate the consumed count."""
        held_names = set()
        for uuid in (_UUID_A, _UUID_B):
            pid, birth = _dead_pid_with_birth()
            planted = _plant_producer(
                engaged,
                uuid=uuid,
                pid=pid,
                birth=birth,
                in_progress=_counts_block(2, fn="C_Digest"),
            )
            held_names.add(Path(planted["registry"]).name)
        real_unlink = Path.unlink
        blocked = True

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if blocked and self.name in held_names:
                raise PermissionError("injected unlink EPERM")
            return real_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", _flaky_unlink)
        first = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert first["barrier_ok"] is True
        assert first["consumed"] == 2
        blocked = False
        second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert second["barrier_ok"] is True
        assert second["consumed"] == 2
        assert second["cache_records"] == first["cache_records"]
        third = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert third["barrier_ok"] is True
        assert third["consumed"] == 2
        assert third["cache_records"] == first["cache_records"]

    def test_sweep_journal_shield_survives_lookup_fault(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R26-3: a faulted sidecar shield lookup retains the journal."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
            journal=[{"nodeid": "a.py::t1", "block": _counts_block(4), "receipts": []}],
        )
        Path(planted["registry"]).unlink()
        journal = Path(planted["journal"])
        sidecar = Path(planted["sidecar"])
        assert journal.exists() and sidecar.exists()
        real_glob = Path.glob
        real_state = durability._path_state
        fired: list[str] = []

        def _flaky_glob(self: Path, pattern: Any, *args: Any, **kwargs: Any) -> Any:
            # Pre-fix shield is a literal glob (swallows faults as []).
            if str(self) == str(engaged) and "*" not in str(pattern) and not fired:
                fired.append("glob")
                return iter([])
            return real_glob(self, pattern, *args, **kwargs)

        def _flaky_state(path: Any) -> Any:
            # Post-fix shield is an exact tri-state lookup.
            if str(path) == str(sidecar) and not fired:
                fired.append("stat")
                return "unreadable"
            return real_state(path)

        monkeypatch.setattr(Path, "glob", _flaky_glob)
        monkeypatch.setattr(durability, "_path_state", _flaky_state)
        with pytest.warns(UserWarning, match="shielded"):
            swept = durability.sweep_orphans(engaged, current_run="run-now")
        assert fired, "the fault must hit the shield lookup"
        assert swept["retained"] >= 1
        assert journal.exists(), "an unprovable sidecar shields its journal"
        assert sidecar.exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO semantics")
    def test_consume_fifo_target_held_without_blocking(self, tmp_path: Path) -> None:
        """#88R29-4: final verification never blocks on a swapped-in FIFO."""
        import threading
        import warnings

        fifo = tmp_path / "probe-aaaaaaaa-0-feedface.json"
        os.mkfifo(fifo)
        done: list[list[Path]] = []

        def _consume() -> None:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                done.append(
                    durability._consume_producer_files([fifo], {str(fifo): "0" * 64}, root=tmp_path)
                )

        worker = threading.Thread(target=_consume, daemon=True)
        worker.start()
        worker.join(timeout=15)
        assert done == [[fifo]], "a FIFO target holds instead of blocking consume"

    @pytest.mark.parametrize("fault_liveness", [False, True], ids=["healthy", "eio"])
    def test_sweep_run_credit_requires_proved_death(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch, fault_liveness: bool
    ) -> None:
        """#88R33-3: run credit removes only proven-dead producers, directly swept."""
        if fault_liveness and sys.platform == "win32":
            pytest.skip("POSIX kill-errno semantics")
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
            hits: list[int] = []
            if fault_liveness:
                real_kill = os.kill

                def _eio(target: int, sig: int) -> None:
                    if target == proc.pid and sig == 0:
                        hits.append(target)
                        raise OSError(errno.EIO, "unverifiable pid")
                    return real_kill(target, sig)

                monkeypatch.setattr(os, "kill", _eio)
                monkeypatch.setattr(durability, "birth_token_for_pid", lambda pid: None)
            swept = durability.sweep_orphans(
                engaged,
                current_run="R2",
                collected_runs=frozenset({_RUN}),
                retain_uuids=frozenset(),
            )
            if fault_liveness:
                assert hits, "the EIO fault must engage"
            assert swept["removed"] == 0, "nothing credited removes while undecided"
            assert Path(planted["registry"]).exists()
            assert Path(planted["sidecar"]).exists()
            assert proc.poll() is None
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_sweep_run_credit_removes_dead_but_spares_live_sidecars(self, engaged: Path) -> None:
        """#88R33-3: incarnation-gated sweep credit (dead converges, live retains)."""
        pid_b, birth_b = _dead_pid_with_birth()
        planted_b = _plant_producer(
            engaged,
            uuid=_UUID_B,
            unit="b.py",
            pid=pid_b,
            birth=birth_b,
            in_progress=_counts_block(5),
            journal=[{"nodeid": "b.py::x", "block": _counts_block(1)}],
        )
        Path(planted_b["registry"]).unlink()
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
            swept = durability.sweep_orphans(
                engaged,
                current_run="R2",
                collected_runs=frozenset({_RUN}),
                retain_uuids=frozenset(),
            )
            assert swept["removed"] >= 1, "dead evidence still sweeps"
            assert not Path(planted_b["sidecar"]).exists()
            assert Path(planted_a["sidecar"]).exists(), "live evidence never sweeps"
            assert Path(planted_a["journal"]).exists()
            assert proc.poll() is None
        finally:
            proc.terminate()
            proc.wait(timeout=15)

    def test_fence_pidless_probe_fences_spawn_writer(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R33-4: a spawn record establishes quiescence for a pid-less probe."""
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
            self._plant_spawn_file(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                pid=proc.pid,
                birth=birth,
                slot=slot,
            )
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert plan["barrier_ok"] is True
            assert _UUID_A not in plan["unresolved"]
            assert not slot.exists(), "fenced evidence adopts and converges"
            assert proc.poll() is not None, "the spawn writer is fenced, never folded under"
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)

    def test_fence_pidless_probe_without_spawn_record_defers(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R33-4: quiescence-unprovable orphans defer instead of folding blind."""
        pid, parent_birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=parent_birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        slot = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=0, pid=None, birth=None)
        with pytest.warns(UserWarning, match="deferred"):
            plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert _UUID_A in plan["unresolved"]
        assert slot.exists(), "undecidable evidence is retained, never consumed"

    def test_stable_probe_family_converges_without_fault(
        self, engaged: Path, recwarn: pytest.WarningsRecorder
    ) -> None:
        """#88R39-3: a stable observed tmp still converges (no over-deferral)."""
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
        recwarn.clear()
        plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        assert _UUID_A not in plan["unresolved"]
        assert [w for w in recwarn.list if "deferred" in str(w.message)] == []
        assert not slot.exists() and not tmp.exists(), "stable evidence adopts and converges"

    def test_consume_skips_unlink_when_reverify_observes_absence(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R32-1: a baseline resolving mid-cleanup is never unlinked into a ghost."""
        import hashlib

        engaged.mkdir(parents=True, exist_ok=True)
        target = engaged / "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-nonce1.partial.json"
        target.write_bytes(b'{"test": "old"}')
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        real_prune = durability._prune_sidecar_tmps
        real_state = durability._path_state
        deleted: list[str] = []
        planted: list[str] = []

        def _delete_then_delegate(path: Path, *args: Any, **kwargs: Any) -> Any:
            path.unlink()
            deleted.append("baseline")
            return real_prune(path, *args, **kwargs)

        def _plant_on_missing(path: Path) -> Any:
            result = real_state(path)
            if path == target and result == "missing" and deleted and not planted:
                target.write_bytes(b'{"test": "unadjudicated"}')
                planted.append("ghost")
            return result

        monkeypatch.setattr(durability, "_prune_sidecar_tmps", _delete_then_delegate)
        monkeypatch.setattr(durability, "_path_state", _plant_on_missing)
        held = durability._consume_producer_files([target], {str(target): digest}, root=engaged)
        assert planted == ["ghost"], "the ghost must land in the re-verify window"
        assert target.exists(), "the ghost is never deleted unadjudicated"
        assert held == [target]

    def test_consume_preserves_returns_tmp_when_baseline_blinked(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R33-1: a baseline resolving mid-cleanup never authorizes deleting its returns."""
        pid, _ = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        sidecar = Path(planted["sidecar"])
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        leaf = raw["in_progress"]["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]
        leaf["by_rv"] = {}
        sidecar.write_text(json.dumps(raw), encoding="utf-8")
        before = sidecar.read_bytes()
        import hashlib

        digest = hashlib.sha256(before).hexdigest()
        tmp = sidecar.with_name(sidecar.name + ".tmp-returns")
        tmp.write_text(
            json.dumps(dict(raw, in_progress=_counts_block(2, fn="C_Digest"))),
            encoding="utf-8",
        )
        sidecar.unlink()
        real_state = durability._path_state
        reappeared: list[str] = []

        def _reappear_on_missing(path: Path) -> Any:
            status = real_state(path)
            if path == sidecar and status == "missing" and not reappeared:
                sidecar.write_bytes(before)
                reappeared.append("ghost")
            return status

        monkeypatch.setattr(durability, "_path_state", _reappear_on_missing)
        held = durability._consume_producer_files([sidecar], {str(sidecar): digest}, root=engaged)
        assert reappeared == ["ghost"], "the baseline must blink mid-cleanup"
        assert sidecar.exists(), "the reappeared baseline is held, never consumed"
        assert held == [sidecar]
        assert tmp.exists(), "the unadjudicated returns tmp is preserved with the family"

    def test_consume_verifies_journal_before_parents(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R31-2: a journal mutating mid-cleanup holds its whole family."""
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
        registry = Path(planted["registry"])
        sidecar = Path(planted["sidecar"])
        journal = Path(planted["journal"])
        parents = {str(registry), str(sidecar), str(journal)}
        real_unlink = Path.unlink

        def _flaky_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if str(self) in parents:
                raise OSError("injected parent unlink failure")
            return real_unlink(self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _flaky_unlink):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan1["barrier_ok"] is True
        assert plan1["cache_records"] != {}
        real_prune = durability._prune_sidecar_tmps
        appended: list[str] = []

        def _append_then_delegate(path: Path, *args: Any, **kwargs: Any) -> Any:
            # A window landing mid-cleanup, after the journal's
            # adjudication but before its deletion.
            if not appended and path == journal:
                appended.append("window")
                with journal.open("a", encoding="utf-8") as fh:
                    fh.write('{"nodeid": "a.py::t2", "block": {}, "receipts": []}\n')
            return real_prune(path, *args, **kwargs)

        monkeypatch.setattr(durability, "_prune_sidecar_tmps", _append_then_delegate)
        with pytest.warns(UserWarning, match="changed since adjudication"):
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert appended == ["window"]
        assert plan2["barrier_ok"] is True
        assert journal.exists(), "mutated bytes are held, never deleted"
        assert str(journal) in plan2["cleanup_held"]
        assert registry.exists() and sidecar.exists(), "the hold pins the family"

    def test_consume_time_evolution_holds_slot(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R13-2: a tmp evolved after verification holds its baseline."""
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
        # Evolution injected at the single-attempt seam both
        # classification and the digest recheck flow through
        # (#88R44-[A]r27: the digest helper calls it directly).
        real_once = durability._read_regular_file_once
        reads = {"count": 0}

        def _evolving_once(path: Path) -> bytes | None:
            if Path(path).name == tmp.name:
                reads["count"] += 1
                # Evolution lands after the first read: rewrite tmps
                # group by filename hint without a body read
                # (#88R44-F6r5; only probe baselines resolve owners
                # from bodies), so verification binds on the first
                # read and the evolution under test sits between
                # verification and consume.
                if reads["count"] > 1:
                    tmp.write_text(
                        json.dumps(_probe_tmp_payload(_UUID_B, 0, [["m", "C_Digest", 0, 9]])),
                        encoding="utf-8",
                    )
            return real_once(path)

        monkeypatch.setattr(durability, "_read_regular_file_once", _evolving_once)
        with pytest.warns(UserWarning, match="unadjudicated tmp"):
            second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert reads["count"] >= 2, "the evolution landed mid-prune (premise)"
        assert second["barrier_ok"] is True
        assert probe.exists(), "evolution holds the whole set"
        assert tmp.exists()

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

    def test_sweep_reaps_settled_parentless_spawn(self, engaged: Path) -> None:
        """#88R24-3: a settled parentless spawn file is sweepable debris."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2),
        )
        slot = engaged / "probe-aaaaaaaa-1-00000000.json"
        dead_pid, dead_birth = _dead_pid_with_birth()
        spawn = engaged / "spawn-aaaaaaaa-1-bead01.json"
        payload: dict[str, Any] = {
            "parent_uuid": _UUID_A,
            "probe_seq": 1,
            "slot": str(slot),
            "pid": dead_pid,
        }
        if dead_birth is not None:
            payload["birth_token"] = dead_birth
        spawn.write_text(json.dumps(payload), encoding="utf-8")
        Path(planted["registry"]).unlink()
        Path(planted["sidecar"]).unlink()
        swept = durability.sweep_orphans(engaged, current_run="R1")
        assert swept["removed"] == 1
        assert not spawn.exists()

    def test_sweep_retains_live_parentless_spawn(self, engaged: Path) -> None:
        """#88R24-3: a live parentless spawn file retains loudly, counted."""
        proc = _live_sleeper()
        try:
            (engaged / "registrations").mkdir(parents=True, exist_ok=True)
            slot = engaged / "probe-aaaaaaaa-1-00000000.json"
            birth = durability.birth_token_for_pid(proc.pid)
            spawn = engaged / "spawn-aaaaaaaa-1-bead01.json"
            payload: dict[str, Any] = {
                "parent_uuid": _UUID_A,
                "probe_seq": 1,
                "slot": str(slot),
                "pid": proc.pid,
            }
            if birth is not None:
                payload["birth_token"] = birth
            spawn.write_text(json.dumps(payload), encoding="utf-8")
            with pytest.warns(UserWarning, match="spawn"):
                swept = durability.sweep_orphans(engaged, current_run="R1")
            assert swept["removed"] == 0
            assert swept["retained"] >= 1
            assert spawn.exists()
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=30)

    def test_sweep_counts_owned_spawn_file(self, engaged: Path) -> None:
        """#88R24-3: an owned spawn file is visible to the sweep, kept."""
        pid, birth = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2),
        )
        slot = engaged / "probe-aaaaaaaa-1-00000000.json"
        dead_pid, dead_birth = _dead_pid_with_birth()
        spawn = engaged / "spawn-aaaaaaaa-1-bead01.json"
        payload: dict[str, Any] = {
            "parent_uuid": _UUID_A,
            "probe_seq": 1,
            "slot": str(slot),
            "pid": dead_pid,
        }
        if dead_birth is not None:
            payload["birth_token"] = dead_birth
        spawn.write_text(json.dumps(payload), encoding="utf-8")
        swept = durability.sweep_orphans(engaged, current_run="R1")
        assert swept["removed"] == 0
        assert swept["retained"] == 3, "registry + sidecar + the owned spawn file"
        assert spawn.exists()

    def test_sweep_spawn_unrepresentable_pid_retained(self, engaged: Path) -> None:
        """#88R25-5: parentless spawn with an unrepresentable pid never reaches kill."""
        import json

        engaged.mkdir(parents=True, exist_ok=True)
        pid, _ = _dead_pid_with_birth()
        _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=424243,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        plan = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan["barrier_ok"] is True
        parent = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        spawn = engaged / "spawn-bbbbbbbb-0-bead03.json"
        spawn.write_text(
            json.dumps(
                {
                    "parent_uuid": parent,
                    "probe_seq": 0,
                    "slot": str(engaged / "probe-bbbbbbbb-0-gone.json"),
                    "pid": 2**32,
                }
            ),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="unrepresentable pid"):
            swept = durability.sweep_orphans(engaged, current_run="run-now")
        assert swept["retained"] >= 1
        assert spawn.exists()

    def test_sweep_mutual_debris_converges(self, engaged: Path) -> None:
        """#88R3F5: torn registry + torn sidecar clear in two passes."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            run_id="OLD",
            in_progress=_counts_block(5),
        )
        registry = Path(planted["registry"])
        sidecar = Path(planted["sidecar"])
        registry.write_text('{"worker_uuid": "torn', encoding="utf-8")
        sidecar.write_text("torn-bytes", encoding="utf-8")
        durability.sweep_orphans(engaged, current_run=_RUN, collected_runs=frozenset({"OLD"}))
        assert not sidecar.exists()
        assert registry.exists()
        second = durability.sweep_orphans(
            engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
        )
        assert not registry.exists()
        assert second["removed"] == 1

    def test_fence_terminates_a_live_writer(self, engaged: Path) -> None:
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
                birth=birth,
                in_progress=_counts_block(5),
            )
            registry = durability.read_registry_file(planted["registry"])
            assert registry is not None
            assert durability.verify_producer(registry) == "alive"
            assert durability.fence_producer(registry, timeout_s=10.0) == "fenced"
            assert proc.wait(timeout=30) is not None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_fenced_delta_holds_replay_returns(self, engaged: Path) -> None:
        """#88R39-8c: fenced deltas hold gap-riding replay growth too."""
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
        proc = _live_sleeper()
        try:
            live_birth = durability.birth_token_for_pid(proc.pid)
            if live_birth is None:
                pytest.skip("birth tokens unavailable on this platform")
            registry = Path(planted["registry"])
            content = json.loads(registry.read_text(encoding="utf-8"))
            content["pid"] = proc.pid
            content["birth_token"] = live_birth
            registry.write_text(json.dumps(content), encoding="utf-8")
            sidecar = Path(planted["sidecar"])
            raw = json.loads(sidecar.read_text(encoding="utf-8"))
            raw["pid"] = proc.pid
            raw["birth_token"] = live_birth
            sidecar.write_text(json.dumps(raw), encoding="utf-8")
            _plant_probe_orphan(
                engaged,
                parent_uuid=_UUID_A,
                seq=0,
                counters=[["m", "C_Digest", 0, 1]],
                identity=_f2_identity(_UUID_A),
                pid=pid,
                birth=None,
            )
            grown = _counts_block(2, fn="C_Digest")
            grown_leaf = grown["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]
            grown_leaf["by_rv"] = {
                "0": {"name": "CKR_OK", "count": 1},
                "9": {"name": "CKR_SLOT_ID_INVALID", "count": 1},
            }
            replay = sidecar.with_name(sidecar.name + ".tmp-4242")
            replay.write_text(json.dumps(dict(raw, in_progress=grown)), encoding="utf-8")
            with pytest.warns(UserWarning, match="fenced delta holds uncovered returns"):
                second = durability.prepare_resume(engaged, prior_merged_jsonl=None)
            assert proc.wait(timeout=30) is not None, "pass 2 fences the live producer"
            assert second["barrier_ok"] is True
            assert _UUID_A not in second["unresolved"], "a hold is not a deferral"
            assert _UUID_A in second["fenced"], "the hold rides the fenced route"
            deltas = [
                rec for rec in second["cache_records"].get("a.py", []) if rec.get("recovered_keys")
            ]
            assert len(deltas) == 1, "marginal keys still publish"
            _, _, _, _, holds, _, _, _ = durability._load_barrier_staging(engaged)
            assert _UUID_A in holds, "the hold stages durably for retry"
            assert replay.exists(), "replay growth is preserved"
            assert sidecar.exists(), "the association is preserved"
            assert registry.exists(), "the registry is preserved"
            for rec in second["cache_records"].get("a.py", []):
                assert '"9"' not in json.dumps(rec), "uncovered returns never publish"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)

    def test_sweep_withholds_unreadable_sidecar_body(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-5: an unreadable body withholds instead of deleting blind."""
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
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        # Deterministic unreadability (chmod-000 is a read-only noop on
        # Windows): fail the body reads exactly like an I/O fault.
        sidecar_name = sidecar.name
        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _eperm_body(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == sidecar_name:
                raise PermissionError("injected sidecar EPERM")
            return real_read_text(self, *args, **kwargs)

        def _eperm_body_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
            if self.name == sidecar_name:
                raise PermissionError("injected sidecar EPERM")
            return real_read_bytes(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _eperm_body)
        monkeypatch.setattr(Path, "read_bytes", _eperm_body_bytes)
        with pytest.warns(UserWarning, match="retained"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert swept["removed"] == 0
        assert sidecar.exists()

    def test_sweep_late_tmp_invalidates_removal(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R35-3: a tmp landing after the veto holds the family."""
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
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        real_list = durability._list_tmp_paths
        calls: list[str] = []

        def _plant_on_relist(directory: Path, prefix: str) -> Any:
            calls.append(prefix)
            if len(calls) == 2:
                late = sidecar.with_name(sidecar.name + ".tmp-late")
                late.write_text(
                    json.dumps(dict(raw, in_progress=_counts_block(1, fn="C_Digest"))),
                    encoding="utf-8",
                )
            return real_list(directory, prefix)

        monkeypatch.setattr(durability, "_list_tmp_paths", _plant_on_relist)
        with pytest.warns(UserWarning, match="retained"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert len(calls) >= 2, "the plant must land between veto and removal"
        assert swept["removed"] == 0
        assert sidecar.exists(), "a changed listing holds the family"

    def test_sweep_replaced_tmp_bytes_invalidate_removal(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R35-3: same-path replacement between veto and removal holds."""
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
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        tmp = sidecar.with_name(sidecar.name + ".tmp-debris")
        tmp.write_text('{"in_progress": ', encoding="utf-8")
        real_hash = durability._sha256_regular_file_hex
        calls: list[str] = []

        def _evolve_once(path: Path) -> Any:
            result = real_hash(path)
            calls.append(str(path))
            if len(calls) == 1:
                return "0" * 64
            return result

        monkeypatch.setattr(durability, "_sha256_regular_file_hex", _evolve_once)
        with pytest.warns(UserWarning, match="retained"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert swept["removed"] == 0
        assert sidecar.exists()
        assert tmp.exists(), "evolved bytes never delete"

    def test_sweep_committed_uuid_withholds_on_complete_tmp(self, engaged: Path) -> None:
        """#88R35-3: the committedUuids orphan arm vetoes unadjudicated rewrites."""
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
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        tmp = sidecar.with_name(sidecar.name + ".tmp-returns")
        tmp.write_text(
            json.dumps(dict(raw, in_progress=_counts_block(1, fn="C_Digest"))),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="unadjudicated rewrite"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert swept["removed"] == 0
        assert sidecar.exists()
        assert tmp.exists()

    def test_sweep_mid_loop_replacement_holds_rest(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-3: each tmp re-verifies at its own unlink boundary."""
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
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        first = sidecar.with_name(sidecar.name + ".tmp-aaa")
        first.write_text('{"in_progress": ', encoding="utf-8")
        second = sidecar.with_name(sidecar.name + ".tmp-zzz")
        second.write_text('{"in_progress": ', encoding="utf-8")
        real_unlink = Path.unlink

        def _swap_on_first_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            real_unlink(self, *args, **kwargs)
            if self == first:
                second.write_text(
                    json.dumps(dict(raw, in_progress=_counts_block(1, fn="C_Digest"))),
                    encoding="utf-8",
                )

        monkeypatch.setattr(Path, "unlink", _swap_on_first_unlink)
        with pytest.warns(UserWarning, match="retained"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert not first.exists(), "the verified tmp deletes at its boundary"
        assert second.exists(), "the replaced tmp holds"
        assert sidecar.exists(), "the family holds behind it"
        assert swept["removed"] == 1

    def test_sweep_new_sibling_holds_primaries(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-3: a sibling landing mid-removal holds the primaries."""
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
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        tmp = sidecar.with_name(sidecar.name + ".tmp-debris")
        tmp.write_text('{"in_progress": ', encoding="utf-8")
        real_unlink = Path.unlink

        def _plant_on_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            real_unlink(self, *args, **kwargs)
            if self == tmp:
                late = sidecar.with_name(sidecar.name + ".tmp-late")
                late.write_text(
                    json.dumps(dict(raw, in_progress=_counts_block(1, fn="C_Digest"))),
                    encoding="utf-8",
                )

        monkeypatch.setattr(Path, "unlink", _plant_on_unlink)
        with pytest.warns(UserWarning, match="retained"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert not tmp.exists()
        assert sidecar.exists(), "a new sibling holds the primaries"
        assert swept["removed"] == 1

    def test_sweep_reappearing_name_holds_primaries(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R36-3: a deleted name reappearing holds the primaries."""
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
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        tmp = sidecar.with_name(sidecar.name + ".tmp-debris")
        tmp.write_text('{"in_progress": ', encoding="utf-8")
        real_unlink = Path.unlink

        def _recreate_on_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            real_unlink(self, *args, **kwargs)
            if self == tmp:
                tmp.write_text('{"in_progress": ', encoding="utf-8")

        monkeypatch.setattr(Path, "unlink", _recreate_on_unlink)
        with pytest.warns(UserWarning, match="retained"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, collected_runs=frozenset({"OLD"})
            )
        assert tmp.exists(), "the reappearing name survives"
        assert sidecar.exists(), "a reappearance holds the primaries"
        assert swept["removed"] == 1

    def test_sweep_first_encounter_spares_complete_rewrite(self, engaged: Path) -> None:
        """#88R34-2: a sweep-first family keeps its unadjudicated rewrite."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        _require_dead_producer(planted)
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        tmp = sidecar.with_name(sidecar.name + ".tmp-returns")
        tmp.write_text(
            json.dumps(dict(raw, in_progress=_counts_block(2, fn="C_Digest"))),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="unadjudicated rewrite"):
            swept = durability.sweep_orphans(
                engaged, current_run="new", collected_runs=frozenset({_RUN})
            )
        assert sidecar.exists(), "run credit never takes an unadjudicated family"
        assert tmp.exists(), "the rewrite survives for the barrier"
        assert swept["removed"] == 0
        assert swept["retained"] >= 1

    def test_restored_baseline_sweep_spares_held_family(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R34-2: a tmp-only hold shields the family across restore+sweep."""
        import unittest.mock as mock

        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(2, fn="C_Digest"),
        )
        _require_dead_producer(planted)
        sidecar = Path(planted["sidecar"])
        registry = Path(planted["registry"])
        raw = json.loads(sidecar.read_text(encoding="utf-8"))
        raw["in_progress"]["by_module"]["m"]["buckets"]["test"]["by_fn"]["C_Digest"]["by_rv"] = {}
        sidecar.write_text(json.dumps(raw), encoding="utf-8")
        before = sidecar.read_bytes()
        real_unlink = Path.unlink

        def _hold_unlink(path: Path, *args: Any, **kwargs: Any) -> Any:
            if path in (registry, sidecar):
                raise PermissionError(errno.EACCES, "stage sources for retry")
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _hold_unlink):
            plan1 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan1["barrier_ok"] is True
        # The baseline vanishes after staging (orphan-only hold); the
        # retry preserves the tmp and reports the family.
        sidecar.unlink()
        tmp = sidecar.with_name(sidecar.name + ".tmp-returns")
        tmp.write_text(
            json.dumps(dict(raw, in_progress=_counts_block(2, fn="C_Digest"))),
            encoding="utf-8",
        )
        with pytest.warns(UserWarning, match="unadjudicated tmp"):
            plan2 = durability.prepare_resume(engaged, prior_merged_jsonl=None)
        assert plan2["barrier_ok"] is True
        assert tmp.exists()
        assert _UUID_A in plan2["retained_uuids"]
        # The baseline reappears before the sweep (restored family):
        # run credit must spare it via the carried hold.
        sidecar.write_bytes(before)
        with pytest.warns(UserWarning, match="unadjudicated rewrite"):
            swept = durability.sweep_orphans(
                engaged, current_run="new", collected_runs=frozenset({_RUN})
            )
        assert sidecar.exists(), "the carried hold shields the restored baseline"
        assert tmp.exists()
        assert swept["removed"] == 0

    def test_sweep_swapped_registry_holds_family(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R39-4: a registry swapped during tmp unlink holds its family."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        registry = Path(planted["registry"])
        sidecar = Path(planted["sidecar"])
        tmp = _plant_tmp(sidecar, None, raw='{"in_progress": ')
        swapped = json.loads(registry.read_text(encoding="utf-8"))
        swapped["run_id"] = "OLD"
        real_unlink = Path.unlink

        def _swap_on_tmp_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            real_unlink(self, *args, **kwargs)
            if self == tmp:
                registry.write_text(json.dumps(swapped), encoding="utf-8")

        monkeypatch.setattr(Path, "unlink", _swap_on_tmp_unlink)
        with pytest.warns(UserWarning, match="family held"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert swept == {"removed": 1, "retained": 2}
        assert not tmp.exists(), "the verified tmp deletes at its boundary"
        assert registry.exists(), "the swapped registry holds for re-adjudication"
        assert sidecar.exists(), "the family holds behind it"

    def test_sweep_swapped_registry_sidecar_holds_registry(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R39-4: a swapped sidecar stops the family; the registry holds."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        registry = Path(planted["registry"])
        sidecar = Path(planted["sidecar"])
        tmp = _plant_tmp(sidecar, None, raw='{"in_progress": ')
        swapped = json.loads(sidecar.read_text(encoding="utf-8"))
        swapped["worker_uuid"] = _UUID_B
        real_unlink = Path.unlink

        def _swap_on_tmp_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            real_unlink(self, *args, **kwargs)
            if self == tmp:
                sidecar.write_text(json.dumps(swapped), encoding="utf-8")

        monkeypatch.setattr(Path, "unlink", _swap_on_tmp_unlink)
        with pytest.warns(UserWarning, match="family held"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert swept == {"removed": 1, "retained": 2}
        assert not tmp.exists(), "the verified tmp deletes at its boundary"
        assert sidecar.exists(), "the swapped sidecar holds for re-adjudication"
        assert registry.exists(), "the registry holds until the sidecar settles"

    def test_sweep_registry_swap_during_removal_stops_at_boundary(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R39-4: a registry swapped mid-removal stops at its boundary.

        RED shape: pre-fix the registry unlinks first, so the hook
        recreates it with swapped bytes and the sweep stays silent.
        """
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        registry = Path(planted["registry"])
        sidecar = Path(planted["sidecar"])
        swapped = json.loads(registry.read_text(encoding="utf-8"))
        swapped["run_id"] = "OLD"
        real_unlink = Path.unlink

        def _swap_on_sidecar_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            real_unlink(self, *args, **kwargs)
            if self == sidecar:
                registry.write_text(json.dumps(swapped), encoding="utf-8")

        monkeypatch.setattr(Path, "unlink", _swap_on_sidecar_unlink)
        with pytest.warns(UserWarning, match="family held"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert swept == {"removed": 1, "retained": 1}
        assert not sidecar.exists(), "boundary-verified removals stand"
        assert registry.exists(), "the late mismatch stops the family"

    def test_sweep_swapped_orphan_sidecar_holds_family(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R39-4: an orphan sidecar swapped during tmp unlink holds."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            journal=[{"window": 1}],
        )
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        journal = Path(planted["journal"])
        tmp = _plant_tmp(sidecar, None, raw='{"in_progress": ')
        swapped = json.loads(sidecar.read_text(encoding="utf-8"))
        swapped["worker_uuid"] = _UUID_B
        real_unlink = Path.unlink

        def _swap_on_tmp_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            real_unlink(self, *args, **kwargs)
            if self == tmp:
                sidecar.write_text(json.dumps(swapped), encoding="utf-8")

        monkeypatch.setattr(Path, "unlink", _swap_on_tmp_unlink)
        with pytest.warns(UserWarning, match="family held"):
            swept = durability.sweep_orphans(
                engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A})
            )
        assert swept == {"removed": 1, "retained": 2}
        assert not tmp.exists(), "the verified tmp deletes at its boundary"
        assert sidecar.exists(), "the swapped sidecar holds for re-adjudication"
        assert journal.exists(), "the stop covers the unchecked journal"

    def test_sweep_swapped_spawn_file_holds(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R39-4: a spawn file swapped during tmp unlink holds."""
        (engaged / "registrations").mkdir(parents=True, exist_ok=True)
        slot = engaged / "probe-aaaaaaaa-1-00000000.json"
        dead_pid, dead_birth = _dead_pid_with_birth()
        spawn = engaged / "spawn-aaaaaaaa-1-bead01.json"
        payload: dict[str, Any] = {
            "parent_uuid": _UUID_A,
            "probe_seq": 1,
            "slot": str(slot),
            "pid": dead_pid,
        }
        if dead_birth is not None:
            payload["birth_token"] = dead_birth
        spawn.write_text(json.dumps(payload), encoding="utf-8")
        tmp = spawn.with_name(spawn.name + ".tmp-debris")
        tmp.write_text('{"in_progress": ', encoding="utf-8")
        swapped = dict(payload, parent_uuid=_UUID_B)
        real_unlink = Path.unlink

        def _swap_on_tmp_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            real_unlink(self, *args, **kwargs)
            if self == tmp:
                spawn.write_text(json.dumps(swapped), encoding="utf-8")

        monkeypatch.setattr(Path, "unlink", _swap_on_tmp_unlink)
        with pytest.warns(UserWarning, match="family held"):
            swept = durability.sweep_orphans(engaged, current_run="R1")
        assert swept == {"removed": 1, "retained": 1}
        assert not tmp.exists(), "the verified tmp deletes at its boundary"
        assert spawn.exists(), "the swapped spawn file holds for re-adjudication"

    def test_sweep_swapped_torn_probe_holds_baseline(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R39-4: a torn probe healed mid-prune holds for re-adjudication."""
        (engaged / "registrations").mkdir(parents=True, exist_ok=True)
        orphan = _plant_probe_orphan(engaged, parent_uuid=_UUID_A, seq=3)
        orphan.write_text('{"worker_uuid": "torn', encoding="utf-8")
        tmp = _plant_probe_tmp(orphan, None, raw="torn-bytes", pid=999)
        healed = {
            "worker_uuid": _UUID_B,
            "probe_seq": 3,
            "counters": [["m", "C_Digest", 0, 2]],
        }
        real_unlink = Path.unlink

        def _swap_on_tmp_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            real_unlink(self, *args, **kwargs)
            if self == tmp:
                orphan.write_text(json.dumps(healed), encoding="utf-8")

        monkeypatch.setattr(Path, "unlink", _swap_on_tmp_unlink)
        with pytest.warns(UserWarning, match="family held"):
            swept = durability.sweep_orphans(engaged, current_run=_RUN)
        assert swept == {"removed": 1, "retained": 1}
        assert not tmp.exists(), "the verified tmp deletes at its boundary"
        assert orphan.exists(), "the healed baseline holds for re-adjudication"

    def test_sweep_swapped_torn_sidecar_holds_baseline(
        self, engaged: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R39-4: a torn sidecar healed mid-prune holds for re-adjudication."""
        pid, birth = _dead_pid_with_birth()
        planted = _plant_producer(
            engaged, uuid=_UUID_A, pid=pid, birth=birth, in_progress=_counts_block(5)
        )
        Path(planted["registry"]).unlink()
        sidecar = Path(planted["sidecar"])
        sidecar.write_text('{"worker_uuid": "torn', encoding="utf-8")
        tmp = _plant_tmp(sidecar, None, raw='{"in_progress": ')
        healed = {"worker_uuid": _UUID_A, "run_id": "OLD", "pid": pid}
        real_unlink = Path.unlink

        def _swap_on_tmp_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            real_unlink(self, *args, **kwargs)
            if self == tmp:
                sidecar.write_text(json.dumps(healed), encoding="utf-8")

        monkeypatch.setattr(Path, "unlink", _swap_on_tmp_unlink)
        with pytest.warns(UserWarning, match="family held"):
            swept = durability.sweep_orphans(engaged, current_run=_RUN)
        assert swept == {"removed": 1, "retained": 1}
        assert not tmp.exists(), "the verified tmp deletes at its boundary"
        assert sidecar.exists(), "the healed baseline holds for re-adjudication"

    def test_sweep_stable_families_converge_in_one_pass(self, engaged: Path) -> None:
        """#88R39-4: stable families still converge in one pass (no over-hold)."""
        pid, birth = _dead_pid_with_birth()
        fam = _plant_producer(
            engaged,
            uuid=_UUID_A,
            pid=pid,
            birth=birth,
            in_progress=_counts_block(5),
            journal=[{"window": 1}],
        )
        fam_tmp = _plant_tmp(Path(fam["sidecar"]), None, raw='{"in_progress": ')
        pid_b, birth_b = _dead_pid_with_birth()
        orph = _plant_producer(
            engaged,
            uuid=_UUID_B,
            pid=pid_b,
            birth=birth_b,
            in_progress=_counts_block(5),
            journal=[{"window": 1}],
        )
        Path(orph["registry"]).unlink()
        orph_tmp = _plant_tmp(Path(orph["sidecar"]), None, raw='{"in_progress": ')
        slot = engaged / "probe-cccccccc-9-00000000.json"
        spawn_pid, spawn_birth = _dead_pid_with_birth()
        spawn = engaged / "spawn-cccccccc-9-bead01.json"
        payload: dict[str, Any] = {
            "parent_uuid": "c" * 32,
            "probe_seq": 9,
            "slot": str(slot),
            "pid": spawn_pid,
        }
        if spawn_birth is not None:
            payload["birth_token"] = spawn_birth
        spawn.write_text(json.dumps(payload), encoding="utf-8")
        spawn_tmp = spawn.with_name(spawn.name + ".tmp-debris")
        spawn_tmp.write_text('{"in_progress": ', encoding="utf-8")
        probe = _plant_probe_orphan(engaged, parent_uuid="d" * 32, seq=3)
        probe.write_text('{"worker_uuid": "torn', encoding="utf-8")
        probe_tmp = _plant_probe_tmp(probe, None, raw="torn-bytes", pid=999)
        swept = durability.sweep_orphans(
            engaged, current_run=_RUN, committed_uuids=frozenset({_UUID_A, _UUID_B})
        )
        assert swept == {"removed": 11, "retained": 0}
        for gone in (
            Path(fam["registry"]),
            Path(fam["sidecar"]),
            Path(fam["journal"]),
            fam_tmp,
            Path(orph["sidecar"]),
            Path(orph["journal"]),
            orph_tmp,
            spawn,
            spawn_tmp,
            probe,
            probe_tmp,
        ):
            assert not gone.exists(), f"{gone.name} converges in one pass"
