"""M4 rank-10 characterization pins: sweep consumed-marker setup (W 20x9).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay after the rank-10 extraction lands).
Consumer: the M4 rank-10 extraction (the producer + orphan + consumed-marker
rename setup shared by nine ``TestSweepAndFence`` tests across
``tests/test_call_counters_durability_sweep_holds.py`` (7) and
``tests/test_call_counters_durability_sweep_faults.py`` (2)) and the suite.

Frozen ledger (HOLD-1): 9 occurrences (holds 879, 957, 1062, 1710, 1880,
1952, 2019 + faults 2368, 2409); fp ``940970cfea0f159f``; all MOVED
cross-file by M1d. Each pin drives the real test (whose own sweep asserts
also run) through recording planter wrappers and pins the first producer /
orphan / counts / F2-identity calls plus the consumed-marker rename: the
hardcoded birth ``424243``, the ``(2, C_Digest)`` block, the single-row
counters, and the ``probe-`` -> ``probe-consumed-`` rename.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core import call_counters
from tests import test_call_counters_durability_sweep_faults as faults
from tests import test_call_counters_durability_sweep_holds as holds
from tests._durability_fakes import _RUN, _UUID_A, _counts_block, _f2_identity

_Case = tuple[str, str, bool]

CASES: tuple[_Case, ...] = (
    ("holds", "test_withheld_marker_reconciles_after_replay", False),
    ("holds", "test_withheld_marker_ignores_torn_baseline", False),
    ("holds", "test_withheld_marker_waits_for_refused_rewrite", False),
    ("holds", "test_finalize_withholds_late_admitted_rewrite", True),
    ("holds", "test_finalize_sees_post_replay_rewrite", True),
    ("holds", "test_vanished_rewrite_keeps_its_hold", True),
    ("holds", "test_early_vanish_withholds_at_withhold_check", True),
    ("faults", "test_garbage_baseline_blocks_suppression_heal", False),
    ("faults", "test_garbage_tmp_rewrite_is_refused", False),
)

IDS = [f"{m}:{n}" for m, n, _ in CASES]

_MODULES: dict[str, Any] = {"holds": holds, "faults": faults}


def _drive(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _Case) -> dict[str, Any]:
    file, name, needs_mp = case
    mod = _MODULES[file]
    recorded: dict[str, Any] = {
        "dead": [],
        "counts": [],
        "producers": [],
        "orphans": [],
        "f2": [],
        "renames": [],
    }
    real_dead = getattr(mod, "_dead_pid_with_birth")
    real_counts = getattr(mod, "_counts_block")
    real_producer = getattr(mod, "_plant_producer")
    real_orphan = getattr(mod, "_plant_probe_orphan")
    real_f2 = getattr(mod, "_f2_identity")
    real_rename = Path.rename

    def _recording_dead() -> Any:
        result = real_dead()
        recorded["dead"].append(result)
        return result

    def _recording_counts(*args: Any, **kwargs: Any) -> Any:
        recorded["counts"].append((args, dict(kwargs)))
        return real_counts(*args, **kwargs)

    def _recording_producer(*args: Any, **kwargs: Any) -> Any:
        recorded["producers"].append((args, dict(kwargs)))
        return real_producer(*args, **kwargs)

    def _recording_orphan(*args: Any, **kwargs: Any) -> Any:
        recorded["orphans"].append((args, dict(kwargs)))
        return real_orphan(*args, **kwargs)

    def _recording_f2(*args: Any, **kwargs: Any) -> Any:
        recorded["f2"].append((args, dict(kwargs)))
        return real_f2(*args, **kwargs)

    def _recording_rename(self: Path, target: Any) -> Any:
        recorded["renames"].append((self, target))
        return real_rename(self, target)

    monkeypatch.setattr(mod, "_dead_pid_with_birth", _recording_dead)
    monkeypatch.setattr(mod, "_counts_block", _recording_counts)
    monkeypatch.setattr(mod, "_plant_producer", _recording_producer)
    monkeypatch.setattr(mod, "_plant_probe_orphan", _recording_orphan)
    monkeypatch.setattr(mod, "_f2_identity", _recording_f2)
    monkeypatch.setattr(Path, "rename", _recording_rename)

    # Replicate the engaged fixture (counters dir + identity env).
    call_counters.reset_for_tests()
    root = tmp_path / "counters"
    monkeypatch.setenv(durability.COUNTERS_DIR_ENV, str(root))
    monkeypatch.setenv(durability.COUNTERS_UNIT_ENV, "a.py")
    monkeypatch.setenv(durability.COUNTERS_ATTEMPT_ENV, "0")
    monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "unit")
    monkeypatch.setenv(call_counters.RUN_ID_ENV, _RUN)

    cls = getattr(mod, "TestSweepAndFence")()
    method = getattr(cls, name)
    if needs_mp:
        method(root, tmp_path, monkeypatch)
    else:
        method(root, tmp_path)
    return recorded


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")
@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_m4_r10_marker_setup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _Case) -> None:
    """Each rank-10 occurrence plants the producer, orphan, and consumed rename."""
    recorded = _drive(monkeypatch, tmp_path, case)
    assert len(recorded["dead"]) >= 1
    pid, _drawn_birth = recorded["dead"][0]

    assert recorded["counts"][0] == ((2,), {"fn": "C_Digest"})

    assert recorded["producers"][0][1] == {
        "uuid": _UUID_A,
        "pid": pid,
        "birth": 424243,
        "in_progress": _counts_block(2, fn="C_Digest"),
    }

    assert recorded["f2"][0] == ((_UUID_A,), {})
    orphan_kwargs = recorded["orphans"][0][1]
    assert orphan_kwargs["parent_uuid"] == _UUID_A
    assert orphan_kwargs["seq"] == 0
    assert orphan_kwargs["counters"] == [["m", "C_Digest", 0, 1]]
    assert orphan_kwargs["identity"] == _f2_identity(_UUID_A)
    assert orphan_kwargs["pid"] == pid
    assert orphan_kwargs["birth"] is None

    assert len(recorded["renames"]) >= 1
    src, dst = recorded["renames"][0]
    assert src.name == f"probe-{_UUID_A[:8]}-0-feedface.json"
    assert dst.name == f"probe-consumed-{_UUID_A[:8]}-0-feedface.json"
    assert dst.parent == src.parent
