"""Shared driver for the R44 orphan-plant tails + whole setup spans characterization pins.

Lifetime: PERMANENT (lives as long as the tails + whole-span pin files).
Consumer: ``tests/test_r44_tails_pins.py`` and
``tests/test_r44_wholespan_pins.py`` only.

Drives the nine R44 absent-leg durability tests against recording wrappers
(all delegates are REAL): the dead-pid/birth draw, the counts block, the
producer plant, and the probe-orphan plant are recorded, and the counters
directory is snapshotted immediately BEFORE the orphan plant
(post whole-span state) and immediately AFTER it (post tail state).
Snapshots normalize the volatile values (tmp path, dead pid, birth token)
so goldens are byte-stable across runs.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from tests import test_call_counters_durability as mod

_Case = tuple[str, dict[str, Any]]

# Tails: the 7 bare-call orphan tails (tail#1 ar51 + tail#2..tail#7).
CASES_TAILS: tuple[_Case, ...] = (
    ("test_r44_ar51_absent_leg_lists_adopted_companions", {}),
    ("test_r44_ar58_absent_missing_parent_skips_listing", {}),
    ("test_r44_ar58_absent_listing_fault_missing_reruns", {}),
    ("test_r44_ar58_absent_empty_relist_diverges_reruns", {}),
    ("test_r44_ar59_absent_listing_fault_nonmissing_faults", {"post": "present"}),
    ("test_r44_ar59_absent_relist_fault_split", {"post": "present"}),
    ("test_r44_ar60_absent_empty_unreadable_faults", {}),
)

# Whole spans: the 8 22-line spans (imports + 19 setup lines).
CASES_WHOLESPANS: tuple[_Case, ...] = (
    ("test_r44_ar58_absent_missing_parent_skips_listing", {}),
    ("test_r44_ar58_absent_listing_fault_missing_reruns", {}),
    ("test_r44_ar58_absent_empty_relist_diverges_reruns", {}),
    ("test_r44_ar59_absent_listing_fault_nonmissing_faults", {"post": "present"}),
    ("test_r44_ar59_absent_relist_fault_split", {"post": "present"}),
    (
        "test_r44_ar60_absent_vanish_marks_over_presence",
        {"pre": "present", "mechanism": "fault", "reruns": True},
    ),
    ("test_r44_ar60_absent_empty_unreadable_faults", {}),
    ("test_r44_ar59_absent_mismatch_outranks_cofault", {}),
)

IDS_TAILS = [name for name, _ in CASES_TAILS]
IDS_WHOLESPANS = [name for name, _ in CASES_WHOLESPANS]

SOLO = "c" * 32
CHILD = "e" * 32

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")


def _snapshot(root: Path, tmp_path: Path, pid: int, birth: int | None) -> dict[str, Any]:
    """Normalized ``{relpath: content}`` snapshot (paths ``$T``, pid/birth ``0``).

    Volatile integers normalize to ``0`` (not a placeholder token) so JSON
    payloads stay parseable; pid/birth forwarding itself is pinned through
    the recorded planter arguments, not the snapshot.
    """
    out: dict[str, Any] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            out[rel] = ("link", str(path.readlink()))
        elif path.is_dir():
            out[rel] = ("dir", None)
        else:
            out[rel] = ("file", path.read_text(encoding="utf-8"))
    normed: dict[str, Any] = {}
    for rel, (kind, value) in out.items():
        if isinstance(value, str):
            value = value.replace(str(tmp_path), "$T")
            value = re.sub(rf"\b{pid}\b", "0", value)
            if birth is not None:
                value = re.sub(rf"\b{birth}\b", "0", value)
        normed[rel] = (kind, value)
    return normed


def drive(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _Case) -> dict[str, Any]:
    """Run one R44 test with recording wrappers; return calls + snapshots."""
    name, kwargs = case
    recorded: dict[str, Any] = {
        "dead": [],
        "counts": [],
        "producers": [],
        "orphans": [],
        "pre_snapshots": [],
        "post_snapshots": [],
    }
    real_dead = getattr(mod, "_dead_pid_with_birth")
    real_counts = getattr(mod, "_counts_block")
    real_producer = getattr(mod, "_plant_producer")
    real_orphan = getattr(mod, "_plant_probe_orphan")

    def _recording_dead() -> tuple[int, int | None]:
        result: tuple[int, int | None] = real_dead()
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
        root = tmp_path / "counters"
        pid, birth = recorded["dead"][-1]
        recorded["pre_snapshots"].append(_snapshot(root, tmp_path, pid, birth))
        result = real_orphan(*args, **kwargs)
        recorded["post_snapshots"].append(_snapshot(root, tmp_path, pid, birth))
        return result

    monkeypatch.setattr(mod, "_dead_pid_with_birth", _recording_dead)
    monkeypatch.setattr(mod, "_counts_block", _recording_counts)
    monkeypatch.setattr(mod, "_plant_producer", _recording_producer)
    monkeypatch.setattr(mod, "_plant_probe_orphan", _recording_orphan)

    getattr(mod, name)(tmp_path, **kwargs)
    return recorded


def parse(payload: str) -> Any:
    """Parse a snapshotted JSON file with volatile placeholders intact."""
    return json.loads(payload)
