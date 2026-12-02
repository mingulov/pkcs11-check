"""redirect/trap setup + sweep characterization pins (W 75x2).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared redirect/trap setup + sweep helper).
Consumer: the redirect/trap setup + sweep shared helper (the hit/trap plant + registry rewrite
+ orphan + swap/restore fakes + sweep + premise asserts shared by the two
redirect tests in ``tests/test_call_counters_durability.py``) and the suite.

Characterization record (frozen): occurrences at 52483-52576 (ar53 tmp shape) and
52797-52890 (ar55 quarantined shape); BASE fp ``e52bd82c5b14e966``; both
MOVED+EDIT (uniform M2a mock->helper line). Per-occurrence variance: the
hit/trap suffixes (tmp-3/tmp-7 vs quarantined-1/quarantined-7). The pins
drive the real tests (whose own premise asserts also run) and pin the
planted hit/trap/orphan state plus the planter arguments; the snapshot
hooks the orphan plant (nothing writes the fs between it and the sweep).
The sweep call + return are CITED (the tests' own asserts), with
sabotage-demonstrated sensitivity in the Phase-B report. This file
deliberately holds no durability-module reference: a direct patch site
would drift the M2 conservation proof (R6), and a nested warning recorder
steals the test's own warning stream.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from tests import test_call_counters_durability as mod

NAMES = [
    "test_r44_ar53_prefix_hit_redirect_never_names_substitute",
    "test_r44_ar55_prefix_hit_quarantined_redirect_never_names_substitute",
]

HIT = {
    NAMES[0]: "tmp-3",
    NAMES[1]: "quarantined-1",
}

TRAP = {
    NAMES[0]: "tmp-7",
    NAMES[1]: "quarantined-7",
}

SOLO = "c" * 32
CHILD = "e" * 32


def _snapshot(root: Path, tmp_path: Path, pid: int, birth: int | None) -> dict[str, Any]:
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


def _drive(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str) -> dict[str, Any]:
    recorded: dict[str, Any] = {
        "dead": [],
        "counts": [],
        "producers": [],
        "orphans": [],
        "snapshots": [],
    }
    real_dead = getattr(mod, "_dead_pid_with_birth")
    real_counts = getattr(mod, "_counts_block")
    real_producer = getattr(mod, "_plant_producer")
    real_orphan = getattr(mod, "_plant_probe_orphan")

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
        result = real_orphan(*args, **kwargs)
        root = tmp_path / "counters"
        pid, birth = recorded["dead"][-1]
        recorded["snapshots"].append(_snapshot(root, tmp_path, pid, birth))
        return result

    monkeypatch.setattr(mod, "_dead_pid_with_birth", _recording_dead)
    monkeypatch.setattr(mod, "_counts_block", _recording_counts)
    monkeypatch.setattr(mod, "_plant_producer", _recording_producer)
    monkeypatch.setattr(mod, "_plant_probe_orphan", _recording_orphan)

    getattr(mod, name)(tmp_path)
    return recorded


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")
@pytest.mark.parametrize("name", NAMES)
def test_m4_r18_setup_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str) -> None:
    """Each occurrence plants its hit/trap/orphan and rewrites the registry sidecar."""
    recorded = _drive(monkeypatch, tmp_path, name)
    pid, birth = recorded["dead"][0]
    assert recorded["counts"] == [((2,), {"fn": "C_Digest"})]
    assert len(recorded["producers"]) == 1  # context: producer plant is above the span
    assert len(recorded["orphans"]) == 1
    orphan_kwargs = recorded["orphans"][0][1]
    assert orphan_kwargs["parent_uuid"] == SOLO
    assert orphan_kwargs["child_uuid"] == CHILD
    assert orphan_kwargs["seq"] == 0
    assert orphan_kwargs["counters"] == [["m", "C_Digest", 0, 9]]
    assert orphan_kwargs["identity"] is None
    assert orphan_kwargs["pid"] == pid
    assert orphan_kwargs["birth"] == birth

    hit = f"{SOLO}-x.partial.json.{HIT[name]}"
    trap = f"{SOLO}-x.partial.json.{TRAP[name]}"
    snap = recorded["snapshots"][0]
    assert set(snap) == {
        "registrations",
        f"registrations/{SOLO}.json",
        f"{SOLO}-nonce1.partial.json",
        "wrap",
        "Adir",
        "Bdir",
        "wrap/mid",
        f"Adir/{hit}",
        f"Bdir/{hit}",
        f"Bdir/{trap}",
        f"probe-{SOLO[:8]}-0-feedface.json",
    }
    assert snap[f"Adir/{hit}"] == ("file", "{}\n")
    assert snap[f"Bdir/{hit}"] == ("file", "{}\n")
    assert snap[f"Bdir/{trap}"] == ("file", "{}\n")
    assert snap["wrap/mid"] == ("link", "$T/counters/Adir")
    registry = json.loads(snap[f"registrations/{SOLO}.json"][1])
    assert registry["worker_uuid"] == SOLO
    assert registry["sidecar"] == f"$T/counters/wrap/mid/{SOLO}-x.partial.json"
    orphan = json.loads(snap[f"probe-{SOLO[:8]}-0-feedface.json"][1])
    assert orphan["worker_uuid"] == CHILD
    assert orphan["probe_seq"] == 0
    assert orphan["counters"] == [["m", "C_Digest", 0, 9]]
