"""R44 whole setup spans characterization pins (W 23x8 -> 22x8).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared R44 whole setup spans helper).
Consumer: the R44 whole setup spans shared helper (the 8 whole 22-line setup spans in
``tests/test_call_counters_durability.py``, extracted FIRST per the whole-spans-first
order, before the orphan-plant tails) and the suite.

Characterization record (frozen): occurrences at 53723, 53804, 54211, 54293, 54891,
55006, 55126, 55404 (MOVED+EDIT: uniform ``from unittest import mock`` head
deletion by M2a); BASE fp ``11847bb1d3f2b57c``. Each pin drives the real
test (whose own sweep asserts also run) and pins the producer/counts call
arguments plus the complete post-span filesystem state (exact file set,
registry/sidecar JSON, symlink, trap file bytes).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests import test_call_counters_durability as mod
from tests._absent_leg_pin_drive import (
    CASES_WHOLESPANS,
    IDS_WHOLESPANS,
    SOLO,
    _Case,
    drive,
    parse,
    posix_only,
)
from tests._durability_fakes import _RUN


@pytest.mark.parametrize("case", CASES_WHOLESPANS, ids=IDS_WHOLESPANS)
@posix_only
def test_whole_span_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _Case) -> None:
    """Each pinned span plants the producer, fence, trap, and rewritten registry."""
    recorded = drive(monkeypatch, tmp_path, case)
    assert len(recorded["dead"]) == 1
    pid, birth = recorded["dead"][0]
    assert isinstance(pid, int)

    assert recorded["counts"] == [((2,), {"fn": "C_Digest"})]
    counts_oracle = getattr(mod, "_counts_block")(2, fn="C_Digest")

    assert len(recorded["producers"]) == 1
    (pargs, pkwargs) = recorded["producers"][0]
    assert len(pargs) == 1 and pargs[0].name == "counters"
    assert pkwargs == {"uuid": SOLO, "pid": pid, "birth": birth, "in_progress": counts_oracle}

    pre = recorded["pre_snapshots"][0]
    assert set(pre) == {
        "registrations",
        f"registrations/{SOLO}.json",
        f"{SOLO}-nonce1.partial.json",
        "wrap",
        "Adir",
        "wrap/mid",
        f"Adir/{SOLO}-x.partial.json.tmp-3",
    }
    assert pre["registrations"] == ("dir", None)
    assert pre["wrap"] == ("dir", None)
    assert pre["Adir"] == ("dir", None)
    assert pre["wrap/mid"] == ("link", "$T/counters/Adir")
    assert pre[f"Adir/{SOLO}-x.partial.json.tmp-3"] == ("file", "{}\n")

    registry = parse(pre[f"registrations/{SOLO}.json"][1])
    assert registry == {
        "worker_uuid": SOLO,
        "run_id": _RUN,
        "unit": "a.py",
        "attempt": 0,
        "pid": 0,
        "role": "unit",
        "timestamp": 1234.5,
        "sidecar": f"$T/counters/wrap/mid/{SOLO}-x.partial.json",
        "birth_token": 0,
        "isolation": "file",
    }
    sidecar = parse(pre[f"{SOLO}-nonce1.partial.json"][1])
    assert sidecar == {
        "worker_uuid": SOLO,
        "run_id": _RUN,
        "unit": "a.py",
        "attempt": 0,
        "pid": 0,
        "in_progress": counts_oracle,
        "receipts": [],
        "journal_seq": 0,
        # The sidecar planter omits birth_token exactly when the draw
        # yields birth None (macOS: no birth source); the registry
        # planter defaults it to 0 instead. Derive from the draw.
        **({"birth_token": 0} if birth is not None else {}),
    }
    assert len(recorded["orphans"]) == 1
    orphan_pre_arg: dict[str, Any] = recorded["orphans"][0][1]
    assert orphan_pre_arg["parent_uuid"] == SOLO, "the span's uuid feeds the orphan plant"
