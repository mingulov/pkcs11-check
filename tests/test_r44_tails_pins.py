"""R44 orphan-plant tails characterization pins (W 29x7 tails).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared R44 orphan-plant tails helper).
Consumer: the R44 orphan-plant tails shared helper (the uniform 10-line ``_plant_probe_orphan``
tails in ``tests/test_call_counters_durability.py``, extracted AFTER the
whole spans per the whole-spans-first order) and the suite.

Characterization record (frozen): 7 tails = last 10 sig lines of the R44 orphan-plant spans at
51893, 53727, 53808, 54215, 54297, 54895, 55130; tail fp uniform. Each pin
drives the real test (whose own sweep asserts also run) and pins the tail's
orphan-plant arguments plus the orphan file it creates.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests._absent_leg_pin_drive import (
    CASES_R7,
    CHILD,
    IDS_R7,
    SOLO,
    _Case,
    drive,
    parse,
    posix_only,
)


@pytest.mark.parametrize("case", CASES_R7, ids=IDS_R7)
@posix_only
def test_m4_r07_tail_plants_orphan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _Case
) -> None:
    """Each pinned tail plants the same probe orphan for the same parent."""
    recorded = drive(monkeypatch, tmp_path, case)
    assert len(recorded["orphans"]) == 1
    (args, kwargs), _name = recorded["orphans"][0], case[0]
    assert len(args) == 1  # root positional
    assert kwargs["parent_uuid"] == SOLO
    assert kwargs["child_uuid"] == CHILD
    assert kwargs["seq"] == 0
    assert kwargs["counters"] == [["m", "C_Digest", 0, 9]]
    assert kwargs["identity"] is None
    (pid, birth) = recorded["dead"][-1]
    assert kwargs["pid"] == pid
    assert kwargs["birth"] == birth

    orphan_name = f"probe-{SOLO[:8]}-0-feedface.json"
    pre, post = recorded["pre_snapshots"][0], recorded["post_snapshots"][0]
    assert orphan_name not in pre, "the tail (not the head) creates the orphan file"
    assert orphan_name in post
    kind, content = post[orphan_name]
    assert kind == "file"
    payload = parse(content)
    assert payload["worker_uuid"] == CHILD
    assert payload["probe_seq"] == 0
    assert payload["counters"] == [["m", "C_Digest", 0, 9]]
    assert payload["pid"] == 0, "volatile pid normalizes to 0 (forwarding pinned via args)"
    assert payload.get("birth_token", 0) == 0
    assert "parent_uuid" not in payload, "identity=None keeps the legacy filename-only shape"
