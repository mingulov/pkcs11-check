"""S086 (lane-RED re-derived on base): carrier lookup built once, lazily."""

from __future__ import annotations

from typing import Any

import pkcs11_check.core._report_records as records_mod
from pkcs11_check.core._report_records import (
    _CarrierIndex,
    unit_has_unexplained_execution,
)


def test_outer_only_executions_need_no_carrier_normalization(
    monkeypatch: Any,
) -> None:
    calls = {"n": 0}
    original = records_mod.normalize_nodeid

    def counting(value: str) -> str:
        calls["n"] += 1
        return original(value)

    monkeypatch.setattr(records_mod, "normalize_nodeid", counting)
    index = _CarrierIndex({f"t.py::test_{i}" for i in range(64)})
    executions = [{"parent_nodeid": None, "target": "t.py", "role": "call"}]
    for _ in range(8):
        assert (
            unit_has_unexplained_execution(executions, index, owner_has_result=lambda owner: True)
            is False
        )
    # Owner resolution normalizes the execution's own target (allowed);
    # building the carrier set would add 64 per call.
    assert calls["n"] <= 8


def test_headed_membership_builds_carrier_once(
    monkeypatch: Any,
) -> None:
    calls = {"n": 0}
    original = records_mod.normalize_nodeid

    def counting(value: str) -> str:
        calls["n"] += 1
        return original(value)

    monkeypatch.setattr(records_mod, "normalize_nodeid", counting)
    raw = {f"t.py::test_{i}" for i in range(64)}
    index = _CarrierIndex(raw)
    executions = [{"parent_nodeid": "t.py::test_3", "role": "call"}]
    for _ in range(8):
        assert (
            unit_has_unexplained_execution(executions, index, owner_has_result=lambda owner: False)
            is False
        )
    # One build (64) + per-query parent/owner normalization, not 64 x 8.
    assert calls["n"] < 64 * 8


def test_finished_frozenset_transfers_without_a_copy() -> None:
    """Tier-2 R1 F10: sole ownership -- no second raw materialization."""
    raw = frozenset({f"t.py::test_{i}" for i in range(8)})
    assert _CarrierIndex(raw).raw is raw


def test_finished_set_is_frozen_defensively() -> None:
    """The single freeze-copy justifies itself: later source edits stay out."""
    raw = {f"t.py::test_{i}" for i in range(8)}
    index = _CarrierIndex(raw)
    raw.clear()
    raw.add("t.py::intruder")
    assert index.raw == frozenset({f"t.py::test_{i}" for i in range(8)})


def test_general_iterable_still_coerces() -> None:
    """One-shot iterables keep the coercing materialization path."""
    index = _CarrierIndex(f"t.py::test_{i}" for i in range(4))
    assert index.raw == frozenset({f"t.py::test_{i}" for i in range(4)})
