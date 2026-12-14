"""S084 (lane-RED re-derived on base): winners are projected, not retained."""

from __future__ import annotations

import weakref
from typing import Any

from pkcs11_check.core._report_records import _build_detail_from_report_records


class _Sentinel:
    pass


def test_winning_records_not_retained_for_hook() -> None:
    refs: list[weakref.ReferenceType[_Sentinel]] = []
    live_max = 0
    seen: list[dict[str, Any]] = []

    def gen() -> Any:
        nonlocal live_max
        for i in range(512):
            live = sum(1 for r in refs if r() is not None)
            live_max = max(live_max, live)
            sentinel = _Sentinel()
            refs.append(weakref.ref(sentinel))
            yield {
                "$report_type": "TestReport",
                "when": "call",
                "nodeid": f"t.py::test_{i}",
                "outcome": "passed",
                "custom": sentinel,
            }

    detail = _build_detail_from_report_records(
        gen(), result_record_hook=lambda rec: seen.append(dict(rec))
    )
    assert detail is not None
    assert detail["counts"]["passed"] == 512
    assert len(seen) == 512
    assert live_max <= 3
    assert all("custom" not in rec for rec in seen)


def test_hook_receives_winner_projection_content() -> None:
    # The hook gets (nodeid, effective outcome, lifecycle) per winner --
    # not raw records. Covers a plain winner, a session-teardown winner,
    # and an effective!=raw override (setup failure reads as error).
    seen: list[dict[str, Any]] = []
    records = [
        {"when": "call", "nodeid": "t.py::test_ok", "outcome": "passed"},
        {
            "when": "call",
            "nodeid": "t.py::test_teardown",
            "outcome": "passed",
            "lifecycle": "session-teardown",
        },
        {"when": "setup", "nodeid": "t.py::test_err", "outcome": "failed"},
    ]
    detail = _build_detail_from_report_records(
        records, result_record_hook=lambda rec: seen.append(dict(rec))
    )
    assert detail is not None
    assert seen == [
        {"nodeid": "t.py::test_ok", "outcome": "passed"},
        {
            "nodeid": "t.py::test_teardown",
            "outcome": "passed",
            "lifecycle": "session-teardown",
        },
        {"nodeid": "t.py::test_err", "outcome": "error"},
    ]
