"""IN7 phase ownership: observations drain on their owning phase report."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check._plugin_report_attach import _attach_process_observations_to_report
from pkcs11_check.core.process_observation import (
    drain_process_observations,
    record_process_observation,
    set_active_item,
)


class _FakeItem:
    def __init__(self) -> None:
        self.stash: dict[Any, Any] = {}


class _FakeReport:
    def __init__(self, when: str, nodeid: str) -> None:
        self.when = when
        self.nodeid = nodeid
        self.user_properties: list[tuple[str, Any]] = []


def _attached(report: _FakeReport) -> list[dict[str, Any]]:
    for key, value in report.user_properties:
        if key == "pkcs11_process_observations":
            return value
    return []


def test_setup_teardown_observations_attach_to_own_phase() -> None:
    set_active_item("test_a.py::test_x")
    item = _FakeItem()
    setup_report = _FakeReport("setup", "test_a.py::test_x")
    record_process_observation({"target": "probe1", "parent_nodeid": None})
    _attach_process_observations_to_report(item, setup_report)  # type: ignore[arg-type]
    attached = _attached(setup_report)
    assert len(attached) == 1
    assert attached[0]["phase"] == "setup"
    assert attached[0]["parent_nodeid"] == "test_a.py::test_x"
    assert attached[0]["item_seq"] == 1
    assert "obs_seq" in attached[0]
    assert "orphaned_from" not in attached[0]

    call_report = _FakeReport("call", "test_a.py::test_x")
    record_process_observation({"target": "probe2", "parent_nodeid": None})
    _attach_process_observations_to_report(item, call_report)  # type: ignore[arg-type]
    attached_call = _attached(call_report)
    assert attached_call[0]["phase"] == "call"
    assert attached_call[0]["item_seq"] == 2
    assert attached_call[0]["obs_seq"] > attached[0]["obs_seq"]

    teardown_report = _FakeReport("teardown", "test_a.py::test_x")
    record_process_observation({"target": "probe3", "parent_nodeid": None})
    _attach_process_observations_to_report(item, teardown_report)  # type: ignore[arg-type]
    attached_td = _attached(teardown_report)
    assert attached_td[0]["phase"] == "teardown"
    assert attached_td[0]["item_seq"] == 3
    assert drain_process_observations() == []


def test_orphan_observation_keeps_original_owner() -> None:
    set_active_item("session-fixture")
    item = _FakeItem()
    report = _FakeReport("setup", "test_b.py::test_y")
    record_process_observation({"target": "session_probe", "parent_nodeid": "session-fixture"})
    _attach_process_observations_to_report(item, report)  # type: ignore[arg-type]
    attached = _attached(report)
    assert attached[0]["orphaned_from"] == "session-fixture"
    assert attached[0]["orphaned"] is True
    # Orphans keep their recorded owner; never reattributed to the drainer.
    assert attached[0]["parent_nodeid"] == "session-fixture"
    assert "item_seq" not in attached[0]


def test_non_phase_report_does_not_drain() -> None:
    item = _FakeItem()
    weird = _FakeReport("collect", "test_c.py::test_z")
    record_process_observation({"target": "probe", "parent_nodeid": None})
    _attach_process_observations_to_report(item, weird)  # type: ignore[arg-type]
    assert _attached(weird) == []
    # still queued for the real phase drain
    assert len(drain_process_observations()) == 1


def test_record_time_seq_monotonic_and_caller_dict_untouched() -> None:
    original = {"target": "p", "parent_nodeid": None}
    record_process_observation(original)
    record_process_observation({"target": "p2", "parent_nodeid": None})
    assert "obs_seq" not in original
    drained = drain_process_observations()
    assert drained[1]["obs_seq"] > drained[0]["obs_seq"]


def test_no_leak_across_items() -> None:
    set_active_item("test_a.py::test_x")
    item_a = _FakeItem()
    item_b = _FakeItem()
    record_process_observation({"target": "pa", "parent_nodeid": None})
    _attach_process_observations_to_report(
        item_a,
        _FakeReport("teardown", "test_a.py::test_x"),  # type: ignore[arg-type]
    )
    report_b = _FakeReport("setup", "test_b.py::test_y")
    _attach_process_observations_to_report(item_b, report_b)  # type: ignore[arg-type]
    assert _attached(report_b) == []


@pytest.fixture(autouse=True)
def _clean_observations() -> Any:
    drain_process_observations()
    set_active_item(None)
    yield
    drain_process_observations()
    set_active_item(None)


def test_outside_item_recording_is_orphan() -> None:
    from pkcs11_check.core.process_observation import set_active_item

    set_active_item(None)
    try:
        record_process_observation({"target": "session_probe", "parent_nodeid": None})
        item = _FakeItem()
        report = _FakeReport("setup", "test_d.py::test_w")
        _attach_process_observations_to_report(item, report)  # type: ignore[arg-type]
        attached = _attached(report)
        assert attached[0].get("orphaned") is True
        assert attached[0].get("orphaned_from") is None
        assert "active_item" not in attached[0]

        set_active_item("test_d.py::test_w")
        record_process_observation({"target": "owned", "parent_nodeid": None})
        report2 = _FakeReport("call", "test_d.py::test_w")
        _attach_process_observations_to_report(item, report2)  # type: ignore[arg-type]
        attached2 = _attached(report2)
        assert attached2[-1].get("orphaned") is None
        assert attached2[-1].get("active_item") == "test_d.py::test_w"
    finally:
        set_active_item(None)


def test_teardown_rows_do_not_associate_for_child_crash() -> None:
    from pkcs11_check.core._report_records import (
        associable_executions_for_parent,
        counted_execution_for_parent,
    )

    call_ok = {
        "parent_nodeid": "t.py::test_x",
        "occurrence_id": "t.py::test_x#0",
        "phase": "call",
        "termination": {"kind": "exit", "raw_code": 0},
    }
    teardown_crash = {
        "parent_nodeid": "t.py::test_x",
        "occurrence_id": "t.py::test_x#1",
        "phase": "teardown",
        "termination": {"kind": "signal", "raw_code": -11},
    }
    rows = [call_ok, teardown_crash]
    assert associable_executions_for_parent(rows) == [call_ok]
    winner = counted_execution_for_parent(rows, 1)
    assert winner is call_ok


def test_orphan_rows_never_associate() -> None:
    from pkcs11_check.core._report_records import counted_execution_for_parent

    orphan = {
        "parent_nodeid": "other.py::test_y",
        "occurrence_id": "other.py::test_y#0",
        "phase": "call",
        "orphaned": True,
        "termination": {"kind": "signal", "raw_code": -11},
    }
    assert counted_execution_for_parent([orphan], 1) is None


def test_attempt_id_stamped_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PKCS11_CHECK_ATTEMPT_ID", "att-7")
    record_process_observation({"target": "p", "parent_nodeid": None})
    drained = drain_process_observations()
    assert drained[0]["attempt_id"] == "att-7"


def test_preset_owner_orphan_keeps_preset_parent() -> None:
    set_active_item("test_e.py::test_v")
    record_process_observation({"target": "p", "parent_nodeid": "other.py::test_u"})
    item = _FakeItem()
    report = _FakeReport("setup", "test_e.py::test_v")
    _attach_process_observations_to_report(item, report)  # type: ignore[arg-type]
    attached = _attached(report)
    assert attached[0]["orphaned"] is True
    assert attached[0]["orphaned_from"] == "other.py::test_u"
    assert attached[0]["parent_nodeid"] == "other.py::test_u"


def test_sessionfinish_drains_leftovers_to_reportlog() -> None:
    from pkcs11_check import plugin

    set_active_item("test_f.py::test_t")
    record_process_observation({"target": "leftover", "parent_nodeid": None})
    written: list[dict[str, Any]] = []

    class _FakeReportLog:
        def _write_json_data(self, record: dict[str, Any]) -> None:
            written.append(record)

    class _FakeConfig:
        _report_log_plugin = _FakeReportLog()

        def getoption(self, name: str, default: Any = None) -> Any:
            return None

    class _FakeSession:
        config = _FakeConfig()

    plugin.pytest_sessionfinish(_FakeSession(), 0)  # type: ignore[arg-type]
    assert len(written) == 1
    assert written[0]["$report_type"] == "OrphanedObservations"
    assert written[0]["observations"][0]["orphaned"] is True
    assert drain_process_observations() == []


def test_logstart_logfinish_manage_active_item() -> None:
    from pkcs11_check import plugin
    from pkcs11_check.core.process_observation import _ACTIVE_ITEM

    plugin.pytest_runtest_logstart("skipped.py::test_s", None)  # type: ignore[arg-type]
    assert _ACTIVE_ITEM.get() == "skipped.py::test_s"
    record_process_observation({"target": "p", "parent_nodeid": None})
    drained = drain_process_observations()
    assert drained[0].get("active_item") == "skipped.py::test_s"
    plugin.pytest_runtest_logfinish("skipped.py::test_s", None)  # type: ignore[arg-type]
    assert _ACTIVE_ITEM.get() is None
