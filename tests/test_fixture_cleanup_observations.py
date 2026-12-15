"""IN6a structured fixture-cleanup observations."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.core.process_observation import (
    drain_process_observations,
    set_active_item,
)
from pkcs11_check.fixtures import _ModuleSessionHolder, _teardown_session
from pkcs11_check.raw.bootstrap import logout_quietly


class _FakeRaw:
    def __init__(self, *, logout_rv: object = 0, close_rv: object = 0) -> None:
        self._logout_rv = logout_rv
        self._close_rv = close_rv
        self.calls: list[str] = []

    def C_Logout(self, _sh: int) -> Any:  # noqa: N802
        self.calls.append("logout")
        return self._logout_rv

    def C_CloseSession(self, _sh: int) -> Any:  # noqa: N802
        self.calls.append("close")
        return self._close_rv


@pytest.fixture(autouse=True)
def _clean() -> Any:
    drain_process_observations()
    set_active_item(None)
    yield
    drain_process_observations()
    set_active_item(None)


def test_teardown_session_records_exact_rvs() -> None:
    raw = _FakeRaw(logout_rv=0, close_rv=0xB3)
    _teardown_session(raw, 7, True, fixture_name="p11_session")  # type: ignore[arg-type]
    records = drain_process_observations()
    assert [r["operation"] for r in records] == ["logout", "close_session"]
    assert records[0]["rv"] == 0 and records[0]["outcome"] == "ok"
    assert records[1]["rv"] == 0xB3 and records[1]["outcome"] == "error"
    assert all(r["kind"] == "fixture_cleanup" for r in records)
    assert all(r["fixture"] == "p11_session" for r in records)
    assert raw.calls == ["logout", "close"]


def test_teardown_session_skips_logout_when_not_logged_in() -> None:
    raw = _FakeRaw()
    _teardown_session(raw, 7, False, fixture_name="p11_raw_session")  # type: ignore[arg-type]
    records = drain_process_observations()
    assert [r["operation"] for r in records] == ["close_session"]


def test_teardown_session_close_none_rv_is_error() -> None:
    raw = _FakeRaw(close_rv=None)
    _teardown_session(raw, 7, False, fixture_name="p11_session")  # type: ignore[arg-type]
    records = drain_process_observations()
    assert records[0]["outcome"] == "error"
    assert "rv" not in records[0]


def test_teardown_session_generic_exception_records_and_raises() -> None:
    class _Boom(_FakeRaw):
        def C_CloseSession(self, _sh: int) -> Any:  # noqa: N802
            raise RuntimeError("counters exploded")

    with pytest.raises(RuntimeError):
        _teardown_session(_Boom(), 7, False, fixture_name="p11_session")  # type: ignore[arg-type]
    records = drain_process_observations()
    assert records[0]["outcome"] == "error"
    assert "RuntimeError" in records[0].get("error", "")


def test_holder_close_records_observations() -> None:
    holder = _ModuleSessionHolder.__new__(_ModuleSessionHolder)
    holder._module = type("M", (), {"raw": _FakeRaw(logout_rv=0, close_rv=0)})()  # type: ignore[attr-defined]
    holder._sh = 9  # type: ignore[attr-defined]
    holder._logged_in = True  # type: ignore[attr-defined]
    holder.close()
    records = drain_process_observations()
    assert [r["fixture"] for r in records] == [
        "module_session_holder",
        "module_session_holder",
    ]
    assert holder._sh is None  # type: ignore[attr-defined]


def test_logout_quietly_return_contract() -> None:
    assert logout_quietly(_FakeRaw(logout_rv=5), 1) == 5  # type: ignore[arg-type]
    assert logout_quietly(_FakeRaw(logout_rv=None), 1) is None  # type: ignore[arg-type]


def test_cleanup_observation_carries_in7_stamps_at_drain() -> None:
    from pkcs11_check._plugin_report_attach import _attach_process_observations_to_report

    class _Item:
        stash: dict[Any, Any] = {}

    class _Report:
        when = "teardown"
        nodeid = "test_x.py::test_t"
        user_properties: list[Any] = []

    set_active_item("test_x.py::test_t")
    _teardown_session(_FakeRaw(), 3, True, fixture_name="p11_session")  # type: ignore[arg-type]
    report = _Report()
    _attach_process_observations_to_report(_Item(), report)  # type: ignore[arg-type]
    attached = dict(report.user_properties)["pkcs11_process_observations"]
    assert [r["phase"] for r in attached] == ["teardown", "teardown"]
    assert [r["item_seq"] for r in attached] == [1, 2]
    assert all(r["parent_nodeid"] == "test_x.py::test_t" for r in attached)


def test_cleanup_rows_excluded_from_numbering_and_association() -> None:
    from pkcs11_check.compliance_report import _logical_outcomes_from_units
    from pkcs11_check.core._report_records import (
        _canonical_executions,
        counted_execution_for_parent,
    )

    rows = _canonical_executions(
        [
            {"parent_nodeid": "t.py::test_x", "role": "probe", "target": "p"},
            {
                "kind": "fixture_cleanup",
                "operation": "logout",
                "parent_nodeid": "t.py::test_x",
                "phase": "teardown",
                "outcome": "ok",
                "rv": 0,
            },
            {
                "kind": "fixture_cleanup",
                "operation": "close_session",
                "parent_nodeid": "t.py::test_x",
                "phase": "teardown",
                "outcome": "ok",
                "rv": 0,
            },
        ]
    )
    assert [r["attempt"] for r in rows] == [0, 0, 0]
    cleanup_rows = [r for r in rows if r.get("kind") == "fixture_cleanup"]
    assert counted_execution_for_parent(cleanup_rows, 1) is None

    unit = {
        "counts": {"passed": 1, "failed": 0, "skipped": 0, "xfailed": 0},
        "tests": [{"nodeid": "t.py::test_x", "outcome": "passed"}],
        "executions": rows,
    }
    outcomes = _logical_outcomes_from_units([unit], summary_incomplete=False)
    assert outcomes == {"t.py::test_x": "passed"}


def test_teardown_av_records_crashed_and_raises() -> None:
    class _AvRaw(_FakeRaw):
        def C_Logout(self, _sh: int) -> Any:  # noqa: N802
            raise OSError("exception: access violation (0xC0000005)")

    with pytest.raises(OSError):
        _teardown_session(_AvRaw(), 7, True, fixture_name="p11_session")  # type: ignore[arg-type]
    records = drain_process_observations()
    assert records[0]["outcome"] == "crashed"
    assert records[0]["operation"] == "logout"


def test_holder_state_retained_on_raise() -> None:
    class _Boom(_FakeRaw):
        def C_CloseSession(self, _sh: int) -> Any:  # noqa: N802
            raise RuntimeError("boom")

    holder = _ModuleSessionHolder.__new__(_ModuleSessionHolder)
    holder._module = type("M", (), {"raw": _Boom()})()  # type: ignore[attr-defined]
    holder._sh = 9  # type: ignore[attr-defined]
    holder._logged_in = False  # type: ignore[attr-defined]
    with pytest.raises(RuntimeError):
        holder.close()
    # HEAD parity: reset happens after the calls, so a raise keeps state.
    assert holder._sh == 9  # type: ignore[attr-defined]


def test_call_phase_cleanup_row_never_associates() -> None:
    from pkcs11_check.core._report_records import (
        associable_executions_for_parent,
        counted_execution_for_parent,
    )

    crash_row = {
        "parent_nodeid": "t.py::test_x",
        "occurrence_id": "t.py::test_x#0",
        "phase": "call",
        "termination": {"kind": "signal", "raw_code": -11},
    }
    cleanup_call_row = {
        "kind": "fixture_cleanup",
        "operation": "close_session",
        "parent_nodeid": "t.py::test_x",
        "occurrence_id": "t.py::test_x#1",
        "phase": "call",
        "outcome": "error",
        "termination": {"kind": "exit", "raw_code": 0},
    }
    rows = [cleanup_call_row, crash_row]
    assert associable_executions_for_parent(rows) == [crash_row]
    assert counted_execution_for_parent(rows, 1) is crash_row
