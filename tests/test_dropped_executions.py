"""Dropped-execution restore (A#4): shared RED fixtures for both builders."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core._report_records import (
    _LOGICAL_TEST_OUTCOMES as _LOGICAL_TEST_OUTCOMES,
)
from pkcs11_check.core._report_writers import _build_isolated_json_payload
from pkcs11_check.core._run_units import FileRunResult, FileRunState


def _crash_row(parent: str | None) -> dict[str, Any]:
    """A nested crash observation (rc -11) for the given parent."""
    row: dict[str, Any] = {
        "target": "probe",
        "role": "probe",
        "attempt": 0,
        "termination": {"kind": "signal", "raw_code": -11},
    }
    if parent is not None:
        row["parent_nodeid"] = parent
    return row


def _ok_row(parent: str) -> dict[str, Any]:
    """A nested success observation (rc 0) for the given parent."""
    return {
        "target": "probe",
        "role": "probe",
        "attempt": 0,
        "termination": {"kind": "exit", "raw_code": 0},
        "parent_nodeid": parent,
    }


def _failed_test(nodeid: str) -> dict[str, Any]:
    return {"nodeid": nodeid, "outcome": "failed"}


def _passed_test(nodeid: str) -> dict[str, Any]:
    return {"nodeid": nodeid, "outcome": "passed"}


def _payload_for(
    results: list[FileRunResult],
    details: dict[str, dict[str, Any]],
    units: list[str] | None = None,
    state_outers: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    state = FileRunState(
        units=units if units is not None else [r.target for r in results],
        fingerprint="t",
        results=results,
        process_observations=[dict(row) for row in (state_outers or [])],
    )
    return _build_isolated_json_payload(state, per_unit_details=details)


def _unit(payload: dict[str, Any], target: str) -> dict[str, Any]:
    for unit in payload["units"]:
        if unit["target"] == target:
            return unit
    raise AssertionError(f"no unit for {target!r} in {[u['target'] for u in payload['units']]}")


def _counts() -> dict[str, int]:
    return {
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "xfailed": 0,
        "xpassed": 0,
        "error": 0,
        "crashed": 0,
        "timeout": 0,
    }


def test_fallback_lands_and_flags_without_carrier() -> None:
    """`::test_x` under details["x.py"] with an x.py result lands + flags."""
    detail = {
        "counts": {**_counts(), "passed": 1},
        "tests": [_passed_test("x.py::test_ok")],
        "executions": [_crash_row("::test_x")],
    }
    payload = _payload_for([FileRunResult("x.py", "passed", 0, 0.1)], {"x.py": detail})
    unit = _unit(payload, "x.py")
    assert any(ex.get("parent_nodeid") == "::test_x" for ex in unit.get("executions", []))
    assert unit["incomplete"] is True
    assert unit["counts"]["passed"] == 1
    assert unit["counts"]["crashed"] == 0


def test_fallback_lands_quietly_with_counted_carrier() -> None:
    """Same landing, but a same-ID `::test_x` carrier explains it: no flag."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    detail = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_test("::test_x")],
        _LOGICAL_TEST_OUTCOMES: {"::test_x": "failed"},
        "executions": [_keyed(_crash_row("::test_x"), "::test_x#0")],
    }
    payload = _payload_for([FileRunResult("x.py", "failed", 1, 0.1)], {"x.py": detail})
    unit = _unit(payload, "x.py")
    assert any(ex.get("parent_nodeid") == "::test_x" for ex in unit.get("executions", []))
    assert "incomplete" not in unit
    # Joint cell: fallback placement composes with metric contribution --
    # the keyed row still counts through the builder/metric interaction.
    assert compute_child_subprocess_counts(payload["units"]) == (1, 0)


def test_shared_unit_orphan_flags_while_staying_ineligible() -> None:
    """Retention, completeness, and eligibility asserted independently."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    detail = {
        "counts": {**_counts(), "passed": 1},
        "tests": [_passed_test("x.py::test_ok")],
        "executions": [_keyed(_crash_row("::test_x"), "unknown")],
    }
    payload = _payload_for([FileRunResult("x.py", "passed", 0, 0.1)], {"x.py": detail})
    unit = _unit(payload, "x.py")
    assert any(ex.get("parent_nodeid") == "::test_x" for ex in unit.get("executions", []))
    assert unit["incomplete"] is True
    assert compute_child_subprocess_counts(payload["units"]) == (0, 0)


def test_orphan_does_not_suppress_shared_parent_fallback() -> None:
    """An unresolved row leaves its failed parent's markers countable."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    marker = "subprocess.TimeoutExpired: timed out after 15 seconds"
    units = [
        {
            "tests": [_failed_entry("x.py::test_t", marker)],
            "executions": [_keyed(_ok_row("x.py::test_t"), "unknown")],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 1)


def test_matching_carrier_with_result_context_stays_quiet() -> None:
    """D8 with result: same-ID carrier quiets; eligibility+exit independent."""
    from pkcs11_check.core import file_runner as file_runner_mod
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    row = _keyed(_crash_row("::test_x"), "unknown")
    detail = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_test("::test_x")],
        _LOGICAL_TEST_OUTCOMES: {"::test_x": "failed"},
        "executions": [row],
    }
    state = FileRunState(
        units=["x.py"],
        fingerprint="",
        results=[FileRunResult("x.py", "failed", 1, 0.1)],
    )
    payload = _payload_for(state.results, {"x.py": detail})
    unit = _unit(payload, "x.py")
    assert any(ex.get("parent_nodeid") == "::test_x" for ex in unit.get("executions", []))
    assert "incomplete" not in unit
    assert compute_child_subprocess_counts(payload["units"]) == (0, 0)
    assert payload["summary"]["incomplete"] is False
    assert file_runner_mod._final_state_exit_code(state, 0, {"x.py": detail}, False) == 1


def test_matching_carrier_without_result_stays_quiet() -> None:
    """D8 without result: the carrier report still explains the row.

    Tier-2 B1 inversion: D1 drops the carrier *record* from the unit's
    tests[] (zero added outcomes), but the flag follows the D1a table,
    not record presence -- the run-wide `::test_x` report explains the
    row, so no flag. (The old test pinned the failing-only `set()` at
    the D1 site, contradicting the plan table.)
    """
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    row = _keyed(_crash_row("::test_x"), "unknown")
    detail = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_test("::test_x")],
        _LOGICAL_TEST_OUTCOMES: {"::test_x": "failed"},
        "executions": [row],
    }
    payload = _payload_for([], {"x.py": detail}, units=[])
    unit = _unit(payload, "x.py")
    assert any(ex.get("parent_nodeid") == "::test_x" for ex in unit.get("executions", []))
    assert unit.get("tests", []) == []
    assert "incomplete" not in unit
    assert compute_child_subprocess_counts(payload["units"]) == (0, 0)
    assert payload["summary"]["incomplete"] is False


def test_fallback_other_id_carrier_does_not_explain() -> None:
    """A different-ID failed entry is not the row's carrier: still flags."""
    detail = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_test("x.py::test_x")],
        "executions": [_crash_row("::test_x")],
    }
    payload = _payload_for([FileRunResult("x.py", "failed", 1, 0.1)], {"x.py": detail})
    unit = _unit(payload, "x.py")
    assert unit["incomplete"] is True


def test_owner_without_result_gets_zero_count_unit() -> None:
    """`::test_x` under details["x.py"] with NO result: D1 zero-count unit."""
    detail = {
        "counts": _counts(),
        "tests": [],
        "executions": [_crash_row("::test_x")],
    }
    payload = _payload_for([], {"x.py": detail}, units=[])
    unit = _unit(payload, "x.py")
    assert unit["incomplete"] is True
    assert unit.get("tests", []) == []
    assert "counts" not in unit
    assert any(ex.get("parent_nodeid") == "::test_x" for ex in unit.get("executions", []))


def test_ownerless_rows_merge_into_one_collection_unit() -> None:
    """Rows under a blank details key share one `<collection>` unit."""
    detail = {
        "counts": _counts(),
        "tests": [],
        "executions": [_crash_row("::test_a"), _crash_row("::test_b")],
    }
    payload = _payload_for([], {"": detail}, units=[])
    assert [u["target"] for u in payload["units"]].count("<collection>") == 1
    unit = _unit(payload, "<collection>")
    assert unit["incomplete"] is True
    assert len(unit.get("executions", [])) == 2


def test_blank_parent_rows_stay_discarded() -> None:
    """Blank/None parents never land anywhere (existing pin, kept)."""
    detail = {
        "counts": _counts(),
        "tests": [],
        "executions": [_crash_row(""), _crash_row(None)],
    }
    payload = _payload_for([FileRunResult("x.py", "passed", 0, 0.1)], {"x.py": detail})
    unit = _unit(payload, "x.py")
    assert unit.get("executions", []) == []
    assert "incomplete" not in unit


def test_success_row_without_carrier_flags() -> None:
    """No termination qualifier: an unaccounted success row still flags."""
    detail = {
        "counts": {**_counts(), "passed": 1},
        "tests": [_passed_test("x.py::test_ok")],
        "executions": [_ok_row("::test_x")],
    }
    payload = _payload_for([FileRunResult("x.py", "passed", 0, 0.1)], {"x.py": detail})
    unit = _unit(payload, "x.py")
    assert any(ex.get("parent_nodeid") == "::test_x" for ex in unit.get("executions", []))
    assert unit["incomplete"] is True


def test_success_row_with_carrier_stays_quiet() -> None:
    """Same success row, but a same-ID carrier explains it: no flag."""
    detail = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_test("::test_x")],
        _LOGICAL_TEST_OUTCOMES: {"::test_x": "failed"},
        "executions": [_ok_row("::test_x")],
    }
    payload = _payload_for([FileRunResult("x.py", "failed", 1, 0.1)], {"x.py": detail})
    unit = _unit(payload, "x.py")
    assert any(ex.get("parent_nodeid") == "::test_x" for ex in unit.get("executions", []))
    assert "incomplete" not in unit


def test_empty_head_details_key_is_unresolvable() -> None:
    """A `::test` details key cannot qualify: rows go to `<collection>`."""
    detail = {
        "counts": _counts(),
        "tests": [],
        "executions": [_crash_row("::test_x")],
    }
    payload = _payload_for([], {"::test_x": detail}, units=[])
    unit = _unit(payload, "<collection>")
    assert unit["incomplete"] is True


def test_fallback_owner_accepts_only_qualified_shape() -> None:
    """Details-key fallback: empty-head parent + file-headed key only."""
    from pkcs11_check.core._report_records import fallback_execution_owner

    assert fallback_execution_owner("x.py", "::test_x") == "x.py"
    assert fallback_execution_owner("x.py::test_y", "::test_x") == "x.py"
    assert fallback_execution_owner("", "::test_x") is None
    assert fallback_execution_owner("::test_x", "::test_x") is None
    assert fallback_execution_owner("x.py", "") is None
    assert fallback_execution_owner("x.py", None) is None
    assert fallback_execution_owner("x.py", "y.py::test_x") is None
    assert fallback_execution_owner("x.py", "::") is None


def test_termination_ok_names_only_clean_exit() -> None:
    """Only exit+0 is complete evidence; everything else is a candidate."""
    from pkcs11_check.core._report_records import execution_termination_ok

    assert execution_termination_ok({"termination": {"kind": "exit", "raw_code": 0}}) is True
    assert execution_termination_ok({"termination": {"kind": "signal", "raw_code": -11}}) is False
    assert execution_termination_ok({"termination": {"kind": "exit", "raw_code": 1}}) is False
    assert execution_termination_ok({"termination": {"kind": "timeout"}}) is False
    assert execution_termination_ok({}) is False
    assert execution_termination_ok({"termination": None}) is False


def _results(*files: str) -> Any:
    """An owner_has_result predicate with results for the given files."""
    return lambda owner: owner in set(files)


def test_unexplained_execution_carrier_table() -> None:
    """D1a: scoped rows flag unless a same-ID carrier record exists."""
    from pkcs11_check.core._report_records import unit_has_unexplained_execution

    crash = _crash_row("::test_x")
    assert unit_has_unexplained_execution([crash], set(), owner_has_result=_results()) is True
    assert (
        unit_has_unexplained_execution([crash], {"::test_x"}, owner_has_result=_results()) is False
    )
    # A different-ID carrier does not explain the row.
    assert (
        unit_has_unexplained_execution([crash], {"x.py::test_x"}, owner_has_result=_results())
        is True
    )


def test_unexplained_execution_success_without_carrier_flags() -> None:
    """D1a: no termination qualifier; unaccounted success still flags."""
    from pkcs11_check.core._report_records import unit_has_unexplained_execution

    assert (
        unit_has_unexplained_execution([_ok_row("::test_x")], set(), owner_has_result=_results())
        is True
    )
    assert (
        unit_has_unexplained_execution(
            [_ok_row("::test_x")], {"::test_x"}, owner_has_result=_results()
        )
        is False
    )


def test_unexplained_execution_owner_result_scopes_headed_rows() -> None:
    """D1a: headed rows skip evaluation when their owner has a result."""
    from pkcs11_check.core._report_records import unit_has_unexplained_execution

    crash = _crash_row("x.py::test_a")
    assert (
        unit_has_unexplained_execution([crash], set(), owner_has_result=_results("x.py")) is False
    )
    assert unit_has_unexplained_execution([crash], set(), owner_has_result=_results()) is True
    assert (
        unit_has_unexplained_execution([crash], {"x.py::test_a"}, owner_has_result=_results())
        is False
    )


def test_unexplained_execution_outer_rows() -> None:
    """D1a: unit outers flag without owner result; probe outers never do."""
    from pkcs11_check.core._report_records import unit_has_unexplained_execution

    unit_outer = {
        "target": "x.py",
        "role": "unit",
        "attempt": 0,
        "termination": {"kind": "signal", "raw_code": -11},
        "parent_nodeid": None,
    }
    assert (
        unit_has_unexplained_execution(
            [unit_outer], {"x.py::test_x"}, owner_has_result=_results("x.py")
        )
        is False
    )
    assert (
        unit_has_unexplained_execution([unit_outer], {"x.py::test_x"}, owner_has_result=_results())
        is True
    )
    probe = {"target": "probe", "role": "probe", "attempt": 0, "parent_nodeid": None}
    assert unit_has_unexplained_execution([probe], set(), owner_has_result=_results()) is False


def _write_jsonl(path: Path, records: list[dict[str, object]]) -> None:
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")


def _process_report(
    target: str, parent: str | None, returncode: int | None, **extra: object
) -> dict[str, object]:
    observation: dict[str, object] = {
        "target": target,
        "role": "probe",
        "attempt": 0,
        "termination": {"kind": "signal", "raw_code": returncode},
    }
    if parent is not None:
        observation["parent_nodeid"] = parent
    observation.update(extra)
    return {
        "$report_type": "ProcessReport",
        "target": target,
        "observation": observation,
    }


def _salvage_units(records: list[dict[str, object]], tmp_path: Path) -> list[dict[str, Any]]:
    from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified

    path = tmp_path / "report.jsonl"
    _write_jsonl(path, records)
    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")
    units = payload["units"]
    assert isinstance(units, list)
    return [unit for unit in units if isinstance(unit, dict)]


def _passed_call(nodeid: str) -> dict[str, object]:
    return {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": "call",
        "outcome": "passed",
    }


def test_none_empty_head_observation_lands_in_collection(tmp_path: Path) -> None:
    """None builder: an empty-head observation lands, flagged, zero-count."""
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _passed_call("a.py::test_ok"),
            _process_report("probe", "::test_x", -11),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
        tmp_path,
    )
    by_target = {unit["target"]: unit for unit in units}
    assert by_target["a.py"]["counts"]["passed"] == 1
    collection = by_target["<collection>"]
    assert collection["incomplete"] is True
    assert any(ex.get("parent_nodeid") == "::test_x" for ex in collection.get("executions", []))
    assert collection.get("tests", []) == []
    assert all(v == 0 for v in collection["counts"].values())


def test_none_empty_head_with_failed_carrier_still_flags(tmp_path: Path) -> None:
    """None builder cannot prove the association (no keys): lands + flags.

    Unlike the isolated builder's details-key fallback, salvage has no
    key to resolve `::test_x` against, so the row lands in `<collection>`
    and flags honestly (tier-1 will scrutinize this asymmetry).
    """
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": "a.py::test_x",
                "when": "call",
                "outcome": "failed",
            },
            _process_report("probe", "::test_x", -11),
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    by_target = {unit["target"]: unit for unit in units}
    assert "incomplete" not in by_target["a.py"]
    assert by_target["<collection>"]["incomplete"] is True
    assert by_target["<collection>"].get("tests", []) == []


def test_none_headed_row_without_surviving_unit_flags(tmp_path: Path) -> None:
    """None builder: headed execution-only row lands flagged, zero-count."""
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _process_report("probe", "b.py::test_b", -11),
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    by_target = {unit["target"]: unit for unit in units}
    unit = by_target["b.py"]
    assert unit["incomplete"] is True
    assert unit.get("tests", []) == []
    assert [row["occurrence_id"] for row in unit["executions"]] == ["unknown"]


def test_none_mismatched_foreign_row_flags_its_unit(tmp_path: Path) -> None:
    """None: a mismatched carrier in a result-less unit flags; carrier unit clean."""
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _attached_call(
                "a.py::test_a",
                "passed",
                [
                    _ok_row("a.py::test_a"),
                    _crash_row("b.py::test_b"),
                    {"target": "probe", "role": "probe", "attempt": 0},
                ],
            ),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
        tmp_path,
    )
    by_target = {unit["target"]: unit for unit in units}
    assert "incomplete" not in by_target["a.py"]
    assert by_target["b.py"]["incomplete"] is True
    assert [row["target"] for row in by_target["b.py"]["executions"]] == ["probe"]
    assert all("parent_nodeid" in row for unit in units for row in unit.get("executions", []))


def test_metric_association_ignores_carriers_on_replay(tmp_path: Path) -> None:
    """Replay: a foreign row never suppresses its carrier's own fallback."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    marker = "subprocess.TimeoutExpired: timed out after 15 seconds"
    call = _attached_call("a.py::test_a", "failed", [_ok_row("b.py::test_x")])
    call["longrepr"] = marker
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            call,
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    assert compute_child_subprocess_counts(units) == (0, 1)
    by_target = {unit["target"]: unit for unit in units}
    assert by_target["b.py"]["incomplete"] is True


def test_none_empty_head_without_surviving_unit_is_lone_collection(
    tmp_path: Path,
) -> None:
    """None builder: an empty-head-only stream lands as one flagged unit."""
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _process_report("probe", "::test_x", -11),
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    assert [unit["target"] for unit in units] == ["<collection>"]
    (unit,) = units
    assert unit["incomplete"] is True
    assert unit.get("tests", []) == []
    assert [row["parent_nodeid"] for row in unit["executions"]] == ["::test_x"]


def _outer_report(target: str, returncode: int) -> dict[str, object]:
    observation: dict[str, object] = {
        "target": target,
        "role": "unit",
        "attempt": 0,
        "termination": (
            {"kind": "exit", "raw_code": 0}
            if returncode == 0
            else {"kind": "signal", "raw_code": returncode}
        ),
        "parent_nodeid": None,
    }
    return {"$report_type": "ProcessReport", "target": target, "observation": observation}


def test_none_owned_outer_row_lands_quietly_when_healthy(tmp_path: Path) -> None:
    """None builder: an owned outer success row lands in its unit, no flag."""
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _passed_call("a.py::test_ok"),
            _outer_report("a.py", 0),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
        tmp_path,
    )
    by_target = {unit["target"]: unit for unit in units}
    assert [row["target"] for row in by_target["a.py"]["executions"]] == ["a.py"]
    assert "incomplete" not in by_target["a.py"]
    assert "occurrence_id" not in by_target["a.py"]["executions"][0]


def test_none_owned_outer_row_flags_without_result(tmp_path: Path) -> None:
    """None builder: an owned outer crash without a result flags its unit."""
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _outer_report("b.py", -11),
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    by_target = {unit["target"]: unit for unit in units}
    assert by_target["b.py"]["incomplete"] is True
    assert [row["target"] for row in by_target["b.py"]["executions"]] == ["b.py"]


def test_none_headed_row_with_failed_carrier_lands_quietly(tmp_path: Path) -> None:
    """None builder: headed row joining a failed carrier does not flag."""
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": "a.py::test_x",
                "when": "call",
                "outcome": "failed",
            },
            _process_report("probe", "a.py::test_x", -11),
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    by_target = {unit["target"]: unit for unit in units}
    assert "incomplete" not in by_target["a.py"]


def test_none_probe_without_parent_stays_discarded(tmp_path: Path) -> None:
    """None builder: parentless probe observations never land anywhere."""
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _passed_call("a.py::test_ok"),
            _process_report("probe", None, -11),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
        tmp_path,
    )
    assert [unit["target"] for unit in units] == ["a.py"]
    assert units[0].get("executions", []) == []
    assert "incomplete" not in units[0]


# --- slice 3b: D7 occurrence_id stamping ---


def assert_nested_rows_keyed(rows: list[dict[str, Any]]) -> None:
    """Meta-assertion, applied to EVERY producer output: nested rows carry a
    string occurrence_id; outer rows never do."""
    for row in rows:
        assert isinstance(row, dict)
        if row.get("parent_nodeid") is None:
            assert "occurrence_id" not in row
        else:
            assert isinstance(row.get("occurrence_id"), str)


def _attached_call(
    nodeid: str, outcome: str, observations: list[dict[str, Any]]
) -> dict[str, object]:
    return {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": "call",
        "outcome": outcome,
        "user_properties": [["pkcs11_process_observations", observations]],
    }


def test_reducer_stamps_report_attached_occurrences_in_order() -> None:
    """Reducer: per-parent #{n} in flatten order; parents count independently."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    detail = _build_detail_from_report_records(
        [
            _attached_call("a.py::test_x", "failed", [_crash_row("a.py::test_x")]),
            _attached_call(
                "a.py::test_x",
                "passed",
                [_crash_row("a.py::test_x"), _crash_row("a.py::test_x")],
            ),
            _attached_call("b.py::test_y", "failed", [_crash_row("b.py::test_y")]),
        ]
    )
    assert detail is not None
    rows = detail["executions"]
    assert [row["occurrence_id"] for row in rows] == [
        "a.py::test_x#0",
        "a.py::test_x#1",
        "a.py::test_x#2",
        "b.py::test_y#0",
    ]
    assert_nested_rows_keyed(rows)


def test_reducer_stamps_process_report_nested_unknown_and_skips_outer() -> None:
    """Reducer: report-less nested rows read "unknown"; outers stay unkeyed."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    detail = _build_detail_from_report_records(
        [
            _process_report("probe", "a.py::test_x", -11),
            _process_report("unit-probe", None, -11),
            _attached_call("a.py::test_ok", "passed", [_crash_row(None)]),
        ]
    )
    assert detail is not None
    rows = detail["executions"]
    assert [row.get("occurrence_id") for row in rows] == ["unknown", None, None]
    assert_nested_rows_keyed(rows)


def test_reducer_stamping_is_idempotent() -> None:
    """Reducer: first stamp wins; every same-parent row consumes a slot."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    keyed = _crash_row("a.py::test_x")
    keyed["occurrence_id"] = "a.py::test_x#7"
    detail = _build_detail_from_report_records(
        [_attached_call("a.py::test_x", "failed", [keyed, _crash_row("a.py::test_x")])]
    )
    assert detail is not None
    rows = detail["executions"]
    assert [row["occurrence_id"] for row in rows] == ["a.py::test_x#7", "a.py::test_x#1"]
    assert_nested_rows_keyed(rows)


def test_isolated_builder_stamps_absent_nested_unknown() -> None:
    """Isolated builder: rows that bypassed the ordered flatten read "unknown"."""
    detail = {
        "counts": {**_counts(), "passed": 1},
        "tests": [_passed_test("x.py::test_ok")],
        "executions": [_crash_row("x.py::test_a"), _ok_row("::test_b")],
    }
    payload = _payload_for([FileRunResult("x.py", "passed", 0, 0.1)], {"x.py": detail})
    rows = _unit(payload, "x.py")["executions"]
    assert [row["occurrence_id"] for row in rows] == ["unknown", "unknown"]
    assert_nested_rows_keyed(rows)


def test_isolated_builder_output_is_additive_only() -> None:
    """Isolated builder: emitted rows equal input rows plus the D7 key."""
    row = _crash_row("x.py::test_a")
    detail = {
        "counts": {**_counts(), "passed": 1},
        "tests": [_passed_test("x.py::test_ok")],
        "executions": [row],
    }
    payload = _payload_for([FileRunResult("x.py", "passed", 0, 0.1)], {"x.py": detail})
    (emitted,) = _unit(payload, "x.py")["executions"]
    assert emitted == {**row, "occurrence_id": "unknown"}


def test_isolated_builder_preserves_reducer_stamps() -> None:
    """Isolated builder: proven stamps ride through regrouping verbatim."""
    row = _crash_row("x.py::test_a")
    row["occurrence_id"] = "x.py::test_a#3"
    detail = {
        "counts": {**_counts(), "passed": 1},
        "tests": [_passed_test("x.py::test_ok")],
        "executions": [row],
    }
    payload = _payload_for([FileRunResult("x.py", "passed", 0, 0.1)], {"x.py": detail})
    (emitted,) = _unit(payload, "x.py")["executions"]
    assert emitted["occurrence_id"] == "x.py::test_a#3"


def test_none_raw_replay_preserves_bytes_and_fields(tmp_path: Path) -> None:
    """Raw replay: input bytes untouched; only the D7 key is additive."""
    from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified

    records = [
        {"$report_type": "SessionStart"},
        _attached_call("a.py::test_x", "failed", [_crash_row("a.py::test_x")]),
        {"$report_type": "SessionFinish", "exitstatus": 1},
    ]
    path = tmp_path / "report.jsonl"
    _write_jsonl(path, records)
    before = path.read_bytes()
    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")
    assert path.read_bytes() == before
    (row,) = [u for u in payload["units"] if u["target"] == "a.py"][0]["executions"]
    assert row["occurrence_id"] == "a.py::test_x#0"
    assert {k: v for k, v in row.items() if k != "occurrence_id"} == {
        **_crash_row("a.py::test_x"),
        "attempt": 0,
    }


def test_noid_failed_test_with_keyless_row_stays_suppressed() -> None:
    """Legacy associability: a keyless row still suppresses noid fallback."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    marker = "module crashed with signal 11"
    units = [
        {
            "tests": [{"outcome": "failed", "longrepr": marker}],
            "executions": [_crash_row("x.py::test_t")],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 0)


def test_none_builder_emits_keyed_rows(tmp_path: Path) -> None:
    """None builder end to end: attached rows numbered, report-less unknown."""
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _attached_call(
                "a.py::test_x",
                "failed",
                [_crash_row("a.py::test_x"), _crash_row("a.py::test_x")],
            ),
            _process_report("probe", "::test_y", -11),
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    by_target = {unit["target"]: unit for unit in units}
    assert [row["occurrence_id"] for row in by_target["a.py"]["executions"]] == [
        "a.py::test_x#0",
        "a.py::test_x#1",
    ]
    assert [row["occurrence_id"] for row in by_target["<collection>"]["executions"]] == ["unknown"]
    for unit in units:
        assert_nested_rows_keyed(unit.get("executions", []))


def _d7_matrix_rows() -> dict[str, dict[str, Any]]:
    """Every row shape the D7 contract distinguishes."""
    keyed = _crash_row("m.py::test_m")
    keyed["occurrence_id"] = "m.py::test_m#7"
    unknown = _crash_row("m.py::test_m")
    unknown["occurrence_id"] = "unknown"
    malformed = _crash_row("m.py::test_m")
    malformed["occurrence_id"] = "m.py::test_m#x"
    unit_outer: dict[str, Any] = {
        "target": "m.py",
        "role": "unit",
        "attempt": 0,
        "termination": {"kind": "exit", "raw_code": 0},
        "parent_nodeid": None,
    }
    probe_outer = _crash_row(None)
    probe_outer["parent_nodeid"] = None
    return {
        "keyed": keyed,
        "unknown": unknown,
        "keyless": _crash_row("m.py::test_m"),
        "malformed": malformed,
        "unit_outer": unit_outer,
        "probe_outer": probe_outer,
        "blank": _crash_row(""),
    }


def test_d7_matrix_reducer_keys_every_shape() -> None:
    """Meta-test, reducer leg: attached rows numbered, report-less unknown."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    shapes = _d7_matrix_rows()
    order = ["keyed", "unknown", "keyless", "malformed", "unit_outer", "probe_outer", "blank"]
    detail = _build_detail_from_report_records(
        [_attached_call("m.py::test_m", "failed", [dict(shapes[name]) for name in order])]
    )
    assert detail is not None
    rows = detail["executions"]
    assert [row.get("occurrence_id") for row in rows] == [
        "m.py::test_m#7",
        "unknown",
        "m.py::test_m#2",
        "m.py::test_m#x",
        None,
        None,
        "#0",
    ]
    assert_nested_rows_keyed(rows)
    lonely = _build_detail_from_report_records(
        [
            {
                "$report_type": "ProcessReport",
                "target": "probe",
                "observation": dict(shapes["keyless"]),
            }
        ]
    )
    assert lonely is not None
    assert [row.get("occurrence_id") for row in lonely["executions"]] == ["unknown"]


def test_d7_matrix_isolated_builder_keys_every_shape() -> None:
    """Meta-test, isolated leg: stamps preserved, absent filled, outers clean."""
    shapes = _d7_matrix_rows()
    detail = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_test("m.py::test_m")],
        "executions": [
            dict(shapes[name]) for name in ("keyed", "unknown", "keyless", "malformed", "blank")
        ],
    }
    payload = _payload_for(
        [FileRunResult("m.py", "failed", 1, 0.1)],
        {"m.py": detail},
        state_outers=[shapes["unit_outer"], shapes["probe_outer"]],
    )
    rows = _unit(payload, "m.py")["executions"]
    assert_nested_rows_keyed(rows)
    assert {row.get("occurrence_id") for row in rows} == {
        "m.py::test_m#7",
        "unknown",
        "m.py::test_m#x",
        None,
    }
    assert [row for row in rows if row.get("parent_nodeid") is None] != []
    parents = [row.get("parent_nodeid") for row in rows]
    assert not any(isinstance(p, str) and not p.strip() for p in parents)


def test_d7_matrix_none_builder_keys_every_shape(tmp_path: Path) -> None:
    """Meta-test, none leg: end-to-end keying over a mixed-shape stream."""
    shapes = _d7_matrix_rows()
    order = ["keyed", "unknown", "keyless", "malformed", "unit_outer", "probe_outer", "blank"]
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _attached_call("m.py::test_m", "failed", [dict(shapes[name]) for name in order]),
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    rows = [row for unit in units for row in unit.get("executions", [])]
    assert_nested_rows_keyed(rows)
    assert {row.get("occurrence_id") for row in rows} == {
        "m.py::test_m#7",
        "unknown",
        "m.py::test_m#2",
        "m.py::test_m#x",
        None,
    }


def test_executions_producers_are_exactly_the_known_set() -> None:
    """Meta-test: every report-level executions writer is allowlisted.

    The plan's D7 MUST ("new writers MUST emit the key on nested rows; a
    meta-test fails any producer that omits it") needs structural teeth: the
    per-producer matrix legs only cover writers the author remembered. This
    scan fails loudly on any new `executions` write site, forcing the author
    to route it through the keying rules and extend the matrix. Each known
    site's behavioral pin: reducer/isolated/none legs above; rebase +
    reconcile + supplemental-merge unit tests; `_copy_detail` preserves keys
    by copy; `_group_results_by_file` is consistency-only (the JSON builder
    regroups from raw details). Known limit: computed-key subscripts
    (`d[KEY]`) are statically invisible; the established spelling is a
    literal subscript (7/7 today).
    """
    import ast

    import pkcs11_check

    root = Path(pkcs11_check.__file__).resolve().parent
    found: dict[tuple[str, str], int] = {}
    for path in sorted(root.rglob("*.py")):
        module = "pkcs11_check." + ".".join(path.relative_to(root).with_suffix("").parts)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        # Parent-tracked scopes (ast.walk alone cannot nest them).
        scopes: dict[ast.AST, tuple[str, ...]] = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    scopes[child] = (*scopes.get(node, ()), node.name)
                else:
                    scopes.setdefault(child, scopes.get(node, ()))

        def _record(node: ast.AST) -> None:
            scope = ".".join(scopes.get(node, ())) or "<module>"
            key = (module, scope)
            found[key] = found.get(key, 0) + 1

        def _is_executions_store(target: ast.AST) -> bool:
            return (
                isinstance(target, ast.Subscript)
                and isinstance(target.slice, ast.Constant)
                and target.slice.value == "executions"
            )

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if _is_executions_store(target):
                        _record(node)
            elif (
                isinstance(node, (ast.AnnAssign, ast.AugAssign))
                and node.value is not None
                and _is_executions_store(node.target)
            ):
                _record(node)
            elif isinstance(node, ast.Call):
                for keyword in node.keywords:
                    if keyword.arg == "executions":
                        _record(node)
                callee = node.func
                if (
                    isinstance(callee, ast.Attribute)
                    and callee.attr in {"setdefault", "update"}
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value == "executions"
                ):
                    _record(node)
            elif isinstance(node, ast.Dict):
                for key in node.keys:
                    if isinstance(key, ast.Constant) and key.value == "executions":
                        _record(node)
    assert found == {
        ("pkcs11_check.cli.test_cmd", "_add_death"): 1,
        ("pkcs11_check.core._jsonl_extract", "_assemble_none_units"): 1,
        ("pkcs11_check.core._report_records", "_build_detail_from_report_records"): 1,
        ("pkcs11_check.core._report_writers", "_build_isolated_json_payload"): 2,
        ("pkcs11_check.core._unit_details", "_group_results_by_file"): 1,
        ("pkcs11_check.core._unit_details", "_copy_detail"): 1,
        ("pkcs11_check.core._unit_details", "_merge_attempt_details"): 1,
        ("pkcs11_check.core._unit_details", "_merge_supplemental_special_details"): 1,
    }


def test_the_exit_of_a_run_in_one_process_is_an_outer_row() -> None:
    """The row of the whole test process needs no occurrence key: only nested rows have one."""
    from pkcs11_check.cli.test_cmd import _add_death

    payload: dict[str, Any] = {"units": [], "summary": {}}
    _add_death(payload, {"nodeid": "a.py::test_x", "outcome": "crashed", "returncode": 7})
    (row,) = _unit(payload, "a.py")["executions"]
    assert (row["role"], row["parent_nodeid"], "occurrence_id" in row) == ("unit", None, False)
    assert row["termination"]["kind"] == "abrupt_exit"


def test_canonical_executions_never_stamps_but_copies_through() -> None:
    """Canonicalization numbers attempts only; keys ride through untouched."""
    from pkcs11_check.core._report_records import _canonical_executions

    keyed = _crash_row("a.py::test_x")
    keyed["occurrence_id"] = "a.py::test_x#7"
    rows = _canonical_executions([_crash_row("a.py::test_x"), keyed])
    assert [row.get("occurrence_id") for row in rows] == [None, "a.py::test_x#7"]
    assert [row["attempt"] for row in rows] == [0, 1]


# --- slice 3c1: metric eligibility + tie rule ---


def _timeout_row(parent: str) -> dict[str, Any]:
    """A nested timeout observation for the given parent."""
    return {
        "target": "probe",
        "role": "probe",
        "attempt": 0,
        "termination": {"kind": "timeout"},
        "parent_nodeid": parent,
    }


def _exit1_row(parent: str) -> dict[str, Any]:
    """A nested exit-1 observation (AV verdict needs the entry text)."""
    return {
        "target": "probe",
        "role": "probe",
        "attempt": 0,
        "termination": {"kind": "exit", "raw_code": 1},
        "parent_nodeid": parent,
    }


def _keyed(row: dict[str, Any], occurrence_id: str) -> dict[str, Any]:
    row["occurrence_id"] = occurrence_id
    return row


def _failed_entry(nodeid: str, longrepr: str = "assertion failed") -> dict[str, Any]:
    entry: dict[str, Any] = {"nodeid": nodeid, "outcome": "failed"}
    if longrepr:
        entry["longrepr"] = longrepr
    return entry


_AV_LONGREPR = (
    "Failed: child subprocess failed\nstderr:\nOSError: exception: access violation reading 0"
)


def _tie_payload(tmp_path: Path) -> dict[str, Any]:
    from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified

    path = tmp_path / "tie.jsonl"
    first = _attached_call("a.py::test_t", "failed", [_timeout_row("a.py::test_t")])
    first["longrepr"] = "first attempt timed out"
    second = _attached_call("a.py::test_t", "failed", [_crash_row("a.py::test_t")])
    second["longrepr"] = "second attempt crashed"
    _write_jsonl(
        path,
        [
            {"$report_type": "SessionStart"},
            first,
            second,
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
    )
    return postprocess_jsonl_to_unified(path, tmp_path / "results.json")


def test_keyed_retry_tie_counts_rows_and_diagnostics_through_publication(
    tmp_path: Path,
) -> None:
    """Tie through publication: counts follow earliest, rows+diagnostics kept."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    payload = _tie_payload(tmp_path)
    (unit,) = [u for u in payload["units"] if u["target"] == "a.py"]
    assert [row["occurrence_id"] for row in unit["executions"]] == [
        "a.py::test_t#0",
        "a.py::test_t#1",
    ]
    assert [t.get("longrepr") for t in unit["tests"]] == [
        "first attempt timed out",
        "second attempt crashed",
    ]
    assert compute_child_subprocess_counts(payload["units"]) == (0, 1)


def test_keyed_retry_tie_recomputes_after_merge(tmp_path: Path) -> None:
    """Tie through merge: recomputation agrees with the direct read."""
    from pkcs11_check.core.merge import merge_results_payloads
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    payload = _tie_payload(tmp_path)
    merged = merge_results_payloads(
        [
            payload,
            {
                "contract_version": payload["contract_version"],
                "summary": {"passed": 1},
                "units": [
                    {
                        "target": "c.py",
                        "status": "passed",
                        "counts": {**_counts(), "passed": 1},
                        "tests": [{"nodeid": "c.py::test_ok", "outcome": "passed"}],
                    }
                ],
            },
        ],
        coverage=None,
    )
    assert (
        merged["summary"]["child_crash"],
        merged["summary"]["child_timeout"],
    ) == (0, 1)
    assert compute_child_subprocess_counts(payload["units"]) == (0, 1)
    merged_unit = [u for u in merged["units"] if u["target"] == "a.py"][0]
    assert [row["occurrence_id"] for row in merged_unit["executions"]] == [
        "a.py::test_t#0",
        "a.py::test_t#1",
    ]


def test_keyed_retry_tie_binds_earliest_by_index_both_orders() -> None:
    """Tie (2 failed entries): the counted (earliest) occurrence decides.

    Two-real-carriers control for test_carrier_and_orphan_share_parent_both_orders:
    two proven rows tie-break by index, while an orphan never contends.
    """
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    entries = [_failed_entry("x.py::test_t"), _failed_entry("x.py::test_t")]
    timeout_first = [
        _keyed(_timeout_row("x.py::test_t"), "x.py::test_t#0"),
        _keyed(_crash_row("x.py::test_t"), "x.py::test_t#1"),
    ]
    timeout_last = list(reversed(timeout_first))
    units = [
        {"tests": entries, "executions": timeout_first},
        {"tests": entries, "executions": timeout_last},
    ]
    assert compute_child_subprocess_counts(units) == (0, 2)


def test_keyed_tie_with_passed_occurrence_abstains_to_diagnostic() -> None:
    """Tier-2 #5: row/entry mismatch cannot prove the counted row: abstain.

    Three rows vs two failed entries -- no binding is proven, so the
    counted (first) diagnostic decides instead (timeout marker here).
    The old earliest-non-success guess misbound past clean counted
    children.
    """
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    marker = "subprocess.TimeoutExpired: timed out after 15 seconds"
    entries = [
        _failed_entry("x.py::test_t", marker),
        _failed_entry("x.py::test_t"),
    ]
    units = [
        {
            "tests": entries,
            "executions": [
                _keyed(_ok_row("x.py::test_t"), "x.py::test_t#0"),
                _keyed(_timeout_row("x.py::test_t"), "x.py::test_t#1"),
                _keyed(_crash_row("x.py::test_t"), "x.py::test_t#2"),
            ],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 1)


def test_keyed_pure_tie_binds_earliest_even_if_clean() -> None:
    """Pure tie (rows == entries): earliest decides, even a clean exit."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    units = [
        {
            "tests": [_failed_entry("x.py::test_t"), _failed_entry("x.py::test_t")],
            "executions": [
                _keyed(_ok_row("x.py::test_t"), "x.py::test_t#0"),
                _keyed(_timeout_row("x.py::test_t"), "x.py::test_t#1"),
            ],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 0)


def test_keyed_success_with_legacy_sibling_abstains_to_markers() -> None:
    """Proven silence never overrides unproven legacy evidence: markers decide."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    marker = "subprocess.TimeoutExpired: timed out after 15 seconds"
    units = [
        {
            "tests": [_failed_entry("x.py::test_t", marker)],
            "executions": [
                _crash_row("x.py::test_t"),
                _keyed(_ok_row("x.py::test_t"), "x.py::test_t#0"),
            ],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 1)


def test_keyed_finding_stands_beside_legacy_sibling() -> None:
    """Abstention is one-sided: proven findings still contribute and suppress."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    marker = "module crashed with signal 11"
    units = [
        {
            "tests": [_failed_entry("x.py::test_t", marker)],
            "executions": [
                _ok_row("x.py::test_t"),
                _keyed(_timeout_row("x.py::test_t"), "x.py::test_t#0"),
            ],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 1)


def test_duplicate_indices_with_mixed_kinds_abstain() -> None:
    """A slot claimed by two kinds is ambiguous: the diagnostic decides."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    marker = "module crashed with signal 11"
    units = [
        {
            "tests": [_failed_entry("x.py::test_t", marker)],
            "executions": [
                _keyed(_crash_row("x.py::test_t"), "x.py::test_t#0"),
                _keyed(_timeout_row("x.py::test_t"), "x.py::test_t#0"),
            ],
        }
    ]
    assert compute_child_subprocess_counts(units) == (1, 0)


def test_duplicate_indices_with_mismatch_abstain_to_diagnostic() -> None:
    """Tier-2 #5: duplicate slots vs one entry cannot prove binding: abstain.

    Kind agreement does not prove association (both rows could belong to
    uncounted occurrences), so the counted diagnostic decides instead.
    """
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    marker = "subprocess.TimeoutExpired: timed out after 15 seconds"
    units = [
        {
            "tests": [_failed_entry("x.py::test_t", marker)],
            "executions": [
                _keyed(_timeout_row("x.py::test_t"), "x.py::test_t#0"),
                _keyed(_timeout_row("x.py::test_t"), "x.py::test_t#0"),
            ],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 1)


def test_malformed_occurrence_id_reads_unproven() -> None:
    """Non-canonical numerals never parse: the row stays out of ordering."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    marker = "subprocess.TimeoutExpired: timed out after 15 seconds"
    units = [
        {
            "tests": [_failed_entry("x.py::test_t", marker)],
            "executions": [_keyed(_crash_row("x.py::test_t"), "x.py::test_t#01")],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 1)


def test_legacy_keyless_histories_read_latest_wins() -> None:
    """Keyless rows keep today's positional read (contrast for derivation)."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    units = [
        {
            "tests": [_failed_entry("x.py::test_t")],
            "executions": [_timeout_row("x.py::test_t"), _ok_row("x.py::test_t")],
        },
        {
            "tests": [_failed_entry("x.py::test_t")],
            "executions": [_ok_row("x.py::test_t"), _timeout_row("x.py::test_t")],
        },
    ]
    assert compute_child_subprocess_counts(units) == (0, 1)


def test_indistinguishable_histories_read_identically() -> None:
    """Summary-only readers never derive: identical legacy bytes read alike.

    Two failure histories reaching the same keyless summary bytes get the
    same legacy read (contrast test_raw_log_recovery_abstains_without_linkage,
    where surviving reports still cannot prove the row/entry linkage).
    """
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    def history() -> dict[str, Any]:
        return {
            "tests": [_failed_entry("x.py::test_t")],
            "executions": [_ok_row("x.py::test_t"), _timeout_row("x.py::test_t")],
        }

    first, second = history(), history()
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert compute_child_subprocess_counts([first]) == (0, 1)
    assert compute_child_subprocess_counts([second]) == (0, 1)


def test_unknown_rows_neither_contribute_nor_suppress() -> None:
    """An unresolved row leaves both fallback evidences countable."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    marker = "subprocess.TimeoutExpired: timed out after 15 seconds"
    units = [
        {
            "tests": [
                _failed_entry("x.py::test_t", marker),
                {"outcome": "failed", "longrepr": marker},
            ],
            "executions": [_keyed(_ok_row("x.py::test_t"), "unknown")],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 2)


def test_keyless_row_in_keyed_parent_is_excluded() -> None:
    """A keyless row cannot join a proven occurrence order: ineligible."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    units = [
        {
            "tests": [_failed_entry("x.py::test_t")],
            "executions": [
                _keyed(_ok_row("x.py::test_t"), "x.py::test_t#0"),
                _timeout_row("x.py::test_t"),
            ],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 0)


def _av_payload(tmp_path: Path, marker_first: bool) -> dict[str, Any]:
    from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified

    plain = _attached_call("a.py::test_t", "failed", [_exit1_row("a.py::test_t")])
    marked = _attached_call("a.py::test_t", "failed", [_exit1_row("a.py::test_t")])
    marked["longrepr"] = _AV_LONGREPR
    first, second = (marked, plain) if marker_first else (plain, marked)
    path = tmp_path / "av.jsonl"
    _write_jsonl(
        path,
        [
            {"$report_type": "SessionStart"},
            first,
            second,
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
    )
    return postprocess_jsonl_to_unified(path, tmp_path / "results.json")


def test_av_diagnostic_binds_counted_occurrence_through_merge(tmp_path: Path) -> None:
    """AV placement verdicts survive publication and merge recomputation."""
    from pkcs11_check.core.merge import merge_results_payloads
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    for marker_first, expected in ((True, (1, 0)), (False, (0, 0))):
        payload = _av_payload(tmp_path, marker_first)
        assert compute_child_subprocess_counts(payload["units"]) == expected
        merged = merge_results_payloads(
            [
                payload,
                {
                    "contract_version": payload["contract_version"],
                    "summary": {"passed": 1},
                    "units": [
                        {
                            "target": "c.py",
                            "status": "passed",
                            "counts": {**_counts(), "passed": 1},
                            "tests": [{"nodeid": "c.py::test_ok", "outcome": "passed"}],
                        }
                    ],
                },
            ],
            coverage=None,
        )
        assert (
            merged["summary"]["child_crash"],
            merged["summary"]["child_timeout"],
        ) == expected


def test_av_diagnostic_mismatch_defers_to_fallback_markers() -> None:
    """Tier-2 #5: one row vs two entries cannot prove binding: abstain.

    The precise AV parser needs a proven row binding, so the coarse
    legacy markers decide instead -- and they do not parse AV phrasing,
    hence silence. Full closure needs the outcome-linkage schema change.
    """
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    units = [
        {
            "tests": [_failed_entry("x.py::test_t", _AV_LONGREPR), _failed_entry("x.py::test_t")],
            "executions": [_keyed(_exit1_row("x.py::test_t"), "x.py::test_t#0")],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 0)


def test_av_diagnostic_ignores_second_placement() -> None:
    """AV verdict ignores the non-counted diagnostic: silent."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    units = [
        {
            "tests": [_failed_entry("x.py::test_t"), _failed_entry("x.py::test_t", _AV_LONGREPR)],
            "executions": [_keyed(_exit1_row("x.py::test_t"), "x.py::test_t#0")],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 0)


def test_legacy_counts_first_diagnostic_once() -> None:
    """Duplicate failed diagnostics contribute at most one legacy count."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    crash = "module crashed with signal 11"
    units = [
        {"tests": [_failed_entry("x.py::test_a", crash), _failed_entry("x.py::test_a", crash)]},
        {
            "tests": [
                _failed_entry("x.py::test_b"),
                _failed_entry("x.py::test_b", "timed out after 5s"),
            ]
        },
    ]
    assert compute_child_subprocess_counts(units) == (1, 0)


def test_teardown_control_count_follows_counted_outcome() -> None:
    """Failed call + teardown error: the failed entry still drives metrics."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    teardown_error = _failed_entry("x.py::test_t", "teardown exploded")
    teardown_error["outcome"] = "error"
    teardown_error["when"] = "teardown"
    units = [
        {
            "tests": [
                _failed_entry("x.py::test_t", "timed out after 5s"),
                teardown_error,
            ],
            "executions": [_keyed(_timeout_row("x.py::test_t"), "x.py::test_t#0")],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 1)


def test_teardown_control_legacy_half_and_diagnostics(tmp_path: Path) -> None:
    """Counted-outcome rule covers the legacy path; diagnostics are retained."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    teardown_error = _failed_entry("x.py::test_t", "teardown exploded")
    teardown_error["outcome"] = "error"
    teardown_error["when"] = "teardown"
    # Unproven structured row: the counted entry's markers recount via fallback.
    fallback_unit = {
        "tests": [
            _failed_entry("x.py::test_t", "timed out after 5s"),
            dict(teardown_error),
        ],
        "executions": [_keyed(_ok_row("x.py::test_t"), "unknown")],
    }
    assert compute_child_subprocess_counts([fallback_unit]) == (0, 1)
    # Publication retains both originals: the failed call's markers plus the
    # teardown error entry, with the structured row bound to the call.
    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _attached_call("a.py::test_x", "failed", [_timeout_row("a.py::test_x")]),
            {
                # Real pytest spelling (outcome "error" never appears on the
                # wire and would trip the completion tracker instead).
                "$report_type": "TestReport",
                "nodeid": "a.py::test_x",
                "when": "teardown",
                "outcome": "failed",
                "longrepr": "teardown exploded",
            },
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    (unit,) = [u for u in units if u["target"] == "a.py"]
    assert [t.get("longrepr") for t in unit["tests"]] != []
    assert "teardown exploded" in [t.get("longrepr") for t in unit["tests"]]
    assert compute_child_subprocess_counts(units) == (0, 1)


def test_teardown_only_failure_explains_row_without_metric(tmp_path: Path) -> None:
    """Passed call + teardown error: carrier explains the row, metrics stay quiet.

    Failed-only eligibility: the error entry is not a failed entry, so the
    crash row is preserved evidence without contributing a child count.
    """
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _attached_call("a.py::test_x", "passed", [_crash_row("a.py::test_x")]),
            {
                # Real pytest spelling: teardown failures arrive as failed;
                # the reducer maps non-call failures to the error outcome.
                "$report_type": "TestReport",
                "nodeid": "a.py::test_x",
                "when": "teardown",
                "outcome": "failed",
                "longrepr": "teardown exploded",
            },
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    (unit,) = [u for u in units if u["target"] == "a.py"]
    assert [t.get("outcome") for t in unit["tests"]] == ["error"]
    assert "teardown exploded" in [t.get("longrepr") for t in unit["tests"]]
    assert [row.get("occurrence_id") for row in unit["executions"]] == ["a.py::test_x#0"]
    assert unit.get("incomplete") is not True
    assert compute_child_subprocess_counts(units) == (0, 0)


def test_empty_head_rows_never_match_headed_failures(tmp_path: Path) -> None:
    """Placement is not association: empty-head rows never metric-match."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    units = _salvage_units(
        [
            {"$report_type": "SessionStart"},
            _passed_call("a.py::test_ok"),
            _attached_call("a.py::test_x", "failed", []),
            _process_report("probe", "::test_x", 0),
            _process_report("probe", "::test_x", -11),
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
        tmp_path,
    )
    assert compute_child_subprocess_counts(units) == (0, 0)
    retained = [row for unit in units for row in unit.get("executions", [])]
    assert len(retained) == 2


def _same_tail_units(marker: str) -> list[dict[str, Any]]:
    """Two headed same-tail parents: `a.py` failed, `b.py` without result."""
    rows_a = [
        _keyed(_timeout_row("a.py::test_x"), "a.py::test_x#0"),
        _keyed(_ok_row("b.py::test_x"), "b.py::test_x#0"),
    ]
    rows_b = list(reversed(rows_a))
    return [
        {"tests": [_failed_entry("a.py::test_x", marker)], "executions": rows_a},
        {"tests": [_failed_entry("a.py::test_x", marker)], "executions": rows_b},
    ]


def test_same_tail_pair_binds_declared_parent_both_orders() -> None:
    """Same-tail rows associate by exact parent only, in either row order."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    assert compute_child_subprocess_counts(_same_tail_units("")) == (0, 2)
    marked = "subprocess.TimeoutExpired: timed out after 15 seconds"
    assert compute_child_subprocess_counts(_same_tail_units(marked)) == (0, 2)


def test_same_tail_pair_recomputes_after_merge(tmp_path: Path) -> None:
    """Merge recomputation agrees with the direct same-tail read."""
    from pkcs11_check.core.merge import merge_results_payloads
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    direct = compute_child_subprocess_counts(_same_tail_units(""))
    merged = merge_results_payloads(
        [
            {"summary": {"failed": 1}, "units": [_same_tail_units("")[0]]},
            {
                "summary": {"passed": 1},
                "units": [
                    {
                        "target": "c.py",
                        "status": "passed",
                        "counts": {**_counts(), "passed": 1},
                        "tests": [{"nodeid": "c.py::test_ok", "outcome": "passed"}],
                    }
                ],
            },
        ],
        coverage=None,
    )
    assert (
        merged["summary"]["child_crash"],
        merged["summary"]["child_timeout"],
    ) == (0, 1)
    assert direct == (0, 2)


def test_carrier_and_orphan_share_parent_both_orders() -> None:
    """The orphan must not masquerade as the carrier's row, either order.

    Companion to test_keyed_retry_tie_binds_earliest_by_index_both_orders:
    there two real rows tie-break; here the unproven row sits out.
    """
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    tests = [_failed_entry("x.py::test_t")]
    carrier_first = [
        _keyed(_timeout_row("x.py::test_t"), "x.py::test_t#0"),
        _keyed(_crash_row("x.py::test_t"), "unknown"),
    ]
    units = [
        {"tests": tests, "executions": carrier_first},
        {"tests": tests, "executions": list(reversed(carrier_first))},
    ]
    assert compute_child_subprocess_counts(units) == (0, 2)


def test_raw_log_recovery_abstains_without_linkage(tmp_path: Path) -> None:
    """Tier-2 #5: salvage rows without entry linkage abstain, either order.

    Attachment proves the linkage at salvage time, but units carry no
    outcome linkage (schema residual), so metrics cannot bind either
    row to the single failed entry -- silence in both orders, with the
    rows retained as evidence.
    """
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    def history(first: dict[str, Any], second: dict[str, Any]) -> list[dict[str, Any]]:
        return _salvage_units(
            [
                {"$report_type": "SessionStart"},
                _attached_call("a.py::test_x", first["outcome"], [first["row"]]),
                _attached_call("a.py::test_x", second["outcome"], [second["row"]]),
                {"$report_type": "SessionFinish", "exitstatus": 1},
            ],
            tmp_path,
        )

    timeout = {"outcome": "failed", "row": _timeout_row("a.py::test_x")}
    success = {"outcome": "passed", "row": _ok_row("a.py::test_x")}
    for units in (history(timeout, success), history(success, timeout)):
        assert compute_child_subprocess_counts(units) == (0, 0)
        # Derivation still proven: every salvaged row carries its D7 key.
        rows = [row for unit in units for row in unit.get("executions", [])]
        assert len(rows) == 2
        assert all(
            isinstance(row.get("occurrence_id"), str)
            and row["occurrence_id"].startswith("a.py::test_x#")
            for row in rows
        )


def test_single_call_multi_probe_abstains_without_linkage(tmp_path: Path) -> None:
    """Tier-2 R2 F1 residual, pinned honestly: one failed call, two probes.

    Both rows attach to the single failed call, so occurrence slots
    cannot separate them from a passed-then-failed ghost -- metrics
    abstain (silence) with the rows retained and keyed, in both the
    timeout and the signal-crash variants. Full closure needs the
    outcome-linkage schema change.
    """
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    crash = dict(_crash_row("a.py::test_x"))
    for probe_row in (
        _timeout_row("a.py::test_x"),
        crash,
    ):
        units = _salvage_units(
            [
                {"$report_type": "SessionStart"},
                _attached_call(
                    "a.py::test_x",
                    "failed",
                    [_ok_row("a.py::test_x"), dict(probe_row)],
                ),
                {"$report_type": "SessionFinish", "exitstatus": 1},
            ],
            tmp_path,
        )
        assert compute_child_subprocess_counts(units) == (0, 0)
        rows = [row for unit in units for row in unit.get("executions", [])]
        assert len(rows) == 2
        assert {row.get("occurrence_id") for row in rows} == {
            "a.py::test_x#0",
            "a.py::test_x#1",
        }


# --- slice 3c2: merge evidence-only carve-out ---


def _real_unit() -> dict[str, Any]:
    return {
        "target": "x.py",
        "status": "failed",
        "returncode": 1,
        "duration_s": 0.1,
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_entry("x.py::test_t")],
    }


def _evidence_unit() -> dict[str, Any]:
    return {
        "target": "x.py",
        "status": "passed",
        "returncode": 0,
        "duration_s": 0.0,
        "executions": [_keyed(_timeout_row("::test_t"), "unknown")],
        "incomplete": True,
    }


def test_evidence_only_unit_merges_beside_real_unit() -> None:
    """Pure merger: evidence-only x.py is not a coverage claim on x.py."""
    from pkcs11_check.core.merge import merge_results_payloads

    real = {"summary": {"failed": 1}, "units": [_real_unit()]}
    evidence = {"summary": {"incomplete": True}, "units": [_evidence_unit()]}
    merged = merge_results_payloads([real, evidence], coverage=None)
    assert merged["summary"]["failed"] == 1
    assert merged["summary"]["incomplete"] is True
    assert (merged["summary"]["child_crash"], merged["summary"]["child_timeout"]) == (0, 0)
    rows = [row for unit in merged["units"] for row in unit.get("executions", [])]
    assert [row.get("parent_nodeid") for row in rows] == ["::test_t"]


def test_two_evidence_only_same_target_merge() -> None:
    """Pure merger: two evidence-only x.py units are not a coverage claim."""
    from pkcs11_check.core.merge import merge_results_payloads

    merged = merge_results_payloads(
        [
            {"summary": {"incomplete": True}, "units": [_evidence_unit()]},
            {"summary": {"incomplete": True}, "units": [_evidence_unit()]},
        ],
        coverage=None,
    )
    assert merged["summary"]["incomplete"] is True
    rows = [row for unit in merged["units"] for row in unit.get("executions", [])]
    assert [row.get("parent_nodeid") for row in rows] == ["::test_t", "::test_t"]


def test_rebase_continues_indices_preserving_gaps() -> None:
    """Merge rebase: current indices continue after prior max, gaps kept."""
    from pkcs11_check.core._report_records import rebase_occurrence_ids_for_merge

    prior = [
        _keyed(_crash_row("x.py::test_t"), "x.py::test_t#0"),
        _keyed(_crash_row("x.py::test_t"), "x.py::test_t#2"),
    ]
    current = [
        _keyed(_crash_row("x.py::test_t"), "x.py::test_t#0"),
        _keyed(_crash_row("x.py::test_t"), "x.py::test_t#1"),
    ]
    rebased = rebase_occurrence_ids_for_merge(prior, current)
    assert [row["occurrence_id"] for row in rebased] == [
        "x.py::test_t#0",
        "x.py::test_t#2",
        "x.py::test_t#3",
        "x.py::test_t#4",
    ]
    # Inputs never mutated.
    assert [row["occurrence_id"] for row in prior] == [
        "x.py::test_t#0",
        "x.py::test_t#2",
    ]
    assert [row["occurrence_id"] for row in current] == [
        "x.py::test_t#0",
        "x.py::test_t#1",
    ]


def test_builder_continues_colliding_stamps_across_details() -> None:
    """Live join: two details, one owner, colliding #0 -> #0,#1 in the unit."""
    first = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_test("a.py::test_x")],
        "executions": [_keyed(_crash_row("a.py::test_x"), "a.py::test_x#0")],
    }
    second = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_test("a.py::test_x")],
        "executions": [_keyed(_crash_row("a.py::test_x"), "a.py::test_x#0")],
    }
    payload = _payload_for(
        [FileRunResult("a.py", "failed", 1, 0.1)],
        {"a.py": first, "a.py::test_x": second},
    )
    unit = _unit(payload, "a.py")
    assert [row["occurrence_id"] for row in unit["executions"]] == [
        "a.py::test_x#0",
        "a.py::test_x#1",
    ]
    assert unit.get("incomplete") is not True


def test_malformed_key_d1a_flag_and_quiet_pair() -> None:
    """D1a is key-blind: malformed rows flag by carrier absence alone."""
    row = _keyed(_crash_row("::test_m"), "::test_m#x")
    lonely = _payload_for(
        [FileRunResult("x.py", "failed", 1, 0.1)],
        {
            "x.py": {
                "counts": {**_counts(), "failed": 1},
                "tests": [_failed_test("x.py::test_other")],
                _LOGICAL_TEST_OUTCOMES: {"x.py::test_other": "failed"},
                "executions": [dict(row)],
            }
        },
    )
    assert _unit(lonely, "x.py").get("incomplete") is True
    carried = _payload_for(
        [FileRunResult("x.py", "failed", 1, 0.1)],
        {
            "x.py": {
                "counts": {**_counts(), "failed": 1},
                "tests": [_failed_test("::test_m")],
                _LOGICAL_TEST_OUTCOMES: {"::test_m": "failed"},
                "executions": [dict(row)],
            }
        },
    )
    assert _unit(carried, "x.py").get("incomplete") is not True


def test_parent_mismatched_key_reads_fallback() -> None:
    """A Q#0 stamp on a P row never associates; fallback markers still read."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    units = [
        {
            "tests": [_failed_entry("x.py::test_t", "timed out after 5s")],
            "executions": [_keyed(_timeout_row("x.py::test_t"), "other.py::test_o#0")],
        }
    ]
    assert compute_child_subprocess_counts(units) == (0, 1)


def test_carrier_and_orphan_split_flag_and_count() -> None:
    """One unit: the counted carrier stays quiet while the orphan flags."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    detail = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_test("x.py::test_c")],
        "executions": [
            _keyed(_crash_row("x.py::test_c"), "x.py::test_c#0"),
            _keyed(_crash_row("::test_o"), "::test_o#0"),
        ],
    }
    payload = _payload_for([FileRunResult("x.py", "failed", 1, 0.1)], {"x.py": detail})
    unit = _unit(payload, "x.py")
    assert unit["incomplete"] is True
    assert compute_child_subprocess_counts(payload["units"]) == (1, 0)


def test_rebase_leaves_unproven_rows_verbatim() -> None:
    """Merge rebase: unknown/keyless/malformed rows ride through untouched."""
    from pkcs11_check.core._report_records import rebase_occurrence_ids_for_merge

    prior = [_keyed(_crash_row("x.py::test_t"), "x.py::test_t#0")]
    current = [
        _keyed(_timeout_row("::test_t"), "unknown"),
        _crash_row("x.py::test_t"),
        _keyed(_crash_row("x.py::test_t"), "x.py::test_t#x"),
    ]
    rebased = rebase_occurrence_ids_for_merge(prior, current)
    assert [row.get("occurrence_id") for row in rebased] == [
        "x.py::test_t#0",
        "unknown",
        None,
        "x.py::test_t#x",
    ]
    assert rebase_occurrence_ids_for_merge([], current) == current
    assert rebase_occurrence_ids_for_merge([], current) is not current


def test_genuine_coverage_overlap_still_rejected() -> None:
    """Pure merger: two real x.py units still refuse to merge."""
    import pytest

    from pkcs11_check.core.merge import merge_results_payloads

    with pytest.raises(ValueError, match="overlapping execution coverage"):
        merge_results_payloads(
            [
                {"summary": {"failed": 1}, "units": [_real_unit()]},
                {"summary": {"passed": 1}, "units": [_real_unit()]},
            ],
            coverage=None,
        )


def test_coverage_selectors_exclude_evidence_only_shape() -> None:
    """Carve-out predicate in existing fields, with fail-closed edges."""
    from pkcs11_check.core.merge import _unit_coverage_selectors

    row = _keyed(_timeout_row("::test_t"), "unknown")
    assert _unit_coverage_selectors({"units": [_evidence_unit()]}) == set()
    assert (
        _unit_coverage_selectors(
            {"units": [{"target": "x.py", "counts": _counts(), "executions": [row]}]}
        )
        == set()
    )
    assert _unit_coverage_selectors({"units": [_real_unit()]}) == {"x.py"}
    assert _unit_coverage_selectors(
        {"units": [{"target": "x.py", "tests": [_failed_entry("x.py::test_t")]}]}
    ) == {"x.py"}
    # Fail closed: malformed shapes keep claiming coverage.
    assert _unit_coverage_selectors({"units": [{"target": "x.py", "executions": "bogus"}]}) == {
        "x.py"
    }
    assert _unit_coverage_selectors(
        {"units": [{"target": "x.py", "counts": {"passed": False}, "executions": [row]}]}
    ) == {"x.py"}
    assert _unit_coverage_selectors(
        {"units": [{"target": "x.py", "counts": {"passed": 0.0}, "executions": [row]}]}
    ) == {"x.py"}
    assert _unit_coverage_selectors({"units": [{"target": "x.py", "counts": 5}]}) == {"x.py"}
    assert _unit_coverage_selectors({"units": [{"target": "x.py", "status": "passed"}]}) == {"x.py"}


def _write_shard(path: Path, payload: dict[str, Any], records: list[dict[str, Any]]) -> None:
    path.mkdir(parents=True, exist_ok=True)
    (path / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    (path / "report.jsonl").write_text(
        "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
    )


def test_shard_merger_publishes_evidence_unit(tmp_path: Path) -> None:
    """Real merger: evidence shard merges; row + flag published, totals real."""
    from pkcs11_check.core.merge import merge_shard_dirs

    real_dir = tmp_path / "shard-real"
    _write_shard(
        real_dir,
        {"summary": {"failed": 1}, "units": [_real_unit()]},
        [
            {"$report_type": "SessionStart"},
            _attached_call("x.py::test_t", "failed", []),
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
    )
    evidence_dir = tmp_path / "shard-evidence"
    _write_shard(
        evidence_dir,
        {"summary": {"incomplete": True}, "units": [_evidence_unit()]},
        [
            {"$report_type": "SessionStart"},
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    merged = merge_shard_dirs([real_dir, evidence_dir], tmp_path / "merged")
    assert merged["summary"]["failed"] == 1
    assert merged["summary"]["incomplete"] is True
    rows = [row for unit in merged["units"] for row in unit.get("executions", [])]
    assert [row.get("parent_nodeid") for row in rows] == ["::test_t"]


def test_shard_merger_rejects_genuine_overlap(tmp_path: Path) -> None:
    """Real merger: shared executed nodeids keep the refusal loud."""
    import pytest

    from pkcs11_check.core.merge import merge_shard_dirs

    for name in ("shard-a", "shard-b"):
        _write_shard(
            tmp_path / name,
            {"summary": {"failed": 1}, "units": [_real_unit()]},
            [
                {"$report_type": "SessionStart"},
                _attached_call("x.py::test_t", "failed", []),
                {"$report_type": "SessionFinish", "exitstatus": 1},
            ],
        )
    with pytest.raises(ValueError, match="overlapping execution coverage"):
        merge_shard_dirs([tmp_path / "shard-a", tmp_path / "shard-b"], tmp_path / "merged")


# --- slice 3c3: multiplicity survival ---


def _unit_marker(unit: str, attempt: int) -> dict[str, object]:
    return {"$report_type": "IsolatedUnitReport", "target": unit, "attempt": attempt}


def test_hydrator_keeps_framed_equal_outer_rows(tmp_path: Path) -> None:
    """Hydrator: equal outer rows in distinct proven attempts both recover."""
    from pkcs11_check.core._report_records import _hydrate_process_observations

    path = tmp_path / "report.jsonl"
    _write_jsonl(
        path,
        [
            _unit_marker("a.py", 0),
            _process_report("a.py", None, -11),
            _unit_marker("a.py", 1),
            _process_report("a.py", None, -11),
        ],
    )
    rows = _hydrate_process_observations([], path)
    assert len(rows) == 2
    assert [row["attempt"] for row in rows] == [0, 1]


def test_publisher_reframes_equal_outer_rows(tmp_path: Path) -> None:
    """Publisher: framed equal rows republish as a framed pair, outer-clean."""
    from pkcs11_check.core._report_records import (
        _write_report_jsonl_from_record_sources,
        _write_unit_report_record_cache_from_jsonl_paths,
    )

    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"units": ["a.py"]}), encoding="utf-8")
    source = tmp_path / "source.jsonl"
    _write_jsonl(
        source,
        [
            _unit_marker("a.py", 0),
            _process_report("a.py", None, -11),
            _unit_marker("a.py", 1),
            _process_report("a.py", None, -11),
        ],
    )
    _write_unit_report_record_cache_from_jsonl_paths(state_path, "a.py", [source])
    out = tmp_path / "report.jsonl"
    assert _write_report_jsonl_from_record_sources(
        state_path, units=["a.py"], inline_records_by_unit={}, output_path=out
    )
    records = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    process = [record for record in records if record["$report_type"] == "ProcessReport"]
    assert len(process) == 2
    assert all("occurrence_id" not in record["observation"] for record in process)
    # Framing coexistence (designed): the PR section re-emits scope markers
    # inline so republished rows stay scoped, while the ordinary loop passes
    # the cached markers through for the TestReport content. Duplicate
    # markers are inert under scope tracking (same scope, same dedup).
    kinds = [record["$report_type"] for record in records]
    assert kinds == [
        "IsolatedUnitReport",
        "ProcessReport",
        "IsolatedUnitReport",
        "ProcessReport",
        "IsolatedUnitReport",
        "IsolatedUnitReport",
    ]
    markers = [record for record in records if record["$report_type"] == "IsolatedUnitReport"]
    assert [(record["target"], record["attempt"]) for record in markers] == [
        ("a.py", 0),
        ("a.py", 1),
        ("a.py", 0),
        ("a.py", 1),
    ]


def test_second_pass_keeps_framed_pair(tmp_path: Path) -> None:
    """Second resume/salvage pass over republished output keeps both rows."""
    from pkcs11_check.core._report_records import (
        _hydrate_process_observations,
        _write_report_jsonl_from_record_sources,
        _write_unit_report_record_cache_from_jsonl_paths,
    )

    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"units": ["a.py"]}), encoding="utf-8")
    source = tmp_path / "source.jsonl"
    _write_jsonl(
        source,
        [
            _unit_marker("a.py", 0),
            _process_report("a.py", None, -11),
            _unit_marker("a.py", 1),
            _process_report("a.py", None, -11),
        ],
    )
    _write_unit_report_record_cache_from_jsonl_paths(state_path, "a.py", [source])
    first = tmp_path / "first.jsonl"
    assert _write_report_jsonl_from_record_sources(
        state_path, units=["a.py"], inline_records_by_unit={}, output_path=first
    )
    assert len(_hydrate_process_observations([], first)) == 2
    _write_unit_report_record_cache_from_jsonl_paths(state_path, "a.py", [first])
    second = tmp_path / "second.jsonl"
    assert _write_report_jsonl_from_record_sources(
        state_path, units=["a.py"], inline_records_by_unit={}, output_path=second
    )
    records = [json.loads(line) for line in second.read_text(encoding="utf-8").splitlines()]
    assert len([record for record in records if record["$report_type"] == "ProcessReport"]) == 2
    markers = [record for record in records if record["$report_type"] == "IsolatedUnitReport"]
    assert [(record["target"], record["attempt"]) for record in markers] == [
        ("a.py", 0),
        ("a.py", 1),
        ("a.py", 0),
        ("a.py", 1),
    ]


def _saved_outer(target: str, returncode: int, attempt: int) -> dict[str, Any]:
    return {
        "target": target,
        "role": "unit",
        "attempt": attempt,
        "termination": {"kind": "signal", "raw_code": returncode},
        "parent_nodeid": None,
    }


def test_republish_with_saved_multiset_is_a_fixed_point(tmp_path: Path) -> None:
    """Republish is stable: a saved multiset neither grows nor shrinks."""
    from pkcs11_check.core._report_records import (
        _write_report_jsonl_from_record_sources,
        _write_unit_report_record_cache_from_jsonl_paths,
    )

    saved = [_saved_outer("a.py", -11, 0), _saved_outer("a.py", -11, 1)]
    state_path = tmp_path / "state.json"
    state_path.write_text(
        json.dumps({"units": ["a.py"], "process_observations": saved}),
        encoding="utf-8",
    )
    source = tmp_path / "source.jsonl"
    _write_jsonl(
        source,
        [
            _unit_marker("a.py", 0),
            _process_report("a.py", None, -9),
        ],
    )
    _write_unit_report_record_cache_from_jsonl_paths(state_path, "a.py", [source])

    def _publish(name: str) -> list[dict[str, Any]]:
        out = tmp_path / name
        assert _write_report_jsonl_from_record_sources(
            state_path, units=["a.py"], inline_records_by_unit={}, output_path=out
        )
        return [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]

    def _codes(records: list[dict[str, Any]]) -> list[int]:
        return [
            record["observation"]["termination"]["raw_code"]
            for record in records
            if record["$report_type"] == "ProcessReport"
        ]

    first = _publish("first.jsonl")
    assert _codes(first) == [-9, -11, -11]
    _write_unit_report_record_cache_from_jsonl_paths(state_path, "a.py", [tmp_path / "first.jsonl"])
    second = _publish("second.jsonl")
    assert _codes(second) == [-9, -11, -11]


def test_resume_chain_persists_and_republishes_both_attempts(tmp_path: Path) -> None:
    """Resume file path: hydrate, save state, republish keeps the pair."""
    from pkcs11_check.core._report_records import (
        _hydrate_process_observations,
        _write_report_jsonl_from_record_sources,
        _write_unit_report_record_cache_from_jsonl_paths,
    )

    saved: dict[str, Any] = {
        "target": "a.py",
        "role": "probe",
        "attempt": 0,
        "termination": {"kind": "signal", "raw_code": -11},
    }
    path = tmp_path / "report.jsonl"
    _write_jsonl(
        path,
        [
            _unit_marker("a.py", 0),
            _process_report("a.py", None, -11),
            _unit_marker("a.py", 1),
            _process_report("a.py", None, -11),
        ],
    )
    rows = _hydrate_process_observations([saved], path)
    assert len(rows) == 2
    state_path = tmp_path / "state.json"
    state_path.write_text(
        json.dumps(
            {
                "units": ["a.py"],
                "fingerprint": "",
                "results": [],
                "process_observations": rows,
                "process_observations_complete": True,
            }
        ),
        encoding="utf-8",
    )
    reread = json.loads(state_path.read_text(encoding="utf-8"))
    assert [o["attempt"] for o in reread["process_observations"]] == [0, 1]
    _write_unit_report_record_cache_from_jsonl_paths(state_path, "a.py", [path])
    out = tmp_path / "republished.jsonl"
    assert _write_report_jsonl_from_record_sources(
        state_path, units=["a.py"], inline_records_by_unit={}, output_path=out
    )
    records = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert len([r for r in records if r["$report_type"] == "ProcessReport"]) == 2


def test_resume_saved_state_keeps_both_attempts(tmp_path: Path) -> None:
    """Resume hydration: legacy saved row + framed pair persist as two."""
    from pkcs11_check.core._report_records import _hydrate_process_observations

    # Byte-equal to the ProcessReport observations below (same occurrence in
    # state and log): reconcile must overlap it, not duplicate it.
    saved: dict[str, Any] = {
        "target": "a.py",
        "role": "probe",
        "attempt": 0,
        "termination": {"kind": "signal", "raw_code": -11},
    }
    path = tmp_path / "report.jsonl"
    _write_jsonl(
        path,
        [
            _unit_marker("a.py", 0),
            _process_report("a.py", None, -11),
            _unit_marker("a.py", 1),
            _process_report("a.py", None, -11),
        ],
    )
    rows = _hydrate_process_observations([saved], path)
    assert len(rows) == 2
    assert [row["attempt"] for row in rows] == [0, 1]


def test_reducer_keeps_framed_equal_reports(tmp_path: Path) -> None:
    """Reducer: byte-equal reports in distinct attempts flatten separately."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    call = _attached_call("a.py::test_x", "failed", [_crash_row("a.py::test_x")])
    detail = _build_detail_from_report_records(
        [_unit_marker("a.py", 0), call, _unit_marker("a.py", 1), dict(call)]
    )
    assert detail is not None
    rows = detail["executions"]
    assert [row["occurrence_id"] for row in rows] == ["a.py::test_x#0", "a.py::test_x#1"]
    assert_nested_rows_keyed(rows)


def test_framed_equal_reports_survive_writer_and_salvage(tmp_path: Path) -> None:
    """Nested multiplicity end to end: cache, publish, salvage, re-flatten."""
    from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
    from pkcs11_check.core._report_records import (
        _write_report_jsonl_from_record_sources,
        _write_unit_report_record_cache_from_jsonl_paths,
    )

    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"units": ["a.py"]}), encoding="utf-8")
    call = _attached_call("a.py::test_x", "failed", [_crash_row("a.py::test_x")])
    source = tmp_path / "source.jsonl"
    _write_jsonl(source, [_unit_marker("a.py", 0), call, _unit_marker("a.py", 1), dict(call)])
    _write_unit_report_record_cache_from_jsonl_paths(state_path, "a.py", [source])
    published = tmp_path / "published.jsonl"
    assert _write_report_jsonl_from_record_sources(
        state_path, units=["a.py"], inline_records_by_unit={}, output_path=published
    )
    payload = postprocess_jsonl_to_unified(published, tmp_path / "results.json")
    (unit,) = [u for u in payload["units"] if u["target"] == "a.py"]
    assert [row["occurrence_id"] for row in unit["executions"]] == [
        "a.py::test_x#0",
        "a.py::test_x#1",
    ]
    # Second pass: re-cache the published stream and republish; nested stamps
    # re-derive deterministically (fixed point, no phantom growth).
    _write_unit_report_record_cache_from_jsonl_paths(state_path, "a.py", [published])
    republished = tmp_path / "republished.jsonl"
    assert _write_report_jsonl_from_record_sources(
        state_path, units=["a.py"], inline_records_by_unit={}, output_path=republished
    )
    repayload = postprocess_jsonl_to_unified(republished, tmp_path / "results2.json")
    (reunit,) = [u for u in repayload["units"] if u["target"] == "a.py"]
    assert [row["occurrence_id"] for row in reunit["executions"]] == [
        "a.py::test_x#0",
        "a.py::test_x#1",
    ]


def test_reducer_dedups_unmarked_replay() -> None:
    """Reducer control: unmarked equal reports still collapse (same attempt)."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    call = _attached_call("a.py::test_x", "failed", [_crash_row("a.py::test_x")])
    detail = _build_detail_from_report_records([call, dict(call)])
    assert detail is not None
    assert len(detail["executions"]) == 1


def test_reducer_keeps_two_identical_observations_in_one_call() -> None:
    """Reducer control: twin observations in one report both survive."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    detail = _build_detail_from_report_records(
        [
            _attached_call(
                "a.py::test_x",
                "failed",
                [_crash_row("a.py::test_x"), _crash_row("a.py::test_x")],
            )
        ]
    )
    assert detail is not None
    rows = detail["executions"]
    assert [row["occurrence_id"] for row in rows] == ["a.py::test_x#0", "a.py::test_x#1"]


def test_live_retry_keeps_both_attempts_through_mergers() -> None:
    """Mergers continue occurrence order: fresh == published == reconstructed."""
    from pkcs11_check.core._report_records import _build_detail_from_report_records
    from pkcs11_check.core._unit_details import _group_results_by_file, _merge_attempt_details
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts

    prior = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_entry("x.py::test_t")],
        "executions": [_keyed(_timeout_row("x.py::test_t"), "x.py::test_t#0")],
    }
    fresh = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_entry("x.py::test_t")],
        "executions": [_keyed(_timeout_row("x.py::test_t"), "x.py::test_t#0")],
    }
    merged = _merge_attempt_details(prior, fresh, unit="x.py")
    assert [row["occurrence_id"] for row in merged["executions"]] == [
        "x.py::test_t#0",
        "x.py::test_t#1",
    ]
    grouped = _group_results_by_file(
        [
            FileRunResult("x.py", "failed", 1, 0.1),
            FileRunResult("x.py::test_t", "failed", 1, 0.1),
        ],
        {"x.py": prior, "x.py::test_t": fresh},
    )
    assert [row["occurrence_id"] for row in grouped[0][2]["executions"]] == [
        "x.py::test_t#0",
        "x.py::test_t#1",
    ]
    call = _attached_call("x.py::test_t", "failed", [_timeout_row("x.py::test_t")])
    rebuilt = _build_detail_from_report_records(
        [_unit_marker("x.py", 0), call, _unit_marker("x.py", 1), dict(call)]
    )
    assert rebuilt is not None
    assert [row["occurrence_id"] for row in rebuilt["executions"]] == [
        "x.py::test_t#0",
        "x.py::test_t#1",
    ]
    published = _payload_for([FileRunResult("x.py", "failed", 1, 0.1)], {"x.py": merged})
    unit = _unit(published, "x.py")
    assert [row["occurrence_id"] for row in unit["executions"]] == [
        "x.py::test_t#0",
        "x.py::test_t#1",
    ]
    assert compute_child_subprocess_counts(published["units"]) == (0, 1)


def test_live_retry_reconstruction_matches_through_cache(tmp_path: Path) -> None:
    """Cache-real rebuild agrees with the fresh merged aggregation."""
    from pkcs11_check.core._report_records import (
        _build_per_unit_details_from_record_sources,
        _write_unit_report_record_cache_from_jsonl_paths,
    )

    call = _attached_call("x.py::test_t", "failed", [_timeout_row("x.py::test_t")])
    source = tmp_path / "source.jsonl"
    _write_jsonl(source, [_unit_marker("x.py", 0), call, _unit_marker("x.py", 1), dict(call)])
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps({"units": ["x.py"]}), encoding="utf-8")
    _write_unit_report_record_cache_from_jsonl_paths(state_path, "x.py", [source])
    details = _build_per_unit_details_from_record_sources(
        state_path, units=["x.py"], inline_records_by_unit={}
    )
    assert [row["occurrence_id"] for row in details["x.py"]["executions"]] == [
        "x.py::test_t#0",
        "x.py::test_t#1",
    ]


def test_supplemental_merge_reconciles_same_occurrence() -> None:
    """Supplemental control: same occurrence collapses; keys ride through."""
    from pkcs11_check.core._unit_details import _merge_supplemental_special_details

    row = _keyed(_timeout_row("x.py::test_t"), "x.py::test_t#0")
    other = _keyed(_timeout_row("x.py::test_t"), "x.py::test_t#1")
    merged = _merge_supplemental_special_details(
        {
            "x.py": {
                "counts": {**_counts(), "failed": 1},
                "tests": [_failed_entry("x.py::test_t")],
                "executions": [dict(row)],
            }
        },
        {
            "x.py": {
                "counts": {**_counts(), "failed": 1},
                "tests": [_failed_entry("x.py::test_t")],
                "executions": [dict(row), dict(other)],
            }
        },
    )
    assert [row["occurrence_id"] for row in merged["x.py"]["executions"]] == [
        "x.py::test_t#0",
        "x.py::test_t#1",
    ]


def test_salvage_adds_no_testcase_outcomes(tmp_path: Path) -> None:
    """Merge salvage: D1 evidence publishes with zero added test outcomes."""
    from pkcs11_check.core.merge import merge_shard_dirs

    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    (shard / "report.jsonl").write_text(
        "".join(
            json.dumps(record) + "\n"
            for record in [
                {"$report_type": "SessionStart"},
                _attached_call("a.py::test_x", "failed", []),
                _process_report("probe", "::test_y", -11),
                {"$report_type": "SessionFinish", "exitstatus": 1},
            ]
        ),
        encoding="utf-8",
    )
    merged = merge_shard_dirs([shard], tmp_path / "merged")
    assert sum(len(unit.get("tests", [])) for unit in merged["units"]) == 1
    assert sum(len(unit.get("executions", [])) for unit in merged["units"]) == 1


def _payload_for_with_aliases(results, details, owner_aliases, units=None):
    from pkcs11_check.core._report_writers import _build_isolated_json_payload

    state = FileRunState(
        units=units if units is not None else [r.target for r in results],
        fingerprint="t",
        results=results,
        process_observations=[],
    )
    return _build_isolated_json_payload(
        state, per_unit_details=details, owner_aliases=owner_aliases
    )


def test_absolute_unit_relative_head_passing_probe_stays_quiet(tmp_path) -> None:
    """Tier-2 B2 (auto mode): absolute unit + rootdir-relative child head.

    Production shape: discovery yields absolute unit targets while the
    child reports rootdir-relative node IDs. Owner scope resolves
    through file identity (not raw spelling), so the passing probe row
    lands in its unit with no flag and no phantom unit.
    """
    from pkcs11_check.core._report_records import (
        _build_report_owner_aliases as _build_report_owner_aliases,
    )
    from pkcs11_check.core.collection import CollectedPytestItem

    mod = tmp_path / "pkg" / "test_x.py"
    mod.parent.mkdir(parents=True, exist_ok=True)
    mod.write_text("", encoding="utf-8")
    target = str(mod)
    rel = "pkg/test_x.py::test_ok"
    aliases = _build_report_owner_aliases(
        [target],
        [CollectedPytestItem(nodeid=rel, file_path=target, markers=[])],
        cwd=tmp_path,
    )
    detail = {
        "counts": {**_counts(), "passed": 1},
        "tests": [],
        _LOGICAL_TEST_OUTCOMES: {rel: "passed"},
        "executions": [_ok_row(rel)],
    }
    payload = _payload_for_with_aliases(
        [FileRunResult(target, "passed", 0, 0.1)], {target: detail}, aliases
    )
    assert [unit["target"] for unit in payload["units"]] == [target]
    unit = payload["units"][0]
    assert [ex.get("parent_nodeid") for ex in unit.get("executions", [])] == [rel]
    assert "incomplete" not in unit
    assert payload["summary"]["incomplete"] is False


def test_two_sessions_keep_distinct_execution_records(tmp_path) -> None:
    """Tier-2 #7: execution dedup is session-scoped, not stream-global.

    Two balanced sessions sharing one framing scope with byte-identical
    execution records must BOTH survive the reducer, the hydrator, and
    the publisher (association resets per SessionStart). Within-session
    replay dedup is unaffected (separate control).
    """
    import json

    from pkcs11_check.core._report_records import (
        _build_detail_from_report_records,
        _hydrate_process_observations,
        _write_report_jsonl_from_record_sources,
    )

    start = {"$report_type": "SessionStart"}
    finish = {"$report_type": "SessionFinish", "exitstatus": 0}
    marker = {"$report_type": "IsolatedUnitReport", "target": "a.py", "attempt": 0}
    outer = {
        "$report_type": "ProcessReport",
        "target": "a.py",
        "observation": {"target": "a.py", "status": "timeout", "returncode": 124},
    }

    def session():
        return [dict(start), dict(marker), dict(outer), dict(finish)]

    records = session() + session()

    detail = _build_detail_from_report_records(records)
    assert len(detail.get("executions", [])) == 2

    log = tmp_path / "two_sessions.jsonl"
    log.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    assert len(_hydrate_process_observations([], log)) == 2

    state = tmp_path / "state.json"
    state.write_text(json.dumps({}), encoding="utf-8")
    out = tmp_path / "republished.jsonl"
    _write_report_jsonl_from_record_sources(
        state, units=["a.py"], inline_records_by_unit={"a.py": records}, output_path=out
    )
    repub = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    segments = []
    for record in repub:
        if record.get("$report_type") == "SessionStart":
            segments.append([])
        elif segments:
            segments[-1].append(record)
    assert len(segments) == 2
    for segment in segments:
        assert any(
            record.get("$report_type") == "IsolatedUnitReport"
            and record.get("target") == "a.py"
            and record.get("attempt") == 0
            for record in segment
        ), "each session segment keeps its framing marker"
    # Tier-2 R2: the legacy source-history recovery keeps both outer
    # process reports too (its dedup is likewise session-scoped).
    repub_outers = [
        record
        for record in repub
        if record.get("$report_type") == "ProcessReport" and record.get("target") == "a.py"
    ]
    assert len(repub_outers) == 2
    # Tier-2 R3: the round trip is lossless -- canonical attempts
    # distinguish the rows on replay (a probe that drops them is not
    # a published shape), hydrate keeps both, and republish is a
    # fixed point.
    assert len(_build_detail_from_report_records(repub).get("executions", [])) == 2
    assert len(_hydrate_process_observations([], out)) == 2
    # Tier-2 R4: distinct path + pre-capture -- comparing a file with
    # itself after an in-place overwrite cannot fail (false green).
    first = out.read_text(encoding="utf-8")
    out2 = tmp_path / "republished-again.jsonl"
    _write_report_jsonl_from_record_sources(
        state, units=["a.py"], inline_records_by_unit={"a.py": repub}, output_path=out2
    )
    assert out2.read_text(encoding="utf-8") == first


def _salvage_payload(records, tmp_path, name="case") -> dict:
    import json

    from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified

    log = tmp_path / f"{name}.jsonl"
    out = tmp_path / f"{name}.results.json"
    log.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return postprocess_jsonl_to_unified(log, out)


def _refusal_marker(target: str) -> dict:
    return {
        "$report_type": "IsolatedUnitReport",
        "target": target,
        "attempt": 0,
        "reason": "unprovable-static-skip-count:no-completion",
        "skipped": 0,
    }


def test_salvage_refusal_only_stream_counts_loud(tmp_path) -> None:
    """Tier-2 #2 case A: a refusal-only stream rebuilds the counted unit.

    The marker-derived error testcase must not self-emit a passed unit
    that then suppresses the marker arm (which would strand an error
    testcase in a passed unit with summary.error=0).
    """
    payload = _salvage_payload(
        [
            {"$report_type": "SessionStart"},
            _refusal_marker("a.py"),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
        tmp_path,
        "refusal_only",
    )
    assert payload["summary"].get("error") == 1
    assert len(payload["units"]) == 1
    unit = payload["units"][0]
    assert unit["target"] == "a.py"
    assert unit["status"] == "failed"
    assert unit["returncode"] == 1
    assert unit.get("harness_error") is True
    assert any(t.get("outcome") == "error" for t in unit.get("tests", []))


def test_salvage_test_marker_beside_sibling_report_survives(tmp_path) -> None:
    """Tier-2 #2 case B2: a test-level marker is retained as its own unit.

    The marker's target (`a.py::test_a`) has no ordinary evidence -- the
    ordinary report belongs to a sibling test -- so the file-group match
    must not merge it into the file unit (Task-0 salvage rule).
    """
    payload = _salvage_payload(
        [
            {"$report_type": "SessionStart"},
            _refusal_marker("a.py::test_a"),
            {
                "$report_type": "TestReport",
                "nodeid": "a.py::test_b",
                "when": "call",
                "outcome": "passed",
            },
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
        tmp_path,
        "test_marker_sibling",
    )
    by_target = {unit["target"]: unit for unit in payload["units"]}
    assert by_target["a.py"]["status"] == "passed"
    marker_unit = by_target["a.py::test_a"]
    assert marker_unit["status"] == "failed"
    assert marker_unit.get("harness_error") is True
    assert payload["summary"].get("error") == 1


def test_file_mode_unproven_head_folds_to_collection(tmp_path) -> None:
    """Tier-2 B2 (file mode, no collection): unproven heads never phantom.

    Without collected items no relative head resolves to a proven file,
    so the row folds into `<collection>` instead of emitting a phantom
    unit -- and its passing carrier still explains it (no flag).
    """
    from pkcs11_check.core._report_records import (
        _build_report_owner_aliases as _build_report_owner_aliases,
    )

    mod = tmp_path / "pkg" / "test_x.py"
    mod.parent.mkdir(parents=True, exist_ok=True)
    mod.write_text("", encoding="utf-8")
    target = str(mod)
    rel = "pkg/test_x.py::test_ok"
    aliases = _build_report_owner_aliases([target], (), cwd=tmp_path)
    detail = {
        "counts": {**_counts(), "passed": 1},
        "tests": [],
        _LOGICAL_TEST_OUTCOMES: {rel: "passed"},
        "executions": [_ok_row(rel)],
    }
    payload = _payload_for_with_aliases(
        [FileRunResult(target, "passed", 0, 0.1)], {target: detail}, aliases
    )
    assert sorted(unit["target"] for unit in payload["units"]) == sorted([target, "<collection>"])
    collection = _unit(payload, "<collection>")
    assert [ex.get("parent_nodeid") for ex in collection.get("executions", [])] == [rel]
    assert all("incomplete" not in unit for unit in payload["units"])
    assert payload["summary"]["incomplete"] is False


def test_repeated_file_reports_preserve_occurrences_and_attempts() -> None:
    """One file owns ordered outer observations and independent per-parent stamps."""
    a, b = "a.py::test_a", "a.py::test_b"
    a0 = _keyed(_ok_row(a), f"{a}#4")
    b0 = _keyed(_ok_row(b), f"{b}#9")
    unknown = _keyed(_ok_row(a), "unknown")
    a1 = _keyed(_ok_row(a), f"{a}#0")
    parents = (a, b, a, a, b)
    rows = (a0, b0, unknown, a1, _keyed(_ok_row(b), f"{b}#3"))
    details = {
        a: {"counts": {"passed": 1}, "tests": [_passed_test(a)], "executions": list(rows[:3])},
        b: {"counts": {"passed": 1}, "tests": [_passed_test(b)], "executions": list(rows[3:])},
    }
    outers = [
        {"target": "a.py", "role": "unit", "attempt": 0, "termination": {"kind": "exit"}}
        for _ in range(32)
    ]
    snapshot = json.dumps((details, outers), sort_keys=True)
    results = [FileRunResult(nodeid, "passed", 0, 0.1) for nodeid in (a, b)]
    payload = _payload_for(results, details, units=["a.py"], state_outers=outers)

    assert payload["summary"]["passed"] == 2
    assert payload["summary"]["incomplete"] is False
    (unit,) = payload["units"]
    observations = unit["executions"]
    assert [row["attempt"] for row in observations[:32]] == list(range(32))
    assert all("occurrence_id" not in row for row in observations[:32])
    assert [row["parent_nodeid"] for row in observations[32:]] == list(parents)
    assert [row["occurrence_id"] for row in observations[32:]] == [
        f"{a}#4",
        f"{b}#9",
        "unknown",
        f"{a}#5",
        f"{b}#10",
    ]
    assert [row["attempt"] for row in observations[32:]] == [0, 0, 1, 2, 1]
    assert json.dumps((details, outers), sort_keys=True) == snapshot


@pytest.mark.parametrize("phase", [None, "setup", "finalize", "post_finalize", "other"])
def test_a_probe_that_hung_is_counted_from_its_text(phase: str | None) -> None:
    """In a planned shard the row of the probe is in another unit than its test."""
    from pkcs11_check.core.run_metrics import compute_child_subprocess_counts
    from pkcs11_check.testcases._subprocess_result import _crash_headline

    streams = {"stdout": "", "stderr": "", "context": "C_Digest"}
    said = _crash_headline("timeout", rc=-9, termination={}, crash_phase=phase, **streams)
    failed = {"nodeid": "test_a.py::test_x", "outcome": "failed", "longrepr": said}
    assert compute_child_subprocess_counts([{"tests": [failed]}]) == (0, 1)
