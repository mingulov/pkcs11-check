"""Dropped-execution restore (A#4): shared RED fixtures for both builders."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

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
) -> dict[str, Any]:
    state = FileRunState(
        units=units if units is not None else [r.target for r in results],
        fingerprint="t",
        results=results,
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
    """Same landing, but a failed `x.py::test_x` explains the row: no flag."""
    detail = {
        "counts": {**_counts(), "failed": 1},
        "tests": [_failed_test("x.py::test_x")],
        "executions": [_crash_row("::test_x")],
    }
    payload = _payload_for([FileRunResult("x.py", "failed", 1, 0.1)], {"x.py": detail})
    unit = _unit(payload, "x.py")
    assert any(ex.get("parent_nodeid") == "::test_x" for ex in unit.get("executions", []))
    assert "incomplete" not in unit


def test_owner_without_result_gets_zero_count_unit() -> None:
    """`::test_x` under details["x.py"] with NO result → D1 zero-count unit."""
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


def test_success_row_alone_never_flags() -> None:
    """A lone success row is complete evidence: retained, never flags."""
    detail = {
        "counts": {**_counts(), "passed": 1},
        "tests": [_passed_test("x.py::test_ok")],
        "executions": [_ok_row("::test_x")],
    }
    payload = _payload_for([FileRunResult("x.py", "passed", 0, 0.1)], {"x.py": detail})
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


def test_unexplained_execution_flags_orphans_only() -> None:
    """D1a: non-OK rows without a failed match flag; successes never do."""
    from pkcs11_check.core._report_records import unit_has_unexplained_execution

    crash = _crash_row("::test_x")
    assert unit_has_unexplained_execution([crash], set(), "x.py") is True
    assert unit_has_unexplained_execution([crash], {"x.py::test_x"}, "x.py") is False
    assert unit_has_unexplained_execution([_ok_row("::test_x")], set(), "x.py") is False
    assert (
        unit_has_unexplained_execution([_crash_row(None)], {"x.py::test_x"}, "x.py", d1_unit=False)
        is False
    )
    assert (
        unit_has_unexplained_execution([_crash_row(None)], {"x.py::test_x"}, "x.py", d1_unit=True)
        is True
    )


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
