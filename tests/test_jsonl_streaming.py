"""Characterization (golden) tests for the report.jsonl readers.

These tests pin the EXACT current output of the report.jsonl readers so any
rewrite is provably byte-identical - same records, same aggregation, same order.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.core import _report_records as report_records_mod
from pkcs11_check.core import file_runner as file_runner_mod
from pkcs11_check.core._crash_classify import _analyze_report_jsonl
from pkcs11_check.core._report_records import (
    _build_per_unit_details_from_record_sources,
    _seed_missing_report_record_caches_from_jsonl,
    _write_report_jsonl_from_record_sources,
)
from pkcs11_check.core._report_writers import _build_isolated_json_payload
from pkcs11_check.core._run_units import FileRunResult, FileRunState
from pkcs11_check.core.file_runner import (
    _extract_unit_report_records_from_jsonl,
    _load_report_log_records,
    extract_coverage_from_jsonl,
    extract_quality_report_records_from_jsonl,
    postprocess_jsonl_to_unified,
)
from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.report.__main__ import crashes_from_results

# Two CoverageReports (to exercise union/sum), four TestReports (varied outcomes
# + an rv_trace user_property), a SelectionReport, and session bookends.
_FIXTURE_RECORDS: list[dict] = [
    {"$report_type": "SessionStart", "pytest_version": "9.0.2"},
    {
        "$report_type": "CoverageReport",
        "function_coverage": {
            "available": 68,
            "called_names": ["C_A", "C_B"],
            "called_counts": {"C_A": 2, "C_B": 3},
            "ok_counts": {"C_A": 1, "C_B": 2},
            "bootstrap_counts": {"C_Initialize": 1},
            "module_session_health": {"checks": 1, "duration_s": 0.25},
            "uncalled_names": ["C_X", "C_Y"],
        },
        "mechanism_coverage": {
            "available_names": ["M1", "M2"],
            "advertised_names": ["M1", "M2"],
            "selected_names": ["M1"],
            "selection_rejected_names": ["M2"],
            "attempted_names": ["M1"],
            "invoked_names": ["M1"],
            "invoked_counts": {"M1": 5},
            "not_invoked_names": ["M2"],
            "invoked_detail": ["D1"],
            "invoked_detail_counts": {"D1": 1},
            "accepted_names": ["M1"],
            "rejected_cleanly_names": [],
            "skipped_by_capability_names": [],
            "crashed_names": [],
            "timeout_names": [],
        },
    },
    {
        "$report_type": "CoverageReport",
        "function_coverage": {
            "available": 68,
            "called_names": ["C_B", "C_Z"],
            "called_counts": {"C_B": 1, "C_Z": 4},
            "ok_counts": {"C_B": 1, "C_Z": 3},
            "bootstrap_counts": {"C_GetSlotList": 2},
            "module_session_health": {"checks": 2, "duration_s": 0.5},
            "uncalled_names": ["C_Y"],
        },
        "mechanism_coverage": {
            "available_names": ["M2", "M3"],
            "advertised_names": ["M2", "M3"],
            "selected_names": ["M2"],
            "selection_rejected_names": [],
            "attempted_names": ["M2"],
            "invoked_names": ["M2"],
            "invoked_counts": {"M2": 7},
            "invoked_detail": ["D2"],
            "invoked_detail_counts": {"D2": 2},
            "accepted_names": [],
            "rejected_cleanly_names": ["M2"],
            "skipped_by_capability_names": [],
            "crashed_names": [],
            "timeout_names": [],
        },
    },
    {"$report_type": "TestReport", "nodeid": "t.py::test_a", "when": "setup", "outcome": "passed"},
    {
        "$report_type": "TestReport",
        "nodeid": "t.py::test_a",
        "when": "call",
        "outcome": "passed",
        "duration": 0.1,
        "user_properties": [["pkcs11_rv_trace", [{"fn": "C_Encrypt", "rv": 0}]]],
    },
    {
        "$report_type": "TestReport",
        "nodeid": "t.py::test_a",
        "when": "teardown",
        "outcome": "passed",
    },
    {"$report_type": "TestReport", "nodeid": "t.py::test_b", "when": "call", "outcome": "failed"},
    {"$report_type": "SelectionReport", "deselected": ["t.py::test_c"]},
    {"$report_type": "SessionFinish", "exitstatus": 1},
]


def _write_fixture(tmp_path: Path) -> Path:
    p = tmp_path / "report.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in _FIXTURE_RECORDS), encoding="utf-8")
    return p


def _write_jsonl(path: Path, records: list[dict[str, object]]) -> None:
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")


def test_load_report_log_records_returns_all_dicts(tmp_path: Path) -> None:
    recs = _load_report_log_records(_write_fixture(tmp_path))
    assert recs == _FIXTURE_RECORDS


def test_load_report_log_records_missing_file_is_empty(tmp_path: Path) -> None:
    assert _load_report_log_records(tmp_path / "nope.jsonl") == []


@pytest.mark.parametrize(
    ("finish", "expected"),
    [
        ({"$report_type": "SessionFinish", "exitstatus": 1}, 1),
        ({"$report_type": "SessionFinish", "exitstatus": 5}, 5),
        ({"$report_type": "SessionFinish", "exitstatus": 0}, 0),
        ({"$report_type": "SessionFinish", "exitstatus": True}, None),
        ({"$report_type": "SessionFinish", "exitstatus": "1"}, None),
    ],
)
def test_analyze_report_jsonl_exposes_only_one_valid_session_exitstatus(
    tmp_path: Path, finish: dict[str, object], expected: int | None
) -> None:
    path = tmp_path / "report.jsonl"
    _write_jsonl(path, [{"$report_type": "SessionStart"}, finish])

    _detail, _culprit, _completed, exitstatus = _analyze_report_jsonl(path)

    assert exitstatus == expected


@pytest.mark.parametrize(
    "records",
    [
        [
            {"$report_type": "SessionStart"},
            {"$report_type": "SessionFinish", "exitstatus": 0},
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
        [
            {"$report_type": "SessionStart"},
            {"$report_type": "SessionStart"},
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
        [
            {"$report_type": "SessionFinish", "exitstatus": 0},
            {"$report_type": "SessionStart"},
        ],
    ],
)
def test_analyze_report_jsonl_rejects_invalid_session_pairing(
    tmp_path: Path, records: list[dict[str, object]]
) -> None:
    path = tmp_path / "report.jsonl"
    _write_jsonl(path, records)

    _detail, _culprit, _completed, exitstatus = _analyze_report_jsonl(path)

    assert exitstatus is None


def test_postprocess_jsonl_requires_every_concatenated_session_to_finish(
    tmp_path: Path,
) -> None:
    path = tmp_path / "report.jsonl"
    _write_jsonl(
        path,
        [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": "a.py::test_a",
                "when": "call",
                "outcome": "passed",
            },
            {"$report_type": "SessionStart"},
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )

    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    assert payload["summary"]["incomplete"] is True
    assert payload["units"][0]["incomplete"] is True


def test_postprocess_jsonl_routes_finalize_teardown_to_lifecycle_unit(tmp_path: Path) -> None:
    """The synthetic C_Finalize record is session lifecycle, not a file (F15)."""
    path = tmp_path / "report.jsonl"
    _write_jsonl(
        path,
        [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": "a.py::test_a",
                "when": "call",
                "outcome": "passed",
            },
            {
                "$report_type": "TeardownFinalize",
                "rv": 7,
                "rv_name": "CKR_FUNCTION_FAILED",
            },
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )

    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    targets = [unit["target"] for unit in payload["units"]]
    assert "C_Finalize" not in targets
    lifecycle = [unit for unit in payload["units"] if unit["target"] == "<lifecycle>"]
    assert len(lifecycle) == 1
    assert lifecycle[0]["status"] == "failed"
    assert lifecycle[0]["counts"]["error"] == 1
    assert payload["summary"]["error"] == 1


def test_postprocess_jsonl_accepts_concatenated_complete_sessions(tmp_path: Path) -> None:
    path = tmp_path / "report.jsonl"
    _write_jsonl(
        path,
        [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": "a.py::test_a",
                "when": "call",
                "outcome": "passed",
            },
            {"$report_type": "SessionFinish", "exitstatus": 0},
            {"$report_type": "SessionStart"},
            {"$report_type": "SessionFinish", "exitstatus": 1},
        ],
    )

    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    assert payload["summary"]["incomplete"] is False
    assert "incomplete" not in payload["units"][0]


@pytest.mark.parametrize(
    "bad_line",
    [
        '{"truncated":',
        "[1, 2, 3]",
        json.dumps({}),
        json.dumps({"$report_type": "TestReport"}),
    ],
)
def test_postprocess_jsonl_marks_malformed_middle_record_incomplete(
    tmp_path: Path, bad_line: str
) -> None:
    path = tmp_path / "report.jsonl"
    path.write_text(
        "\n".join(
            [
                json.dumps({"$report_type": "SessionStart"}),
                json.dumps(
                    {
                        "$report_type": "TestReport",
                        "nodeid": "a.py::test_a",
                        "when": "call",
                        "outcome": "passed",
                    }
                ),
                bad_line,
                json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    assert payload["summary"]["incomplete"] is True
    assert payload["units"][0]["incomplete"] is True


def test_extract_unit_report_records_streams_without_load_all(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    p = tmp_path / "report.jsonl"
    records = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": "a.py::test_one",
            "when": "call",
            "outcome": "passed",
        },
        {
            "$report_type": "CoverageReport",
            "function_coverage": {"called_names": ["C_Initialize"]},
        },
        {
            "$report_type": "TestReport",
            "nodeid": "b.py::test_two",
            "when": "call",
            "outcome": "failed",
        },
        {"$report_type": "SessionFinish"},
    ]
    p.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")

    def _load_all_forbidden(_path: Path) -> list[dict[str, object]]:
        pytest.fail("_extract_unit_report_records_from_jsonl must stream records")

    monkeypatch.setattr(file_runner_mod, "_load_report_log_records", _load_all_forbidden)
    monkeypatch.setattr(report_records_mod, "_load_report_log_records", _load_all_forbidden)

    assert _extract_unit_report_records_from_jsonl(
        p,
        candidate_targets={"a.py", "b.py"},
    ) == {
        "a.py": records[:3],
        "b.py": records[3:],
    }


def test_quality_records_keep_only_test_and_selection_reports(tmp_path: Path) -> None:
    recs = extract_quality_report_records_from_jsonl(_write_fixture(tmp_path))
    types = [r.get("$report_type") for r in recs]
    assert types == ["TestReport", "TestReport", "TestReport", "TestReport", "SelectionReport"]
    # Records are projected to the fields build_quality_audit reads: the heavy
    # unused fields (rv-trace user_properties, timings) are dropped, the used
    # ones preserved.
    assert all("user_properties" not in r for r in recs)
    assert all("duration" not in r for r in recs)
    call_rec = next(r for r in recs if r.get("when") == "call" and r.get("outcome") == "passed")
    assert call_rec == {
        "$report_type": "TestReport",
        "nodeid": "t.py::test_a",
        "when": "call",
        "outcome": "passed",
    }


def test_slim_records_yield_identical_quality_audit(tmp_path: Path) -> None:
    """Projecting records must not change build_quality_audit's output."""
    from pkcs11_check.core.quality_audit import build_quality_audit

    full = [r for r in _FIXTURE_RECORDS if r["$report_type"] in {"TestReport", "SelectionReport"}]
    slim = extract_quality_report_records_from_jsonl(_write_fixture(tmp_path))
    results = {"summary": {"passed": 1, "failed": 1}, "units": []}
    assert build_quality_audit(results=results, report_log_records=slim) == build_quality_audit(
        results=results, report_log_records=full
    )


def test_coverage_merges_two_reports_exactly(tmp_path: Path) -> None:
    cov = extract_coverage_from_jsonl(_write_fixture(tmp_path))
    assert cov == {
        "function_coverage": {
            "available": 68,
            "called": 3,
            "called_names": ["C_A", "C_B", "C_Z"],
            "called_counts": {"C_A": 2, "C_B": 4, "C_Z": 4},
            "ok_counts": {"C_A": 1, "C_B": 3, "C_Z": 3},
            "ok_counts_measured": True,
            "ok_counts_measured_names": ["C_A", "C_B", "C_Z"],
            "ok_counts_measured_claims": {},
            "bootstrap_counts": {"C_Initialize": 1, "C_GetSlotList": 2},
            "module_session_health": {"checks": 3, "duration_s": 0.75},
            "uncalled_names": ["C_X", "C_Y"],
        },
        "mechanism_coverage": {
            "available": 3,
            "available_names": ["M1", "M2", "M3"],
            "advertised_names": ["M1", "M2", "M3"],
            "selected_names": ["M1", "M2"],
            "selection_rejected_names": ["M2"],
            "attempted_names": ["M1", "M2"],
            "invoked": 2,
            "invoked_names": ["M1", "M2"],
            "invoked_counts": {"M1": 5, "M2": 7},
            "not_invoked": 1,
            "not_invoked_names": ["M3"],
            "invoked_detail": ["D1", "D2"],
            "invoked_detail_counts": {"D1": 1, "D2": 2},
            "accepted_names": ["M1"],
            "rejected_cleanly_names": ["M2"],
            "skipped_by_capability_names": [],
            "crashed_names": [],
            "timeout_names": [],
        },
    }


def test_coverage_none_when_no_coverage_report(tmp_path: Path) -> None:
    p = tmp_path / "r.jsonl"
    p.write_text(json.dumps({"$report_type": "TestReport", "nodeid": "x"}) + "\n", encoding="utf-8")
    assert extract_coverage_from_jsonl(p) is None


def test_coverage_missing_file_is_none(tmp_path: Path) -> None:
    assert extract_coverage_from_jsonl(tmp_path / "nope.jsonl") is None


def test_jsonl_salvages_process_and_passing_probe_executions_in_order(tmp_path: Path) -> None:
    outer = build_process_observation("a.py", "unit", 0, -1073741819, platform="win32")
    probe_one = build_process_observation("probe-one", "probe", 0, 0)
    probe_two = build_process_observation("probe-two", "probe", 0, -9)
    probe_one["parent_nodeid"] = "a.py::test_pass"
    probe_two["parent_nodeid"] = "a.py::test_pass"
    records = [
        {"$report_type": "ProcessReport", "target": "a.py", "observation": outer},
        {
            "$report_type": "TestReport",
            "nodeid": "a.py::test_pass",
            "when": "call",
            "outcome": "passed",
            "user_properties": [
                [
                    "pkcs11_process_observations",
                    [probe_one, probe_two],
                ]
            ],
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    path = tmp_path / "report.jsonl"
    _write_jsonl(path, records)

    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    executions = payload["units"][0]["executions"]
    assert [execution["target"] for execution in executions] == [
        "a.py",
        "probe-one",
        "probe-two",
    ]
    assert [execution["attempt"] for execution in executions] == [0, 0, 0]
    assert executions[0]["termination"]["windows_status"] == 0xC0000005
    assert payload["units"][0]["counts"]["passed"] == 1


def test_jsonl_execution_duplicates_keep_first_position_and_increment_attempts(
    tmp_path: Path,
) -> None:
    first = build_process_observation("a.py", "unit", 0, -9)
    duplicate = dict(first)
    later = build_process_observation("a.py", "unit", 1, 0)
    records = [
        {"$report_type": "ProcessReport", "target": "a.py", "observation": first},
        {"$report_type": "ProcessReport", "target": "a.py", "observation": duplicate},
        {"$report_type": "ProcessReport", "target": "a.py", "observation": later},
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    path = tmp_path / "report.jsonl"
    _write_jsonl(path, records)

    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    executions = payload["units"][0]["executions"]
    assert len(executions) == 2
    assert [execution["attempt"] for execution in executions] == [0, 1]
    assert [execution["termination"]["raw_code"] for execution in executions] == [-9, 0]


def test_jsonl_keeps_identical_probe_observations_from_one_test_report(tmp_path: Path) -> None:
    probe = build_process_observation("probe", "probe", 0, -9)
    probe["parent_nodeid"] = "a.py::test_pass"
    call = {
        "$report_type": "TestReport",
        "nodeid": "a.py::test_pass",
        "when": "call",
        "outcome": "passed",
        "user_properties": [
            [
                "pkcs11_process_observations",
                [probe, dict(probe)],
            ]
        ],
    }
    path = tmp_path / "report.jsonl"
    _write_jsonl(path, [call, {"$report_type": "SessionFinish", "exitstatus": 0}])

    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    executions = payload["units"][0]["executions"]
    assert len(executions) == 2
    assert [execution["attempt"] for execution in executions] == [0, 1]


def test_resume_rebuild_keeps_prior_records_before_new_records(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    old = {
        "$report_type": "TestReport",
        "nodeid": "old.py::test_old",
        "when": "call",
        "outcome": "passed",
    }
    new = {
        "$report_type": "TestReport",
        "nodeid": "new.py::test_new",
        "when": "call",
        "outcome": "passed",
    }
    report_path = tmp_path / "report.jsonl"
    _write_jsonl(report_path, [old, {"$report_type": "SessionFinish", "exitstatus": 0}])

    _seed_missing_report_record_caches_from_jsonl(
        state_file,
        report_path,
        candidate_targets={"old.py", "new.py"},
    )
    assert _write_report_jsonl_from_record_sources(
        state_file,
        units=["old.py", "new.py"],
        inline_records_by_unit={"new.py": [new]},
        output_path=report_path,
    )

    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    assert [record.get("nodeid") for record in records if record.get("nodeid")] == [
        "old.py::test_old",
        "new.py::test_new",
    ]


def _provenance(version: str) -> dict[str, object]:
    return {
        "$report_type": "ProvenanceReport",
        "framework": {"version": version, "dirty": False, "source": "env"},
    }


def _provenance_versions(path: Path) -> list[str]:
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [
        str(record["framework"]["version"])
        for record in records
        if record.get("$report_type") == "ProvenanceReport"
    ]


def test_write_merged_jsonl_appends_parent_provenance_once(tmp_path: Path) -> None:
    """No shard provenance + parent record => exactly one, the parent's (F4)."""
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    call = {
        "$report_type": "TestReport",
        "nodeid": "a.py::test_a",
        "when": "call",
        "outcome": "passed",
    }

    assert _write_report_jsonl_from_record_sources(
        state_file,
        units=["a.py"],
        inline_records_by_unit={"a.py": [call]},
        output_path=report_path,
        provenance_record=_provenance("parent-1.0"),
    )

    assert _provenance_versions(report_path) == ["parent-1.0"]


@pytest.mark.parametrize("own", [True, False], ids=["with-record", "without"])
def test_write_merged_jsonl_has_one_provenance_record(tmp_path: Path, own: bool) -> None:
    """The record of the run replaces older ones of the shards; without it the first one stays.

    A resume reads the report of the earlier run back into the shards, with its record.
    """
    report_path = tmp_path / "report.jsonl"
    call = {"$report_type": "TestReport", "nodeid": "a.py::t", "when": "call", "outcome": "passed"}

    assert _write_report_jsonl_from_record_sources(
        tmp_path / "state.json",
        units=["a.py", "b.py"],
        inline_records_by_unit={
            "a.py": [call, _provenance("first-1.0")],
            "b.py": [_provenance("second-2.0")],
        },
        output_path=report_path,
        provenance_record=_provenance("parent-1.0") if own else None,
    )

    assert _provenance_versions(report_path) == ["parent-1.0" if own else "first-1.0"]


def test_write_merged_jsonl_without_provenance_record_is_unchanged(tmp_path: Path) -> None:
    """Default None appends nothing (non-isolated keeps the plugin's own) (F4)."""
    state_file = tmp_path / "state.json"
    report_path = tmp_path / "report.jsonl"
    call = {
        "$report_type": "TestReport",
        "nodeid": "a.py::test_a",
        "when": "call",
        "outcome": "passed",
    }

    assert _write_report_jsonl_from_record_sources(
        state_file,
        units=["a.py"],
        inline_records_by_unit={"a.py": [call]},
        output_path=report_path,
    )

    assert _provenance_versions(report_path) == []


def test_resume_saved_process_history_is_ordered_and_not_duplicated(tmp_path: Path) -> None:
    old = build_process_observation("a.py", "unit", 0, -11)
    new = build_process_observation("a.py", "retry", 0, -9)
    old_process = {"$report_type": "ProcessReport", "target": "a.py", "observation": old}
    old_call = {
        "$report_type": "TestReport",
        "nodeid": "a.py::test_old",
        "when": "call",
        "outcome": "passed",
    }
    new_call = {
        "$report_type": "TestReport",
        "nodeid": "a.py::test_new",
        "when": "call",
        "outcome": "passed",
    }
    state = FileRunState(
        units=["a.py"],
        fingerprint="",
        results=[
            FileRunResult("a.py", "crashed", 9, 0.1),
        ],
        process_observations=[old, new],
    )
    state_path = tmp_path / "state.json"
    state_path.write_text(
        json.dumps(
            {
                "units": state.units,
                "fingerprint": state.fingerprint,
                "results": [result.__dict__ for result in state.results],
                "process_observations": state.process_observations,
            }
        ),
        encoding="utf-8",
    )
    report_path = tmp_path / "report.jsonl"
    _write_jsonl(report_path, [old_process, old_call])

    _seed_missing_report_record_caches_from_jsonl(
        state_path,
        report_path,
        candidate_targets=set(state.units),
    )
    assert _write_report_jsonl_from_record_sources(
        state_path,
        units=state.units,
        inline_records_by_unit={"a.py": [new_call]},
        output_path=report_path,
    )

    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    process_observations = [
        record["observation"] for record in records if record["$report_type"] == "ProcessReport"
    ]
    assert [observation["role"] for observation in process_observations] == ["unit", "retry"]

    details = _build_per_unit_details_from_record_sources(
        state_path,
        units=state.units,
        inline_records_by_unit={"a.py": [new_call]},
    )
    payload = _build_isolated_json_payload(state, per_unit_details=details)
    executions = [
        execution for unit in payload["units"] for execution in unit.get("executions", [])
    ]
    assert [execution["role"] for execution in executions] == ["unit", "retry"]


def test_resume_partial_process_history_keeps_cache_before_new_unit_state(
    tmp_path: Path,
) -> None:
    old_zero = build_process_observation("old.py", "unit", 0, -11)
    old_one = dict(old_zero, attempt=1)
    new_zero = build_process_observation("new.py", "unit", 0, -11)
    state = FileRunState(
        units=["old.py", "new.py"],
        fingerprint="",
        results=[
            FileRunResult("old.py", "crashed", 11, 0.1),
            FileRunResult("new.py", "crashed", 11, 0.1),
        ],
        process_observations=[old_zero, new_zero],
        process_observations_complete=False,
    )
    state_path = tmp_path / "state.json"
    state_path.write_text(
        json.dumps(
            {
                "units": state.units,
                "fingerprint": state.fingerprint,
                "results": [result.__dict__ for result in state.results],
                "process_observations": state.process_observations,
            }
        ),
        encoding="utf-8",
    )
    old_records = [
        {"$report_type": "ProcessReport", "target": "old.py", "observation": old_zero},
        {"$report_type": "ProcessReport", "target": "old.py", "observation": old_one},
        {"$report_type": "SessionFinish", "exitstatus": 1},
    ]
    report_path = tmp_path / "report.jsonl"
    _write_jsonl(report_path, old_records)
    _seed_missing_report_record_caches_from_jsonl(
        state_path,
        report_path,
        candidate_targets=set(state.units),
    )

    assert _write_report_jsonl_from_record_sources(
        state_path,
        units=state.units,
        inline_records_by_unit={},
        output_path=report_path,
    )
    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    process_pairs = [
        (record["observation"]["target"], record["observation"]["attempt"])
        for record in records
        if record["$report_type"] == "ProcessReport"
    ]
    assert process_pairs == [("old.py", 0), ("old.py", 1), ("new.py", 0)]

    details = _build_per_unit_details_from_record_sources(
        state_path,
        units=state.units,
        inline_records_by_unit={},
    )
    payload = _build_isolated_json_payload(state, per_unit_details=details)
    execution_pairs = [
        (execution["target"], execution["attempt"])
        for unit in payload["units"]
        for execution in unit.get("executions", [])
    ]
    assert execution_pairs == [("old.py", 0), ("old.py", 1), ("new.py", 0)]


def test_resume_same_unit_state_and_cache_keep_attempt_multiplicity(tmp_path: Path) -> None:
    old_zero = build_process_observation("a.py", "unit", 0, -11)
    old_one = dict(old_zero, attempt=1)
    state = FileRunState(
        units=["a.py"],
        fingerprint="",
        results=[FileRunResult("a.py", "crashed", 11, 0.1)],
        process_observations=[old_zero],
        process_observations_complete=False,
    )
    state_path = tmp_path / "state.json"
    state_path.write_text(
        json.dumps(
            {
                "units": state.units,
                "fingerprint": state.fingerprint,
                "results": [result.__dict__ for result in state.results],
                "process_observations": state.process_observations,
            }
        ),
        encoding="utf-8",
    )
    report_path = tmp_path / "report.jsonl"
    _write_jsonl(
        report_path,
        [
            {"$report_type": "ProcessReport", "target": "a.py", "observation": old_zero},
            {"$report_type": "ProcessReport", "target": "a.py", "observation": old_one},
        ],
    )
    _seed_missing_report_record_caches_from_jsonl(
        state_path,
        report_path,
        candidate_targets=set(state.units),
    )

    assert _write_report_jsonl_from_record_sources(
        state_path,
        units=state.units,
        inline_records_by_unit={},
        output_path=report_path,
    )
    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    process_records = [record for record in records if record["$report_type"] == "ProcessReport"]
    assert [record["observation"]["attempt"] for record in process_records] == [0, 1]
    assert [record for record in records if record["$report_type"] == "IsolatedUnitReport"] == [
        {"$report_type": "IsolatedUnitReport", "target": "a.py", "attempt": 0}
    ]

    details = _build_per_unit_details_from_record_sources(
        state_path,
        units=state.units,
        inline_records_by_unit={},
    )
    payload = _build_isolated_json_payload(state, per_unit_details=details)
    assert [execution["attempt"] for execution in payload["units"][0].get("executions", [])] == [
        0,
        1,
    ]


def test_incomplete_cache_attempt_is_reconciled_with_saved_state_attempt(
    tmp_path: Path,
) -> None:
    """Same content under renumbered attempts is ONE occurrence (Task 3).

    Contract change (same class as test_reconcile_collapses_renumbered_overlap):
    reconciliation keys exclude the volatile attempt number, so the cached
    attempt-1 row and the saved attempt-0 row collapse instead of publishing
    a phantom second occurrence. Republish/hydrate is a fixed point.
    """
    state_observation = build_process_observation("a.py", "unit", 0, -11)
    cached_observation = dict(state_observation, attempt=1)
    state_path = tmp_path / "state.json"
    state_path.write_text(
        json.dumps(
            {
                "units": ["a.py"],
                "fingerprint": "",
                "results": [FileRunResult("a.py", "crashed", 11, 0.1).__dict__],
                "process_observations": [state_observation],
            }
        ),
        encoding="utf-8",
    )
    report_path = tmp_path / "report.jsonl"
    _write_jsonl(
        report_path,
        [{"$report_type": "ProcessReport", "target": "a.py", "observation": cached_observation}],
    )
    _seed_missing_report_record_caches_from_jsonl(
        state_path,
        report_path,
        candidate_targets={"a.py"},
    )

    assert _write_report_jsonl_from_record_sources(
        state_path,
        units=["a.py"],
        inline_records_by_unit={},
        output_path=report_path,
    )
    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    process_records = [record for record in records if record["$report_type"] == "ProcessReport"]
    assert [record["observation"]["attempt"] for record in process_records] == [0]
    assert [record for record in records if record["$report_type"] == "IsolatedUnitReport"] == [
        {"$report_type": "IsolatedUnitReport", "target": "a.py", "attempt": 0}
    ]

    details = _build_per_unit_details_from_record_sources(
        state_path,
        units=["a.py"],
        inline_records_by_unit={},
    )
    payload = _build_isolated_json_payload(
        FileRunState(
            units=["a.py"],
            fingerprint="",
            results=[FileRunResult("a.py", "crashed", 11, 0.1)],
            process_observations=[state_observation],
            process_observations_complete=False,
        ),
        per_unit_details=details,
    )
    assert [execution["attempt"] for execution in payload["units"][0]["executions"]] == [0]


def test_reconcile_collapses_renumbered_overlap() -> None:
    """Same content under different attempts is one occurrence: overlap, not two."""
    cached = build_process_observation("a.py", "unit", 1, -11)
    saved = build_process_observation("a.py", "unit", 0, -11)

    reconciled = report_records_mod._reconcile_process_observations([cached], [saved])

    assert [observation["attempt"] for observation in reconciled] == [1]


def test_reconcile_preserves_distinct_content_in_order() -> None:
    """Multiset union keeps content-distinct rows in cached-then-saved order."""
    cached = build_process_observation("a.py", "unit", 1, -11)
    saved = build_process_observation("a.py", "unit", 0, -9)

    reconciled = report_records_mod._reconcile_process_observations([cached], [saved])

    assert [(o["attempt"], o["termination"]["raw_code"]) for o in reconciled] == [
        (1, -11),
        (0, -9),
    ]


@pytest.mark.parametrize("complete", [False, True])
def test_nested_execution_uses_parent_file_and_discards_empty_parent(
    complete: bool, tmp_path: Path
) -> None:
    valid = build_process_observation("probe-valid", "probe", 0, 0, parent_nodeid="a.py::test_a")
    foreign = build_process_observation(
        "probe-foreign", "probe", 0, 0, parent_nodeid="b.py::test_b"
    )
    empty = build_process_observation("probe-empty", "probe", 0, 0, parent_nodeid=" ")
    missing = build_process_observation("probe-missing", "probe", 0, 0)
    state = FileRunState(
        units=["a.py", "b.py"],
        fingerprint="",
        results=[
            FileRunResult("a.py", "passed", 0, 0.1),
            FileRunResult("b.py", "passed", 0, 0.1),
        ],
        process_observations=[],
        process_observations_complete=complete,
    )
    details = {
        "a.py::test_a": {
            "counts": {"passed": 1},
            "tests": [],
            "executions": [foreign, empty, missing, valid],
        }
    }

    payload = _build_isolated_json_payload(state, per_unit_details=details)
    executions_by_unit = {
        unit["target"]: [execution["target"] for execution in unit.get("executions", [])]
        for unit in payload["units"]
    }
    assert executions_by_unit["a.py"] == ["probe-valid"]
    assert executions_by_unit["b.py"] == ["probe-foreign"]
    assert set(executions_by_unit) == {"a.py", "b.py"}
    assert sorted(target for targets in executions_by_unit.values() for target in targets) == [
        "probe-foreign",
        "probe-valid",
    ]

    call = {
        "$report_type": "TestReport",
        "nodeid": "a.py::test_a",
        "when": "call",
        "outcome": "passed",
        "user_properties": [
            [
                "pkcs11_process_observations",
                [foreign, empty, missing, valid],
            ]
        ],
    }
    path = tmp_path / "report.jsonl"
    _write_jsonl(path, [call, {"$report_type": "SessionFinish", "exitstatus": 0}])
    plain_payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")
    plain_executions = {
        unit["target"]: [execution["target"] for execution in unit.get("executions", [])]
        for unit in plain_payload["units"]
    }
    assert plain_executions["a.py"] == ["probe-valid"]
    assert plain_executions["b.py"] == ["probe-foreign"]
    assert "probe-empty" not in plain_executions
    assert "probe-missing" not in plain_executions
    assert set(plain_executions) == {"a.py", "b.py"}
    assert sorted(target for targets in plain_executions.values() for target in targets) == [
        "probe-foreign",
        "probe-valid",
    ]


def test_complete_state_ignores_shuffled_cache_process_reports(tmp_path: Path) -> None:
    old = build_process_observation("old.py", "unit", 0, -11)
    new = build_process_observation("new.py", "unit", 0, -9)
    state = FileRunState(
        units=["old.py", "new.py"],
        fingerprint="",
        results=[
            FileRunResult("old.py", "crashed", 11, 0.1),
            FileRunResult("new.py", "crashed", 9, 0.1),
        ],
        process_observations=[old, new],
    )
    state_path = tmp_path / "state.json"
    state_path.write_text(
        json.dumps(
            {
                "units": state.units,
                "fingerprint": state.fingerprint,
                "results": [result.__dict__ for result in state.results],
                "process_observations": state.process_observations,
                "process_observations_complete": True,
            }
        ),
        encoding="utf-8",
    )
    report_path = tmp_path / "report.jsonl"
    _write_jsonl(
        report_path,
        [
            {"$report_type": "ProcessReport", "target": "new.py", "observation": new},
            {"$report_type": "ProcessReport", "target": "old.py", "observation": old},
        ],
    )
    _seed_missing_report_record_caches_from_jsonl(
        state_path,
        report_path,
        candidate_targets=set(state.units),
    )

    assert _write_report_jsonl_from_record_sources(
        state_path,
        units=["new.py", "old.py"],
        inline_records_by_unit={},
        output_path=report_path,
    )
    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    process_records = [record for record in records if record["$report_type"] == "ProcessReport"]
    assert [record["observation"]["target"] for record in process_records] == ["old.py", "new.py"]
    assert [record for record in records if record["$report_type"] == "IsolatedUnitReport"] == [
        {"$report_type": "IsolatedUnitReport", "target": "new.py", "attempt": 0},
        {"$report_type": "IsolatedUnitReport", "target": "old.py", "attempt": 0},
    ]

    details = _build_per_unit_details_from_record_sources(
        state_path,
        units=state.units,
        inline_records_by_unit={},
    )
    payload = _build_isolated_json_payload(state, per_unit_details=details)
    assert [
        execution["target"] for unit in payload["units"] for execution in unit.get("executions", [])
    ] == ["old.py", "new.py"]


def test_incomplete_legacy_jsonl_appends_unmatched_saved_process_history(tmp_path: Path) -> None:
    exit_observation = build_process_observation("a.py", "unit", 0, 0)
    signal_observation = build_process_observation("a.py", "unit", 1, -11, platform="linux")
    timeout_observation = build_process_observation("a.py", "unit", 2, None, timed_out=True)
    state_path = tmp_path / "state.json"
    state_path.write_text(
        json.dumps(
            {
                "units": ["a.py"],
                "fingerprint": "",
                "results": [],
                "process_observations": [exit_observation, timeout_observation],
            }
        ),
        encoding="utf-8",
    )
    source_records = [
        {"$report_type": "ProcessReport", "target": "a.py", "observation": exit_observation},
        {"$report_type": "ProcessReport", "target": "a.py", "observation": signal_observation},
    ]
    report_path = tmp_path / "report.jsonl"

    assert _write_report_jsonl_from_record_sources(
        state_path,
        units=["a.py"],
        inline_records_by_unit={"a.py": source_records},
        output_path=report_path,
    )
    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    assert [
        record["observation"]["termination"]["kind"]
        for record in records
        if record["$report_type"] == "ProcessReport"
    ] == ["exit", "signal", "timeout"]


def test_complete_test_granularity_places_all_nested_details_after_outers() -> None:
    outer_one = build_process_observation("a.py", "unit", 0, -11)
    outer_two = dict(outer_one, attempt=1)
    stale_outer = build_process_observation("a.py", "unit", 0, -9)
    nested_one = build_process_observation(
        "probe-one", "probe", 0, 0, parent_nodeid="a.py::test_one"
    )
    nested_two = build_process_observation(
        "probe-two", "probe", 0, 0, parent_nodeid="a.py::test_two"
    )
    state = FileRunState(
        units=["a.py"],
        fingerprint="",
        results=[
            FileRunResult("a.py::test_one", "passed", 0, 0.1),
            FileRunResult("a.py::test_two", "passed", 0, 0.1),
        ],
        process_observations=[outer_one, outer_two],
    )
    details = {
        "a.py::test_one": {
            "counts": {"passed": 1},
            "tests": [],
            "executions": [stale_outer, nested_one],
        },
        "a.py::test_two": {
            "counts": {"passed": 1},
            "tests": [],
            "executions": [outer_two, nested_two],
        },
    }

    payload = _build_isolated_json_payload(state, per_unit_details=details)
    executions = payload["units"][0]["executions"]
    assert [(execution["target"], execution["parent_nodeid"]) for execution in executions] == [
        ("a.py", None),
        ("a.py", None),
        ("probe-one", "a.py::test_one"),
        ("probe-two", "a.py::test_two"),
    ]


def test_distinct_test_reports_keep_identical_observation_attempts(tmp_path: Path) -> None:
    probe = build_process_observation("probe", "probe", 0, -9)
    probe["parent_nodeid"] = "a.py::test_probe"
    base = {
        "$report_type": "TestReport",
        "nodeid": "a.py::test_probe",
        "when": "call",
        "outcome": "passed",
        "user_properties": [["pkcs11_process_observations", [probe]]],
    }
    distinct = dict(base, duration=0.2)
    duplicate = dict(distinct)
    path = tmp_path / "report.jsonl"
    _write_jsonl(
        path,
        [base, distinct, duplicate, {"$report_type": "SessionFinish", "exitstatus": 0}],
    )

    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    executions = payload["units"][0]["executions"]
    assert len(executions) == 2
    assert [execution["attempt"] for execution in executions] == [0, 1]


def test_report_crashed_status_selects_crash_after_timeout_retry(tmp_path: Path) -> None:
    timeout = build_process_observation("a.py", "unit", 0, None, timed_out=True)
    crash = build_process_observation("a.py", "retry", 1, -11)
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(
            {
                "units": [
                    {
                        "target": "a.py",
                        "status": "crashed",
                        "returncode": 11,
                        "executions": [timeout, crash],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    crashes = crashes_from_results(path)

    assert crashes[0]["detail"] == {"observation": crash}


def test_report_timeout_status_selects_timeout_observation(tmp_path: Path) -> None:
    crash = build_process_observation("a.py", "unit", 0, -11)
    timeout = build_process_observation("a.py", "retry", 1, None, timed_out=True)
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(
            {
                "units": [
                    {
                        "target": "a.py",
                        "status": "timeout",
                        "returncode": 124,
                        "executions": [crash, timeout],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    crashes = crashes_from_results(path)

    assert crashes[0]["detail"] == {"observation": timeout}


def test_report_does_not_duplicate_recorded_direct_seh_crash(tmp_path: Path) -> None:
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(
            {
                "units": [
                    {
                        "target": "testcases/test_ffi.py",
                        "status": "crashed",
                        "returncode": 1,
                        "tests": [
                            {
                                "nodeid": "testcases/test_ffi.py::test_null_pointer",
                                "outcome": "crashed",
                                "longrepr": "OSError: exception: access violation reading 0",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    assert crashes_from_results(path) == []


def test_report_keeps_non_seh_test_crash_as_runner_finding(tmp_path: Path) -> None:
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(
            {
                "units": [
                    {
                        "target": "testcases/test_ffi.py",
                        "status": "crashed",
                        "returncode": 1,
                        "tests": [
                            {
                                "nodeid": "testcases/test_ffi.py::test_null_pointer",
                                "outcome": "crashed",
                                "longrepr": "OSError: provider error",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    crashes = crashes_from_results(path)

    assert len(crashes) == 1
    assert crashes[0]["reason"] == "crash"


def test_report_keeps_outer_crash_for_mixed_legacy_unit(tmp_path: Path) -> None:
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(
            {
                "units": [
                    {
                        "target": "testcases/test_ffi.py",
                        "status": "crashed",
                        "returncode": 11,
                        "tests": [
                            {
                                "nodeid": "testcases/test_ffi.py::test_null_pointer",
                                "outcome": "crashed",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    crashes = crashes_from_results(path)

    assert len(crashes) == 1
    assert crashes[0]["detail"]["signal"] == "SIGSEGV"


def test_jsonl_direct_seh_record_sets_crashed_unit_status(tmp_path: Path) -> None:
    record = {
        "$report_type": "TestReport",
        "when": "call",
        "nodeid": "testcases/test_ffi.py::test_null_pointer",
        "outcome": "failed",
        "user_properties": [
            [
                "pkcs11_classification",
                [
                    {
                        "reason": "crash",
                        "outcome": "fail",
                        "detail": {
                            "windows_status": 0xC0000005,
                            "signal": "EXCEPTION_ACCESS_VIOLATION",
                        },
                    }
                ],
            ]
        ],
    }
    path = tmp_path / "report.jsonl"
    _write_jsonl(path, [record, {"$report_type": "SessionFinish", "exitstatus": 1}])

    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    assert payload["summary"]["crashed"] == 1
    assert payload["summary"]["failed"] == 0
    assert payload["units"][0]["status"] == "crashed"


def test_saved_process_observations_emit_once_and_feed_unified_executions(tmp_path: Path) -> None:
    outer = build_process_observation("a.py", "unit", 0, -9)
    probe = build_process_observation("probe", "probe", 0, 0)
    probe["parent_nodeid"] = "a.py::test_pass"
    state = FileRunState(
        units=["a.py"],
        fingerprint="",
        results=[FileRunResult("a.py", "crashed", 9, 0.1)],
        process_observations=[outer],
    )
    state_path = tmp_path / "state.json"
    state_path.write_text(
        json.dumps(
            {
                "units": state.units,
                "fingerprint": state.fingerprint,
                "results": [state.results[0].__dict__],
                "process_observations": state.process_observations,
            }
        ),
        encoding="utf-8",
    )
    report_path = tmp_path / "report.jsonl"
    call = {
        "$report_type": "TestReport",
        "nodeid": "a.py::test_pass",
        "when": "call",
        "outcome": "passed",
        "user_properties": [["pkcs11_process_observations", [probe]]],
    }

    assert _write_report_jsonl_from_record_sources(
        state_path,
        units=["a.py"],
        inline_records_by_unit={"a.py": [call]},
        output_path=report_path,
    )
    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    assert records[0] == {"$report_type": "ProcessReport", "target": "a.py", "observation": outer}
    assert records[1] == {"$report_type": "IsolatedUnitReport", "target": "a.py", "attempt": 0}
    assert records[2] == call

    payload = _build_isolated_json_payload(
        state,
        per_unit_details={"a.py": {"counts": {"passed": 1}, "tests": [], "executions": [probe]}},
    )
    assert payload["units"][0]["executions"] == [outer, {**probe, "occurrence_id": "unknown"}]
    assert payload["units"][0]["returncode"] == 9


# --- 0.3.8 Task 2 slice 3a: refusal marker + unified validation ---


def _marker(target: str, reason: object, skipped: object) -> dict[str, object]:
    return {
        "$report_type": "IsolatedUnitReport",
        "target": target,
        "attempt": 0,
        "reason": reason,
        "skipped": skipped,
    }


@pytest.mark.parametrize(
    ("reason", "skipped"),
    [
        ("no-capability", 3),
        ("no-capability", 0),
        ("unprovable-static-skip-count:no-completion", 0),
        ("unattributed-static-skip:degraded-root", 2),
    ],
)
def test_marker_validation_accepts_wellformed_both_readers(reason: str, skipped: int) -> None:
    """ONE validation rule: well-formed reads identically in both readers."""
    from pkcs11_check.core._jsonl_extract import _marker_is_static_skip

    rec = _marker("a.py", reason, skipped)
    assert _marker_is_static_skip(rec) is True
    assert report_records_mod._marker_is_wellformed(rec) is True


@pytest.mark.parametrize(
    ("reason", "skipped"),
    [
        ("", 3),
        ("no-capability", True),
        ("no-capability", -1),
        ("no-capability", "3"),
        ("no-capability", None),
    ],
)
def test_marker_validation_rejects_malformed_both_readers(reason: object, skipped: object) -> None:
    """Malformed counts/reasons reject IDENTICALLY in both readers."""
    from pkcs11_check.core._jsonl_extract import _marker_is_static_skip

    rec = _marker("a.py", reason, skipped)
    assert _marker_is_static_skip(rec) is False
    assert report_records_mod._marker_is_wellformed(rec) is False
    assert report_records_mod._static_skip_from_markers([rec]) is None
    assert report_records_mod._refusal_from_markers([rec]) is None
    assert report_records_mod._proved_zero_from_markers([rec]) is None


def test_detail_reconstructs_proved_counts() -> None:
    """Positive plain marker rebuilds counts (existing shape, kept)."""
    detail = report_records_mod._build_detail_from_report_records(
        [_marker("a.py", "no-capability", 3)]
    )
    assert detail is not None
    assert detail["counts"]["skipped"] == 3
    assert detail["skip_reasons"] == {"no-capability": 3}
    assert detail["file_skip"] is True
    assert "incomplete" not in detail


def test_detail_reconstructs_proved_zero_marker() -> None:
    """Proved-zero (plain + 0) rebuilds the fresh-identical skip detail.

    (3c flip of the 3a None-control: a rebuilt run must carry the
    same file_skip provenance + zero counts the fresh run held, so
    quality/JSON/XML read identically fresh and rebuilt.)
    """
    detail = report_records_mod._build_detail_from_report_records(
        [_marker("a.py", "no-capability", 0)]
    )
    assert detail is not None
    assert detail["counts"]["skipped"] == 0
    assert detail["skip_reasons"] == {"no-capability": 0}
    assert detail["tests"] == []
    assert detail["file_skip"] is True
    assert "incomplete" not in detail
    assert "harness_error" not in detail


def test_detail_reconstructs_unattributed_counts_without_rows() -> None:
    """Unattributed-N restores counts only; rows are Task 3's."""
    detail = report_records_mod._build_detail_from_report_records(
        [_marker("a.py", "unattributed-static-skip:degraded-root", 2)]
    )
    assert detail is not None
    assert detail["counts"]["skipped"] == 2
    assert detail["skip_reasons"] == {"unattributed-static-skip:degraded-root": 2}
    assert detail["tests"] == []
    assert detail["file_skip"] is True
    assert "incomplete" not in detail


def test_detail_reconstructs_refusal_as_counted_harness_error() -> None:
    """Unprovable-zero rebuilds a counted harness error, never a skip."""
    detail = report_records_mod._build_detail_from_report_records(
        [_marker("a.py", "unprovable-static-skip-count:no-completion", 0)]
    )
    assert detail is not None
    assert detail["counts"]["error"] == 1
    assert detail["counts"]["skipped"] == 0
    assert detail["file_skip"] is True
    assert detail["incomplete"] is True
    assert detail["harness_error"] is True
    assert detail["skip_reasons"] == {}
    (row,) = detail["tests"]
    assert row["nodeid"] == "a.py"
    assert row["outcome"] == "error"
    assert row["evidence_type"] == "harness"
    assert "unprovable-static-skip-count:no-completion" in row["longrepr"]


def test_detail_last_wellformed_marker_wins() -> None:
    """Mixed attempts: the LAST well-formed marker governs."""
    detail = report_records_mod._build_detail_from_report_records(
        [
            _marker("a.py", "no-capability", 2),
            _marker("a.py", "unprovable-static-skip-count:no-completion", 0),
        ]
    )
    assert detail is not None
    assert detail["counts"]["error"] == 1
    assert detail["counts"]["skipped"] == 0


def _write_mixed_salvage_log(path: Path, reason: object, skipped: object) -> None:
    """Shard log with Unit A evidence + Unit B marker-only (tier-1 F3)."""
    _write_jsonl(
        path,
        [
            {"$report_type": "SessionStart"},
            {
                "$report_type": "TestReport",
                "nodeid": "a.py::test_a",
                "when": "call",
                "outcome": "passed",
            },
            {"$report_type": "SessionFinish", "exitstatus": 0},
            {
                "$report_type": "IsolatedUnitReport",
                "target": "b.py",
                "attempt": 0,
                "reason": reason,
                "skipped": skipped,
            },
        ],
    )


def _unit_by_target(payload: dict[str, object], target: str) -> dict[str, object]:
    units = payload["units"]
    assert isinstance(units, list)
    for unit in units:
        assert isinstance(unit, dict)
        if unit.get("target") == target:
            return unit
    raise AssertionError(f"no salvaged unit for {target!r}")


def test_salvage_keeps_refusal_unit_alongside_evidence(tmp_path: Path) -> None:
    """Mixed salvage: the refused unit survives with its error + reason."""
    path = tmp_path / "report.jsonl"
    _write_mixed_salvage_log(path, "unprovable-r: raw=1 pre=1 final=0", 0)
    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    kept = _unit_by_target(payload, "b.py")
    assert kept["counts"]["error"] == 1
    assert kept["counts"]["skipped"] == 0
    assert kept["status"] == "failed"
    assert kept["incomplete"] is True
    assert kept["harness_error"] is True
    (row,) = kept["tests"]
    assert row["outcome"] == "error"
    assert "unprovable-r" in row["longrepr"]
    intact = _unit_by_target(payload, "a.py")
    assert intact["counts"]["passed"] == 1
    assert payload["summary"]["error"] == 1


def test_salvage_keeps_known_skip_unit_alongside_evidence(tmp_path: Path) -> None:
    """Mixed salvage: a known-skip marker unit survives with its count."""
    path = tmp_path / "report.jsonl"
    _write_mixed_salvage_log(path, "r", 3)
    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    kept = _unit_by_target(payload, "b.py")
    assert kept["counts"]["skipped"] == 3
    assert kept["status"] == "passed"
    assert kept["file_skip"] is True
    assert "incomplete" not in kept
    assert payload["summary"]["skipped"] == 3


def test_salvage_keeps_proved_zero_unit_alongside_evidence(tmp_path: Path) -> None:
    """Mixed salvage: a proved-zero marker unit survives with zero counts."""
    path = tmp_path / "report.jsonl"
    _write_mixed_salvage_log(path, "r", 0)
    payload = postprocess_jsonl_to_unified(path, tmp_path / "results.json")

    kept = _unit_by_target(payload, "b.py")
    assert kept["counts"]["skipped"] == 0
    assert kept["status"] == "passed"
    assert kept["file_skip"] is True
    assert kept["skip_reasons"] == {"r": 0}
    assert "incomplete" not in kept
