"""The conformance report names every test whose process crashed or hung."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.report.__main__ import crashes_from_results
from pkcs11_check.report.__main__ import main as report_main

FILE = "/work/test_a.py"


def _dead(name: str, outcome: str = "crashed", returncode: int = -11) -> dict[str, Any]:
    return {
        "nodeid": f"test_a.py::{name}",
        "outcome": outcome,
        "evidence_type": "provider",
        "returncode": returncode,
        "longrepr": "stack",
    }


def _unit(status: str, *tests: dict[str, Any], **more: Any) -> dict[str, Any]:
    counts = {
        kind: sum(test["outcome"] == kind for test in tests) for kind in ("crashed", "timeout")
    }
    code = {"crashed": 11, "timeout": 124}.get(status, 1)
    return {
        "target": FILE,
        "status": status,
        "returncode": code,
        "counts": counts,
        "tests": list(tests),
        **more,
    }


def _findings(tmp_path: Path, *units: dict[str, Any]) -> list[tuple[str, str]]:
    path = tmp_path / "results.json"
    path.write_text(json.dumps({"units": list(units)}), encoding="utf-8")
    return [(crash["label"], crash["reason"]) for crash in crashes_from_results(path)]


def test_each_dead_test_of_a_timed_out_unit_has_its_own_kind(tmp_path: Path) -> None:
    unit = _unit("timeout", _dead("test_1"), _dead("test_2"), _dead("test_h", "timeout", 124))
    assert _findings(tmp_path, unit) == [
        ("test_a.py::test_1", "crash"),
        ("test_a.py::test_2", "crash"),
        ("test_a.py::test_h", "probe_incomplete"),
    ]


def test_a_crash_in_a_failed_unit_is_listed(tmp_path: Path) -> None:
    assert _findings(tmp_path, _unit("failed", _dead("test_1"))) == [("test_a.py::test_1", "crash")]


def test_a_crash_that_did_not_repeat_alone_is_a_crash(tmp_path: Path) -> None:
    file_run = build_process_observation(FILE, "unit", 0, -11)
    alone = build_process_observation(FILE, "confirmation", 0, 0)
    unit = _unit("crashed", _dead("test_1", returncode=0), executions=[file_run, alone])
    path = tmp_path / "results.json"
    path.write_text(json.dumps({"units": [unit]}), encoding="utf-8")
    (crash,) = crashes_from_results(path)
    assert (crash["label"], crash["reason"]) == ("test_a.py::test_1", "crash")
    assert crash["detail"] == {"observation": file_run}


def test_a_crash_of_the_unit_alone_is_listed_beside_its_tests(tmp_path: Path) -> None:
    unit = _unit("crashed", _dead("test_1"))
    unit["counts"]["crashed"] = 2
    assert _findings(tmp_path, unit) == [("test_a.py::test_1", "crash"), (FILE, "crash")]
    # The status alone says so when only a hang has a test.
    unit = _unit("crashed", _dead("test_h", "timeout", 124))
    assert _findings(tmp_path, unit) == [
        (FILE, "crash"),
        ("test_a.py::test_h", "probe_incomplete"),
    ]


@pytest.mark.parametrize("status, reason", [("crashed", "crash"), ("timeout", "probe_incomplete")])
def test_old_results_without_tests_give_one_finding_per_unit(
    tmp_path: Path, status: str, reason: str
) -> None:
    unit = {"target": FILE, "status": status, "returncode": 11}
    assert _findings(tmp_path, unit, {**unit, "status": "passed"}) == [(FILE, reason)]


def test_an_exception_that_pytest_caught_is_not_reported_again(tmp_path: Path) -> None:
    caught = {
        "nodeid": "test_a.py::test_w",
        "outcome": "crashed",
        "longrepr": "OSError: exception: access violation reading 0",
    }
    assert _findings(tmp_path, _unit("crashed", caught, returncode=1)) == []
    assert _findings(tmp_path, _unit("crashed", caught, _dead("test_1"))) == [
        ("test_a.py::test_1", "crash")
    ]


@pytest.fixture
def crashed_in_setup(tmp_path: Path) -> list[str]:
    """A run in which every test crashed before its first record."""
    log, results = tmp_path / "report.jsonl", tmp_path / "results.json"
    log.write_text(json.dumps({"$report_type": "SessionStart"}) + "\n", encoding="utf-8")
    unit = _unit("crashed", _dead("test_1"), _dead("test_2"))
    summary = {"crashed": 2, "total": 2, "incomplete": False}
    results.write_text(json.dumps({"summary": summary, "units": [unit]}), encoding="utf-8")
    return ["--report-log", f"m={log}", "--results-json", f"m={results}"]


def test_report_of_a_run_with_only_crashes_names_them(
    tmp_path: Path, crashed_in_setup: list[str]
) -> None:
    assert report_main([*crashed_in_setup, "--out", str(tmp_path / "out")]) == 0
    text = (tmp_path / "out" / "m.md").read_text(encoding="utf-8")
    assert "crash 2" in text
    assert "test_1: process crashed with SIGSEGV" in text
    assert "test_2: process crashed with SIGSEGV" in text


def test_report_log_without_records_needs_the_results(
    tmp_path: Path, crashed_in_setup: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert report_main([*crashed_in_setup[:2], "--out", str(tmp_path / "out")]) == 2
    assert "no interpretable evidence records" in capsys.readouterr().err
