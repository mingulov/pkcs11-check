"""The compliance report counts the functions that a run called, and says what is unknown."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.cli.info_cmd import InfoQueryCrashError, InfoQueryError
from tests._plain_cli_runner import PIPED

_NODE = "testcases/test_probe.py::test_digest"


def _coverage(**more: Any) -> dict[str, Any]:
    return {
        "function_coverage": {
            "called_names": ["C_Digest", "C_GetFunctionList", "C_Initialize"],
            "called_counts": {"C_Digest": 38, "C_Initialize": 2},
            "bootstrap_counts": {"C_GetFunctionList": 1, "C_Initialize": 1},
        },
        **more,
    }


@pytest.fixture()
def report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    (tmp_path / "module.so").touch()
    probe = {"interface_version": "2.40", "mechanisms": {}}
    monkeypatch.setattr(compliance_cmd, "_run_isolated", lambda *_a, **_k: probe)

    def run(output: str, coverage: dict[str, Any] | None, *, trace: bool = False) -> str:
        arguments = ["compliance-report", "-m", str(tmp_path / "module.so"), "--output", output]
        if coverage is not None:
            unit = {
                "target": _NODE.partition("::")[0],
                "status": "passed",
                "counts": {"passed": 1},
            }
            payload = {"kind": "test-run", "units": [unit], "coverage": coverage}
            (tmp_path / "results.json").write_text(json.dumps(payload), encoding="utf-8")
            arguments += ["--results", str(tmp_path / "results.json")]
        if trace:
            calls = [["pkcs11_rv_trace", [{"fn": "C_Digest", "rv": 0, "i": 0}]]]
            row = {"$report_type": "TestReport", "nodeid": _NODE, "when": "call"}
            row |= {"outcome": "passed", "user_properties": calls}
            (tmp_path / "report.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
        result = PIPED.invoke(app, arguments, env={"COLUMNS": "200"})
        assert result.exit_code == 0, result.output
        return result.stdout + result.stderr

    return run


def _row(text: str, name: str) -> list[str]:
    line = next(line for line in text.splitlines() if name in re.sub("[│┃]", " ", line).split())
    return re.sub("[│┃]", " ", line).split()


def test_the_functions_of_a_run_without_a_trace_are_counted(report: Any) -> None:
    data = json.loads(report("json", _coverage()))
    assert data["aggregate"]["functions_called"] == 3
    assert data["aggregate"]["functions_tested"] is None
    calls = {name: row["calls"] for name, row in data["functions"].items() if row["calls"]}
    assert calls == {"C_Digest": 38, "C_GetFunctionList": 1, "C_Initialize": 3}
    row = data["functions"]["C_Digest"]
    assert row["status"] == "CALLED" and row["tests"] is None and row["passed"] is None
    assert data["functions"]["C_Sign"]["status"] == "NOT_TESTED"
    assert data["functions"]["C_Sign"]["calls"] == 0


def test_the_table_shows_calls_as_calls(report: Any) -> None:
    text = report("summary", _coverage())
    assert "Functions: 3/104 called\n" in text
    assert "--rv-trace" in text
    assert _row(text, "Function") == [
        "Function",
        "Status",
        "Calls",
        "Passed",
        "Failed",
        "Deviations",
    ]
    assert _row(text, "C_Digest") == ["C_Digest", "CALLED", "38", "?", "?", "?"]
    assert _row(text, "C_Sign") == ["C_Sign", "NOT_TESTED", "0", "0", "0", "0"]


def test_a_trace_adds_what_the_tests_found(report: Any) -> None:
    data = json.loads(report("json", _coverage(), trace=True))
    row = data["functions"]["C_Digest"]
    assert (row["status"], row["calls"], row["tests"], row["passed"]) == ("PASS", 38, 1, 1)
    assert data["aggregate"]["functions_called"] == 3
    assert data["aggregate"]["functions_tested"] == 1


def test_a_lost_process_leaves_the_other_functions_unknown(report: Any) -> None:
    lost = {"lost_processes": [{"target": "test_x.py", "test": None, "processes": 1}]}
    coverage = _coverage(incomplete=True, **lost)
    row = json.loads(report("json", coverage))["functions"]["C_Sign"]
    assert row["status"] == "UNKNOWN" and row["calls"] is None and row["tests"] is None
    text = report("summary", coverage)
    assert "Functions: 3/104 called or more: 1 test process(es) ended" in text
    assert _row(text, "C_Sign") == ["C_Sign", "UNKNOWN", "?", "?", "?", "?"]


@pytest.mark.parametrize("status", ["crashed", "timeout", "incomplete"])
@pytest.mark.parametrize("trace", [False, True])
def test_a_run_that_lost_all_its_calls_is_not_guessed(
    report: Any, monkeypatch: pytest.MonkeyPatch, status: str, trace: bool
) -> None:
    """A run without ``coverage``, as after a crash with ``--isolation none``."""
    unit: dict[str, Any] = {"target": "testcases/test_probe.py", "status": status}
    unit["counts"] = {"passed": 1, status: 1}
    if status == "incomplete":
        unit = {**unit, "status": "passed", "incomplete": True, "counts": {"passed": 1}}
    real = json.dumps

    def without_coverage(payload: Any, **options: Any) -> str:
        if isinstance(payload, dict) and payload.pop("coverage", None) is not None:
            payload["units"] = [unit]
        return real(payload, **options)

    monkeypatch.setattr("tests.test_compliance_called_functions.json.dumps", without_coverage)
    data = json.loads(report("json", {"x": 1}, trace=trace))
    assert "the results have no calls" in data["coverage_gap"]
    states = {name: row["status"] for name, row in data["functions"].items()}
    assert states.pop("C_Digest") == ("PASS" if trace else "UNKNOWN")
    assert set(states.values()) == {"UNKNOWN"}
    if not trace:
        assert data["aggregate"]["functions_called"] is None
        assert data["aggregate"]["functions_tested"] is None
        text = report("summary", {"x": 1})
        assert "Functions: unknown: the results have no calls" in " ".join(text.split())


def test_a_run_that_called_nothing_has_a_real_zero(report: Any) -> None:
    empty = {"function_coverage": {"called_names": [], "called_counts": {}}}
    assert "Functions: 0/104 called\n" in report("summary", empty)


def test_without_results_the_functions_are_unknown(report: Any) -> None:
    text = report("summary", None)
    assert "Functions: unknown without --results" in text
    assert "0/104" not in text


@pytest.mark.parametrize("error", [InfoQueryCrashError(-11), InfoQueryError("it went away")])
def test_a_module_that_gives_no_answer_still_gets_its_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    def ask(*_args: Any, **_options: Any) -> None:
        raise error

    monkeypatch.setattr(compliance_cmd, "_run_isolated", ask)
    (tmp_path / "module.so").touch()
    (tmp_path / "results.json").write_text(
        json.dumps({"kind": "test-run", "units": [], "coverage": _coverage()}), encoding="utf-8"
    )
    arguments = ["compliance-report", "-m", str(tmp_path / "module.so")]
    result = PIPED.invoke(app, [*arguments, "--results", str(tmp_path / "results.json")])
    assert result.exit_code == 3 and str(error) in result.stderr
    data = json.loads(result.stdout)
    assert str(error) in data["mechanisms_error"] and data["interface_version"] == "unknown"
    assert set(data["mechanisms"].values()) == {"ERROR"}
    assert data["aggregate"]["mechanisms_supported"] is None
    assert data["aggregate"]["functions_called"] == 3


@pytest.mark.parametrize("command", ["info", "compliance-report"])
def test_an_error_is_not_in_the_output(tmp_path: Path, command: str) -> None:
    result = PIPED.invoke(app, [command, "-m", str(tmp_path / "missing.so")])
    assert result.exit_code == 3
    assert result.stdout == "" and "Module not found" in result.stderr
