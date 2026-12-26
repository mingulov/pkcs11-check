"""A module that ends the test process with an exit code crashed, in every isolation mode."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import file_runner
from pkcs11_check.core._crash_classify import _analyze_report_jsonl
from pkcs11_check.core._run_state import load_run_state
from pkcs11_check.core.file_runner import IsolatedReportConfig
from pkcs11_check.report.__main__ import _crashes_from_payload

# The process says that it loads the module, and then ends as the module could end it.
HEAD = """
import atexit, os
import pytest
from pkcs11_check.core import child_progress
import pkcs11_check.plugin as plugin

class Raw:
    def available_function_names(self): return set()
    def C_Finalize(self, _): return 0

@pytest.fixture(autouse=True)
def module(request):
    child_progress.note_module_load()
    request.config.stash[plugin._RAW_INSTANCE] = Raw()

def test_a(): pass
"""
IN_A_CALL = "def test_b(): os._exit(CODE)\ndef test_c(): pass\n"
UNLOADED = "def test_b(): atexit.register(os._exit, CODE)\n"


def _run(folder: Path, body: str, granularity: Any) -> tuple[int, dict[str, Any], str]:
    file = folder / "test_it.py"
    file.write_text(HEAD + body, encoding="utf-8")
    names = [name for name in "abc" if f"def test_{name}(" in HEAD + body]
    units = [f"{file}::test_{name}" for name in names] if granularity == "test" else [str(file)]
    shown = io.StringIO()
    code = file_runner.run_isolated_pytest_units(
        units,
        ["--tb=short", "-p", "no:cacheprovider", "--p11-module", "unused.so"],
        timeout=60,
        state_file=folder / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json", folder / "results.json", jsonl_path=folder / "report.jsonl"
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=shown, width=1000),
        granularity=granularity,
    )
    payload = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    return code, payload, shown.getvalue()


@pytest.mark.timeout(300)
@pytest.mark.parametrize("granularity", ["mixed", "file", "test"])
@pytest.mark.parametrize("code", [0, 1, 3, 7, 124])
def test_an_exit_in_a_call_is_a_crash(tmp_path: Path, granularity: str, code: int) -> None:
    status, payload, _shown = _run(tmp_path, IN_A_CALL.replace("CODE", str(code)), granularity)
    summary = payload["summary"]
    rest = 0 if granularity == "file" else 1  # as after a signal
    assert (status, summary["crashed"], summary["passed"]) == (1, 1, 1 + rest)
    assert (summary["failed"], summary["error"]) == (0, 0)
    assert summary["incomplete"] is (granularity == "file")
    assert f"exit code {code}" in json.dumps(payload["units"])
    saved = load_run_state(tmp_path / "state.json")
    assert saved is not None and all(result.completion_verified for result in saved.results)


@pytest.mark.timeout(300)
@pytest.mark.parametrize("granularity", ["mixed", "file", "test"])
@pytest.mark.parametrize("code", [1, 3, 5, 7, 124])
def test_an_exit_while_the_module_is_unloaded_is_a_crash(
    tmp_path: Path, granularity: str, code: int
) -> None:
    """Also with a code that this tool uses itself."""
    status, payload, _shown = _run(tmp_path, UNLOADED.replace("CODE", str(code)), granularity)
    summary = payload["summary"]
    # The process of one test: the test counts once, as the crash.
    assert (status, summary["crashed"], summary["passed"]) == (1, 1, 1 + (granularity != "test"))
    assert (summary["failed"], summary["error"], summary["incomplete"]) == (0, 0, False)
    assert f"exit code {code}" in json.dumps(payload["units"])


@pytest.mark.timeout(300)
@pytest.mark.parametrize("granularity", ["mixed", "file", "test"])
@pytest.mark.parametrize("last", ["def test_c(): pass", "def test_c(): os._exit(7)"])
def test_the_report_command_names_the_exit_code(
    tmp_path: Path, granularity: str, last: str
) -> None:
    """7 is also the number of a signal, but no signal came."""
    body = f"def test_b(): os._exit(7)\n{last}\n"
    _status, payload, _shown = _run(tmp_path, body, granularity)
    findings = _crashes_from_payload(payload)
    assert len(findings) == payload["summary"]["crashed"]
    assert len(findings) == (2 if "exit" in last and granularity != "file" else 1)
    for finding in findings:
        text = json.dumps(finding)
        assert finding["reason"] == "crash" and "exit code 7" in text and "SIG" not in text


@pytest.mark.timeout(300)
def test_an_exit_without_the_module_is_no_crash(tmp_path: Path) -> None:
    body = UNLOADED.replace("CODE", "7") + "\n@pytest.fixture(autouse=True)\ndef module(): pass\n"
    status, payload, _shown = _run(tmp_path, body, "mixed")
    summary = payload["summary"]
    assert (status, summary["crashed"], summary["error"]) == (1, 0, 1)
    assert summary["incomplete"] is True


def _log(path: Path, *more: dict[str, Any], finish: int | None = 0) -> Path:
    records: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        {"$report_type": "TestReport", "nodeid": "t.py::a", "when": "call", "outcome": "passed"},
        *more,
    ]
    if finish is not None:
        records.append({"$report_type": "SessionFinish", "exitstatus": finish})
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    assert _analyze_report_jsonl(path)[3] == finish
    return path


COVERAGE = {"$report_type": "CoverageReport", "function_coverage": {}}
FINALIZED = {"$report_type": "TeardownFinalize", "outcome": "ok", "rv": 0}
REFUSED = {"$report_type": "TeardownFinalize", "outcome": "error", "rv": 5}
NOTE = {"$report_type": "ProcessCutOff", "nodeid": None, "module_loaded": True}


@pytest.mark.parametrize(
    ("more", "finish", "code", "stderr", "blamed"),
    [
        ([COVERAGE], 0, 3, "", True),
        ([COVERAGE], 1, 0, "", True),
        ([FINALIZED], 0, 3, "", True),
        ([COVERAGE], 1, 1, "", False),
        ([COVERAGE], 0, -11, "", False),  # a signal has its own way
        ([COVERAGE, REFUSED], 0, 1, "", False),  # our own change of the exit code
        ([COVERAGE], 0, 1, "Traceback (most recent call last):", False),
        ([], 0, 3, "", False),
        ([NOTE], None, 0, "", True),
        ([], None, 0, "", False),
    ],
)
def test_when_the_module_ended_the_process(
    tmp_path: Path,
    more: list[dict[str, Any]],
    finish: int | None,
    code: int,
    stderr: str,
    blamed: bool,
) -> None:
    log = _log(tmp_path / "log.jsonl", *more, finish=finish)
    assert file_runner._module_ended_the_process(code, "", stderr, log) is blamed
