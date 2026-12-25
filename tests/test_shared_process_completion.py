"""A clean ``--isolation none`` run is complete although capability probes ran before it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core._report_writers import append_junit_incomplete_case
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.report.__main__ import main as report_main
from tests._plain_cli_runner import PlainCliRunner

_START = {"$report_type": "SessionStart"}
_TEST = {
    "$report_type": "TestReport",
    "nodeid": "test_demo.py::test_ok",
    "when": "call",
    "outcome": "passed",
}
_FINISH = {"$report_type": "SessionFinish", "exitstatus": 0}
_OTHER_STATUS = {"$report_type": "SessionFinish", "exitstatus": 1}
_HARNESS_ERROR = {
    "$report_type": "HarnessError",
    "nodeid": "<harness>",
    "outcome": "error",
    "returncode": 0,
    "completion_verified": False,
    "longrepr": "no complete session",
}
_GREEN_JUNIT = (
    '<testsuites name="pytest tests"><testsuite tests="1" failures="0" errors="0">'
    '<testcase classname="test_demo" name="test_ok"/></testsuite></testsuites>'
)


def _run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    output: str,
    records: list[dict[str, Any]],
    probe_sessions: tuple[dict[str, Any], ...] = (_START, _FINISH, _START, _FINISH),
) -> tuple[Any, Path]:
    """Run the shared-process path after the capability probe recorded its sessions."""

    def fake_main(args: list[str], plugins: object = None) -> int:
        log = Path(args[args.index("--report-log") + 1])
        log.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        if "--junit-xml" in args:
            Path(args[args.index("--junit-xml") + 1]).write_text(_GREEN_JUNIT, encoding="utf-8")
        return 0

    def fake_preflight(module: Path, **kwargs: Any) -> CapabilityManifest:
        kwargs["counters"].evidence_path.write_text(
            "".join(json.dumps(r) + "\n" for r in probe_sessions), encoding="utf-8"
        )
        kwargs["output_path"].write_text("{}", encoding="utf-8")
        return CapabilityManifest(
            status="ok",
            module_path=str(module),
            requested_interface=kwargs["interface"],
            interface_version="3.2",
            slot_index=kwargs["slot"],
            slot_count=1,
            mechanisms=[],
        )

    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", fake_preflight)
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    results = tmp_path / "results.json"
    args = ["test", "--module", str(module), "--isolation", "none", "--output", output]
    args += ["--state-file", str(tmp_path / "state.json")]
    if output != "rich":
        args += ["--output-file", str(results)]
    return PlainCliRunner().invoke(app, args), results


@pytest.mark.parametrize("output", ["json", "junit", "rich"])
def test_clean_run_is_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    result, results = _run(tmp_path, monkeypatch, output, [_START, _TEST, _FINISH])
    assert result.exit_code == 0, result.output
    assert "INCOMPLETE" not in result.output
    if output == "json":
        summary = json.loads(results.read_text(encoding="utf-8"))["summary"]
        assert (summary["passed"], summary["error"], summary.get("incomplete", False)) == (
            1,
            0,
            False,
        )
        report = (tmp_path / "report.jsonl").read_text(encoding="utf-8")
        assert report.count('"SessionStart"') == 3


@pytest.mark.parametrize(
    "records",
    [
        [_START, _TEST],
        [_TEST, _FINISH],
        [],
        [_START, _TEST, _OTHER_STATUS],
        [_START, _TEST, _FINISH, _START, _FINISH],
    ],
)
@pytest.mark.parametrize("output", ["json", "junit", "rich"])
def test_completed_probes_do_not_complete_a_cut_off_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str, records: list[dict[str, Any]]
) -> None:
    result, results = _run(tmp_path, monkeypatch, output, records)
    assert result.exit_code == 1, result.output
    if output == "json":
        summary = json.loads(results.read_text(encoding="utf-8"))["summary"]
        assert summary["incomplete"] is True
    if output == "junit":
        assert ElementTree.parse(results).getroot().get("errors") == "1"


@pytest.mark.parametrize("output", ["json", "junit", "rich"])
def test_damaged_probe_records_make_the_run_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    result, results = _run(tmp_path, monkeypatch, output, [_START, _TEST, _FINISH], (_START,))
    assert result.exit_code == 1, result.output
    if output == "json":
        summary = json.loads(results.read_text(encoding="utf-8"))["summary"]
        assert summary["incomplete"] is True
    if output == "junit":
        root = ElementTree.parse(results).getroot()
        suite = next(root.iter("testsuite"))
        assert (suite.get("tests"), suite.get("errors")) == ("2", "1")
        cases = {case.get("name"): case.find("error") for case in suite.iter("testcase")}
        assert cases.pop("test_ok") is None
        ((_name, error),) = cases.items()
        assert error is not None
        assert error.get("type") == "incomplete"
        assert "capability check" in str(error.get("message"))
    if output == "rich":
        assert result.output.count("INCOMPLETE") == 1


def test_unreadable_junit_file_still_reports_the_incomplete_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(f"{__name__}._GREEN_JUNIT", "<testsuite")
    result, results = _run(tmp_path, monkeypatch, "junit", [_START, _TEST, _FINISH], (_START,))
    assert result.exit_code == 1, result.output
    assert ElementTree.parse(results).getroot().get("errors") == "1"


def _unfinished_report(tmp_path: Path) -> Path:
    path = tmp_path / "report.jsonl"
    rows = [_HARNESS_ERROR, _START, _FINISH]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


def test_report_refuses_a_run_without_its_test_session(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = _unfinished_report(tmp_path)
    assert report_main(["--report-log", f"demo={report}", "--out", str(tmp_path / "out")]) == 2
    assert "no interpretable evidence records" in capsys.readouterr().err


def test_profile_source_is_incomplete_without_its_test_session(tmp_path: Path) -> None:
    source = profile_report(_unfinished_report(tmp_path))["source"]
    assert source["lifecycle_records"] == {"HarnessError": 1}
    assert source["session_complete"] is False


_COMPLETE = {"summary": {"passed": 1, "incomplete": False}}
_SHARED = {**_COMPLETE, "run": {"isolation": "none"}}
_CRASHED = {"summary": {"passed": 1, "crashed": 1, "incomplete": False}}
_OPEN = [_START, _TEST, _FINISH, _START]


@pytest.mark.parametrize(
    ("rows", "payload", "banner", "warning"),
    [
        ([_START, _TEST, _HARNESS_ERROR, _START, _FINISH], None, True, True),
        (_OPEN, None, True, True),
        (_OPEN, {}, True, True),
        (_OPEN, _COMPLETE, True, True),
        (_OPEN, {**_SHARED, **_CRASHED}, True, True),
        ([_START, _TEST, _FINISH, _FINISH], _CRASHED, True, True),
        ([_START, _TEST, {**_FINISH, "exitstatus": "0"}], _CRASHED, True, True),
        ([_START, _TEST, {**_FINISH, "exitstatus": 5}], _CRASHED, True, True),
        ([_START, {**_FINISH, "exitstatus": 5}, _START, _TEST, _FINISH], None, False, False),
        ([_START, _TEST, {**_FINISH, "exitstatus": 2}], None, True, True),
        ([_START, _TEST, {**_FINISH, "exitstatus": 3}], _COMPLETE, True, True),
        ([_START, _TEST, _FINISH, _START, _FINISH], None, False, False),
        ([_TEST], None, False, False),
        ([_TEST, _HARNESS_ERROR], _COMPLETE, True, True),
        # A provider crash ends a session early; the isolated run then recovers.
        ([_START, _TEST, _START, _TEST, _FINISH], _CRASHED, False, False),
        ([_TEST, _FINISH], {"summary": {"passed": 1, "incomplete": True}}, True, False),
    ],
    ids=[
        "cut-off",
        "open-session",
        "open-session-empty-results",
        "open-session-no-crash",
        "open-session-shared-process",
        "extra-finish",
        "malformed-finish",
        "no-tests-exit-after-a-test",
        "unit-without-tests",
        "interrupted",
        "internal-error-beats-summary",
        "complete",
        "old-log",
        "harness-error-beats-summary",
        "recovered-crash",
        "summary-says-incomplete",
    ],
)
def test_report_says_when_the_run_may_be_unfinished(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rows: list[dict[str, Any]],
    payload: dict[str, Any] | None,
    banner: bool,
    warning: bool,
) -> None:
    report = tmp_path / "report.jsonl"
    report.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    args = ["--report-log", f"demo={report}", "--out", str(tmp_path / "out")]
    if payload is not None:
        results = tmp_path / "results.json"
        results.write_text(json.dumps(payload), encoding="utf-8")
        args += ["--results-json", f"demo={results}"]
    assert report_main(args) == 0
    rendered = (tmp_path / "out" / "demo.md").read_text(encoding="utf-8")
    assert rendered.count("INCOMPLETE COVERAGE") == banner
    assert ("may be missing" in capsys.readouterr().err) is warning


@pytest.mark.parametrize("text", ["<testsuite", '<testsuite tests="one" errors="0"/>', "<other/>"])
def test_unusable_junit_file_is_left_alone(tmp_path: Path, text: str) -> None:
    path = tmp_path / "junit.xml"
    path.write_text(text, encoding="utf-8")
    assert append_junit_incomplete_case(path, "cause") is False
    assert path.read_text(encoding="utf-8") == text


def test_shared_process_results_do_not_hide_an_open_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Uses the results file a real shared-process run writes."""
    _result, results = _run(tmp_path, monkeypatch, "json", [_START, _TEST, _FINISH], ())
    assert json.loads(results.read_text(encoding="utf-8"))["summary"]["incomplete"] is False
    report = tmp_path / "open.jsonl"
    report.write_text("".join(json.dumps(row) + "\n" for row in _OPEN), encoding="utf-8")
    args = ["--report-log", f"demo={report}", "--results-json", f"demo={results}"]
    assert report_main([*args, "--out", str(tmp_path / "out")]) == 0
    assert "may be missing" in capsys.readouterr().err
