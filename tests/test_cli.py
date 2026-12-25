"""Tests for pkcs11-check CLI commands."""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from xml.etree import ElementTree as ET

import pytest

from pkcs11_check import __version__
from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import _report_rollback as report_rollback_mod
from pkcs11_check.core import collection_errors as collection_errors_mod
from pkcs11_check.core import disabled_baseline as disabled_baseline_mod
from pkcs11_check.core._report_records import _write_unit_report_record_cache
from pkcs11_check.core.call_counters import CounterPersistenceError
from pkcs11_check.core.collection import CollectedPytestItem, CollectedSkip
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.file_runner import (
    FileRunResult,
    FileRunState,
    IsolatedReportConfig,
    PublicationError,
    load_run_state,
    run_isolated_pytest_units,
    save_run_state,
)
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.core.test_selection import DisabledBaseline
from tests._plain_cli_runner import PIPED, PlainCliRunner

# Strips ANSI so assertions on message content hold regardless of the caller's
# terminal environment (FORCE_COLOR/TERM). See tests/_plain_cli_runner.py.
runner = PlainCliRunner()


@pytest.fixture(autouse=True)
def _no_metadata_child_spawn(monkeypatch: pytest.MonkeyPatch) -> None:
    """T4-F5: CLI unit tests never spawn the real metadata child.

    Every CLI test uses a present-but-empty dummy.so, whose load always
    fails (module_unloadable => silent None) -- the spawn buys nothing
    here, only ~150 interpreter children of suite time. The silent path
    itself is pinned in test_provenance_metadata.py.
    """
    monkeypatch.setattr(test_cmd, "_collect_module_reported_info", lambda *args, **kwargs: None)


def _auto_discover_with_collected(
    collected: list[CollectedPytestItem],
) -> object:
    """Fake auto discovery that fills collected_out and returns demo units."""

    def fake(
        targets: object,
        default_root: object,
        *,
        pytest_args: object,
        policy_file: object,
        collected_out: list[CollectedPytestItem] | None = None,
        skips_out: object = None,
    ) -> list[str]:
        del targets, default_root, pytest_args, policy_file, skips_out
        if collected_out is not None:
            collected_out.extend(collected)
        return [
            "src/pkcs11_check/testcases/test_demo.py",
            "src/pkcs11_check/testcases/test_marked.py::test_case",
        ]

    return fake


def _ok_preflight(
    module: Path,
    *,
    interface: str,
    slot: int,
    timeout: int,
    output_path: Path,
    counters: object = None,
) -> CapabilityManifest:
    del timeout
    output_path.write_text("{}", encoding="utf-8")
    return CapabilityManifest(
        status="ok",
        module_path=str(module),
        requested_interface=interface,
        interface_version="3.2",
        slot_index=slot,
        slot_count=1,
        mechanisms=[],
    )


def _persist_failure(
    state_file: Path,
    diagnostic: str,
    *,
    report_config: IsolatedReportConfig | None = None,
    resume: bool = False,
) -> bool:
    import io

    from rich.console import Console

    return test_cmd._persist_collection_failure(
        diagnostic=diagnostic,
        state_file=state_file,
        report_config=report_config,
        resume=resume,
        provenance={},
        module=state_file.parent / "dummy.so",
        console=Console(file=io.StringIO(), width=100),
    )


def test_persist_collection_failure_reset_refusal_writes_nothing(
    tmp_path: Path,
) -> None:
    """#88R44-[C]r6: collection-failure persist stops when reset refuses.

    Codex R6: the persist helper called reset fire-and-forget, so a
    refused reset still ended with fresh state + reports over the
    old run's retry inputs. On refusal it must write nothing --
    the state file keeps its bytes and no failure sidecar lands
    (the caller still prints the diagnostic and exits 2).
    """
    from pkcs11_check.core._counters_durability import (
        release_barrier_lock,
        try_acquire_barrier_lock,
    )
    from pkcs11_check.core.file_runner import collection_failure_sidecar_path

    state_file = tmp_path / "state.json"
    state_file.write_text('{"old": true}', encoding="utf-8")
    candidate = tmp_path / "state.json.counters.aaaaaaaa"
    (candidate / "registrations").mkdir(parents=True)
    token = try_acquire_barrier_lock(candidate)
    assert token is not None, "the test holds the rival lock (premise)"
    try:
        _persist_failure(state_file, "boom", report_config=None, resume=False)
    finally:
        release_barrier_lock(token)
    assert state_file.read_text(encoding="utf-8") == '{"old": true}', "state untouched"
    assert not collection_failure_sidecar_path(state_file).exists(), "no sidecar lands"


class TestVersionCommand:
    def test_version_output(self) -> None:
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert f"pkcs11-check {__version__}" in result.output

    def test_version_flag_matches_subcommand(self) -> None:
        """U3: pkcs11-check --version prints the same string, exit 0."""
        flag = runner.invoke(app, ["--version"])
        subcommand = runner.invoke(app, ["version"])
        assert flag.exit_code == 0, flag.output
        assert flag.output == subcommand.output


def test_test_none_json_uses_output_directory_for_report_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    results_path = tmp_path / "nested" / "artifacts" / "results.json"
    observed_dirs: list[Path | None] = []
    real_mkstemp = test_cmd.tempfile.mkstemp

    def observing_mkstemp(*args: object, **kwargs: object) -> tuple[int, str]:
        raw_dir = kwargs.get("dir")
        observed_dirs.append(Path(raw_dir) if isinstance(raw_dir, str) else raw_dir)
        return real_mkstemp(*args, **kwargs)

    def fake_main(args: list[str]) -> int:
        Path(args[args.index("--report-log") + 1]).write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "test_demo.py::test_ok",
                            "when": "call",
                            "outcome": "passed",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 0

    monkeypatch.setattr(test_cmd.tempfile, "mkstemp", observing_mkstemp)
    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(results_path),
            "--isolation",
            "none",
        ],
    )

    assert result.exit_code == 0
    assert observed_dirs[-1] == results_path.parent
    assert results_path.parent.joinpath("report.jsonl").exists()


def test_test_none_non_json_detail_building_streams_report_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")

    def fake_main(args: list[str]) -> int:
        Path(args[args.index("--report-log") + 1]).write_text(
            "\n".join(
                [
                    '{"$report_type":"SessionStart"}',
                    '{"$report_type":"SessionFinish","exitstatus":0}',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 0

    def assert_stream(records: object, **kwargs: object) -> dict[str, object]:
        assert not isinstance(records, list), "detail builder must receive the report stream"
        assert isinstance(records, Iterator), "detail builder must stream, not reify"
        for _record in records:  # drive completion tracking like the real reducer
            pass
        return {"counts": {}, "tests": []}

    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    # The reducer call lives in the shared scan helper since Task 3 (the exit
    # path assembles the same units); the streaming invariant is unchanged.
    monkeypatch.setattr(
        "pkcs11_check.core._jsonl_extract._build_detail_from_report_records",
        assert_stream,
    )

    result = runner.invoke(
        app,
        ["test", "--module", str(module), "--output", "rich", "--isolation", "none"],
    )

    assert result.exit_code == 0


@pytest.mark.parametrize("output", ["json", "junit", "rich"])
def test_test_none_passes_report_log_cli_arg_and_sets_no_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    """None path passes --report-log explicitly, like the isolated path.

    Regression: pytest-reportlog reads config.option.report_log eagerly in its
    own pytest_configure, which on the observed/default installation runs
    before ours (entry-point discovery order + pluggy LIFO hook execution),
    so the late env injection in plugin.py never activated the writer and
    every none+JSON run ended in a HarnessError. The fix passes a real
    --report-log CLI arg (the isolated path's exact spelling) and sets no
    PKCS11_CHECK_REPORT_LOG.
    """
    monkeypatch.delenv("PKCS11_CHECK_REPORT_LOG", raising=False)
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    results_path = tmp_path / "nested" / "results.json"
    captured_args: dict[str, list[str]] = {}
    captured_env: dict[str, bool] = {}
    captured_report: dict[str, Path] = {}

    def fake_main(args: list[str]) -> int:
        captured_args["args"] = list(args)
        captured_env["report_log_set"] = "PKCS11_CHECK_REPORT_LOG" in os.environ
        if "--report-log" in args:
            report_path = Path(args[args.index("--report-log") + 1])
        else:  # pre-fix fallback so the test reaches its assertions
            report_path = Path(os.environ["PKCS11_CHECK_REPORT_LOG"])
        captured_report["path"] = report_path
        report_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "test_demo.py::test_ok",
                            "when": "call",
                            "outcome": "passed",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 0

    monkeypatch.setattr("pkcs11_check.cli.test_cmd.pytest.main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

    cli_args = [
        "test",
        "--module",
        str(module),
        "--output",
        output,
        "--isolation",
        "none",
    ]
    if output in {"json", "junit"}:
        cli_args.extend(["--output-file", str(results_path)])
    result = runner.invoke(app, cli_args)

    assert result.exit_code == 0
    seen_args = captured_args["args"]
    assert "--report-log" in seen_args
    log_index = seen_args.index("--report-log")
    assert Path(seen_args[log_index + 1]) == captured_report["path"]
    assert captured_report["path"].name.startswith("pkcs11-check-jsonl-")
    assert captured_env["report_log_set"] is False
    assert "PKCS11_CHECK_REPORT_LOG" not in os.environ


@pytest.mark.parametrize("output", ["json", "junit", "rich"])
def test_test_none_dropped_execution_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    """Task 3: a D1 landing flips an otherwise-green none run to exit 1."""
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    results_path = tmp_path / "nested" / "results.json"

    def fake_main(args: list[str]) -> int:
        Path(args[args.index("--report-log") + 1]).write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "test_demo.py::test_ok",
                            "when": "call",
                            "outcome": "passed",
                        }
                    ),
                    json.dumps(
                        {
                            "$report_type": "ProcessReport",
                            "target": "probe",
                            "observation": {
                                "target": "probe",
                                "role": "probe",
                                "attempt": 0,
                                "termination": {"kind": "signal", "raw_code": -11},
                                "parent_nodeid": "::test_y",
                            },
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 0

    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

    cli_args = [
        "test",
        "--module",
        str(module),
        "--output",
        output,
        "--isolation",
        "none",
    ]
    if output in {"json", "junit"}:
        cli_args.extend(["--output-file", str(results_path)])
    result = runner.invoke(app, cli_args)

    assert result.exit_code == 1
    if output == "json":
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["incomplete"] is True
    if output == "rich":
        # Rich carries no D1 content (exit-only signal, like JUnit); it must
        # still render without choking on the incomplete payload, and it names
        # the flip so exit 1 is not unexplained (whitespace-normalized: the
        # console may wrap the line).
        assert "provenance:" in (result.output or "")
        flat = " ".join((result.output or "").split())
        assert "INCOMPLETE" in flat
        assert "reported units are incomplete" in flat
    # Note: none+junit XML comes from pytest itself (pkcs11-check only renders
    # the unverified-completion fallback); the green-XML exception is pinned at
    # the payload writer (test_junit_sidecar.py).


@pytest.mark.parametrize("output", ["json", "junit", "rich"])
def test_test_none_healthy_run_exits_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    """Task 3 D1a control: matching carrier + success probe stays green."""

    def fake_main(args: list[str]) -> int:
        observation = {
            "target": "probe",
            "role": "probe",
            "attempt": 0,
            "termination": {"kind": "exit", "raw_code": 0},
            "parent_nodeid": "test_demo.py::test_ok",
        }
        Path(args[args.index("--report-log") + 1]).write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "test_demo.py::test_ok",
                            "when": "call",
                            "outcome": "passed",
                            "user_properties": [["pkcs11_process_observations", [observation]]],
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 0

    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    results_path = tmp_path / "nested" / "results.json"
    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

    cli_args = [
        "test",
        "--module",
        str(module),
        "--output",
        output,
        "--isolation",
        "none",
    ]
    if output in {"json", "junit"}:
        cli_args.extend(["--output-file", str(results_path)])
    result = runner.invoke(app, cli_args)

    assert result.exit_code == 0
    if output == "json":
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["incomplete"] is False
        (unit,) = payload["units"]
        assert "incomplete" not in unit
        assert [row["parent_nodeid"] for row in unit["executions"]] == ["test_demo.py::test_ok"]


def _d1_jsonl(path: Path, records: list[dict[str, object]]) -> None:
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")


def _d1_cli_args(module: Path, output: str, results_path: Path | None) -> list[str]:
    cli_args = [
        "test",
        "--module",
        str(module),
        "--output",
        output,
        "--isolation",
        "none",
    ]
    if results_path is not None:
        cli_args.extend(["--output-file", str(results_path)])
    return cli_args


@pytest.mark.parametrize("output", ["json", "junit", "rich"])
def test_test_isolated_dropped_execution_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    """Task 3: an otherwise-green isolated CLI run flips on a D1 landing."""

    def fake_run(cmd: list[str], **kwargs: object) -> tuple[int, str, str, dict[str, object]]:
        jsonl_path = Path(cmd[cmd.index("--report-log") + 1])
        _d1_jsonl(
            jsonl_path,
            [
                {"$report_type": "SessionStart"},
                {
                    "$report_type": "TestReport",
                    "nodeid": "test_demo.py::test_ok",
                    "when": "call",
                    "outcome": "passed",
                },
                {
                    "$report_type": "ProcessReport",
                    "target": "probe",
                    "observation": {
                        "target": "probe",
                        "role": "probe",
                        "attempt": 0,
                        "termination": {"kind": "signal", "raw_code": -11},
                        "parent_nodeid": "::test_y",
                    },
                },
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        return 0, "", "", {}

    def fake_preflight(
        module: Path,
        *,
        interface: str,
        slot: int,
        timeout: int,
        output_path: Path,
        counters: object = None,
    ) -> CapabilityManifest:
        manifest = _ok_preflight(
            module,
            interface=interface,
            slot=slot,
            timeout=timeout,
            output_path=output_path,
            counters=counters,
        )
        output_path.write_text(
            json.dumps(
                {
                    "status": manifest.status,
                    "module_path": manifest.module_path,
                    "requested_interface": manifest.requested_interface,
                    "interface_version": manifest.interface_version,
                    "slot_index": manifest.slot_index,
                    "slot_count": manifest.slot_count,
                    "mechanisms": manifest.mechanisms,
                }
            ),
            encoding="utf-8",
        )
        return manifest

    stub = tmp_path / "test_demo.py"
    stub.write_text("def test_ok() -> None:\n    assert True\n", encoding="utf-8")
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    suffix = {"json": "results.json", "junit": "results.xml", "rich": "unused.json"}[output]
    results_path = tmp_path / suffix
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", lambda *args, **kwargs: ["test_demo.py"])
    monkeypatch.setattr("pkcs11_check.core.file_runner._run_subprocess_tee", fake_run)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", fake_preflight)

    args = [
        "test",
        str(stub),
        "--module",
        str(module),
        "--isolation",
        "file",
        "--output",
        output,
        "--state-file",
        str(tmp_path / "state.json"),
        "--policy-file",
        str(tmp_path / "policy.json"),
    ]
    if output != "rich":
        args += ["--output-file", str(results_path)]
    result = runner.invoke(app, args)

    assert result.exit_code == 1
    if output == "json":
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["incomplete"] is True
        rows = [row for unit in payload["units"] for row in unit.get("executions", [])]
        assert "::test_y" in [row.get("parent_nodeid") for row in rows]
    elif output == "junit":
        root = ET.parse(results_path).getroot()
        assert root.attrib["failures"] == "0"
        assert root.attrib["errors"] == "0"
    elif output == "rich":
        flat = " ".join((result.output or "").split())
        assert "INCOMPLETE" in flat
        assert "reported units are incomplete" in flat


def test_test_none_cross_drive_owner_with_result_stays_green(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Task 3 D1a control: headed rows whose owner has a result stay green."""

    def fake_main(args: list[str]) -> int:
        _d1_jsonl(
            Path(args[args.index("--report-log") + 1]),
            [
                {"$report_type": "SessionStart"},
                {
                    "$report_type": "TestReport",
                    "nodeid": "C:/work/test_demo.py::test_ok",
                    "when": "call",
                    "outcome": "passed",
                },
                {
                    "$report_type": "TestReport",
                    "nodeid": "D:/work/test_demo.py::test_ok",
                    "when": "call",
                    "outcome": "passed",
                },
                {
                    "$report_type": "ProcessReport",
                    "target": "probe",
                    "observation": {
                        "target": "probe",
                        "role": "probe",
                        "attempt": 0,
                        "termination": {"kind": "exit", "raw_code": 0},
                        "parent_nodeid": "C:/work/test_demo.py::test_ok",
                    },
                },
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        return 0

    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    results_path = tmp_path / "nested" / "results.json"
    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

    result = runner.invoke(app, _d1_cli_args(module, "json", results_path))

    assert result.exit_code == 0
    payload = json.loads(results_path.read_text(encoding="utf-8"))
    assert payload["summary"]["incomplete"] is False
    assert all("incomplete" not in unit for unit in payload["units"])
    rows = [row for unit in payload["units"] for row in unit.get("executions", [])]
    assert [row["parent_nodeid"] for row in rows] == ["C:/work/test_demo.py::test_ok"]


def test_test_none_file_less_passing_carrier_explains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Task 3 D1a control: a file-less row with a passing same-ID carrier stays green.

    Plan line 138: carrier node ID EQUALS the declared parent (winning or
    not) means NO flag. The passing `::test_x` report explains the probe
    row even though passed reports never reach `tests[]` (tier-2 B1: the
    live builder consults all logical outcomes, not the failing-only set).
    """

    def fake_main(args: list[str]) -> int:
        _d1_jsonl(
            Path(args[args.index("--report-log") + 1]),
            [
                {"$report_type": "SessionStart"},
                {
                    "$report_type": "TestReport",
                    "nodeid": "test_demo.py::test_ok",
                    "when": "call",
                    "outcome": "passed",
                },
                {
                    "$report_type": "TestReport",
                    "nodeid": "::test_x",
                    "when": "call",
                    "outcome": "passed",
                },
                {
                    "$report_type": "ProcessReport",
                    "target": "probe",
                    "observation": {
                        "target": "probe",
                        "role": "probe",
                        "attempt": 0,
                        "termination": {"kind": "exit", "raw_code": 0},
                        "parent_nodeid": "::test_x",
                    },
                },
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        )
        return 0

    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    results_path = tmp_path / "nested" / "results.json"
    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

    result = runner.invoke(app, _d1_cli_args(module, "json", results_path))

    assert result.exit_code == 0
    payload = json.loads(results_path.read_text(encoding="utf-8"))
    assert payload["summary"]["incomplete"] is False
    assert all("incomplete" not in unit for unit in payload["units"])
    rows = [row for unit in payload["units"] for row in unit.get("executions", [])]
    assert [row["parent_nodeid"] for row in rows] == ["::test_x"]


def test_test_none_json_real_pytest_main_produces_report_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E2E: none+JSON with a real in-process pytest.main writes report records.

    The stub test touches no fixtures, so no PKCS#11 module is needed beyond
    the existing dummy.so path. Pre-fix this ends in HarnessError (the report
    log stays empty); post-fix the SessionStart/TestReport/SessionFinish
    records flow and results.json assembles.

    In-process (not a subprocess) by design: the production none path calls
    pytest.main in-process, so only an in-process run exercises the real
    plugin-ordering interaction. Hermeticity holds because the stub lives in
    tmp_path (its own rootdir: no repo conftest/ini apply) and the none path
    already passes -p no:cacheprovider.
    """
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    stub = tmp_path / "test_stub_ok.py"
    stub.write_text("def test_ok() -> None:\n    assert True\n", encoding="utf-8")
    results_path = tmp_path / "artifacts" / "results.json"

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(results_path),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            str(stub),
        ],
    )

    assert result.exit_code == 0
    report_path = results_path.parent / "report.jsonl"
    records = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    types = [record.get("$report_type") for record in records]
    assert "SessionStart" in types
    assert "TestReport" in types
    assert "SessionFinish" in types
    assert "HarnessError" not in types
    payload = json.loads(results_path.read_text(encoding="utf-8"))
    assert payload["summary"]["failed"] == 0


class TestCompareCoverageCommand:
    def test_compare_coverage_reports_loss_and_can_fail(self, tmp_path: Path) -> None:
        baseline_dir = tmp_path / "baseline"
        candidate_dir = tmp_path / "candidate"
        baseline_dir.mkdir()
        candidate_dir.mkdir()
        (baseline_dir / "coverage.json").write_text(
            json.dumps(
                {
                    "mechanism_coverage": {
                        "accepted_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                        "attempted_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                    }
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (candidate_dir / "coverage.json").write_text(
            json.dumps(
                {
                    "mechanism_coverage": {
                        "accepted_names": ["CKM_AES_CBC"],
                        "attempted_names": ["CKM_AES_CBC"],
                    }
                }
            )
            + "\n",
            encoding="utf-8",
        )

        result = PIPED.invoke(
            app,
            [
                "compare-coverage",
                str(baseline_dir),
                str(candidate_dir),
                "--output",
                "json",
                "--fail-on-loss",
            ],
        )

        assert result.exit_code == 1
        payload = json.loads(result.output)
        assert payload["has_loss"] is True
        assert payload["lost_by_state"] == {
            "accepted": ["CKM_AES_GCM"],
            "attempted": ["CKM_AES_GCM"],
        }


def _stub_preflight_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    """Install the canned ok/3.2/empty-mechanisms preflight stub.

    Shared by the eight ``TestTestCommand`` preamble tests: the stub
    writes ``{}`` to the output path and returns an ok manifest. The
    ``mechanisms=[]`` field is invisible to the tests' own asserts (see
    the CLI preamble pins), so the stub body must stay exact.
    """
    monkeypatch.setattr(
        test_cmd,
        "run_preflight_subprocess",
        lambda module, *, interface, slot, timeout, output_path, counters=None: (
            output_path.write_text("{}", encoding="utf-8"),
            CapabilityManifest(
                status="ok",
                module_path=str(module),
                requested_interface=interface,
                interface_version="3.2",
                slot_index=slot,
                slot_count=1,
                mechanisms=[],
            ),
        )[1],
    )


class TestTestCommand:
    @pytest.fixture(autouse=True)
    def _own_run_directory(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The default state and result files are relative: keep them out of the checkout."""
        monkeypatch.chdir(tmp_path)

    def test_test_requires_module(self) -> None:
        result = runner.invoke(app, ["test"])
        assert result.exit_code != 0

    def test_test_nonexistent_module(self) -> None:
        result = runner.invoke(app, ["test", "--module", "/nonexistent.so"])
        assert result.exit_code == 3

    def test_test_file_isolation_invokes_runner(self, tmp_path: Path, monkeypatch: object) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        called: dict[str, object] = {}

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            on_summary_saved: object = None,
        ) -> int:
            del console
            called["units"] = units
            called["pytest_args"] = pytest_args
            called["timeout"] = timeout
            called["state_file"] = state_file
            called["policy_file"] = policy_file
            called["report_config"] = report_config
            called["resume"] = resume
            called["stop_on_failure"] = stop_on_failure
            called["granularity"] = granularity
            called["max_crashes_per_file"] = max_crashes_per_file
            called["deselect_by_file"] = deselect_by_file
            called["baseline_fingerprint"] = baseline_fingerprint
            return 7

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "1234",
                "--so-pin",
                "9876",
                "--isolation",
                "file",
                "--timeout",
                "33",
                "--resume",
                "--stop-on-failure",
                "--max-crashes-per-file",
                "5",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 7
        assert called["units"] == [str(Path(test_cmd._TESTCASES_DIR) / "test_alpha.py")]
        assert called["timeout"] == 33
        assert called["state_file"] == state_file
        assert called["policy_file"] == Path(".pkcs11-check-isolation-policy.json")
        assert called["resume"] is True
        assert called["stop_on_failure"] is True
        assert called["granularity"] == "file"
        assert called["max_crashes_per_file"] == 5
        assert "--p11-pin" not in called["pytest_args"]
        assert "--p11-so-pin" not in called["pytest_args"]
        assert "--p11-manifest" in called["pytest_args"]

    def test_test_forwards_ckr_strict_to_pytest_args(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Q2-M2: dropping the --ckr-strict forwarding must fail loudly here."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        seen: list[list[str]] = []

        def fake_run(units: object, pytest_args: list[str], *args: object, **kwargs: object) -> int:
            seen.append(list(pytest_args))
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [
                str(default_root / "test_alpha.py")
            ],
        )
        base = ["test", "--module", str(module), "--isolation", "file"]
        assert runner.invoke(app, [*base, "--ckr-strict"]).exit_code == 0
        assert runner.invoke(app, base).exit_code == 0
        assert seen[0].count("--ckr-strict") == 1
        assert "--ckr-strict" not in seen[1]

    @pytest.mark.parametrize(
        ("args", "env", "told"),
        [
            ([], None, True),
            ([], "", True),
            (["--so-pin", ""], "5678", True),
            (["--so-pin", "5678"], None, False),
            ([], "5678", False),
        ],
    )
    def test_a_run_without_an_so_pin_says_what_it_skips(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        args: list[str],
        env: str | None,
        told: bool,
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.delenv("P11TEST_SO_PIN", raising=False)
        if env is not None:
            monkeypatch.setenv("P11TEST_SO_PIN", env)
        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", lambda *_a, **_k: 0)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "discover_pytest_units", lambda *_a, **_k: ["test_alpha.py"])
        result = runner.invoke(app, ["test", "--module", str(module), "--isolation", "file", *args])
        assert result.exit_code == 0, result.output
        assert ("No SO PIN" in result.output) is told, result.output

    def test_test_bad_pin_fails_fast_without_running_units(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U1: wrong PIN prints one message and exits 2; no units run."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        def bad_pin_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("pin_incorrect")

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", bad_pin_probe)
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--pin", "9999", "--isolation", "file"],
        )
        assert result.exit_code == 2, result.output
        assert result.output.count("PIN incorrect for slot 0") == 1, result.output
        assert "pkcs11-check doctor" in result.output
        assert called == []

    def test_fresh_reset_refusal_exits_2_everything_intact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R44-[C]r6: fresh CLI stops on reset refusal; state+evidence intact.

        Codex R6: the CLI called reset fire-and-forget, then ran
        the world over the refused inputs -- and it deleted the
        stale preflight evidence BEFORE reset, so even the retry
        inputs were gone. On refusal: exit 2, the runner never
        runs, the state file keeps its bytes, and the preflight
        evidence stays (its deletion moves after reset admission).
        """
        from pkcs11_check.core._counters_durability import (
            release_barrier_lock,
            try_acquire_barrier_lock,
        )
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        state_file.write_text('{"old": true}', encoding="utf-8")
        candidate = tmp_path / "state.json.counters.aaaaaaaa"
        (candidate / "registrations").mkdir(parents=True)
        evidence = preflight_evidence_path_for_state(state_file)
        evidence.write_text("stale-round", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        def good_pin_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("ok")

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", good_pin_probe)
        token = try_acquire_barrier_lock(candidate)
        assert token is not None, "the test holds the rival lock (premise)"
        try:
            result = runner.invoke(
                app,
                [
                    "test",
                    "--module",
                    str(module),
                    "--isolation",
                    "file",
                    "--state-file",
                    str(state_file),
                ],
            )
        finally:
            release_barrier_lock(token)
        assert result.exit_code == 2, result.output
        assert called == [], "the runner never runs"
        assert state_file.read_text(encoding="utf-8") == '{"old": true}', "state intact"
        assert evidence.read_text(encoding="utf-8") == "stale-round", "evidence intact"

    def test_fresh_reset_admission_clears_preflight_evidence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R44-[C]r6 control: admitted reset still clears stale evidence.

        The preflight-evidence deletion moved after reset admission;
        a fresh run with no contention still deletes the stale
        evidence and proceeds to the runner.
        """
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        state_file.write_text('{"old": true}', encoding="utf-8")
        evidence = preflight_evidence_path_for_state(state_file)
        evidence.write_text("stale-round", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        def good_pin_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("ok")

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", good_pin_probe)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 0, result.output
        assert called == ["run"], "the runner proceeds"
        assert not evidence.exists(), "stale evidence cleared after admission"

    def test_resume_without_state_still_clears_preflight_evidence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#88R44-[C]r6: resume-without-state keeps its evidence clearing.

        The early deletion now covers only resume-without-state
        (fresh runs delete after reset admission instead); a resume
        with no state file still drops the stale evidence and
        proceeds.
        """
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        evidence = preflight_evidence_path_for_state(state_file)
        evidence.write_text("stale-round", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--state-file",
                str(state_file),
                "--resume",
            ],
        )
        assert result.exit_code == 0, result.output
        assert called == ["run"], "the runner proceeds"
        assert not evidence.exists(), "stale evidence cleared without state"

    def test_test_good_pin_runs_units(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U1 control: a correct PIN proceeds to the runner unchanged."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        def good_pin_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("ok")

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", good_pin_probe)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [],
        )
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--pin", "1234", "--isolation", "file"],
        )
        assert "PIN incorrect" not in result.output
        assert called == ["run"]

    def test_test_explicit_empty_pin_skips_login_probe(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B7: --pin "" overrides as absent, never inheriting a set env PIN."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.setenv("P11TEST_PIN", "env-pin-must-not-win")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        def recording_probe(*args: object, **kwargs: object) -> LoginProbe:
            called.append("probe")
            return LoginProbe("ok")

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", recording_probe)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [],
        )
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--pin", "", "--isolation", "file"],
        )
        assert result.exit_code == 0, result.output
        assert called == ["run"], called

    def test_test_omitted_pin_falls_through_to_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B7 control: only an omitted --pin inherits a pre-existing env PIN."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.setenv("P11TEST_PIN", "env-pin")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        def recording_probe(*args: object, **kwargs: object) -> LoginProbe:
            called.append("probe")
            return LoginProbe("ok")

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", recording_probe)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [],
        )
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--isolation", "file"],
        )
        assert result.exit_code == 0, result.output
        assert called == ["probe", "run"], called

    def test_test_pin_probe_crashed_fails_fast(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R18-1b: a provider that dies on login refuses the suite (exit 1)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        def crashed_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("crashed", "login probe crashed (SIGSEGV)")

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", crashed_probe)
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--pin", "1234", "--isolation", "file"],
        )
        assert result.exit_code == 1, result.output
        assert "refusing to run the suite" in " ".join(result.output.split())
        assert called == []

    def test_test_pin_probe_timeout_fails_fast(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R18-1b: a provider that hangs on login refuses the suite (exit 1)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        def hung_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("timeout", "login probe timed out after 10s")

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", hung_probe)
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--pin", "1234", "--isolation", "file"],
        )
        assert result.exit_code == 1, result.output
        assert "refusing to run the suite" in " ".join(result.output.split())
        assert called == []

    def test_test_pin_probe_crashed_json_writes_results_and_evidence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R19-1: a crashed probe in JSON mode leaves results + report.jsonl."""
        from pkcs11_check.core.preflight import append_preflight_evidence

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        output_path = tmp_path / "out.json"

        def crashed_probe(*args: object, **kwargs: object) -> LoginProbe:
            append_preflight_evidence(kwargs["counters"].evidence_path, [{"probe": "evidence"}])
            return LoginProbe("crashed", "login probe crashed (SIGSEGV)", -11)

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", crashed_probe)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "1234",
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(output_path),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(output_path.read_text(encoding="utf-8"))
        assert payload["summary"]["incomplete"] is True
        assert payload["units"][0]["status"] == "crashed"
        # The report writer abs-normalizes signal codes (shared with the
        # manifest path): raw -11 renders as 11.
        assert payload["units"][0]["returncode"] == 11
        report_jsonl = output_path.parent / "report.jsonl"
        assert "probe" in report_jsonl.read_text(encoding="utf-8")

    def test_test_pin_probe_timeout_json_uses_124(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R19-1: a hung probe in JSON mode reports timeout/124, incomplete."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        output_path = tmp_path / "out.json"

        def hung_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("timeout", "login probe timed out after 10s", 1)

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", hung_probe)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "1234",
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(output_path),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(output_path.read_text(encoding="utf-8"))
        assert payload["summary"]["incomplete"] is True
        assert payload["units"][0]["status"] == "timeout"
        assert payload["units"][0]["returncode"] == 124

    def test_test_pin_probe_crashed_none_json_writes_results(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R19-1: none-mode probe crash still leaves the requested report."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        output_path = tmp_path / "out.json"

        def crashed_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("crashed", "login probe crashed (SIGSEGV)", -11)

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", crashed_probe)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "1234",
                "--isolation",
                "none",
                "--output",
                "json",
                "--output-file",
                str(output_path),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(output_path.read_text(encoding="utf-8"))
        assert payload["summary"]["incomplete"] is True
        assert payload["units"][0]["status"] == "crashed"

    def test_test_pin_probe_crashed_text_writes_no_results(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R19-1 control: text mode keeps message-only refusal (no files)."""
        monkeypatch.chdir(tmp_path)
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        def crashed_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("crashed", "login probe crashed (SIGSEGV)", -11)

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", crashed_probe)
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--pin", "1234", "--isolation", "file"],
        )
        assert result.exit_code == 1, result.output
        assert not (tmp_path / "pkcs11-check-results.json").exists()
        assert not (tmp_path / "report.jsonl").exists()

    def test_test_pin_incorrect_json_writes_no_results(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R19-1 control: usage errors (exit 2) write no report, as before."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        output_path = tmp_path / "out.json"

        def bad_pin_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("pin_incorrect")

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", bad_pin_probe)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "9999",
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(output_path),
            ],
        )
        assert result.exit_code == 2, result.output
        assert not output_path.exists()

    def test_test_pin_probe_error_warns_and_proceeds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R18-1b control: an inconclusive probe warns loudly, suite runs."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        def error_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("error", "no probe result")

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", error_probe)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [],
        )
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--pin", "1234", "--isolation", "file"],
        )
        assert result.exit_code == 0, result.output
        assert "login probe inconclusive" in result.output
        assert called == ["run"]

    def test_test_pin_probe_error_escapes_hostile_detail(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R19-4: provider bytes in the probe detail render literally."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        def hostile_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("error", "[/red]")

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", hostile_probe)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [],
        )
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--pin", "1234", "--isolation", "file"],
        )
        assert result.exit_code == 0, result.output
        assert "Traceback" not in result.output
        assert "[/red]" in result.output
        assert called == ["run"]

    def test_test_resume_wrong_pin_preserves_prior_provider_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R18-1b: on resume the saved crash (exit 1) wins over fresh exit 2."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["provider.py"],
                fingerprint="prior",
                results=[FileRunResult("provider.py", "crashed", -11, 0.1)],
            ),
        )

        def bad_pin_probe(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("pin_incorrect")

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", bad_pin_probe)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "9999",
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )
        assert result.exit_code == 1, result.output
        assert "PIN incorrect for slot 0" in result.output

    def test_test_isolated_interrupt_exits_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B6: a user interrupt mid-run exits 2 (incomplete), not 130."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        def interrupted_run(*args: object, **kwargs: object) -> int:
            raise KeyboardInterrupt

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", interrupted_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [
                str(default_root / "test_alpha.py")
            ],
        )
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--ignore-disabled-tests",
            ],
        )
        assert result.exit_code == 2, result.output
        assert "Traceback" not in result.output

    def test_test_isolated_interrupt_keeps_prior_provider_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B6: on resume, durable findings upgrade the interrupt exit to 1."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["provider.py"],
                fingerprint="prior",
                results=[FileRunResult("provider.py", "crashed", -11, 0.1)],
            ),
        )

        def interrupted_run(*args: object, **kwargs: object) -> int:
            raise KeyboardInterrupt

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", interrupted_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )
        assert result.exit_code == 1, result.output

    def test_test_isolated_interrupt_sees_current_run_findings(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B6: a fresh run interrupted after a unit crashed exits 1.

        The run loop saves each completed unit before the next starts, so the
        interrupt arm reads current-run evidence -- the same precedence the
        non-isolated path applies to its captured report.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        def crash_then_interrupt(*args: object, **kwargs: object) -> int:
            state_file = kwargs["state_file"]
            assert isinstance(state_file, Path)
            save_run_state(
                state_file,
                FileRunState(
                    units=["provider.py"],
                    fingerprint="fresh",
                    results=[FileRunResult("provider.py", "crashed", -11, 0.1)],
                ),
            )
            raise KeyboardInterrupt

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", crash_then_interrupt)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [
                str(default_root / "test_alpha.py")
            ],
        )
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--state-file",
                str(tmp_path / "state.json"),
                "--ignore-disabled-tests",
            ],
        )
        assert result.exit_code == 1, result.output

    def test_test_preflight_interrupt_exits_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B6: an interrupt during preflight exits 2 (nothing ran)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        def interrupted_preflight(*args: object, **kwargs: object) -> CapabilityManifest:
            raise KeyboardInterrupt

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", interrupted_preflight)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--ignore-disabled-tests",
            ],
        )
        assert result.exit_code == 2, result.output
        assert "Traceback" not in result.output

    def test_test_login_probe_interrupt_exits_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B6: an interrupt during the login probe exits 2 (nothing ran)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        def interrupted_login(*args: object, **kwargs: object) -> LoginProbe:
            raise KeyboardInterrupt

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", interrupted_login)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "1234",
                "--isolation",
                "file",
                "--ignore-disabled-tests",
            ],
        )
        assert result.exit_code == 2, result.output
        assert "Traceback" not in result.output

    def test_test_resume_barrier_interrupt_exits_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R5-4: an interrupt during resume-barrier prep exits 2, not 130."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        def interrupted_barrier(*args: object, **kwargs: object) -> dict[str, object]:
            raise KeyboardInterrupt

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "prepare_resume", interrupted_barrier)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(tmp_path / "state.json"),
                "--ignore-disabled-tests",
            ],
        )
        assert result.exit_code == 2, result.output
        assert "Traceback" not in result.output

    def test_test_resume_barrier_interrupt_keeps_prior_provider_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R5-4: the barrier arm consults the right state file (1 on findings)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["provider.py"],
                fingerprint="prior",
                results=[FileRunResult("provider.py", "crashed", -11, 0.1)],
            ),
        )

        def interrupted_barrier(*args: object, **kwargs: object) -> dict[str, object]:
            raise KeyboardInterrupt

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "prepare_resume", interrupted_barrier)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )
        assert result.exit_code == 1, result.output

    def test_test_empty_match_fails_fast_without_running_units(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U11: a selection matching nothing exits 2 before any unit runs."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [
                str(default_root / "test_alpha.py")
            ],
        )
        monkeypatch.setattr(
            test_cmd, "collect_pytest_items_with_skips", lambda targets, args: ([], [])
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--match",
                "zzz_no_such_test_zzz",
                "--isolation",
                "file",
            ],
        )
        assert result.exit_code == 2, result.output
        assert "0 tests matched" in result.output
        assert called == []

    def test_test_matched_but_all_units_excluded_names_exclusion(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """M3/M5: matched-but-excluded says so; does not claim 0 matched."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [],
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: (
                [CollectedPytestItem(nodeid="a.py::t", file_path="a.py", markers=[])],
                [],
            ),
        )
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--match", "t", "--isolation", "file"],
        )
        assert result.exit_code == 2, result.output
        assert "1 tests matched but all units were excluded" in result.output
        assert "0 tests matched" not in result.output
        assert called == []

    def test_test_empty_match_reports_collection_skips(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R18-2a: a skipped module's reason survives the empty-selection gate."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        target = tmp_path / "test_acvp_sha3.py"
        target.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [str(target)],
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: (
                [],
                [CollectedSkip(nodeid="test_acvp_sha3.py", reason="vectors not cloned")],
            ),
        )
        result = runner.invoke(
            app,
            ["test", "--module", str(module), str(target), "--isolation", "file"],
        )
        assert result.exit_code == 2, result.output
        assert "0 tests matched" in result.output
        assert "skipped at collection: vectors not cloned" in result.output
        assert called == []

    def test_test_empty_match_caps_collection_skips(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R18-2a: many collection skips render capped, with a remainder line."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        target = tmp_path / "test_many.py"
        target.write_text("", encoding="utf-8")

        def fake_run(*args: object, **kwargs: object) -> int:
            return 0

        skips = [
            CollectedSkip(nodeid=f"test_{index}.py", reason="vectors not cloned")
            for index in range(11)
        ]
        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [str(target)],
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: ([], skips),
        )
        result = runner.invoke(
            app,
            ["test", "--module", str(module), str(target), "--isolation", "file"],
        )
        assert result.exit_code == 2, result.output
        assert "test_9.py" in result.output
        assert "test_10.py" not in result.output
        assert "and 1 more skipped at collection" in result.output

    def test_test_matched_but_all_excluded_with_scheduled_file_exits(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R18-2b (M3b): the only matched node disabled, a zero-match file
        scheduled -> fail fast instead of a vacuous run."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        seed_file = tmp_path / "test_seed.py"
        encrypt_file = tmp_path / "test_encrypt.py"
        seed_file.write_text("", encoding="utf-8")
        encrypt_file.write_text("", encoding="utf-8")
        matched = f"{seed_file}::test_seed_key_gen"
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [
                str(seed_file),
                str(encrypt_file),
            ],
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: (
                [CollectedPytestItem(nodeid=matched, file_path=str(seed_file), markers=[])],
                [],
            ),
        )
        monkeypatch.setattr(
            disabled_baseline_mod,
            "load_disabled_baseline",
            lambda path: DisabledBaseline(
                source_path=Path("config/disabled-tests.txt"),
                disabled_nodeids=frozenset({matched}),
                fingerprint="baseline-fp-test",
            ),
            raising=False,
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                str(seed_file),
                str(encrypt_file),
                "--match",
                "test_seed_key_gen",
                "--isolation",
                "file",
            ],
        )
        assert result.exit_code == 2, result.output
        assert "1 tests matched but every matched test was excluded" in result.output
        assert called == []

    def test_test_matched_disabled_unmatched_scheduled_file_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R18-2b control: baseline misses the match -> explicit targets run."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        seed_file = tmp_path / "test_seed.py"
        encrypt_file = tmp_path / "test_encrypt.py"
        seed_file.write_text("", encoding="utf-8")
        encrypt_file.write_text("", encoding="utf-8")
        matched = f"{seed_file}::test_seed_key_gen"
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [
                str(seed_file),
                str(encrypt_file),
            ],
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: (
                [CollectedPytestItem(nodeid=matched, file_path=str(seed_file), markers=[])],
                [],
            ),
        )
        monkeypatch.setattr(
            disabled_baseline_mod,
            "load_disabled_baseline",
            lambda path: DisabledBaseline(
                source_path=Path("config/disabled-tests.txt"),
                disabled_nodeids=frozenset({f"{seed_file}::test_unrelated"}),
                fingerprint="baseline-fp-test",
            ),
            raising=False,
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                str(seed_file),
                str(encrypt_file),
                "--match",
                "test_seed_key_gen",
                "--isolation",
                "file",
            ],
        )
        assert result.exit_code == 0, result.output
        assert "were excluded" not in result.output
        assert called == ["run"]

    def test_test_disabled_baseline_zero_match_warns_in_preflight_and_summary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """GH #128: a non-empty baseline matching zero items warns loudly, twice."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        seed_file = tmp_path / "test_seed.py"
        encrypt_file = tmp_path / "test_encrypt.py"
        seed_file.write_text("", encoding="utf-8")
        encrypt_file.write_text("", encoding="utf-8")
        baseline_file = tmp_path / "ghost-disabled.txt"
        baseline_file.write_text(
            "src/pkcs11_check/testcases/test_ghost.py::test_nope\n"
            "src/pkcs11_check/testcases/test_ghost.py::TestGhost::test_nope_cls\n",
            encoding="utf-8",
        )
        matched = f"{seed_file}::test_seed_key_gen"
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(baseline_file))
        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [
                str(seed_file),
                str(encrypt_file),
            ],
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: (
                [CollectedPytestItem(nodeid=matched, file_path=str(seed_file), markers=[])],
                [],
            ),
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                str(seed_file),
                str(encrypt_file),
                "--match",
                "test_seed_key_gen",
                "--isolation",
                "file",
            ],
        )
        assert result.exit_code == 0, result.output
        # The test runner wraps long console lines, possibly mid-word; flatten
        # before matching phrases, strip all whitespace for the file name.
        flat = " ".join(result.output.split())
        compact = "".join(result.output.split())
        assert "disabled" in flat
        assert "ghost-disabled.txt" in compact
        assert flat.count("matched 0 collected items") == 2
        assert called == ["run"]

    def test_test_disabled_baseline_empty_file_is_silent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """GH #128: an empty baseline (comments only) warns about nothing."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        seed_file = tmp_path / "test_seed.py"
        seed_file.write_text("", encoding="utf-8")
        baseline_file = tmp_path / "empty-disabled.txt"
        baseline_file.write_text("# nothing disabled yet\n\n", encoding="utf-8")
        matched = f"{seed_file}::test_seed_key_gen"
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(baseline_file))
        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [str(seed_file)],
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: (
                [CollectedPytestItem(nodeid=matched, file_path=str(seed_file), markers=[])],
                [],
            ),
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                str(seed_file),
                "--match",
                "test_seed_key_gen",
                "--isolation",
                "file",
            ],
        )
        assert result.exit_code == 0, result.output
        assert "matched 0 collected items" not in result.output
        assert "Disabled baseline" not in result.output
        assert called == ["run"]

    def test_test_disabled_baseline_matching_entries_are_silent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """GH #128 control: a baseline that matches something warns about nothing."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        seed_file = tmp_path / "test_seed.py"
        seed_file.write_text("", encoding="utf-8")
        baseline_file = tmp_path / "live-disabled.txt"
        baseline_file.write_text(f"{seed_file}::test_dropped\n", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(baseline_file))
        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [str(seed_file)],
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: (
                [
                    CollectedPytestItem(
                        nodeid=f"{seed_file}::test_dropped",
                        file_path=str(seed_file),
                        markers=[],
                    ),
                    CollectedPytestItem(
                        nodeid=f"{seed_file}::test_kept",
                        file_path=str(seed_file),
                        markers=[],
                    ),
                ],
                [],
            ),
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                str(seed_file),
                "--match",
                "test_dropped or test_kept",
                "--isolation",
                "file",
            ],
        )
        assert result.exit_code == 0, result.output
        flat = " ".join(result.output.split())
        assert "1 deselected in scheduled units" in flat
        assert "matched 0 collected items" not in flat
        assert called == ["run"]

    def test_test_no_selection_zero_units_skips_fast_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """M5: without any selection, empty units never hit the U11 error."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [],
        )
        result = runner.invoke(app, ["test", "--module", str(module), "--isolation", "file"])
        assert "0 tests matched" not in result.output
        assert "were excluded" not in result.output
        assert called == ["run"]

    def test_test_nonempty_match_runs_units(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U11 control: a matching selection proceeds to the runner."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: list[str] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            called.append("run")
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [
                str(default_root / "test_alpha.py")
            ],
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: (
                [
                    CollectedPytestItem(
                        nodeid="test_alpha.py::test_hit", file_path="test_alpha.py", markers=[]
                    )
                ],
                [],
            ),
        )
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--match", "test_hit", "--isolation", "file"],
        )
        assert "0 tests matched" not in result.output
        assert called == ["run"]

    def test_test_text_run_ends_with_unit_totals(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U5: a text-mode run ends with a totals line."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"

        def fake_run(*args: object, **kwargs: object) -> int:
            assert isinstance(kwargs["state_file"], Path)
            save_run_state(
                kwargs["state_file"],
                FileRunState(
                    units=["a.py", "b.py"],
                    fingerprint="fp",
                    results=[
                        FileRunResult("a.py", "passed", 0, 0.1),
                        FileRunResult("b.py", "failed", 1, 0.2),
                    ],
                ),
            )
            return 1

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: (
                [CollectedPytestItem(nodeid="a.py::t", file_path="a.py", markers=[])],
                [],
            ),
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        assert "Totals: 1 failed, 1 passed (2 total)" in result.output

    def test_test_corrupt_state_skips_totals_without_masking_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """M2: a malformed state file never masks the run's exit code."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"

        def fake_run(*args: object, **kwargs: object) -> int:
            assert isinstance(kwargs["state_file"], Path)
            kwargs["state_file"].write_text("[]", encoding="utf-8")
            return 3

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 3, result.output
        assert "Totals:" not in result.output
        assert "Traceback" not in result.output

    def test_test_totals_escapes_hostile_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """R18-4: tampered statuses render literally, never crash the exit."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"

        def fake_run(*args: object, **kwargs: object) -> int:
            assert isinstance(kwargs["state_file"], Path)
            save_run_state(
                kwargs["state_file"],
                FileRunState(
                    units=["a.py"],
                    fingerprint="fp",
                    results=[FileRunResult("a.py", "[/red]", 0, 0.1)],
                ),
            )
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "Traceback" not in result.output
        assert "[/red]" in result.output

    def test_test_json_run_prints_no_text_totals(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U5 control: JSON mode keeps totals in the file, not on console."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"

        def fake_run(*args: object, **kwargs: object) -> int:
            assert isinstance(kwargs["state_file"], Path)
            save_run_state(
                kwargs["state_file"],
                FileRunState(
                    units=["a.py"],
                    fingerprint="fp",
                    results=[FileRunResult("a.py", "passed", 0, 0.1)],
                ),
            )
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, args: (
                [CollectedPytestItem(nodeid="a.py::t", file_path="a.py", markers=[])],
                [],
            ),
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--state-file",
                str(state_file),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
            ],
        )
        assert "Totals:" not in result.output

    def test_unit_display_quiet_by_default_loud_when_verbose(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U6: chatter hidden by default, shown with --verbose or DEBUG."""
        assert test_cmd._unit_display_quiet(False) is True
        assert test_cmd._unit_display_quiet(True) is False
        import logging

        monkeypatch.setattr(logging.getLogger(), "level", logging.DEBUG)
        assert test_cmd._unit_display_quiet(False) is False

    def test_test_threads_quiet_display_to_runner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U6: default runs hide unit chatter; --verbose shows it."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        seen: list[object] = []

        def fake_run(*args: object, **kwargs: object) -> int:
            seen.append(kwargs.get("quiet_unit_display"))
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        runner.invoke(app, ["test", "--module", str(module), "--isolation", "file"])
        runner.invoke(app, ["test", "--module", str(module), "--isolation", "file", "--verbose"])
        assert seen == [True, False], seen

    def test_provenance_explains_dev_checkout_suffix(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U4: a git-describe version says once that it is a dev checkout."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        def fake_run(*args: object, **kwargs: object) -> int:
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "_build_run_provenance",
            lambda *a, **k: {
                "framework": {"version": "v0.3.0-71-gabc1234-dirty", "source": "git-describe"},
                "provider": {},
            },
        )
        result = runner.invoke(app, ["test", "--module", str(module), "--isolation", "file"])
        assert "v0.3.0-71-gabc1234-dirty (dev checkout)" in result.output

    def test_provenance_clean_for_package_version(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U4 control: a package version prints with no suffix clause."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        def fake_run(*args: object, **kwargs: object) -> int:
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "_build_run_provenance",
            lambda *a, **k: {
                "framework": {"version": "0.3.1", "source": "package"},
                "provider": {},
            },
        )
        result = runner.invoke(app, ["test", "--module", str(module), "--isolation", "file"])
        assert "pkcs11-check 0.3.1 |" in result.output
        assert "dev checkout" not in result.output

    def test_sessions_hidden_from_help_but_still_accepted(self) -> None:
        """U13: the dead --sessions knob is hidden, not removed."""
        help_text = runner.invoke(app, ["test", "--help"])
        assert help_text.exit_code == 0, help_text.output
        assert "--sessions" not in help_text.output
        parsed = runner.invoke(
            app, ["test", "--module", "m.so", "--sessions", "4", "--show-config"]
        )
        assert parsed.exit_code == 0, parsed.output

    def test_sessions_warning_fires_in_every_mode(self, capsys: pytest.CaptureFixture[str]) -> None:
        """N5: the dead --sessions warning fires in none mode too."""
        test_cmd._warn_ignored_sessions(4, "file")
        test_cmd._warn_ignored_sessions(4, "none")
        test_cmd._warn_ignored_sessions(1, "none")
        err = capsys.readouterr().err
        assert err.count("--sessions is ignored") == 2, err
        assert "--isolation none mode" in err

    def test_sessions_warns_in_isolated_modes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """U13: passing --sessions warns that it is ignored."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        def fake_run(*args: object, **kwargs: object) -> int:
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--isolation", "file", "--sessions", "4"],
        )
        assert "--sessions is ignored" in result.output

    def test_resume_barrier_refusal_names_fresh_run_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """S12: a failed resume barrier refuses loudly and names the way out."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "prepare_resume", lambda *a, **k: {"barrier_ok": False})
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(tmp_path / "state.json"),
            ],
        )
        assert result.exit_code == 2, result.output
        assert "without proven quiescence" in result.output
        assert "without --resume" in result.output

    def test_test_restores_pin_env(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.setenv("P11TEST_PIN", "outer-secret")

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                units,
                pytest_args,
                timeout,
                state_file,
                policy_file,
                report_config,
                resume,
                stop_on_failure,
                console,
                granularity,
                max_crashes_per_file,
                deselect_by_file,
                baseline_fingerprint,
            )
            assert os.environ["P11TEST_PIN"] == "1234"
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "1234",
                "--isolation",
                "file",
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 0
        assert os.environ["P11TEST_PIN"] == "outer-secret"

    def test_test_restores_so_pin_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.setenv("P11TEST_SO_PIN", "outer-so")

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                units,
                pytest_args,
                timeout,
                state_file,
                policy_file,
                report_config,
                resume,
                stop_on_failure,
                console,
                granularity,
                max_crashes_per_file,
                deselect_by_file,
                baseline_fingerprint,
            )
            assert os.environ["P11TEST_SO_PIN"] == "9999"
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )
        _stub_preflight_subprocess(monkeypatch)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--so-pin",
                "9999",
                "--isolation",
                "file",
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 0
        assert os.environ["P11TEST_SO_PIN"] == "outer-so"

    def test_test_exports_and_restores_wrap_key_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # F-002: the KEK travels by env only; the outer environment is restored.
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.setenv("P11TEST_WRAP_KEY_VALUE", "outer-kek")

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                units,
                timeout,
                state_file,
                policy_file,
                report_config,
                resume,
                stop_on_failure,
                console,
                granularity,
                max_crashes_per_file,
                deselect_by_file,
                baseline_fingerprint,
            )
            assert os.environ["P11TEST_WRAP_KEY_VALUE"] == "ab" * 16
            assert "--p11-wrap-key-value" not in pytest_args
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--wrap-key-value",
                "ab" * 16,
                "--isolation",
                "file",
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 0
        assert os.environ["P11TEST_WRAP_KEY_VALUE"] == "outer-kek"

    def test_test_test_isolation_invokes_runner(self, tmp_path: Path, monkeypatch: object) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: dict[str, object] = {}

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            collected_items: object = None,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                pytest_args,
                timeout,
                state_file,
                policy_file,
                report_config,
                resume,
                stop_on_failure,
                console,
                max_crashes_per_file,
                deselect_by_file,
                baseline_fingerprint,
            )
            called["units"] = units
            called["granularity"] = granularity
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                "src/pkcs11_check/testcases/test_demo.py::test_case"
            ],
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, pytest_args: (
                [  # type: ignore[arg-type]
                    CollectedPytestItem(
                        nodeid="src/pkcs11_check/testcases/test_demo.py::test_case",
                        file_path="src/pkcs11_check/testcases/test_demo.py",
                        markers=[],
                    )
                ],
                [],
            ),
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                output_path.write_text("{}", encoding="utf-8"),
                CapabilityManifest(
                    status="ok",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version="3.2",
                    slot_index=slot,
                    slot_count=1,
                    mechanisms=[],
                ),
            )[1],
        )

        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--isolation", "test", "src/pkcs11_check/testcases"],
        )

        assert result.exit_code == 0
        assert called["units"] == ["src/pkcs11_check/testcases/test_demo.py::test_case"]
        assert called["granularity"] == "test"

    def test_test_auto_isolation_invokes_mixed_runner(
        self, tmp_path: Path, monkeypatch: object
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        collected = [
            CollectedPytestItem(
                nodeid="src/pkcs11_check/testcases/test_demo.py::test_case",
                file_path="src/pkcs11_check/testcases/test_demo.py",
                markers=[],
            )
        ]
        called: dict[str, object] = {}

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            collected_items: list[CollectedPytestItem] | None = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                pytest_args,
                timeout,
                state_file,
                policy_file,
                report_config,
                resume,
                stop_on_failure,
                console,
                max_crashes_per_file,
                deselect_by_file,
                baseline_fingerprint,
            )
            called["units"] = units
            called["granularity"] = granularity
            called["collected_items"] = collected_items
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_auto_isolation_units",
            _auto_discover_with_collected(collected),  # type: ignore[arg-type]
        )
        _stub_preflight_subprocess(monkeypatch)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "auto",
                "src/pkcs11_check/testcases",
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 0
        assert called["units"] == [
            "src/pkcs11_check/testcases/test_demo.py",
            "src/pkcs11_check/testcases/test_marked.py::test_case",
        ]
        assert called["granularity"] == "mixed"
        assert called["collected_items"] == collected

    def test_test_auto_collection_failure_json_preserves_diagnostic_and_replaces_stale_artifacts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        output_path = tmp_path / "artifacts" / "results.json"
        state_path = tmp_path / "state.json"
        report_path = output_path.parent / "report.jsonl"
        output_path.parent.mkdir()
        output_path.write_text("stale results", encoding="utf-8")
        report_path.write_text("stale report", encoding="utf-8")
        for name in ("quality.json", "coverage.json", "provisioning.json"):
            (output_path.parent / name).write_text("stale", encoding="utf-8")
        state_path.write_text('{"stale": true}\n', encoding="utf-8")
        cache_dir = state_path.parent / f".{state_path.name}.report-records"
        cache_dir.mkdir()
        (cache_dir / "stale.jsonl").write_text("stale\n", encoding="utf-8")
        collection_sidecar = state_path.with_name(f"{state_path.name}.collection.jsonl")
        collection_sidecar.write_text("stale\n", encoding="utf-8")

        diagnostic = "ImportError: Error importing plugin benchmark"

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        def fail_collection(*_args: object, **_kwargs: object) -> list[str]:
            assert not output_path.exists()
            assert not report_path.exists()
            assert not state_path.exists()
            raise ValueError(diagnostic)

        monkeypatch.setattr(test_cmd, "discover_auto_isolation_units", fail_collection)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "auto",
                "--output",
                "json",
                "--output-file",
                str(output_path),
                "--state-file",
                str(state_path),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 2
        payload = json.loads(output_path.read_text(encoding="utf-8"))
        assert payload["summary"]["error"] >= 1
        assert payload["summary"]["incomplete"] is True
        assert payload["units"][0]["incomplete"] is True
        records = [
            json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()
        ]
        assert records[0] == {
            "$report_type": "IsolatedUnitReport",
            "target": "<collection>",
            "attempt": 0,
        }
        assert [record["$report_type"] for record in records] == [
            "IsolatedUnitReport",
            "CollectReport",
        ]
        collects = [record for record in records if record["$report_type"] == "CollectReport"]
        assert len(collects) == 1
        assert diagnostic in collects[0]["longrepr"]
        assert payload["provenance"]
        assert not state_path.exists()
        assert not (cache_dir / "stale.jsonl").exists()
        assert "stale" not in collection_sidecar.read_text(encoding="utf-8")
        assert "stale" not in report_path.read_text(encoding="utf-8")
        for name in ("quality.json", "coverage.json", "provisioning.json"):
            artifact = output_path.parent / name
            assert not artifact.exists() or "stale" not in artifact.read_text(encoding="utf-8")

    def test_test_auto_collection_failure_junit_is_an_error_with_diagnostic(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        output_path = tmp_path / "artifacts" / "results.xml"
        state_path = tmp_path / "state.json"
        diagnostic = "ImportError: Error importing plugin benchmark"

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        def fail_collection(*_args: object, **_kwargs: object) -> list[str]:
            raise ValueError(diagnostic)

        monkeypatch.setattr(test_cmd, "discover_auto_isolation_units", fail_collection)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "auto",
                "--output",
                "junit",
                "--output-file",
                str(output_path),
                "--state-file",
                str(state_path),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 2
        junit = output_path.read_text(encoding="utf-8")
        assert 'errors="1"' in junit
        assert "<error" in junit
        assert diagnostic in junit

    def test_test_auto_collection_failure_resume_preserves_prior_report_evidence(
        self, tmp_path: Path
    ) -> None:
        state_path = tmp_path / "state.json"
        output_path = tmp_path / "results.json"
        report_path = tmp_path / "report.jsonl"
        save_run_state(
            state_path,
            FileRunState(
                units=["old.py"],
                fingerprint="old-fingerprint",
                results=[FileRunResult("old.py", "passed", 0, 0.1)],
            ),
        )
        report_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "old.py::test_ok",
                            "when": "call",
                            "outcome": "passed",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        _persist_failure(
            state_path,
            "ImportError: current collection failed",
            report_config=IsolatedReportConfig("json", output_path, jsonl_path=report_path),
            resume=True,
        )

        merged = report_path.read_text(encoding="utf-8")
        assert "old.py::test_ok" in merged
        assert "ImportError: current collection failed" in merged
        payload = json.loads(output_path.read_text(encoding="utf-8"))
        assert payload["summary"]["passed"] == 1
        assert payload["summary"]["error"] == 1
        assert payload["summary"]["incomplete"] is True
        saved = json.loads(state_path.read_text(encoding="utf-8"))
        assert saved["units"] == ["old.py"]
        assert saved["fingerprint"] == "old-fingerprint"
        assert {result["target"] for result in saved["results"]} == {"old.py"}

        _persist_failure(
            state_path,
            "ImportError: current collection failed",
            report_config=IsolatedReportConfig("json", output_path, jsonl_path=report_path),
            resume=True,
        )
        records = [
            json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()
        ]
        assert sum(record["$report_type"] == "CollectReport" for record in records) == 1

        _persist_failure(
            state_path,
            "ImportError: changed collection failure",
            report_config=IsolatedReportConfig("json", output_path, jsonl_path=report_path),
            resume=True,
        )
        records = [
            json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()
        ]
        collects = [record for record in records if record["$report_type"] == "CollectReport"]
        assert len(collects) == 2
        assert "changed collection failure" in collects[-1]["longrepr"]

    @pytest.mark.parametrize(
        ("status", "returncode"),
        [("failed", 1), ("crashed", -11)],
        ids=["provider-failure", "provider-crash"],
    )
    def test_collection_failure_json_keeps_prior_result_without_raw_report(
        self, tmp_path: Path, status: str, returncode: int
    ) -> None:
        state_path = tmp_path / "state.json"
        output_path = tmp_path / "results.json"
        target = "provider/test_backend.py"
        save_run_state(
            state_path,
            FileRunState(
                units=[target],
                fingerprint="prior-fingerprint",
                results=[FileRunResult(target, status, returncode, 0.1)],
            ),
        )

        _persist_failure(
            state_path,
            "current collection failed",
            report_config=IsolatedReportConfig(
                "json", output_path, jsonl_path=tmp_path / "report.jsonl"
            ),
            resume=True,
        )

        payload = json.loads(output_path.read_text(encoding="utf-8"))
        units = {unit["target"]: unit for unit in payload["units"]}
        provider = units[target]
        assert provider["status"] == status
        assert provider["counts"][status] == 1
        assert "incomplete" not in provider
        assert payload["summary"][status] == 1
        assert payload["summary"]["error"] == 1
        assert payload["summary"]["incomplete"] is True

    def test_collection_failure_json_keeps_prior_xfail_details(self, tmp_path: Path) -> None:
        state_path = tmp_path / "state.json"
        output_path = tmp_path / "results.json"
        target = "provider/test_backend.py"
        xfail_record = {
            "$report_type": "TestReport",
            "nodeid": f"{target}::test_expected_refusal",
            "when": "call",
            "outcome": "skipped",
            "wasxfail": "provider limitation",
        }
        report_path = tmp_path / "report.jsonl"
        report_path.write_text(json.dumps(xfail_record) + "\n", encoding="utf-8")
        save_run_state(
            state_path,
            FileRunState(
                units=[target],
                fingerprint="prior-fingerprint",
                results=[FileRunResult(target, "passed", 0, 0.1)],
                report_records_by_unit={target: [xfail_record]},
            ),
        )

        _persist_failure(
            state_path,
            "current collection failed",
            report_config=IsolatedReportConfig("json", output_path, jsonl_path=report_path),
            resume=True,
        )

        payload = json.loads(output_path.read_text(encoding="utf-8"))
        provider = next(unit for unit in payload["units"] if unit["target"] == target)
        assert provider["status"] == "passed"
        assert provider["counts"]["xfailed"] == 1
        assert provider["tests"][0]["outcome"] == "xfailed"
        assert payload["summary"]["xfailed"] == 1
        assert payload["summary"]["error"] == 1

    def test_global_collection_sidecar_survives_successful_resume(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state_path = tmp_path / "state.json"
        output_path = tmp_path / "results.json"
        report_path = tmp_path / "report.jsonl"
        target = tmp_path / "test_ok.py"
        target.write_text("def test_ok():\n    assert True\n", encoding="utf-8")

        _persist_failure(
            state_path,
            "global collection interrupted",
            report_config=IsolatedReportConfig("json", output_path, jsonl_path=report_path),
            resume=True,
        )
        assert not state_path.exists()

        def fake_run(cmd: list[str], **_: object) -> tuple[int, str, str]:
            report = Path(cmd[cmd.index("--report-log") + 1])
            report.write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps(
                            {
                                "$report_type": "TestReport",
                                "nodeid": f"{target}::test_ok",
                                "when": "call",
                                "outcome": "passed",
                            }
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return 0, "", ""

        # Admit (the helper returns bool since R44-[C]r6; None would refuse).
        monkeypatch.setattr(test_cmd, "_reset_fresh_run_artifacts", lambda *_: True)
        monkeypatch.setattr("pkcs11_check.core.file_runner._run_subprocess_tee", fake_run)
        run_isolated_pytest_units(
            [str(target)],
            [],
            timeout=12,
            state_file=state_path,
            policy_file=None,
            report_config=IsolatedReportConfig("json", output_path, jsonl_path=report_path),
            resume=True,
            stop_on_failure=False,
            console=SimpleNamespace(print=lambda *_args, **_kwargs: None),
            granularity="file",
        )
        merged = report_path.read_text(encoding="utf-8")
        assert "global collection interrupted" in merged
        payload = json.loads(output_path.read_text(encoding="utf-8"))
        assert payload["summary"]["incomplete"] is True

    def test_global_collection_failure_without_output_keeps_sidecar(self, tmp_path: Path) -> None:
        state_path = tmp_path / "state.json"
        _persist_failure(state_path, "global collection failed")
        sidecar = state_path.with_name(f"{state_path.name}.collection.jsonl")
        assert sidecar.exists()
        assert "global collection failed" in sidecar.read_text(encoding="utf-8")
        assert not state_path.exists()

    def test_collection_skip_is_not_a_harness_error(self, tmp_path: Path) -> None:
        report_path = tmp_path / "report.jsonl"
        output_path = tmp_path / "results.json"
        report_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "CollectReport",
                            "nodeid": "test_empty.py",
                            "when": "collect",
                            "outcome": "skipped",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 5}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        payload = test_cmd.postprocess_jsonl_to_unified(report_path, output_path)
        assert payload["summary"]["error"] == 0
        assert payload["summary"]["incomplete"] is False

    def test_test_defaults_to_auto_isolation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: dict[str, object] = {}

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                units,
                pytest_args,
                timeout,
                state_file,
                policy_file,
                report_config,
                resume,
                stop_on_failure,
                console,
                max_crashes_per_file,
                deselect_by_file,
                baseline_fingerprint,
            )
            called["granularity"] = granularity
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_auto_isolation_units",
            lambda targets, default_root, **_rest: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                output_path.write_text("{}", encoding="utf-8"),
                CapabilityManifest(
                    status="ok",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version="3.2",
                    slot_index=slot,
                    slot_count=1,
                    mechanisms=[],
                ),
            )[1],
        )

        result = runner.invoke(app, ["test", "--module", str(module), "--ignore-disabled-tests"])

        assert result.exit_code == 0
        assert called["granularity"] == "mixed"

    def test_test_auto_resume_reuses_saved_units(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        collected = [
            CollectedPytestItem(nodeid="saved.py::test_case", file_path="saved.py", markers=[])
        ]
        called: dict[str, object] = {}

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            collected_items: list[CollectedPytestItem] | None = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                pytest_args,
                timeout,
                state_file,
                policy_file,
                report_config,
                stop_on_failure,
                console,
                max_crashes_per_file,
                deselect_by_file,
                baseline_fingerprint,
            )
            called["units"] = units
            called["resume"] = resume
            called["granularity"] = granularity
            called["collected_items"] = collected_items
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "load_run_state",
            lambda path: SimpleNamespace(  # type: ignore[arg-type]
                units=["saved.py", "saved.py::test_case"], results=[], fingerprint="", choice=None
            ),
        )
        monkeypatch.setattr(
            test_cmd,
            "discover_auto_isolation_units",
            lambda *_a, **_k: pytest.fail(  # type: ignore[arg-type]
                "auto discovery should not run for resume with saved state"
            ),
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, pytest_args: (collected, []),  # type: ignore[arg-type]
        )
        _stub_preflight_subprocess(monkeypatch)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "auto",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 0
        assert called["units"] == ["saved.py", "saved.py::test_case"]
        assert called["resume"] is True
        assert called["granularity"] == "mixed"
        assert called["collected_items"] == collected

    def test_test_auto_resume_rejects_unexpanded_subprocess_per_test_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        marked_file = tmp_path / "test_marked.py"
        marked_file.write_text("def test_one():\n    assert True\n", encoding="utf-8")

        monkeypatch.setattr(
            test_cmd,
            "load_run_state",
            lambda path: SimpleNamespace(units=[str(marked_file)], choice=None),  # type: ignore[arg-type]
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda targets, pytest_args: (
                [  # type: ignore[arg-type]
                    CollectedPytestItem(
                        nodeid=f"{marked_file}::test_one",
                        file_path=str(marked_file),
                        markers=["subprocess_per_test"],
                    )
                ],
                [],
            ),
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                output_path.write_text("{}", encoding="utf-8"),
                CapabilityManifest(
                    status="ok",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version="3.2",
                    slot_index=slot,
                    slot_count=1,
                    mechanisms=[],
                ),
            )[1],
        )
        monkeypatch.setattr(
            test_cmd,
            "run_isolated_pytest_units",
            lambda *_a, **_k: pytest.fail("stale unexpanded state must not run"),  # type: ignore[arg-type]
        )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "auto",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 2
        assert "subprocess_per_test file was not expanded" in result.output

    @pytest.mark.parametrize(
        ("mode", "output_name", "expected_name"),
        [
            ("auto", "json", "pkcs11-check-results.json"),
            ("file", "junit", "pkcs11-check-results.xml"),
            ("test", "json", "pkcs11-check-results.json"),
        ],
    )
    def test_test_isolation_builds_report_config(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mode: str,
        output_name: str,
        expected_name: str,
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: dict[str, object] = {}

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            collected_items: list[CollectedPytestItem] | None = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                units,
                pytest_args,
                timeout,
                state_file,
                policy_file,
                resume,
                stop_on_failure,
                console,
                granularity,
                max_crashes_per_file,
                deselect_by_file,
                baseline_fingerprint,
            )
            called["report_config"] = report_config
            called["collected_items"] = collected_items
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_auto_isolation_units",
            lambda targets, default_root, **_rest: [str(default_root / "test_alpha.py")],  # type: ignore[arg-type]
        )
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [
                str(default_root / "test_alpha.py")
            ],  # type: ignore[arg-type]
        )
        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            lambda *_args, **_kwargs: pytest.fail(  # type: ignore[arg-type]
                "ignored disabled baseline must not trigger metadata collection"
            ),
        )
        _stub_preflight_subprocess(monkeypatch)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                mode,
                "--output",
                output_name,
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 0
        report_config = called["report_config"]
        assert report_config is not None
        assert getattr(report_config, "output_format") == output_name
        assert Path(getattr(report_config, "output_path")).name == expected_name
        if mode == "file":
            assert called["collected_items"] is None

    def test_test_file_isolation_resume_mismatch_is_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        state_file.write_text(
            '{"fingerprint":"old","results":[],"units":["a.py"]}\n', encoding="utf-8"
        )
        _stub_preflight_subprocess(monkeypatch)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 2
        assert "belongs to a different isolated run" in " ".join(result.output.split())

    def test_test_none_json_writes_quality_report(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "artifacts" / "results.json"

        def fake_main(args: list[str]) -> int:
            report_log = args[args.index("--report-log") + 1]
            Path(report_log).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps(
                            {
                                "$report_type": "TestReport",
                                "nodeid": "test_demo.py::test_ok",
                                "when": "call",
                                "outcome": "passed",
                                "duration": 0.1,
                            }
                        ),
                        json.dumps(
                            {
                                "$report_type": "SelectionReport",
                                "selection_coverage": {
                                    "encrypt_roundtrip": {
                                        "selected_mechanisms": [
                                            "CKM_AES_CBC",
                                            "CKM_AES_GCM",
                                        ],
                                        "rejected_mechanisms": [],
                                        "rejected_reason_counts": {},
                                    }
                                },
                            }
                        ),
                        json.dumps(
                            {
                                "$report_type": "CoverageReport",
                                "function_coverage": {
                                    "available": 1,
                                    "called_names": ["C_Encrypt"],
                                    "uncalled_names": [],
                                    "called_counts": {"C_Encrypt": 1},
                                    "bootstrap_counts": {},
                                },
                                "mechanism_coverage": {
                                    "available": 2,
                                    "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
                                    "invoked": 1,
                                    "invoked_names": ["CKM_AES_CBC"],
                                    "invoked_counts": {"CKM_AES_CBC": 1},
                                    "not_invoked": 1,
                                    "not_invoked_names": ["CKM_AES_GCM"],
                                    "invoked_detail": ["encrypt_roundtrip"],
                                    "invoked_detail_counts": {"encrypt_roundtrip": 1},
                                },
                            }
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return 0

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        _stub_preflight_subprocess(monkeypatch)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--isolation",
                "none",
            ],
        )

        assert result.exit_code == 0
        assert results_path.exists()
        assert results_path.parent.joinpath("report.jsonl").exists()
        assert results_path.parent.joinpath("coverage.json").exists()
        quality_path = results_path.parent / "quality.json"
        assert quality_path.exists()
        report = json.loads(quality_path.read_text(encoding="utf-8"))
        assert report["schema_version"] == "1"
        assert report["selection_findings"][0]["selected_but_not_invoked"] == ["CKM_AES_GCM"]

    def test_test_none_json_keeps_native_collection_error_in_report_and_results(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "artifacts" / "results.json"
        results_path.parent.mkdir()
        for name in ("coverage.json", "provisioning.json"):
            (results_path.parent / name).write_text("stale", encoding="utf-8")
        diagnostic = "SyntaxError: invalid syntax"

        def fake_main(args: list[str]) -> int:
            report_log = args[args.index("--report-log") + 1]
            Path(report_log).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps(
                            {
                                "$report_type": "CollectReport",
                                "nodeid": "test_broken.py",
                                "when": "collect",
                                "outcome": "failed",
                                "longrepr": diagnostic,
                            }
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 2}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return 2

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--isolation",
                "none",
            ],
        )

        assert result.exit_code == 2
        report_path = results_path.parent / "report.jsonl"
        assert diagnostic in report_path.read_text(encoding="utf-8")
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["error"] == 2
        assert payload["summary"]["failed"] == 0
        assert payload["summary"]["xfailed"] == 0
        assert payload["summary"]["incomplete"] is True
        assert payload["units"][0]["incomplete"] is True
        assert not (results_path.parent / "coverage.json").exists()
        assert not (results_path.parent / "provisioning.json").exists()

    def test_test_none_json_empty_reportlog_gets_collection_error_artifacts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "artifacts" / "results.json"
        results_path.parent.mkdir()
        for name in ("coverage.json", "provisioning.json"):
            (results_path.parent / name).write_text("stale", encoding="utf-8")

        def fake_main(args: list[str]) -> int:
            Path(args[args.index("--report-log") + 1]).write_text("", encoding="utf-8")
            return 2

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--isolation",
                "none",
            ],
        )

        assert result.exit_code == 2
        report_path = results_path.parent / "report.jsonl"
        records = [
            json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()
        ]
        assert len(records) == 1
        assert records[0]["$report_type"] == "HarnessError"
        assert records[0]["returncode"] == 2
        assert records[0]["completion_verified"] is False
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["error"] == 1
        assert payload["summary"]["incomplete"] is True
        assert payload["units"][0]["incomplete"] is True
        assert not (results_path.parent / "coverage.json").exists()
        assert not (results_path.parent / "provisioning.json").exists()

    @pytest.mark.parametrize("returncode", [2, 3, 4])
    def test_test_none_json_preserves_harness_returncode_and_public_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "nested" / "results.json"

        def fake_main(args: list[str]) -> int:
            Path(args[args.index("--report-log") + 1]).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps(
                            {
                                "$report_type": "TestReport",
                                "nodeid": "test_demo.py::test_ok",
                                "when": "call",
                                "outcome": "passed",
                            }
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": returncode}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return returncode

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--isolation",
                "none",
            ],
        )

        assert result.exit_code == 2
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["units"][0]["returncode"] == returncode
        assert payload["units"][0]["completion_verified"] is False
        assert payload["units"][0]["incomplete"] is True
        assert payload["summary"]["failed"] == 0
        assert payload["summary"]["incomplete"] is True

    def test_test_none_json_provider_failure_wins_over_harness_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "nested" / "results.json"

        def fake_main(args: list[str]) -> int:
            Path(args[args.index("--report-log") + 1]).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps(
                            {
                                "$report_type": "TestReport",
                                "nodeid": "test_demo.py::test_failed",
                                "when": "call",
                                "outcome": "failed",
                                "longrepr": "provider failure",
                            }
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 2}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return 2

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--isolation",
                "none",
            ],
        )

        assert result.exit_code == 1
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["failed"] == 1
        assert payload["summary"]["incomplete"] is True

    def test_test_none_interrupt_shape_without_finish_exits_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B6 pin: a none-path interrupt (no SessionFinish) exits 2.

        pytest catches the interrupt itself and returns INTERRUPTED; the CLI
        maps it to public 2 -- the parity anchor for the isolated arm.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "nested" / "results.json"

        def fake_main(args: list[str]) -> int:
            Path(args[args.index("--report-log") + 1]).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps(
                            {
                                "$report_type": "TestReport",
                                "nodeid": "test_demo.py::test_ok",
                                "when": "call",
                                "outcome": "passed",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return int(pytest.ExitCode.INTERRUPTED)

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--isolation",
                "none",
            ],
        )
        assert result.exit_code == 2, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["incomplete"] is True

    def test_test_none_interrupt_shape_with_failure_exits_1(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B6 pin: partial provider evidence upgrades the interrupt exit to 1."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "nested" / "results.json"

        def fake_main(args: list[str]) -> int:
            Path(args[args.index("--report-log") + 1]).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps(
                            {
                                "$report_type": "TestReport",
                                "nodeid": "test_demo.py::test_failed",
                                "when": "call",
                                "outcome": "failed",
                                "longrepr": "provider failure",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return int(pytest.ExitCode.INTERRUPTED)

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--isolation",
                "none",
            ],
        )
        assert result.exit_code == 1, result.output

    @pytest.mark.parametrize(
        ("output", "returncode", "finish", "expected_exit"),
        [
            ("rich", 0, None, 1),
            ("junit", 1, 0, 1),
            ("json", 1, 0, 1),
            ("json", 2, 2, 2),
            ("rich", 5, 5, 2),
        ],
        ids=[
            "missing-finish",
            "mismatched-finish",
            "harness-exit",
            "harness-exit-json",
            "empty-session",
        ],
    )
    def test_test_none_validates_report_completion_for_every_output(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        output: str,
        returncode: int,
        finish: int | None,
        expected_exit: int,
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "nested" / "results.json"

        def fake_main(args: list[str]) -> int:
            report_path = Path(args[args.index("--report-log") + 1])
            records = [json.dumps({"$report_type": "SessionStart"})]
            if returncode != 5:
                records.append(
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "test_demo.py::test_ok",
                            "when": "call",
                            "outcome": "passed",
                        }
                    )
                )
            if finish is not None:
                records.append(json.dumps({"$report_type": "SessionFinish", "exitstatus": finish}))
            report_path.write_text("\n".join(records) + "\n", encoding="utf-8")
            return returncode

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        args = [
            "test",
            "--module",
            str(module),
            "--output",
            output,
            "--isolation",
            "none",
        ]
        if output in {"json", "junit"}:
            args.extend(["--output-file", str(results_path)])
        result = runner.invoke(app, args)

        assert result.exit_code == expected_exit
        if output == "json":
            payload = json.loads(results_path.read_text(encoding="utf-8"))
            assert payload["summary"]["incomplete"] is True
            assert payload["units"]
            assert payload["units"][0]["completion_verified"] is False
            assert payload["units"][0]["incomplete"] is True
            report_records = [
                json.loads(line)
                for line in (results_path.parent / "report.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            harness = [
                record for record in report_records if record["$report_type"] == "HarnessError"
            ]
            assert len(harness) == 1
            assert harness[0]["returncode"] == returncode
            assert harness[0]["completion_verified"] is False
        else:
            assert not (tmp_path / "pkcs11-check-results.json").exists()
            if output == "rich" and (finish is None or finish != returncode):
                assert "INCOMPLETE" in result.output
            if output == "junit":
                root = ET.parse(results_path).getroot()
                assert root.attrib["tests"] == "1"
                assert root.attrib["errors"] == "1"
                error = root.find("testcase/error")
                assert error is not None
                assert error.attrib["type"] == "incomplete"

    @pytest.mark.parametrize("output", ["rich", "junit"])
    @pytest.mark.parametrize("provider_failure", [False, True])
    def test_test_none_non_json_collects_report_log_and_provider_wins(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        output: str,
        provider_failure: bool,
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        observed: dict[str, Path] = {}
        output_path = tmp_path / "nested" / "results.xml"

        def fake_main(args: list[str]) -> int:
            report_path = Path(args[args.index("--report-log") + 1])
            observed["path"] = report_path
            report_path.write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        *(
                            [
                                json.dumps(
                                    {
                                        "$report_type": "TestReport",
                                        "nodeid": "test_demo.py::test_failed",
                                        "when": "call",
                                        "outcome": "failed",
                                        "longrepr": "provider diagnostic",
                                    }
                                )
                            ]
                            if provider_failure
                            else []
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 2}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            assert report_path.exists()
            return 2

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        args = [
            "test",
            "--module",
            str(module),
            "--output",
            output,
            "--isolation",
            "none",
        ]
        if output == "junit":
            args.extend(["--output-file", str(output_path)])
        result = runner.invoke(
            app,
            args,
        )

        assert result.exit_code == (1 if provider_failure else 2)
        report_path = observed["path"]
        assert not report_path.exists()
        if output == "junit":
            root = ET.parse(output_path).getroot()
            assert root.attrib["tests"] == ("2" if provider_failure else "1")
            assert root.attrib["failures"] == ("1" if provider_failure else "0")
            assert root.attrib["errors"] == "1"
            if provider_failure:
                assert root.find("testcase/failure") is not None
                assert root.find("testcase/error") is not None

    def test_test_none_json_writes_quality_report_when_jsonl_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "artifacts" / "results.json"

        def fake_main(args: list[str]) -> int:
            del args
            return 0

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        _stub_preflight_subprocess(monkeypatch)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--isolation",
                "none",
            ],
        )

        assert result.exit_code == 1
        quality_path = results_path.parent / "quality.json"
        assert quality_path.exists()
        report = json.loads(quality_path.read_text(encoding="utf-8"))
        assert report["schema_version"] == "1"
        assert "selection telemetry not provided" in report["data_quality_warnings"]

    def test_test_none_honors_disabled_baseline_by_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: dict[str, object] = {}
        caller_deselect_file = tmp_path / "caller-deselect.txt"
        restored: dict[str, str | None] = {}

        def fake_main(args: list[str]) -> int:
            deselect_path = Path(os.environ["PKCS11_CHECK_DESELECT_FILE"])
            called["path"] = deselect_path
            called["text"] = deselect_path.read_text(encoding="utf-8")
            Path(args[args.index("--report-log") + 1]).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return 0

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(
            disabled_baseline_mod,
            "load_disabled_baseline",
            lambda path: DisabledBaseline(
                source_path=Path("config/disabled-tests.txt"),
                disabled_nodeids=frozenset({"test_demo.py::test_disabled"}),
                fingerprint="baseline-fp",
            ),
            raising=False,
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                output_path.write_text("{}", encoding="utf-8"),
                CapabilityManifest(
                    status="ok",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version="3.2",
                    slot_index=slot,
                    slot_count=1,
                    mechanisms=[],
                ),
            )[1],
        )
        real_ensure_completion = test_cmd._ensure_nonisolated_completion_record

        def observe_restored_deselect_file(
            report_path: Path,
            *,
            returncode: int,
            stdout: str,
            stderr: str,
        ) -> bool:
            restored["value"] = os.environ.get("PKCS11_CHECK_DESELECT_FILE")
            return real_ensure_completion(
                report_path,
                returncode=returncode,
                stdout=stdout,
                stderr=stderr,
            )

        monkeypatch.setattr(
            test_cmd,
            "_ensure_nonisolated_completion_record",
            observe_restored_deselect_file,
        )

        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--isolation", "none"],
            env={"PKCS11_CHECK_DESELECT_FILE": str(caller_deselect_file)},
        )

        assert result.exit_code == 0
        assert called["text"] == "test_demo.py::test_disabled\n"
        assert restored["value"] == str(caller_deselect_file)

    def test_test_none_ignore_disabled_tests_skips_baseline_loading(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        def fake_main(args: list[str]) -> int:
            assert "PKCS11_CHECK_DESELECT_FILE" not in os.environ
            Path(args[args.index("--report-log") + 1]).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return 0

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(
            disabled_baseline_mod,
            "load_disabled_baseline",
            lambda path: pytest.fail("disabled baseline should be ignored"),
            raising=False,
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                output_path.write_text("{}", encoding="utf-8"),
                CapabilityManifest(
                    status="ok",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version="3.2",
                    slot_index=slot,
                    slot_count=1,
                    mechanisms=[],
                ),
            )[1],
        )

        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--isolation", "none", "--ignore-disabled-tests"],
        )

        assert result.exit_code == 0

    def test_test_none_missing_disabled_baseline_is_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")

        monkeypatch.setattr(
            disabled_baseline_mod,
            "load_disabled_baseline",
            lambda path: (_ for _ in ()).throw(
                FileNotFoundError("disabled baseline file not found: broken")
            ),
            raising=False,
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                output_path.write_text("{}", encoding="utf-8"),
                CapabilityManifest(
                    status="ok",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version="3.2",
                    slot_index=slot,
                    slot_count=1,
                    mechanisms=[],
                ),
            )[1],
        )

        result = runner.invoke(app, ["test", "--module", str(module), "--isolation", "none"])

        assert result.exit_code == 2
        assert "disabled baseline file not found" in result.output

    def test_test_isolation_filters_disabled_test_units_before_runner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        file_path = tmp_path / "test_demo.py"
        file_path.write_text("", encoding="utf-8")
        called: dict[str, object] = {}

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            collected_items: list[CollectedPytestItem] | None = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                pytest_args,
                timeout,
                state_file,
                policy_file,
                report_config,
                resume,
                stop_on_failure,
                console,
                max_crashes_per_file,
            )
            called["units"] = units
            called["granularity"] = granularity
            called["deselect_by_file"] = deselect_by_file
            called["baseline_fingerprint"] = baseline_fingerprint
            return 0

        unit_a = f"{file_path.resolve()}::test_a"
        unit_b = f"{file_path.resolve()}::test_b"
        raw_a = "app/test_demo.py::test_a"
        raw_b = "app/test_demo.py::test_b"
        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]

        def fake_discover(
            targets, default_root, *, granularity, pytest_args, collected_out=None, skips_out=None
        ):
            if collected_out is not None:
                collected_out.extend(
                    [
                        CollectedPytestItem(raw_a, str(file_path), []),
                        CollectedPytestItem(raw_b, str(file_path), []),
                    ]
                )
            return [unit_a, unit_b]

        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            fake_discover,
        )
        monkeypatch.setattr(
            disabled_baseline_mod,
            "load_disabled_baseline",
            lambda path: DisabledBaseline(
                source_path=Path("config/disabled-tests.txt"),
                disabled_nodeids=frozenset({raw_b}),
                fingerprint="baseline-fp-test",
            ),
            raising=False,
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                output_path.write_text("{}", encoding="utf-8"),
                CapabilityManifest(
                    status="ok",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version="3.2",
                    slot_index=slot,
                    slot_count=1,
                    mechanisms=[],
                ),
            )[1],
        )

        result = runner.invoke(app, ["test", "--module", str(module), "--isolation", "test"])

        assert result.exit_code == 0
        assert called["units"] == [unit_a]
        assert called["granularity"] == "test"
        assert called["deselect_by_file"] == {}
        assert called["baseline_fingerprint"] == "baseline-fp-test"

    def test_file_isolation_drops_fully_disabled_files_and_passes_mixed_deselects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        file_a = tmp_path / "test_a.py"
        file_b = tmp_path / "test_b.py"
        file_a.write_text("", encoding="utf-8")
        file_b.write_text("", encoding="utf-8")
        called: dict[str, object] = {}
        collection_calls: list[None] = []

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            collected_items: list[CollectedPytestItem] | None = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                pytest_args,
                timeout,
                state_file,
                policy_file,
                report_config,
                resume,
                stop_on_failure,
                console,
                max_crashes_per_file,
                baseline_fingerprint,
            )
            called["units"] = units
            called["granularity"] = granularity
            called["deselect_by_file"] = deselect_by_file
            called["collected_items"] = collected_items
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [str(file_a), str(file_b)],  # type: ignore[arg-type]
        )
        collected = [
            CollectedPytestItem(
                nodeid=f"{file_a}::test_keep",
                file_path=str(file_a),
                markers=[],
            ),
            CollectedPytestItem(
                nodeid=f"{file_a}::test_drop",
                file_path=str(file_a),
                markers=[],
            ),
            CollectedPytestItem(
                nodeid=f"{file_b}::test_only",
                file_path=str(file_b),
                markers=[],
            ),
        ]

        def fake_collect(
            targets: list[str], pytest_args: list[str], *, env: dict[str, str] | None = None
        ) -> tuple[list[CollectedPytestItem], list[CollectedSkip]]:
            del targets, pytest_args, env
            collection_calls.append(None)
            return collected, []

        monkeypatch.setattr(
            test_cmd,
            "collect_pytest_items_with_skips",
            fake_collect,
        )
        monkeypatch.setattr(
            disabled_baseline_mod,
            "load_disabled_baseline",
            lambda path: DisabledBaseline(
                source_path=Path("config/disabled-tests.txt"),
                disabled_nodeids=frozenset({f"{file_a}::test_drop", f"{file_b}::test_only"}),
                fingerprint="baseline-fp-file",
            ),
            raising=False,
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                output_path.write_text("{}", encoding="utf-8"),
                CapabilityManifest(
                    status="ok",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version="3.2",
                    slot_index=slot,
                    slot_count=1,
                    mechanisms=[],
                ),
            )[1],
        )

        result = runner.invoke(app, ["test", "--module", str(module), "--isolation", "file"])

        assert result.exit_code == 0
        assert called["units"] == [str(file_a)]
        assert called["granularity"] == "file"
        assert called["collected_items"] == collected
        assert len(collection_calls) == 1
        # Keys are scheduling units (native paths); node-id VALUES are canonical
        # forward-slash form so they match a disabled-tests file written on any platform.
        assert called["deselect_by_file"] == {str(file_a): {f"{file_a.as_posix()}::test_drop"}}

    def test_max_crashes_per_file_defaults_to_ten(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        called: dict[str, object] = {}

        def fake_run(
            units: list[str],
            pytest_args: list[str],
            *,
            timeout: int,
            state_file: Path,
            policy_file: Path | None,
            report_config: object | None,
            resume: bool,
            stop_on_failure: bool,
            console: object,
            granularity: str,
            max_crashes_per_file: int,
            quiet_unit_display: bool = False,
            deselect_by_file: dict[str, set[str]] | None = None,
            baseline_fingerprint: str | None = None,
            provenance: object = None,
            recovery_config: object = None,
            counters_barrier_plan: object = None,
            choice: object = None,
            on_summary_saved: object = None,
        ) -> int:
            del (
                units,
                pytest_args,
                timeout,
                state_file,
                policy_file,
                report_config,
                resume,
                stop_on_failure,
                console,
                granularity,
                deselect_by_file,
                baseline_fingerprint,
            )
            called["max_crashes_per_file"] = max_crashes_per_file
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )
        _stub_preflight_subprocess(monkeypatch)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 0
        assert called["max_crashes_per_file"] == 10

    def test_test_preflight_failure_is_reported(self, tmp_path: Path, monkeypatch: object) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                CapabilityManifest(
                    status="error",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version=None,
                    slot_index=slot,
                    slot_count=None,
                    mechanisms=[],
                    error="RuntimeError: boom",
                )
            ),
        )

        result = runner.invoke(app, ["test", "--module", str(module)])

        assert result.exit_code == 2
        assert "PKCS#11 preflight error" in result.output

    @pytest.mark.parametrize(
        ("reason", "expected_exit"),
        [("module_unloadable", 3), (None, 2)],
        ids=["module-unloadable", "later-config-error"],
    )
    def test_test_preflight_maps_only_module_load_failure_to_three(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        reason: str | None,
        expected_exit: int,
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                CapabilityManifest(
                    status="error",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version=None,
                    slot_index=slot,
                    slot_count=None,
                    mechanisms=[],
                    reason=reason,
                    error="preflight error",
                )
            ),
        )

        result = runner.invoke(app, ["test", "--module", str(module)])

        assert result.exit_code == expected_exit

    def test_test_preflight_exception_restores_overrides_and_manifest_temp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        observed: dict[str, Path] = {}
        monkeypatch.setenv("P11TEST_PIN", "caller-pin")
        monkeypatch.setenv("P11TEST_SO_PIN", "caller-so-pin")

        def fail_preflight(
            module: Path,
            *,
            interface: str,
            slot: int,
            timeout: int,
            output_path: Path,
            counters: object = None,
        ) -> CapabilityManifest:
            del module, interface, slot, timeout
            observed["manifest"] = output_path
            raise RuntimeError("preflight helper failed")

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", fail_preflight)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "override-pin",
                "--so-pin",
                "override-so-pin",
            ],
        )

        assert result.exception is not None
        assert result.exception.args == ("preflight helper failed",)
        assert os.environ["P11TEST_PIN"] == "caller-pin"
        assert os.environ["P11TEST_SO_PIN"] == "caller-so-pin"
        assert not observed["manifest"].exists()

    def test_test_build_args_exception_restores_overrides_and_manifest_temp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        observed: dict[str, Path] = {}
        monkeypatch.setenv("P11TEST_PIN", "caller-pin")
        monkeypatch.setenv("P11TEST_SO_PIN", "caller-so-pin")

        def ok_preflight(
            module: Path,
            *,
            interface: str,
            slot: int,
            timeout: int,
            output_path: Path,
            counters: object = None,
        ) -> CapabilityManifest:
            manifest = _ok_preflight(
                module,
                interface=interface,
                slot=slot,
                timeout=timeout,
                output_path=output_path,
            )
            observed["manifest"] = output_path
            return manifest

        def fail_build_args(**_kwargs: object) -> list[str]:
            raise RuntimeError("argument construction failed")

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", ok_preflight)
        monkeypatch.setattr(test_cmd, "_build_pytest_args", fail_build_args)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "override-pin",
                "--so-pin",
                "override-so-pin",
            ],
        )

        assert result.exception is not None
        assert result.exception.args == ("argument construction failed",)
        assert os.environ["P11TEST_PIN"] == "caller-pin"
        assert os.environ["P11TEST_SO_PIN"] == "caller-so-pin"
        assert not observed["manifest"].exists()

    def test_test_manifest_close_failure_retries_close_and_preserves_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        observed: dict[str, Path] = {}
        real_mkstemp = test_cmd.tempfile.mkstemp
        real_close = test_cmd.os.close
        close_calls = 0

        def observing_mkstemp(*args: object, **kwargs: object) -> tuple[int, str]:
            fd, raw_path = real_mkstemp(*args, **kwargs)
            observed["manifest"] = Path(raw_path)
            return fd, raw_path

        def fail_once_close(fd: int) -> None:
            nonlocal close_calls
            close_calls += 1
            if close_calls == 1:
                raise OSError("manifest close failed")
            real_close(fd)

        monkeypatch.setattr(test_cmd.tempfile, "mkstemp", observing_mkstemp)
        monkeypatch.setattr(test_cmd.os, "close", fail_once_close)

        result = runner.invoke(app, ["test", "--module", str(module)])

        assert result.exception is not None
        assert result.exception.args == ("manifest close failed",)
        assert close_calls == 2
        assert not observed["manifest"].exists()

    def test_test_jsonl_close_failure_is_retried_and_fd_is_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        observed: dict[str, int | Path] = {}
        real_mkstemp = test_cmd.tempfile.mkstemp
        real_close = test_cmd.os.close
        injected = False

        def observing_mkstemp(*args: object, **kwargs: object) -> tuple[int, str]:
            fd, raw_path = real_mkstemp(*args, **kwargs)
            if str(kwargs.get("prefix", "")).startswith("pkcs11-check-jsonl-"):
                observed["jsonl_fd"] = fd
                observed["jsonl"] = Path(raw_path)
            return fd, raw_path

        def fail_jsonl_close(fd: int) -> None:
            nonlocal injected
            if fd == observed.get("jsonl_fd") and not injected:
                injected = True
                raise OSError("jsonl close failed")
            real_close(fd)

        monkeypatch.setattr(test_cmd.tempfile, "mkstemp", observing_mkstemp)
        monkeypatch.setattr(test_cmd.os, "close", fail_jsonl_close)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--isolation", "none"],
        )

        assert result.exception is not None
        assert result.exception.args == ("jsonl close failed",)
        jsonl_fd = observed["jsonl_fd"]
        assert isinstance(jsonl_fd, int)
        with pytest.raises(OSError):
            os.fstat(jsonl_fd)
        jsonl_path = observed["jsonl"]
        assert isinstance(jsonl_path, Path)
        assert not jsonl_path.exists()

    def test_test_setup_error_survives_manifest_unlink_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        observed: dict[str, Path] = {}
        monkeypatch.setenv("P11TEST_PIN", "caller-pin")
        monkeypatch.setenv("P11TEST_SO_PIN", "caller-so-pin")
        real_unlink = Path.unlink

        def ok_preflight(
            module: Path,
            *,
            interface: str,
            slot: int,
            timeout: int,
            output_path: Path,
            counters: object = None,
        ) -> CapabilityManifest:
            manifest = _ok_preflight(
                module,
                interface=interface,
                slot=slot,
                timeout=timeout,
                output_path=output_path,
            )
            observed["manifest"] = output_path
            return manifest

        def fail_unlink(self: Path, *args: object, **kwargs: object) -> None:
            if self == observed.get("manifest"):
                raise OSError("manifest unlink failed")
            real_unlink(self, *args, **kwargs)

        def fail_build_args(**_kwargs: object) -> list[str]:
            raise RuntimeError("argument construction failed")

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", ok_preflight)
        monkeypatch.setattr(test_cmd, "_build_pytest_args", fail_build_args)
        monkeypatch.setattr(Path, "unlink", fail_unlink)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "override-pin",
                "--so-pin",
                "override-so-pin",
            ],
        )

        assert result.exception is not None
        assert result.exception.args == ("argument construction failed",)
        assert os.environ["P11TEST_PIN"] == "caller-pin"
        assert os.environ["P11TEST_SO_PIN"] == "caller-so-pin"
        assert observed["manifest"].exists()

    def test_test_none_parse_failure_cleans_report_temp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        observed: dict[str, Path] = {}

        def fake_main(args: list[str]) -> int:
            path = Path(args[args.index("--report-log") + 1])
            observed["report"] = path
            path.write_text(
                '{"$report_type":"SessionStart"}\n'
                '{"$report_type":"SessionFinish","exitstatus":0}\n',
                encoding="utf-8",
            )
            return 0

        def fail_detail(_records: object, **kwargs: object) -> None:
            raise RuntimeError("post-run parse failed")

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        # The reducer call lives in the shared scan helper since Task 3.
        monkeypatch.setattr(
            "pkcs11_check.core._jsonl_extract._build_detail_from_report_records",
            fail_detail,
        )

        result = runner.invoke(
            app,
            ["test", "--module", str(module), "--output", "rich", "--isolation", "none"],
        )

        assert result.exception is not None
        assert result.exception.args == ("post-run parse failed",)
        assert not observed["report"].exists()

    def test_test_resume_preflight_failure_preserves_prior_provider_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["provider.py"],
                fingerprint="prior",
                results=[FileRunResult("provider.py", "failed", 1, 0.1)],
            ),
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                CapabilityManifest(
                    status="error",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version=None,
                    slot_index=slot,
                    slot_count=None,
                    mechanisms=[],
                    error="collection/configuration failure",
                )
            ),
        )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 1

    @pytest.mark.parametrize("preflight_reason", [None, "module_unloadable"])
    @pytest.mark.parametrize("returncode", [2, 3, 4])
    @pytest.mark.parametrize("evidence_storage", ["cached", "inline"])
    def test_test_resume_early_exit_uses_cached_provider_evidence(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        preflight_reason: str | None,
        returncode: int,
        evidence_storage: str,
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        target = "provider.py"
        save_run_state(
            state_file,
            FileRunState(
                units=[target],
                fingerprint="prior",
                results=[
                    FileRunResult(target, "failed", returncode, 0.1, completion_verified=False)
                ],
            ),
        )
        records = [
            {
                "$report_type": "TestReport",
                "nodeid": f"{target}::test_provider",
                "when": "call",
                "outcome": "failed",
                "longrepr": "provider failed",
            },
            {
                "$report_type": "HarnessError",
                "nodeid": target,
                "outcome": "error",
                "returncode": returncode,
                "completion_verified": False,
                "longrepr": "collection failed",
            },
        ]
        if evidence_storage == "cached":
            _write_unit_report_record_cache(state_file, target, records)
        else:
            state_payload = json.loads(state_file.read_text(encoding="utf-8"))
            state_payload["report_records_by_unit"] = {target: records}
            state_file.write_text(json.dumps(state_payload), encoding="utf-8")

        if preflight_reason is None:
            monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

            def fail_collection(*_args: object, **_kwargs: object) -> list[str]:
                raise ValueError("current collection failed")

            monkeypatch.setattr(test_cmd, "discover_pytest_units", fail_collection)
        else:
            monkeypatch.setattr(
                test_cmd,
                "run_preflight_subprocess",
                lambda module, *, interface, slot, timeout, output_path, counters=None: (
                    CapabilityManifest(
                        status="error",
                        module_path=str(module),
                        requested_interface=interface,
                        interface_version=None,
                        slot_index=slot,
                        slot_count=None,
                        mechanisms=[],
                        reason=preflight_reason,
                        error="module is unloadable",
                    )
                ),
            )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 1

    def test_test_resume_missing_module_uses_cached_provider_evidence(self, tmp_path: Path) -> None:
        state_file = tmp_path / "state.json"
        target = "provider.py"
        save_run_state(
            state_file,
            FileRunState(
                units=[target],
                fingerprint="prior",
                results=[FileRunResult(target, "failed", 2, 0.1, completion_verified=False)],
            ),
        )
        _write_unit_report_record_cache(
            state_file,
            target,
            [
                {
                    "$report_type": "TestReport",
                    "nodeid": f"{target}::test_provider",
                    "when": "call",
                    "outcome": "failed",
                },
                {
                    "$report_type": "HarnessError",
                    "nodeid": target,
                    "outcome": "error",
                    "returncode": 2,
                    "completion_verified": False,
                },
            ],
        )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(tmp_path / "missing.so"),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )

        assert result.exit_code == 1

    def test_test_resume_missing_module_preserves_prior_provider_failure(
        self, tmp_path: Path
    ) -> None:
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["provider.py"],
                fingerprint="prior",
                results=[FileRunResult("provider.py", "failed", 1, 0.1)],
            ),
        )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(tmp_path / "missing.so"),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )

        assert result.exit_code == 1

    @pytest.mark.parametrize("provider_evidence", [False, True], ids=["harness-only", "provider"])
    @pytest.mark.parametrize(
        "early_exit", ["unsupported-isolation", "conflicting-flags"], ids=["isolation", "flags"]
    )
    def test_test_resume_configuration_exit_uses_prior_provider_evidence(
        self,
        tmp_path: Path,
        provider_evidence: bool,
        early_exit: str,
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        target = "provider.py"
        save_run_state(
            state_file,
            FileRunState(
                units=[target],
                fingerprint="prior",
                results=[FileRunResult(target, "failed", 2, 0.1, completion_verified=False)],
            ),
        )
        if provider_evidence:
            _write_unit_report_record_cache(
                state_file,
                target,
                [
                    {
                        "$report_type": "TestReport",
                        "nodeid": f"{target}::test_provider",
                        "when": "call",
                        "outcome": "failed",
                    }
                ],
            )

        args = [
            "test",
            "--module",
            str(module),
            "--resume",
            "--state-file",
            str(state_file),
        ]
        if early_exit == "unsupported-isolation":
            args.extend(["--isolation", "invalid"])
        else:
            args.extend(["--skip-slow", "--only-slow"])

        result = runner.invoke(app, args)

        assert result.exit_code == (1 if provider_evidence else 2)

    @pytest.mark.parametrize("provider_evidence", [False, True], ids=["harness-only", "provider"])
    @pytest.mark.parametrize(
        "config_branch", ["disabled-baseline", "recovery"], ids=["disabled", "recovery"]
    )
    def test_test_resume_setup_exit_uses_prior_provider_evidence(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        provider_evidence: bool,
        config_branch: str,
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        target = "provider.py"
        save_run_state(
            state_file,
            FileRunState(
                units=[target],
                fingerprint="prior",
                results=[FileRunResult(target, "failed", 2, 0.1, completion_verified=False)],
            ),
        )
        if provider_evidence:
            _write_unit_report_record_cache(
                state_file,
                target,
                [
                    {
                        "$report_type": "TestReport",
                        "nodeid": f"{target}::test_provider",
                        "when": "call",
                        "outcome": "failed",
                    }
                ],
            )
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        if config_branch == "disabled-baseline":
            monkeypatch.setattr(
                test_cmd,
                "resolve_disabled_nodeids",
                lambda **_kwargs: (_ for _ in ()).throw(
                    FileNotFoundError("disabled baseline missing")
                ),
            )
        else:
            monkeypatch.setattr(
                test_cmd,
                "discover_pytest_units",
                lambda *_args, **_kwargs: [target],
            )
            monkeypatch.setattr(
                test_cmd,
                "build_recovery_config",
                lambda **_kwargs: (_ for _ in ()).throw(ValueError("bad recovery config")),
            )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == (1 if provider_evidence else 2)

    @pytest.mark.parametrize("returncode", [2, 3, 4])
    @pytest.mark.parametrize("early_exit", ["collection", "unloadable"])
    def test_test_resume_early_exit_without_provider_evidence_keeps_infra_code(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        early_exit: str,
        returncode: int,
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["provider.py"],
                fingerprint="prior",
                results=[FileRunResult("provider.py", "failed", returncode, 0.1)],
            ),
        )
        if early_exit == "collection":
            monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

            def fail_collection(*_args: object, **_kwargs: object) -> list[str]:
                raise ValueError("current collection failed")

            monkeypatch.setattr(test_cmd, "discover_pytest_units", fail_collection)
            expected_exit = 2
        else:
            monkeypatch.setattr(
                test_cmd,
                "run_preflight_subprocess",
                lambda module, *, interface, slot, timeout, output_path, counters=None: (
                    CapabilityManifest(
                        status="error",
                        module_path=str(module),
                        requested_interface=interface,
                        interface_version=None,
                        slot_index=slot,
                        slot_count=None,
                        mechanisms=[],
                        reason="module_unloadable",
                        error="module is unloadable",
                    )
                ),
            )
            expected_exit = 3

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == expected_exit

    def test_test_resume_collection_failure_preserves_prior_provider_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["provider.py"],
                fingerprint="prior",
                results=[FileRunResult("provider.py", "crashed", -11, 0.1)],
            ),
        )
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        def fail_collection(*_args: object, **_kwargs: object) -> list[str]:
            raise ValueError("resumed collection failure")

        monkeypatch.setattr(test_cmd, "discover_pytest_units", fail_collection)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 1

    @pytest.mark.parametrize(
        ("status", "returncode", "timed_out"),
        [("crashed", -11, False), ("timeout", -9, True)],
    )
    def test_test_preflight_failure_json_writes_incomplete_artifact(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        status: str,
        returncode: int | None,
        timed_out: bool,
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        output_path = tmp_path / "results.json"
        observation = build_process_observation(
            str(module), "preflight", 0, returncode, timed_out=timed_out
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                CapabilityManifest(
                    status=status,
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version=None,
                    slot_index=slot,
                    slot_count=None,
                    mechanisms=[],
                    process_observation=observation,
                    error=f"preflight {status}",
                )
            ),
        )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(output_path),
            ],
        )

        assert result.exit_code == 1
        payload = json.loads(output_path.read_text(encoding="utf-8"))
        assert payload["summary"]["incomplete"] is True
        assert len(payload["units"]) == 1
        unit = payload["units"][0]
        assert unit["target"] == str(module)
        assert unit["status"] == status
        assert unit["returncode"] == (124 if status == "timeout" else abs(returncode))
        assert unit["executions"] == [observation]

    def test_test_preflight_error_json_has_no_artifact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        output_path = tmp_path / "results.json"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                CapabilityManifest(
                    status="error",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version=None,
                    slot_index=slot,
                    slot_count=None,
                    mechanisms=[],
                    error="preflight error",
                )
            ),
        )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(output_path),
            ],
        )

        assert result.exit_code == 2
        assert not output_path.exists()

    def test_test_preflight_crash_non_json_has_no_artifact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        output_path = tmp_path / "results.xml"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                CapabilityManifest(
                    status="crashed",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version=None,
                    slot_index=slot,
                    slot_count=None,
                    mechanisms=[],
                    process_observation=build_process_observation(str(module), "preflight", 0, -11),
                    error="preflight crashed",
                )
            ),
        )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "junit",
                "--output-file",
                str(output_path),
            ],
        )

        assert result.exit_code == 1
        assert not output_path.exists()

    @staticmethod
    def _b1_counter_line(pid: int, total: int, *, run_id: str, worker_uuid: str | None) -> str:
        record: dict[str, object] = {
            "$report_type": "CallCountersReport",
            "pid": pid,
            "run_id": run_id,
            "isolation": "file",
            "probes_lost": 0,
            "total_calls": total,
            "buckets": {
                "test": {
                    "calls": total,
                    "by_fn": {
                        "C_Sign": {
                            "calls": total,
                            "by_rv": {"0": {"name": "CKR_OK", "count": total}},
                        }
                    },
                }
            },
        }
        if worker_uuid is not None:
            # Legacy shape: uuid-less repeats keep summing (no first-wins).
            record["worker_uuid"] = worker_uuid
        return json.dumps(record)

    def _b1_crashed_manifest(self, module: object) -> CapabilityManifest:
        return CapabilityManifest(
            status="crashed",
            module_path=str(module),
            requested_interface="auto",
            interface_version=None,
            slot_index=0,
            slot_count=None,
            mechanisms=[],
            process_observation=build_process_observation(str(module), "preflight", 0, -11),
            error="preflight crashed",
        )

    def _b1_appending_preflight(
        self, evidence_path: Path, line: str, *, ok: bool = False
    ) -> Callable[[object], CapabilityManifest]:
        """Mock preflight that appends its scope like the real one first."""

        def _mock(module: object, **kwargs: object) -> CapabilityManifest:
            with open(evidence_path, "a", encoding="utf-8") as handle:
                handle.write(line)
            if ok:
                return _ok_preflight(module, **kwargs)  # type: ignore[arg-type]
            return self._b1_crashed_manifest(module)

        return _mock

    def test_test_resume_manifest_crash_preserves_prior_results(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1: a manifest crash on resume appends; prior results survive."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py", "b.py"],
                fingerprint="prior",
                results=[
                    FileRunResult("a.py", "passed", 0, 0.1),
                    FileRunResult("b.py", "failed", 1, 0.2),
                ],
                process_observations=[{"marker": "prior-obs", "target": "a.py"}],
            ),
        )
        # Per-test records live in the JSONL (never inline in state.json);
        # the merged report must rebuild details from them.
        (tmp_path / "report.jsonl").write_text(
            "\n".join(
                [
                    json.dumps({"nodeid": "a.py::test_x", "when": "call", "outcome": "passed"}),
                    json.dumps(
                        {
                            "nodeid": "b.py::test_y",
                            "when": "call",
                            "outcome": "failed",
                            "longrepr": "boom",
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        results_path = tmp_path / "results.json"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, **kwargs: self._b1_crashed_manifest(module),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        rows = sorted((unit["target"], unit["status"]) for unit in payload["units"])
        assert rows == sorted([("a.py", "passed"), ("b.py", "failed"), (str(module), "crashed")])
        assert payload["summary"]["passed"] == 1
        assert payload["summary"]["failed"] == 1
        assert payload["summary"]["crashed"] == 1
        assert payload["summary"]["incomplete"] is True
        by_target = {unit["target"]: unit for unit in payload["units"]}
        assert by_target["a.py"]["counts"]["passed"] == 1
        assert by_target["b.py"]["counts"]["failed"] == 1
        assert len(by_target["b.py"]["tests"]) == 1
        text = json.dumps(payload)
        assert "prior-obs" in text

    def test_test_resume_login_crash_preserves_prior_results(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1: a login-probe crash on resume appends; prior results survive."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        results_path = tmp_path / "results.json"

        def crashed_login(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("crashed", "login probe crashed (SIGSEGV)", -11)

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", crashed_login)
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "1234",
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["crashed"] == 1
        assert payload["summary"]["incomplete"] is True
        rows = sorted((unit["target"], unit["status"]) for unit in payload["units"])
        assert rows == sorted([("a.py", "passed"), (str(module), "crashed")])

    def test_test_resume_early_failure_appends_jsonl_and_folds_counts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/C10/R5-F1: the tail plus repeatable earlier scopes append; fold once."""
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        results_path = tmp_path / "results.json"
        prior_jsonl = tmp_path / "report.jsonl"
        round_one = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16) + "\n"
        prior_jsonl.write_text(round_one, encoding="utf-8")
        # The evidence file accumulates every round; this run's scope is
        # appended by the mock during the run. The append re-carries the
        # uuid-bearing earlier scope too (it may never have been retained),
        # and first-wins keeps the fold exact.
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(round_one, encoding="utf-8")
        current_line = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            self._b1_appending_preflight(evidence_path, current_line),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        lines = prior_jsonl.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 3, lines
        assert '"pid": 111' in lines[0] and '"pid": 111' in lines[1] and '"pid": 222' in lines[2]
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["call_counters"]["total_calls"] == 15

    def test_test_resume_login_failure_appends_jsonl_and_folds_counts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1: the login site threads resume like the manifest site."""
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        results_path = tmp_path / "results.json"
        prior_jsonl = tmp_path / "report.jsonl"
        round_one = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16) + "\n"
        prior_jsonl.write_text(round_one, encoding="utf-8")
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(round_one, encoding="utf-8")
        current_line = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"

        def crashed_login(*args: object, **kwargs: object) -> LoginProbe:
            return LoginProbe("crashed", "login probe crashed (SIGSEGV)", -11)

        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            self._b1_appending_preflight(evidence_path, current_line, ok=True),
        )
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", crashed_login)
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--pin",
                "1234",
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        lines = prior_jsonl.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 3, lines
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["call_counters"]["total_calls"] == 15

    def test_test_resume_retry_never_double_counts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1: a retried round re-appends its tail; uuid repeats fold first-wins.

        Each attempt appends only its own tail past the pre-run snapshot, so
        a retried scope lands twice in the bytes (the extractor's torn-append
        shape); the uuid-bearing counts must not double.
        """
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        results_path = tmp_path / "results.json"
        round_one = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16) + "\n"
        round_two = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"
        prior_jsonl = tmp_path / "report.jsonl"
        prior_jsonl.write_text(round_one, encoding="utf-8")
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(round_one, encoding="utf-8")
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            self._b1_appending_preflight(evidence_path, round_two),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        argv = [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(results_path),
            "--resume",
            "--state-file",
            str(state_file),
        ]
        first = runner.invoke(app, argv)
        assert first.exit_code == 1, first.output
        payload_one = json.loads(results_path.read_text(encoding="utf-8"))
        # Retry: the mock appends the same scope again (same run identity).
        # Each attempt re-carries the uuid-bearing earlier scopes plus its
        # tail ([r1]+[r2], then [r1,r2]+[r2]); the bytes grow 1-3-6 while
        # the first-wins fold must not move.
        second = runner.invoke(app, argv)
        assert second.exit_code == 1, second.output
        payload_two = json.loads(results_path.read_text(encoding="utf-8"))
        assert len(prior_jsonl.read_text(encoding="utf-8").splitlines()) == 6
        assert payload_one["call_counters"]["total_calls"] == 15
        assert payload_two["call_counters"] == payload_one["call_counters"]
        assert payload_two["units"] == payload_one["units"]

    def test_test_resume_without_state_falls_back_to_fresh_shape(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1: resume with no state file writes the fresh single-result shape.

        The evidence file is unlinked pre-run (anti-contamination), so no
        blob exists to retain and a stale JSONL is left untouched -- the
        parent behavior, byte for byte.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "results.json"
        stale_jsonl = tmp_path / "report.jsonl"
        stale_jsonl.write_text("stale-unattributable-bytes\n", encoding="utf-8")
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, **kwargs: self._b1_crashed_manifest(module),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(tmp_path / "missing-state.json"),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"].get("passed", 0) == 0
        assert payload["summary"]["crashed"] == 1
        assert payload["summary"]["incomplete"] is True
        assert len(payload["units"]) == 1
        assert stale_jsonl.read_text(encoding="utf-8") == "stale-unattributable-bytes\n"

    def test_test_resume_manifest_crash_rejoins_saved_collection_row(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1: a saved collection-failure row rejoins through the reporting copy."""
        from pkcs11_check.core.collection_errors import collection_failure_sidecar_path

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        sidecar = collection_failure_sidecar_path(state_file)
        sidecar.parent.mkdir(parents=True, exist_ok=True)
        sidecar.write_text(
            json.dumps(
                {
                    "$report_type": "CollectReport",
                    "outcome": "failed",
                    "nodeid": "b.py",
                    "longrepr": "import boom",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        results_path = tmp_path / "results.json"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, **kwargs: self._b1_crashed_manifest(module),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        rows = sorted((unit["target"], unit["status"]) for unit in payload["units"])
        assert rows == sorted(
            [("a.py", "passed"), ("<collection>", "failed"), (str(module), "crashed")]
        )
        by_target = {unit["target"]: unit for unit in payload["units"]}
        assert "import boom" in json.dumps(by_target["<collection>"])

    def test_test_resume_manifest_crash_seeds_only_missing_details(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1: details seed missing units from the JSONL; shards are never overwritten."""
        from pkcs11_check.core._report_records import _write_unit_report_record_cache

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py", "b.py"],
                fingerprint="prior",
                results=[
                    FileRunResult("a.py", "passed", 0, 0.1),
                    FileRunResult("b.py", "failed", 1, 0.2),
                ],
            ),
        )
        _write_unit_report_record_cache(
            state_file,
            "a.py",
            [{"nodeid": "a.py::test_x", "when": "call", "outcome": "passed"}],
        )
        # The JSONL contradicts the a.py shard and carries b.py: the shard
        # must win for a.py, the seed must serve b.py.
        (tmp_path / "report.jsonl").write_text(
            "\n".join(
                [
                    json.dumps({"nodeid": "a.py::test_x", "when": "call", "outcome": "failed"}),
                    json.dumps({"nodeid": "b.py::test_y", "when": "call", "outcome": "failed"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        results_path = tmp_path / "results.json"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, **kwargs: self._b1_crashed_manifest(module),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        by_target = {unit["target"]: unit for unit in payload["units"]}
        assert by_target["a.py"]["counts"]["passed"] == 1
        assert by_target["a.py"]["counts"]["failed"] == 0
        assert by_target["b.py"]["counts"]["failed"] == 1

    def test_test_resume_early_failure_without_prior_jsonl_folds_evidence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1: with a state but no prior JSONL, the new evidence folds alone."""
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        results_path = tmp_path / "results.json"
        preflight_evidence_path_for_state(state_file).write_text(
            self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, **kwargs: self._b1_crashed_manifest(module),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["call_counters"]["total_calls"] == 5
        rows = sorted((unit["target"], unit["status"]) for unit in payload["units"])
        assert rows == sorted([("a.py", "passed"), (str(module), "crashed")])

    def test_test_resume_manifest_crash_cross_module_reports_separately(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/R2-F2/R3-1: a proven cross-provider state reports separately, artifacts kept."""
        from pkcs11_check.core.file_runner import _path_snapshot
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module_a = tmp_path / "a.so"
        module_a.write_bytes(b"provider-a-bytes")
        module_b = tmp_path / "b.so"
        module_b.write_bytes(b"provider-b-bytes")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
                module_snapshot=_path_snapshot(str(module_a)),
            ),
        )
        results_path = tmp_path / "results.json"
        prior_summary = '{"summary": "provider-a"}\n'
        results_path.write_text(prior_summary, encoding="utf-8")
        prior_jsonl = tmp_path / "report.jsonl"
        prior_line = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16) + "\n"
        prior_jsonl.write_text(prior_line, encoding="utf-8")
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(prior_line, encoding="utf-8")
        current_line = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"

        def appending_crashed_preflight(module: object, **kwargs: object) -> CapabilityManifest:
            # The real preflight appends its scope to the shared evidence
            # file before crashing; the mock must do the same.
            with open(evidence_path, "a", encoding="utf-8") as handle:
                handle.write(current_line)
            return self._b1_crashed_manifest(module)

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", appending_crashed_preflight)
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module_b),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        assert "different module" in result.output
        # Fresh shape at the separate path: only the current crash row; the
        # prior summary, JSONL, and evidence bytes stay exactly A's, and the
        # refused scope is quarantined out of the shared evidence file, so a
        # later valid resume never folds provider B's counts; the separate
        # summary still counts B's own round from the quarantined tail.
        separate_path = tmp_path / "results.refused.json"
        payload = json.loads(separate_path.read_text(encoding="utf-8"))
        rows = [(unit["target"], unit["status"]) for unit in payload["units"]]
        assert rows == [(str(module_b), "crashed")]
        assert "Separate failure report" in result.output
        # The console wraps long paths mid-word, so no path substring is
        # asserted; the file read below proves the separate report landed.
        assert results_path.read_text(encoding="utf-8") == prior_summary
        assert prior_jsonl.read_text(encoding="utf-8") == prior_line
        assert evidence_path.read_text(encoding="utf-8") == prior_line
        assert payload["call_counters"]["total_calls"] == 5

    def test_test_resume_manifest_crash_same_module_snapshot_merges(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/R2-F2: a matching module snapshot admits the merge (no false refusal)."""
        from pkcs11_check.core.file_runner import _path_snapshot

        module = tmp_path / "dummy.so"
        module.write_bytes(b"same-provider-bytes")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
                module_snapshot=_path_snapshot(str(module)),
            ),
        )
        # The snapshot survives the state roundtrip the gate reads back.
        loaded = load_run_state(state_file)
        assert loaded is not None
        assert loaded.module_snapshot == _path_snapshot(str(module))
        results_path = tmp_path / "results.json"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, **kwargs: self._b1_crashed_manifest(module),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        rows = sorted((unit["target"], unit["status"]) for unit in payload["units"])
        assert rows == sorted([("a.py", "passed"), (str(module), "crashed")])

    def test_prior_state_gate_branches(self, tmp_path: Path) -> None:
        """B1/R2-F2: the gate admits None/legacy/unverifiable, refuses proven mismatch."""
        import io

        from rich.console import Console

        from pkcs11_check.core.file_runner import _path_snapshot

        module_a = tmp_path / "a.so"
        module_a.write_bytes(b"provider-a-bytes")
        console = Console(file=io.StringIO(), width=100)
        state_file = tmp_path / "state.json"

        admitted, refused = test_cmd._prior_state_for_early_failure(
            prior_state=None,
            module=module_a,
            state_file=state_file,
            console=console,
        )
        assert (admitted, refused) == (None, False)

        legacy = FileRunState(units=[], fingerprint="", results=[])
        admitted, refused = test_cmd._prior_state_for_early_failure(
            prior_state=legacy,
            module=module_a,
            state_file=state_file,
            console=console,
        )
        assert admitted is legacy and refused is False

        snapshotted = FileRunState(
            units=[],
            fingerprint="",
            results=[],
            module_snapshot=_path_snapshot(str(module_a)),
        )
        admitted, refused = test_cmd._prior_state_for_early_failure(
            prior_state=snapshotted,
            module=tmp_path / "gone.so",
            state_file=state_file,
            console=console,
        )
        assert admitted is snapshotted and refused is False

        module_b = tmp_path / "b.so"
        module_b.write_bytes(b"provider-b-bytes")
        admitted, refused = test_cmd._prior_state_for_early_failure(
            prior_state=snapshotted,
            module=module_b,
            state_file=state_file,
            console=console,
        )
        assert (admitted, refused) == (None, True)

    def test_test_resume_manifest_crash_colliding_output_keeps_valid_summary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/R2-F5/R3-5: under a results/JSONL collision the summary wins, counters stay honest."""
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        collided = tmp_path / "report.jsonl"
        # Parseable stale counters: 5 in the summary proves the writers
        # skipped the collided path (an append-then-overwrite would fold 15).
        collided.write_text(
            self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16) + "\n",
            encoding="utf-8",
        )
        preflight_evidence_path_for_state(state_file).write_text(
            self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, **kwargs: self._b1_crashed_manifest(module),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(collided),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        # The merge still lands (prior results preserved); the file holds a
        # valid summary whose counters come from the current sidecar only —
        # the stale same-path bytes are neither retained nor folded.
        payload = json.loads(collided.read_text(encoding="utf-8"))
        rows = sorted((unit["target"], unit["status"]) for unit in payload["units"])
        assert rows == sorted([("a.py", "passed"), (str(module), "crashed")])
        assert payload["call_counters"]["total_calls"] == 5

    def test_quarantine_refused_evidence_branches(self, tmp_path: Path) -> None:
        """B1/R3-1/R4-1: quarantine returns the tail and restores the shared file."""
        import io

        from rich.console import Console

        console = Console(file=io.StringIO(), width=100)
        quarantine = test_cmd._quarantine_refused_evidence

        def identity_of(path: Path) -> tuple[int, int]:
            live = path.stat()
            return (live.st_ino, live.st_dev)

        assert quarantine(None, None, None, console) == b""
        assert quarantine(tmp_path / "gone.jsonl", None, None, console) == b""

        evidence = tmp_path / "evidence.jsonl"
        evidence.write_bytes(b"AAAABBBB")
        assert quarantine(evidence, 4, identity_of(evidence), console) == b"BBBB"
        assert evidence.read_bytes() == b"AAAA"

        evidence.write_bytes(b"AAAABBBB")
        assert quarantine(evidence, None, None, console) == (b"AAAABBBB")
        # No scopes survive: unlinked on POSIX; on Windows the unlink of an
        # open file is refused and the fallback truncates to empty instead.
        if evidence.exists():
            assert evidence.read_bytes() == b""

        evidence.write_bytes(b"AAAA")
        assert quarantine(evidence, 99, identity_of(evidence), console) == b""
        assert evidence.read_bytes() == b"AAAA"

        # Unknown boundary: the file stays, loudly, with no tail claimed.
        evidence.write_bytes(b"AAAABBBB")
        stream = io.StringIO()
        loud = Console(file=stream, width=100)
        assert quarantine(evidence, test_cmd._PRE_SIZE_UNKNOWN, None, loud) == b""
        assert evidence.read_bytes() == b"AAAABBBB"
        assert "boundary unknown" in stream.getvalue()

        # Replaced file (identity mismatch): same leave-alone rule.
        stream2 = io.StringIO()
        assert quarantine(evidence, 4, (0, 0), Console(file=stream2, width=100)) == b""
        assert evidence.read_bytes() == b"AAAABBBB"
        assert "replaced" in stream2.getvalue()

    def test_prior_state_gate_strictness(self, tmp_path: Path) -> None:
        """B1/R3-2: mtime/digest changes refuse; path aliases still admit."""
        import io

        from rich.console import Console

        from pkcs11_check.core.file_runner import _path_snapshot

        module = tmp_path / "a.so"
        module.write_bytes(b"provider-a-bytes")
        stored = _path_snapshot(str(module))
        assert stored is not None
        console = Console(file=io.StringIO(), width=100)
        state_file = tmp_path / "state.json"

        aliased = tmp_path / "sub" / ".." / "a.so"
        admitted, refused = test_cmd._prior_state_for_early_failure(
            prior_state=FileRunState(
                units=[], fingerprint="", results=[], module_snapshot=dict(stored)
            ),
            module=aliased,
            state_file=state_file,
            console=console,
        )
        assert refused is False and admitted is not None

        changed = dict(stored)
        changed["sha256"] = "0" * 64
        admitted, refused = test_cmd._prior_state_for_early_failure(
            prior_state=FileRunState(units=[], fingerprint="", results=[], module_snapshot=changed),
            module=module,
            state_file=state_file,
            console=console,
        )
        assert (admitted, refused) == (None, True)

        old_snapshot = _path_snapshot(str(module))
        assert old_snapshot is not None
        stat = module.stat()
        os.utime(module, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000_000))
        admitted, refused = test_cmd._prior_state_for_early_failure(
            prior_state=FileRunState(
                units=[], fingerprint="", results=[], module_snapshot=old_snapshot
            ),
            module=module,
            state_file=state_file,
            console=console,
        )
        assert (admitted, refused) == (None, True)

    @pytest.mark.skipif(os.name != "posix", reason="POSIX permission semantics")
    def test_content_digest_unreadable_fails_closed(self, tmp_path: Path) -> None:
        """B1/R3-2: an unreadable module file fails the gate closed (refuse)."""
        import io

        from rich.console import Console

        from pkcs11_check.core._run_state import _content_digest, _path_snapshot

        module = tmp_path / "a.so"
        module.write_bytes(b"provider-a-bytes")
        stored = _path_snapshot(str(module))
        assert stored is not None
        module.chmod(0o000)
        try:
            if os.access(module, os.R_OK):
                pytest.skip("file still readable despite chmod (root?)")
            assert _content_digest(module) == "unreadable"
            console = Console(file=io.StringIO(), width=100)
            admitted, refused = test_cmd._prior_state_for_early_failure(
                prior_state=FileRunState(
                    units=[], fingerprint="", results=[], module_snapshot=stored
                ),
                module=module,
                state_file=tmp_path / "state.json",
                console=console,
            )
            assert (admitted, refused) == (None, True)
        finally:
            module.chmod(0o644)

    def test_test_resume_early_failure_failed_append_folds_union(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/R3-3/R4-4: a failed append still folds history plus the current round."""
        import builtins

        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        results_path = tmp_path / "results.json"
        prior_jsonl = tmp_path / "report.jsonl"
        prior_line = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16)
        prior_jsonl.write_text(prior_line + "\n", encoding="utf-8")
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(prior_line + "\n", encoding="utf-8")
        current_line = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"

        real_open = builtins.open

        class _FailingWriter:
            """File wrapper whose writes fail cleanly (nothing lands)."""

            def __init__(self, wrapped: object) -> None:
                self._wrapped = wrapped

            def write(self, data: bytes) -> int:
                raise OSError("forced append failure")

            def __enter__(self) -> object:
                return self

            def __exit__(self, *args: object) -> None:
                self._wrapped.close()

            def __getattr__(self, name: str) -> object:
                return getattr(self._wrapped, name)

        def fail_writes_and_reopens(
            file: object, mode: str = "r", *args: object, **kwargs: object
        ) -> object:
            # The retain appends via "rb+" and rolls back via "r+b".
            if mode == "r+b":
                raise OSError("forced rollback failure")
            handle = real_open(file, mode, *args, **kwargs)
            if mode == "rb+":
                return _FailingWriter(handle)
            return handle

        monkeypatch.setattr(builtins, "open", fail_writes_and_reopens)
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            self._b1_appending_preflight(evidence_path, current_line),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        # The JSONL keeps its old bytes (the write failed cleanly); the
        # summary folds the union, so the current round never hides behind
        # the history. Both failures warn loudly: the rollback reopen fails
        # too under this mock.
        assert prior_jsonl.read_text(encoding="utf-8") == prior_line + "\n"
        assert "not retained" in result.output
        assert "could not be restored" in result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["call_counters"]["total_calls"] == 15
        assert payload["call_counters"]["complete"] is True

    def test_test_resume_early_failure_partial_append_truncates_back(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/R4-4: a torn partial tail is truncated back; the union still folds."""
        import builtins

        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        results_path = tmp_path / "results.json"
        prior_jsonl = tmp_path / "report.jsonl"
        prior_line = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16)
        prior_jsonl.write_text(prior_line + "\n", encoding="utf-8")
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(prior_line + "\n", encoding="utf-8")
        current_line = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"

        real_open = builtins.open

        class _PartialWriter:
            """File wrapper that lands 10 bytes, then fails every write."""

            def __init__(self, wrapped: object) -> None:
                self._wrapped = wrapped

            def write(self, data: bytes) -> int:
                self._wrapped.write(data[:10])
                raise OSError("forced partial write")

            def __enter__(self) -> object:
                return self

            def __exit__(self, *args: object) -> None:
                self._wrapped.close()

            def __getattr__(self, name: str) -> object:
                return getattr(self._wrapped, name)

        def partial_then_fail(
            file: object, mode: str = "r", *args: object, **kwargs: object
        ) -> object:
            handle = real_open(file, mode, *args, **kwargs)
            if mode == "rb+":
                return _PartialWriter(handle)
            return handle

        monkeypatch.setattr(builtins, "open", partial_then_fail)
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            self._b1_appending_preflight(evidence_path, current_line),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        assert "not retained" in result.output
        assert "could not be restored" not in result.output
        # The 10 torn bytes are gone (truncated back to the pre-append size);
        # the union folds history plus the unretained round, complete.
        assert prior_jsonl.read_text(encoding="utf-8") == prior_line + "\n"
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["call_counters"]["total_calls"] == 15
        assert payload["call_counters"]["complete"] is True

    def test_test_resume_without_state_rejoins_collection_sidecar(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/R3-4: a stateless resume still rejoins a saved collection row."""
        from pkcs11_check.core.collection_errors import collection_failure_sidecar_path

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "missing-state.json"
        sidecar = collection_failure_sidecar_path(state_file)
        sidecar.parent.mkdir(parents=True, exist_ok=True)
        sidecar.write_text(
            json.dumps(
                {
                    "$report_type": "CollectReport",
                    "outcome": "failed",
                    "nodeid": "b.py",
                    "longrepr": "import boom",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        results_path = tmp_path / "results.json"
        stale_jsonl = tmp_path / "report.jsonl"
        stale_jsonl.write_text("stale-unattributable-bytes\n", encoding="utf-8")
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, **kwargs: self._b1_crashed_manifest(module),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        rows = sorted((unit["target"], unit["status"]) for unit in payload["units"])
        assert rows == sorted([("<collection>", "failed"), (str(module), "crashed")])
        by_target = {unit["target"]: unit for unit in payload["units"]}
        assert "import boom" in json.dumps(by_target["<collection>"])
        # The stale JSONL is still left untouched: no seeding on the
        # stateless path, the row rides the sidecar alone.
        assert stale_jsonl.read_text(encoding="utf-8") == "stale-unattributable-bytes\n"

    def test_test_resume_runner_refusal_quarantines_and_keeps_exit_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/R4-2/C7: a downstream fingerprint refusal quarantines; exit stays 2."""
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        state_file.write_text(
            json.dumps(
                {
                    "fingerprint": "old",
                    "results": [
                        {
                            "target": "a.py",
                            "status": "failed",
                            "returncode": 1,
                            "duration_s": 0.1,
                        }
                    ],
                    "units": ["a.py"],
                }
            ),
            encoding="utf-8",
        )
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        prior_line = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16) + "\n"
        evidence_path.write_text(prior_line, encoding="utf-8")
        current_line = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            self._b1_appending_preflight(evidence_path, current_line, ok=True),
        )

        results_path = tmp_path / "results.json"
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 2
        assert "belongs to a different isolated run" in " ".join(result.output.split())
        # The refused scope is out of the shared file (a later valid resume
        # never folds it), the foreign failed row did not upgrade the exit
        # code to 1, and a pure refusal writes no summary anywhere.
        assert evidence_path.read_text(encoding="utf-8") == prior_line
        assert not results_path.exists()
        assert not (tmp_path / "results.refused.json").exists()

    def test_test_fresh_none_run_ignores_stale_collection_sidecar(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/R4-5: a fresh non-isolated run inherits no collection history."""
        from pkcs11_check.core.collection_errors import collection_failure_sidecar_path

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        sidecar = collection_failure_sidecar_path(state_file)
        sidecar.parent.mkdir(parents=True, exist_ok=True)
        sidecar_text = (
            json.dumps(
                {
                    "$report_type": "CollectReport",
                    "outcome": "failed",
                    "nodeid": "b.py",
                    "longrepr": "import boom",
                }
            )
            + "\n"
        )
        sidecar.write_text(sidecar_text, encoding="utf-8")
        results_path = tmp_path / "results.json"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, **kwargs: self._b1_crashed_manifest(module),
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "none",
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        rows = [(unit["target"], unit["status"]) for unit in payload["units"]]
        assert rows == [(str(module), "crashed")]
        assert sidecar.read_text(encoding="utf-8") == sidecar_text

    def test_none_resume_baseline_none_json_green(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Task 5 anchor (passes pre+post): none+json without resume runs green."""

        def fake_main(args: list[str]) -> int:
            Path(args[args.index("--report-log") + 1]).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps(
                            {
                                "$report_type": "TestReport",
                                "nodeid": "test_demo.py::test_ok",
                                "when": "call",
                                "outcome": "passed",
                            }
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return 0

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "results.json"
        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        _stub_preflight_subprocess(monkeypatch)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--isolation",
                "none",
            ],
        )
        assert result.exit_code == 0, result.output
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["passed"] == 1
        assert payload["run"]["mode"] == "fresh"
        assert payload["run"]["isolation"] == "none"

    def test_none_resume_refused_as_usage_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Task 5 RED: none+resume exits 2 naming both flags, zero side effects."""
        import tempfile

        def fake_main(args: list[str]) -> int:
            Path(args[args.index("--report-log") + 1]).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps(
                            {
                                "$report_type": "TestReport",
                                "nodeid": "test_demo.py::test_ok",
                                "when": "call",
                                "outcome": "passed",
                            }
                        ),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return 0

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        state_before = state_file.read_bytes()
        mkdtemp_calls: list[str] = []
        real_mkdtemp = tempfile.mkdtemp

        def _spy_mkdtemp(*args: object, **kwargs: object) -> str:
            prefix = kwargs.get("prefix", args[0] if args else "")
            mkdtemp_calls.append(str(prefix))
            return real_mkdtemp(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(tempfile, "mkdtemp", _spy_mkdtemp)
        preflight_calls: list[str] = []

        def _spy_preflight(module: object, **kwargs: object) -> CapabilityManifest:
            preflight_calls.append(str(module))
            return _ok_preflight(
                Path(str(module)),
                interface=str(kwargs["interface"]),
                slot=int(kwargs["slot"]),
                timeout=int(kwargs["timeout"]),
                output_path=Path(str(kwargs["output_path"])),
            )

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _spy_preflight)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "none",
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 2, result.output
        assert "--resume" in result.output
        assert "--isolation none" in result.output
        assert mkdtemp_calls == []
        assert preflight_calls == []
        assert state_file.read_bytes() == state_before
        assert not (tmp_path / "results.json").exists()

    def test_alias_guard_diagnostic_shown(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Task 5 guard-alive pin (passes pre+post): json alias refused loudly."""
        del monkeypatch
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "none",
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "quality.json"),
            ],
        )
        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "quality.json" in result.output

    def test_none_resume_alias_precedence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Task 5 RED: the combination message wins over the alias error."""
        del monkeypatch
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "none",
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "quality.json"),
                "--resume",
                "--state-file",
                str(tmp_path / "state.json"),
            ],
        )
        assert result.exit_code == 2, result.output
        assert "--resume" in result.output
        assert "--isolation none" in result.output
        assert "must not overwrite" not in result.output

    def test_none_resume_slow_flags_precedence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Task 5: the combination message wins over the slow-flags error."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        resume_calls: list[int] = []
        real_resume_exit_code = test_cmd._resume_exit_code

        def _spy_resume_exit_code(state_file: Path, code: int) -> int:
            resume_calls.append(code)
            return real_resume_exit_code(state_file, code)

        monkeypatch.setattr(test_cmd, "_resume_exit_code", _spy_resume_exit_code)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "none",
                "--output",
                "json",
                "--resume",
                "--state-file",
                str(tmp_path / "state.json"),
                "--skip-slow",
                "--only-slow",
            ],
        )
        assert result.exit_code == 2, result.output
        assert "--resume" in result.output
        assert "--isolation none" in result.output
        assert "mutually exclusive" not in result.output
        assert resume_calls == []

    def test_none_resume_missing_module_refused_before_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Task 5 RED: usage error wins over module/state checks, no state read."""
        module = tmp_path / "missing.so"
        state_file = tmp_path / "state.json"
        resume_calls: list[int] = []
        real_resume_exit_code = test_cmd._resume_exit_code

        def _spy_resume_exit_code(state_file: Path, code: int) -> int:
            resume_calls.append(code)
            return real_resume_exit_code(state_file, code)

        monkeypatch.setattr(test_cmd, "_resume_exit_code", _spy_resume_exit_code)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "none",
                "--output",
                "json",
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 2, result.output
        assert "--resume" in result.output
        assert "--isolation none" in result.output
        assert resume_calls == []

    def test_test_none_resume_cross_module_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Task 5: none+resume refused as usage error; priors byte-preserved."""
        from pkcs11_check.core.file_runner import _path_snapshot

        def fake_main(args: list[str]) -> int:
            Path(args[args.index("--report-log") + 1]).write_text(
                "\n".join(
                    [
                        json.dumps({"$report_type": "SessionStart"}),
                        json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            return 0

        monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
        _stub_preflight_subprocess(monkeypatch)
        module_a = tmp_path / "a.so"
        module_a.write_bytes(b"provider-a-bytes")
        module_b = tmp_path / "b.so"
        module_b.write_bytes(b"provider-b-bytes")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
                module_snapshot=_path_snapshot(str(module_a)),
            ),
        )
        state_before = state_file.read_bytes()
        results_path = tmp_path / "results.json"
        prior_summary = b'{"summary": {"passed": 1}}\n'
        results_path.write_bytes(prior_summary)
        sidecar = tmp_path / "selection.json"
        prior_sidecar = b'{"selection": ["a.py"]}\n'
        sidecar.write_bytes(prior_sidecar)
        prior_jsonl = tmp_path / "report.jsonl"
        prior_line = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16) + "\n"
        prior_jsonl.write_text(prior_line, encoding="utf-8")
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module_b),
                "--isolation",
                "none",
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 2, result.output
        assert "--resume" in result.output
        assert "--isolation none" in result.output
        assert results_path.read_bytes() == prior_summary
        assert sidecar.read_bytes() == prior_sidecar
        assert not (tmp_path / "results.refused.json").exists()
        assert prior_jsonl.read_text(encoding="utf-8") == prior_line
        assert state_file.read_bytes() == state_before

    def test_slow_flags_precedence_control(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Task 5 control (passes pre+post): slow flags read state, exit 2."""
        import tempfile

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        resume_calls: list[int] = []
        real_resume_exit_code = test_cmd._resume_exit_code

        def _spy_resume_exit_code(state_file: Path, code: int) -> int:
            resume_calls.append(code)
            return real_resume_exit_code(state_file, code)

        monkeypatch.setattr(test_cmd, "_resume_exit_code", _spy_resume_exit_code)
        mkdtemp_calls: list[str] = []
        real_mkdtemp = tempfile.mkdtemp

        def _spy_mkdtemp(*args: object, **kwargs: object) -> str:
            mkdtemp_calls.append("called")
            return real_mkdtemp(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(tempfile, "mkdtemp", _spy_mkdtemp)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--resume",
                "--state-file",
                str(state_file),
                "--skip-slow",
                "--only-slow",
            ],
        )
        assert result.exit_code == 2, result.output
        assert "mutually exclusive" in result.output
        assert resume_calls == [2]
        assert mkdtemp_calls == []

    def test_show_config_with_combo_still_reports(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Task 5 control (passes pre+post): --show-config exits 0 with combo."""
        del monkeypatch
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "none",
                "--resume",
                "--show-config",
            ],
        )
        assert result.exit_code == 0, result.output

    def test_persist_collection_failure_cross_module_reports_separately(
        self, tmp_path: Path
    ) -> None:
        """B1/C3: a refused collection failure touches no prior artifact."""
        import io

        from rich.console import Console

        from pkcs11_check.core._report_records import _report_record_cache_path
        from pkcs11_check.core.collection_errors import collection_failure_sidecar_path
        from pkcs11_check.core.file_runner import _path_snapshot

        module_a = tmp_path / "a.so"
        module_a.write_bytes(b"provider-a-bytes")
        module_b = tmp_path / "b.so"
        module_b.write_bytes(b"provider-b-bytes")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
                module_snapshot=_path_snapshot(str(module_a)),
            ),
        )
        results_path = tmp_path / "results.json"
        prior_summary = '{"summary": "provider-a"}\n'
        results_path.write_text(prior_summary, encoding="utf-8")
        report_config = IsolatedReportConfig(
            "json", results_path, jsonl_path=tmp_path / "report.jsonl"
        )
        _write_unit_report_record_cache(
            state_file,
            "<collection>",
            [
                {
                    "$report_type": "CollectReport",
                    "outcome": "failed",
                    "nodeid": "<collection>",
                    "longrepr": "FOREIGN-STALE-DIAGNOSTIC",
                }
            ],
        )
        refused = test_cmd._persist_collection_failure(
            diagnostic="import boom",
            state_file=state_file,
            report_config=report_config,
            resume=True,
            provenance={},
            module=module_b,
            console=Console(file=io.StringIO(), width=100),
        )
        assert refused is True
        # No sidecar/JSONL persists, no quality.json, the prior summary
        # stands; the separate report carries this run's own row, rendered
        # from the inline record -- the foreign cache shard is neither read
        # nor deleted.
        assert not collection_failure_sidecar_path(state_file).exists()
        assert not (tmp_path / "report.jsonl").exists()
        assert not (tmp_path / "quality.json").exists()
        assert results_path.read_text(encoding="utf-8") == prior_summary
        payload = json.loads((tmp_path / "results.refused.json").read_text(encoding="utf-8"))
        rows = [(unit["target"], unit["status"]) for unit in payload["units"]]
        assert rows == [("<collection>", "failed")]
        unit_text = json.dumps(payload["units"][0])
        assert "import boom" in unit_text
        assert "FOREIGN-STALE-DIAGNOSTIC" not in unit_text
        assert _report_record_cache_path(state_file, "<collection>").exists()

    def test_test_resume_plain_error_cross_module_keeps_exit_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/C7: a refused plain error keeps its base exit code (no consult)."""
        from pkcs11_check.core.file_runner import _path_snapshot
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module_a = tmp_path / "a.so"
        module_a.write_bytes(b"provider-a-bytes")
        module_b = tmp_path / "b.so"
        module_b.write_bytes(b"provider-b-bytes")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "failed", 1, 0.2)],
                module_snapshot=_path_snapshot(str(module_a)),
            ),
        )
        results_path = tmp_path / "results.json"
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        prior_line = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16) + "\n"
        evidence_path.write_text(prior_line, encoding="utf-8")
        current_line = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"

        def appending_error_preflight(module: object, **kwargs: object) -> CapabilityManifest:
            with open(evidence_path, "a", encoding="utf-8") as handle:
                handle.write(current_line)
            return CapabilityManifest(
                status="error",
                module_path=str(module),
                requested_interface="auto",
                interface_version=None,
                slot_index=0,
                slot_count=None,
                mechanisms=[],
                error="preflight misconfigured",
            )

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", appending_error_preflight)
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module_b),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        # Base 2 stands: A's failed row must not upgrade a refusal to 1.
        # Plain errors write no report on any path.
        assert result.exit_code == 2, result.output
        assert not results_path.exists()
        assert not (tmp_path / "results.refused.json").exists()
        assert evidence_path.read_text(encoding="utf-8") == prior_line

    def test_test_resume_tail_append_skips_uuid_less_duplicates(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/C10: uuid-less legacy scopes are not re-appended (no double sum)."""
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        results_path = tmp_path / "results.json"
        prior_jsonl = tmp_path / "report.jsonl"
        legacy_line = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid=None) + "\n"
        prior_jsonl.write_text(legacy_line, encoding="utf-8")
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(legacy_line, encoding="utf-8")
        current_line = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            self._b1_appending_preflight(evidence_path, current_line),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        # A whole-blob re-append would land the legacy scope twice and sum
        # it twice (25); the tail append keeps 15.
        assert len(prior_jsonl.read_text(encoding="utf-8").splitlines()) == 2
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["call_counters"]["total_calls"] == 15

    def test_test_resume_early_failure_recovers_unspliced_middle_round(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/R5-F1: an unspliced middle round still folds via uuid re-carry."""
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "passed", 0, 0.1)],
            ),
        )
        results_path = tmp_path / "results.json"
        prior_jsonl = tmp_path / "report.jsonl"
        round_one = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16) + "\n"
        prior_jsonl.write_text(round_one, encoding="utf-8")
        # Round 2's bookended scope sits in the accumulated evidence but
        # never reached the JSONL (its exit never spliced); round 3's scope
        # is appended by the mock during this run. Scopes ride real
        # preflight bookends; the middle scope also carries a pid-only loss.
        start = json.dumps({"$report_type": "SessionStart"}) + "\n"
        finish = json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}) + "\n"
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        round_two = self._b1_counter_line(333, 7, run_id="run-2", worker_uuid="cc" * 16) + "\n"
        middle_loss = (
            json.dumps(
                {
                    "$report_type": "CallCountersLost",
                    "end_state": "crashed",
                    "scope_index": 0,
                    "run_id": "run-2",
                    "unit": "a.py",
                    "attempt": 0,
                    "pid": 444,
                }
            )
            + "\n"
        )
        evidence_path.write_text(
            start + round_one + finish + start + round_two + middle_loss + finish,
            encoding="utf-8",
        )
        current_scope = (
            start
            + self._b1_counter_line(222, 5, run_id="run-3", worker_uuid="bb" * 16)
            + "\n"
            + finish
        )
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            self._b1_appending_preflight(evidence_path, current_scope),
        )
        monkeypatch.setattr(
            test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True}
        )
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
            ],
        )
        assert result.exit_code == 1, result.output
        # The append re-carries the 7 earlier lines (bookends + scopes +
        # loss) plus the 3-line tail; the fold counts all three rounds
        # exactly once (a tail-only append would miss r2 at 15 while still
        # claiming complete) and the pid-only loss lands in lost_processes
        # (a uuid-only filter would drop it).
        assert len(prior_jsonl.read_text(encoding="utf-8").splitlines()) == 11
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["call_counters"]["total_calls"] == 22
        assert payload["call_counters"]["complete"] is False
        assert "lost_processes" in payload["call_counters"]
        assert '"pid": 444' in json.dumps(payload["call_counters"]["lost_processes"])

    def test_test_resume_collection_failure_cross_module_reports_separately(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1/C3: refused collection wiring end to end (quarantine, no consult)."""
        from pkcs11_check.core.collection_errors import collection_failure_sidecar_path
        from pkcs11_check.core.file_runner import _path_snapshot
        from pkcs11_check.core.preflight import preflight_evidence_path_for_state

        module_a = tmp_path / "a.so"
        module_a.write_bytes(b"provider-a-bytes")
        module_b = tmp_path / "b.so"
        module_b.write_bytes(b"provider-b-bytes")
        state_file = tmp_path / "state.json"
        save_run_state(
            state_file,
            FileRunState(
                units=["a.py"],
                fingerprint="prior",
                results=[FileRunResult("a.py", "failed", 1, 0.2)],
                module_snapshot=_path_snapshot(str(module_a)),
            ),
        )
        results_path = tmp_path / "results.json"
        prior_summary = '{"summary": "provider-a"}\n'
        results_path.write_text(prior_summary, encoding="utf-8")
        evidence_path = preflight_evidence_path_for_state(state_file)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        prior_line = self._b1_counter_line(111, 10, run_id="run-1", worker_uuid="aa" * 16) + "\n"
        evidence_path.write_text(prior_line, encoding="utf-8")
        current_line = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            self._b1_appending_preflight(evidence_path, current_line, ok=True),
        )

        def boom_collection(*args: object, **kwargs: object) -> object:
            raise ValueError("collection exploded")

        # File isolation collects via discover_pytest_units (the items
        # collector only runs for auto mode and disabled-nodeid plans).
        monkeypatch.setattr(test_cmd, "discover_pytest_units", boom_collection)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module_b),
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--resume",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )
        # Base 2 stands (A's failed row must not consult-upgrade a refusal);
        # the separate report carries this run's row; A's summary, sidecar,
        # and evidence bytes are intact.
        assert result.exit_code == 2, result.output
        assert "different module" in result.output
        assert "Separate failure report" in result.output
        separate_path = tmp_path / "results.refused.json"
        payload = json.loads(separate_path.read_text(encoding="utf-8"))
        rows = [(unit["target"], unit["status"]) for unit in payload["units"]]
        assert rows == [("<collection>", "failed")]
        assert "collection exploded" in json.dumps(payload["units"][0])
        assert results_path.read_text(encoding="utf-8") == prior_summary
        assert not collection_failure_sidecar_path(state_file).exists()
        assert evidence_path.read_text(encoding="utf-8") == prior_line

    def test_fold_preflight_evidence_collision_skips_splice(self, tmp_path: Path) -> None:
        """B1/R3-5: the normal-path splice skips a collided summary file."""
        import io

        from rich.console import Console

        collided = tmp_path / "report.jsonl"
        collided.write_text('{"summary": true}\n', encoding="utf-8")
        evidence = tmp_path / "evidence.jsonl"
        evidence.write_text(
            self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n",
            encoding="utf-8",
        )
        config = IsolatedReportConfig("json", collided, jsonl_path=collided)
        test_cmd._fold_preflight_evidence(
            config, evidence, "json", Console(file=io.StringIO(), width=100)
        )
        assert collided.read_text(encoding="utf-8") == '{"summary": true}\n'

    def test_retain_without_prior_state_overwrites(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """B1: without a prior state the retain keeps the overwriting write."""
        import io

        from rich.console import Console

        results_path = tmp_path / "results.json"
        stale_jsonl = tmp_path / "report.jsonl"
        stale_jsonl.write_text("stale-unattributable-bytes\n", encoding="utf-8")
        evidence = tmp_path / "evidence.jsonl"
        blob = self._b1_counter_line(222, 5, run_id="run-2", worker_uuid="bb" * 16) + "\n"
        # Byte-exact (text-mode write_text would CRLF-translate on Windows
        # and break the byte comparison below).
        evidence.write_bytes(blob.encode("utf-8"))
        result = test_cmd._retain_early_failure_evidence(
            output="json",
            output_file=str(results_path),
            preflight_evidence_path=evidence,
            console=Console(file=io.StringIO(), width=100),
            prior_state=None,
            pre_size=None,
        )
        assert result == (True, blob.encode("utf-8"))
        assert stale_jsonl.read_text(encoding="utf-8") == blob

    def test_test_preflight_timeout_default_json_artifact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        observation = build_process_observation(str(module), "preflight", 0, None, timed_out=True)
        monkeypatch.setattr(
            test_cmd,
            "run_preflight_subprocess",
            lambda module, *, interface, slot, timeout, output_path, counters=None: (
                CapabilityManifest(
                    status="timeout",
                    module_path=str(module),
                    requested_interface=interface,
                    interface_version=None,
                    slot_index=slot,
                    slot_count=None,
                    mechanisms=[],
                    process_observation=observation,
                    error="preflight timed out",
                )
            ),
        )

        result = runner.invoke(app, ["test", "--module", str(module), "--output", "json"])

        assert result.exit_code == 1
        assert (tmp_path / "pkcs11-check-results.json").exists()


class TestInfoCommand:
    def test_info_requires_module(self) -> None:
        result = runner.invoke(app, ["info"])
        assert result.exit_code != 0

    def test_info_nonexistent_module(self) -> None:
        result = runner.invoke(app, ["info", "--module", "/nonexistent.so"])
        assert result.exit_code == 3


class TestListCommand:
    def test_list_shows_categories(self) -> None:
        result = runner.invoke(app, ["list"])
        assert result.exit_code == 0
        assert "encrypt" in result.output
        assert "sign" in result.output

    def test_list_filter_category(self) -> None:
        result = runner.invoke(app, ["list", "--category", "pqc"])
        assert result.exit_code == 0
        assert "pqc" in result.output.lower()


class TestFetchDisabledCommand:
    """`fetch-disabled` downloads the disabled-tests baseline."""

    def test_accepts_empty_baseline(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A comments-only / no-entries baseline is valid ("no disabled tests")
        and MUST succeed -- an empty baseline is the normal state, not an error.
        """
        import io

        from pkcs11_check.cli import fetch_cmd

        baseline = (
            "# Global production disabled baseline.\n"
            "# One exact pytest nodeid per line.\n"
            "#src/pkcs11_check/testcases/acvp/aes/test_cfb128.py::test_x[tc1]\n"
        )
        monkeypatch.setattr(fetch_cmd, "urlopen", lambda _url, **_kw: io.BytesIO(baseline.encode()))

        result = runner.invoke(app, ["fetch-disabled", "--data-dir", str(tmp_path)])

        assert result.exit_code == 0, result.output
        assert (tmp_path / "disabled-tests.txt").read_text(encoding="utf-8") == baseline

    def test_accepts_real_entries(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import io

        from pkcs11_check.cli import fetch_cmd

        baseline = (
            "# header\n"
            "src/pkcs11_check/testcases/test_x.py::test_a\n"
            "src/pkcs11_check/testcases/test_x.py::test_b\n"
        )
        monkeypatch.setattr(fetch_cmd, "urlopen", lambda _url, **_kw: io.BytesIO(baseline.encode()))

        result = runner.invoke(app, ["fetch-disabled", "--data-dir", str(tmp_path)])

        assert result.exit_code == 0, result.output
        assert (tmp_path / "disabled-tests.txt").read_text(encoding="utf-8") == baseline

    def test_rejects_non_baseline(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A non-empty file that is not a baseline (e.g. an HTML 404 page) must
        still fail -- allowing an empty baseline must not allow garbage.
        """
        import io

        from pkcs11_check.cli import fetch_cmd

        html = "<html><body>404: Not Found</body></html>\n"
        monkeypatch.setattr(fetch_cmd, "urlopen", lambda _url, **_kw: io.BytesIO(html.encode()))

        result = runner.invoke(app, ["fetch-disabled", "--data-dir", str(tmp_path)])

        assert result.exit_code == 1


def test_completion_helpers_stream_report_logs_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class OnePassRecords:
        def __init__(self, records: list[dict[str, object]]) -> None:
            self._records = iter(records)

        def __iter__(self) -> OnePassRecords:
            return self

        def __next__(self) -> dict[str, object]:
            return next(self._records)

        def __length_hint__(self) -> int:
            raise AssertionError("report records must be consumed as a stream")

    records = [
        {"$report_type": "SessionStart"},
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    cli_calls = 0

    def cli_records(*_args: object, **_kwargs: object) -> OnePassRecords:
        nonlocal cli_calls
        cli_calls += 1
        return OnePassRecords(records)

    monkeypatch.setattr(test_cmd, "iter_report_log_records", cli_records)
    assert not test_cmd._ensure_nonisolated_completion_record(
        tmp_path / "cli.jsonl", returncode=1, stdout="", stderr=""
    )
    assert cli_calls == 1

    collection_open_count = 0
    original_open = Path.open

    def collection_open(path: Path, *args: object, **kwargs: object):
        nonlocal collection_open_count
        if path == tmp_path / "collection.jsonl":
            collection_open_count += 1
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", collection_open)
    assert not collection_errors_mod.ensure_failed_collection_report(
        tmp_path / "collection.jsonl",
        target="test_demo.py",
        status="failed",
        returncode=1,
        stdout="",
        stderr="",
    )
    assert collection_open_count == 1


# ---------------------------------------------------------------------------
# CLI tests for --selection-manifest
# ---------------------------------------------------------------------------


def test_cli_selection_manifest_requires_format_json(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text("{}", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            "/tmp/fake.so",
            "--selection-manifest",
            str(manifest),
            "--format",
            "junit",
            "--isolation",
            "file",
            "test_encrypt.py",
        ],
    )
    assert result.exit_code == 2
    assert "--selection-manifest requires --format json" in result.output


def test_cli_selection_manifest_requires_isolation_file(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text("{}", encoding="utf-8")
    for iso in ["auto", "none", "test"]:
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                "/tmp/fake.so",
                "--selection-manifest",
                str(manifest),
                "--format",
                "json",
                "--isolation",
                iso,
                "test_encrypt.py",
            ],
        )
        assert result.exit_code == 2
        assert "--selection-manifest requires --isolation file" in result.output


def test_cli_selection_manifest_requires_single_bare_file_target(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text("{}", encoding="utf-8")
    # No targets
    res1 = runner.invoke(
        app,
        [
            "test",
            "--module",
            "/tmp/fake.so",
            "--selection-manifest",
            str(manifest),
            "--format",
            "json",
            "--isolation",
            "file",
        ],
    )
    assert res1.exit_code == 2
    assert "requires exactly one bare file target" in res1.output

    # Multiple targets
    res2 = runner.invoke(
        app,
        [
            "test",
            "--module",
            "/tmp/fake.so",
            "--selection-manifest",
            str(manifest),
            "--format",
            "json",
            "--isolation",
            "file",
            "test_a.py",
            "test_b.py",
        ],
    )
    assert res2.exit_code == 2
    assert "requires exactly one bare file target" in res2.output

    # Node ID target with ::
    res3 = runner.invoke(
        app,
        [
            "test",
            "--module",
            "/tmp/fake.so",
            "--selection-manifest",
            str(manifest),
            "--format",
            "json",
            "--isolation",
            "file",
            "test_encrypt.py::test_roundtrip",
        ],
    )
    assert res3.exit_code == 2
    assert "requires exactly one bare file target" in res3.output


def test_cli_selection_manifest_rejects_mismatched_target(tmp_path: Path) -> None:
    from pkcs11_check.core.test_selection import (
        compute_batch_id,
        compute_collection_sha256,
    )

    source = "test_encrypt.py"
    nodeids = [f"{source}::test_roundtrip"]
    col_sha = compute_collection_sha256(nodeids)
    batch_id = compute_batch_id(
        source=source,
        source_collection_count=1,
        source_collection_sha256=col_sha,
        nodeids=nodeids,
    )
    manifest_data = {
        "schema": 1,
        "plan_id": "a" * 64,
        "batch_id": batch_id,
        "source": source,
        "source_collection_count": 1,
        "source_collection_sha256": col_sha,
        "nodeids": nodeids,
    }
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(manifest_data), encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            "/tmp/fake.so",
            "--selection-manifest",
            str(manifest),
            "--format",
            "json",
            "--isolation",
            "file",
            "test_reinitialize.py",
        ],
    )
    assert result.exit_code == 2
    assert "does not match manifest source" in result.output


def test_cli_selection_manifest_rejects_nonexistent_or_invalid_file(tmp_path: Path) -> None:
    # 1. Non-existent file
    nonexistent = tmp_path / "nonexistent.json"
    res1 = runner.invoke(
        app,
        [
            "test",
            "--module",
            "/tmp/fake.so",
            "--selection-manifest",
            str(nonexistent),
            "--format",
            "json",
            "--isolation",
            "file",
            "test_encrypt.py",
        ],
    )
    assert res1.exit_code == 2
    assert "invalid selection manifest" in res1.output or "not found" in res1.output

    # 2. Malformed JSON
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    res2 = runner.invoke(
        app,
        [
            "test",
            "--module",
            "/tmp/fake.so",
            "--selection-manifest",
            str(bad_json),
            "--format",
            "json",
            "--isolation",
            "file",
            "test_encrypt.py",
        ],
    )
    assert res2.exit_code == 2
    assert "invalid selection manifest" in res2.output


def test_cli_selection_manifest_not_written_when_guard_refuses(tmp_path: Path) -> None:
    """A guard-rejected run must not replace the prior shard's selection.json (FX2).

    The canonical manifest sits beside the summary; writing it before the
    artifact guard is acquired lets a refused run clobber the prior
    shard's manifest (its merge then fails with a selection mismatch).
    """
    from pkcs11_check.core._run_guard import run_artifact_guard
    from pkcs11_check.core.test_selection import (
        compute_batch_id,
        compute_collection_sha256,
    )

    source = "test_encrypt.py"
    nodeids = [f"{source}::test_roundtrip"]
    col_sha = compute_collection_sha256(nodeids)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": 1,
                "plan_id": "b" * 64,
                "batch_id": compute_batch_id(
                    source=source,
                    source_collection_count=1,
                    source_collection_sha256=col_sha,
                    nodeids=nodeids,
                ),
                "source": source,
                "source_collection_count": 1,
                "source_collection_sha256": col_sha,
                "nodeids": nodeids,
            }
        ),
        encoding="utf-8",
    )
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    shard = tmp_path / "shard"
    shard.mkdir()
    prior = shard / "selection.json"
    prior.write_bytes(b'{"schema": 1, "plan_id": "prior-shard"}\n')
    results_path = shard / "results.json"

    with run_artifact_guard(results_path):
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--selection-manifest",
                str(manifest),
                "--format",
                "json",
                "--isolation",
                "file",
                "--output-file",
                str(results_path),
                "--state-file",
                str(shard / "state.json"),
                source,
            ],
        )

    assert result.exit_code == 2
    assert "artifact guard" in result.output
    assert prior.read_bytes() == b'{"schema": 1, "plan_id": "prior-shard"}\n'


def _write_single_case_manifest(tmp_path: Path, name: str, nodeid: str) -> Path:
    """One single-case batch manifest for source ``test_encrypt.py``."""
    from pkcs11_check.core.test_selection import (
        compute_batch_id,
        compute_collection_sha256,
    )

    source = "test_encrypt.py"
    nodeids = [nodeid]
    col_sha = compute_collection_sha256(nodeids)
    manifest = tmp_path / name
    manifest.write_text(
        json.dumps(
            {
                "schema": 1,
                "plan_id": "b" * 64,
                "batch_id": compute_batch_id(
                    source=source,
                    source_collection_count=1,
                    source_collection_sha256=col_sha,
                    nodeids=nodeids,
                ),
                "source": source,
                "source_collection_count": 1,
                "source_collection_sha256": col_sha,
                "nodeids": nodeids,
            }
        ),
        encoding="utf-8",
    )
    return manifest


_ENCRYPT_FILE = str(Path(test_cmd._TESTCASES_DIR) / "test_encrypt.py")


def _plant_prior_batch_shard(shard: Path, manifest: Path) -> bytes:
    """A mergeable prior shard: results.json + matching selection.json.

    Returns the canonical selection.json bytes for byte-identity
    assertions.
    """
    from pkcs11_check.core.test_selection import load_case_selection

    selection = load_case_selection(manifest)
    canonical = (selection.canonical_json() + "\n").encode("utf-8")
    shard.mkdir(parents=True, exist_ok=True)
    (shard / "selection.json").write_bytes(canonical)
    (shard / "results.json").write_text(
        json.dumps(
            {
                "summary": {"total": 1, "passed": 1},
                "units": [],
                "selection": selection.to_dict(),
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return canonical


def _assert_prior_shard_loads(shard: Path) -> None:
    """The preserved shard still loads: no selection mismatch (GX2)."""
    from pkcs11_check.core.merge import _load_shard_payload

    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert "selection" in payload


def test_cli_selection_manifest_not_written_on_refused_cross_provider_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refused cross-provider resume keeps the prior shard's selection.json (GX2).

    Same shape as the cross-module separate-report pin, plus a batch
    manifest: the new batch must never replace the prior shard's
    manifest on the refused-summary path (the merge would then fail
    with a selection mismatch).
    """
    from pkcs11_check.core.file_runner import _path_snapshot

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    prior_selection = _plant_prior_batch_shard(shard, manifest_a)
    prior_results = (shard / "results.json").read_bytes()
    module_a = tmp_path / "a.so"
    module_a.write_bytes(b"provider-a-bytes")
    module_b = tmp_path / "b.so"
    module_b.write_bytes(b"provider-b-bytes")
    state_file = shard / "state.json"
    save_run_state(
        state_file,
        FileRunState(
            units=[_ENCRYPT_FILE],
            fingerprint="prior",
            results=[FileRunResult(_ENCRYPT_FILE, "passed", 0, 0.1)],
            module_snapshot=_path_snapshot(str(module_a)),
        ),
    )

    def crashed_preflight(module: object, **kwargs: object) -> CapabilityManifest:
        del kwargs
        return CapabilityManifest(
            status="crashed",
            module_path=str(module),
            requested_interface="auto",
            interface_version=None,
            slot_index=0,
            slot_count=None,
            mechanisms=[],
            process_observation=build_process_observation(str(module), "preflight", 0, -11),
            error="preflight crashed",
        )

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", crashed_preflight)
    monkeypatch.setattr(test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": True})
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module_b),
            "--output",
            "json",
            "--output-file",
            str(shard / "results.json"),
            "--resume",
            "--state-file",
            str(state_file),
            "--selection-manifest",
            str(manifest_b),
            "--isolation",
            "file",
            "test_encrypt.py",
        ],
    )

    assert result.exit_code == 1, result.output
    assert (shard / "results.refused.json").exists()
    assert (shard / "results.json").read_bytes() == prior_results
    assert (shard / "selection.json").read_bytes() == prior_selection
    _assert_prior_shard_loads(shard)


def test_cli_selection_manifest_not_written_when_resume_barrier_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A barrier-refused resume keeps the prior shard's selection.json (GX2).

    The barrier fails before any provider work, so the run is never
    committed to replacing results.json: the prior manifest must
    survive byte-identical.
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    prior_selection = _plant_prior_batch_shard(shard, manifest_a)
    prior_results = (shard / "results.json").read_bytes()
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    state_file = shard / "state.json"

    monkeypatch.setattr(test_cmd, "prepare_resume", lambda *args, **kwargs: {"barrier_ok": False})
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(shard / "results.json"),
            "--resume",
            "--state-file",
            str(state_file),
            "--selection-manifest",
            str(manifest_b),
            "--isolation",
            "file",
            "test_encrypt.py",
        ],
    )

    assert result.exit_code == 2, result.output
    assert "quiescence" in result.output
    assert (shard / "results.json").read_bytes() == prior_results
    assert (shard / "selection.json").read_bytes() == prior_selection
    _assert_prior_shard_loads(shard)


def test_cli_selection_manifest_not_written_when_fresh_reset_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reset-refused fresh run keeps the prior shard's selection.json (GX2).

    The reset refuses before anything is cleared, so the stale prior
    artifacts — including a prior batch's manifest — must survive
    byte-identical.
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    prior_selection = _plant_prior_batch_shard(shard, manifest_a)
    prior_results = (shard / "results.json").read_bytes()
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")

    monkeypatch.setattr(test_cmd, "_reset_fresh_run_artifacts", lambda *args, **kwargs: False)
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(shard / "results.json"),
            "--state-file",
            str(shard / "state.json"),
            "--selection-manifest",
            str(manifest_b),
            "--isolation",
            "file",
            "test_encrypt.py",
        ],
    )

    assert result.exit_code == 2, result.output
    assert "reset refused" in result.output
    assert (shard / "results.json").read_bytes() == prior_results
    assert (shard / "selection.json").read_bytes() == prior_selection
    _assert_prior_shard_loads(shard)


def test_cli_selection_manifest_restored_on_refused_same_provider_batch_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refused same-provider different-batch resume keeps the prior manifest (GX2-R).

    Same module, different batch: the foreign-state guard cannot tell the
    batches apart, so the CLI writes the new manifest -- then the runner's
    fingerprint gate refuses the resume (exit 2) while results.json is
    preserved. The prior manifest must be restored byte-identical or the
    merge fails with a selection mismatch.
    """
    from pkcs11_check.core.file_runner import _path_snapshot
    from pkcs11_check.core.test_selection import get_testcases_root

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    prior_selection = _plant_prior_batch_shard(shard, manifest_a)
    prior_results = (shard / "results.json").read_bytes()
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    save_run_state(
        state_file,
        FileRunState(
            units=[_ENCRYPT_FILE],
            fingerprint="prior",
            results=[FileRunResult(_ENCRYPT_FILE, "passed", 0, 0.1)],
            module_snapshot=_path_snapshot(str(module)),
        ),
    )
    # A resolvable target: the absolute packaged path still matches the
    # manifest source, and discovery yields a non-empty unit so the run
    # reaches the runner's fingerprint gate (a bare filename would die
    # in collection instead).
    target = str(get_testcases_root() / "test_encrypt.py")

    # The real barrier runs (as in the R4-2 runner-refusal pin): a thin
    # stub plan would not survive the downstream barrier-plan landing.
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(shard / "results.json"),
            "--resume",
            "--state-file",
            str(state_file),
            "--selection-manifest",
            str(manifest_b),
            "--isolation",
            "file",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 2, result.output
    assert "belongs to a different isolated run" in " ".join(result.output.split())
    assert not (shard / "results.refused.json").exists()
    assert (shard / "results.json").read_bytes() == prior_results
    assert (shard / "selection.json").read_bytes() == prior_selection
    _assert_prior_shard_loads(shard)


def _gx2r_refusal_argv(module: Path, shard: Path, state_file: Path, manifest: Path) -> list[str]:
    """Stubbed-runner argv reaching the fingerprint-refusal handler (GX2-R)."""
    from pkcs11_check.core.test_selection import get_testcases_root

    target = str(get_testcases_root() / "test_encrypt.py")
    return [
        "test",
        "--module",
        str(module),
        "--output",
        "json",
        "--output-file",
        str(shard / "results.json"),
        "--resume",
        "--state-file",
        str(state_file),
        "--selection-manifest",
        str(manifest),
        "--isolation",
        "file",
        "--ignore-disabled-tests",
        target,
    ]


def _gx2r_prior_shard(tmp_path: Path, *, with_manifest: bool) -> tuple[Path, Path, Path, Path]:
    """Prior batch shard + module + state; returns (shard, module, state, manifest_b)."""
    from pkcs11_check.core.file_runner import _path_snapshot

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    if not with_manifest:
        (shard / "selection.json").unlink()
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    save_run_state(
        state_file,
        FileRunState(
            units=[_ENCRYPT_FILE],
            fingerprint="prior",
            results=[FileRunResult(_ENCRYPT_FILE, "passed", 0, 0.1)],
            module_snapshot=_path_snapshot(str(module)),
        ),
    )
    return shard, module, state_file, manifest_b


def _gx2r_refusing_runner(*args: object, **kwargs: object) -> int:
    """Stand in for the runner's fingerprint gate (GX2-R)."""
    from pkcs11_check.core.file_runner import StateFingerprintMismatchError

    del args, kwargs
    raise StateFingerprintMismatchError("state belongs to a different isolated run")


def test_cli_selection_manifest_restore_write_failure_keeps_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing manifest restore never masks the fingerprint refusal (GX2-R).

    The restore's write arm raises OSError: the run must still exit 2
    with the refusal message, quarantine the refused evidence scope,
    and warn loudly that the shard keeps this run's manifest (the
    merge may report a selection mismatch).
    """
    from pkcs11_check.core.preflight import preflight_evidence_path_for_state

    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    prior_results = (shard / "results.json").read_bytes()
    evidence_path = preflight_evidence_path_for_state(state_file)
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    prior_evidence = b"prior-scope\n"
    evidence_path.write_bytes(prior_evidence)

    def _appending_ok_preflight(module_arg: object, **kwargs: object) -> CapabilityManifest:
        with open(evidence_path, "a", encoding="utf-8") as handle:
            handle.write("refused-scope\n")
        return _ok_preflight(module_arg, **kwargs)  # type: ignore[arg-type]

    real_write_bytes = Path.write_bytes

    def _failing_write_bytes(self: Path, *args: object, **kwargs: object) -> int:
        if self.name == "selection.json" or self.name.startswith("selection.json.tmp-"):
            raise OSError("disk full")
        return real_write_bytes(self, *args, **kwargs)  # type: ignore[arg-type]

    quarantine_calls: list[tuple[object, ...]] = []
    real_quarantine = test_cmd._quarantine_refused_evidence

    def _recording_quarantine(*args: object, **kwargs: object) -> bytes:
        quarantine_calls.append(args)
        return real_quarantine(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _appending_ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _gx2r_refusing_runner)
    monkeypatch.setattr(Path, "write_bytes", _failing_write_bytes)
    monkeypatch.setattr(test_cmd, "_quarantine_refused_evidence", _recording_quarantine)

    result = runner.invoke(app, _gx2r_refusal_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    assert "belongs to a different isolated run" in " ".join(result.output.split())
    assert "selection mismatch" in " ".join(result.output.split())
    assert quarantine_calls, "refused evidence scope was never quarantined"
    assert evidence_path.read_bytes() == prior_evidence
    assert (shard / "results.json").read_bytes() == prior_results


def test_cli_selection_mismatch_assert_survives_rich_wrapping() -> None:
    """The mismatch warning wraps mid-phrase on narrow terminals (M1 pin).

    macOS CI failed the GX2-R tests: rich wrapped "selection mismatch"
    across lines ("selection \\nmismatch"), breaking a naive substring
    assert. The GX2-R tests therefore assert against
    whitespace-normalized output; this pins the idiom against the
    observed wrapped bytes (the naive form must fail on them, or the
    fixture no longer reproduces the wrap).
    """
    wrapped = (
        "Warning: prior selection manifest could not be restored "
        "(/tmp/x/shard/selection.json: read-only filesystem); "
        "the shard keeps this run's manifest and the merge may report a selection \n"
        "mismatch\n"
    )
    assert "selection mismatch" not in wrapped
    assert "selection mismatch" in " ".join(wrapped.split())


def test_cli_selection_manifest_restore_unlink_failure_keeps_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing manifest delete never masks the fingerprint refusal (GX2-R).

    No prior manifest, so the restore's delete arm runs and raises
    OSError: still exit 2 with the refusal message, the quarantine
    still runs, and the warning names the kept manifest.
    """
    from pkcs11_check.core.preflight import preflight_evidence_path_for_state

    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=False)
    prior_results = (shard / "results.json").read_bytes()
    evidence_path = preflight_evidence_path_for_state(state_file)
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    prior_evidence = b"prior-scope\n"
    evidence_path.write_bytes(prior_evidence)

    def _appending_ok_preflight(module_arg: object, **kwargs: object) -> CapabilityManifest:
        with open(evidence_path, "a", encoding="utf-8") as handle:
            handle.write("refused-scope\n")
        return _ok_preflight(module_arg, **kwargs)  # type: ignore[arg-type]

    real_unlink = Path.unlink

    def _failing_unlink(self: Path, *args: object, **kwargs: object) -> None:
        if self.name == "selection.json":
            raise OSError("read-only filesystem")
        return real_unlink(self, *args, **kwargs)  # type: ignore[arg-type]

    quarantine_calls: list[tuple[object, ...]] = []
    real_quarantine = test_cmd._quarantine_refused_evidence

    def _recording_quarantine(*args: object, **kwargs: object) -> bytes:
        quarantine_calls.append(args)
        return real_quarantine(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _appending_ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _gx2r_refusing_runner)
    monkeypatch.setattr(Path, "unlink", _failing_unlink)
    monkeypatch.setattr(test_cmd, "_quarantine_refused_evidence", _recording_quarantine)

    result = runner.invoke(app, _gx2r_refusal_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    assert "belongs to a different isolated run" in " ".join(result.output.split())
    assert "selection mismatch" in " ".join(result.output.split())
    assert quarantine_calls, "refused evidence scope was never quarantined"
    assert evidence_path.read_bytes() == prior_evidence
    assert (shard / "results.json").read_bytes() == prior_results
    assert (shard / "selection.json").exists()


def test_cli_selection_manifest_snapshot_failure_refuses_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable prior manifest refuses the run before any clobber (GX2-R).

    The snapshot read raises OSError (permissions, IO error): the run
    must exit 2 with a clean error naming the manifest, leaving the
    prior bytes untouched (fail-stop: nothing is clobbered yet).
    """
    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    real_read_bytes = Path.read_bytes
    prior_selection = real_read_bytes(shard / "selection.json")

    def _failing_read_bytes(self: Path, *args: object, **kwargs: object) -> bytes:
        if self.name == "selection.json":
            raise PermissionError("denied")
        return real_read_bytes(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(Path, "read_bytes", _failing_read_bytes)

    result = runner.invoke(app, _gx2r_refusal_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    # Unwrapped: rich hard-wraps the long tmp path mid-word.
    assert "selection.json" in result.output.replace("\n", "")
    assert "unreadable" in result.output
    assert real_read_bytes(shard / "selection.json") == prior_selection


def _crashed_preflight(module_arg: object, **kwargs: object) -> CapabilityManifest:
    """Preflight stub that dies like a segfaulting provider (HX1/HX3 pins)."""
    output_path = kwargs.get("output_path")
    assert isinstance(output_path, Path)
    output_path.write_text("{}", encoding="utf-8")
    return CapabilityManifest(
        status="crashed",
        module_path=str(module_arg),
        requested_interface="auto",
        interface_version=None,
        slot_index=0,
        slot_count=None,
        mechanisms=[],
        process_observation=build_process_observation(str(module_arg), "preflight", 0, -11),
        error="preflight crashed",
    )


def _fresh_shard_argv(
    module: Path, shard: Path, state_file: Path, manifest: Path | None
) -> list[str]:
    """Fresh-run argv over a planted shard dir, with or without a manifest (HX3/HX4)."""
    from pkcs11_check.core.test_selection import get_testcases_root

    target = str(get_testcases_root() / "test_encrypt.py")
    argv = [
        "test",
        "--module",
        str(module),
        "--output",
        "json",
        "--output-file",
        str(shard / "results.json"),
        "--state-file",
        str(state_file),
        "--isolation",
        "file",
        "--ignore-disabled-tests",
    ]
    if manifest is not None:
        argv.extend(["--selection-manifest", str(manifest)])
    argv.append(target)
    return argv


def test_cli_selection_manifest_restored_on_preflight_interrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A preflight Ctrl-C restores the prior manifest beside preserved results (HX1).

    Same-provider different-batch resume: the CLI writes the new manifest,
    then the operator interrupts preflight (exit 2, results preserved).
    The prior manifest must be restored byte-identical or the merge
    fails with a selection mismatch.
    """
    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    prior_results = (shard / "results.json").read_bytes()
    prior_selection = (shard / "selection.json").read_bytes()

    def _interrupting_preflight(*args: object, **kwargs: object) -> CapabilityManifest:
        del args, kwargs
        raise KeyboardInterrupt

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _interrupting_preflight)
    result = runner.invoke(app, _gx2r_refusal_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    assert (shard / "results.json").read_bytes() == prior_results
    assert (shard / "selection.json").read_bytes() == prior_selection
    _assert_prior_shard_loads(shard)


def test_cli_selection_manifest_restored_on_runner_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A runner error restores the prior manifest beside preserved results (HX1).

    Same setup as the preflight-interrupt pin, but the runner itself
    raises (exit 2, results preserved): the restore must cover this
    exit too, not just the fingerprint-refusal arm.
    """
    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    prior_results = (shard / "results.json").read_bytes()
    prior_selection = (shard / "selection.json").read_bytes()

    def _raising_runner(*args: object, **kwargs: object) -> int:
        del args, kwargs
        raise ValueError("boom")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _raising_runner)
    result = runner.invoke(app, _gx2r_refusal_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    assert "boom" in result.output
    assert (shard / "results.json").read_bytes() == prior_results
    assert (shard / "selection.json").read_bytes() == prior_selection
    _assert_prior_shard_loads(shard)


def test_write_canonical_selection_stays_lf_when_text_mode_translates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The staged manifest is LF-exact even where text writes translate (W1 pin).

    Windows CI failed 8 byte-identity tests: Path.write_text translates
    "\\n" to CRLF there. Simulate that translation on any platform (honoring
    an explicit newline, as the real Windows implementation does) and
    require LF-exact staged bytes.
    """
    real_write_bytes = Path.write_bytes

    def _windows_write_text(
        self: Path,
        data: object,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
    ) -> int:
        del errors
        text = data if isinstance(data, str) else bytes(data).decode(encoding or "utf-8")  # type: ignore[arg-type]
        if newline is None:
            text = text.replace("\n", "\r\n")
        return real_write_bytes(self, text.encode(encoding or "utf-8"))

    monkeypatch.setattr(Path, "write_text", _windows_write_text)
    target = tmp_path / "selection.json"
    test_cmd._write_canonical_selection(target, '{"a":1}\n')
    assert target.read_bytes() == b'{"a":1}\n'


def test_cli_selection_manifest_kept_when_runner_commits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A committed runner result keeps the new manifest (HX1 commit guard).

    The restore-on-every-exit must not fire once the runner replaced
    results.json: the new manifest belongs to the new summary.
    """
    from pkcs11_check.core.test_selection import load_case_selection

    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    expected = (load_case_selection(manifest_b).canonical_json() + "\n").encode("utf-8")

    def _committing_runner(*args: object, **kwargs: object) -> int:
        from pkcs11_check.core.test_selection import load_case_selection as _load

        del args
        (shard / "results.json").write_text(
            json.dumps({"summary": {"total": 1}, "selection": _load(manifest_b).to_dict()}) + "\n",
            encoding="utf-8",
        )
        # 039: a durable summary fires the commit callback (stub migration).
        _commit_callback = kwargs.get("on_summary_saved")
        if _commit_callback is not None:
            _commit_callback()
        return 0

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _committing_runner)
    result = runner.invoke(app, _gx2r_refusal_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 0, result.output
    assert (shard / "selection.json").read_bytes() == expected


def test_cli_selection_manifest_kept_on_committed_early_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A preflight crash commits: results carry the new selection, manifest stays (HX1).

    Fresh run with a manifest: the early-failure writer replaces
    results.json with the incoming selection, so the new manifest is
    correct and must not be restored away.
    """
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    selection_b = load_case_selection(manifest_b)
    expected = (selection_b.canonical_json() + "\n").encode("utf-8")
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _crashed_preflight)
    result = runner.invoke(app, _fresh_shard_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 1, result.output
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert payload["selection"]["batch_id"] == selection_b.batch_id
    assert (shard / "selection.json").read_bytes() == expected


def test_cli_fresh_run_without_manifest_drops_stale_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A manifest-less fresh run must not inherit the prior batch's manifest (HX3).

    A batch shard directory is reused for a fresh invocation without
    --selection-manifest; the preflight crash writes a selection-free
    summary. The stale selection.json must be gone, or the loader
    rejects the summary it sits beside.
    """
    from pkcs11_check.core.merge import _load_shard_payload

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _crashed_preflight)
    result = runner.invoke(app, _fresh_shard_argv(module, shard, state_file, None))

    assert result.exit_code == 1, result.output
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert "selection" not in payload
    assert not (shard / "selection.json").exists()
    warnings: list[str] = []
    assert _load_shard_payload(shard, warnings) is not None


def test_cli_fresh_run_unreadable_manifest_refuses_before_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable prior manifest refuses a fresh run with predecessors intact (HX4).

    The snapshot read runs BEFORE the fresh-run reset: a write-only
    manifest exits 2 leaving state.json, results.json, and the manifest
    itself byte-identical -- never deleting first and refusing after.
    """
    from pkcs11_check.core.file_runner import _path_snapshot

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    save_run_state(
        state_file,
        FileRunState(
            units=[_ENCRYPT_FILE],
            fingerprint="prior",
            results=[FileRunResult(_ENCRYPT_FILE, "passed", 0, 0.1)],
            module_snapshot=_path_snapshot(str(module)),
        ),
    )
    real_read_bytes = Path.read_bytes
    prior_results = real_read_bytes(shard / "results.json")
    prior_state = real_read_bytes(state_file)
    prior_selection = real_read_bytes(shard / "selection.json")

    def _failing_read_bytes(self: Path, *args: object, **kwargs: object) -> bytes:
        if self.name == "selection.json":
            raise PermissionError("denied")
        return real_read_bytes(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_bytes", _failing_read_bytes)
    result = runner.invoke(app, _fresh_shard_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    assert "unreadable" in result.output
    assert real_read_bytes(shard / "results.json") == prior_results
    assert real_read_bytes(state_file) == prior_state
    assert real_read_bytes(shard / "selection.json") == prior_selection


def test_cli_fresh_run_runner_without_report_restores_absence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fresh run whose runner wrote nothing leaves no manifest behind (HX1/HX4).

    The fresh reset discarded the prior shard, so the restore baseline
    is absence: when the runner returns without replacing results.json
    (e.g. its own reset refused), the incoming manifest is removed
    rather than left beside a missing summary.
    """
    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _silent_runner(*args: object, **kwargs: object) -> int:
        del args, kwargs
        return 2

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _silent_runner)
    result = runner.invoke(app, _fresh_shard_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    assert not (shard / "selection.json").exists()


def test_cli_selection_manifest_kept_when_runner_writes_then_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A runner that writes reports then raises still committed (IX1).

    The runner finalizes results.json in its own finally before the
    exception reaches the CLI: the new summary carries the incoming
    selection, so the new manifest belongs and the restore must not
    delete it. Committed-by-replacement, not by clean return.
    """
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    selection_b = load_case_selection(manifest_b)
    expected = (selection_b.canonical_json() + "\n").encode("utf-8")
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _writing_raising_runner(*args: object, **kwargs: object) -> int:
        del args
        (shard / "results.json").write_text(
            json.dumps({"summary": {"total": 1}, "selection": selection_b.to_dict()}) + "\n",
            encoding="utf-8",
        )
        # 039: a durable summary fires the commit callback (stub migration).
        _commit_callback = kwargs.get("on_summary_saved")
        if _commit_callback is not None:
            _commit_callback()
        raise ValueError("boom")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _writing_raising_runner)
    result = runner.invoke(app, _fresh_shard_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    assert "boom" in result.output
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert payload["selection"]["batch_id"] == selection_b.batch_id
    assert (shard / "selection.json").read_bytes() == expected


def test_cli_selection_manifest_kept_when_runner_writes_then_interrupted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A runner that writes reports then dies on Ctrl-C still committed (IX1).

    Same committed-by-replacement rule as the raising runner, via the
    KeyboardInterrupt arm: the finalized summary keeps its manifest.
    """
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    selection_b = load_case_selection(manifest_b)
    expected = (selection_b.canonical_json() + "\n").encode("utf-8")
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _writing_interrupted_runner(*args: object, **kwargs: object) -> int:
        del args
        (shard / "results.json").write_text(
            json.dumps({"summary": {"total": 1}, "selection": selection_b.to_dict()}) + "\n",
            encoding="utf-8",
        )
        # 039: a durable summary fires the commit callback (stub migration).
        _commit_callback = kwargs.get("on_summary_saved")
        if _commit_callback is not None:
            _commit_callback()
        raise KeyboardInterrupt

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _writing_interrupted_runner)
    result = runner.invoke(app, _fresh_shard_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    assert "Interrupted" in result.output
    assert (shard / "selection.json").read_bytes() == expected


def test_cli_selection_manifest_kept_when_resume_runner_writes_then_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A resume runner that replaces results.json then raises committed (IX1).

    Resume arm of committed-by-replacement: the pre-run (mtime_ns,
    ino) snapshot proves the prior summary was replaced, so the new
    manifest stays even though the runner raised.
    """
    from pkcs11_check.core.test_selection import load_case_selection

    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    selection_b = load_case_selection(manifest_b)
    expected = (selection_b.canonical_json() + "\n").encode("utf-8")

    def _writing_raising_runner(*args: object, **kwargs: object) -> int:
        del args
        (shard / "results.json").write_text(
            json.dumps({"summary": {"total": 1}, "selection": selection_b.to_dict()}) + "\n",
            encoding="utf-8",
        )
        # 039: a durable summary fires the commit callback (stub migration).
        _commit_callback = kwargs.get("on_summary_saved")
        if _commit_callback is not None:
            _commit_callback()
        raise ValueError("boom")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _writing_raising_runner)
    result = runner.invoke(app, _gx2r_refusal_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert payload["selection"]["batch_id"] == selection_b.batch_id
    assert (shard / "selection.json").read_bytes() == expected


def test_cli_same_path_manifest_survives_uncommitted_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The operator's same-path input manifest survives an uncommitted exit (IX1).

    Pool layout: --selection-manifest points AT <shard>/selection.json.
    A fresh run that never commits must leave those input bytes
    byte-identical for the retry -- never unlink them as "stale" or
    "restore-to-absent".
    """
    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    input_bytes = manifest_b.read_bytes()
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    (shard / "selection.json").write_bytes(input_bytes)
    (shard / "results.json").write_text(
        json.dumps({"summary": {"total": 1, "passed": 1}}) + "\n", encoding="utf-8"
    )
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _raising_runner(*args: object, **kwargs: object) -> int:
        del args, kwargs
        raise ValueError("boom")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _raising_runner)
    result = runner.invoke(
        app, _fresh_shard_argv(module, shard, state_file, shard / "selection.json")
    )

    assert result.exit_code == 2, result.output
    assert (shard / "selection.json").exists()
    assert (shard / "selection.json").read_bytes() == input_bytes


@pytest.mark.parametrize("output", ["junit", "rich"])
def test_cli_fresh_non_json_run_preserves_stale_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    """A fresh non-JSON run must not touch the stale sidecar (IX2).

    Cleanup follows JSON-output ownership, not isolation mode: a
    JUnit-only (or text) run leaves the prior batch's selection.json
    for salvaged-shard membership instead of deleting it.
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    prior_selection = _plant_prior_batch_shard(shard, manifest_a)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    from pkcs11_check.core.test_selection import get_testcases_root

    target = str(get_testcases_root() / "test_encrypt.py")
    argv = [
        "test",
        "--module",
        str(module),
        "--output",
        output,
        *(["--output-file", str(shard / "results.xml")] if output == "junit" else []),
        "--state-file",
        str(state_file),
        "--isolation",
        "file",
        "--ignore-disabled-tests",
        target,
    ]
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _crashed_preflight)
    result = runner.invoke(app, argv)

    assert result.exit_code == 1, result.output
    assert (shard / "selection.json").read_bytes() == prior_selection


def test_cli_fresh_none_json_run_drops_stale_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fresh --isolation none JSON run clears the stale sidecar (IX2).

    JSON-output ownership includes the non-isolated path: the stale
    manifest goes before the run replaces results.json, or the merge
    rejects the selection-free summary it sits beside.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import get_testcases_root

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    target = str(get_testcases_root() / "test_encrypt.py")
    argv = [
        "test",
        "--module",
        str(module),
        "--output",
        "json",
        "--output-file",
        str(shard / "results.json"),
        "--state-file",
        str(state_file),
        "--isolation",
        "none",
        "--ignore-disabled-tests",
        target,
    ]
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _crashed_preflight)
    result = runner.invoke(app, argv)

    assert result.exit_code == 1, result.output
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert "selection" not in payload
    assert not (shard / "selection.json").exists()
    warnings: list[str] = []
    assert _load_shard_payload(shard, warnings) is not None


def test_cli_fresh_none_json_run_interrupted_in_preflight_keeps_stale_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A preflight Ctrl-C on a fresh none+JSON run keeps the stale sidecar (JX1).

    The none path has no fresh reset, so the prior results.json survives
    an early exit -- and its selection.json must survive with it. The
    stale unlink is deferred to the summary commit (early-failure write
    or normal assembly), so an interrupt before any commit leaves the
    prior shard byte-identical and loadable.
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    prior_selection = _plant_prior_batch_shard(shard, manifest_a)
    prior_results = (shard / "results.json").read_bytes()
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    from pkcs11_check.core.test_selection import get_testcases_root

    target = str(get_testcases_root() / "test_encrypt.py")
    argv = [
        "test",
        "--module",
        str(module),
        "--output",
        "json",
        "--output-file",
        str(shard / "results.json"),
        "--state-file",
        str(state_file),
        "--isolation",
        "none",
        "--ignore-disabled-tests",
        target,
    ]

    def _interrupting_preflight(*args: object, **kwargs: object) -> CapabilityManifest:
        del args, kwargs
        raise KeyboardInterrupt

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _interrupting_preflight)
    result = runner.invoke(app, argv)

    assert result.exit_code == 2, result.output
    assert (shard / "results.json").read_bytes() == prior_results
    assert (shard / "selection.json").read_bytes() == prior_selection
    _assert_prior_shard_loads(shard)


def test_cli_fresh_none_json_run_drops_stale_selection_on_assembly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A completed none+JSON run drops the stale sidecar at assembly (JX1).

    Preservation pin for the deferred unlink: once the replacement
    summary is durable, the stale manifest goes (or the merge rejects
    the selection-free summary it sits beside).
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import get_testcases_root

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def fake_main(args: list[str]) -> int:
        report_path = Path(args[args.index("--report-log") + 1])
        report_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": "test_demo.py::test_ok",
                            "when": "call",
                            "outcome": "passed",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 0

    monkeypatch.setattr("pkcs11_check.cli.test_cmd.pytest.main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(shard / "results.json"),
            "--state-file",
            str(state_file),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert "selection" not in payload
    assert not (shard / "selection.json").exists()
    warnings: list[str] = []
    assert _load_shard_payload(shard, warnings) is not None


def test_cli_fresh_junit_run_interrupted_in_preflight_keeps_json_siblings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A preflight Ctrl-C on a fresh JUnit run keeps the JSON siblings (JX2).

    A JUnit-only run owns only its XML: the fresh reset must not strip
    a prior shard's report.jsonl (the salvage source when results.json
    is truncated), results.json, selection.json, or the other JSON
    sidecars -- an interrupted run leaves them byte-identical and the
    failure stays recoverable from the JSONL.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import get_testcases_root

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    prior_selection = _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    for name in ("quality.json", "coverage.json", "provisioning.json"):
        (shard / name).write_text("stale", encoding="utf-8")
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")

    def _interrupting_preflight(*args: object, **kwargs: object) -> CapabilityManifest:
        del args, kwargs
        raise KeyboardInterrupt

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _interrupting_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "junit",
            "--output-file",
            str(shard / "results.xml"),
            "--state-file",
            str(shard / "junit-state.json"),
            "--isolation",
            "file",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 2, result.output
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    for name in ("quality.json", "coverage.json", "provisioning.json"):
        assert (shard / name).read_text(encoding="utf-8") == "stale"
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1


def test_cli_early_failure_junit_error_keeps_new_summary_and_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing JUnit sidecar after an early summary keeps both artifacts (JX3).

    The early-failure writer saves results.json (with the incoming
    selection) before rendering the JUnit sidecar: a PermissionError in
    the secondary write must not roll the new manifest back.
    """
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    selection_b = load_case_selection(manifest_b)
    expected = (selection_b.canonical_json() + "\n").encode("utf-8")
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _denied_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise PermissionError("denied")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _crashed_preflight)
    monkeypatch.setattr(test_cmd, "write_junit_from_results_payload", _denied_junit)
    argv = _fresh_shard_argv(module, shard, state_file, manifest_b)
    argv = [*argv[:-1], "--junit-file", str(shard / "results.xml"), argv[-1]]
    result = runner.invoke(app, argv)

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert payload["selection"]["batch_id"] == selection_b.batch_id
    assert (shard / "selection.json").read_bytes() == expected


def test_cli_collection_failure_quality_error_keeps_new_summary_and_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing quality.json after a collection summary keeps both artifacts (JX3).

    The collection-failure writer saves results.json (with the incoming
    selection) before the quality.json secondary: a PermissionError in
    the secondary write must not roll the new manifest back.
    """
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    selection_b = load_case_selection(manifest_b)
    expected = (selection_b.canonical_json() + "\n").encode("utf-8")
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _fail_collection(*args: object, **kwargs: object) -> list[str]:
        del args, kwargs
        raise ValueError("ImportError: boom")

    def _denied_quality(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise PermissionError("denied")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", _fail_collection)
    monkeypatch.setattr(test_cmd, "write_quality_json_report", _denied_quality)
    result = runner.invoke(app, _fresh_shard_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert payload["selection"]["batch_id"] == selection_b.batch_id
    assert (shard / "selection.json").read_bytes() == expected


def test_cli_collection_failure_junit_error_keeps_new_summary_and_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing JUnit sidecar after a collection summary keeps both artifacts (JX3).

    Same commit point as the quality.json pin, one secondary later: the
    JUnit render is last, so its failure must not roll the new manifest
    back either.
    """
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    selection_b = load_case_selection(manifest_b)
    expected = (selection_b.canonical_json() + "\n").encode("utf-8")
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _fail_collection(*args: object, **kwargs: object) -> list[str]:
        del args, kwargs
        raise ValueError("ImportError: boom")

    def _denied_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise PermissionError("denied")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", _fail_collection)
    monkeypatch.setattr(test_cmd, "write_junit_from_results_payload", _denied_junit)
    argv = _fresh_shard_argv(module, shard, state_file, manifest_b)
    argv = [*argv[:-1], "--junit-file", str(shard / "results.xml"), argv[-1]]
    result = runner.invoke(app, argv)

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert payload["selection"]["batch_id"] == selection_b.batch_id
    assert (shard / "selection.json").read_bytes() == expected


def test_cli_fresh_manifest_less_run_with_unreadable_sidecar_refuses_before_unlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable stale sidecar refuses a manifest-less run pre-unlink (JX4).

    The manifest-less snapshot cannot restore bytes it cannot read, so
    -- like the HX4 snapshot for selection runs -- it refuses with exit
    2 instead of unlinking first: results, state, and the sidecar stay
    byte-identical, and the reset is never attempted (a refused run
    keeps every retry input even when the read is denied).
    """
    from pkcs11_check.core.file_runner import _path_snapshot

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    save_run_state(
        state_file,
        FileRunState(
            units=[_ENCRYPT_FILE],
            fingerprint="prior",
            results=[FileRunResult(_ENCRYPT_FILE, "passed", 0, 0.1)],
            module_snapshot=_path_snapshot(str(module)),
        ),
    )
    real_read_bytes = Path.read_bytes
    prior_results = real_read_bytes(shard / "results.json")
    prior_state = real_read_bytes(state_file)
    prior_selection = real_read_bytes(shard / "selection.json")

    def _failing_read_bytes(self: Path, *args: object, **kwargs: object) -> bytes:
        if self.name == "selection.json":
            raise PermissionError("denied")
        return real_read_bytes(self, *args, **kwargs)  # type: ignore[arg-type]

    reset_calls: list[tuple[object, ...]] = []

    def _recording_refused_reset(*args: object, **kwargs: object) -> bool:
        reset_calls.append(args)
        return False

    monkeypatch.setattr(Path, "read_bytes", _failing_read_bytes)
    monkeypatch.setattr(test_cmd, "_reset_fresh_run_artifacts", _recording_refused_reset)
    result = runner.invoke(app, _fresh_shard_argv(module, shard, state_file, None))

    assert result.exit_code == 2, result.output
    assert "unreadable" in result.output
    assert not reset_calls, "the reset must never run after a pre-unlink refusal"
    assert real_read_bytes(shard / "results.json") == prior_results
    assert real_read_bytes(state_file) == prior_state
    assert real_read_bytes(shard / "selection.json") == prior_selection


def _fresh_none_shard_argv(
    module: Path, shard: Path, state_file: Path, junit_file: Path | None = None
) -> list[str]:
    """Fresh none+JSON argv over a planted shard dir, with optional JUnit (KX1)."""
    from pkcs11_check.core.test_selection import get_testcases_root

    target = str(get_testcases_root() / "test_encrypt.py")
    argv = [
        "test",
        "--module",
        str(module),
        "--output",
        "json",
        "--output-file",
        str(shard / "results.json"),
        "--state-file",
        str(state_file),
        "--isolation",
        "none",
        "--ignore-disabled-tests",
    ]
    if junit_file is not None:
        argv.extend(["--junit-file", str(junit_file)])
    argv.append(target)
    return argv


def _passing_pytest_main(nodeid: str = "test_demo.py::test_ok") -> Callable[[list[str]], int]:
    """Fake pytest.main writing one passed TestReport to the --report-log (KX1)."""

    def fake_main(args: list[str]) -> int:
        report_path = Path(args[args.index("--report-log") + 1])
        report_path.write_text(
            "\n".join(
                [
                    json.dumps({"$report_type": "SessionStart"}),
                    json.dumps(
                        {
                            "$report_type": "TestReport",
                            "nodeid": nodeid,
                            "when": "call",
                            "outcome": "passed",
                        }
                    ),
                    json.dumps({"$report_type": "SessionFinish", "exitstatus": 0}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return 0

    return fake_main


def test_cli_none_assembly_quality_error_still_drops_stale_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing quality.json after none assembly still drops the sidecar (KX1).

    The drop fires from the summary-saved hook (JX3 shape), not on
    writer return: the new selection-free summary lands first, so a
    PermissionError in the quality.json secondary must not leave it
    beside the stale manifest (the merge would abort the whole merge
    on the selection-free summary).
    """
    from pkcs11_check.core.merge import _load_shard_payload

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _denied_quality(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise PermissionError("denied")

    monkeypatch.setattr("pkcs11_check.cli.test_cmd.pytest.main", _passing_pytest_main())
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "write_quality_json_report", _denied_quality)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert "selection" not in payload
    assert not (shard / "selection.json").exists()
    warnings: list[str] = []
    assert _load_shard_payload(shard, warnings) is not None


def test_cli_none_assembly_junit_error_still_drops_stale_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing JUnit sidecar after none assembly still drops the sidecar (KX1).

    Same hook as the quality.json pin, one secondary later: the JUnit
    render is last, so its failure must not skip the drop either.
    """
    from pkcs11_check.core.merge import _load_shard_payload

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _denied_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise PermissionError("denied")

    monkeypatch.setattr("pkcs11_check.cli.test_cmd.pytest.main", _passing_pytest_main())
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "write_junit_from_results_payload", _denied_junit)
    result = runner.invoke(
        app, _fresh_none_shard_argv(module, shard, state_file, shard / "results.xml")
    )

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert "selection" not in payload
    assert not (shard / "selection.json").exists()
    warnings: list[str] = []
    assert _load_shard_payload(shard, warnings) is not None


def test_cli_none_early_failure_junit_error_still_drops_stale_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing JUnit sidecar after an early summary still drops it (KX1).

    Manifest-less crashed-preflight run: the early writer saves the
    selection-free results.json before rendering JUnit, so the drop
    rides the same summary-saved callback as the manifest commit --
    a denied JUnit write must not leave the stale sidecar behind.
    """
    from pkcs11_check.core.merge import _load_shard_payload

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _denied_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise PermissionError("denied")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _crashed_preflight)
    monkeypatch.setattr(test_cmd, "write_junit_from_results_payload", _denied_junit)
    result = runner.invoke(
        app, _fresh_none_shard_argv(module, shard, state_file, shard / "results.xml")
    )

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    payload = json.loads((shard / "results.json").read_text(encoding="utf-8"))
    assert "selection" not in payload
    assert not (shard / "selection.json").exists()
    warnings: list[str] = []
    assert _load_shard_payload(shard, warnings) is not None


def test_cli_none_run_keeps_own_summary_at_selection_sidecar_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A none+JSON summary requested AT selection.json survives the drop (KX2).

    With ``--output-file <dir>/selection.json`` the stale-sidecar path
    and the run's own summary are the same file: the drop must never
    unlink it. The run exits 0 and the requested file holds valid JSON.
    """
    from pkcs11_check.core.test_selection import get_testcases_root

    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    monkeypatch.setattr("pkcs11_check.cli.test_cmd.pytest.main", _passing_pytest_main())
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(shard / "selection.json"),
            "--state-file",
            str(state_file),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads((shard / "selection.json").read_text(encoding="utf-8"))
    assert payload["summary"]["passed"] == 1


def test_cli_none_denied_summary_write_keeps_prior_shard_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A denied none summary write leaves the prior shard byte-identical (KX3).

    The raw JSONL replaces report.jsonl only AFTER the replacement
    summary is durable: a PermissionError in the summary write keeps
    the prior truncated summary, its report stream, and its sidecar
    untouched, so the loader still salvages the PRIOR failure under
    the prior batch instead of stamping the new unit with the old one.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
        del args, kwargs
        raise PermissionError("denied")

    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["selection"]["batch_id"] == batch_a
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_cli_none_denied_summary_write_restores_sibling_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A denied none summary write rolls back the pre-summary siblings (MX3).

    Coverage and provisioning land BEFORE the summary, but the LX2
    rollback wrapped only the stream replace: a PermissionError in the
    summary write deleted the prior coverage.json with no restore
    (direct sibling readers would see the hole even though the merge
    recomputes coverage from the stream). The summary-write failure
    rolls back to the same snapshot with the same loud exit, so the
    whole prior shard -- summary, stream, sidecar, coverage,
    provisioning -- stays byte-identical.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_coverage = b'{"prior": "coverage"}\n'
    (shard / "coverage.json").write_bytes(prior_coverage)
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
        del args, kwargs
        raise PermissionError("denied")

    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "coverage.json").read_bytes() == prior_coverage
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["selection"]["batch_id"] == batch_a
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_cli_none_output_at_report_stream_path_keeps_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A none+JSON summary requested AT report.jsonl is not clobbered (LX1).

    With ``--output-file <dir>/report.jsonl`` the summary path and the
    raw-stream path are the same file: the KX3 reorder (stream replaces
    the prior report only after the summary lands) regressed this argv
    into exit 0 with the raw JSONL stream clobbering the requested
    summary. The replace must skip the same-file target so the
    requested file holds the valid summary (pre-reorder behavior).
    """
    from pkcs11_check.core.test_selection import get_testcases_root

    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    monkeypatch.setattr("pkcs11_check.cli.test_cmd.pytest.main", _passing_pytest_main())
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(shard / "report.jsonl"),
            "--state-file",
            str(state_file),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads((shard / "report.jsonl").read_text(encoding="utf-8"))
    assert payload["summary"]["passed"] == 1
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []


@pytest.mark.parametrize("sibling", ["coverage.json", "provisioning.json"])
def test_cli_none_output_at_presummary_sibling_path_keeps_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling: str
) -> None:
    """A none+JSON summary requested AT coverage/provisioning.json wins (MX2).

    Those siblings render BEFORE the summary (pre-batch order, kept),
    so the requested file holds the valid summary -- not a refusal:
    the MX2 sweep refuses only aliases the run would clobber AFTER
    the summary (quality.json) or outside the output dir (state and
    its journals).
    """
    from pkcs11_check.core.test_selection import get_testcases_root

    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    monkeypatch.setattr("pkcs11_check.cli.test_cmd.pytest.main", _passing_pytest_main())
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(shard / sibling),
            "--state-file",
            str(state_file),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads((shard / sibling).read_text(encoding="utf-8"))
    assert payload["summary"]["passed"] == 1


def test_cli_none_failed_stream_replace_restores_prior_shard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A denied none stream replace rolls back to the prior shard (LX2).

    The summary lands before the raw stream replaces the prior report
    (KX3), so a PermissionError in the replace would leave a mixed-run
    shard -- new summary + old stream + dropped sidecar -- that merges
    silent-complete (new counts over old coverage/records). The replace
    must roll the output-dir artifacts back to their exact pre-run
    bytes (the sidecar is never dropped: the hook fires only after
    the stream commits) and re-raise loudly.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_coverage = b'{"prior": "coverage"}\n'
    (shard / "coverage.json").write_bytes(prior_coverage)
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "coverage.json").read_bytes() == prior_coverage
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["selection"]["batch_id"] == batch_a
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_cli_none_failed_stream_replace_restores_symlinked_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback through a symlinked --output-file restores the target (MX1).

    The summary writer writes THROUGH links while rollback ``os.replace``s
    the directory entry: with ``--output-file`` a symlink to the shard's
    ``results.json``, a denied stream replace restored the link itself and
    left the target holding the new summary -- which merges
    silent-complete (new counts over the old stream). Rollback must
    write the prior bytes through to the named path so the link target
    holds them too.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import get_testcases_root, load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_coverage = b'{"prior": "coverage"}\n'
    (shard / "coverage.json").write_bytes(prior_coverage)
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    current = shard / "current.json"
    try:
        current.symlink_to("results.json")
    except OSError:
        pytest.skip("symlinks unavailable")

    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(current),
            "--state-file",
            str(state_file),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert current.read_bytes() == truncated
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "coverage.json").read_bytes() == prior_coverage
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["summary"].get("passed", 0) == 0
    assert payload["selection"]["batch_id"] == batch_a
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_cli_none_failed_stream_replace_restores_hardlinked_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback through a hardlinked --output-file restores the inode (MX1).

    Same class as the symlink pin: the writer shares the hardlinked
    inode while rollback ``os.replace`` swaps the named entry onto a
    fresh inode, leaving the shard's ``results.json`` holding the new
    summary beside the old stream (silent-complete on merge). Rollback
    must write the prior bytes through so every name on the inode
    holds them.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import get_testcases_root, load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_coverage = b'{"prior": "coverage"}\n'
    (shard / "coverage.json").write_bytes(prior_coverage)
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    current = shard / "current.json"
    try:
        os.link(shard / "results.json", current)
    except OSError:
        pytest.skip("hardlinks unavailable")

    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(current),
            "--state-file",
            str(state_file),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert current.read_bytes() == truncated
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "coverage.json").read_bytes() == prior_coverage
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["summary"].get("passed", 0) == 0
    assert payload["selection"]["batch_id"] == batch_a
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_cli_none_failed_stream_replace_restores_dangling_symlinked_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback through a DANGLING symlinked --output-file recreates it (NX1).

    A dangling link reads as FileNotFoundError but is NOT plain
    "absent": the summary write through it CREATES the target, so the
    absent-arm ``unlink`` removed only the link and left the created
    target holding the new summary beside the old stream (which
    merges silent-complete). Rollback must remove the created target
    AND recreate the link, so post-rollback state equals pre-run
    exactly (dangling link, no target file) and the merge salvages
    the prior failure with a warning instead.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import get_testcases_root, load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    # The link target is absent pre-run: that absence is what makes
    # the requested output path a DANGLING symlink, not a plain one.
    (shard / "results.json").unlink()
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_coverage = b'{"prior": "coverage"}\n'
    (shard / "coverage.json").write_bytes(prior_coverage)
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    current = shard / "current.json"
    try:
        current.symlink_to("results.json")
    except OSError:
        pytest.skip("symlinks unavailable")

    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(current),
            "--state-file",
            str(state_file),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    # Post-rollback state equals pre-run exactly: the dangling link is
    # back and the target the run's write created is gone.
    assert current.is_symlink()
    assert os.readlink(current) == "results.json"
    assert not os.path.lexists(shard / "results.json")
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "coverage.json").read_bytes() == prior_coverage
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["summary"].get("passed", 0) == 0
    assert payload["summary"]["incomplete"] is True
    assert payload["selection"]["batch_id"] == batch_a
    assert any("results.json missing" in warning for warning in warnings)
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_cli_none_failed_stream_replace_restores_symlink_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback through a symlink CHAIN restores exact pre-run state (OX1).

    NX1 records only the first hop, so with current.json -> active.json
    -> results.json (results.json absent pre-run) the rollback unlinked
    the operator's middle link and left the created target holding the
    new summary beside the old stream (silent-complete again). Rollback
    must remove the fully-resolved created target, recreate the
    recorded link exactly, and leave the middle link untouched -- then
    the merge salvages the prior failure with a warning instead.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import get_testcases_root, load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    # The final target is absent pre-run: that absence is what makes
    # the requested output path a DANGLING chain, not a plain one.
    (shard / "results.json").unlink()
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_coverage = b'{"prior": "coverage"}\n'
    (shard / "coverage.json").write_bytes(prior_coverage)
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    current = shard / "current.json"
    middle = shard / "active.json"
    try:
        middle.symlink_to("results.json")
        current.symlink_to("active.json")
    except OSError:
        pytest.skip("symlinks unavailable")

    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(current),
            "--state-file",
            str(state_file),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    # Post-rollback state equals pre-run exactly: the first hop is
    # back, the middle link is untouched, and the target the run's
    # write created is gone.
    assert current.is_symlink()
    assert os.readlink(current) == "active.json"
    assert middle.is_symlink()
    assert os.readlink(middle) == "results.json"
    assert not os.path.lexists(shard / "results.json")
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "coverage.json").read_bytes() == prior_coverage
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["summary"].get("passed", 0) == 0
    assert payload["summary"]["incomplete"] is True
    assert payload["selection"]["batch_id"] == batch_a
    assert any("results.json missing" in warning for warning in warnings)
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_cli_none_failed_stream_replace_restores_link_in_symlinked_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback restores a dangling link inside a symlinked dir (OX1).

    The chain fix resolves the created target fully: that must keep
    working when the output directory itself is reached through a
    symlink (the unlink removes the created file under the real dir,
    never follows the last component, and the recreated link keeps
    its raw relative target). Green before and after -- a
    characterization pin for the OX1 snapshot change.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import get_testcases_root, load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    real = shard / "real"
    _plant_prior_batch_shard(real, manifest_a)
    (real / "results.json").unlink()
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (real / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (real / "selection.json").read_bytes()
    prior_coverage = b'{"prior": "coverage"}\n'
    (real / "coverage.json").write_bytes(prior_coverage)
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (real / "provisioning.json").write_bytes(prior_provisioning)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    linkdir = shard / "linkdir"
    try:
        linkdir.symlink_to("real", target_is_directory=True)
        current = linkdir / "current.json"
        current.symlink_to("results.json")
    except OSError:
        pytest.skip("symlinks unavailable")

    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(current),
            "--state-file",
            str(state_file),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert current.is_symlink()
    assert os.readlink(current) == "results.json"
    assert not os.path.lexists(real / "results.json")
    assert (real / "report.jsonl").read_bytes() == prior_jsonl
    assert (real / "selection.json").read_bytes() == prior_selection
    assert (real / "coverage.json").read_bytes() == prior_coverage
    assert (real / "provisioning.json").read_bytes() == prior_provisioning
    assert list(real.glob("pkcs11-check-jsonl-*")) == []
    warnings: list[str] = []
    payload = _load_shard_payload(real, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["summary"].get("passed", 0) == 0
    assert payload["summary"]["incomplete"] is True
    assert payload["selection"]["batch_id"] == batch_a
    assert any("results.json missing" in warning for warning in warnings)
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_strict_created_target_missing_parent_is_unreachable(tmp_path: Path) -> None:
    """A missing-parent ".." link records no created target (W2 pin).

    Pins the PX1 product path the unreachable-link rollback tests rely
    on, using the same platform-separator planting: with the parent
    absent the writer's open faults, so strict resolution returns None
    (rollback unlinks nothing); with the parents present but the final
    missing, it returns the exact path the write would create.
    """
    link = tmp_path / "current.json"
    target = os.path.join("missing", "..", "notes.json")
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable")
    assert os.readlink(link) == target
    assert test_cmd._strict_created_target(link) is None
    (tmp_path / "missing").mkdir()
    assert test_cmd._strict_created_target(link) == tmp_path / "notes.json"


def test_strict_created_target_file_ancestor_is_unreachable(tmp_path: Path) -> None:
    """A regular-file ancestor with ".." after it resolves to None (039 S1 pin).

    ``results.json -> sub/../notes.json`` with ``sub`` a regular file:
    the kernel faults ENOTDIR on any traversal through it, but the
    strict resolver appended the non-directory component and let the
    ``..`` pop it, resolving to the live ``notes.json`` -- authorizing
    an atomic-create fallback the write could never reach. The S1
    fallback resolves strictly first and refuses on None, so every
    traversed non-final component must be a directory after symlink
    expansion. The symlink-to-file variant pins the check's
    post-expansion placement; the absent/dir/single-hop cells pin the
    unchanged arms.
    """
    link = tmp_path / "results.json"
    target = os.path.join("sub", "..", "notes.json")
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable")
    assert os.readlink(link) == target
    notes = tmp_path / "notes.json"
    notes.write_bytes(b'{"operator": "new"}\n')
    (tmp_path / "blocker").write_bytes(b"BLOCKER")
    (tmp_path / "flink").symlink_to("blocker")
    (tmp_path / "sub").write_bytes(b"RACE-WINNER")
    # THE RED: the file-ancestor spelling must refuse (None); pre-fix
    # it resolves to the live notes.json.
    assert report_rollback_mod._strict_created_target(link) is None
    link2 = tmp_path / "results2.json"
    link2.symlink_to(os.path.join("flink", "..", "notes.json"))
    assert report_rollback_mod._strict_created_target(link2) is None
    # No-change controls: an absent parent still refuses, a directory
    # parent still resolves, a single-hop dangling link still names
    # the creatable final path.
    (tmp_path / "sub").unlink()
    assert report_rollback_mod._strict_created_target(link) is None
    (tmp_path / "sub").mkdir()
    assert report_rollback_mod._strict_created_target(link) == notes
    (tmp_path / "ok.json").symlink_to("real.json")
    assert report_rollback_mod._strict_created_target(tmp_path / "ok.json") == (
        tmp_path / "real.json"
    )
    assert notes.read_bytes() == b'{"operator": "new"}\n'


def test_relink_absence_assert_survives_rich_wrapping() -> None:
    """The relink warning wraps mid-phrase on narrow terminals (W2 pin).

    Windows CI wrapped "may be absent" across lines ("may \\nbe
    absent"); the relink test asserts against whitespace-normalized
    output (M1 idiom). Pinned against the observed wrapped bytes.
    """
    wrapped = (
        "Warning: prior coverage entry could not be restored "
        "(C:\\shard\\coverage.json: denied-symlink); the entry may \n"
        "be absent beside the prior stream\n"
    )
    assert "may be absent" not in wrapped
    assert "may be absent" in " ".join(wrapped.split())


def _missing_parent_write_faults(tmp_path: Path) -> bool:
    """Whether opening through a missing-parent ``..`` link faults here (R1 probe).

    POSIX resolves component-wise, so ``open()`` through
    ``missing/../notes.json`` with ``missing`` absent faults ENOENT --
    the premise the unreachable-link rollback test needs. Windows
    collapses ``..`` lexically, so the same open lands on the collapsed
    target instead of faulting and the premise does not hold there.
    Probes the real platform with the test's exact spelling shape
    instead of branching on ``os.name``; leaves no residue either way.
    """
    probe = tmp_path / "r1-probe-link.json"
    try:
        probe.symlink_to(os.path.join("r1-missing", "..", "r1-notes.json"))
    except OSError:
        # Link creation itself unavailable: proceed so the test's own
        # symlink arm reports the skip for its own paths.
        return True
    try:
        with open(probe, "wb"):
            pass
    except OSError:
        return True
    finally:
        probe.unlink(missing_ok=True)
    # The platform resolved through the missing parent, and the probe
    # open created the collapsed file: remove it before reporting.
    (tmp_path / "r1-notes.json").unlink(missing_ok=True)
    return False


def test_missing_parent_probe_simulated_fault_reports_true(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A faulting open (the POSIX shape) keeps the rollback test live (R1 pin)."""
    import builtins

    real_open = builtins.open

    def _faulting_open(file, mode="r", *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        if str(file).endswith("r1-probe-link.json"):
            raise FileNotFoundError(2, "simulated missing parent", str(file))
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _faulting_open)

    assert _missing_parent_write_faults(tmp_path) is True
    assert not os.path.lexists(tmp_path / "r1-probe-link.json")
    assert not os.path.lexists(tmp_path / "r1-notes.json")
    assert not os.path.lexists(tmp_path / "r1-missing")


def test_missing_parent_probe_simulated_resolve_reports_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A succeeding open (the Windows lexical-collapse shape) skips it (R1 pin).

    The sentinel stands in for the collapsed file the probe open
    creates on such a platform: the probe must remove it.
    """
    import builtins

    (tmp_path / "r1-notes.json").write_bytes(b"sentinel")
    real_open = builtins.open

    class _Dummy:
        def __enter__(self) -> _Dummy:
            return self

        def __exit__(self, *exc: object) -> bool:
            return False

    def _resolving_open(file, mode="r", *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        if str(file).endswith("r1-probe-link.json"):
            return _Dummy()
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _resolving_open)

    assert _missing_parent_write_faults(tmp_path) is False
    assert not os.path.lexists(tmp_path / "r1-probe-link.json")
    assert not os.path.lexists(tmp_path / "r1-notes.json")
    assert not os.path.lexists(tmp_path / "r1-missing")


def test_missing_parent_probe_leaves_no_residue(tmp_path: Path) -> None:
    """The real-platform probe answers either way but litters nothing (R1 pin)."""
    _missing_parent_write_faults(tmp_path)

    assert not os.path.lexists(tmp_path / "r1-probe-link.json")
    assert not os.path.lexists(tmp_path / "r1-notes.json")
    assert not os.path.lexists(tmp_path / "r1-missing")


def _missing_parent_rb_open_faults(tmp_path: Path) -> bool:
    """Whether an r+b open through a missing-parent ``..`` link faults here (R2 probe).

    PX1-sibling probe for the file-ancestor refusal control: POSIX
    resolves component-wise, so ``Path.open("r+b")`` through
    ``r2-missing/../r2-notes.json`` with ``r2-missing`` absent faults
    ENOENT -- the premise the control needs (the restore open must
    raise FileNotFoundError for the fallback to engage). Where the
    platform collapses ``..`` lexically instead, the same open lands
    on the planted notes file and succeeds, so the premise does not
    hold there. Skips ONLY on that observed collapse-and-success,
    never on ``os.name``; leaves no residue either way (r+b never
    creates, and the probe unlinks its own entries).
    """
    probe = tmp_path / "r2-probe-link.json"
    notes = tmp_path / "r2-notes.json"
    notes.write_bytes(b"probe")
    try:
        probe.symlink_to(os.path.join("r2-missing", "..", "r2-notes.json"))
    except OSError:
        # Link creation itself unavailable: proceed so the test's own
        # symlink arm reports the skip for its own paths.
        notes.unlink(missing_ok=True)
        return True
    try:
        probe.open("r+b").close()
    except OSError:
        return True
    finally:
        probe.unlink(missing_ok=True)
        notes.unlink(missing_ok=True)
    # The platform collapsed onto the planted notes file and opened
    # it: the FileNotFoundError premise does not hold here.
    return False


def test_missing_parent_rb_probe_simulated_fault_reports_true(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An FNF r+b open (the POSIX shape) keeps the refusal test live (R2 pin)."""
    real_open = Path.open

    def _faulting_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == "r2-probe-link.json":
            raise FileNotFoundError(2, "simulated missing parent", str(self))
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _faulting_open)

    assert _missing_parent_rb_open_faults(tmp_path) is True
    assert not os.path.lexists(tmp_path / "r2-probe-link.json")
    assert not os.path.lexists(tmp_path / "r2-notes.json")
    assert not os.path.lexists(tmp_path / "r2-missing")


def test_missing_parent_rb_probe_simulated_resolve_reports_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A succeeding r+b open (lexical collapse) skips the test (R2 pin)."""
    real_open = Path.open

    class _Dummy:
        def close(self) -> None:
            return None

    def _resolving_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == "r2-probe-link.json":
            return _Dummy()
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _resolving_open)

    assert _missing_parent_rb_open_faults(tmp_path) is False
    assert not os.path.lexists(tmp_path / "r2-probe-link.json")
    assert not os.path.lexists(tmp_path / "r2-notes.json")
    assert not os.path.lexists(tmp_path / "r2-missing")


def test_missing_parent_rb_probe_leaves_no_residue(tmp_path: Path) -> None:
    """The real-platform probe answers either way but litters nothing (R2 pin)."""
    _missing_parent_rb_open_faults(tmp_path)

    assert not os.path.lexists(tmp_path / "r2-probe-link.json")
    assert not os.path.lexists(tmp_path / "r2-notes.json")
    assert not os.path.lexists(tmp_path / "r2-missing")


def test_cli_none_failed_summary_write_keeps_unreachable_link_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An MX3 rollback never unlinks past a missing parent dir (PX1).

    current.json -> missing/../notes.json with missing absent: POSIX
    open fails ENOENT, so the summary write faults without creating
    anything -- but the non-strict realpath snapshot collapsed the
    link to the live notes.json and rollback then DELETED it
    (unrelated operator data lost by an unsuccessful report write).
    Strict hop-by-hop resolution records no created target when any
    parent is missing, so rollback unlinks nothing: notes.json stays
    byte-identical and the link comes back exactly. The coverage leg
    pins the unlink arm too: coverage.json is the same unreachable
    shape, the absent-data unlink drops the entry, and rollback
    recreates the link without touching shade.json either.

    Skipped where the platform resolves missing-parent ``..`` links
    instead of faulting the open (Windows collapses ``..`` lexically,
    so the summary write succeeds and the premise does not hold): the
    probe above detects that from real behavior, not ``os.name``.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import get_testcases_root, load_case_selection

    if not _missing_parent_write_faults(tmp_path):
        pytest.skip(
            "platform resolves missing-parent '..' links instead of faulting "
            "(Windows collapses '..' lexically, so the summary write succeeds)"
        )
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    # The final target is absent pre-run: that absence is what makes
    # the requested output path a DANGLING chain, not a plain one.
    (shard / "results.json").unlink()
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    notes = shard / "notes.json"
    notes.write_bytes(b'{"operator": "notes"}\n')
    shade = shard / "shade.json"
    shade.write_bytes(b'{"operator": "shade"}\n')
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    current = shard / "current.json"
    coverage = shard / "coverage.json"
    # W2: targets use the platform separator -- Windows cannot resolve
    # a symlink target containing "/" (the open faults EINVAL, not
    # ENOENT), so a POSIX-spelled target would test nothing there.
    current_target = os.path.join("missing", "..", "notes.json")
    coverage_target = os.path.join("gone", "..", "shade.json")
    try:
        current.symlink_to(current_target)
        coverage.symlink_to(coverage_target)
    except OSError:
        pytest.skip("symlinks unavailable")

    # No failure injection: the summary write through the
    # missing-parent link faults on its own (ENOENT), which is the
    # whole point -- the writer can never create anything there.
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(current),
            "--state-file",
            str(state_file),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, FileNotFoundError)
    # Post-rollback state equals pre-run exactly: both links are back
    # with their raw targets, both collapse victims are byte-identical,
    # and the missing parents were never created.
    assert current.is_symlink()
    assert os.readlink(current) == current_target
    assert notes.read_bytes() == b'{"operator": "notes"}\n'
    assert coverage.is_symlink()
    assert os.readlink(coverage) == coverage_target
    assert shade.read_bytes() == b'{"operator": "shade"}\n'
    assert not os.path.lexists(shard / "missing")
    assert not os.path.lexists(shard / "gone")
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["summary"].get("passed", 0) == 0
    assert payload["summary"]["incomplete"] is True
    assert payload["selection"]["batch_id"] == batch_a
    assert any("results.json missing" in warning for warning in warnings)
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_cli_none_denied_summary_write_restores_symlinked_summary_after_torn_write_through(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A torn write-through rollback keeps the linked summary byte-identical (039 S1).

    The phase-2b restore wrote through live links with truncating
    ``write_bytes``: a fault between the open and the completed write
    left a torn target (a 5-byte prefix here). The repair is a
    size-preserving write-back (``r+b`` write + truncate + fsync):
    nothing is truncated, so a before-first-byte fault leaves the
    on-disk bytes intact and a partial fault preserves the size, with
    the warning + loud exit in all cases. The guarantee is
    intact-before-first-byte + preserved size + link survival -- not
    torn-free restoration in general (a partial fault over bytes that
    differ from the prior still mixes).

    Fixture-bound oracle: the denied-publication stub raises before
    ANY summary write, so the restore observes the prior bytes and
    the outcome is byte-identical prior. Two sub-runs on fresh
    fixtures: a one-shot fault (the mechanism pin -- the truncating
    path yields the 5-byte prefix and FAILS it) and a persistent
    fault on every restore open (the load-bearing anti-green arm: a
    retry-same-truncating-write repair would still yield prefix-only
    under it).
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    real_open = Path.open

    def _subrun(shard_name: str, *, persistent: bool) -> None:
        shard = tmp_path / shard_name
        _plant_prior_batch_shard(shard, manifest_a)
        prior_doc = {"summary": {"total": 1, "passed": 1, "old_tag": True}, "units": []}
        (shard / "results.json").write_text(json.dumps(prior_doc) + "\n", encoding="utf-8")
        summary = shard / "results.json"
        prior = summary.read_bytes()
        assert len(prior) > 5
        real_target = shard / "real-results.json"
        summary.rename(real_target)
        try:
            summary.symlink_to("real-results.json")
        except OSError:
            pytest.skip("symlinks unavailable")
        (shard / "report.jsonl").write_bytes(b'{"$report_type": "SessionStart"}\n')
        module = tmp_path / "dummy.so"
        module.write_bytes(b"provider-bytes")
        state_file = shard / "state.json"

        armed = {"on": False}
        fired = {"open": 0}

        def scoped_open(self: Path, *args: Any, **kwargs: Any) -> Any:
            mode = args[0] if args else kwargs.get("mode", "")
            if (
                armed["on"]
                and self == summary
                and ("w" in str(mode) or "+" in str(mode))
                and (persistent or fired["open"] == 0)
            ):
                fired["open"] += 1
                handle = real_open(self, *args, **kwargs)
                try:
                    handle.write(prior[:5])
                    handle.flush()
                finally:
                    handle.close()  # Windows handle rule: close before raising
                raise OSError("injected torn write-through")
            return real_open(self, *args, **kwargs)

        def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
            del args, kwargs
            armed["on"] = True
            raise PermissionError("denied")

        monkeypatch.setattr(Path, "open", scoped_open)
        monkeypatch.setattr(
            "pkcs11_check.cli.test_cmd.pytest.main",
            _passing_pytest_main("test_demo.py::test_beta"),
        )
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
        result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

        assert result.exit_code == 1, result.output
        assert isinstance(result.exception, PermissionError)
        assert fired["open"] >= 1
        assert real_target.read_bytes() == prior
        assert len(real_target.read_bytes()) == len(prior)
        assert summary.is_symlink()
        assert "could not be restored" in result.output

    _subrun("shard-one-shot", persistent=False)
    _subrun("shard-persistent", persistent=True)


def test_cli_none_denied_summary_write_restores_hardlinked_summary_after_torn_write_through(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A torn write-through rollback keeps the hardlinked summary byte-identical (039 S2).

    Same defect and repair as the symlink arm: the truncating
    write-through tore the shared inode (both names read the prefix),
    while the size-preserving write-back leaves the prior bytes on
    every name of the inode. Same fixture-bound oracle (byte-identical
    prior on both names, preserved size), same one-shot + persistent
    sub-runs, same warning + loud exit.
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    real_open = Path.open

    def _subrun(shard_name: str, *, persistent: bool) -> None:
        shard = tmp_path / shard_name
        _plant_prior_batch_shard(shard, manifest_a)
        prior_doc = {"summary": {"total": 1, "passed": 1, "old_tag": True}, "units": []}
        (shard / "results.json").write_text(json.dumps(prior_doc) + "\n", encoding="utf-8")
        summary = shard / "results.json"
        prior = summary.read_bytes()
        assert len(prior) > 5
        alias = shard / "alias-results.json"
        try:
            os.link(summary, alias)
        except OSError:
            pytest.skip("hardlinks unavailable")
        (shard / "report.jsonl").write_bytes(b'{"$report_type": "SessionStart"}\n')
        module = tmp_path / "dummy.so"
        module.write_bytes(b"provider-bytes")
        state_file = shard / "state.json"

        armed = {"on": False}
        fired = {"open": 0}

        def scoped_open(self: Path, *args: Any, **kwargs: Any) -> Any:
            mode = args[0] if args else kwargs.get("mode", "")
            if (
                armed["on"]
                and self == summary
                and ("w" in str(mode) or "+" in str(mode))
                and (persistent or fired["open"] == 0)
            ):
                fired["open"] += 1
                handle = real_open(self, *args, **kwargs)
                try:
                    handle.write(prior[:5])
                    handle.flush()
                finally:
                    handle.close()  # Windows handle rule: close before raising
                raise OSError("injected torn write-through")
            return real_open(self, *args, **kwargs)

        def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
            del args, kwargs
            armed["on"] = True
            raise PermissionError("denied")

        monkeypatch.setattr(Path, "open", scoped_open)
        monkeypatch.setattr(
            "pkcs11_check.cli.test_cmd.pytest.main",
            _passing_pytest_main("test_demo.py::test_beta"),
        )
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
        result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

        assert result.exit_code == 1, result.output
        assert isinstance(result.exception, PermissionError)
        assert fired["open"] >= 1
        assert summary.read_bytes() == prior
        assert alias.read_bytes() == prior
        assert len(summary.read_bytes()) == len(prior)
        assert "could not be restored" in result.output

    _subrun("shard-one-shot", persistent=False)
    _subrun("shard-persistent", persistent=True)


def test_cli_none_denied_summary_write_restores_symlinked_summary_after_stat_fault_torn_write_through(  # noqa: E501
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A torn TX2 write-through rollback keeps the linked summary byte-identical (039 S3).

    The stat-fault fallback arm (the ``os.stat`` fault branch beside
    the skip-checked write-through): the same truncating defect tore
    the target there, and the same size-preserving write-back repairs
    it. The TOCTOU window is driven deterministically -- an armed
    ``Path.exists`` fake (the pre-check half) plus a follow-mode
    ``os.stat`` fault (the stat half) -- so the stat fault firing
    exactly once proves the restore wrote through this site. The
    ``follow_symlinks`` discriminator is load-bearing on 3.12/3.13
    (an unfiltered patch makes ``is_symlink`` raise the injected
    fault there) and harmless on 3.14. Same fixture-bound oracle as
    S1 (byte-identical prior, preserved size, link intact) with the
    warning + loud exit.
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    prior_doc = {"summary": {"total": 1, "passed": 1, "old_tag": True}, "units": []}
    (shard / "results.json").write_text(json.dumps(prior_doc) + "\n", encoding="utf-8")
    summary = shard / "results.json"
    prior = summary.read_bytes()
    assert len(prior) > 5
    real_target = shard / "real-results.json"
    summary.rename(real_target)
    try:
        summary.symlink_to("real-results.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    (shard / "report.jsonl").write_bytes(b'{"$report_type": "SessionStart"}\n')
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    real_open = Path.open
    real_stat = os.stat
    real_exists = Path.exists
    armed = {"on": False}
    fired = {"open": 0, "stat": 0}

    def scoped_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        mode = args[0] if args else kwargs.get("mode", "")
        if (
            armed["on"]
            and self == summary
            and ("w" in str(mode) or "+" in str(mode))
            and fired["open"] == 0
        ):
            fired["open"] += 1
            handle = real_open(self, *args, **kwargs)
            try:
                handle.write(prior[:5])
                handle.flush()
            finally:
                handle.close()  # Windows handle rule: close before raising
            raise OSError("injected TX2 torn write-through")
        return real_open(self, *args, **kwargs)

    def scoped_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
        # Fault ONLY the follow-mode os.stat at the through-stat site:
        # the follow_symlinks discriminator keeps is_symlink working
        # on 3.12/3.13 (load-bearing there, harmless on 3.14).
        if (
            armed["on"]
            and os.fspath(path) == os.fspath(summary)
            and kwargs.get("follow_symlinks", True) is not False
        ):
            fired["stat"] += 1
            raise OSError("injected TX2 stat fault")
        return real_stat(path, *args, **kwargs)

    def scoped_exists(self: Path) -> bool:
        if armed["on"] and self == summary:
            return True
        return real_exists(self)

    def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
        del args, kwargs
        armed["on"] = True
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "open", scoped_open)
    monkeypatch.setattr(os, "stat", scoped_stat)
    monkeypatch.setattr(Path, "exists", scoped_exists)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert fired["stat"] == 1
    assert fired["open"] == 1
    assert real_target.read_bytes() == prior
    assert len(real_target.read_bytes()) == len(prior)
    assert summary.is_symlink()
    assert "could not be restored" in result.output


def test_cli_none_denied_summary_write_recreates_missing_symlink_target_after_stat_fault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A denied summary write recreates a missing link target in place (039 create pin).

    Missing-target create-semantics CONTROL on both revisions: the
    link is live at snapshot (prior bytes read through it), the
    target vanishes while armed, and the stat-fault arm reaches the
    restore write -- which creates the full prior at the
    strict-resolved target with NO restore warning (the old arm
    creates it through the dangling link; the repaired arm takes the
    strict-resolved-target atomic-create fallback). Portable: no mode
    assertions (morally the create half of the mode tests below).
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    prior_doc = {"summary": {"total": 1, "passed": 1, "old_tag": True}, "units": []}
    (shard / "results.json").write_text(json.dumps(prior_doc) + "\n", encoding="utf-8")
    summary = shard / "results.json"
    prior = summary.read_bytes()
    assert len(prior) > 5
    real_target = shard / "real-results.json"
    summary.rename(real_target)
    try:
        summary.symlink_to("real-results.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    (shard / "report.jsonl").write_bytes(b'{"$report_type": "SessionStart"}\n')
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    real_stat = os.stat
    real_exists = Path.exists
    armed = {"on": False}
    fired = {"stat": 0}

    def scoped_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if (
            armed["on"]
            and os.fspath(path) == os.fspath(summary)
            and kwargs.get("follow_symlinks", True) is not False
        ):
            fired["stat"] += 1
            raise OSError("injected TX2 stat fault")
        return real_stat(path, *args, **kwargs)

    def scoped_exists(self: Path) -> bool:
        if armed["on"] and self == summary:
            return True
        return real_exists(self)

    def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
        del args, kwargs
        armed["on"] = True
        real_target.unlink()
        raise PermissionError("denied")

    monkeypatch.setattr(os, "stat", scoped_stat)
    monkeypatch.setattr(Path, "exists", scoped_exists)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert fired["stat"] == 1
    assert summary.is_symlink()
    assert report_rollback_mod._strict_created_target(summary) == real_target
    assert real_target.read_bytes() == prior
    assert summary.read_bytes() == prior
    assert "could not be restored" not in result.output


def test_cli_none_denied_summary_write_refuses_missing_parent_target_after_stat_fault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A denied summary write refuses an unresolvable link target (039 refusal pin).

    Strict-refusal CONTROL (missing-parent arm) on both revisions:
    the link is live at snapshot, its parent vanishes while armed
    and the collapse victim holds distinct operator-new bytes -- the
    restore open faults, the fallback strictly resolves None (a
    non-strict realpath fallback would collapse onto the live
    notes.json and clobber operator-new with stale prior), so the
    restore warns + refuses: operator bytes intact, nothing created
    anywhere, loud exit. The old arm faults ENOENT through the
    dangling link into the same warning. Skipped where the platform
    resolves missing-parent ".." links instead of faulting (same
    signed cause as PX1).
    """
    if not _missing_parent_write_faults(tmp_path):
        pytest.skip(
            "platform resolves missing-parent '..' links instead of faulting "
            "(the restore open succeeds, so the refusal premise does not hold)"
        )
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    summary = shard / "results.json"
    link_target = os.path.join("missing", "..", "notes.json")
    (shard / "missing").mkdir()
    notes = shard / "notes.json"
    notes.write_bytes(b'{"operator": "notes-at-snapshot"}\n')
    summary.unlink()
    try:
        summary.symlink_to(link_target)
    except OSError:
        pytest.skip("symlinks unavailable")
    assert os.readlink(summary) == link_target
    prior = summary.read_bytes()
    assert len(prior) > 0
    (shard / "report.jsonl").write_bytes(b'{"$report_type": "SessionStart"}\n')
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    operator_new = b'{"operator": "notes-new"}\n'
    assert operator_new != prior
    real_open = Path.open
    real_exists = Path.exists
    armed = {"on": False}
    fired = {"open": 0}

    def recording_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        mode = args[0] if args else kwargs.get("mode", "")
        if armed["on"] and self == summary and ("w" in str(mode) or "+" in str(mode)):
            fired["open"] += 1
        return real_open(self, *args, **kwargs)

    def scoped_exists(self: Path) -> bool:
        if armed["on"] and self == summary:
            return True
        return real_exists(self)

    def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
        del args, kwargs
        armed["on"] = True
        (shard / "missing").rmdir()
        notes.write_bytes(operator_new)
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "open", recording_open)
    monkeypatch.setattr(Path, "exists", scoped_exists)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
    before_names = {p.name for p in shard.iterdir()}
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert fired["open"] >= 1
    assert "could not be restored" in result.output
    assert notes.read_bytes() == operator_new
    assert not os.path.lexists(shard / "missing")
    assert summary.is_symlink()
    assert os.readlink(summary) == link_target
    added = {p.name for p in shard.iterdir()} - before_names
    assert all(name.endswith(".lock") for name in added)
    assert list(shard.glob("*.tmp-*")) == []


def test_cli_none_denied_summary_write_refuses_file_ancestor_target_after_stat_fault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A denied summary write refuses a file-ancestor link target (039 refusal pin).

    Strict-refusal CONTROL (file-ancestor arm): the link is live at
    snapshot, its parent dir vanishes while armed (so the restore
    open raises the real FileNotFoundError) and the collapse victim
    holds distinct operator-new bytes -- then the race-timed wrapper
    plants a regular-file ancestor before re-raising the ORIGINAL
    error, producing the bound race state (missing at open, a file
    before fallback resolution). The repaired fallback strictly
    resolves None via the directory check and refuses; a
    directory-check-less strict repair would resolve the live
    notes.json and replace it with stale prior (and this FAILS it),
    as would a non-strict realpath repair. The old arm faults ENOENT
    into the same warning. Skipped ONLY where the platform collapses
    the ".." spelling and the r+b open succeeds (narrow R2 probe).
    """
    if not _missing_parent_rb_open_faults(tmp_path):
        pytest.skip(
            "platform collapses missing-parent '..' links instead of faulting "
            "the r+b open (the FileNotFoundError premise does not hold)"
        )
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    summary = shard / "results.json"
    link_target = os.path.join("sub", "..", "notes.json")
    (shard / "sub").mkdir()
    notes = shard / "notes.json"
    notes.write_bytes(b'{"operator": "notes-at-snapshot"}\n')
    summary.unlink()
    try:
        summary.symlink_to(link_target)
    except OSError:
        pytest.skip("symlinks unavailable")
    assert os.readlink(summary) == link_target
    prior = summary.read_bytes()
    assert len(prior) > 0
    (shard / "report.jsonl").write_bytes(b'{"$report_type": "SessionStart"}\n')
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    operator_new = b'{"operator": "notes-new"}\n'
    assert operator_new != prior
    real_open = Path.open
    real_exists = Path.exists
    armed = {"on": False}
    events: list[str] = []

    def race_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        mode = args[0] if args else kwargs.get("mode", "")
        if (
            armed["on"]
            and self == summary
            and ("w" in str(mode) or "+" in str(mode))
            and not events
        ):
            try:
                handle = real_open(self, *args, **kwargs)
            except FileNotFoundError:
                events.append("saw-FNF")
                (shard / "sub").write_bytes(b"RACE-WINNER")
                events.append("planted-file")
                raise
            events.append("real-open-succeeded")
            return handle
        return real_open(self, *args, **kwargs)

    def scoped_exists(self: Path) -> bool:
        if armed["on"] and self == summary:
            return True
        return real_exists(self)

    def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
        del args, kwargs
        armed["on"] = True
        (shard / "sub").rmdir()
        notes.write_bytes(operator_new)
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "open", race_open)
    monkeypatch.setattr(Path, "exists", scoped_exists)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
    before_names = {p.name for p in shard.iterdir()}
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert events == ["saw-FNF", "planted-file"]
    assert "could not be restored" in result.output
    assert notes.read_bytes() == operator_new
    planted = shard / "sub"
    assert planted.is_file() and not planted.is_symlink()
    assert planted.read_bytes() == b"RACE-WINNER"
    assert summary.is_symlink()
    assert os.readlink(summary) == link_target
    added = {p.name for p in shard.iterdir()} - before_names
    assert all(name.endswith(".lock") for name in added)
    assert list(shard.glob("*.tmp-*")) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_cli_none_denied_summary_write_recreated_target_keeps_umask_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recreated link target at 0644 stays 0644 (039 no-widening pin).

    CONTROL on both revisions: the prior target file is 0644 at
    umask 022, the target vanishes while armed, and the restore
    recreates it -- the old arm at the process umask, the repaired
    arm by carrying the snapshot-recorded mode over the 0600
    staging. Both land 0644: the repair neither widens nor narrows
    the default.
    """
    import stat

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    prior_doc = {"summary": {"total": 1, "passed": 1, "old_tag": True}, "units": []}
    (shard / "results.json").write_text(json.dumps(prior_doc) + "\n", encoding="utf-8")
    summary = shard / "results.json"
    prior = summary.read_bytes()
    assert len(prior) > 5
    real_target = shard / "real-results.json"
    summary.rename(real_target)
    try:
        summary.symlink_to("real-results.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    os.chmod(real_target, 0o644)
    (shard / "report.jsonl").write_bytes(b'{"$report_type": "SessionStart"}\n')
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    real_stat = os.stat
    real_exists = Path.exists
    armed = {"on": False}
    fired = {"stat": 0}

    def scoped_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if (
            armed["on"]
            and os.fspath(path) == os.fspath(summary)
            and kwargs.get("follow_symlinks", True) is not False
        ):
            fired["stat"] += 1
            raise OSError("injected TX2 stat fault")
        return real_stat(path, *args, **kwargs)

    def scoped_exists(self: Path) -> bool:
        if armed["on"] and self == summary:
            return True
        return real_exists(self)

    def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
        del args, kwargs
        armed["on"] = True
        real_target.unlink()
        raise PermissionError("denied")

    monkeypatch.setattr(os, "stat", scoped_stat)
    monkeypatch.setattr(Path, "exists", scoped_exists)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
    old_umask = os.umask(0o022)
    try:
        result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))
    finally:
        os.umask(old_umask)

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert fired["stat"] == 1
    assert summary.is_symlink()
    assert report_rollback_mod._strict_created_target(summary) == real_target
    assert real_target.read_bytes() == prior
    assert summary.read_bytes() == prior
    assert stat.S_IMODE(os.stat(real_target).st_mode) == 0o644
    assert "could not be restored" not in result.output


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_cli_none_denied_summary_write_recreated_target_carries_recorded_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recreated link target keeps its recorded 0600 mode (039 mode-carry RED).

    The old create arm publishes the prior bytes at the process
    umask (0644 here); the repaired fallback stages restrictive and
    carries the snapshot-recorded mode over before the replace, so
    a 0600 target comes back 0600. Pre-fix this creates 0644 and
    FAILS the mode assert.
    """
    import stat

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    prior_doc = {"summary": {"total": 1, "passed": 1, "old_tag": True}, "units": []}
    (shard / "results.json").write_text(json.dumps(prior_doc) + "\n", encoding="utf-8")
    summary = shard / "results.json"
    prior = summary.read_bytes()
    assert len(prior) > 5
    real_target = shard / "real-results.json"
    summary.rename(real_target)
    try:
        summary.symlink_to("real-results.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    os.chmod(real_target, 0o600)
    (shard / "report.jsonl").write_bytes(b'{"$report_type": "SessionStart"}\n')
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    real_stat = os.stat
    real_exists = Path.exists
    armed = {"on": False}
    fired = {"stat": 0}

    def scoped_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if (
            armed["on"]
            and os.fspath(path) == os.fspath(summary)
            and kwargs.get("follow_symlinks", True) is not False
        ):
            fired["stat"] += 1
            raise OSError("injected TX2 stat fault")
        return real_stat(path, *args, **kwargs)

    def scoped_exists(self: Path) -> bool:
        if armed["on"] and self == summary:
            return True
        return real_exists(self)

    def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
        del args, kwargs
        armed["on"] = True
        real_target.unlink()
        raise PermissionError("denied")

    monkeypatch.setattr(os, "stat", scoped_stat)
    monkeypatch.setattr(Path, "exists", scoped_exists)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
    old_umask = os.umask(0o022)
    try:
        result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))
    finally:
        os.umask(old_umask)

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert fired["stat"] == 1
    assert summary.is_symlink()
    assert report_rollback_mod._strict_created_target(summary) == real_target
    assert real_target.read_bytes() == prior
    assert summary.read_bytes() == prior
    assert stat.S_IMODE(os.stat(real_target).st_mode) == 0o600
    assert "could not be restored" not in result.output


def test_cli_none_failed_stream_replace_restores_flipped_chain_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback restores kind-flipped links, not just dropped ones (QX1).

    results.json -> coverage.json -> missing/../old.json with missing
    absent: both links are unreachable at snapshot, so the none run's
    absent-data unlink drops the coverage.json ENTRY and the summary
    write through results.json then CREATES a regular coverage.json.
    When the stream replace fails, rollback must compare full entry
    identity (link-ness + target), not mere existence: the created
    regular file is removed and the recorded link recreated, so the
    shard goes back to its exact pre-run dangling chain instead of
    leaving the new summary readable through results.json beside the
    old stream (exit 1 either way -- the failure is loud, but the
    pre-fix shard mixed runs).
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    (shard / "results.json").unlink()
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    current = shard / "results.json"
    coverage = shard / "coverage.json"
    # W2: the platform separator (Windows cannot resolve "/" in a
    # link target -- the open faults EINVAL, not ENOENT).
    coverage_target = os.path.join("missing", "..", "old.json")
    try:
        current.symlink_to("coverage.json")
        coverage.symlink_to(coverage_target)
    except OSError:
        pytest.skip("symlinks unavailable")

    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    # Post-rollback state equals pre-run exactly: both links are back
    # with their raw targets (the created regular file is gone), the
    # missing parent was never created, and the old stream is intact.
    assert current.is_symlink()
    assert os.readlink(current) == "coverage.json"
    assert coverage.is_symlink()
    assert os.readlink(coverage) == coverage_target
    assert not os.path.lexists(shard / "missing")
    assert not os.path.lexists(shard / "old.json")
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["summary"].get("passed", 0) == 0
    assert payload["summary"]["incomplete"] is True
    assert payload["selection"]["batch_id"] == batch_a
    assert any("results.json missing" in warning for warning in warnings)
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_cli_none_failed_stream_replace_restores_live_link_flips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback recreates a live link a created file replaced (QX1).

    results.json -> coverage.json -> live.json, all live: the snapshot
    reads the target bytes THROUGH the chain, the absent-data unlink
    drops the coverage.json ENTRY, and the summary write through
    results.json CREATES a regular coverage.json. Rollback restores
    the recorded link and writes the prior target bytes back through
    it; the live target keeps its exact pre-run bytes (the run never
    wrote through the chain -- only the entry flipped kind).
    """
    from pkcs11_check.core.merge import _load_shard_payload

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    (shard / "results.json").unlink()
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    live = shard / "live.json"
    live.write_bytes(b'{"live": "target"}\n')
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    current = shard / "results.json"
    coverage = shard / "coverage.json"
    try:
        current.symlink_to("coverage.json")
        coverage.symlink_to("live.json")
    except OSError:
        pytest.skip("symlinks unavailable")

    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    # The live chain resolves to non-summary bytes, so the shard does
    # not salvage even pre-run: capture the pre-run loader outcome and
    # require the post-run one to match exactly (rollback restored a
    # state the loader cannot distinguish from pre-run).
    try:
        _load_shard_payload(shard, [])
    except ValueError as pre_exc:
        pre_loader_error = str(pre_exc)
    else:
        pre_loader_error = ""
    assert pre_loader_error != ""
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert current.is_symlink()
    assert os.readlink(current) == "coverage.json"
    assert coverage.is_symlink()
    assert os.readlink(coverage) == "live.json"
    assert live.read_bytes() == b'{"live": "target"}\n'
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []
    try:
        _load_shard_payload(shard, [])
    except ValueError as post_exc:
        assert str(post_exc) == pre_loader_error
    else:
        pytest.fail("post-rollback shard loads where the pre-run one refused")


def test_cli_none_failed_stream_replace_restores_file_link_flip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback drops a link that replaced a regular file (QX1).

    Pre-run the shard triple is regular; between the snapshot and the
    rollback the coverage.json ENTRY is swapped for a symlink to
    scratch.json (a concurrent flip -- the run's own writers never
    create links). Rollback must not write the prior bytes THROUGH
    the new link into the stranger target: it drops the link entry
    and restores the regular file, leaving scratch.json untouched.
    """
    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_coverage = b'{"prior": "coverage"}\n'
    (shard / "coverage.json").write_bytes(prior_coverage)
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    scratch = shard / "scratch.json"
    scratch.write_bytes(b'{"scratch": "untouched"}\n')
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    coverage = shard / "coverage.json"
    probe = tmp_path / "qx1-probe-link"
    try:
        probe.symlink_to("scratch.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    probe.unlink()

    orig_replace = Path.replace

    def _flip_and_deny_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            # The concurrent kind flip lands after the snapshot (so
            # the recorded prior is the regular file) but before the
            # rollback that must survive it.
            coverage.unlink(missing_ok=True)
            coverage.symlink_to("scratch.json")
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _flip_and_deny_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert (shard / "results.json").read_bytes() == truncated
    assert not coverage.is_symlink()
    assert coverage.read_bytes() == prior_coverage
    assert scratch.read_bytes() == b'{"scratch": "untouched"}\n'
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["selection"]["batch_id"] == batch_a
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_cli_none_failed_stream_replace_keeps_chained_bytes_private(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback never exposes chained bytes above their mode (RX1).

    coverage.json -> provisioning.json -> secret.json (0600): the run's
    absent-data unlinks drop BOTH link entries, and the denied stream
    replace rolls back. Phase 1 recreates both links before phase 2
    writes anything through them, so no interim regular file at 0644
    ever holds the prior bytes (pre-fix, the coverage write-through
    created a regular provisioning.json at the process umask while the
    provisioning link was still absent -- readable until the next
    restore removed the copy). Watching write/open seams fail the
    test on any such interim exposure; the tail asserts exact pre-run
    state including modes.
    """
    import stat

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    secret = shard / "secret.json"
    prior_secret = b'{"rx1": "private-bytes"}\n'
    secret.write_bytes(prior_secret)
    os.chmod(secret, 0o600)
    coverage = shard / "coverage.json"
    provisioning = shard / "provisioning.json"
    try:
        provisioning.symlink_to("secret.json")
        coverage.symlink_to("provisioning.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    exposures: list[str] = []
    orig_write_bytes = Path.write_bytes
    real_open = Path.open

    def _scan_exposures() -> None:
        for entry in shard.iterdir():
            if entry.is_symlink():
                continue
            try:
                if entry.is_file() and entry.read_bytes() == prior_secret:
                    mode = stat.S_IMODE(os.stat(entry).st_mode)
                    if mode & 0o077:
                        exposures.append(f"{entry.name} at {oct(mode)}")
            except OSError:
                pass

    def _watching_write_bytes(self: Path, data: bytes) -> int:
        written = orig_write_bytes(self, data)
        _scan_exposures()
        return written

    class _WatchingHandle:
        """A file-handle proxy scanning for exposures on close (RX1).

        The write-back restores through r+b handles, so the scan
        rides the handle close -- after the bytes land -- instead of
        the open call.
        """

        def __init__(self, wrapped: Any) -> None:
            self._wrapped = wrapped

        def __enter__(self) -> Any:
            self._wrapped.__enter__()
            return self

        def __exit__(self, *exc: object) -> bool:
            try:
                return bool(self._wrapped.__exit__(*exc))
            finally:
                _scan_exposures()

        def close(self) -> None:
            try:
                self._wrapped.close()
            finally:
                _scan_exposures()

        def __getattr__(self, name: str) -> Any:
            return getattr(self._wrapped, name)

    def _watching_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        handle = real_open(self, *args, **kwargs)
        mode = args[0] if args else kwargs.get("mode", "")
        if "w" in str(mode) or "+" in str(mode):
            return _WatchingHandle(handle)
        return handle

    monkeypatch.setattr(Path, "write_bytes", _watching_write_bytes)
    monkeypatch.setattr(Path, "open", _watching_open)
    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    old_umask = os.umask(0o022)
    try:
        result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))
    finally:
        os.umask(old_umask)

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert exposures == []
    assert coverage.is_symlink()
    assert os.readlink(coverage) == "provisioning.json"
    assert provisioning.is_symlink()
    assert os.readlink(provisioning) == "secret.json"
    assert secret.read_bytes() == prior_secret
    assert stat.S_IMODE(os.stat(secret).st_mode) == 0o600
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []


def test_cli_none_failed_stream_replace_skips_restored_write_through(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback never re-opens a file it already restored (SX1).

    coverage.json -> provisioning.json (a REGULAR file): phase 2a
    atomically restores provisioning.json, so a phase-2b
    write-through through the coverage link would re-open the SAME
    file to write the same bytes again -- a fault after the open
    then mixes both paths beside the prior stream (pre-fix). Phase
    2b skips targets phase 2a already restored (bytes identical by
    construction), so a coverage write that faults-after-open still
    leaves the prior bytes intact.
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_provisioning = b'{"sx1": "prior-bytes"}\n'
    provisioning = shard / "provisioning.json"
    provisioning.write_bytes(prior_provisioning)
    coverage = shard / "coverage.json"
    try:
        coverage.symlink_to("provisioning.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    real_open = Path.open
    armed = {"on": False}

    def _fault_after_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        mode = args[0] if args else kwargs.get("mode", "")
        if armed["on"] and self.name == "coverage.json" and ("w" in str(mode) or "+" in str(mode)):
            # A fault AFTER the open: the skipped write-back must
            # never reach even the open (the S1 analog of the old
            # truncate-then-fail -- the r+b open truncates nothing,
            # so the canary write is what a broken skip would land).
            handle = real_open(self, *args, **kwargs)
            try:
                handle.write(b"SX1!")
                handle.flush()
            finally:
                handle.close()  # Windows handle rule: close before raising
            raise OSError("fault after open")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _fault_after_open)
    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            armed["on"] = True
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert coverage.is_symlink()
    assert os.readlink(coverage) == "provisioning.json"
    assert provisioning.read_bytes() == prior_provisioning
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []


def test_cli_none_failed_stream_replace_skips_restored_write_through_by_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback skips restored IDENTITY, not path strings (TX2).

    Bind mounts alias one file under two realpath strings, so the
    SX1 realpath-keyed restored set misses and phase 2b re-opens
    an already-restored file. TX2 keys the set on file identity
    (st_dev, st_ino) instead. No mounts are needed to pin it:
    coverage.json -> h2.json, and h2.json is hardlinked to the
    FRESH provisioning.json inode right after phase 2a commits it
    (an os.replace hook -- the inode does not exist before the
    restore, and a static hardlink would make 2a skip provisioning
    as MX1-linked). Same identity, different realpath strings:
    pre-fix 2b writes through and the fault fires; post-fix 2b
    proves the identity already restored and skips.
    The no-write flag is the red/green signal (provisioning's own
    2b hardlink arm rewrites the same bytes after a RED write, so
    bytes alone cannot distinguish); bytes + alias asserts guard
    the layout.
    """
    probe_a = tmp_path / "hardlink-probe-a"
    probe_b = tmp_path / "hardlink-probe-b"
    probe_a.write_bytes(b"probe")
    try:
        os.link(probe_a, probe_b)
    except OSError:
        pytest.skip("hardlinks unavailable")
    finally:
        probe_a.unlink(missing_ok=True)
        probe_b.unlink(missing_ok=True)
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_provisioning = b'{"tx2": "prior-bytes"}\n'
    provisioning = shard / "provisioning.json"
    provisioning.write_bytes(prior_provisioning)
    h2 = shard / "h2.json"
    h2.write_bytes(b'{"tx2": "h2-bytes"}\n')
    coverage = shard / "coverage.json"
    try:
        coverage.symlink_to("h2.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    real_open = Path.open
    armed = {"on": False}
    write_attempted = False

    def _fault_after_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        nonlocal write_attempted
        mode = args[0] if args else kwargs.get("mode", "")
        if armed["on"] and self.name == "coverage.json" and ("w" in str(mode) or "+" in str(mode)):
            # A fault AFTER the open: the skipped write-back must
            # never reach even the open (the S1 analog of the old
            # truncate-then-fail -- the r+b open truncates nothing,
            # so the canary write is what a broken skip would land).
            write_attempted = True
            handle = real_open(self, *args, **kwargs)
            try:
                handle.write(b"TX2!")
                handle.flush()
            finally:
                handle.close()  # Windows handle rule: close before raising
            raise OSError("fault after open")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _fault_after_open)
    orig_os_replace = os.replace
    aliased = False

    def _replace_and_alias(src: object, dst: object, *args: object, **kwargs: object) -> None:
        nonlocal aliased
        orig_os_replace(src, dst, *args, **kwargs)  # type: ignore[arg-type]
        restored = os.path.realpath(os.fspath(dst)) == os.path.realpath(provisioning)
        if armed["on"] and not aliased and restored:
            aliased = True
            h2.unlink(missing_ok=True)
            os.link(provisioning, h2)

    monkeypatch.setattr(os, "replace", _replace_and_alias)
    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            armed["on"] = True
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert coverage.is_symlink()
    assert os.readlink(coverage) == "h2.json"
    assert aliased
    assert os.path.samefile(h2, provisioning)
    assert not write_attempted
    assert provisioning.read_bytes() == prior_provisioning
    assert h2.read_bytes() == prior_provisioning
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []


def _zero_ino_os_stat(shard: Path, names: frozenset[str]) -> Callable[..., os.stat_result]:
    """os.stat reporting st_ino == 0 for named shard entries (UX2).

    Simulates a zero-inode filesystem (SSHFS without use_ino, some
    FUSE): every stat of ``shard/<name>`` reports the real result
    with the inode zeroed, so distinct files collide under
    (st_dev, 0) exactly as on such a mount. Scoped by exact
    parent-dirname + basename string match -- no realpath inside
    the wrapper (posixpath would stat through this same wrapper
    and recurse); every other path -- fds, bytes, relative
    spellings, staging tmp files -- passes through untouched. The
    fabricated result copies all ten sequence fields
    (mode/nlink/size/times intact, indexing works); the
    ns/extended fields read None, which no reader of these paths
    consults (ns identity checks cover results.json and preflight
    evidence only).
    """
    real_stat = os.stat
    parent = os.fspath(shard)

    def _stat(path: object, *args: Any, **kwargs: Any) -> os.stat_result:
        result = real_stat(path, *args, **kwargs)  # type: ignore[arg-type]
        if isinstance(path, (str, os.PathLike)):
            spelling = os.fspath(path)
            if (
                isinstance(spelling, str)
                and os.path.dirname(spelling) == parent
                and os.path.basename(spelling) in names
            ):
                return os.stat_result(
                    (
                        result.st_mode,
                        0,
                        result.st_dev,
                        result.st_nlink,
                        result.st_uid,
                        result.st_gid,
                        result.st_size,
                        result.st_atime,
                        result.st_mtime,
                        result.st_ctime,
                    )
                )
        return result

    return _stat


def test_cli_none_failed_stream_replace_zero_ino_distinct_paths_write_through(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A UX2 rollback still repairs distinct files on zero-ino mounts.

    SSHFS without use_ino (and some FUSE mounts) report st_ino == 0
    for EVERY file, so the TX2 identity-keyed restored set aliases
    distinct files under (st_dev, 0): phase 2a restores
    provisioning.json, phase 2b then stats the coverage.json link
    target, sees the same (dev, 0), and skips a REQUIRED write --
    h2.json keeps this run's bytes beside the prior stream. UX2
    skips only on a NONZERO identity match or a realpath-string
    match; zero-ino targets with differing strings write through
    (pre-TX2 behavior for that corner). No special mount needed:
    os.stat is wrapped to zero the inode of the SX1-observed shard
    entries (faithful at the skip predicate; all other machinery
    runs on real identities). The write flag is the red/green
    signal (pre-fix 2b skips and the flag stays False); bytes +
    real-inode asserts guard the layout (os.path.samefile would
    lie under the mock, so layout identity uses the saved real
    os.stat).
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_provisioning = b'{"ux2": "prior-bytes"}\n'
    provisioning = shard / "provisioning.json"
    provisioning.write_bytes(prior_provisioning)
    prior_h2 = b'{"ux2": "h2-bytes"}\n'
    h2 = shard / "h2.json"
    h2.write_bytes(prior_h2)
    coverage = shard / "coverage.json"
    try:
        coverage.symlink_to("h2.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    real_stat = os.stat
    zero_ino_names = frozenset({"provisioning.json", "coverage.json", "h2.json"})
    monkeypatch.setattr(os, "stat", _zero_ino_os_stat(shard, zero_ino_names))

    real_open = Path.open
    armed = {"on": False}
    write_attempted = False

    def _record_coverage_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        nonlocal write_attempted
        mode = args[0] if args else kwargs.get("mode", "")
        if armed["on"] and self.name == "coverage.json" and ("w" in str(mode) or "+" in str(mode)):
            write_attempted = True
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _record_coverage_open)
    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            armed["on"] = True
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert coverage.is_symlink()
    assert os.readlink(coverage) == "h2.json"
    assert write_attempted
    assert real_stat(h2).st_ino != 0
    assert real_stat(h2).st_ino != real_stat(provisioning).st_ino
    assert provisioning.read_bytes() == prior_provisioning
    assert h2.read_bytes() == prior_h2
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []


def test_cli_none_failed_stream_replace_zero_ino_same_path_skips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A UX2 rollback still skips same-path targets on zero-ino mounts.

    The UX2 string arm keeps the SX1 guarantee when identity is
    unusable: coverage.json -> provisioning.json (the SAME file 2a
    just restored) must skip its 2b write-through even though both
    sides stat (st_dev, 0) -- the realpath strings match, so the
    re-open never happens. SX1 shape (denied stream replace +
    fault-after-open on coverage.json) under the zero-ino stat
    wrapper. Passes before and after the fix (pre-fix the zero
    identity also matches); its teeth are against a future change
    that drops the string arm.
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_provisioning = b'{"ux2": "prior-bytes"}\n'
    provisioning = shard / "provisioning.json"
    provisioning.write_bytes(prior_provisioning)
    coverage = shard / "coverage.json"
    try:
        coverage.symlink_to("provisioning.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    zero_ino_names = frozenset({"provisioning.json", "coverage.json"})
    monkeypatch.setattr(os, "stat", _zero_ino_os_stat(shard, zero_ino_names))

    real_open = Path.open
    armed = {"on": False}
    write_attempted = False

    def _fault_after_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        nonlocal write_attempted
        mode = args[0] if args else kwargs.get("mode", "")
        if armed["on"] and self.name == "coverage.json" and ("w" in str(mode) or "+" in str(mode)):
            # A fault AFTER the open: the skipped write-back must
            # never reach even the open (the S1 analog of the old
            # truncate-then-fail -- the r+b open truncates nothing,
            # so the canary write is what a broken skip would land).
            write_attempted = True
            handle = real_open(self, *args, **kwargs)
            try:
                handle.write(b"UX2!")
                handle.flush()
            finally:
                handle.close()  # Windows handle rule: close before raising
            raise OSError("fault after open")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _fault_after_open)
    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            armed["on"] = True
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert coverage.is_symlink()
    assert os.readlink(coverage) == "provisioning.json"
    assert not write_attempted
    assert provisioning.read_bytes() == prior_provisioning
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []


def test_cli_none_failed_stream_replace_zero_ino_aliased_paths_write_through(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A UX2 rollback WRITES same-file-other-string aliases on zero-ino mounts.

    Accepted UX2 residual, pinned: with st_ino == 0 for every file,
    a same-file-different-string alias (the TX2 bind-mount shape)
    is INDISTINGUISHABLE from distinct files -- the zero identity
    proves nothing and the strings differ, so 2b writes through
    (pre-TX2 behavior for that corner; the TX2 skip survives only
    where inodes are real). Layout mirrors the TX2 pin (an
    os.replace hook hardlinks h2.json to the FRESH provisioning
    inode right after 2a commits it) under the zero-ino stat
    wrapper; the write flag flips. Pre-fix the (dev, 0) identity
    matches and 2b skips. Needs hardlinks (the alias needs
    os.link); layout identity uses the saved real os.stat, which
    the wrapper never touches.
    """
    probe_a = tmp_path / "hardlink-probe-a"
    probe_b = tmp_path / "hardlink-probe-b"
    probe_a.write_bytes(b"probe")
    try:
        os.link(probe_a, probe_b)
    except OSError:
        pytest.skip("hardlinks unavailable")
    finally:
        probe_a.unlink(missing_ok=True)
        probe_b.unlink(missing_ok=True)
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_provisioning = b'{"ux2": "prior-bytes"}\n'
    provisioning = shard / "provisioning.json"
    provisioning.write_bytes(prior_provisioning)
    h2 = shard / "h2.json"
    h2.write_bytes(b'{"ux2": "h2-bytes"}\n')
    coverage = shard / "coverage.json"
    try:
        coverage.symlink_to("h2.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    real_stat = os.stat
    zero_ino_names = frozenset({"provisioning.json", "coverage.json", "h2.json"})
    monkeypatch.setattr(os, "stat", _zero_ino_os_stat(shard, zero_ino_names))

    real_open = Path.open
    armed = {"on": False}
    write_attempted = False

    def _record_coverage_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        nonlocal write_attempted
        mode = args[0] if args else kwargs.get("mode", "")
        if armed["on"] and self.name == "coverage.json" and ("w" in str(mode) or "+" in str(mode)):
            write_attempted = True
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _record_coverage_open)
    orig_os_replace = os.replace
    aliased = False

    def _replace_and_alias(src: object, dst: object, *args: object, **kwargs: object) -> None:
        nonlocal aliased
        orig_os_replace(src, dst, *args, **kwargs)  # type: ignore[arg-type]
        restored = os.path.realpath(os.fspath(dst)) == os.path.realpath(provisioning)
        if armed["on"] and not aliased and restored:
            aliased = True
            h2.unlink(missing_ok=True)
            os.link(provisioning, h2)

    monkeypatch.setattr(os, "replace", _replace_and_alias)
    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            armed["on"] = True
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert coverage.is_symlink()
    assert os.readlink(coverage) == "h2.json"
    assert aliased
    assert real_stat(h2).st_ino != 0
    assert real_stat(h2).st_ino == real_stat(provisioning).st_ino
    assert real_stat(h2).st_dev == real_stat(provisioning).st_dev
    assert write_attempted
    assert provisioning.read_bytes() == prior_provisioning
    assert h2.read_bytes() == prior_provisioning
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []


def test_cli_none_failed_stream_replace_relink_warning_names_absence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed LX2 relink warns the entry may be absent, not kept (RX3).

    coverage.json is a dangling link (gone.json missing): the run drops
    the entry and the denied stream replace must recreate it. When the
    relink itself fails, the warning must say the entry may be absent
    -- the created file it would claim the shard "keeps" was already
    unlinked. The original replace error still propagates (exit 1).
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    coverage = shard / "coverage.json"
    try:
        coverage.symlink_to("gone.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    orig_symlink = os.symlink

    def _denied_coverage_symlink(
        src: str | os.PathLike[str],
        dst: str | os.PathLike[str],
        *args: object,
        **kwargs: object,
    ) -> None:
        if os.path.basename(os.fspath(dst)) == "coverage.json":
            raise PermissionError("denied-symlink")
        orig_symlink(src, dst, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "symlink", _denied_coverage_symlink)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    # W2/M1: the warning wraps mid-phrase on narrow terminals ("may
    # \nbe absent" on Windows CI), so both the positive and the
    # negative phrase assert against normalized output.
    assert "may be absent" in " ".join(result.output.split())
    assert "keeps this run's file" not in " ".join(result.output.split())
    assert not os.path.lexists(coverage)
    assert not os.path.lexists(shard / "gone.json")
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_cli_none_failed_stream_replace_restores_prior_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An LX2 rollback restores prior bytes at their prior mode (NX3).

    The plain-file restore staged the prior bytes under the process
    umask and renamed them over the report, so rolling back a 0600
    shard under umask 022 published the restored bytes at 0644 --
    widening evidence the operator kept private (same hole DX4
    fixed for the stamper). The restore stages restrictive and
    carries the recorded prior mode over before the replace.
    """
    import stat

    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_coverage = b'{"prior": "coverage"}\n'
    (shard / "coverage.json").write_bytes(prior_coverage)
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    for name in ("results.json", "coverage.json", "provisioning.json"):
        os.chmod(shard / name, 0o600)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    orig_replace = Path.replace

    def _denied_stream_replace(self: Path, target: Path) -> None:
        if self.name.startswith("pkcs11-check-jsonl-"):
            raise PermissionError("denied")
        orig_replace(self, target)

    monkeypatch.setattr(Path, "replace", _denied_stream_replace)
    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    old_umask = os.umask(0o022)
    try:
        result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))
    finally:
        os.umask(old_umask)

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "coverage.json").read_bytes() == prior_coverage
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    for name in ("results.json", "coverage.json", "provisioning.json"):
        assert stat.S_IMODE(os.stat(shard / name).st_mode) == 0o600
    assert list(shard.glob("pkcs11-check-jsonl-*")) == []
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["selection"]["batch_id"] == batch_a
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_cli_none_denied_summary_write_restores_prior_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An MX3 rollback restores prior bytes at their prior mode (NX3).

    Same hole as the stream-replace arm through the summary-write
    denial path (which MX3 added after DX4): the pre-summary
    siblings land, the summary write is denied before touching the
    original, and the rollback must still hand back 0600 bytes --
    not umask-widened ones.
    """
    import stat

    from pkcs11_check.core.merge import _load_shard_payload
    from pkcs11_check.core.test_selection import load_case_selection

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    batch_a = load_case_selection(manifest_a).batch_id
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    truncated = b'{"summary": {"failed": 1, '
    (shard / "results.json").write_bytes(truncated)
    prior_jsonl = (
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_encrypt.py::test_alpha",
                "when": "call",
                "outcome": "failed",
                "duration": 0.01,
            }
        )
        + "\n"
    ).encode("utf-8")
    (shard / "report.jsonl").write_bytes(prior_jsonl)
    prior_selection = (shard / "selection.json").read_bytes()
    prior_coverage = b'{"prior": "coverage"}\n'
    (shard / "coverage.json").write_bytes(prior_coverage)
    prior_provisioning = b'{"prior": "provisioning"}\n'
    (shard / "provisioning.json").write_bytes(prior_provisioning)
    for name in ("results.json", "coverage.json", "provisioning.json"):
        os.chmod(shard / name, 0o600)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _denied_summary(*args: object, **kwargs: object) -> dict[str, object]:
        del args, kwargs
        raise PermissionError("denied")

    monkeypatch.setattr(
        "pkcs11_check.cli.test_cmd.pytest.main",
        _passing_pytest_main("test_demo.py::test_beta"),
    )
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", _denied_summary)
    old_umask = os.umask(0o022)
    try:
        result = runner.invoke(app, _fresh_none_shard_argv(module, shard, state_file))
    finally:
        os.umask(old_umask)

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert (shard / "results.json").read_bytes() == truncated
    assert (shard / "report.jsonl").read_bytes() == prior_jsonl
    assert (shard / "selection.json").read_bytes() == prior_selection
    assert (shard / "coverage.json").read_bytes() == prior_coverage
    assert (shard / "provisioning.json").read_bytes() == prior_provisioning
    for name in ("results.json", "coverage.json", "provisioning.json"):
        assert stat.S_IMODE(os.stat(shard / name).st_mode) == 0o600
    warnings: list[str] = []
    payload = _load_shard_payload(shard, warnings)
    assert payload is not None
    assert payload["summary"]["failed"] == 1
    assert payload["selection"]["batch_id"] == batch_a
    nodeids = [
        test.get("nodeid", "")
        for unit in payload.get("units", [])
        if isinstance(unit, dict)
        for test in unit.get("tests", [])
        if isinstance(test, dict)
    ]
    assert any("test_alpha" in nodeid for nodeid in nodeids)
    assert all("test_beta" not in nodeid for nodeid in nodeids)


def test_cli_fresh_run_sidecar_unlink_failure_refuses_with_predecessors_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stale-sidecar unlink failure refuses BEFORE the reset (IX3).

    The unlink (and the manifest mkdir) run before
    _reset_fresh_run_artifacts: a PermissionError exits 2 with
    state.json, results.json, and selection.json byte-identical --
    never exit-1-with-traceback after deletion.
    """
    from pkcs11_check.core.file_runner import _path_snapshot

    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    _plant_prior_batch_shard(shard, manifest_a)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    save_run_state(
        state_file,
        FileRunState(
            units=[_ENCRYPT_FILE],
            fingerprint="prior",
            results=[FileRunResult(_ENCRYPT_FILE, "passed", 0, 0.1)],
            module_snapshot=_path_snapshot(str(module)),
        ),
    )
    prior_results = (shard / "results.json").read_bytes()
    prior_state = state_file.read_bytes()
    prior_selection = (shard / "selection.json").read_bytes()

    real_unlink = Path.unlink

    def _failing_unlink(self: Path, *args: object, **kwargs: object) -> None:
        if self.name == "selection.json":
            raise PermissionError("denied")
        return real_unlink(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "unlink", _failing_unlink)
    result = runner.invoke(app, _fresh_shard_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    assert "selection.json" in result.output.replace("\n", "")
    assert (shard / "results.json").read_bytes() == prior_results
    assert state_file.read_bytes() == prior_state
    assert (shard / "selection.json").read_bytes() == prior_selection


def test_cli_fresh_manifest_less_reset_refusal_restores_stale_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reset-refused manifest-less run keeps the stale sidecar (IX3/GX2).

    The stale unlink runs before the reset (IX3), so a refused reset
    must put the sidecar back: every predecessor -- results, state,
    manifest -- survives byte-identical for the retry.
    """
    manifest_a = _write_single_case_manifest(
        tmp_path, "manifest-a.json", "test_encrypt.py::test_alpha"
    )
    shard = tmp_path / "shard"
    prior_selection = _plant_prior_batch_shard(shard, manifest_a)
    prior_results = (shard / "results.json").read_bytes()
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")

    monkeypatch.setattr(test_cmd, "_reset_fresh_run_artifacts", lambda *args, **kwargs: False)
    result = runner.invoke(app, _fresh_shard_argv(module, shard, shard / "state.json", None))

    assert result.exit_code == 2, result.output
    assert "reset refused" in result.output
    assert (shard / "results.json").read_bytes() == prior_results
    assert (shard / "selection.json").read_bytes() == prior_selection


def test_merge_shards_cli_includes_shard_with_only_selection_json(tmp_path: Path) -> None:
    from pkcs11_check.core.test_selection import CaseSelection, compute_batch_id

    source = "wycheproof/test_wycheproof_ecdsa.py"
    nodeids = (f"{source}::test_verify[c1]",)
    batch_id = compute_batch_id(
        source=source,
        source_collection_count=1,
        source_collection_sha256="a" * 64,
        nodeids=nodeids,
    )
    sel = CaseSelection(
        schema=1,
        plan_id="b" * 64,
        batch_id=batch_id,
        source=source,
        source_collection_count=1,
        source_collection_sha256="a" * 64,
        nodeids=nodeids,
    )

    # Shard 0: complete shard
    s0 = tmp_path / "shard0"
    s0.mkdir()
    (s0 / "results.json").write_text(
        json.dumps(
            {
                "tool": "pkcs11-check",
                "kind": "test-run",
                "summary": {"passed": 1, "total": 1},
                "units": [{"target": "test_ok.py", "status": "passed"}],
            }
        ),
        encoding="utf-8",
    )
    (s0 / "report.jsonl").write_text(
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_ok.py::test_1",
                "when": "call",
                "outcome": "passed",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    # Shard 1: only selection.json (no results.json, no report.jsonl)
    s1 = tmp_path / "shard1"
    s1.mkdir()
    (s1 / "selection.json").write_text(json.dumps(sel.to_dict(), indent=2) + "\n", encoding="utf-8")

    out_dir = tmp_path / "merged"
    res = runner.invoke(app, ["merge-shards", str(s0), str(s1), "-o", str(out_dir)])
    # CI1 replaced the old incomplete-success expectation (this asserted
    # exit 0 alongside incomplete=True): incomplete evidence now exits 1.
    assert res.exit_code == 1
    assert (out_dir / "results.json").exists()
    merged_data = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    assert merged_data["summary"]["incomplete"] is True
    assert any(
        "shard1" in w and "LOST" in w for w in merged_data.get("shards", {}).get("warnings", [])
    )


def test_recorded_counters_dir_accepts_allocated_forms(tmp_path: Path) -> None:
    """M8: sibling canonical/nonce counters dirs are accepted for resume."""
    state = tmp_path / "run.json"
    state.touch()
    canonical = tmp_path / "run.json.counters"
    canonical.mkdir()
    nonced = tmp_path / "run.json.counters.abcdef12"
    nonced.mkdir()
    assert test_cmd._validated_recorded_counters_dir(state, str(canonical)) == canonical.resolve()
    assert test_cmd._validated_recorded_counters_dir(state, str(nonced)) == nonced.resolve()


def test_recorded_counters_dir_refuses_outside_and_lookalikes(tmp_path: Path) -> None:
    """M8: non-sibling dirs and hostile lookalikes are refused for resume."""
    state = tmp_path / "run.json"
    state.touch()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    outsider = elsewhere / "run.json.counters"
    outsider.mkdir()
    lookalike = tmp_path / "run.json.counters.evil"
    lookalike.mkdir()
    with pytest.raises(ValueError, match="not an allocated counters dir"):
        test_cmd._validated_recorded_counters_dir(state, str(outsider))
    with pytest.raises(ValueError, match="not an allocated counters dir"):
        test_cmd._validated_recorded_counters_dir(state, str(lookalike))


def test_recorded_counters_dir_refuses_symlink_escape(tmp_path: Path) -> None:
    """M8: a correctly-named link escaping the state dir is refused."""
    state = tmp_path / "run.json"
    state.touch()
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "run.json.counters"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="not an allocated counters dir"):
        test_cmd._validated_recorded_counters_dir(state, str(link))


def test_recorded_dir_loop_refuses_as_value_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#88R44-[C]r11: a looping recorded dir refuses (no raw escape).

    Codex R11: a self-referential recorded counters dir made resume
    exit with a raw RuntimeError (3.12) instead of the controlled
    refusal. Resolution faults at both resolve sites normalize into
    the existing ValueError refusal, preserving the path and the
    underlying error. Mocked: this interpreter tolerates loops
    lexically, so only fault injection reproduces 3.12 here.
    """
    state = tmp_path / "run.json"
    state.touch()
    recorded = tmp_path / "run.json.counters.aaaaaaaa"
    recorded.mkdir()
    real_resolve = Path.resolve

    def _looping_resolve(self: Path, strict: bool = False) -> Path:
        if self == recorded:
            raise RuntimeError("Symlink loop from 'run.json.counters.aaaaaaaa'")
        return real_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _looping_resolve)
    with pytest.raises(ValueError, match="cannot be resolved") as exc_info:
        test_cmd._validated_recorded_counters_dir(state, str(recorded))
    assert str(recorded) in str(exc_info.value), "the path is named"
    assert "Symlink loop" in str(exc_info.value), "the cause is preserved"


# NOTE (#88R44-[C]r11 residual): a missing-but-well-named recorded dir is
# ACCEPTED (non-strict resolve never raises FileNotFoundError), so resume
# reuses a cleared dir silently. Whether that needs a refusal is an open
# product question -- deliberately unpinned until adjudicated.


def test_recorded_dir_state_resolve_fault_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#88R44-[C]r12: the state-file resolve is covered too (R12 Minor).

    The validator resolves two paths; the loop test pins the
    recorded dir, this one pins the state file itself.
    """
    state = tmp_path / "run.json"
    state.touch()
    recorded = tmp_path / "run.json.counters.aaaaaaaa"
    recorded.mkdir()
    real_resolve = Path.resolve

    def _looping_resolve(self: Path, strict: bool = False) -> Path:
        if self == state:
            raise RuntimeError("Symlink loop from 'run.json'")
        return real_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _looping_resolve)
    with pytest.raises(ValueError, match="cannot be resolved") as exc_info:
        test_cmd._validated_recorded_counters_dir(state, str(recorded))
    assert str(state) in str(exc_info.value), "the path is named"
    assert "Symlink loop" in str(exc_info.value), "the cause is preserved"


def test_cli_resume_looped_recorded_dir_exits_2_before_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#88R44-[C]r12: CLI resume with a looping recorded dir exits 2 early.

    End-to-end pin for the R11 repro: a saved state naming a
    looping counters dir refuses with exit 2 before the barrier,
    preflight, or runner ever start (R12 Minor: the direct
    validator tests never drove the CLI exit path).
    """
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    state_file = tmp_path / "state.json"
    recorded = tmp_path / "state.json.counters.aaaaaaaa"
    recorded.mkdir()
    save_run_state(
        state_file,
        FileRunState(units=["a.py"], fingerprint="fp", results=[], counters_dir=str(recorded)),
    )
    real_resolve = Path.resolve

    def _looping_resolve(self: Path, strict: bool = False) -> Path:
        if self == recorded:
            raise RuntimeError("Symlink loop from 'state.json.counters.aaaaaaaa'")
        return real_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _looping_resolve)
    called: list[str] = []

    def _record(name: str):
        def _fake(*args: object, **kwargs: object) -> None:
            called.append(name)
            raise AssertionError(f"{name} must not run on refusal")

        return _fake

    monkeypatch.setattr(test_cmd, "prepare_resume", _record("barrier"))
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _record("preflight"))
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _record("runner"))  # type: ignore[arg-type]
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--isolation",
            "file",
            "--state-file",
            str(state_file),
            "--resume",
        ],
    )
    import textwrap

    assert result.exit_code == 2, result.output
    # Normalized: Rich may wrap the diagnostic across lines at narrow
    # widths (R13 Minor), so match on whitespace-folded output. The
    # width-10 adversarial fold proves the technique survives an
    # actual split (the 18-char phrase cannot fit on a 10-char line).
    adversarial = textwrap.fill(result.output, width=10)
    assert "cannot be resolved" not in adversarial, "premise: really split"
    output = " ".join(result.output.split())
    assert "refusing to resume" in output, result.output
    assert "cannot be resolved" in output, result.output
    assert "cannot be resolved" in " ".join(adversarial.split())
    assert called == [], "barrier, preflight, and runner never start"


# ---------------------------------------------------------------------------
# CI1: shard/merge CLI defects (legacy roots, duration history, merge exits)
# ---------------------------------------------------------------------------


def _write_merge_shard(
    shard_dir: Path,
    units: list[dict[str, object]],
    summary: dict[str, object],
    records: list[dict[str, object]],
) -> None:
    shard_dir.mkdir(parents=True, exist_ok=True)
    (shard_dir / "results.json").write_text(
        json.dumps(
            {
                "tool": "pkcs11-check",
                "kind": "test-run",
                "summary": summary,
                "units": units,
            }
        ),
        encoding="utf-8",
    )
    (shard_dir / "report.jsonl").write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )


def test_shard_units_default_root_uses_installed_testcases_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CI1: the legacy default root resolves via get_testcases_root().

    Redirecting the installed testcases package must redirect the default
    shard plan; the old inline `package.parent / "testcases"` spelling ignored
    the helper entirely.
    """
    import pkcs11_check.testcases

    fake_root = tmp_path / "installed-cases"
    fake_root.mkdir()
    (fake_root / "test_only.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(pkcs11_check.testcases, "__file__", str(fake_root / "__init__.py"))
    result = PIPED.invoke(app, ["shard-units", "-n", "1", "--format", "json"])
    assert result.exit_code == 0, result.output
    groups = json.loads(result.output)["shards"]
    assert groups != []
    assert all(unit.startswith(str(fake_root)) for group in groups for unit in group), result.output


def test_shard_units_missing_prior_results_is_config_error(tmp_path: Path) -> None:
    """CI1: an explicitly named but missing duration history is exit 2, not
    silent absence (the old code skipped a missing path without a word)."""
    result = PIPED.invoke(
        app, ["shard-units", "-n", "2", "--prior-results", str(tmp_path / "absent.json")]
    )
    assert result.exit_code == 2, result.output


def test_merge_shards_incomplete_exits_one(tmp_path: Path) -> None:
    """CI1: a merge with incomplete evidence exits 1, never 0."""
    shard = tmp_path / "shard0"
    shard.mkdir()
    (shard / "results.json").write_text(
        json.dumps(
            {
                "tool": "pkcs11-check",
                "kind": "test-run",
                "summary": {"passed": 1, "total": 1},
                "units": [{"target": "test_a.py", "status": "passed", "returncode": 0}],
            }
        ),
        encoding="utf-8",
    )
    # No report.jsonl: the F-013 short-stream warning marks the merge incomplete.
    out_dir = tmp_path / "merged"
    res = runner.invoke(app, ["merge-shards", str(shard), "-o", str(out_dir)])
    merged = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["incomplete"] is True
    assert res.exit_code == 1, res.output


def test_merge_shards_provider_failure_exits_one(tmp_path: Path) -> None:
    """CI1: a complete merge with provider failures exits 1, never 0."""
    shard = tmp_path / "shard0"
    _write_merge_shard(
        shard,
        [{"target": "test_a.py", "status": "failed", "returncode": 1}],
        {"passed": 1, "failed": 1, "total": 2},
        [
            {
                "$report_type": "TestReport",
                "nodeid": "test_a.py::test_ok",
                "when": "call",
                "outcome": "passed",
            },
            {
                "$report_type": "TestReport",
                "nodeid": "test_a.py::test_bad",
                "when": "call",
                "outcome": "failed",
                "longrepr": "assert False",
            },
        ],
    )
    out_dir = tmp_path / "merged"
    res = runner.invoke(app, ["merge-shards", str(shard), "-o", str(out_dir)])
    merged = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["incomplete"] is False
    assert merged["summary"]["failed"] == 1
    assert res.exit_code == 1, res.output


def test_merge_shards_xfail_only_preserves_policy(tmp_path: Path) -> None:
    """CI1: a complete xfail-only merge keeps the clean-XFAIL exit 0.

    Only incomplete/failure exits change; expected deviations stay success.
    """
    shard = tmp_path / "shard0"
    _write_merge_shard(
        shard,
        [{"target": "test_a.py", "status": "passed", "returncode": 0}],
        {"xfailed": 1, "total": 1},
        [
            {
                "$report_type": "TestReport",
                "nodeid": "test_a.py::test_expected",
                "when": "call",
                "outcome": "skipped",
                "wasxfail": "provider limitation",
            },
        ],
    )
    out_dir = tmp_path / "merged"
    res = runner.invoke(app, ["merge-shards", str(shard), "-o", str(out_dir)])
    merged = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["incomplete"] is False
    assert merged["summary"]["xfailed"] == 1
    assert res.exit_code == 0, res.output


def test_test_none_transports_at_targets_literally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """None-mode pytest boundary: `@`-targets ride as literal `./`-paths.

    pytest expands `@file` response files BEFORE option parsing, so a
    raw `@evil.rsp` target would inject options into the in-process
    run; the boundary must transport it as a path (tier-1 F1).
    """
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    seen: list[list[str]] = []

    def fake_main(args: list[str]) -> int:
        seen.append(list(args))
        return 5

    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

    runner.invoke(
        app,
        ["test", "--module", str(module), "--isolation", "none", "@evil.rsp"],
    )

    assert seen and seen[0][0] == "./@evil.rsp"


def test_test_none_prefixes_absolute_after_at(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 N2: every `@`-leading target travels `./`-prefixed.

    The old deliberate DWIM (strip `@`, collect the absolute rest)
    assumed `@/x` cannot name a relative target -- false when a `@`
    directory exists, where stripping silently retargets (or rc-4s).
    """
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    seen: list[list[str]] = []

    def fake_main(args: list[str]) -> int:
        seen.append(list(args))
        return 5

    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

    runner.invoke(
        app,
        ["test", "--module", str(module), "--isolation", "none", "@/tmp/x.rsp"],
    )

    assert seen and seen[0][0] == "./@/tmp/x.rsp"


def test_test_none_transports_dash_targets_literally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """None-mode pytest boundary: `-`-leading targets ride literally.

    After Typer's `--` separator, `-k` arrives positionally; passed
    raw it would re-parse as a pytest flag (tier-1 F1).
    """
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    seen: list[list[str]] = []

    def fake_main(args: list[str]) -> int:
        seen.append(list(args))
        return 5

    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

    runner.invoke(app, ["test", "--module", str(module), "--isolation", "none", "--", "-k"])

    assert seen and seen[0][0] == "./-k"


# ---------------------------------------------------------------------------
# 039 Task 2: isolated summary-write rollback (A#7, MX3 parity, 4 arms).
# CLI arms (collection + early) + the runner->CLI signal pins live here;
# the runner arms live in tests/test_file_runner.py. Collection/early arms
# keep RAW raises on both revisions (no PublicationError there); only the
# runner arms wrap (see the X-ROUT control for the routing pin).
# ---------------------------------------------------------------------------


def _rollback_string_console() -> tuple[Any, Any]:
    """A (Console, StringIO) pair for direct-helper 039 tests."""
    import io

    from rich.console import Console

    output = io.StringIO()
    return Console(file=output, force_terminal=False, width=100), output


_ROLLBACK_OLD_CLI_STREAM = (
    b'{"$report_type": "SessionStart"}\n'
    + json.dumps(
        {
            "$report_type": "TestReport",
            "nodeid": normalize_nodeid(f"{_ENCRYPT_FILE}::test_old"),
            "when": "call",
            "outcome": "passed",
        }
    ).encode()
    + b'\n{"$report_type": "SessionFinish", "exitstatus": 0}\n'
)


def _resume_legacy_state() -> FileRunState:
    """Legacy prior state (no module snapshot: UNVERIFIABLE, never refused)."""
    return FileRunState(
        units=[_ENCRYPT_FILE],
        fingerprint="legacy",
        results=[FileRunResult(_ENCRYPT_FILE, "passed", 0, 0.1)],
    )


def _resume_file_argv(
    module: Path, shard: Path, state_file: Path, manifest: Path | None
) -> list[str]:
    """Isolated-file resume argv over a planted shard (039 CLI arms)."""
    from pkcs11_check.core.test_selection import get_testcases_root

    target = str(get_testcases_root() / "test_encrypt.py")
    argv = [
        "test",
        "--module",
        str(module),
        "--output",
        "json",
        "--output-file",
        str(shard / "results.json"),
        "--resume",
        "--state-file",
        str(state_file),
        "--isolation",
        "file",
        "--ignore-disabled-tests",
    ]
    if manifest is not None:
        argv.extend(["--selection-manifest", str(manifest)])
    argv.append(target)
    return argv


def test_collection_failure_denied_summary_write_restores_prior_shard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 C1 (receipt): denied collection summary write restores priors.

    CLI-level through the real _persist_collection_failure handler path:
    ensure mutates the stream, the rewrite lands, then the denied
    summary write rolls summary AND stream back to the planted old
    bytes. Collection keeps raw raises (exit 1 + PermissionError).
    """
    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    save_run_state(state_file, _resume_legacy_state())
    (shard / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    prior_summary = (shard / "results.json").read_bytes()
    stream_at_fault: list[bytes] = []

    def _denied_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del path, args, kwargs
        stream_at_fault.append((shard / "report.jsonl").read_bytes())
        raise PermissionError("039 C1: denied collection summary write")

    def _boom_collect(*args: object, **kwargs: object) -> list[str]:
        del args, kwargs
        raise ValueError("boom-collect")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", _boom_collect)
    monkeypatch.setattr(test_cmd, "write_isolated_json_report", _denied_summary)
    result = runner.invoke(app, _resume_file_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, PermissionError)
    assert len(stream_at_fault) == 1
    assert stream_at_fault[0] != _ROLLBACK_OLD_CLI_STREAM
    assert b"CollectReport" in stream_at_fault[0]
    assert b"::test_old" in stream_at_fault[0]
    assert (shard / "results.json").read_bytes() == prior_summary
    assert (shard / "report.jsonl").read_bytes() == _ROLLBACK_OLD_CLI_STREAM
    assert "could not be restored" not in result.output


def _is_temporary_of(path: Path, target: Path) -> bool:
    """True for the file that write_whole_text fills and then renames onto ``target``."""
    return path.parent == target.parent and path.name.startswith(f"{target.name}.tmp-")


def test_collection_failure_partial_summary_write_restores_prior_shard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 C2: torn collection summary write restores priors (CLI arm)."""
    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    save_run_state(state_file, _resume_legacy_state())
    (shard / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    prior_summary = (shard / "results.json").read_bytes()
    results_path = shard / "results.json"
    stream_at_fault: list[bytes] = []
    fired: list[bool] = []
    real_open = Path.open

    def _torn_open(self: Path, *args: object, **kwargs: object) -> Any:
        mode = args[0] if args else kwargs.get("mode", "")
        if (
            _is_temporary_of(self, results_path)
            and ("w" in str(mode) or "+" in str(mode))
            and not fired
        ):
            stream_at_fault.append((shard / "report.jsonl").read_bytes())
            handle = real_open(self, *args, **kwargs)
            try:
                handle.write('{"torn": "prefix", ')
                handle.flush()
            finally:
                handle.close()
            fired.append(True)
            raise OSError("039 C2: torn collection summary write")
        return real_open(self, *args, **kwargs)

    def _boom_collect(*args: object, **kwargs: object) -> list[str]:
        del args, kwargs
        raise ValueError("boom-collect")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", _boom_collect)
    monkeypatch.setattr(Path, "open", _torn_open)
    result = runner.invoke(app, _resume_file_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, OSError)
    assert fired == [True]
    assert len(stream_at_fault) == 1
    assert stream_at_fault[0] != _ROLLBACK_OLD_CLI_STREAM
    assert b"CollectReport" in stream_at_fault[0]
    assert b"::test_old" in stream_at_fault[0]
    assert (shard / "results.json").read_bytes() == prior_summary
    assert (shard / "report.jsonl").read_bytes() == _ROLLBACK_OLD_CLI_STREAM
    assert "could not be restored" not in result.output


def test_collection_failure_stream_rewrite_fault_restores_prior_stream(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 C3: a faulted collection stream rewrite restores the old stream.

    The seeder/rewrite raise escapes like C1; the ensure-mutated
    stream (old + CollectReport, rewrite never landed) rolls back to
    the planted old bytes.
    """
    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    save_run_state(state_file, _resume_legacy_state())
    (shard / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    prior_summary = (shard / "results.json").read_bytes()
    stream_at_fault: list[bytes] = []
    fired: list[bool] = []
    real_rewrite = test_cmd._write_report_jsonl_from_record_sources

    def _fault_rewrite(*args: object, **kwargs: object) -> bool:
        del args, kwargs
        stream_at_fault.append((shard / "report.jsonl").read_bytes())
        fired.append(True)
        raise OSError("039 C3: stream rewrite fault")

    def _boom_collect(*args: object, **kwargs: object) -> list[str]:
        del args, kwargs
        raise ValueError("boom-collect")

    del real_rewrite
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", _boom_collect)
    monkeypatch.setattr(test_cmd, "_write_report_jsonl_from_record_sources", _fault_rewrite)
    result = runner.invoke(app, _resume_file_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, OSError)
    assert fired == [True]
    assert len(stream_at_fault) == 1
    assert stream_at_fault[0].startswith(_ROLLBACK_OLD_CLI_STREAM)
    assert b"CollectReport" in stream_at_fault[0]
    assert (shard / "results.json").read_bytes() == prior_summary
    assert (shard / "report.jsonl").read_bytes() == _ROLLBACK_OLD_CLI_STREAM
    assert "could not be restored" not in result.output


_PUBLICATION_CLI_TYPED_PARTIAL = b'{"torn": "cli-typed", '


def test_collection_failure_value_error_summary_write_restores_prior_shard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 C-VE (typed RED): a mutating ValueError rolls the collection arm back.

    CLI-level through the real _persist_collection_failure handler path:
    the summary seam lands torn partial bytes, THEN raises ValueError;
    the ANY-fault transaction restores the pre-ensure bytes and the
    ORIGINAL fault re-raises raw (exit 1, identical to the OSError case).
    """
    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    save_run_state(state_file, _resume_legacy_state())
    (shard / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    prior_summary = (shard / "results.json").read_bytes()
    stream_at_fault: list[bytes] = []
    partial_at_fault: list[bytes] = []

    def _mutating_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        stream_at_fault.append((shard / "report.jsonl").read_bytes())
        path.write_bytes(_PUBLICATION_CLI_TYPED_PARTIAL)
        partial_at_fault.append(path.read_bytes())
        raise ValueError("039 C-VE: mutating collection summary fault")

    def _boom_collect(*args: object, **kwargs: object) -> list[str]:
        del args, kwargs
        raise ValueError("boom-collect")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", _boom_collect)
    monkeypatch.setattr(test_cmd, "write_isolated_json_report", _mutating_summary)
    result = runner.invoke(app, _resume_file_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 1, result.output
    assert type(result.exception) is ValueError
    assert "mutating collection summary fault" in str(result.exception)
    assert partial_at_fault == [_PUBLICATION_CLI_TYPED_PARTIAL]
    assert len(stream_at_fault) == 1
    assert stream_at_fault[0] != _ROLLBACK_OLD_CLI_STREAM
    assert b"CollectReport" in stream_at_fault[0]
    assert b"::test_old" in stream_at_fault[0]
    assert (shard / "results.json").read_bytes() == prior_summary
    assert (shard / "report.jsonl").read_bytes() == _ROLLBACK_OLD_CLI_STREAM
    assert "could not be restored" not in result.output


def test_collection_failure_counter_persistence_error_summary_write_restores_prior_shard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 C-CPE (typed RED): a mutating CounterPersistenceError rolls back.

    Collection-arm twin of C-VE for the counter-persistence fault
    class: partial bytes land first, then the typed fault; the arm
    restores the pre-ensure bytes and re-raises raw (exit 1, identical
    to the OSError case).
    """
    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    save_run_state(state_file, _resume_legacy_state())
    (shard / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    prior_summary = (shard / "results.json").read_bytes()
    stream_at_fault: list[bytes] = []
    partial_at_fault: list[bytes] = []

    def _mutating_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        stream_at_fault.append((shard / "report.jsonl").read_bytes())
        path.write_bytes(_PUBLICATION_CLI_TYPED_PARTIAL)
        partial_at_fault.append(path.read_bytes())
        raise CounterPersistenceError("039 C-CPE: mutating collection summary fault")

    def _boom_collect(*args: object, **kwargs: object) -> list[str]:
        del args, kwargs
        raise ValueError("boom-collect")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", _boom_collect)
    monkeypatch.setattr(test_cmd, "write_isolated_json_report", _mutating_summary)
    result = runner.invoke(app, _resume_file_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 1, result.output
    assert type(result.exception) is CounterPersistenceError
    assert "mutating collection summary fault" in str(result.exception)
    assert partial_at_fault == [_PUBLICATION_CLI_TYPED_PARTIAL]
    assert len(stream_at_fault) == 1
    assert stream_at_fault[0] != _ROLLBACK_OLD_CLI_STREAM
    assert b"CollectReport" in stream_at_fault[0]
    assert b"::test_old" in stream_at_fault[0]
    assert (shard / "results.json").read_bytes() == prior_summary
    assert (shard / "report.jsonl").read_bytes() == _ROLLBACK_OLD_CLI_STREAM
    assert "could not be restored" not in result.output


def _rollback_direct_early_kwargs(
    tmp_path: Path, results_path: Path, state_file: Path
) -> dict[str, Any]:
    """Direct-writer kwargs for a resume-with-priors early failure (039)."""
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    return {
        "output": "json",
        "output_file": str(results_path),
        "module": module,
        "status": "crashed",
        "legacy_returncode": -11,
        "observation": None,
        "case_selection": None,
        "preflight_evidence_path": None,
        "state_file": state_file,
        "prior_state": _resume_legacy_state(),
        "provenance": None,
        "retain": (True, b""),
        "refused_tail": None,
        "resume": True,
    }


def test_early_failure_helper_torn_write_restores_prior_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 E2 (unit RED): a torn helper write restores the prior summary.

    Direct _write_early_failure_results: the helper write lands a torn
    prefix then faults; post-fix the writer's pre-write snapshot
    restores the exact prior bytes (CLI form: E5).
    """
    results_path = tmp_path / "results.json"
    (tmp_path / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path.write_bytes(prior_summary)
    state_file = tmp_path / "state.json"
    fired: list[bool] = []

    def _torn_helper(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        path.write_bytes(b'{"tor')
        fired.append(True)
        raise OSError("039 E2: helper torn write")

    monkeypatch.setattr(test_cmd, "write_isolated_json_report", _torn_helper)
    console, _ = _rollback_string_console()
    with pytest.raises(OSError, match="helper torn write"):
        test_cmd._write_early_failure_results(
            **_rollback_direct_early_kwargs(tmp_path, results_path, state_file),
            console=console,
        )
    assert fired == [True]
    assert results_path.read_bytes() == prior_summary


def test_early_failure_second_write_fault_restores_prior_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 E3-raise (unit RED): a faulted second write restores priors.

    The helper lands, then the SECOND results.json write faults
    before writing: pre-fix the helper bytes remain WITHOUT
    incomplete=true (the crash report claims complete); post-fix the
    prior bytes are restored (CLI form: E6).
    """
    results_path = tmp_path / "results.json"
    (tmp_path / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path.write_bytes(prior_summary)
    state_file = tmp_path / "state.json"
    helper_at_fault: list[bytes] = []
    writes = {"count": 0}
    real_write_text = Path.write_text

    def _counting_write_text(self: Path, *args: object, **kwargs: object) -> int:
        if _is_temporary_of(self, results_path):
            writes["count"] += 1
            if writes["count"] == 2:
                helper_at_fault.append(results_path.read_bytes())
                raise OSError("039 E3: second write fault")
        return real_write_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "write_text", _counting_write_text)
    console, _ = _rollback_string_console()
    with pytest.raises(OSError, match="second write fault"):
        test_cmd._write_early_failure_results(
            **_rollback_direct_early_kwargs(tmp_path, results_path, state_file),
            console=console,
        )
    assert writes["count"] == 2
    assert len(helper_at_fault) == 1
    helper_payload = json.loads(helper_at_fault[0].decode("utf-8"))
    assert helper_payload["summary"].get("incomplete") is not True
    assert results_path.read_bytes() == prior_summary


def test_early_failure_second_write_torn_restores_prior_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 E3-torn (unit RED): a torn second write restores priors."""
    results_path = tmp_path / "results.json"
    (tmp_path / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path.write_bytes(prior_summary)
    state_file = tmp_path / "state.json"
    writes = {"count": 0}
    fired: list[bool] = []
    real_open = Path.open

    def _torn_second(self: Path, *args: object, **kwargs: object) -> Any:
        mode = args[0] if args else kwargs.get("mode", "")
        if _is_temporary_of(self, results_path) and ("w" in str(mode) or "+" in str(mode)):
            writes["count"] += 1
            if writes["count"] == 2:
                handle = real_open(self, *args, **kwargs)
                try:
                    handle.write('{"torn": "e3", ')
                    handle.flush()
                finally:
                    handle.close()
                fired.append(True)
                raise OSError("039 E3-torn: second write torn")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _torn_second)
    console, _ = _rollback_string_console()
    with pytest.raises(OSError, match="second write torn"):
        test_cmd._write_early_failure_results(
            **_rollback_direct_early_kwargs(tmp_path, results_path, state_file),
            console=console,
        )
    assert fired == [True]
    assert results_path.read_bytes() == prior_summary


def _resume_appending_crashed_preflight(
    evidence_path: Path, scope_line: bytes
) -> Callable[..., CapabilityManifest]:
    """Crashed preflight that appends one evidence scope mid-run (039 P8)."""

    def _stub(module_arg: object, **kwargs: object) -> CapabilityManifest:
        with open(evidence_path, "ab") as handle:
            handle.write(scope_line)
        return _crashed_preflight(module_arg, **kwargs)

    return _stub


def test_manifest_crash_denied_summary_write_restores_prior_stream_and_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 E5 (receipt): retention + torn helper write restores both.

    CLI manifest-path (P8): the crashed preflight's scope is RETAINED
    into the stream before the summary write; the torn helper write
    then rolls BOTH stream and summary back to the planted old bytes.
    A summary-only restore cannot repair this shape.
    """
    from pkcs11_check.core.preflight import preflight_evidence_path_for_state

    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    save_run_state(state_file, _resume_legacy_state())
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path = shard / "results.json"
    results_path.write_bytes(prior_summary)
    (shard / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    evidence_path = preflight_evidence_path_for_state(state_file)
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    scope_line = b'{"$report_type": "SessionStart", "039": "retained-scope"}\n'
    stream_at_fault: list[bytes] = []
    fired: list[bool] = []

    def _torn_helper(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        stream_at_fault.append((shard / "report.jsonl").read_bytes())
        path.write_bytes(b'{"tor')
        fired.append(True)
        raise OSError("039 E5: helper torn write")

    monkeypatch.setattr(
        test_cmd,
        "run_preflight_subprocess",
        _resume_appending_crashed_preflight(evidence_path, scope_line),
    )
    monkeypatch.setattr(test_cmd, "write_isolated_json_report", _torn_helper)
    result = runner.invoke(app, _resume_file_argv(module, shard, state_file, None))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, OSError)
    assert fired == [True]
    assert len(stream_at_fault) == 1
    assert stream_at_fault[0] != _ROLLBACK_OLD_CLI_STREAM
    assert scope_line in stream_at_fault[0]
    assert results_path.read_bytes() == prior_summary
    assert (shard / "report.jsonl").read_bytes() == _ROLLBACK_OLD_CLI_STREAM
    assert "could not be restored" not in result.output
    assert "preflight counter evidence not retained" not in result.output


def test_manifest_crash_second_write_fault_restores_prior_stream_and_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 E6: retention + second-write fault restores both (CLI arm)."""
    from pkcs11_check.core.preflight import preflight_evidence_path_for_state

    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    save_run_state(state_file, _resume_legacy_state())
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path = shard / "results.json"
    results_path.write_bytes(prior_summary)
    (shard / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    evidence_path = preflight_evidence_path_for_state(state_file)
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    scope_line = b'{"$report_type": "SessionStart", "039": "retained-scope"}\n'
    writes = {"count": 0}
    stream_at_fault: list[bytes] = []
    real_write_text = Path.write_text

    def _counting_write_text(self: Path, *args: object, **kwargs: object) -> int:
        if _is_temporary_of(self, results_path):
            writes["count"] += 1
            if writes["count"] == 2:
                stream_at_fault.append((shard / "report.jsonl").read_bytes())
                raise OSError("039 E6: second write fault")
        return real_write_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(
        test_cmd,
        "run_preflight_subprocess",
        _resume_appending_crashed_preflight(evidence_path, scope_line),
    )
    monkeypatch.setattr(Path, "write_text", _counting_write_text)
    result = runner.invoke(app, _resume_file_argv(module, shard, state_file, None))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, OSError)
    assert writes["count"] == 2
    assert len(stream_at_fault) == 1
    assert scope_line in stream_at_fault[0]
    assert results_path.read_bytes() == prior_summary
    assert (shard / "report.jsonl").read_bytes() == _ROLLBACK_OLD_CLI_STREAM
    assert "could not be restored" not in result.output
    assert "preflight counter evidence not retained" not in result.output


def test_manifest_crash_value_error_summary_write_restores_prior_stream_and_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 E-VE (typed RED): a mutating ValueError rolls the early arm back.

    CLI manifest-path (P8): the crashed preflight's scope is RETAINED
    into the stream, then the helper lands torn partial bytes and
    raises ValueError; the ANY-fault transaction restores BOTH stream
    and summary, and the ORIGINAL fault re-raises raw (exit 1,
    identical to the OSError case).
    """
    from pkcs11_check.core.preflight import preflight_evidence_path_for_state

    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    save_run_state(state_file, _resume_legacy_state())
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path = shard / "results.json"
    results_path.write_bytes(prior_summary)
    (shard / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    evidence_path = preflight_evidence_path_for_state(state_file)
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    scope_line = b'{"$report_type": "SessionStart", "039": "retained-scope"}\n'
    stream_at_fault: list[bytes] = []
    partial_at_fault: list[bytes] = []
    fired: list[bool] = []

    def _mutating_helper(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        stream_at_fault.append((shard / "report.jsonl").read_bytes())
        path.write_bytes(_PUBLICATION_CLI_TYPED_PARTIAL)
        partial_at_fault.append(path.read_bytes())
        fired.append(True)
        raise ValueError("039 E-VE: mutating helper fault")

    monkeypatch.setattr(
        test_cmd,
        "run_preflight_subprocess",
        _resume_appending_crashed_preflight(evidence_path, scope_line),
    )
    monkeypatch.setattr(test_cmd, "write_isolated_json_report", _mutating_helper)
    result = runner.invoke(app, _resume_file_argv(module, shard, state_file, None))

    assert result.exit_code == 1, result.output
    assert type(result.exception) is ValueError
    assert "mutating helper fault" in str(result.exception)
    assert fired == [True]
    assert partial_at_fault == [_PUBLICATION_CLI_TYPED_PARTIAL]
    assert len(stream_at_fault) == 1
    assert stream_at_fault[0] != _ROLLBACK_OLD_CLI_STREAM
    assert scope_line in stream_at_fault[0]
    assert results_path.read_bytes() == prior_summary
    assert (shard / "report.jsonl").read_bytes() == _ROLLBACK_OLD_CLI_STREAM
    assert "could not be restored" not in result.output
    assert "preflight counter evidence not retained" not in result.output


def test_manifest_crash_counter_persistence_error_summary_write_restores_prior_stream(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 E-CPE (typed RED): a mutating CounterPersistenceError rolls back.

    Early-arm twin of E-VE for the counter-persistence fault class:
    retention lands, then the helper mutates and raises; the arm
    restores BOTH stream and summary and re-raises raw (exit 1,
    identical to the OSError case).
    """
    from pkcs11_check.core.preflight import preflight_evidence_path_for_state

    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"
    save_run_state(state_file, _resume_legacy_state())
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path = shard / "results.json"
    results_path.write_bytes(prior_summary)
    (shard / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    evidence_path = preflight_evidence_path_for_state(state_file)
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    scope_line = b'{"$report_type": "SessionStart", "039": "retained-scope"}\n'
    stream_at_fault: list[bytes] = []
    partial_at_fault: list[bytes] = []
    fired: list[bool] = []

    def _mutating_helper(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        stream_at_fault.append((shard / "report.jsonl").read_bytes())
        path.write_bytes(_PUBLICATION_CLI_TYPED_PARTIAL)
        partial_at_fault.append(path.read_bytes())
        fired.append(True)
        raise CounterPersistenceError("039 E-CPE: mutating helper fault")

    monkeypatch.setattr(
        test_cmd,
        "run_preflight_subprocess",
        _resume_appending_crashed_preflight(evidence_path, scope_line),
    )
    monkeypatch.setattr(test_cmd, "write_isolated_json_report", _mutating_helper)
    result = runner.invoke(app, _resume_file_argv(module, shard, state_file, None))

    assert result.exit_code == 1, result.output
    assert type(result.exception) is CounterPersistenceError
    assert "mutating helper fault" in str(result.exception)
    assert fired == [True]
    assert partial_at_fault == [_PUBLICATION_CLI_TYPED_PARTIAL]
    assert len(stream_at_fault) == 1
    assert stream_at_fault[0] != _ROLLBACK_OLD_CLI_STREAM
    assert scope_line in stream_at_fault[0]
    assert results_path.read_bytes() == prior_summary
    assert (shard / "report.jsonl").read_bytes() == _ROLLBACK_OLD_CLI_STREAM
    assert "could not be restored" not in result.output
    assert "preflight counter evidence not retained" not in result.output


def test_cli_runner_torn_summary_write_restores_prior_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 CLI pin (RED): a mutating-but-failed publication restores.

    The runner stub mutates results.json (torn bytes) then raises
    WITHOUT firing the commit callback; the staged manifest must be
    restored to the prior bytes. Pre-fix the (mtime, ino) inference
    false-commits on the mutation and keeps the staged manifest.
    """
    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    prior_selection = (shard / "selection.json").read_bytes()

    def _torn_raising_runner(*args: object, **kwargs: object) -> int:
        (shard / "results.json").write_bytes(b'{"torn": "summary", ')
        # Notably: never fires on_summary_saved (failed publication).
        del args, kwargs
        raise ValueError("boom")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _torn_raising_runner)
    result = runner.invoke(app, _gx2r_refusal_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 2, result.output
    assert "boom" in result.output
    assert (shard / "results.json").read_bytes() == b'{"torn": "summary", '
    assert (shard / "selection.json").read_bytes() == prior_selection


def test_cli_aliased_summary_failure_restores_exact_pre_run_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 ALIAS-SEL (RED): an aliased summary failure restores pre-run bytes.

    KX2 alias (summary requested AT selection.json): the CLI stages the
    incoming manifest over the pre-run summary bytes, the runner's
    publication fails after mutating the alias, and the CLI outer
    restore must win with the EXACT pre-run bytes. Pre-fix the
    mutation false-commits and the staged bytes stay.
    """
    from pkcs11_check.core.merge import _load_shard_payload

    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    pre_run = (json.dumps({"summary": {"total": 1, "passed": 1}, "units": []}) + "\n").encode(
        "utf-8"
    )
    (shard / "results.json").unlink()
    (shard / "selection.json").write_bytes(pre_run)
    pre_warnings: list[str] = []
    try:
        _load_shard_payload(shard, pre_warnings)
        pre_error: str | None = None
    except ValueError as exc:
        pre_error = str(exc)
    assert pre_error is not None and "missing required keys" in pre_error
    alias_argv = _gx2r_refusal_argv(module, shard, state_file, manifest_b)
    alias_argv[alias_argv.index("--output-file") + 1] = str(shard / "selection.json")

    def _rollback_to_staged_runner(*args: object, **kwargs: object) -> int:
        # Simulate the repaired runner: its snapshot captured the
        # CLI-staged manifest bytes, so its rollback re-states them
        # (a mutation all the same), then it raises unfired.
        staged = (shard / "selection.json").read_bytes()
        assert staged != pre_run
        (shard / "selection.json").write_bytes(staged)
        del args, kwargs
        raise ValueError("boom")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _rollback_to_staged_runner)
    result = runner.invoke(app, alias_argv)

    assert result.exit_code == 2, result.output
    assert (shard / "selection.json").read_bytes() == pre_run
    post_warnings: list[str] = []
    try:
        _load_shard_payload(shard, post_warnings)
        post_error: str | None = None
    except ValueError as exc:
        post_error = str(exc)
    assert post_error == pre_error


def test_early_failure_helper_denied_write_leaves_priors_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 E1 (control): a denied helper write lands nothing (both revisions)."""
    results_path = tmp_path / "results.json"
    (tmp_path / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path.write_bytes(prior_summary)
    state_file = tmp_path / "state.json"
    fired: list[bool] = []

    def _denied_helper(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del path, args, kwargs
        fired.append(True)
        raise PermissionError("039 E1: helper denied")

    monkeypatch.setattr(test_cmd, "write_isolated_json_report", _denied_helper)
    console, output = _rollback_string_console()
    with pytest.raises(PermissionError, match="helper denied"):
        test_cmd._write_early_failure_results(
            **_rollback_direct_early_kwargs(tmp_path, results_path, state_file),
            console=console,
        )
    assert fired == [True]
    assert results_path.read_bytes() == prior_summary
    assert "could not be restored" not in output.getvalue()


def test_early_failure_junit_fault_after_summary_keeps_new_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 E4 (control): JUnit-after-summary fault keeps the summary (raw)."""
    results_path = tmp_path / "results.json"
    (tmp_path / "report.jsonl").write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path.write_bytes(prior_summary)
    state_file = tmp_path / "state.json"
    junit_file = str(tmp_path / "early.xml")
    fired: list[bool] = []
    committed: list[bool] = []

    def _fault_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise OSError("039 E4: junit write fault")

    monkeypatch.setattr(test_cmd, "write_junit_from_results_payload", _fault_junit)
    console, _ = _rollback_string_console()
    with pytest.raises(OSError, match="junit write fault") as excinfo:
        test_cmd._write_early_failure_results(
            **_rollback_direct_early_kwargs(tmp_path, results_path, state_file),
            console=console,
            junit_file=junit_file,
            on_summary_saved=lambda: committed.append(True),
        )
    assert type(excinfo.value) is OSError
    assert fired == [True]
    assert committed == [True]
    payload = json.loads(results_path.read_bytes().decode("utf-8"))
    assert payload["summary"]["incomplete"] is True
    assert results_path.read_bytes() != prior_summary
    assert not (tmp_path / "early.xml").exists()


def test_retain_evidence_append_fault_warns_and_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 E7 (control): a retention fault warns (plumbing, never silent)."""
    del monkeypatch
    blocker = tmp_path / "blocker"
    blocker.write_text("not a dir", encoding="utf-8")
    evidence_path = tmp_path / "evidence.jsonl"
    blob = b'{"$report_type": "SessionStart"}\n'
    evidence_path.write_bytes(blob)
    console, output = _rollback_string_console()
    ok, kept = test_cmd._retain_early_failure_evidence(
        output="json",
        output_file=str(blocker / "results.json"),
        preflight_evidence_path=evidence_path,
        console=console,
        prior_state=_resume_legacy_state(),
        pre_size=None,
    )
    assert ok is False
    assert kept == blob
    assert "preflight counter evidence not retained" in output.getvalue()


def test_early_failure_refused_summary_fault_leaves_canonical_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 ER1-summary (control): refused-path faults never touch canonical."""
    results_path = tmp_path / "results.json"
    prior_summary = b'{"summary": "provider-a"}\n'
    results_path.write_bytes(prior_summary)
    state_file = tmp_path / "state.json"
    fired: list[bool] = []

    def _denied_helper(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del path, args, kwargs
        fired.append(True)
        raise PermissionError("039 ER1: refused summary denied")

    monkeypatch.setattr(test_cmd, "write_isolated_json_report", _denied_helper)
    console, _ = _rollback_string_console()
    kwargs = _rollback_direct_early_kwargs(tmp_path, results_path, state_file)
    kwargs["refused_tail"] = b"quarantined-scope\n"
    kwargs["prior_state"] = None
    with pytest.raises(PermissionError, match="refused summary denied"):
        test_cmd._write_early_failure_results(**kwargs, console=console)
    assert fired == [True]
    assert results_path.read_bytes() == prior_summary
    assert not (tmp_path / "results.refused.json").exists()


def test_early_failure_refused_junit_fault_never_commits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 ER1-junit (control): the separate refused report never commits."""
    results_path = tmp_path / "results.json"
    prior_summary = b'{"summary": "provider-a"}\n'
    results_path.write_bytes(prior_summary)
    state_file = tmp_path / "state.json"
    junit_file = str(tmp_path / "early.xml")
    fired: list[bool] = []
    committed: list[bool] = []

    def _fault_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise OSError("039 ER1: refused junit fault")

    monkeypatch.setattr(test_cmd, "write_junit_from_results_payload", _fault_junit)
    console, _ = _rollback_string_console()
    kwargs = _rollback_direct_early_kwargs(tmp_path, results_path, state_file)
    kwargs["refused_tail"] = b"quarantined-scope\n"
    kwargs["prior_state"] = None
    with pytest.raises(OSError, match="refused junit fault"):
        test_cmd._write_early_failure_results(
            **kwargs,
            console=console,
            junit_file=junit_file,
            on_summary_saved=lambda: committed.append(True),
        )
    assert fired == [True]
    assert committed == []
    assert results_path.read_bytes() == prior_summary
    assert (tmp_path / "results.refused.json").exists()
    assert not (tmp_path / "early.refused.xml").exists()


def _rollback_direct_persist_kwargs(
    state_file: Path, report_config: IsolatedReportConfig, module: Path, console: Any
) -> dict[str, Any]:
    """Direct _persist_collection_failure kwargs (039 collection controls)."""
    return {
        "diagnostic": "boom-collect",
        "state_file": state_file,
        "report_config": report_config,
        "resume": True,
        "provenance": {},
        "module": module,
        "console": console,
    }


def test_collection_ensure_sidecar_fault_lands_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 CE1 (control): the FIRST ensure write fault lands nothing."""
    from pkcs11_check.core.collection_errors import collection_failure_sidecar_path

    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = tmp_path / "state.json"
    save_run_state(state_file, _resume_legacy_state())
    results_path = tmp_path / "results.json"
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path.write_bytes(prior_summary)
    report_jsonl_path = tmp_path / "report.jsonl"
    report_jsonl_path.write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    calls: list[Path] = []

    def _fault_first_ensure(path: Path, *args: object, **kwargs: object) -> bool:
        del args, kwargs
        calls.append(path)
        raise OSError("039 CE1: sidecar ensure fault")

    monkeypatch.setattr(test_cmd, "ensure_failed_collection_report", _fault_first_ensure)
    console, _ = _rollback_string_console()
    with pytest.raises(OSError, match="sidecar ensure fault"):
        test_cmd._persist_collection_failure(
            **_rollback_direct_persist_kwargs(
                state_file,
                IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
                module,
                console,
            )
        )
    assert calls == [collection_failure_sidecar_path(state_file)]
    assert not collection_failure_sidecar_path(state_file).exists()
    assert list(state_file.parent.glob("*.tmp*")) == []
    assert results_path.read_bytes() == prior_summary
    assert report_jsonl_path.read_bytes() == _ROLLBACK_OLD_CLI_STREAM


def test_collection_ensure_stream_fault_keeps_sidecar_new_stream_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 CE2 (control): sidecar-first order (sidecar lands, stream intact)."""
    from pkcs11_check.core.collection_errors import collection_failure_sidecar_path

    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = tmp_path / "state.json"
    save_run_state(state_file, _resume_legacy_state())
    results_path = tmp_path / "results.json"
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path.write_bytes(prior_summary)
    report_jsonl_path = tmp_path / "report.jsonl"
    report_jsonl_path.write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    calls: list[Path] = []
    real_ensure = test_cmd.ensure_failed_collection_report

    def _fault_second_ensure(path: Path, *args: object, **kwargs: object) -> bool:
        calls.append(path)
        if len(calls) == 2:
            raise OSError("039 CE2: stream ensure fault")
        return real_ensure(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(test_cmd, "ensure_failed_collection_report", _fault_second_ensure)
    console, _ = _rollback_string_console()
    with pytest.raises(OSError, match="stream ensure fault"):
        test_cmd._persist_collection_failure(
            **_rollback_direct_persist_kwargs(
                state_file,
                IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
                module,
                console,
            )
        )
    sidecar = collection_failure_sidecar_path(state_file)
    assert calls == [sidecar, report_jsonl_path]
    assert b"CollectReport" in sidecar.read_bytes()
    assert report_jsonl_path.read_bytes() == _ROLLBACK_OLD_CLI_STREAM
    assert results_path.read_bytes() == prior_summary


def _resume_foreign_state(tmp_path: Path, state_file: Path) -> tuple[Path, Path]:
    """Save a module-A state; return (module_a, module_b) (039 refused)."""
    from pkcs11_check.core.file_runner import _path_snapshot

    module_a = tmp_path / "a.so"
    module_a.write_bytes(b"provider-a-bytes")
    module_b = tmp_path / "b.so"
    module_b.write_bytes(b"provider-b-bytes")
    save_run_state(
        state_file,
        FileRunState(
            units=["a.py"],
            fingerprint="prior",
            results=[FileRunResult("a.py", "passed", 0, 0.1)],
            module_snapshot=_path_snapshot(str(module_a)),
        ),
    )
    return module_a, module_b


def test_collection_refused_summary_fault_lands_nothing_canonical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 CR1 (control): refused-path summary faults land nothing."""
    state_file = tmp_path / "state.json"
    _, module_b = _resume_foreign_state(tmp_path, state_file)
    results_path = tmp_path / "results.json"
    prior_summary = b'{"summary": "provider-a"}\n'
    results_path.write_bytes(prior_summary)
    fired: list[bool] = []

    def _denied_summary(path: Path, *args: object, **kwargs: object) -> dict[str, Any]:
        del path, args, kwargs
        fired.append(True)
        raise PermissionError("039 CR1: refused summary denied")

    monkeypatch.setattr(test_cmd, "write_isolated_json_report", _denied_summary)
    console, _ = _rollback_string_console()
    with pytest.raises(PermissionError, match="refused summary denied"):
        test_cmd._persist_collection_failure(
            **_rollback_direct_persist_kwargs(
                state_file,
                IsolatedReportConfig("json", results_path, jsonl_path=tmp_path / "report.jsonl"),
                module_b,
                console,
            )
        )
    assert fired == [True]
    assert results_path.read_bytes() == prior_summary
    assert not (tmp_path / "results.refused.json").exists()
    assert not (tmp_path / "report.jsonl").exists()


def test_collection_refused_junit_fault_keeps_separate_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 CR2 (control): refused-path JUnit faults keep the separate report."""
    state_file = tmp_path / "state.json"
    _, module_b = _resume_foreign_state(tmp_path, state_file)
    results_path = tmp_path / "results.json"
    prior_summary = b'{"summary": "provider-a"}\n'
    results_path.write_bytes(prior_summary)
    junit_path = tmp_path / "collection.xml"
    fired: list[bool] = []

    def _fault_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise OSError("039 CR2: refused junit fault")

    monkeypatch.setattr(test_cmd, "write_junit_from_results_payload", _fault_junit)
    console, _ = _rollback_string_console()
    with pytest.raises(OSError, match="refused junit fault"):
        test_cmd._persist_collection_failure(
            **_rollback_direct_persist_kwargs(
                state_file,
                IsolatedReportConfig(
                    "json",
                    results_path,
                    jsonl_path=tmp_path / "report.jsonl",
                    junit_path=junit_path,
                ),
                module_b,
                console,
            )
        )
    assert fired == [True]
    assert results_path.read_bytes() == prior_summary
    assert (tmp_path / "results.refused.json").exists()
    assert not (tmp_path / "collection.refused.xml").exists()


def test_collection_quality_fault_after_commit_keeps_new_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 CQ1 (control): post-commit quality faults keep the summary."""
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = tmp_path / "state.json"
    save_run_state(state_file, _resume_legacy_state())
    results_path = tmp_path / "results.json"
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path.write_bytes(prior_summary)
    report_jsonl_path = tmp_path / "report.jsonl"
    report_jsonl_path.write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    fired: list[bool] = []

    def _fault_quality(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise OSError("039 CQ1: quality write fault")

    monkeypatch.setattr(test_cmd, "write_quality_json_report", _fault_quality)
    console, _ = _rollback_string_console()
    with pytest.raises(OSError, match="quality write fault") as excinfo:
        test_cmd._persist_collection_failure(
            **_rollback_direct_persist_kwargs(
                state_file,
                IsolatedReportConfig("json", results_path, jsonl_path=report_jsonl_path),
                module,
                console,
            )
        )
    assert type(excinfo.value) is OSError
    assert fired == [True]
    payload = json.loads(results_path.read_bytes().decode("utf-8"))
    assert payload["summary"]["incomplete"] is True
    assert results_path.read_bytes() != prior_summary


def test_collection_junit_fault_after_commit_keeps_new_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 CC-J1 (control): canonical JUnit faults keep the summary (raw)."""
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = tmp_path / "state.json"
    save_run_state(state_file, _resume_legacy_state())
    results_path = tmp_path / "results.json"
    prior_summary = b'{"summary": {"total": 1, "passed": 1}, "units": []}\n'
    results_path.write_bytes(prior_summary)
    report_jsonl_path = tmp_path / "report.jsonl"
    report_jsonl_path.write_bytes(_ROLLBACK_OLD_CLI_STREAM)
    junit_path = tmp_path / "collection.xml"
    fired: list[bool] = []
    committed: list[bool] = []

    def _fault_junit(*args: object, **kwargs: object) -> None:
        del args, kwargs
        fired.append(True)
        raise OSError("039 CC-J1: junit write fault")

    monkeypatch.setattr(test_cmd, "write_junit_from_results_payload", _fault_junit)
    console, _ = _rollback_string_console()
    with pytest.raises(OSError, match="junit write fault") as excinfo:
        test_cmd._persist_collection_failure(
            **_rollback_direct_persist_kwargs(
                state_file,
                IsolatedReportConfig(
                    "json",
                    results_path,
                    jsonl_path=report_jsonl_path,
                    junit_path=junit_path,
                ),
                module,
                console,
            ),
            on_summary_saved=lambda: committed.append(True),
        )
    assert type(excinfo.value) is OSError
    assert fired == [True]
    assert committed == [True]
    assert results_path.read_bytes() != prior_summary
    assert not junit_path.exists()


def test_cli_runner_secondary_failure_after_commit_keeps_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 secondary-after-publication (control): commit survives secondaries.

    The runner stub writes a durable summary, fires the commit callback
    where the tree passes one, then raises the post-commit secondary
    fault RAW: the manifest stays committed on both revisions (pre-fix
    the inference commits on the mutation; post-fix the callback does).
    """
    from pkcs11_check.core.test_selection import load_case_selection

    shard, module, state_file, manifest_b = _gx2r_prior_shard(tmp_path, with_manifest=True)
    selection_b = load_case_selection(manifest_b)
    expected = (selection_b.canonical_json() + "\n").encode("utf-8")
    written = (
        json.dumps({"summary": {"total": 1}, "selection": selection_b.to_dict()}) + "\n"
    ).encode("utf-8")

    def _durable_then_fault(*args: object, **kwargs: object) -> int:
        del args
        (shard / "results.json").write_bytes(written)
        callback = kwargs.get("on_summary_saved")
        if callback is not None:
            callback()
        raise OSError("039 secondary: quality write fault")

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _durable_then_fault)
    result = runner.invoke(app, _gx2r_refusal_argv(module, shard, state_file, manifest_b))

    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, OSError)
    assert (shard / "results.json").read_bytes() == written
    assert (shard / "selection.json").read_bytes() == expected


def test_cli_runner_typed_publication_fault_routing_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 X-ROUT (control): typed runner faults route identically (exit 2).

    A fresh-run FileNotFoundError publication fault arrives wrapped
    (PublicationError-from-FNF, unwrapped at the call site) and
    surfaces exit 2 + `Error:` + the message. Pins the dropped 2->1
    delta stays dropped.
    """
    from pkcs11_check.core.test_selection import get_testcases_root

    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _fnf_runner(*args: object, **kwargs: object) -> int:
        del args, kwargs
        fault = FileNotFoundError(2, "No such file or directory", str(shard / "results.json"))
        raise PublicationError(fault, arm="final-reports", committed=False, restored=()) from fault

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _fnf_runner)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(shard / "results.json"),
            "--state-file",
            str(state_file),
            "--selection-manifest",
            str(manifest_b),
            "--isolation",
            "file",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 2, result.output
    assert "Error:" in result.output
    assert "No such file or directory" in result.output


def test_cli_runner_value_error_publication_fault_routing_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 X-ROUT-VE (control): a wrapped ValueError routes exit 2 + Error:.

    Fresh-run PublicationError-from-ValueError unwraps at the call site
    and routes exactly like the raw fault (exit 2 + `Error:` + the
    message), identical to the X-ROUT FNF row per the typed matrix.
    """
    from pkcs11_check.core.test_selection import get_testcases_root

    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _ve_runner(*args: object, **kwargs: object) -> int:
        del args, kwargs
        fault = ValueError("039 X-ROUT-VE: mutating summary fault")
        raise PublicationError(fault, arm="final-reports", committed=False, restored=()) from fault

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _ve_runner)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(shard / "results.json"),
            "--state-file",
            str(state_file),
            "--selection-manifest",
            str(manifest_b),
            "--isolation",
            "file",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 2, result.output
    assert "Error:" in result.output
    assert "039 X-ROUT-VE: mutating summary fault" in result.output


def test_cli_runner_counter_persistence_error_publication_fault_routing_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """039 X-ROUT-CPE (control): a wrapped CounterPersistenceError routes 2.

    Fresh-run PublicationError-from-CounterPersistenceError unwraps at
    the call site and routes exactly like the raw fault (exit 2 +
    `Error:` + the message), identical to the X-ROUT FNF row per the
    typed matrix.
    """
    from pkcs11_check.core.test_selection import get_testcases_root

    manifest_b = _write_single_case_manifest(
        tmp_path, "manifest-b.json", "test_encrypt.py::test_beta"
    )
    shard = tmp_path / "shard"
    shard.mkdir(parents=True, exist_ok=True)
    module = tmp_path / "dummy.so"
    module.write_bytes(b"provider-bytes")
    state_file = shard / "state.json"

    def _cpe_runner(*args: object, **kwargs: object) -> int:
        del args, kwargs
        fault = CounterPersistenceError("039 X-ROUT-CPE: mutating summary fault")
        raise PublicationError(fault, arm="final-reports", committed=False, restored=()) from fault

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", _cpe_runner)
    target = str(get_testcases_root() / "test_encrypt.py")
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--output",
            "json",
            "--output-file",
            str(shard / "results.json"),
            "--state-file",
            str(state_file),
            "--selection-manifest",
            str(manifest_b),
            "--isolation",
            "file",
            "--ignore-disabled-tests",
            target,
        ],
    )

    assert result.exit_code == 2, result.output
    assert "Error:" in result.output
    assert "039 X-ROUT-CPE: mutating summary fault" in result.output
