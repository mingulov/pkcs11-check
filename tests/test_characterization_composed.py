"""Routing and retained cleanup on synthetic native evidence; never load a module."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli.app import app


@pytest.mark.parametrize(
    "tail",
    [
        ["--list", "evidence-that-must-not-be-opened.json"],
        ["--module", "never-load.so", "--demo"],
        ["--list", "--output", "json"],
        ["--demo", "--slot", "0"],
        ["--interface", "auto"],
    ],
)
def test_mixed_modes_stop_before_collection_or_evidence(tail: list[str]) -> None:
    with (
        patch("pkcs11_check.cli.characterize_native._discover") as discover,
        patch("pkcs11_check.cli.characterize_native._native") as native,
        patch("pkcs11_check.cli.characterize_cmd.load_inputs") as load_inputs,
    ):
        result = CliRunner().invoke(app, ["characterize", *tail])
    assert result.exit_code == 2, (tail, result.output, result.exception)
    discover.assert_not_called()
    native.assert_not_called()
    load_inputs.assert_not_called()


def test_saved_demo_never_collects_native_tests() -> None:
    with patch("pkcs11_check.cli.characterize_native._discover") as discover:
        result = CliRunner().invoke(app, ["characterize", "--demo", "--output", "json"])
    assert result.exit_code == 0, (result.output, result.exception)
    assert isinstance(json.loads(result.output), dict)
    discover.assert_not_called()


def test_native_cleanup_failure_is_not_erased_by_passing_phases(tmp_path: Path) -> None:
    from pkcs11_check.cli import characterize_native as command
    from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified

    node = "probe_public_digest.py::test_sha256_abc_single"
    native = command._native
    run = tmp_path / "run"

    def synthesize_or_export(args: list[str]) -> int:
        if args[0] != "test":
            return native(args)
        phases = [
            {
                "$report_type": "TestReport",
                "nodeid": node,
                "when": p,
                "outcome": "passed",
                "duration": 0.0,
            }
            for p in ("setup", "call", "teardown")
        ]
        rows = [
            {
                "kind": "fixture_cleanup",
                "operation": "close_session",
                "fixture": "p11_public_raw_session",
                "outcome": outcome,
                "rv": rv,
                "parent_nodeid": node,
                "phase": "teardown",
                "item_seq": i,
                "error": "private fixture diagnostic that must not be printed",
            }
            for i, (rv, outcome) in enumerate([(48, "error"), (0, "ok")], 1)
        ]
        phases[-1]["user_properties"] = [["pkcs11_process_observations", rows]]
        events = [
            {"$report_type": "SessionStart"},
            *phases,
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ]
        report = run / "report.jsonl"
        report.write_text("".join(json.dumps(e) + "\n" for e in events))
        postprocess_jsonl_to_unified(report, run / "results.json", run={"isolation": "none"})
        return 0

    with (
        patch.object(command, "_discover", return_value=[("Known public digest", node)]),
        patch.object(command, "_native", side_effect=synthesize_or_export),
    ):
        result = CliRunner().invoke(
            app, ["characterize", "--module", "inert.so", "--run-dir", str(run)]
        )
    assert result.exit_code == 2, (result.output, result.exception)
    assert "Recorded evidence held" in result.output and "cleanup problem" in result.output
    assert "call passed" in result.output and "teardown passed" in result.output
    assert "private fixture diagnostic" not in result.output
