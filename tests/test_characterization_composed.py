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


@pytest.mark.parametrize("native_exit", [0, 7])
def test_native_cleanup_failure_is_not_erased_by_passing_phases(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], native_exit: int
) -> None:
    from pkcs11_check.cli import characterize_native as command
    from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
    from pkcs11_check.report.__main__ import main as reporter

    node = "testcases/characterization/probe_public_digest.py::test_sha256_abc_single"
    original = b""
    run = tmp_path / "run"

    def synthesize(args: list[str]) -> int:
        nonlocal original
        assert args[0] == "test"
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
        phases[1]["user_properties"] = [
            [
                "pkcs11_characterization_v2",
                {
                    "operation": "C_Digest",
                    "mechanism": "CKM_SHA256",
                    "parameters": {"message_length": 3},
                    "ckr": 0,
                    "behavior": "returned",
                    "oracle": {"id": "public_sha_abc", "comparison": "match"},
                    "context": {
                        "profile": "common",
                        "fixture": "public_serial_session",
                        "call_shape": "single",
                    },
                },
            ]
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
            {"$report_type": "SessionFinish", "exitstatus": native_exit},
        ]
        report = run / "report.jsonl"
        original = "".join(json.dumps(e) + "\n" for e in events).encode()
        report.write_bytes(original)
        postprocess_jsonl_to_unified(report, run / "results.json", run={"isolation": "none"})
        return native_exit

    with (
        patch.object(command, "_discover", return_value=[("Known public digest", node)]),
        patch.object(command, "_native", side_effect=synthesize),
    ):
        result = CliRunner().invoke(
            app, ["characterize", "--module", "inert.so", "--run-dir", str(run)]
        )
    assert result.exit_code == native_exit, (result.output, result.exception)
    raw = run / "report.jsonl"
    assert raw.read_bytes() == original
    assert "private fixture diagnostic" not in result.output

    assert reporter(["characterize", "--report", str(raw), "--json"]) == 0
    output = capsys.readouterr().out
    (attempt,) = json.loads(output)["profiles"]["profile"]["attempts"]
    assert attempt["collection"] == "passed"
    assert attempt["phases"] == {"setup": "passed", "call": "passed", "teardown": "passed"}
    assert attempt["observations"][0]["oracle"]["comparison"] == "match"
    assert attempt["cleanup"] == [
        {"operation": "close_session", "ckr": 48, "outcome": "error"},
        {"operation": "close_session", "ckr": 0, "outcome": "ok"},
    ]
    assert "private fixture diagnostic" not in output
