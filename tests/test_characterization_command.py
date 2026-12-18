"""Tests of the product CLI; no provider execution."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli.app import app


def test_preview_is_provider_free() -> None:
    with (
        patch(
            "pkcs11_check.cli.characterize_native._discover",
            return_value=[
                (
                    "One-shot",
                    "testcases/characterization/probe_public_digest.py::test_sha256_abc_single",
                ),
            ],
        ),
        patch("pkcs11_check.cli.characterize_native._native") as native,
    ):
        r = CliRunner().invoke(app, ["characterize", "--list"])
    assert r.exit_code == 0, r.output
    assert "One-shot" in r.output and "test_sha256_abc_single" in r.output
    native.assert_not_called()


def test_no_results_preserves_native_failure(tmp_path: Path) -> None:
    node = "testcases/characterization/probe_public_digest.py::test_sha256_abc_single"
    with (
        patch("pkcs11_check.cli.characterize_native._discover", return_value=[("One-shot", node)]),
        patch("pkcs11_check.cli.characterize_native._native", return_value=3) as native,
    ):
        r = CliRunner().invoke(
            app, ["characterize", "--module", "absent.so", "--run-dir", str(tmp_path / "run")]
        )
    assert r.exit_code == 3, (r.output, r.exception)
    args = native.call_args[0][0]
    assert args[0] == "test" and any(
        arg.endswith("characterization/probe_public_digest.py") for arg in args
    )
    assert args[args.index("--pin") + 1] == args[args.index("--so-pin") + 1] == ""
    assert "--wrap-key-value" not in args
    assert "No native results" in r.output and "assumed" in r.output
    assert "Collection: failed; feature: inconclusive" in r.output


def test_used_directory_is_never_overwritten(tmp_path: Path) -> None:
    with (
        patch("pkcs11_check.cli.characterize_native._discover", return_value=[("A", "A::a")]),
        patch("pkcs11_check.cli.characterize_native._native") as native,
    ):
        r = CliRunner().invoke(
            app, ["characterize", "--module", "absent.so", "--run-dir", str(tmp_path)]
        )
    assert r.exit_code != 0
    native.assert_not_called()


@pytest.mark.parametrize("finished", [False, True])
def test_exported_partial_or_unselected_evidence_is_preserved(
    tmp_path: Path, finished: bool
) -> None:
    from pkcs11_check.cli import characterize_native as command
    from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified

    node = "testcases/characterization/probe_public_digest.py::test_sha256_abc_single"
    native_cli = command._native
    run = tmp_path / "run"

    def fake_test_or_real_export(args: list[str]) -> int:
        if args[0] != "test":
            return native_cli(args)
        phases = [
            {
                "$report_type": "TestReport",
                "nodeid": node,
                "when": phase,
                "outcome": "passed",
                "duration": 0.0,
            }
            for phase in ("setup", "call", "teardown")
        ]
        if finished:
            phases += [
                {
                    "$report_type": "TestReport",
                    "nodeid": "unselected.py::test_other",
                    "when": "call",
                    "outcome": "passed",
                    "duration": 0.0,
                },
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ]
        report = run / "report.jsonl"
        report.write_text(
            "".join(json.dumps(e) + "\n" for e in [{"$report_type": "SessionStart"}, *phases])
        )
        postprocess_jsonl_to_unified(report, run / "results.json", run={"isolation": "none"})
        return 0

    with (
        patch.object(command, "_discover", return_value=[("Known public digest", node)]),
        patch.object(command, "_native", side_effect=fake_test_or_real_export),
    ):
        r = CliRunner().invoke(app, ["characterize", "--module", "inert.so", "--run-dir", str(run)])
    # The native command preserves its return and exact raw report. The external
    # reporter, not a second in-command assessment, determines evidence completeness.
    assert r.exit_code == 0, r.output
    assert (run / "report.jsonl").is_file()
    assert "Characterization report input" in r.output


def test_preview_is_not_capped_at_twelve_cases() -> None:
    cases = [(str(i), f"probe_synthetic.py::test_{i}") for i in range(13)]
    with (
        patch("pkcs11_check.cli.characterize_native._discover", return_value=cases),
        patch("pkcs11_check.cli.characterize_native._native") as native,
    ):
        result = CliRunner().invoke(app, ["characterize", "--list"])
    assert result.exit_code == 0, result.output
    assert "test_12" in result.output
    native.assert_not_called()
