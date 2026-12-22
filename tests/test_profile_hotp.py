"""Provider-free receipts for the classic HOTP Sign control."""

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.raw import types_std as ck
from pkcs11_check.report.profile import main as report_main
from tests._plain_cli_runner import PlainCliRunner
from tests.test_profile_disposable_admission import _native_child

_PROBE = "probe_hotp.py"


def _receipt(tmp_path: Path, mode: str) -> tuple[dict[str, Any], list[str]]:
    child, _, _, traces = _native_child(tmp_path, f"hotp-{mode}")
    assert child.returncode == int(mode == "cancel-interrupted"), (child.stdout, child.stderr)
    ((node, trace),) = traces.items()
    assert node.endswith(f"{_PROBE}::test_hotp_sign_known_answer")
    (attempt,) = profile_report(tmp_path / "report.jsonl")["attempts"]
    return attempt, trace


@pytest.mark.parametrize(
    ("mode", "comparison"),
    [
        ("match", "match"),
        ("wrong-code", "mismatch"),
        ("outside-params", "mismatch"),
        ("outside-value", "mismatch"),
        ("duplicate", "mismatch"),
        ("no-output", "not_applicable"),
    ],
)
def test_hotp_sign_checks_only_bounded_otp_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str, comparison: str
) -> None:
    attempt, trace = _receipt(tmp_path, mode)
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    assert row["mechanism"] == "CKM_HOTP" and row["operation"] == "C_Sign"
    assert row["ckr"] == ck.CKR_OK and row["oracle"]["comparison"] == comparison
    ctx = row["context"]
    assert ctx["call_shape"] == "single" and ctx["returned_stage"] == "C_Sign"
    assert ctx["init_ckr"] == ck.CKR_OK and ctx["completed_steps"] == 2
    assert ctx["returned_length"] > 6 and "cleanup_stage" not in ctx
    params = row["parameters"]
    assert params["output_length"] == 6 and params["mode"] == "decimal-utf8"
    assert params["check_method"] == "known_answer"
    assert params["fixture"] == "rfc4226-appendix-d-counter-1"
    assert trace[trace.index("C_CreateObject") :] == [
        "C_CreateObject",
        "C_SignInit",
        "C_Sign",
        "C_DestroyObject",
        "C_CloseSession",
    ]
    args = ["--report", str(tmp_path / "report.jsonl")]
    assert report_main([*args, "--json"]) == 0
    rendered = capsys.readouterr().out
    (parsed,) = json.loads(rendered)["profiles"]["profile"]["attempts"]
    assert parsed["observations"] == [row]
    assert "287082" not in rendered and "12345678901234567890" not in rendered
    assert report_main(args) == 0
    rendered = capsys.readouterr().out
    assert "CKM_HOTP" in rendered and "C_Sign" in rendered and comparison in rendered
    assert "287082" not in rendered and "12345678901234567890" not in rendered


@pytest.mark.parametrize(
    ("mode", "reason", "prerequisite"),
    [
        ("missing", "function_entry_point_unavailable", "C_Sign"),
        ("no-flag", "mechanism_flag_not_advertised", "CKF_SIGN"),
    ],
)
def test_hotp_preflights_the_slot_and_sign_flag(
    tmp_path: Path, mode: str, reason: str, prerequisite: str
) -> None:
    attempt, trace = _receipt(tmp_path, mode)
    assert attempt["collection"] == "skipped" and attempt["observations"] == []
    assert attempt["admission"]["reason"] == reason
    assert attempt["admission"]["prerequisite"] == prerequisite
    assert "C_CreateObject" not in trace and "C_SignInit" not in trace


def test_hotp_import_refusal_leaves_sign_unmeasured(tmp_path: Path) -> None:
    attempt, trace = _receipt(tmp_path, "import-refused")
    assert attempt["collection"] == "skipped"
    (row,) = attempt["observations"]
    assert row["operation"] == "C_CreateObject" and row["mechanism"] is None
    assert row["ckr"] == ck.CKR_TEMPLATE_INCONSISTENT
    assert trace[trace.index("C_CreateObject") :] == ["C_CreateObject", "C_CloseSession"]


@pytest.mark.parametrize(
    ("mode", "stage", "steps", "rv"),
    [
        ("init-refused", "C_SignInit", 0, ck.CKR_MECHANISM_PARAM_INVALID),
        ("data-refused", "C_Sign", 1, ck.CKR_FUNCTION_NOT_SUPPORTED),
    ],
)
def test_hotp_sign_refusal_keeps_the_stage(
    tmp_path: Path, mode: str, stage: str, steps: int, rv: int
) -> None:
    attempt, trace = _receipt(tmp_path, mode)
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    assert row["operation"] == "C_Sign" and row["ckr"] == rv
    assert row["oracle"]["comparison"] == "not_applicable"
    assert row["context"]["returned_stage"] == stage and row["context"]["completed_steps"] == steps
    assert trace[trace.index(stage) :] == [stage, "C_DestroyObject", "C_CloseSession"]


def test_hotp_interrupted_cleanup_keeps_the_sign_receipt(tmp_path: Path) -> None:
    attempt, trace = _receipt(tmp_path, "cancel-interrupted")
    assert attempt["collection"] == "failed"
    (row,) = attempt["observations"]
    assert row["operation"] == "C_Sign" and row["ckr"] == ck.CKR_BUFFER_TOO_SMALL
    ctx = row["context"]
    assert ctx["returned_stage"] == "C_Sign" and ctx["completed_steps"] == 1
    assert ctx["cleanup_stage"] == "C_SessionCancel" and "cleanup_cancel_ckr" not in ctx
    assert ctx["cleanup_deferred_to_session_close"] is True
    assert trace[trace.index("C_Sign") :] == ["C_Sign", "C_SessionCancel", "C_CloseSession"]


def test_hotp_control_is_disposable_full_only() -> None:
    runner = PlainCliRunner()
    full = runner.invoke(app, ["profile", "--list", "--disposable", "--full"])
    assert full.exit_code == 0
    assert sum(_PROBE in row for row in full.stdout.splitlines()) == 1
    for flags in (["--quick", "--disposable"], ["--full"]):
        result = runner.invoke(app, ["profile", "--list", *flags])
        assert result.exit_code == 0 and _PROBE not in result.stdout
