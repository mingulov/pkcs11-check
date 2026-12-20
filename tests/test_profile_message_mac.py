"""Exercise the normal disposable fixture and reporters with an inert MAC backend."""

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.raw import types_std as ck
from pkcs11_check.report.profile import main as report_main
from tests.test_profile_disposable_admission import _native_child

_PROBE = "probe_message_mac.py"
_FORMS = ("single", "multipart", "message", "message_multipart")
_VECTORS = ("hmac-sha256-short", "hmac-sha256-width", "hmac-sha256-long", "aes-cmac")


def _report(tmp_path: Path, mode: str) -> tuple[dict[str, Any], dict[str, list[str]]]:
    child, _, _, traces = _native_child(tmp_path, f"message-mac-{mode}")
    code = 1 if mode in {"device", "cancel-interrupted"} else 0
    assert child.returncode == code, (child.stdout, child.stderr)
    return profile_report(tmp_path / "report.jsonl"), traces


def _expected_calls(form: str, sign: bool) -> list[str]:
    family = "Sign" if sign else "Verify"
    if form == "single":
        return [f"C_{family}Init", f"C_{family}"]
    if form == "multipart":
        return [f"C_{family}Init", f"C_{family}Update", f"C_{family}Update", f"C_{family}Final"]
    body = (
        [f"C_{family}Message"]
        if form == "message"
        else [f"C_{family}MessageBegin", f"C_{family}MessageNext", f"C_{family}MessageNext"]
    )
    return [f"C_Message{family}Init", *body, f"C_Message{family}Final"]


def test_equivalent_mac_inputs_are_checked_in_each_native_call_form(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "match")
    nodes = {
        f"test_mac_call_forms[{vector}-{form}-{direction}]"
        for vector in _VECTORS
        for form in _FORMS
        for direction in ("sign", "verify")
    }
    assert len(report["attempts"]) == len(traces) == len(nodes) == 32
    assert {node.partition("::")[2] for node in traces} == nodes
    for attempt in report["attempts"]:
        assert attempt["collection"] == "passed"
        (row,) = attempt["observations"]
        params, context = row["parameters"], row["context"]
        sign = params["key_usage"] == "sign"
        calls = _expected_calls(context["call_shape"], sign)
        assert context["completed_steps"] == len(calls)
        assert context["returned_stage"] == calls[-1] and context["init_ckr"] == ck.CKR_OK
        assert params["check_method"] in {"known_answer", "independent_implementation"}
        assert row["oracle"]["comparison"] == "match"
    for node, trace in traces.items():
        form, direction = node.removesuffix("]").rsplit("-", 2)[-2:]
        calls = _expected_calls(form, direction == "sign")
        assert trace[trace.index("C_CreateObject") + 1 :] == [
            *calls,
            "C_DestroyObject",
            "C_CloseSession",
        ]


@pytest.mark.parametrize(
    ("mode", "reason", "prerequisite"),
    [
        ("missing", "function_entry_point_unavailable", "C_SignMessageNext"),
        ("no-flag", "mechanism_flag_not_advertised", "CKF_MESSAGE_SIGN"),
    ],
)
def test_message_advertisement_and_slot_gates_precede_import(
    tmp_path: Path, mode: str, reason: str, prerequisite: str
) -> None:
    report, traces = _report(tmp_path, mode)
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "skipped" and attempt["observations"] == []
    assert attempt["admission"]["reason"] == reason
    assert attempt["admission"]["prerequisite"] == prerequisite
    (trace,) = traces.values()
    assert "C_CreateObject" not in trace and "C_MessageSignInit" not in trace


@pytest.mark.parametrize(
    ("mode", "stage", "steps", "rv", "comparison", "cancel", "deferred"),
    [
        ("mismatch", "C_MessageSignFinal", 5, ck.CKR_OK, "mismatch", None, False),
        (
            "init-refused",
            "C_MessageSignInit",
            0,
            ck.CKR_FUNCTION_NOT_SUPPORTED,
            "not_applicable",
            None,
            False,
        ),
        (
            "data-refused",
            "C_SignMessageNext",
            3,
            ck.CKR_FUNCTION_NOT_SUPPORTED,
            "not_applicable",
            ck.CKR_OK,
            False,
        ),
        (
            "final-refused",
            "C_MessageSignFinal",
            4,
            ck.CKR_FUNCTION_NOT_SUPPORTED,
            "not_applicable",
            ck.CKR_OK,
            False,
        ),
        (
            "cancel-refused",
            "C_SignMessageNext",
            3,
            ck.CKR_BUFFER_TOO_SMALL,
            "not_applicable",
            ck.CKR_OPERATION_CANCEL_FAILED,
            True,
        ),
        (
            "no-cancel",
            "C_SignMessageNext",
            3,
            ck.CKR_BUFFER_TOO_SMALL,
            "not_applicable",
            None,
            True,
        ),
    ],
)
def test_primary_stages_and_cleanup_survive_json_and_text(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    stage: str,
    steps: int,
    rv: int,
    comparison: str,
    cancel: int | None,
    deferred: bool,
) -> None:
    _, traces = _report(tmp_path, mode)
    args = ["--report", str(tmp_path / "report.jsonl")]
    assert report_main([*args, "--json"]) == 0
    reread = json.loads(capsys.readouterr().out)["profiles"]["profile"]
    (attempt,) = reread["attempts"]
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    assert row["operation"] == "C_SignMessage" and row["ckr"] == rv
    assert row["oracle"]["comparison"] == comparison
    facts = row["context"]
    assert facts["returned_stage"] == stage and facts["completed_steps"] == steps
    assert facts.get("cleanup_cancel_ckr") == cancel
    assert facts.get("cleanup_deferred_to_session_close", False) is deferred
    lengths = {"mismatch": 32, "final-refused": 32, "cancel-refused": 33, "no-cancel": 33}
    assert facts.get("returned_length") == lengths.get(mode)
    (trace,) = traces.values()
    assert trace.count("C_SessionCancel") == int(cancel is not None)
    assert ("C_DestroyObject" not in trace) is deferred and trace[-1] == "C_CloseSession"
    assert report_main(args) == 0
    text = capsys.readouterr().out
    assert stage in text and "message_multipart" in text
    if cancel is not None:
        assert facts["cleanup_stage"] == "C_SessionCancel"
        assert "C_SessionCancel" in text
    assert "Hi There" not in text and "Hi There" not in json.dumps(reread)


def test_unexpected_device_error_does_not_become_a_measured_refusal(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "device")
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "failed" and attempt["observations"] == []
    assert attempt["measurement_error"]["ckr"] == ck.CKR_DEVICE_ERROR
    assert attempt["measurement_error"]["stage"] == "C_SignMessageNext"
    (trace,) = traces.values()
    assert trace[-3:] == ["C_SessionCancel", "C_DestroyObject", "C_CloseSession"]


def test_positive_verify_rejection_keeps_exact_stage_and_verify_cleanup(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "verify-rejected")
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    assert row["operation"] == "C_VerifyMessage" and row["ckr"] == ck.CKR_SIGNATURE_INVALID
    assert row["behavior"] == "rejected" and row["oracle"]["comparison"] == "not_applicable"
    assert row["context"]["returned_stage"] == "C_VerifyMessageNext"
    assert row["context"]["cleanup_cancel_ckr"] == ck.CKR_OK
    (trace,) = traces.values()
    assert trace[-4:] == [
        "C_VerifyMessageNext",
        "C_SessionCancel",
        "C_DestroyObject",
        "C_CloseSession",
    ]


def test_key_import_refusal_leaves_message_sign_unmeasured(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "import-refused")
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "skipped"
    (row,) = attempt["observations"]
    assert row["operation"] == "C_CreateObject" and row["mechanism"] is None
    assert row["ckr"] == ck.CKR_TEMPLATE_INCONSISTENT
    (trace,) = traces.values()
    assert trace[-2:] == ["C_CreateObject", "C_CloseSession"]


def test_interrupted_cancel_retains_only_partial_primary_evidence(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "cancel-interrupted")
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "failed"
    (row,) = attempt["observations"]
    assert row["ckr"] == ck.CKR_BUFFER_TOO_SMALL
    assert row["context"]["returned_stage"] == "C_SignMessageNext"
    assert row["context"]["cleanup_stage"] == "C_SessionCancel"
    assert row["context"]["cleanup_deferred_to_session_close"] is True
    assert "cleanup_cancel_ckr" not in row["context"]
    (trace,) = traces.values()
    assert trace[-2:] == ["C_SessionCancel", "C_CloseSession"]


def test_mac_message_forms_are_disposable_full_only() -> None:
    runner = CliRunner()
    full = runner.invoke(app, ["profile", "--list", "--disposable", "--full"])
    assert full.exit_code == 0
    assert sum(_PROBE in row for row in full.stdout.splitlines()) == 32
    for flags in (["--quick", "--disposable"], ["--full"]):
        result = runner.invoke(app, ["profile", "--list", *flags])
        assert result.exit_code == 0 and _PROBE not in result.stdout
