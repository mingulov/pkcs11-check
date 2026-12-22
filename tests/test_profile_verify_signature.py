"""Provider-free checks for the PKCS #11 3.2 signature-first Verify forms."""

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

_PROBE = "probe_verify_signature.py"
_VECTORS = ("hmac", "cmac", "rsa-pkcs", "rsa-pss", "ecdsa", "ed25519", "mldsa", "slhdsa")
_CALLS = {
    "single": ["C_VerifySignatureInit", "C_VerifySignature"],
    "multipart": [
        "C_VerifySignatureInit",
        "C_VerifySignatureUpdate",
        "C_VerifySignatureUpdate",
        "C_VerifySignatureFinal",
    ],
}


def _report(tmp_path: Path, mode: str) -> tuple[dict[str, Any], dict[str, list[str]]]:
    child, _, _, traces = _native_child(tmp_path, f"verify-signature-{mode}")
    assert child.returncode == (1 if mode in {"cancel-interrupted", "device"} else 0), (
        child.stdout,
        child.stderr,
    )
    return profile_report(tmp_path / "report.jsonl"), traces


def test_signature_at_init_and_fixed_inputs_reach_each_continuation(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "match")
    nodes = {
        f"test_public_verify_signature_forms[{vector}-{shape}]"
        for vector in _VECTORS
        for shape in _CALLS
    }
    assert len(report["attempts"]) == len(traces) == len(nodes) == 16
    assert {node.partition("::")[2] for node in traces} == nodes
    for attempt in report["attempts"]:
        assert attempt["collection"] == "passed"
        (row,) = attempt["observations"]
        params, context = row["parameters"], row["context"]
        calls = _CALLS[context["call_shape"]]
        assert row["operation"] == context["returned_stage"] == calls[-1]
        assert context["init_ckr"] == ck.CKR_OK and context["completed_steps"] == len(calls)
        assert params["check_method"] == "known_answer" and row["oracle"]["comparison"] == "match"
        assert params["input_form"] == "signature_at_init"
        assert params["message_length"] == sum(params["chunk_lengths"])
    for node, trace in traces.items():
        shape = node.removesuffix("]").rsplit("-", 1)[-1]
        assert trace[trace.index("C_CreateObject") + 1 :] == [
            *_CALLS[shape],
            "C_DestroyObject",
            "C_CloseSession",
        ]


@pytest.mark.parametrize(
    ("mode", "reason", "prerequisite"),
    [
        ("missing", "function_entry_point_unavailable", "C_VerifySignatureUpdate"),
        ("no-flag", "mechanism_flag_not_advertised", "CKF_VERIFY"),
    ],
)
def test_signature_first_form_preflights_slot_and_correct_flag(
    tmp_path: Path, mode: str, reason: str, prerequisite: str
) -> None:
    report, traces = _report(tmp_path, mode)
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "skipped" and attempt["observations"] == []
    assert attempt["admission"]["reason"] == reason
    assert attempt["admission"]["prerequisite"] == prerequisite
    (trace,) = traces.values()
    assert "C_CreateObject" not in trace and "C_VerifySignatureInit" not in trace


@pytest.mark.parametrize(
    ("mode", "stage", "steps", "rv"),
    [
        ("init", "C_VerifySignatureInit", 0, ck.CKR_SIGNATURE_LEN_RANGE),
        ("data", "C_VerifySignature", 1, ck.CKR_SIGNATURE_INVALID),
        ("update", "C_VerifySignatureUpdate", 2, ck.CKR_DATA_LEN_RANGE),
        ("final", "C_VerifySignatureFinal", 3, ck.CKR_SIGNATURE_INVALID),
    ],
)
def test_verify_rejection_keeps_the_literal_stage_in_both_readers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str, stage: str, steps: int, rv: int
) -> None:
    _, traces = _report(tmp_path, mode)
    args = ["--report", str(tmp_path / "report.jsonl")]
    assert report_main([*args, "--json"]) == 0
    (attempt,) = json.loads(capsys.readouterr().out)["profiles"]["profile"]["attempts"]
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    assert row["operation"] == ("C_VerifySignature" if mode == "data" else "C_VerifySignatureFinal")
    assert row["ckr"] == rv and row["behavior"] == "rejected"
    assert row["oracle"]["comparison"] == "not_applicable"
    context = row["context"]
    assert context["returned_stage"] == stage and context["completed_steps"] == steps
    assert context["init_ckr"] == (rv if mode == "init" else ck.CKR_OK)
    assert "cleanup_stage" not in context
    (trace,) = traces.values()
    assert trace[trace.index("C_CreateObject") + 1 :] == [
        *_CALLS[context["call_shape"]][: steps + 1],
        "C_DestroyObject",
        "C_CloseSession",
    ]
    assert report_main(args) == 0
    assert stage in capsys.readouterr().out


@pytest.mark.parametrize(
    ("mode", "cancel", "destroy", "collection"),
    [
        ("cancel-ok", ck.CKR_OK, True, "passed"),
        ("cancel-refused", ck.CKR_OPERATION_CANCEL_FAILED, False, "inconclusive"),
        ("cancel-interrupted", None, False, "failed"),
    ],
)
def test_unconfirmed_verify_cleanup_keeps_primary_and_cancel_separate(
    tmp_path: Path, mode: str, cancel: int | None, destroy: bool, collection: str
) -> None:
    report, traces = _report(tmp_path, mode)
    (attempt,) = report["attempts"]
    assert attempt["collection"] == collection
    (row,) = attempt["observations"]
    assert row["ckr"] == ck.CKR_BUFFER_TOO_SMALL
    assert row["context"]["returned_stage"] == "C_VerifySignatureUpdate"
    assert row["context"]["cleanup_stage"] == "C_SessionCancel"
    assert row["context"].get("cleanup_cancel_ckr") == cancel
    assert row["context"].get("cleanup_deferred_to_session_close", False) is not destroy
    (trace,) = traces.values()
    index = trace.index("C_SessionCancel")
    assert trace[index - 1 :] == [
        "C_VerifySignatureUpdate",
        "C_SessionCancel",
        *(["C_DestroyObject"] if destroy else []),
        "C_CloseSession",
    ]


def test_verify_device_return_stays_inconclusive_with_the_data_stage(tmp_path: Path) -> None:
    report, _ = _report(tmp_path, "device")
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "failed" and attempt["observations"] == []
    assert attempt["measurement_error"]["stage"] == "C_VerifySignature"
    assert attempt["measurement_error"]["ckr"] == ck.CKR_DEVICE_ERROR


def test_signature_first_forms_are_disposable_full_only() -> None:
    runner = PlainCliRunner()
    full = runner.invoke(app, ["profile", "--list", "--disposable", "--full"])
    assert full.exit_code == 0
    assert sum(_PROBE in row for row in full.stdout.splitlines()) == 16
    for flags in (["--quick", "--disposable"], ["--full"]):
        result = runner.invoke(app, ["profile", "--list", *flags])
        assert result.exit_code == 0 and _PROBE not in result.stdout
