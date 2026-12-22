"""Classical message signatures through the real Profile fixture and offline readers."""

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization.admission import valid_prerequisite
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.raw import types_std as ck
from pkcs11_check.report.profile import main as report_main
from tests._plain_cli_runner import PlainCliRunner
from tests.test_profile_disposable_admission import _native_child
from tests.test_profile_message_mac import _expected_calls

_PROBE = "probe_message_signatures.py"
_FORMS = ("single", "multipart", "message", "message_multipart")
_MECHANISMS = {
    "rsa-pkcs-sha256": ck.CKM_SHA256_RSA_PKCS,
    "rsa-pss-sha256": ck.CKM_SHA256_RSA_PKCS_PSS,
    "ecdsa-sha256": ck.CKM_ECDSA_SHA256,
}
_VECTOR_IDS = {
    "rsa-pkcs-sha256": "rsa2048-rfc7515-a2",
    "rsa-pss-sha256": "rsa2048-sha256-mgf-sha256-salt32-msg245",
    "ecdsa-sha256": "p256-sha256",
}


def _report(tmp_path: Path, mode: str) -> tuple[dict[str, Any], dict[str, list[str]]]:
    child, _, _, traces = _native_child(tmp_path, f"message-signature-{mode}")
    assert child.returncode == 0, (child.stdout, child.stderr)
    return profile_report(tmp_path / "report.jsonl"), traces


def test_classical_signatures_use_all_four_forms_and_independent_oracles(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "match")
    nodes = {
        f"test_signature_call_forms[{recipe}-{form}-{direction}]"
        for recipe in _MECHANISMS
        for form in _FORMS
        for direction in ("sign", "verify")
    }
    assert len(report["attempts"]) == len(traces) == len(nodes) == 24
    assert {node.partition("::")[2] for node in traces} == nodes
    for attempt in report["attempts"]:
        assert attempt["collection"] == "passed"
        (row,) = attempt["observations"]
        params, calls = row["parameters"], row["context"]
        recipe = next(name for name, mech in _MECHANISMS.items() if str(mech) == row["mechanism"])
        sign = params["key_usage"] == "sign"
        chain = _expected_calls(calls["call_shape"], sign)
        assert calls["init_ckr"] == ck.CKR_OK and calls["completed_steps"] == len(chain)
        assert calls["returned_stage"] == chain[-1]
        assert params["check_method"] == ("independent_implementation" if sign else "known_answer")
        assert params["input_form"] == "provider_message" and params["digest_name"] == "sha256"
        assert sum(params["chunk_lengths"]) == params["message_length"]
        assert params["signature_length"] == (64 if recipe == "ecdsa-sha256" else 256)
        assert row["oracle"]["comparison"] == "match"
        if sign:
            assert (
                calls["returned_length"] == params["output_capacity"] == params["signature_length"]
            )
        else:
            assert row["oracle"]["id"] == f"fixed-positive-{_VECTOR_IDS[recipe]}"
        if recipe == "rsa-pss-sha256":
            assert params["mgf_hash"] == "sha256" and params["salt_length"] == 32
            assert params["mechanism_parameters"] == "explicit"
        else:
            assert params["mechanism_parameters"] == "null"
    for node, trace in traces.items():
        form, direction = node.removesuffix("]").rsplit("-", 2)[-2:]
        assert trace[trace.index("C_CreateObject") + 1 :] == [
            *_expected_calls(form, direction == "sign"),
            "C_DestroyObject",
            "C_CloseSession",
        ]


def test_verify_missing_next_is_unmeasured_before_import(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "missing")
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "skipped" and attempt["observations"] == []
    admission = attempt["admission"]
    assert admission["operation"] == "C_VerifyMessage"
    assert admission["prerequisite"] == "C_VerifyMessageNext"
    (trace,) = traces.values()
    assert "C_CreateObject" not in trace and "C_MessageVerifyInit" not in trace


def test_multi_message_bit_is_independent_of_one_shot_advertisement(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "no-multi")
    attempts = {item["collection"]: item for item in report["attempts"]}
    assert len(report["attempts"]) == 2 and attempts.keys() == {"passed", "skipped"}
    (checked,) = attempts["passed"]["observations"]
    assert checked["context"]["call_shape"] == "message"
    assert checked["oracle"]["comparison"] == "match"

    blocked = attempts["skipped"]
    assert blocked["observations"] == []
    reason = blocked["admission"]
    assert reason["reason"] == "mechanism_flag_not_advertised"
    assert reason["operation"] == "C_VerifyMessage"
    assert reason["prerequisite"] == "CKF_MULTI_MESSAGE"
    assert not valid_prerequisite({**reason, "call_shape": "message"})
    assert not valid_prerequisite({**reason, "operation": "C_Verify"})

    for node, trace in traces.items():
        if "message_multipart" in node:
            assert "C_CreateObject" not in trace and "C_MessageVerifyInit" not in trace


@pytest.mark.parametrize("mode", ("mismatch", "begin-refused"))
def test_pss_outcome_and_cleanup_survive_json_and_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    _, traces = _report(tmp_path, mode)
    args = ["--report", str(tmp_path / "report.jsonl")]
    assert report_main([*args, "--json"]) == 0
    (attempt,) = json.loads(capsys.readouterr().out)["profiles"]["profile"]["attempts"]
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    (trace,) = traces.values()
    assert row["operation"] == "C_SignMessage" and row["mechanism"] == str(
        ck.CKM_SHA256_RSA_PKCS_PSS
    )
    if mode == "begin-refused":
        stage = "C_SignMessageBegin"
        assert row["ckr"] == ck.CKR_FUNCTION_NOT_SUPPORTED
        assert row["oracle"]["comparison"] == "not_applicable"
        assert row["context"]["completed_steps"] == 1
        assert row["context"]["cleanup_cancel_ckr"] == ck.CKR_OK
        assert trace[-4:] == [stage, "C_SessionCancel", "C_DestroyObject", "C_CloseSession"]
    else:
        stage = "C_MessageSignFinal"
        assert row["ckr"] == ck.CKR_OK and row["oracle"]["comparison"] == "mismatch"
        assert row["context"]["returned_length"] == 256
        assert trace[-3:] == [stage, "C_DestroyObject", "C_CloseSession"]
    assert row["context"]["returned_stage"] == stage
    assert report_main(args) == 0
    text = capsys.readouterr().out
    assert stage in text and "message_multipart" in text


def test_classical_signature_forms_are_disposable_full_only() -> None:
    runner = PlainCliRunner()
    full = runner.invoke(app, ["profile", "--list", "--disposable", "--full"])
    assert full.exit_code == 0
    assert sum(_PROBE in row for row in full.stdout.splitlines()) == 24
    for flags in (["--quick", "--disposable"], ["--full"]):
        result = runner.invoke(app, ["profile", "--list", *flags])
        assert result.exit_code == 0 and _PROBE not in result.stdout
