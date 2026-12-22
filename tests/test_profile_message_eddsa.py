"""Provider-free EdDSA parameter, call-form, and evidence checks."""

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
from tests.test_profile_message_mac import _expected_calls

_PROBE = "probe_message_eddsa.py"
_FORMS = ("single", "multipart", "message", "message_multipart")
_RECIPES = {
    "ed25519-null": ("Ed25519", "null", "rfc8410-oid", "ed25519-rfc8032-test3", 0, 64),
    "ed448-null": ("Ed448", "null", "rfc8410-oid", "ed448", 0, 114),
    "ed448-explicit": ("Ed448", "explicit", "rfc8032-curve-name", "ed448", 0, 114),
    "ed25519ctx-foo": ("Ed25519ctx", "explicit", "rfc8032-curve-name", "ed25519ctx-foo", 3, 64),
    "ed25519ctx-bar": ("Ed25519ctx", "explicit", "rfc8032-curve-name", "ed25519ctx-bar", 3, 64),
}


def _report(tmp_path: Path, mode: str) -> tuple[dict[str, Any], dict[str, list[str]]]:
    child, _, _, traces = _native_child(tmp_path, f"message-eddsa-{mode}")
    assert child.returncode == (1 if mode == "cancel-interrupted" else 0), (
        child.stdout,
        child.stderr,
    )
    return profile_report(tmp_path / "report.jsonl"), traces


def test_eddsa_forms_keep_null_explicit_and_context_vectors_distinct(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "match")
    nodes = {
        f"test_eddsa_call_forms[{recipe}-{form}-{direction}]"
        for recipe in _RECIPES
        for form in _FORMS
        for direction in ("sign", "verify")
        if direction == "verify" or not recipe.startswith("ed25519ctx-")
    }
    assert len(report["attempts"]) == len(traces) == len(nodes) == 32
    assert {node.partition("::")[2] for node in traces} == nodes
    for attempt in report["attempts"]:
        assert attempt["collection"] == "passed"
        (row,) = attempt["observations"]
        recipe, shape, direction = attempt["node"].split("[", 1)[1][:-1].rsplit("-", 2)
        scheme, parameters, encoding, vector, context_len, width = _RECIPES[recipe]
        params = row["parameters"]
        assert row["mechanism"] == str(ck.CKM_EDDSA)
        assert params["parameter_set"] == scheme and params["key_encoding"] == encoding
        assert params["mechanism_parameters"] == parameters
        assert params["context_length"] == context_len and params["signature_length"] == width
        assert params["input_form"] == "provider_message" and params["key_usage"] == direction
        assert params["fixture"] == vector
        assert sum(params["chunk_lengths"]) == params["message_length"]
        assert all(params["chunk_lengths"])
        sign = direction == "sign"
        oracle_method = "independent_implementation" if sign else "known_answer"
        assert params["check_method"] == oracle_method
        assert row["oracle"]["comparison"] == "match"
        chain = _expected_calls(shape, sign)
        assert row["context"]["init_ckr"] == ck.CKR_OK
        assert row["context"]["completed_steps"] == len(chain)
        assert row["context"]["returned_stage"] == chain[-1]
        if sign:
            assert row["context"]["returned_length"] == params["output_capacity"] == width
        else:
            assert params["point_encoding"] == "raw"
            assert row["oracle"]["id"] == f"fixed-positive-{vector}"
    for node, trace in traces.items():
        shape, direction = node.removesuffix("]").rsplit("-", 2)[-2:]
        assert trace[trace.index("C_CreateObject") + 1 :] == [
            *_expected_calls(shape, direction == "sign"),
            "C_DestroyObject",
            "C_CloseSession",
        ]


def test_missing_begin_leaves_explicit_eddsa_unmeasured(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "missing")
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "skipped" and attempt["observations"] == []
    assert attempt["admission"]["prerequisite"] == "C_SignMessageBegin"
    (trace,) = traces.values()
    assert "C_CreateObject" not in trace and "C_MessageSignInit" not in trace


@pytest.mark.parametrize("mode", ("init-refused", "mismatch", "cancel-interrupted"))
def test_explicit_eddsa_retains_stage_and_cleanup_in_readers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    _, traces = _report(tmp_path, mode)
    args = ["--report", str(tmp_path / "report.jsonl")]
    assert report_main([*args, "--json"]) == 0
    (attempt,) = json.loads(capsys.readouterr().out)["profiles"]["profile"]["attempts"]
    (row,) = attempt["observations"]
    (trace,) = traces.values()
    assert row["operation"] == "C_SignMessage" and row["parameters"]["context_length"] == 0
    assert row["parameters"]["mechanism_parameters"] == "explicit"
    if mode == "cancel-interrupted":
        stage = "C_SignMessageNext"
        assert attempt["collection"] == "failed" and row["ckr"] == ck.CKR_BUFFER_TOO_SMALL
        assert row["context"]["cleanup_stage"] == "C_SessionCancel"
        assert row["context"]["cleanup_deferred_to_session_close"] is True
        assert "cleanup_cancel_ckr" not in row["context"]
        assert trace[-3:] == [stage, "C_SessionCancel", "C_CloseSession"]
    elif mode == "init-refused":
        stage = "C_MessageSignInit"
        assert attempt["collection"] == "passed" and row["ckr"] == ck.CKR_MECHANISM_PARAM_INVALID
        assert row["oracle"]["comparison"] == "not_applicable"
        assert trace[-3:] == [stage, "C_DestroyObject", "C_CloseSession"]
    else:
        stage = "C_MessageSignFinal"
        assert attempt["collection"] == "passed" and row["ckr"] == ck.CKR_OK
        assert row["oracle"]["comparison"] == "mismatch"
        assert row["context"]["returned_length"] == 114
    assert row["context"]["returned_stage"] == stage
    assert report_main(args) == 0
    text = capsys.readouterr().out
    assert stage in text and "message_multipart" in text


def test_eddsa_forms_are_disposable_full_only() -> None:
    runner = PlainCliRunner()
    full = runner.invoke(app, ["profile", "--list", "--disposable", "--full"])
    assert full.exit_code == 0
    assert sum(_PROBE in row for row in full.stdout.splitlines()) == 32
    for flags in (["--quick", "--disposable"], ["--full"]):
        result = runner.invoke(app, ["profile", "--list", *flags])
        assert result.exit_code == 0 and _PROBE not in result.stdout
