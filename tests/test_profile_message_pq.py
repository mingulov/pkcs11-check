"""Provider-free checks for message ML-DSA and SLH-DSA recipes."""

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.raw import types_std as ck
from pkcs11_check.report.profile import main as report_main
from tests._plain_cli_runner import PIPED
from tests.test_profile_disposable_admission import _native_child
from tests.test_profile_message_mac import _expected_calls

_PROBE = "probe_message_pq.py"
_FORMS = ("single", "multipart", "message", "message_multipart")
_ML_VECTORS = ("mldsa44-empty", "mldsa65-empty", "mldsa65-context", "mldsa87-empty")
_SLH_VECTORS = (258, 33, 98, 120, 148, 309, 405)
_SLH_SIGN = ("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")


def _report(tmp_path: Path, mode: str) -> tuple[dict[str, Any], dict[str, list[str]]]:
    child, _, _, traces = _native_child(tmp_path, f"message-pq-{mode}")
    assert child.returncode == (1 if mode == "cancel-interrupted" else 0), (
        child.stdout,
        child.stderr,
    )
    return profile_report(tmp_path / "report.jsonl"), traces


def test_pq_message_roster_preserves_inputs_and_check_methods(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "match")
    generated = {
        f"test_slhdsa_sign_call_forms[{key}-{form}]" for key in _SLH_SIGN for form in _FORMS
    }
    nodes = generated | {
        f"test_mldsa_sign_call_forms[{vector}-{form}]" for vector in _ML_VECTORS for form in _FORMS
    }
    nodes.update(
        f"test_pq_verify_call_forms[{vector}-{form}]"
        for vector in (*_ML_VECTORS, *(f"slh-pure-{item}" for item in _SLH_VECTORS))
        for form in ("single", "message")
    )
    nodes.update(
        f"test_pq_verify_call_forms[{vector}-{form}]"
        for vector in ("ml-sha256-82", "slh-sha3-256-271")
        for form in _FORMS
    )
    assert len(report["attempts"]) == len(traces) == len(nodes) == 54
    assert {node.partition("::")[2] for node in traces} == nodes
    methods: Counter[str] = Counter()
    for attempt in report["attempts"]:
        assert attempt["collection"] == "passed"
        node = attempt["node"].partition("::")[2]
        rows = attempt["observations"]
        shape = node.removesuffix("]").rsplit("-", 1)[-1]
        if node in generated:
            assert [r["operation"] for r in rows] == [
                "C_GenerateKeyPair",
                "C_SignMessage" if shape.startswith("message") else "C_Sign",
                "C_Verify",
            ]
            assert rows[0]["oracle"]["comparison"] == "not_applicable"
            assert rows[1]["parameters"]["check_method"] == "public_invariant"
            assert rows[2]["parameters"]["check_method"] == "same_provider_round_trip"
            assert rows[2]["oracle"]["comparison"] == "match"
            row = rows[1]
        else:
            (row,) = rows
        params = row["parameters"]
        sign = params["key_usage"] == "sign"
        calls = _expected_calls(shape, sign)
        context = row["context"]
        assert context["init_ckr"] == ck.CKR_OK and context["returned_stage"] == calls[-1]
        assert context["completed_steps"] == len(calls)
        assert params["input_form"] == "provider_message"
        assert params["input_length"] == params["message_length"] == sum(params["chunk_lengths"])
        assert row["oracle"]["comparison"] == "match"
        if sign:
            assert context["returned_length"] == params["output_capacity"]
            assert params["signature_length"] == params["output_capacity"]
        methods[params["check_method"]] += 1
    assert methods == {"independent_implementation": 16, "known_answer": 30, "public_invariant": 8}
    for node, trace in traces.items():
        case = node.partition("::")[2]
        shape = case.removesuffix("]").rsplit("-", 1)[-1]
        if case in generated:
            assert trace[trace.index("C_GenerateKeyPair") + 1 :] == [
                *_expected_calls(shape, True),
                "C_VerifyInit",
                "C_Verify",
                "C_DestroyObject",
                "C_DestroyObject",
                "C_CloseSession",
            ]
        else:
            assert trace[trace.index("C_CreateObject") + 1 :] == [
                *_expected_calls(shape, "test_mldsa_sign" in case),
                "C_DestroyObject",
                "C_CloseSession",
            ]


@pytest.mark.parametrize(
    ("mode", "entry"), [("missing", "C_MessageVerifyFinal"), ("gen-missing-verify", "C_Verify")]
)
def test_pq_prerequisite_check_precedes_object_creation(
    tmp_path: Path, mode: str, entry: str
) -> None:
    report, traces = _report(tmp_path, mode)
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "skipped" and attempt["observations"] == []
    assert attempt["admission"]["prerequisite"] == entry
    (trace,) = traces.values()
    assert "C_CreateObject" not in trace and "C_GenerateKeyPair" not in trace


@pytest.mark.parametrize(
    ("mode", "operations"),
    [
        ("import-refused", ["C_CreateObject", "C_GenerateKeyPair"]),
        ("gen-refused", ["C_GenerateKeyPair"]),
    ],
)
def test_pq_refused_prerequisite_leaves_sign_unmeasured(
    tmp_path: Path, mode: str, operations: list[str]
) -> None:
    report, traces = _report(tmp_path, mode)
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "passed"
    rows = attempt["observations"]
    assert [row["operation"] for row in rows] == operations
    assert [row["context"]["returned_stage"] for row in rows] == operations
    assert {row["ckr"] for row in rows} == {ck.CKR_TEMPLATE_INCONSISTENT}
    (trace,) = traces.values()
    assert [name for name in trace if name in operations] == operations
    assert trace[-1] == "C_CloseSession" and "C_SignInit" not in trace


def test_a_module_that_refuses_the_seed_signs_with_a_generated_key(tmp_path: Path) -> None:
    """PKCS#11 lets a token refuse a key that has only its seed."""
    report, traces = _report(tmp_path, "seed-refused")
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "passed"
    refused, generated, read, signed = attempt["observations"]
    assert (refused["operation"], refused["behavior"]) == ("C_CreateObject", "rejected")
    assert (generated["operation"], generated["ckr"]) == ("C_GenerateKeyPair", ck.CKR_OK)
    assert (read["operation"], read["ckr"]) == ("C_GetAttributeValue", ck.CKR_OK)
    assert signed["operation"] == "C_SignMessage" and signed["oracle"]["comparison"] == "match"
    assert signed["parameters"]["check_method"] == "independent_implementation"
    (trace,) = traces.values()
    assert trace.count("C_DestroyObject") == 2 and trace[-1] == "C_CloseSession"


@pytest.mark.parametrize("mode", ("mismatch", "cancel-interrupted"))
def test_mldsa_retains_primary_and_cleanup_evidence_in_readers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    _, traces = _report(tmp_path, mode)
    args = ["--report", str(tmp_path / "report.jsonl")]
    assert report_main([*args, "--json"]) == 0
    (attempt,) = json.loads(capsys.readouterr().out)["profiles"]["profile"]["attempts"]
    (row,) = attempt["observations"]
    (trace,) = traces.values()
    assert row["operation"] == "C_SignMessage" and row["mechanism"] == str(ck.CKM_ML_DSA)
    if mode == "cancel-interrupted":
        stage = "C_SignMessageNext"
        assert attempt["collection"] == "failed" and row["ckr"] == ck.CKR_BUFFER_TOO_SMALL
        assert row["context"]["cleanup_stage"] == "C_SessionCancel"
        assert row["context"]["cleanup_deferred_to_session_close"] is True
        assert "cleanup_cancel_ckr" not in row["context"]
        assert trace[-3:] == [stage, "C_SessionCancel", "C_CloseSession"]
    else:
        stage = "C_MessageSignFinal"
        assert attempt["collection"] == "passed" and row["ckr"] == ck.CKR_OK
        assert row["oracle"]["comparison"] == "mismatch"
        assert row["context"]["returned_length"] == 3309
    assert row["context"]["returned_stage"] == stage
    assert report_main(args) == 0
    text = capsys.readouterr().out
    assert stage in text and "message_multipart" in text


def test_pq_forms_are_disposable_full_only() -> None:
    full = PIPED.invoke(app, ["profile", "--list", "--disposable", "--full"])
    assert full.exit_code == 0
    assert sum(_PROBE in row for row in full.stdout.splitlines()) == 54
    for flags in (["--quick", "--disposable"], ["--full"]):
        result = PIPED.invoke(app, ["profile", "--list", *flags])
        assert result.exit_code == 0 and _PROBE not in result.stdout
