"""Exercise the normal disposable fixture and reporters with an inert MAC backend."""

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization.admission import valid_error
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.report.profile import main as report_main
from tests._plain_cli_runner import PlainCliRunner
from tests.test_profile_disposable_admission import _native_child

_PROBE = "probe_message_mac.py"
_FORMS = ("single", "multipart", "message", "message_multipart")
_VECTORS = ("hmac-sha256-short", "hmac-sha256-width", "hmac-sha256-long", "aes-cmac")


def _report(tmp_path: Path, mode: str) -> tuple[dict[str, Any], dict[str, list[str]]]:
    child, _, _, traces = _native_child(tmp_path, f"message-mac-{mode}")
    code = int(mode.startswith("device") or mode in {"final-device", "cancel-interrupted"})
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
    assert attempt["collection"] == ("inconclusive" if mode == "cancel-refused" else "passed")
    (row,) = attempt["observations"]
    assert row["operation"] == "C_SignMessage" and row["ckr"] == rv
    assert row["oracle"]["comparison"] == comparison
    facts = row["context"]
    assert facts["returned_stage"] == stage and facts["completed_steps"] == steps
    assert facts.get("cleanup_cancel_ckr") == cancel
    assert facts.get("cleanup_deferred_to_session_close", False) is deferred
    lengths = {"mismatch": 32, "cancel-refused": 33, "no-cancel": 33}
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


def _readers(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> tuple[dict[str, Any], str]:
    args = ["--report", str(tmp_path / "report.jsonl")]
    assert report_main([*args, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert report_main(args) == 0
    return payload, capsys.readouterr().out


def _hmac_coverage(payload: dict[str, Any]) -> dict[str, Any]:
    (mechanism,) = (m for m in payload["mechanism_matrix"] if m["id"] == ck.CKM_SHA256_HMAC)
    operations = mechanism["profiles"]["profile"]["operations"]
    assert isinstance(operations, dict)
    return operations


@pytest.mark.parametrize(
    ("mode", "direction", "data_ckr", "comparison", "data_label"),
    [
        ("final-refused", "Sign", ck.CKR_OK, "match", "match"),
        ("final-refused-mismatch", "Sign", ck.CKR_OK, "mismatch", "mismatch"),
        ("verify-final-refused", "Verify", ck.CKR_OK, "match", "match"),
        (
            "verify-final-refused-rejected",
            "Verify",
            ck.CKR_SIGNATURE_INVALID,
            "not_applicable",
            "rejected",
        ),
    ],
)
def test_message_data_survives_the_same_final_refusal(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    direction: str,
    data_ckr: int,
    comparison: str,
    data_label: str,
) -> None:
    _, traces = _report(tmp_path, mode)
    payload, text = _readers(tmp_path, capsys)
    (attempt,) = payload["profiles"]["profile"]["attempts"]
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    data = f"C_{direction}MessageNext"
    final = f"C_Message{direction}Final"
    assert row["ckr"] == ck.CKR_FUNCTION_NOT_SUPPORTED and row["behavior"] == "refused"
    assert row["oracle"]["comparison"] == "not_applicable"
    facts = row["context"]
    assert facts["data_stage"] == data and facts["data_ckr"] == data_ckr
    assert facts["data_comparison"] == comparison
    assert facts["returned_stage"] == facts["final_stage"] == final
    assert facts["final_ckr"] == ck.CKR_FUNCTION_NOT_SUPPORTED
    assert facts["cleanup_cancel_ckr"] == ck.CKR_OK
    assert not valid_observation({**row, "context": {**facts, "data_stage": "C_Sign"}})
    (trace,) = traces.values()
    assert trace[-5:] == [data, final, "C_SessionCancel", "C_DestroyObject", "C_CloseSession"]
    assert data in text and final in text and f'"data_comparison": "{comparison}"' in text
    ops = _hmac_coverage(payload)
    (flag,) = ops
    assert flag == f"CKF_MESSAGE_{direction.upper()}"
    assert ops[flag]["message_data"] == {data_label: 1}
    assert ops[flag]["passed"] == {"refused": 1}
    assert ops[flag]["passed_matches_by_method"] == {}
    assert payload["coverage"]["profile"]["operation_pairs"]["independently_matched"] == 0


@pytest.mark.parametrize(("position", "steps"), [("first", 2), ("last", 3)])
@pytest.mark.parametrize(
    ("cancel", "status", "cancel_ckr"),
    [
        ("ok", "succeeded", ck.CKR_OK),
        ("refused", "failed", ck.CKR_OPERATION_CANCEL_FAILED),
        ("interrupted", "interrupted", None),
    ],
)
def test_unexpected_device_error_retains_prefix_and_cancel(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    position: str,
    steps: int,
    cancel: str,
    status: str,
    cancel_ckr: int | None,
) -> None:
    _, traces = _report(tmp_path, f"device-{position}-{cancel}")
    payload, text = _readers(tmp_path, capsys)
    (attempt,) = payload["profiles"]["profile"]["attempts"]
    assert attempt["collection"] == "failed" and attempt["observations"] == []
    error = attempt["measurement_error"]
    assert error["ckr"] == ck.CKR_DEVICE_ERROR and error["stage"] == "C_SignMessageNext"
    ctx = error["context"]
    assert ctx["init_ckr"] == ck.CKR_OK and ctx["completed_steps"] == steps
    assert ctx["call_shape"] == "message_multipart" and "returned_length" not in ctx
    assert ctx["cleanup_stage"] == "C_SessionCancel" and ctx["cleanup_cancel_status"] == status
    assert ctx.get("cleanup_cancel_ckr") == cancel_ckr
    assert ctx.get("cleanup_deferred_to_session_close", False) == (cancel != "ok")
    assert not valid_error({**error, "context": {**ctx, "completed_steps": "unknown"}})
    assert not valid_error({**error, "context": {**ctx, "private_context": 1}})
    (trace,) = traces.values()
    assert trace[trace.index("C_SessionCancel") :] == [
        "C_SessionCancel",
        *(["C_DestroyObject"] if cancel == "ok" else []),
        "C_CloseSession",
    ]
    assert "C_SignMessageNext CKR=0x30" in text and f'"completed_steps": {steps}' in text
    assert f'"cleanup_cancel_status": "{status}"' in text
    ops = _hmac_coverage(payload)
    assert set(ops) == {"CKF_MESSAGE_SIGN"}
    assert ops["CKF_MESSAGE_SIGN"]["partial"] == 1 and not ops["CKF_MESSAGE_SIGN"]["passed"]


def test_final_device_error_keeps_defined_length_and_data_comparison(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _report(tmp_path, "final-device")
    payload, text = _readers(tmp_path, capsys)
    (attempt,) = payload["profiles"]["profile"]["attempts"]
    error = attempt["measurement_error"]
    assert attempt["collection"] == "failed" and not attempt["observations"]
    assert error["ckr"] == ck.CKR_DEVICE_ERROR and error["stage"] == "C_MessageSignFinal"
    assert error["context"]["returned_length"] == 32
    assert error["context"]["data_comparison"] == "match"
    assert '"returned_length": 32' in text and '"data_comparison": "match"' in text


@pytest.mark.parametrize(
    ("mode", "close_receipt", "legacy", "resolved"),
    [
        ("no-cancel", True, False, True),
        ("no-cancel", False, False, False),
        ("no-cancel", True, True, True),
        ("no-cancel", False, True, False),
        ("cancel-refused", True, True, False),
    ],
)
def test_cleanup_disposition_requires_a_bound_close_and_preserves_legacy_facts(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    close_receipt: bool,
    legacy: bool,
    resolved: bool,
) -> None:
    report, _ = _report(tmp_path, mode)
    (attempt,) = report["attempts"]
    assert {"operation": "close_session", "ckr": ck.CKR_OK, "outcome": "ok"} in attempt["cleanup"]
    if not close_receipt or legacy:
        path = tmp_path / "report.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        for row in rows:
            for key, value in row.get("user_properties", []):
                if legacy and key == "pkcs11_characterization_v2":
                    value["context"].pop("cleanup_cancel_status")
                if not close_receipt and key == "pkcs11_process_observations":
                    value[:] = [
                        event for event in value if event.get("operation") != "close_session"
                    ]
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    payload, text = _readers(tmp_path, capsys)
    (attempt,) = payload["profiles"]["profile"]["attempts"]
    assert attempt["collection"] == ("passed" if resolved else "inconclusive")
    (row,) = attempt["observations"]
    assert row["ckr"] == ck.CKR_BUFFER_TOO_SMALL
    assert row["context"].get("cleanup_cancel_status") == (None if legacy else "unavailable")
    ops = _hmac_coverage(payload)
    assert ops["CKF_MESSAGE_SIGN"]["passed"] == ({"rejected": 1} if resolved else {})
    assert ops["CKF_MESSAGE_SIGN"]["partial"] == int(not resolved)
    assert '"cleanup_deferred_to_session_close": true' in text


def test_reader_keeps_signature_forms_and_round_trip_credit_distinct(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    modes = {
        "refused": "message-mac-verify-final-refused",
        "unresolved": "message-mac-cancel-refused",
        "sibling": "message-mac-match",
        "signature_first": "verify-signature-match",
        "round_trip": "message-pq-roundtrip",
    }
    args = []
    for label, mode in modes.items():
        directory = tmp_path / label
        directory.mkdir()
        child, _, _, _ = _native_child(directory, mode)
        assert child.returncode == 0, (child.stdout, child.stderr)
        args.extend(["--report", f"{label}={directory / 'report.jsonl'}"])
    assert report_main([*args, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    pairs = {label: row["operation_pairs"] for label, row in payload["coverage"].items()}
    assert pairs["refused"]["measured"] == 1 and pairs["refused"]["matched"] == 0
    assert pairs["unresolved"]["partial"] == 1 and pairs["unresolved"]["measured"] == 0
    assert pairs["sibling"]["independently_matched"] == 8
    assert pairs["signature_first"]["independently_matched"] == 8
    assert pairs["round_trip"]["independently_matched"] == 0
    assert pairs["round_trip"]["round_trip_only"] == 1
    hmac_rows = [row for row in payload["matrix"] if row["scope"]["mechanism"] == "CKM_SHA256_HMAC"]
    for operation, owner, oracle in (
        ("C_Verify", "sibling", "rfc4231-case1-sha256"),
        ("C_VerifySignature", "signature_first", "fixed-positive-hmac-sha256-short"),
    ):
        (row,) = [
            row
            for row in hmac_rows
            if row["scope"]["operation"] == operation
            and row["scope"]["context"]["call_shape"] == "single"
            and row["profiles"][owner] is not None
            and row["scope"]["oracle"] == oracle
        ]
        assert row["profiles"][owner]["recorded"] == {"match": 1}
        assert row["profiles"]["refused"] is None and row["profiles"]["unresolved"] is None


def test_positive_verify_rejection_keeps_exact_stage_and_verify_cleanup(tmp_path: Path) -> None:
    report, traces = _report(tmp_path, "verify-rejected")
    (attempt,) = report["attempts"]
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    assert row["operation"] == "C_VerifyMessage" and row["ckr"] == ck.CKR_SIGNATURE_INVALID
    assert row["behavior"] == "rejected" and row["oracle"]["comparison"] == "not_applicable"
    assert row["context"]["returned_stage"] == "C_VerifyMessageNext"
    assert row["context"]["final_stage"] == "C_MessageVerifyFinal"
    assert row["context"]["final_ckr"] == ck.CKR_OK
    (trace,) = traces.values()
    assert trace[-4:] == [
        "C_VerifyMessageNext",
        "C_MessageVerifyFinal",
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
    runner = PlainCliRunner()
    full = runner.invoke(app, ["profile", "--list", "--disposable", "--full"])
    assert full.exit_code == 0
    assert sum(_PROBE in row for row in full.stdout.splitlines()) == 32
    for flags in (["--quick", "--disposable"], ["--full"]):
        result = runner.invoke(app, ["profile", "--list", *flags])
        assert result.exit_code == 0 and _PROBE not in result.stdout
