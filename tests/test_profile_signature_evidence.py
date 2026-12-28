"""Offline reader controls for internally consistent signature receipts."""

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.characterization.observation import (
    OBSERVATION_PROPERTY,
    signature_cancel_status,
    valid_observation,
)
from pkcs11_check.raw import types_std as ck
from pkcs11_check.report.profile import main as report_main


def _read(
    path: Path,
    capsys: pytest.CaptureFixture[str],
    *receipts: dict[str, Any],
    closed: bool = False,
) -> dict[str, Any]:
    records: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    for index, receipt in enumerate(receipts):
        case = (
            "probe_aes.py::test_aes_public_known_answer"
            if receipt["operation"] == "C_Encrypt"
            else "probe_message_mac.py::test_mac"
        )
        node = f"testcases/characterization_disposable/{case}[{index}]"
        records.extend(
            {
                "$report_type": "TestReport",
                "nodeid": node,
                "when": phase,
                "outcome": "passed",
                "user_properties": [[OBSERVATION_PROPERTY, receipt]] if phase == "call" else [],
            }
            for phase in ("setup", "call", "teardown")
        )
        if closed:
            close = {
                "kind": "fixture_cleanup",
                "phase": "teardown",
                "fixture": "p11_characterization_disposable_session",
                "parent_nodeid": node,
                "operation": "close_session",
                "rv": 0,
                "outcome": "ok",
            }
            records[-1]["user_properties"].append(["pkcs11_process_observations", [close]])
    records.append({"$report_type": "SessionFinish", "exitstatus": 0})
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    assert report_main(["--report", str(path), "--json"]) == 0
    result: dict[str, Any] = json.loads(capsys.readouterr().out)
    return result


def _message_receipt(action: str, shape: str, comparison: str = "match") -> dict[str, Any]:
    operation = f"C_{action}Message"
    data = f"{operation}Next" if shape == "message_multipart" else operation
    final = f"C_Message{action}Final"
    return {
        "operation": operation,
        "mechanism": "CKM_SHA256_HMAC",
        "parameters": {"check_method": "known_answer"},
        "ckr": 0,
        "behavior": "returned",
        "oracle": {"id": "rfc4231-case1-sha256", "comparison": comparison},
        "context": {
            "call_shape": shape,
            "returned_stage": final,
            "data_stage": data,
            "data_ckr": 0,
            "data_comparison": comparison,
            "final_stage": final,
            "final_ckr": 0,
        },
    }


@pytest.mark.parametrize("action", ("Sign", "Verify"))
@pytest.mark.parametrize("shape", ("message", "message_multipart"))
@pytest.mark.parametrize(
    ("data", "primary"), [("mismatch", "match"), ("match", "mismatch"), ("not_applicable", "match")]
)
def test_message_comparison_requires_agreement_at_both_stages(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    action: str,
    shape: str,
    data: str,
    primary: str,
) -> None:
    contradictory = _message_receipt(action, shape, primary)
    contradictory["context"]["data_comparison"] = data
    control = _message_receipt(action, shape, primary)
    report = _read(tmp_path / "comparisons.jsonl", capsys, contradictory, control)
    invalid, valid = report["profiles"]["profile"]["attempts"]
    assert invalid["collection"] == "inconclusive" and invalid["observations"] == []
    assert valid["collection"] == "passed" and valid["observations"] == [control]
    assert not valid_observation(contradictory) and valid_observation(control)
    (row,) = report["mechanism_matrix"]
    operation = row["profiles"]["profile"]["operations"][f"CKF_MESSAGE_{action.upper()}"]
    assert operation["passed"] == {primary: 1}
    assert operation["passed_matches_by_method"] == (
        {"known_answer": 1} if primary == "match" else {}
    )
    assert operation["message_data"] == {primary: 1}


@pytest.mark.parametrize("shape", ("message", "message_multipart"))
@pytest.mark.parametrize("comparison", ("match", "not_applicable"))
def test_successful_final_preserves_rejection_as_the_primary_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], shape: str, comparison: str
) -> None:
    contradictory = _message_receipt("Verify", shape, comparison)
    contradictory["context"].update(
        data_ckr=int(ck.CKR_SIGNATURE_INVALID), data_comparison="not_applicable"
    )
    rejection = _message_receipt("Verify", shape, "not_applicable")
    rejection.update(ckr=int(ck.CKR_SIGNATURE_INVALID), behavior="rejected")
    rejection["context"].update(
        data_ckr=int(ck.CKR_SIGNATURE_INVALID), returned_stage=rejection["context"]["data_stage"]
    )
    report = _read(tmp_path / "rejections.jsonl", capsys, contradictory, rejection)
    assert not valid_observation(contradictory) and valid_observation(rejection)
    invalid, valid = report["profiles"]["profile"]["attempts"]
    assert invalid["collection"] == "inconclusive" and not invalid["observations"]
    assert valid["collection"] == "passed" and valid["observations"] == [rejection]
    (row,) = report["mechanism_matrix"]
    operation = row["profiles"]["profile"]["operations"]["CKF_MESSAGE_VERIFY"]
    assert operation["passed"] == {"mismatch": 1}  # The signature was a correct one.
    assert operation["message_data"] == {"rejected": 1}
    assert report["coverage"]["profile"]["operation_pairs"]["independently_matched"] == 0


def test_message_final_refusal_and_legacy_match_are_distinct(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    refusal = _message_receipt("Sign", "message")
    refusal.update(ckr=int(ck.CKR_FUNCTION_NOT_SUPPORTED), behavior="refused")
    refusal["oracle"]["comparison"] = "not_applicable"
    refusal["context"]["final_ckr"] = int(ck.CKR_FUNCTION_NOT_SUPPORTED)
    forged_match = {**refusal, "oracle": {**refusal["oracle"], "comparison": "match"}}
    unfinished = _message_receipt("Sign", "message")
    unfinished["context"]["returned_stage"] = unfinished["context"]["data_stage"]
    del unfinished["context"]["final_stage"], unfinished["context"]["final_ckr"]
    legacy = _message_receipt("Sign", "message")
    legacy["context"] = {"call_shape": "message", "returned_stage": "C_MessageSignFinal"}
    report = _read(tmp_path / "legacy.jsonl", capsys, refusal, forged_match, unfinished, legacy)
    assert valid_observation(refusal) and not valid_observation(forged_match)
    assert not valid_observation(unfinished)
    assert valid_observation(legacy)
    assert [attempt["observations"] for attempt in report["profiles"]["profile"]["attempts"]] == [
        [refusal],
        [],
        [],
        [legacy],
    ]
    (row,) = report["mechanism_matrix"]
    operation = row["profiles"]["profile"]["operations"]["CKF_MESSAGE_SIGN"]
    assert operation["passed"] == {"refused": 1, "match": 1}
    assert operation["passed_matches_by_method"] == {"known_answer": 1}
    assert operation["message_data"] == {"match": 1}


_CANCEL_STATUSES = ("unavailable", "failed", "interrupted", "succeeded")


@pytest.mark.parametrize("status", _CANCEL_STATUSES)
def test_cipher_cleanup_keeps_its_disposition_without_signature_status(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], status: str
) -> None:
    _assert_cipher_cleanup(tmp_path, capsys, status, closed=True)


@pytest.mark.parametrize("status", _CANCEL_STATUSES)
def test_cipher_cleanup_without_close_keeps_deferred_evidence_partial(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], status: str
) -> None:
    _assert_cipher_cleanup(tmp_path, capsys, status, closed=False)


def _assert_cipher_cleanup(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], status: str, *, closed: bool
) -> None:
    context: dict[str, Any] = {
        "call_shape": "single",
        "returned_stage": "C_Encrypt",
        "completed_steps": 1,
        "init_ckr": 0,
    }
    if status != "succeeded":
        context["cleanup_deferred_to_session_close"] = True
    if status != "unavailable":
        context["cleanup_stage"] = "C_SessionCancel"
    if status in {"succeeded", "failed"}:
        context["cleanup_cancel_ckr"] = (
            0 if status == "succeeded" else int(ck.CKR_OPERATION_CANCEL_FAILED)
        )
    cipher = {
        "operation": "C_Encrypt",
        "mechanism": "CKM_AES_CBC",
        "parameters": {},
        "ckr": int(ck.CKR_BUFFER_TOO_SMALL),
        "behavior": "rejected",
        "oracle": None,
        "context": context,
    }
    incompatible = {**cipher, "context": {**context, "cleanup_cancel_status": status}}
    assert valid_observation(cipher) and not valid_observation(incompatible)
    assert signature_cancel_status(cipher) is None and signature_cancel_status(incompatible) is None
    report = _read(tmp_path / "cipher.jsonl", capsys, cipher, incompatible, closed=closed)
    valid, invalid = report["profiles"]["profile"]["attempts"]
    resolved = status == "succeeded" or closed
    assert valid["collection"] == ("passed" if resolved else "inconclusive")
    assert valid["observations"] == [cipher]
    assert invalid["collection"] == "inconclusive" and invalid["observations"] == []
    (row,) = report["mechanism_matrix"]
    operation = row["profiles"]["profile"]["operations"]["CKF_ENCRYPT"]
    assert operation["recorded"] == {"rejected": 1}
    assert operation["passed"] == ({"rejected": 1} if resolved else {})
    assert operation["partial"] == int(not resolved)
