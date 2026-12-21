"""Provider-free AEAD message calls through the owned session and native reporter."""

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

_LEAF = "probe_aead_message.py::test_aead_message_public_answer"


def _receipt(tmp_path: Path, mode: str) -> tuple[dict[str, Any], list[str]]:
    result, _, _, traces = _native_child(tmp_path, f"aead-forms-{mode}")
    assert result.returncode == int(mode in ("cancel-interrupted", "cancel-refused")), (
        result.stdout,
        result.stderr,
    )
    ((node, trace),) = traces.items()
    assert _LEAF in node
    (attempt,) = profile_report(tmp_path / "report.jsonl")["attempts"]
    return attempt, trace


def test_message_aead_matrix_uses_both_directions_and_owned_objects(tmp_path: Path) -> None:
    result, _, counts, traces = _native_child(tmp_path, "aead-forms-match")
    assert result.returncode == 0, (result.stdout, result.stderr)
    attempts = profile_report(tmp_path / "report.jsonl")["attempts"]
    assert len(attempts) == 14
    matrix = set()
    for attempt in attempts:
        assert attempt["collection"] == "passed"
        (row,) = attempt["observations"]
        operation, params, ctx = row["operation"], row["parameters"], row["context"]
        direction = params["key_usage"]
        action = direction.title()
        assert operation == f"C_{action}Message" and row["ckr"] == ck.CKR_OK
        assert row["oracle"]["comparison"] == "match"
        assert params["tag_layout"] == "separate"
        assert ctx["returned_length"] == params["message_length"]
        assert ctx["returned_stage"] == f"C_Message{action}Final"
        if params["iv_form"] == "generated":
            assert params["check_method"] == "independent_implementation"
            assert ctx["iv_changed_after_data"] is True
        else:
            assert params["check_method"] == "known_answer"
            assert ctx["iv_changed_after_data"] is False
        trace = traces[attempt["node"]]
        suffix = trace[trace.index("C_CreateObject") :]
        data_calls = (
            [operation + "Begin", operation + "Next", operation + "Next"]
            if ctx["call_shape"] == "message_multipart"
            else [operation]
        )
        assert suffix == [
            "C_CreateObject",
            f"C_Message{action}Init",
            *data_calls,
            ctx["returned_stage"],
            "C_DestroyObject",
            "C_CloseSession",
        ]
        matrix.add((row["mechanism"], direction, ctx["call_shape"], params["iv_form"]))
    assert matrix == {
        *(
            ("CKM_AES_GCM", direction, "message_multipart", "caller")
            for direction in ("encrypt", "decrypt")
        ),
        *(
            (mechanism, direction, shape, "caller")
            for mechanism in ("CKM_AES_CCM", "CKM_CHACHA20_POLY1305")
            for direction in ("encrypt", "decrypt")
            for shape in ("message", "message_multipart")
        ),
        *(
            ("CKM_AES_CCM", "encrypt", shape, "generated")
            for shape in ("message", "message_multipart")
        ),
    }
    assert counts["C_CreateObject"] == counts["C_DestroyObject"] == 14


@pytest.mark.parametrize(
    ("mode", "prerequisite"),
    [("missing-next", "C_EncryptMessageNext"), ("no-multi", "CKF_MULTI_MESSAGE")],
)
def test_message_aead_checks_continuation_prerequisites_before_import(
    tmp_path: Path, mode: str, prerequisite: str
) -> None:
    attempt, trace = _receipt(tmp_path, mode)
    assert attempt["collection"] == "skipped" and attempt["observations"] == []
    assert attempt["admission"]["prerequisite"] == prerequisite
    assert "C_CreateObject" not in trace and "C_MessageEncryptInit" not in trace


@pytest.mark.parametrize(
    ("mode", "stage", "rv"),
    [
        ("begin-refused", "C_EncryptMessageBegin", ck.CKR_FUNCTION_NOT_SUPPORTED),
        ("next-refused", "C_EncryptMessageNext", ck.CKR_BUFFER_TOO_SMALL),
        ("final-refused", "C_MessageEncryptFinal", ck.CKR_FUNCTION_NOT_SUPPORTED),
        ("cancel-interrupted", "C_EncryptMessageNext", ck.CKR_BUFFER_TOO_SMALL),
        ("cancel-refused", "C_EncryptMessageNext", ck.CKR_BUFFER_TOO_SMALL),
    ],
)
def test_message_aead_refusal_and_cleanup_are_retained(
    tmp_path: Path, mode: str, stage: str, rv: int
) -> None:
    attempt, trace = _receipt(tmp_path, mode)
    (row,) = attempt["observations"]
    ctx = row["context"]
    assert row["ckr"] == rv and ctx["returned_stage"] == stage
    assert row["oracle"]["comparison"] == "not_applicable"
    assert ctx["cleanup_stage"] == "C_SessionCancel"
    if mode.startswith("cancel-"):
        assert attempt["collection"] == "failed"
        assert ctx["cleanup_deferred_to_session_close"] is True
        assert trace[-2:] == ["C_SessionCancel", "C_CloseSession"]
        if mode == "cancel-refused":
            assert ctx["cleanup_cancel_ckr"] == ck.CKR_OPERATION_CANCEL_FAILED
        else:
            assert "cleanup_cancel_ckr" not in ctx
    else:
        assert attempt["collection"] == "passed"
        assert ctx["cleanup_cancel_ckr"] == ck.CKR_OK
        assert trace[-3:] == ["C_SessionCancel", "C_DestroyObject", "C_CloseSession"]


@pytest.mark.parametrize(
    ("mode", "comparison", "output_length", "effect"),
    [
        ("wrong-tag", "mismatch", None, None),
        ("no-output", "mismatch", 0, "no-output"),
        ("no-output-zero-length", "mismatch", 0, "no-output"),
        ("no-output-generated", "mismatch", 0, "no-output"),
        ("no-output-generated-zero-length", "mismatch", 0, "no-output"),
        ("partial-output", "mismatch", 13, "incomplete-output"),
        ("nonce-unchanged", "not_applicable", None, None),
        ("nonce-length-only", "not_applicable", None, None),
    ],
)
def test_message_aead_report_preserves_the_output_check(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    comparison: str,
    output_length: int | None,
    effect: str | None,
) -> None:
    attempt, _ = _receipt(tmp_path, mode)
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    assert row["oracle"]["comparison"] == comparison
    if output_length is not None:
        assert row["context"]["returned_length"] == output_length
    assert row["context"].get("effect") == effect
    if mode.startswith("nonce-"):
        assert row["context"]["iv_changed_after_data"] is False
        assert row["parameters"]["check_method"] == "independent_implementation"
    if "generated" in mode:
        assert row["context"]["iv_changed_after_data"] is True
        assert row["parameters"]["check_method"] == "independent_implementation"
    args = ["--report", str(tmp_path / "report.jsonl")]
    assert report_main([*args, "--json"]) == 0
    (parsed,) = json.loads(capsys.readouterr().out)["profiles"]["profile"]["attempts"]
    assert parsed["observations"] == [row]
    assert report_main(args) == 0
    rendered = capsys.readouterr().out
    stage = "C_EncryptMessageNext" if mode == "nonce-length-only" else "C_MessageEncryptFinal"
    assert "CKM_AES_CCM" in rendered and stage in rendered
    assert comparison in rendered
    if effect is not None:
        assert f'"effect": "{effect}"' in rendered
        assert f'"returned_length": {output_length}' in rendered


def test_new_aead_message_forms_are_full_disposable_only() -> None:
    runner = CliRunner()
    full = runner.invoke(app, ["profile", "--list", "--disposable", "--full"])
    assert full.exit_code == 0
    assert sum(_LEAF in node for node in full.stdout.splitlines()) == 14
    for flags in (["--quick", "--disposable"], ["--full"]):
        result = runner.invoke(app, ["profile", "--list", *flags])
        assert result.exit_code == 0 and _LEAF not in result.stdout
