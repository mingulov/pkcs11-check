"""Provider-free AEAD message calls through the owned session and native reporter."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization.coverage import _operations
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.raw import types_std as ck
from pkcs11_check.report.profile import main as report_main
from tests._plain_cli_runner import PlainCliRunner
from tests.test_characterization_native_profile import capture, phase, session
from tests.test_profile_disposable_admission import _native_child

_LEAF = "probe_aead_message.py::test_aead_message_public_answer"


def _receipt(tmp_path: Path, mode: str) -> tuple[dict[str, Any], list[str]]:
    result, _, _, traces = _native_child(tmp_path, f"aead-forms-{mode}")
    assert result.returncode == int(mode.startswith(("cancel-", "device-"))), (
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
        assert ctx["aead_data_comparison"] == "match" and ctx["aead_final_ckr"] == ck.CKR_OK
        assert ctx["reported_length"] == ctx["returned_length"]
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
        ("partial-output", "mismatch", 13, "incomplete-output"),  # The tag stays unwritten.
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
    runner = PlainCliRunner()
    full = runner.invoke(app, ["profile", "--list", "--disposable", "--full"])
    assert full.exit_code == 0
    assert sum(_LEAF in node for node in full.stdout.splitlines()) == 14
    for flags in (["--quick", "--disposable"], ["--full"]):
        result = runner.invoke(app, ["profile", "--list", *flags])
        assert result.exit_code == 0 and _LEAF not in result.stdout


@pytest.mark.parametrize("direction", ["encrypt", "decrypt"])
@pytest.mark.parametrize("form", ["single", "multipart"])
@pytest.mark.parametrize("delivery", ["correct", "mutated"])
def test_aead_data_receipt_survives_final_refusal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], direction: str, form: str, delivery: str
) -> None:
    attempt, _ = _receipt(tmp_path, f"final-refused-{delivery}-{form}-{direction}")
    (row,) = attempt["observations"]
    expected = "match" if delivery == "correct" else "mismatch"
    context = row["context"]
    action = direction.title()
    assert context["aead_data_stage"] == f"C_{action}Message" + (
        "Next" if form == "multipart" else ""
    )
    assert context["aead_data_ckr"] == ck.CKR_OK
    assert context["aead_data_comparison"] == expected
    assert context["aead_data_length"] == row["parameters"]["message_length"]
    assert context["aead_final_ckr"] == ck.CKR_FUNCTION_NOT_SUPPORTED
    assert row["oracle"]["comparison"] == "not_applicable"
    report = tmp_path / "report.jsonl"
    operations, _, _ = _operations(profile_report(report))
    evidence = operations[int(ck.CKM_AES_CCM)][f"CKF_MESSAGE_{direction.upper()}"]
    assert evidence["aead_message_data"] == {expected: 1}
    assert evidence["passed"] == {"refused": 1}
    assert not evidence["passed_matches_by_method"]
    args = ["--report", str(report)]
    assert report_main([*args, "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    (parsed,) = document["profiles"]["profile"]["attempts"]
    assert parsed["observations"] == [row]
    cell = next(item for item in document["mechanism_matrix"] if item["hex"] == "0x00001088")
    op = cell["profiles"]["profile"]["operations"][f"CKF_MESSAGE_{direction.upper()}"]
    assert op["aead_message_data"] == {expected: 1}
    assert report_main(args) == 0
    rendered = capsys.readouterr().out
    assert f'"aead_data_comparison": "{expected}"' in rendered
    assert f"AEAD message data {expected}=1" in rendered


@pytest.mark.parametrize(("mode", "length"), [("prefix", 7), ("interior", -1), ("one", 1)])
def test_aead_sparse_output_is_not_established(tmp_path: Path, mode: str, length: int) -> None:
    attempt, _ = _receipt(tmp_path, f"sparse-{mode}")
    (row,) = attempt["observations"]
    context = row["context"]
    reported = row["parameters"]["message_length"]
    assert context["reported_length"] == reported
    assert context["returned_length"] == (reported - 1 if length == -1 else length)
    assert context["effect"] == "incomplete-output"
    assert row["oracle"]["comparison"] == "not_applicable"


@pytest.mark.parametrize(
    ("mode", "steps", "index"),
    [
        ("device-first", 2, 0),
        ("device-terminal", 3, 1),
        ("device-final", 4, 1),
    ],
)
def test_aead_device_error_keeps_stage_progress(
    tmp_path: Path, mode: str, steps: int, index: int
) -> None:
    attempt, _ = _receipt(tmp_path, mode)
    assert attempt["collection"] == "failed"
    error = attempt["measurement_error"]
    assert error["ckr"] == ck.CKR_DEVICE_ERROR
    ctx = error["context"]
    assert ctx["aead_next_index"] == index and ctx["completed_steps"] == steps
    assert ctx["cleanup_cancel_ckr"] == ck.CKR_OK
    if mode == "device-final":
        assert (
            ctx["aead_data_comparison"] == "match" and ctx["aead_final_ckr"] == ck.CKR_DEVICE_ERROR
        )
    else:
        assert error["stage"] == "C_EncryptMessageNext"
        if mode == "device-terminal":
            assert ctx["reported_length"] == ctx["returned_length"] == 13
    operations, _, _ = _operations(profile_report(tmp_path / "report.jsonl"))
    evidence = operations[int(ck.CKM_AES_CCM)]["CKF_MESSAGE_ENCRYPT"]
    assert evidence["partial"] == 1 and not evidence["passed"] and not evidence["recorded"]


@pytest.mark.parametrize("close", ["missing", "ok", "failed", "contradictory"])
def test_aead_deferred_cleanup_requires_bound_clean_close(tmp_path: Path, close: str) -> None:
    node = f"testcases/characterization_disposable/{_LEAF}"
    obs: dict[str, Any] = {
        "operation": "C_EncryptMessage",
        "mechanism": "CKM_AES_CCM",
        "parameters": {},
        "ckr": int(ck.CKR_FUNCTION_NOT_SUPPORTED),
        "behavior": "refused",
        "oracle": {"id": "public-case", "comparison": "not_applicable"},
        "context": {
            "call_shape": "message",
            "returned_stage": "C_EncryptMessage",
            "cleanup_deferred_to_session_close": True,
        },
    }
    receipt = {
        "kind": "fixture_cleanup",
        "phase": "teardown",
        "fixture": "p11_characterization_disposable_session",
        "parent_nodeid": node,
        "operation": "close_session",
        "rv": 0,
        "outcome": "ok",
    }
    if close == "failed":
        receipt.update(rv=int(ck.CKR_DEVICE_ERROR), outcome="error")
    if close == "contradictory":
        obs["context"]["cleanup_cancel_ckr"] = int(ck.CKR_OK)
    make_phase = cast(Callable[..., dict[str, Any]], phase)
    make_session = cast(Callable[..., list[dict[str, Any]]], session)
    teardown = make_phase("teardown", node=node)
    if close != "missing":
        teardown["user_properties"].append(("pkcs11_process_observations", [receipt]))
    path = capture(
        tmp_path / "cleanup.jsonl",
        make_session(
            make_phase("setup", node=node), make_phase("call", node=node, facts=[obs]), teardown
        ),
    )
    profile = profile_report(path)
    (attempt,) = profile["attempts"]
    assert attempt["collection"] == ("passed" if close == "ok" else "inconclusive")
    operations, _, _ = _operations(profile)
    evidence = operations[int(ck.CKM_AES_CCM)]["CKF_MESSAGE_ENCRYPT"]
    assert evidence["passed"] == ({"refused": 1} if close == "ok" else {})


def test_aead_independent_match_establishes_seed_coincidence(tmp_path: Path) -> None:
    attempt, _ = _receipt(tmp_path, "generated-seed-coincidence")
    (row,) = attempt["observations"]
    assert row["parameters"]["check_method"] == "independent_implementation"
    assert row["oracle"]["comparison"] == "match"
    assert row["context"]["returned_length"] == row["parameters"]["message_length"]


def test_aead_probe_defers_cleanup_when_cancel_is_unavailable(tmp_path: Path) -> None:
    child, events, _, traces = _native_child(tmp_path, "aead-forms-no-cancel")
    assert child.returncode == 0, (child.stdout, child.stderr)
    ((node, trace),) = traces.items()
    assert _LEAF in node
    assert trace[-2:] == ["C_EncryptMessageNext", "C_CloseSession"]
    assert set(trace).isdisjoint({"C_SessionCancel", "C_DestroyObject"})
    (bound,) = profile_report(tmp_path / "report.jsonl")["attempts"]
    assert bound["cleanup"] == [{"operation": "close_session", "ckr": 0, "outcome": "ok"}]
    (row,) = bound["observations"]
    assert row["ckr"] == ck.CKR_BUFFER_TOO_SMALL
    ctx = row["context"]
    assert ctx["returned_stage"] == "C_EncryptMessageNext"
    assert ctx["cleanup_deferred_to_session_close"] is True
    assert {"cleanup_stage", "cleanup_cancel_ckr"}.isdisjoint(ctx)

    # Keep the actual probe's receipt and native phase binding, withholding only the close proof.
    removed = []
    for event in events:
        if event.get("when") != "teardown" or event.get("nodeid") != node:
            continue
        for kind, properties in event["user_properties"]:
            if kind == "pkcs11_process_observations":
                closes = [
                    entry for entry in properties if entry.get("operation") == "close_session"
                ]
                removed.extend(closes)
                properties[:] = [entry for entry in properties if entry not in closes]
    assert len(removed) == 1
    unbound = profile_report(capture(tmp_path / "no-close.jsonl", events))
    (deferred,) = unbound["attempts"]
    assert deferred["observations"] == [row] and deferred["cleanup"] == []
    assert deferred["collection"] == "inconclusive"
    assert bound["collection"] == "passed"
    operations, _, _ = _operations(unbound)
    cipher = operations[int(ck.CKM_AES_CCM)]["CKF_MESSAGE_ENCRYPT"]
    assert cipher["partial"] == 1 and not cipher["passed"]


@pytest.mark.parametrize(
    ("iv_form", "direction", "comparison", "effect"),
    [
        ("caller", "encrypt", "mismatch", "incomplete-output"),
        ("generated", "encrypt", "mismatch", "incomplete-output"),
        ("caller", "decrypt", "match", None),
    ],
)
def test_aead_unchanged_tag_distinguishes_output_from_input(
    tmp_path: Path, iv_form: str, direction: str, comparison: str, effect: str | None
) -> None:
    attempt, _ = _receipt(tmp_path, f"tag-unwritten-single-{iv_form}-{direction}")
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    assert row["parameters"]["iv_form"] == iv_form
    ctx = row["context"]
    assert ctx["returned_stage"] == f"C_Message{direction.title()}Final"
    assert ctx["reported_length"] == ctx["returned_length"] == row["parameters"]["message_length"]
    assert ctx["iv_changed_after_data"] is (iv_form == "generated")
    assert row["oracle"]["comparison"] == ctx["aead_data_comparison"] == comparison
    assert ctx.get("effect") == effect


@pytest.mark.parametrize(
    ("form", "shape"), [("single", "message"), ("multipart", "message_multipart")]
)
def test_aead_untouched_tag_is_mismatch_despite_seed_coincidence(
    tmp_path: Path, form: str, shape: str
) -> None:
    attempt, _ = _receipt(tmp_path, f"tag-unwritten-generated-{form}-seed-coincidence")
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    assert row["operation"] == "C_EncryptMessage" and row["ckr"] == ck.CKR_OK
    assert row["parameters"]["iv_form"] == "generated"
    ctx = row["context"]
    assert ctx["call_shape"] == shape
    assert ctx["iv_changed_after_data"] is True
    assert ctx["reported_length"] == row["parameters"]["message_length"] == 32
    assert ctx["returned_length"] == ctx["aead_data_length"] == 31
    assert ctx["effect"] == "incomplete-output"
    assert row["oracle"]["comparison"] == ctx["aead_data_comparison"] == "mismatch"
