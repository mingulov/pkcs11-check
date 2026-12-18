"""Offline controls for distinct collection and feature outcomes."""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from pkcs11_check import classification
from pkcs11_check.cli import characterize_native as command
from pkcs11_check.cli.app import app
from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
from pkcs11_check.core.characterization.native_assessment import Claim, assess, format_table
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_DEVICE_ERROR, CKR_FUNCTION_NOT_SUPPORTED
from pkcs11_check.testcases.characterization import probe_public_digest as digest

NODE = "probe_public_digest.py::test_sha256_abc_single"
PROPERTY = "pkcs11_characterization_v1"


@pytest.mark.parametrize(
    ("scenario", "collection", "feature"),
    [
        ("match", "passed", "demonstrated"),
        ("refusal", "passed", "unsupported"),
        ("param", "passed", "rejected"),
        ("mismatch", "passed", "mismatch"),
        ("crash", "failed", "inconclusive"),
        ("timeout", "failed", "inconclusive"),
        ("no call", "failed", "inconclusive"),
        ("no fact", "failed", "inconclusive"),
        ("skip", "skipped", "not_measured"),
        ("setup skip", "skipped", "not_measured"),
        ("xfail", "failed", "inconclusive"),
        ("xpass", "failed", "inconclusive"),
        ("bad close", "failed", "inconclusive"),
        ("no close", "failed", "inconclusive"),
        ("no finalize", "failed", "inconclusive"),
        ("teardown only", "failed", "inconclusive"),
        ("conflict", "failed", "inconclusive"),
        ("source changed", "failed", "inconclusive"),
        ("interrupted", "failed", "inconclusive"),
    ],
)
def test_independent_axes_from_real_native_export(
    tmp_path: Path, scenario: str, collection: str, feature: str
) -> None:
    raw, results, ledger = (tmp_path / name for name in ("raw.jsonl", "results.json", "v1.jsonl"))
    setup, call, teardown = [
        {"$report_type": "TestReport", "nodeid": NODE, "when": p, "outcome": "passed"}
        for p in ("setup", "call", "teardown")
    ]
    receipt = {"result": "demonstrated"}
    if scenario == "refusal":
        receipt = {"result": "unsupported", "ckr": "CKR_FUNCTION_NOT_SUPPORTED"}
    if scenario == "param":
        receipt = {"result": "rejected", "ckr": "CKR_MECHANISM_PARAM_INVALID"}
    if scenario == "mismatch":
        receipt = {"result": "mismatch"}
    call["user_properties"] = [[PROPERTY, receipt]]
    teardown["user_properties"] = [
        [PROPERTY, receipt],
        [
            "pkcs11_process_observations",
            [
                {
                    "kind": "fixture_cleanup",
                    "fixture": "p11_public_raw_session",
                    "operation": "close_session",
                    "phase": "teardown",
                    "parent_nodeid": NODE,
                    "rv": 0,
                    "outcome": "ok",
                }
            ],
        ],
    ]
    if scenario in {"crash", "timeout"}:
        call["outcome"] = "crashed" if scenario == "crash" else "failed"
    if scenario in {"skip", "xfail"}:
        call["outcome"] = "skipped"
        if scenario == "skip":
            call.pop("user_properties")
            teardown["user_properties"].pop(0)
    if scenario in {"xfail", "xpass"}:
        # Even a claimed result embedded in a wrapped phase is not proof.
        call["wasxfail"] = "private synthetic expected failure reason"
    if scenario in {"no fact", "teardown only"}:
        call.pop("user_properties")
        if scenario == "no fact":
            teardown["user_properties"].pop(0)
    if scenario in {"bad close", "no close"}:
        if scenario == "bad close":
            teardown["user_properties"][1][1][0].update(rv=48, outcome="error")
        else:
            teardown["user_properties"].pop()
    if scenario == "conflict":
        call["user_properties"].append([PROPERTY, {"result": "mismatch"}])
    if scenario == "setup skip":
        setup["outcome"] = "skipped"
        teardown.pop("user_properties")
    phases = [setup, teardown] if scenario in {"setup skip", "no call"} else [setup, call, teardown]
    events = [{"$report_type": "SessionStart"}, *phases]
    if scenario == "timeout":
        events += [{"$report_type": "TeardownFinalize", "outcome": "timeout"}]
    elif scenario not in {"no finalize", "setup skip"}:
        events += [{"$report_type": "TeardownFinalize", "outcome": "ok", "rv": 0}]
    if scenario != "interrupted":
        events += [{"$report_type": "SessionFinish", "exitstatus": 0}]
    raw.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    postprocess_jsonl_to_unified(raw, results, run={"isolation": "none"})
    assert app(args=["evidence-export", str(raw), str(ledger)], standalone_mode=False) in (
        None,
        0,
        1,
    )
    if scenario == "source changed":
        with raw.open("a", encoding="utf-8") as f:
            f.write("\n")
    report = assess(
        results, ledger, [Claim("Exact public test", NODE)], selected_run=True, raw_report=raw
    )
    assert [(r["collection_status"], r["feature_outcome"]) for r in report["rows"]] == [
        (collection, feature)
    ]
    output = "\n".join(format_table(report))
    assert f"Collection: {collection}; feature: {feature}" in output
    assert "private synthetic" not in output
    if scenario in {"xfail", "xpass"}:
        assert "call " + ("xfailed" if scenario == "xfail" else "xpassed") in output

    if scenario in {"mismatch", "refusal", "skip", "xfail", "no close"}:
        run = tmp_path / "live-route"
        # This control uses the new wire receipt, separately from the legacy
        # v1 independent-assessment assertions above.
        observed = {
            "operation": "C_Digest",
            "mechanism": "CKM_SHA256",
            "parameters": {"message_length": 3},
            "ckr": int(CKR_FUNCTION_NOT_SUPPORTED) if scenario == "refusal" else 0,
            "behavior": "refused" if scenario == "refusal" else "returned",
            "oracle": {
                "id": "public_sha256_abc",
                "comparison": {"mismatch": "mismatch", "refusal": "not_applicable"}.get(
                    scenario, "match"
                ),
            },
            "context": {},
        }
        live_events = []
        for record in events:
            if "user_properties" in record:
                props = [
                    [OBSERVATION_PROPERTY, observed] if pair[0] == PROPERTY else pair
                    for pair in record["user_properties"]
                ]
                record = {**record, "user_properties": props}
            live_events.append(record)
        native_bytes = "".join(json.dumps(e) + "\n" for e in live_events).encode("utf-8")
        native_rc = 7 if collection == "failed" else 0

        def mocked_test(args: list[str]) -> int:
            assert args[0] == "test", "characterization should not run a second reader in-line"
            native_log = run / "report.jsonl"
            native_log.write_bytes(native_bytes)
            postprocess_jsonl_to_unified(
                native_log, run / "results.json", run={"isolation": "none"}
            )
            return native_rc

        with (
            patch.object(command, "_discover", return_value=[("Exact public test", NODE)]),
            patch.object(command, "_native", side_effect=mocked_test),
        ):
            cli = CliRunner().invoke(
                app, ["characterize", "--module", "never-load.so", "--run-dir", str(run)]
            )
        assert cli.exit_code == native_rc, cli.output
        saved = run / "report.jsonl"
        assert saved.read_bytes() == native_bytes
        (attempt,) = profile_report(saved, selected=[NODE])["attempts"]
        if scenario in {"mismatch", "refusal", "no close"}:
            assert attempt["collection"] == "passed"  # Native phases, not a cleanup guarantee.
            assert attempt["observations"] == [observed]
        else:
            assert attempt["collection"] == ("skipped" if scenario == "skip" else "inconclusive")
            assert attempt["observations"] == []


@pytest.mark.parametrize("multipart", [False, True])
def test_probe_emits_typed_observation_only_when_data_exists(multipart: bool) -> None:
    probe = digest.test_sha256_abc_stream_1_2 if multipart else digest.test_sha256_abc_single
    fn = "digest_multipart" if multipart else "digest_single"
    operation = "C_DigestFinal" if multipart else "C_Digest"
    session = SimpleNamespace(raw=SimpleNamespace(call_log={}), sh=3, has_mechanism=lambda _: True)

    def invoke() -> dict:
        facts: list[tuple[str, object]] = []
        probe(session, lambda k, v: facts.append((k, v)))
        ((name, value),) = facts
        assert name == OBSERVATION_PROPERTY and valid_observation(value)
        assert isinstance(value, dict)
        assert value["operation"] == operation and value["mechanism"] == "CKM_SHA256"
        assert value["oracle"]["id"] == "rfc6234-sha256-abc"
        return value

    with patch.object(digest, fn, return_value=hashlib.sha256(b"abc").digest()):
        value = invoke()
        assert value["oracle"]["comparison"] == "match" and value["ckr"] == 0
    classification.clear()
    try:
        with patch.object(digest, fn, return_value=b"wrong"):
            value = invoke()
            assert value["oracle"]["comparison"] == "mismatch" and value["ckr"] == 0
        # The ordinary plugin turns wrong_result into a conformance failure.
        # Dedicated measurement must not emit such a classification at all.
        assert not classification.get_records()
    finally:
        classification.clear()
    with patch.object(
        digest,
        fn,
        side_effect=CkrAssertionError(
            "expected refusal", CKR_FUNCTION_NOT_SUPPORTED, operation=operation
        ),
    ):
        value = invoke()
        assert value["behavior"] == "refused" and value["ckr"] == CKR_FUNCTION_NOT_SUPPORTED
        assert value["oracle"]["comparison"] == "not_applicable"
    with (
        patch.object(
            digest, fn, side_effect=CkrAssertionError("unexpected failure", CKR_DEVICE_ERROR)
        ),
        pytest.raises(CkrAssertionError),
    ):
        invoke()
