"""Preflight metadata belongs to its own portable phase, not a passed pytest case."""

from pathlib import Path

from pkcs11_check.core.characterization.native_profile import profile_report
from tests.test_characterization_native_profile import capture, special

_NODE = "testcases/characterization/probe_public_platform.py::test_library_version"


def _discovery(operation="C_GetInfo", node=_NODE):
    return {
        "$report_type": "ProfileDiscovery",
        "schema": "pkcs11-check/profile-discovery/1",
        "phase": "discovery",
        "nodeid": node,
        "field_evidence": {
            "operation": operation,
            "word_bits": 64,
            "samples": [{"ckr": 0, "fields": {"library_version": [2, 0]}}],
        },
    }


def test_preflight_receipt_survives_without_counting_a_case(tmp_path: Path):
    report = capture(
        tmp_path / "report",
        [special("SessionStart"), _discovery(), special("SessionFinish", exitstatus=2)],
    )
    document = profile_report(report, selected=[_NODE])
    assert document["attempts"] == []
    assert document["not_seen"] == [_NODE]
    [receipt] = document["discovery"]
    assert receipt["phase"] == "discovery"
    assert receipt["binding"] == "preflight-record"
    assert receipt["line"] == 2
    assert receipt["field_evidence"]["field_status"]["library_version"]["status"] == "single_sample"
    [unbound] = profile_report(report, merged_unbound=True)["discovery"]
    assert unbound["binding"] == "unbound-discovery-record"


def test_invalid_or_session_scoped_preflight_record_is_not_retained(tmp_path: Path):
    forbidden = "testcases/characterization/probe_public_session.py::test_public_session_info"
    path = capture(
        tmp_path / "report",
        [
            _discovery(node=forbidden),
            {**_discovery(), "schema": "unknown"},
            _discovery("C_GetTokenInfo"),
        ],
    )
    doc = profile_report(path)
    assert doc["discovery"] == []
    assert doc["source"]["invalid_observations"] == 3


def test_offline_text_distinguishes_discovery_from_execution(tmp_path, capsys):
    from pkcs11_check.report.profile import main

    path = capture(tmp_path / "report", [_discovery()])
    assert main(["--report", str(path), "--metadata-details"]) == 0
    out = capsys.readouterr().out
    assert "Preflight discovery: 1 receipt(s), not executed test cases." in out
    assert "library_version: single_sample [[2, 0]]" in out
    assert "0 profiling attempt(s)" in out


def test_profile_cli_binds_saved_discovery_only_for_a_blocked_run(tmp_path):
    import hashlib
    import json
    from unittest.mock import patch

    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    for blocked in (True, False):
        out = tmp_path / ("blocked" if blocked else "healthy")

        def fake_native(args):
            from pkcs11_check.core.characterization.discovery import discovery_request_args

            request = discovery_request_args()
            assert request == [
                "--profile-discovery-path",
                str(out / "preflight-profile.jsonl"),
                "--profile-discovery-node",
                _NODE,
            ]
            original = [special("SessionStart")]
            if not blocked:
                original.append({"$report_type": "TestReport", "when": "setup", "nodeid": _NODE})
            original.append(special("SessionFinish", exitstatus=2 if blocked else 0))
            capture(out / "report.jsonl", original)
            capture(Path(request[1]), [_discovery()])
            # A killed native child may leave a torn last receipt; keep the prior row.
            with Path(request[1]).open("ab") as stream:
                stream.write(b'{"truncated')
            (out / "results.json").write_text("{}", encoding="utf-8")
            return 2 if blocked else 0

        with patch("pkcs11_check.cli.profile_cmd._native", side_effect=fake_native):
            result = PlainCliRunner().invoke(
                app,
                [
                    "profile",
                    "--module",
                    "inert-unused.so",
                    "--run-dir",
                    str(out),
                    "--target",
                    _NODE,
                ],
            )
        assert result.exit_code == (2 if blocked else 0), (result.output, result.exception)
        report = out / "report.jsonl"
        doc = profile_report(report)
        assert bool(doc["discovery"]) is blocked
        bound = json.loads((out / "profile-selection.json").read_text(encoding="utf-8"))
        assert bound["report"]["sha256"] == hashlib.sha256(report.read_bytes()).hexdigest()
