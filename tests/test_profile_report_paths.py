"""Offline CLI accepts unambiguous archive paths containing '='."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pkcs11_check.report.__main__ import main
from pkcs11_check.report.profile import _paths


@pytest.mark.parametrize("bare_flag", ["--report", "--results-json", "--selection"])
@pytest.mark.parametrize("relative", [False, True], ids=["absolute", "dot-relative"])
def test_cli_accepts_equals_in_archive_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bare_flag: str,
    relative: bool,
) -> None:
    archive = tmp_path / "archive=math"
    archive.mkdir()
    node = "testcases/characterization/probe_arithmetic.py::test_two_plus_two"
    report = b"".join(
        (json.dumps(row) + "\n").encode("utf-8")
        for row in [
            {"$report_type": "SessionStart"},
            *(
                {"$report_type": "TestReport", "nodeid": node, "when": when, "outcome": "passed"}
                for when in ("setup", "call", "teardown")
            ),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ]
    )
    roster = f"{node}\n".encode()
    (archive / "report.jsonl").write_bytes(report)
    (archive / "case-nodeids.txt").write_bytes(roster)
    (archive / "profile-selection.json").write_text(
        json.dumps(
            {
                "schema": "pkcs11-check/profile-selection/1",
                "status": "planned",
                "selected": 1,
                "read_only_selected": 1,
                "session_object_selected": 0,
                "roster_sha256": hashlib.sha256(roster).hexdigest(),
                "report": {"sha256": hashlib.sha256(report).hexdigest(), "bytes": len(report)},
            }
        ),
        encoding="utf-8",
    )
    (archive / "results.json").write_text(
        json.dumps({"tool": "pkcs11-check", "kind": "test-run", "summary": {"passed": 1}}),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    args = ["profile", "--json"]
    for flag, name in (
        ("--report", "report.jsonl"),
        ("--results-json", "results.json"),
        ("--selection", "profile-selection.json"),
    ):
        spelling = f"./archive=math/{name}" if relative else str(archive / name)
        args.extend([flag, spelling if flag == bare_flag else f"profile={spelling}"])
    result = main(args)
    captured = capsys.readouterr()
    assert result == 0, captured.err
    assert not captured.err
    evidence = json.loads(captured.out)
    assert evidence["input_errors"] == []
    profile = evidence["profiles"]["profile"]
    (attempt,) = profile["attempts"]
    assert attempt["phases"] == {"setup": "passed", "call": "passed", "teardown": "passed"}
    assert profile["diagnostic_summary"]["reported_summary"] == {"passed": 1}
    assert evidence["selection_coverage"]["bound_profiles"] == ["profile"]


@pytest.mark.parametrize(
    "spelling",
    [r"C:\archive=math\report.jsonl", r"C:report=math.jsonl", r".\archive=math\report.jsonl"],
)
def test_windows_path_spellings_are_not_labels(spelling: str) -> None:
    assert _paths([spelling], "--report") == {"profile": Path(spelling)}


@pytest.mark.parametrize("arg", ["", "valid=", "bad label=report.jsonl", "team:lab=report.jsonl"])
def test_cli_rejects_empty_or_bad_explicit_labels(
    arg: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["profile", "--report", arg]) == 2
    assert "Use --report PATH or LABEL=PATH" in capsys.readouterr().err


def test_cli_still_rejects_duplicate_explicit_labels(capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(["profile", "--report", "dup=archive=one.jsonl", "--report", "dup=second.jsonl"]) == 2
    )
    assert "Repeated label in --report" in capsys.readouterr().err
