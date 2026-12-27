"""A mistake of the user ends with exit code 2 and says what to do, not with an inner error."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import typer

from pkcs11_check.cli import doctor_cmd, profile_cmd, shard_cmd
from pkcs11_check.cli._resume import choice_of_run, why_not_the_saved_run
from pkcs11_check.cli.app import app
from pkcs11_check.core._run_units import FileRunState
from pkcs11_check.core._unit_discovery import load_isolation_policy
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.core.test_selection import load_case_selection
from tests._plain_cli_runner import PlainCliRunner

DEEP = "[" * 200_000


def _resume(state: Path, module: Path) -> Any:
    return PlainCliRunner().invoke(
        app,
        ["test", "--module", str(module), "--resume", "--state-file", str(state)],
        env={"COLUMNS": "1000"},
    )


def test_resume_from_a_state_file_nested_too_deeply(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text('{"units": ' + DEEP, encoding="utf-8")
    result = _resume(state, tmp_path / "module.so")
    assert result.exit_code == 2, result.output
    assert f"state file {state} cannot be read" in result.output


def test_resume_from_a_folder(tmp_path: Path) -> None:
    module = tmp_path / "module.so"
    module.write_bytes(b"")
    result = _resume(tmp_path, module)
    assert result.exit_code == 2, result.output
    assert "Errno" not in result.output


_HERE = Path("/new/site-packages/pkcs11_check/testcases").absolute()
_THERE = "/old/site-packages/pkcs11_check/testcases/test_aes.py"


@pytest.mark.parametrize("choice", [choice_of_run(isolation="auto", targets=()), None])
def test_resume_of_a_run_of_another_installation(choice: dict[str, Any] | None) -> None:
    """All tests of one installation are other files than all tests of another one."""
    now = choice_of_run(isolation="auto", targets=())
    state = FileRunState([f"{_THERE}::test_one"], "", [], choice=choice)
    said = str(why_not_the_saved_run(state, now, tests=_HERE))
    assert "is of another installation of pkcs11-check" in said and "test_aes.py" in said
    assert "start again without --resume" in said
    same = FileRunState([str(_HERE / "test_aes.py") + "::test_one"], "", [], choice=choice)
    assert why_not_the_saved_run(same, now, tests=_HERE) is None


def test_resume_of_files_that_the_user_named_somewhere_else() -> None:
    choice = choice_of_run(isolation="auto", targets=[_THERE])
    state = FileRunState([_THERE], "", [], choice=choice)
    now = choice_of_run(isolation="auto", targets=())
    assert why_not_the_saved_run(state, now, tests=_HERE) is None


def test_a_selection_manifest_nested_too_deeply(tmp_path: Path) -> None:
    manifest = tmp_path / "selection.json"
    manifest.write_text(DEEP, encoding="utf-8")
    with pytest.raises(ValueError, match="nested too deeply"):
        load_case_selection(manifest)


@pytest.mark.parametrize("field", ["promoted_files", "crashed_tests"])
@pytest.mark.parametrize("value", [7, "test_a.py", {"a": 1}, None])
def test_an_isolation_policy_with_another_kind_of_value(
    tmp_path: Path, field: str, value: object
) -> None:
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"backends": {"abc": {field: value}}}), encoding="utf-8")
    with pytest.raises(ValueError, match=f"invalid isolation policy file.*{field}"):
        load_isolation_policy(policy)


def test_a_profile_folder_that_is_there_already(tmp_path: Path) -> None:
    folder = tmp_path / "profile"
    folder.mkdir()
    module = tmp_path / "module.so"
    module.write_bytes(b"")
    result = PlainCliRunner().invoke(
        app, ["profile", "--module", str(module), "--run-dir", str(folder)], env={"COLUMNS": "1000"}
    )
    assert result.exit_code == 2, result.output
    assert "Errno" not in result.output
    assert f"{folder} exists already" in result.output and "another --run-dir" in result.output


def test_a_complete_profile_report_is_compared_with_the_plan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The report of all cases has more than 16 MiB."""
    report = tmp_path / "report.jsonl"
    filler = json.dumps({"$report_type": "Other", "text": "x" * 1_000_000}) + "\n"
    with report.open("w", encoding="utf-8") as out:
        for _ in range(20):
            out.write(filler)
    case = profile_cmd._Case(tmp_path / "test_a.py", "test_one", "testcases/test_a.py::test_one")
    profile_cmd._explain_unseen(report, [case])
    said = capsys.readouterr().out
    assert "truncated" not in said and "1 planned case" in said


def _doctor(monkeypatch: pytest.MonkeyPatch, module: Path, error: str) -> None:
    manifest = CapabilityManifest(
        status="error",
        module_path=str(module),
        requested_interface="auto",
        interface_version=None,
        slot_index=0,
        slot_count=0,
        mechanisms=[],
        error=error,
    )
    monkeypatch.setattr(doctor_cmd, "run_preflight_subprocess", lambda *_a, **_k: manifest)
    doctor_cmd.doctor_command(module=module, interface="auto", slot=0, pin=None, timeout=10)


def test_doctor_names_a_missing_library_of_the_module(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    module = tmp_path / "module.so"
    module.write_bytes(b"\x7fELF")
    error = "OSError: libother.so.1: cannot open shared object file: No such file or directory"
    with pytest.raises(typer.Exit) as ended:
        _doctor(monkeypatch, module, error)
    assert ended.value.exit_code == 1
    said = " ".join(capsys.readouterr().out.split())
    assert "a library that the module itself needs" in said


@pytest.mark.skipif(sys.platform == "win32", reason="a closed pipe is another error there")
def test_a_report_into_a_closed_pipe_ends_quietly(tmp_path: Path) -> None:
    report = tmp_path / "report.jsonl"
    report.write_text("", encoding="utf-8")
    reader, writer = os.pipe()
    os.close(reader)
    code = "import sys; from pkcs11_check.report.__main__ import main; sys.exit(main(sys.argv[1:]))"
    try:
        ended = subprocess.run(
            [sys.executable, "-c", code, "profile", "--help"],
            stdout=writer,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
    finally:
        os.close(writer)
    assert "Traceback" not in ended.stderr and "BrokenPipe" not in ended.stderr, ended.stderr
    assert ended.returncode == 141


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such pipe")
def test_a_reader_that_stops_ends_the_profile_list_quietly() -> None:
    """As ``pkcs11-check profile --list | head`` does."""
    command = [sys.executable, "-m", "pkcs11_check", "profile", "--list"]
    reading, writing = os.pipe()
    os.close(reading)
    try:
        ended = subprocess.run(
            command, stdout=writing, stderr=subprocess.PIPE, encoding="utf-8", timeout=120
        )
    finally:
        os.close(writing)
    assert ended.stderr == "", ended.stderr


def test_the_planner_says_why_it_cannot_use_the_module(capsys: pytest.CaptureFixture[str]) -> None:
    refused = CapabilityManifest(
        status="error",
        module_path="module.so",
        requested_interface="auto",
        interface_version=None,
        slot_index=9,
        slot_count=2,
        mechanisms=[],
        error="slot 9 not found",
    )
    with pytest.raises(typer.Exit) as ended:
        shard_cmd._require_admission(refused)
    assert ended.value.exit_code == 2
    assert "(status=error): slot 9 not found" in " ".join(capsys.readouterr().err.split())
