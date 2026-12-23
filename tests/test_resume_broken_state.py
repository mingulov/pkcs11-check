"""A state file that cannot be read is an error with a message, not a traceback."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner
from tests.test_shard_execution import HEX_B, _cli_root, _plan


@pytest.mark.parametrize("text", ['{"units": [', "[]", '{"results": [1]}', ""])
@pytest.mark.parametrize("module_exists", [True, False])
def test_resume_from_a_broken_state_file_exits_2(
    tmp_path: Path, text: str, module_exists: bool
) -> None:
    state = tmp_path / "state.json"
    state.write_text(text, encoding="utf-8")
    module = tmp_path / "module.so"
    if module_exists:
        module.write_bytes(b"")
    result = CliRunner().invoke(
        app,
        ["test", "--module", str(module), "--resume", "--state-file", str(state)],
        env={"COLUMNS": "1000"},
    )
    assert result.exit_code == 2, result.output
    assert f"state file {state} cannot be read" in result.output
    assert "without --resume" in result.output
    assert state.read_text(encoding="utf-8") == text


@pytest.mark.parametrize("module_exists", [True, False])
def test_resume_from_a_state_file_without_a_run_says_so(
    tmp_path: Path, module_exists: bool
) -> None:
    state = tmp_path / "state.json"
    state.write_text("{}", encoding="utf-8")
    module = tmp_path / "module.so"
    if module_exists:
        module.write_bytes(b"")
    result = CliRunner().invoke(
        app,
        ["test", "--module", str(module), "--resume", "--state-file", str(state)],
        env={"COLUMNS": "1000"},
    )
    assert result.exit_code == 2, result.output
    assert f"state file {state} holds no run" in result.output
    assert state.read_text(encoding="utf-8") == "{}"


@pytest.mark.parametrize(("text", "reason"), [('{"units": [', "cannot be read"), ("{}", "no run")])
def test_planned_resume_refuses_an_unusable_state_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str, reason: str
) -> None:
    _plan(tmp_path)
    _cli_root(tmp_path, monkeypatch)
    args = ["test", "--module", "/nonexistent.so", "--shard-plan", str(tmp_path / "plan")]
    args += ["--shard-index", "0", "--shard-attempt-id", "attempt-1", "--isolation", "file"]
    args += ["--shard-resource-id", "runner-a", "--runtime-equivalence-sha256", HEX_B]
    args += ["--output", "json", "--output-file", str(tmp_path / "attempt" / "results.json")]
    assert PlainCliRunner().invoke(app, args).exit_code == 3
    state = tmp_path / "attempt" / ".pkcs11-check-isolation-state.json"
    state.write_text(text, encoding="utf-8")
    result = PlainCliRunner().invoke(app, [*args, "--resume"], env={"COLUMNS": "1000"})
    assert result.exit_code == 2, result.output
    assert reason in result.output
    assert "--shard-attempt-id" in result.output
    assert state.read_text(encoding="utf-8") == text
