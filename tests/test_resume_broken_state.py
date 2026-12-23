"""A state file that cannot be read is an error with a message, not a traceback."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli.app import app


@pytest.mark.parametrize("text", ['{"units": [', "[]", '{"results": [1]}', ""])
def test_resume_from_a_broken_state_file_exits_2(tmp_path: Path, text: str) -> None:
    state = tmp_path / "state.json"
    state.write_text(text, encoding="utf-8")
    module = tmp_path / "module.so"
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
