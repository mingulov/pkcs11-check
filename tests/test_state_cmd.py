"""Tests for pkcs11-check state command."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core._report_records import _report_record_cache_path
from pkcs11_check.core.file_runner import (
    _append_recovery_attempt_wrappers,
    load_run_state,
    state_results_by_status,
)
from tests._plain_cli_runner import PIPED, PlainCliRunner

# Strips ANSI so assertions on message content hold regardless of the caller's
# terminal environment (FORCE_COLOR/TERM). See tests/_plain_cli_runner.py.
runner = PlainCliRunner()


def test_state_command_renders_state_file(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        """{
  "fingerprint": "abc123",
  "units": ["a.py", "b.py"],
  "results": [
    {"target": "a.py", "status": "passed", "returncode": 0, "duration_s": 0.1},
    {"target": "b.py", "status": "crashed", "returncode": -11, "duration_s": 1.4}
  ]
}
""",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["state", str(state_file)])

    assert result.exit_code == 0
    assert "State File" in result.output
    assert "Status Summary" in result.output
    assert "crashed" in result.output


def test_state_command_renders_policy_file(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        """{
  "backends": {
    "deadbeef": {
      "promoted_files": ["/tmp/test_demo.py"],
      "crashed_tests": ["/tmp/test_demo.py::test_case"]
    }
  }
}
""",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["state", str(policy_file)])

    assert result.exit_code == 0
    assert "Policy File" in result.output
    assert "Backend Policies" in result.output


def test_state_command_json_output_echoes_file(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text('{"fingerprint":"abc123","units":[],"results":[]}\n', encoding="utf-8")

    result = PIPED.invoke(app, ["state", "--output", "json", str(state_file)])

    assert result.exit_code == 0
    assert '"fingerprint": "abc123"' in result.output


def _state(*results: tuple[str, str], units: int = 2) -> str:
    return json.dumps(
        {
            "fingerprint": "abc123",
            "units": [f"{index}.py" for index in range(units)],
            "results": [
                {"target": target, "status": status, "returncode": 0, "duration_s": 0.1}
                for target, status in results
            ],
        }
    )


_FIRST = _state(("a.py", "passed"))
_SECOND = _state(("a.py", "passed"), ("b.py", "failed"))


@pytest.mark.parametrize("replaced_after", [1, 2, 3])
def test_state_command_shows_one_checkpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replaced_after: int
) -> None:
    """A run replaces its state file while the command reads it."""
    state_file = tmp_path / "state.json"
    state_file.write_text(_FIRST, encoding="utf-8")
    read_text, reads = Path.read_text, []

    def racing(path: Path, *args: Any, **kwargs: Any) -> str:
        text = read_text(path, *args, **kwargs)
        if path == state_file:
            reads.append(path)
            if len(reads) == replaced_after:
                state_file.write_text(_SECOND, encoding="utf-8")
        return text

    monkeypatch.setattr(Path, "read_text", racing)
    result = runner.invoke(app, ["state", str(state_file)])

    assert result.exit_code == 0, result.output
    second = "Results: 2" in result.output
    assert second or "Results: 1" in result.output
    assert second == ("failed" in result.output) == ("b.py" in result.output)


def test_state_command_keeps_unverified_completion_out_of_the_status_totals(
    tmp_path: Path,
) -> None:
    state_file = tmp_path / "state.json"
    data = json.loads(_SECOND)
    data["results"][1]["completion_verified"] = False
    state_file.write_text(json.dumps(data), encoding="utf-8")

    result = runner.invoke(app, ["state", str(state_file)])

    assert result.exit_code == 0, result.output
    assert "Completion not verified: 1" in result.output
    table = result.output.split("Status Summary")[1].split("Completion not verified")[0]
    assert "incomplete" not in table


def _files_beside(folder: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(folder)): path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


@pytest.mark.parametrize("output", ["rich", "json"])
def test_state_command_changes_no_file_of_a_running_run(tmp_path: Path, output: str) -> None:
    """A run that re-queued a unit has a journal and record caches beside its state."""
    state_file = tmp_path / "state.json"
    state_file.write_text(_state(("0.py", "passed"), ("1.py", "crashed")), encoding="utf-8")
    for unit in ("0.py", "1.py"):
        cache = _report_record_cache_path(state_file, unit)
        cache.parent.mkdir(exist_ok=True)
        cache.write_text('{"$report_type": "TestReport"}\n', encoding="utf-8")
    _append_recovery_attempt_wrappers(
        state_file,
        [
            {
                "target": "1.py",
                "reason": "daemon-recovery-requeue",
                "status": "crashed",
                "returncode": -11,
                "completion_verified": False,
                "attempt": 1,
                "records": [],
            }
        ],
    )
    before = _files_beside(tmp_path)

    result = runner.invoke(app, ["state", "--output", output, str(state_file)])

    assert result.exit_code == 0, result.output
    assert _files_beside(tmp_path) == before
    if output == "rich":
        # The superseded result of the re-queued unit is not counted.
        assert "Results: 1" in result.output

    assert state_results_by_status(state_file)["passed"] == 1
    assert _files_beside(tmp_path) == before

    # The run itself still removes the records that it replaces.
    assert load_run_state(state_file) is not None
    assert not _report_record_cache_path(state_file, "1.py").exists()
    assert _report_record_cache_path(state_file, "0.py").exists()
