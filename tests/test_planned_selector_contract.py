"""Conflicting slow filters must not become an affirmative slow selection."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.cli import list_tests_cmd, shard_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PIPED
from tests.test_shard_planner import _plan_args, runner
from tests.test_shard_planner import _planner_env as _planner_env

BOTH = ["--skip-slow", "--only-slow"]


def test_list_rejects_both_before_collecting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called = []

    def collect(*args, **kwargs):
        called.append(True)
        return []

    monkeypatch.setattr(list_tests_cmd, "collect_pytest_nodeids_with_files", collect)
    result = PIPED.invoke(app, ["list-tests", *BOTH, str(tmp_path)])
    assert result.exit_code == 2, result.output
    assert "mutually exclusive" in result.output
    assert result.stdout == ""
    assert not called


def test_planner_rejects_both_before_preflight(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    called = []
    preflight = shard_cmd.run_preflight_subprocess

    def track(*args, **kwargs):
        called.append(True)
        return preflight(*args, **kwargs)

    monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", track)
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out, *BOTH))
    assert result.exit_code == 2, result.output
    assert "mutually exclusive" in result.output
    assert not called
    assert not out.exists()


def test_planned_worker_rejects_both_before_admission(tmp_path: Path) -> None:
    module = tmp_path / "empty.so"
    module.write_bytes(b"")
    plan = tmp_path / "plan.json"
    plan.write_text("{}", encoding="utf-8")
    out = tmp_path / "attempt" / "results.json"
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--shard-plan",
            str(plan),
            "--shard-index",
            "0",
            "--shard-attempt-id",
            "one",
            "--shard-resource-id",
            "one",
            "--runtime-equivalence-sha256",
            "0" * 64,
            "--isolation",
            "file",
            "--output",
            "json",
            "--output-file",
            str(out),
            *BOTH,
        ],
    )
    assert result.exit_code == 2, result.output
    assert "mutually exclusive" in result.output
    assert not out.parent.exists()
