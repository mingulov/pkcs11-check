"""Tests for pkcs11-check shard-units default directory (U10)."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

runner = PlainCliRunner()


def test_shard_units_default_resolves_inside_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """U10: no --testcases means the shipped testcases, whatever the cwd."""
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["shard-units", "-n", "2"])
    assert result.exit_code == 0, result.output
    assert "test_" in result.output


def test_shard_units_explicit_testcases_wins(tmp_path: Path) -> None:
    """U10: an explicit --testcases still selects that directory."""
    case_dir = tmp_path / "cases"
    case_dir.mkdir()
    (case_dir / "test_only.py").write_text("x = 1\n", encoding="utf-8")
    result = runner.invoke(app, ["shard-units", "-n", "1", "--testcases", str(case_dir)])
    assert result.exit_code == 0, result.output
    assert "test_only.py" in result.output


@pytest.mark.parametrize(
    ("directory", "files", "shards", "zero_history"),
    [
        ("cases", 4, 2, False),
        ("cases with spaces", 4, 2, False),
        ("O'Brien", 1, 1, False),
        ("excess", 2, 3, False),
        ("skipped", 6, 3, True),
    ],
    ids=["ordinary", "spaces", "apostrophe", "excess", "all_zero"],
)
def test_shard_lines_round_trip_each_target_or_refuse_before_output(
    directory: str,
    files: int,
    shards: int,
    zero_history: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The documented PKCS11_CHECK_TARGETS consumer parses each line with shlex.

    S37: it launches the default suite for a blank target list, not an idle
    worker. Preserve the JSON plan API; let lines reject an unrepresentable
    batch.
    """
    monkeypatch.chdir(tmp_path)
    root = Path(directory)
    root.mkdir()
    targets = [root / f"test_case{i}.py" for i in range(files)]
    for target in targets:
        target.touch()
    args = ["shard-units", "-n", str(shards), "--testcases", directory]
    if zero_history:
        units = [{"target": str(path), "duration_s": 0.0} for path in targets]
        Path("prior.json").write_text(json.dumps({"units": units}), encoding="utf-8")
        args += ["--prior-results", "prior.json"]
    machine = runner.invoke(app, [*args, "--format", "json"])
    assert machine.exit_code == 0, machine.output
    plan = json.loads(machine.stdout)["shards"]
    assert len(plan) == shards
    assert sorted(item for group in plan for item in group) == sorted(map(str, targets))

    default = runner.invoke(app, args)
    if default.exit_code == 2:
        assert directory not in {"cases", "skipped"}, "representable plans must still work"
        assert not default.stdout.strip()
        assert "json" in default.stderr.lower()
        return
    assert default.exit_code == 0, default.output
    rows = default.stdout.splitlines()
    assert len(rows) == shards
    assert all(row.strip() for row in rows), "blank targets launch the default suite"
    try:
        actual = [shlex.split(row) for row in rows]
    except ValueError as exc:
        pytest.fail(f"invalid target quoting: {exc}")
    assert actual == plan, "shell targets differ from the JSON plan"


def test_shard_units_unknown_format_cannot_fall_back_to_lines(tmp_path: Path) -> None:
    (tmp_path / "test_only.py").touch()
    result = runner.invoke(
        app, ["shard-units", "-n", "1", "--testcases", str(tmp_path), "--format", "jsno"]
    )
    assert result.exit_code == 2, "format typo silently produced shell lines"
