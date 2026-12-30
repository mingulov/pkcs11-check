"""Tests for pkcs11-check shard-units default directory (U10)."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.compare_results import missing_results
from pkcs11_check.report.health import incomplete_banner
from tests._plain_cli_runner import PIPED, PlainCliRunner

runner = PlainCliRunner()


def test_shard_units_default_resolves_inside_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """U10: no --testcases means the shipped testcases, whatever the cwd."""
    monkeypatch.chdir(tmp_path)
    result = PIPED.invoke(app, ["shard-units", "-n", "2"])
    assert result.exit_code == 0, result.output
    assert "test_" in result.output


def test_shard_units_explicit_testcases_wins(tmp_path: Path) -> None:
    """U10: an explicit --testcases still selects that directory."""
    case_dir = tmp_path / "cases"
    case_dir.mkdir()
    (case_dir / "test_only.py").write_text("x = 1\n", encoding="utf-8")
    result = PIPED.invoke(app, ["shard-units", "-n", "1", "--testcases", str(case_dir)])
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
    machine = PIPED.invoke(app, [*args, "--format", "json"])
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
    result = PIPED.invoke(
        app, ["shard-units", "-n", "1", "--testcases", str(tmp_path), "--format", "jsno"]
    )
    assert result.exit_code == 2, "format typo silently produced shell lines"


def _legacy_input(root: Path, name: str) -> Path:
    from tests.test_merge_sharding import _testreport, _write_shard

    target = f"test_{name}.py"
    dest = root / name
    _write_shard(
        dest,
        [{"target": target, "status": "passed"}],
        {"passed": 1, "failed": 0, "total": 1, "incomplete": False},
        [_testreport(f"{target}::test_one", "passed")],
    )
    return dest


@pytest.mark.parametrize("mode", ["complete", "omitted", "named-missing", "unspecified"])
def test_merge_legacy_count_checks_omitted_inputs(tmp_path: Path, mode: str) -> None:
    inputs = [_legacy_input(tmp_path, "first")]
    if mode == "complete":
        inputs.append(_legacy_input(tmp_path, "second"))
    elif mode == "named-missing":
        inputs.append(tmp_path / "absent")
    expected = [] if mode == "unspecified" else ["--expect", "2"]
    output = tmp_path / "merged"
    result = runner.invoke(
        app, ["merge-shards", *map(str, inputs), "--output", str(output), *expected]
    )
    incomplete = mode in ("omitted", "named-missing")
    assert result.exit_code == int(incomplete), result.output
    data = json.loads((output / "results.json").read_text(encoding="utf-8"))
    assert data["summary"]["incomplete"] is incomplete
    assert data["summary"]["passed"] == len(data["units"]) == (2 if mode == "complete" else 1)
    assert data["shards"]["count"] == len(inputs)
    if mode == "unspecified":
        assert "expected_count" not in data["shards"]
    else:
        assert data["shards"]["expected_count"] == 2
    if mode == "omitted":
        message = "expected 2 legacy shard directories, got 1"
        assert message in result.stderr
        assert any(message in warning for warning in data["shards"]["warnings"])
        assert missing_results(data) == ("1 missing shard(s)",)
    else:
        assert missing_results(data) == ()
    # Nothing says that a process ended early: another cause must not be named.
    banner = incomplete_banner(data["summary"], data["units"])
    assert (banner is not None) is incomplete
    assert "ended early" not in (banner or "")


@pytest.mark.parametrize("mode", ["too-many", "duplicate", "zero", "negative", "planned"])
def test_merge_legacy_count_refuses_ambiguous_inputs_before_output(
    tmp_path: Path, mode: str
) -> None:
    first = _legacy_input(tmp_path, "first")
    second = first / ".." / first.name if mode == "duplicate" else _legacy_input(tmp_path, "second")
    count = {"too-many": "1", "zero": "0", "negative": "-1"}.get(mode, "2")
    extra = ["--plan", str(tmp_path / "not-a-plan")] if mode == "planned" else []
    out = tmp_path / "out"
    out.mkdir()
    previous = out / "results.json"
    previous.write_bytes(b"previous")
    result = runner.invoke(
        app,
        ["merge-shards", str(first), str(second), "-o", str(out), "--expect", count, *extra],
    )
    assert result.exit_code == 2, result.output
    detail = " ".join(result.output.split())
    assert "--expect" in detail
    assert "No such option" not in detail
    if mode == "planned":
        assert "--plan" in detail
    elif mode == "too-many":
        assert "got 2" in detail
    elif mode == "duplicate":
        assert "distinct" in detail
    assert previous.read_bytes() == b"previous"
    assert list(out.iterdir()) == [previous]


def test_merge_legacy_count_requires_an_input(tmp_path: Path) -> None:
    out = tmp_path / "merged"
    result = runner.invoke(app, ["merge-shards", "-o", str(out), "--expect", "2"])
    assert result.exit_code == 2, result.output
    assert "no shard dirs" in " ".join(result.output.split())
    assert not out.exists()


@pytest.mark.parametrize("count", [True, 0, -1, 1.25])
def test_merge_legacy_count_validates_api_before_output(tmp_path: Path, count: object) -> None:
    from typing import cast

    from pkcs11_check.core.merge import merge_shard_dirs

    out = tmp_path / "merged"
    with pytest.raises(ValueError, match="positive integer"):
        merge_shard_dirs([_legacy_input(tmp_path, "first")], out, expected_count=cast(int, count))
    assert not out.exists()


def test_filtered_files_follow_listing_and_use_selected_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "site-packages" / "pkcs11_check" / "testcases"
    root.mkdir(parents=True)
    (tmp_path / "pytest.ini").write_text("[pytest]\nmarkers =\n smoke\n slow\n", encoding="utf-8")
    for name, size in (("a", 4), ("b", 1), ("z", 5)):
        (root / f"test_{name}.py").write_text(
            "import pytest\n@pytest.mark.smoke\n"
            f"@pytest.mark.parametrize('v', range({size}), ids=lambda v: f'case::{{v}}')\n"
            "def test_keep(v):\n    raise AssertionError('collection only')\n"
            "@pytest.mark.smoke\ndef test_other():\n    raise AssertionError\n"
            "@pytest.mark.smoke\n@pytest.mark.slow\n"
            "def test_keep_slow():\n    raise AssertionError\n"
            "def test_keep_unmarked():\n    raise AssertionError\n",
            encoding="utf-8",
        )
    (root / "test_c.py").write_text(
        "import pytest\n@pytest.mark.smoke\ndef test_keep_disabled():\n    raise AssertionError\n",
        encoding="utf-8",
    )
    baseline = tmp_path / "disabled.txt"
    baseline.write_text(
        "src/pkcs11_check/testcases/test_c.py::test_keep_disabled\n", encoding="utf-8"
    )
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(baseline))
    args = ["shard-units", "-n", "2", "--testcases", str(root), "--marker", "smoke", "--skip-slow"]
    machine = PIPED.invoke(
        app, [*args, "--format", "json", "--match", "keep", "--category", "other"]
    )
    assert machine.exit_code == 0, machine.output
    result = json.loads(machine.stdout)
    # --match takes precedence, as for test. 5 vs 4+1. No file with only disabled cases.
    expected = [[str(root / "test_z.py")], [str(root / "test_a.py"), str(root / "test_b.py")]]
    assert result["shards"] == expected
    assert result["selected_nodeids_per_shard"] == [5, 5]
    assert "repeat" in machine.stderr.lower()
    lines = runner.invoke(app, [*args, "--category", "keep"])
    assert lines.exit_code == 0, lines.output
    assert [shlex.split(line) for line in lines.stdout.splitlines()] == expected
    assert "repeat" in lines.stderr.lower()


def test_filtered_files_keep_idle_json_slots_but_never_emit_blank_targets(tmp_path: Path) -> None:
    (tmp_path / "test_a.py").write_text(
        "def test_one():\n    raise AssertionError\n", encoding="utf-8"
    )
    args = ["shard-units", "-n", "2", "--testcases", str(tmp_path), "--match", "one"]
    machine = PIPED.invoke(app, [*args, "--format", "json"])
    assert machine.exit_code == 0, machine.output
    data = json.loads(machine.stdout)
    assert data["shards"] == [[str(tmp_path / "test_a.py")], []]
    assert data["selected_nodeids_per_shard"] == [1, 0]
    lines = runner.invoke(app, args)
    assert lines.exit_code == 2 and lines.stdout == ""
    assert "--format json" in lines.stderr


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        (["--match", "never_matches_42"], "no selected"),
        (["--skip-slow", "--only-slow"], "mutually exclusive"),
        (["--match", "one", "--prior-results", "history.json"], "--prior-results"),
        (["--slot", "2"], "--module"),
        (["--marker", "   "], "empty"),
    ],
)
def test_filtered_files_refuse_without_fallback(
    tmp_path: Path, extra: list[str], reason: str
) -> None:
    (tmp_path / "test_a.py").write_text(
        "def test_one():\n    raise AssertionError\n", encoding="utf-8"
    )
    result = PIPED.invoke(app, ["shard-units", "-n", "1", "--testcases", str(tmp_path), *extra])
    assert result.exit_code == 2
    assert not result.stdout
    assert "No such option" not in result.stderr
    assert reason in " ".join(result.stderr.split())


@pytest.mark.parametrize("collection_skip", [False, True])
def test_filtered_files_preserve_item_skips_but_refuse_unknown_membership(
    tmp_path: Path, collection_skip: bool
) -> None:
    left, right = tmp_path / "test_a.py", tmp_path / "test_b.py"
    left.write_text("def test_one():\n    raise AssertionError\n", encoding="utf-8")
    extra = (
        "pytest.skip('module unavailable', allow_module_level=True)\n"
        if collection_skip
        else "@pytest.mark.skip(reason='not executed')\ndef test_one():\n    raise AssertionError\n"
    )
    right.write_text("import pytest\n" + extra, encoding="utf-8")
    result = PIPED.invoke(
        app,
        [
            "shard-units",
            "-n",
            "2",
            "--testcases",
            str(tmp_path),
            "--match",
            "one",
            "--format",
            "json",
        ],
    )
    if collection_skip:
        assert result.exit_code == 2 and not result.stdout
        assert "collection skipped" in result.stderr and "test_b.py" in result.stderr
    else:
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["selected_nodeids_per_shard"] == [1, 1]


@pytest.mark.parametrize("state", ["proven", "outside", "duplicate", "failed"])
def test_filtered_files_bind_proven_owners_and_forward_the_listing_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    from pkcs11_check.cli import shard_cmd

    target = tmp_path / "test_owner.py"
    target.touch()
    module = tmp_path / "not-a-provider"
    assert not module.exists()

    def collect(targets, args, *, require_parseable, skips_out):
        assert targets == [str(tmp_path)] and require_parseable and skips_out == []
        assert args == [
            "--p11-module",
            str(module),
            "--p11-interface",
            "3.1",
            "--p11-slot",
            "2",
            "-m",
            "(smoke) and (slow)",
            "-k",
            "one",
        ]
        if state == "failed":
            raise ValueError("unprovable collection")
        pair = (
            "display.py::test_one[x::y]",
            str(tmp_path.parent / "test_elsewhere.py" if state == "outside" else target),
        )
        return [pair, pair] if state == "duplicate" else [pair]

    monkeypatch.setattr(shard_cmd, "collect_pytest_nodeids_with_files", collect)
    args = [
        "shard-units",
        "--testcases",
        str(tmp_path),
        "-n",
        "1",
        "--match",
        "one",
        "--marker",
        "smoke",
        "--only-slow",
        "--module",
        str(module),
        "--interface",
        "3.1",
        "--slot",
        "2",
    ]
    result = runner.invoke(app, args)
    if state == "proven":
        assert result.exit_code == 0, result.output
        assert shlex.split(result.stdout) == [str(target)]
    else:
        assert result.exit_code == 2 and not result.stdout
        assert {"outside": "owner", "duplicate": "duplicate", "failed": "unprovable"}[
            state
        ] in result.stderr
