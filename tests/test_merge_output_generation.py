"""One merged result generation must answer coverage queries consistently."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner
from tests.test_merge_sharding import _coverage_report, _testreport, _write_shard


def _shard(path: Path, mechanism: str | None, outcome: str = "passed") -> None:
    node = f"test_{path.name}.py::test_result"
    records = [_testreport(node, outcome)]
    if mechanism is not None:
        records.append(_coverage_report(["C_Digest"], [mechanism], 1, [mechanism]))
    _write_shard(path, [{"target": node, "status": outcome}], {"total": 1, outcome: 1}, records)


def _merge(shard: Path, dest: Path, expected: int) -> None:
    run = PlainCliRunner().invoke(app, ["merge-shards", str(shard), "-o", str(dest)])
    assert run.exit_code == expected and "Merged" in run.output, run.output


def _compare(baseline: Path, candidate: Path) -> int:
    result = PlainCliRunner().invoke(
        app, ["compare-coverage", str(baseline), str(candidate), "--fail-on-loss", "-o", "json"]
    )
    if result.exit_code == 2:
        assert "coverage" in result.output
    else:
        assert json.loads(result.stdout)["has_loss"] is (result.exit_code == 1)
    return result.exit_code


def test_rejected_roster_preserves_existing_generation(tmp_path: Path) -> None:
    source, duplicate, dest = (tmp_path / name for name in ("source", "duplicate", "dest"))
    _shard(source, "CKM_SHA256")
    _shard(duplicate, "CKM_SHA384")
    _merge(source, dest, 0)
    before = {p.name: p.read_bytes() for p in dest.iterdir()}
    rejected = PlainCliRunner().invoke(
        app, ["merge-shards", str(duplicate), str(duplicate), "-o", str(dest)]
    )
    assert rejected.exit_code != 0
    assert {p.name: p.read_bytes() for p in dest.iterdir()} == before


@pytest.mark.parametrize(
    ("reuse", "mechanism", "outcome", "expected"),
    [
        (False, None, "passed", 2),
        (True, "CKM_SHA256", "passed", 0),
        (True, "CKM_SHA384", "passed", 1),
        (True, "CKM_SHA384", "failed", 1),
        (True, None, "passed", 2),
        (True, None, "failed", 2),
    ],
    ids=["fresh", "same", "loss", "failed_with_loss", "missing", "failed_without_coverage"],
)
def test_merged_coverage_agrees_across_public_inputs(
    tmp_path: Path, reuse: bool, mechanism: str | None, outcome: str, expected: int
) -> None:
    source, current, dest = (tmp_path / name for name in ("source", "current", "dest"))
    baseline = tmp_path / "baseline"
    _shard(source, "CKM_SHA256")
    _shard(current, mechanism, outcome)
    _merge(source, baseline, 0)
    if reuse:
        _merge(source, dest, 0)
    _merge(current, dest, int(outcome == "failed"))
    summary = dest / "results.json"
    assert json.loads(summary.read_text(encoding="utf-8"))["summary"][outcome] == 1
    assert _compare(baseline, summary) == expected
    assert _compare(baseline, dest) == expected, "directory answers for a different generation"
    assert (dest / "coverage.json").exists() is (mechanism is not None)
