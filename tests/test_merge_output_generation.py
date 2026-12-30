"""One merged result generation must answer coverage queries consistently."""

from __future__ import annotations

import errno
import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core import merge
from pkcs11_check.core._run_guard import run_artifact_guard
from tests._plain_cli_runner import PIPED, PlainCliRunner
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
    result = PIPED.invoke(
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


def _files(folder: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in folder.iterdir() if p.suffix != ".lock"}


def test_a_merge_that_stops_half_way_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With a full disk the results of one run would stand beside the log of another."""
    first, second, dest = (tmp_path / name for name in ("first", "second", "dest"))
    _shard(first, "CKM_SHA256")
    _shard(second, "CKM_SHA384")
    _merge(first, dest, 0)
    before = _files(dest)

    def full(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(merge, "write_quality_json_report", full)
    run = PlainCliRunner().invoke(app, ["merge-shards", str(second), "-o", str(dest)])
    assert run.exit_code == 2
    assert "No space left on device" in run.output
    assert _files(dest) == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["dest", "first", "second"]


@pytest.mark.parametrize("name", ["report.jsonl", "results.json", "coverage.json"])
@pytest.mark.parametrize("had_files", [True, False])
def test_a_file_that_cannot_be_replaced_brings_the_old_ones_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, had_files: bool
) -> None:
    first, second, dest = (tmp_path / each for each in ("first", "second", "dest"))
    _shard(first, "CKM_SHA256")
    _shard(second, "CKM_SHA384")
    if had_files:
        _merge(first, dest, 0)
    else:
        dest.mkdir()
    before = _files(dest)
    replace = merge.replace_when_free
    refused: list[Path] = []

    def busy(source: Path, target: Path) -> None:
        if target == dest / name and not refused:
            refused.append(target)
            raise PermissionError(errno.EACCES, "The file is in use", str(target))
        replace(source, target)

    monkeypatch.setattr(merge, "replace_when_free", busy)
    run = PlainCliRunner().invoke(app, ["merge-shards", str(second), "-o", str(dest)])
    assert refused and run.exit_code == 2, run.output
    assert _files(dest) == before


@pytest.mark.parametrize("name", ["results.json", "report.jsonl"])
def test_a_merge_does_not_write_while_another_run_does(tmp_path: Path, name: str) -> None:
    first, second, dest = (tmp_path / each for each in ("first", "second", "dest"))
    _shard(first, "CKM_SHA256")
    _shard(second, "CKM_SHA384")
    _merge(first, dest, 0)
    before = _files(dest)
    with run_artifact_guard(dest / name):
        run = PlainCliRunner().invoke(app, ["merge-shards", str(second), "-o", str(dest)])
    assert run.exit_code == 2
    assert "another run" in " ".join(run.output.split())
    assert _files(dest) == before
    _merge(second, dest, 0)
    assert _files(dest) != before


def test_a_merge_keeps_the_mechanisms_of_files_that_did_not_run_to_their_end(
    tmp_path: Path,
) -> None:
    """The run writes them only into its results: the log has no record of a skipped file."""
    source, dest, again = (tmp_path / name for name in ("source", "dest", "again"))
    _shard(source, "CKM_SHA256")
    names = {
        "skipped_by_capability_names": ["CKM_AES_XTS"],
        "crashed_names": ["CKM_HKDF_DERIVE"],
        "timeout_names": ["CKM_ML_DSA"],
    }
    results = json.loads((source / "results.json").read_text(encoding="utf-8"))
    listed = _coverage_report(["C_Digest"], ["CKM_SHA256"], 1, ["CKM_SHA256"])
    del listed["$report_type"]
    listed["mechanism_coverage"].update(names)
    results["coverage"] = listed
    (source / "results.json").write_text(json.dumps(results), encoding="utf-8")
    _merge(source, dest, 0)
    _merge(dest, again, 0)
    for folder in (dest, again):
        for name in ("results.json", "coverage.json"):
            saved = json.loads((folder / name).read_text(encoding="utf-8"))
            found = saved.get("coverage", saved)["mechanism_coverage"]
            assert {key: found[key] for key in names} == names, (folder.name, name)
        assert _compare(source / "results.json", folder / "results.json") == 0
