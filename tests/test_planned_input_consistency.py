"""A planned merge reads each original input stream once and retains its origin."""

import errno
import json
from collections import Counter
from pathlib import Path
from unittest.mock import patch

import pytest

from pkcs11_check.core.merge import PlannedMergeRefusedError, merge_planned_shard_dirs
from pkcs11_check.core.vector_partition import vector_id
from tests.test_shard_plan_merge import _plan_file, _planned_shard
from tests.test_vector_workload_layouts import _plan


def test_parallel_arithmetic_report_has_one_source_read_per_artifact(tmp_path: Path) -> None:
    plan, plan_file = _plan_file(tmp_path)
    shards = [_planned_shard(tmp_path, plan, n) for n in range(2)]
    originals = {
        source / name
        for source in shards
        for name in ("results.json", "report.jsonl", "outcomes.jsonl", "diagnostics.jsonl")
    }
    expected_report = b"".join((folder / "report.jsonl").read_bytes() for folder in shards)
    source_counts: Counter[Path] = Counter()
    open_path = Path.open

    def counted(path: Path, *args, **kwargs):
        if path in originals:
            source_counts[path] += 1
        return open_path(path, *args, **kwargs)

    output = tmp_path / "merged"
    with patch.object(Path, "open", counted):
        result = merge_planned_shard_dirs(
            shards, output, plan=plan, plan_dir=plan_file.parent, case_junit=True
        )
    assert result["shards"]["dirs"] == [x.name for x in shards]
    assert (output / "report.jsonl").read_bytes() == expected_report
    assert (output / "junit.xml").is_file()
    assert not list(tmp_path.glob(".p11-merge-inputs-*"))
    assert not any(p.name.startswith(".p11-merge-inputs-") for p in output.iterdir())
    assert source_counts == Counter(dict.fromkeys(originals, 1))


def test_insufficient_scratch_keeps_existing_result(tmp_path: Path) -> None:
    plan, plan_file = _plan_file(tmp_path)
    shards = [_planned_shard(tmp_path, plan, n) for n in range(2)]
    output = tmp_path / "merged"
    output.mkdir()
    existing = output / "results.json"
    existing.write_text("previous generation", encoding="utf-8")
    with (
        patch(
            "pkcs11_check.core.merge.snapshot_stream",
            side_effect=OSError(errno.ENOSPC, "scratch full"),
        ),
        pytest.raises(PlannedMergeRefusedError, match="scratch full"),
    ):
        merge_planned_shard_dirs(shards, output, plan=plan, plan_dir=plan_file.parent)
    assert existing.read_text(encoding="utf-8") == "previous generation"
    assert not list(tmp_path.glob(".p11-merge-inputs-*"))


def test_vector_file_ownership_uses_the_same_ordinary_received_inputs(tmp_path: Path) -> None:
    plan = _plan(tmp_path, "wide-stripe-v1")
    shards = []
    for assignment in plan.shards:
        reports = [
            {
                "$report_type": "TestReport",
                "nodeid": case,
                "when": phase,
                "outcome": "passed",
                "duration": 0.001,
                "user_properties": (
                    [
                        [
                            "pkcs11_vector",
                            {
                                "schema": 1,
                                "id": vector_id(case),
                                "stage": "checked",
                                "reason": None,
                            },
                        ]
                    ]
                    if phase == "call"
                    else []
                ),
            }
            for case in assignment.nodeids
            for phase in ("setup", "call", "teardown")
        ]
        count = len(assignment.nodeids)
        units = [
            {
                "target": f,
                "counts": {"passed": sum(c.partition("::")[0] == f for c in assignment.nodeids)},
            }
            for f in assignment.files
        ]
        payload = json.dumps(
            {"summary": {"passed": count, "total": count, "incomplete": False}, "units": units}
        ).encode()
        shards.append(
            _planned_shard(
                tmp_path, plan, assignment.shard_id, report_rows=reports, raw_results=payload
            )
        )
    assert sum(len(a.files) for a in plan.shards) > len(plan.vector_files)
    reports = {d / "report.jsonl" for d in shards}
    counts: Counter[Path] = Counter()
    open_path = Path.open

    def counted(path: Path, *args, **kwargs):
        if path in reports:
            counts[path] += 1
        return open_path(path, *args, **kwargs)

    with patch.object(Path, "open", counted):
        merged = merge_planned_shard_dirs(shards, tmp_path / "merged", plan=plan, case_junit=True)
    assert merged["summary"]["passed"] == len(plan.admitted)
    assert merged["shards"]["plan"]["vector_coverage"]["positive_checks"] == len(plan.admitted)
    assert counts == Counter(dict.fromkeys(reports, 1))
