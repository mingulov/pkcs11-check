"""Sparse direct inputs keep their owners even when clocks and names coincide."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.merge import merge_shard_dirs
from tests.test_shard_plan_merge import _merge_cli, _planned_shard
from tests.test_vector_merge import reports
from tests.test_vector_shard_cli import _planner_env as _planner_env
from tests.test_vector_shard_cli import arithmetic as arithmetic
from tests.test_vector_shard_plan import vector_plan

CLOCK = {
    "started_at": "2026-01-01T00:00:00Z",
    "finished_at": "2026-01-01T00:00:01Z",
    "wall_seconds": 1.0,
    "mode": "fresh",
}


def _metadata(stamp: str) -> dict[str, Any]:
    return {"test_data": [{"name": "demo", "fetched": {"commit": "abc", "fetched_at": stamp}}]}


def _payload(n: int = 1) -> dict[str, Any]:
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": n, "total": n, "incomplete": False},
        "units": [],
    }


@pytest.mark.parametrize("reverse", [False, True])
def test_legacy_sparse_equal_runs_and_mixed_provenance(tmp_path: Path, reverse: bool) -> None:
    inputs = []
    for i in range(5):
        p = tmp_path / str(i) / "results"
        p.mkdir(parents=True)
        inputs.append(p)
        if i == 1:
            continue
        payload = _payload()
        if i in (0, 3):
            payload["run"] = CLOCK
        elif i == 2:
            payload["run"] = "unknown"
        if i in (2, 3, 4):
            payload["provenance"] = _metadata(f"clock-{i}")
        (p / "results.json").write_text(json.dumps(payload), encoding="utf-8")
        (p / "report.jsonl").write_bytes(b"")
    order = list(range(5))
    if reverse:
        inputs.reverse()
        order.reverse()
    result = merge_shard_dirs(inputs, tmp_path / "merged")
    block = result["shards"]
    assert result["summary"]["incomplete"] is True
    assert "run" not in result
    assert block["dirs"] == ["results"] * 5 and block["runs"] == [CLOCK, CLOCK]
    run = [{"dir_index": j} for j, i in enumerate(order) if i in (0, 3)]
    observed = [{"dir_index": j} for j, i in enumerate(order) if i in (2, 3, 4)]
    assert block["run_sources"] == run
    assert block["provenance_sources"] == observed
    mixed = result["provenance"]
    assert mixed["status"] == "mixed" and mixed["shards_with_provenance"] == 3
    first = order[observed[0]["dir_index"]]
    # Still the first direct diagnostic, not a new identity or consensus clock.
    assert mixed["known_provenance"] == _metadata(f"clock-{first}")


@pytest.mark.parametrize("absent", ["missing", "started", "none"])
def test_planned_sources_follow_included_workers_not_cli_order(tmp_path: Path, absent: str) -> None:
    plan = vector_plan(tmp_path / "plan", 3, 7)
    workers = []
    for i in (2, 0, 1):
        root = tmp_path / str(i)
        if i == 1 and absent != "none":
            if absent == "started":
                workers.append(_planned_shard(root, plan, i, dir_name="worker", started_only=True))
            continue
        payload = _payload(len(plan.shards[i].nodeids))
        if i == 2:
            payload["run"] = CLOCK
        payload["provenance"] = _metadata(f"clock-{i}")
        workers.append(
            _planned_shard(
                root,
                plan,
                i,
                dir_name="worker",
                report_rows=reports(plan, i),
                raw_results=json.dumps(payload).encode(),
            )
        )
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(tmp_path / "plan"), "-o", str(out), *map(str, workers)])
    assert result.exit_code == int(absent != "none"), (result.exception, result.output)
    merged = json.loads((out / "results.json").read_bytes())
    block = merged["shards"]
    assert block["runs"] == [CLOCK] and "run" not in merged
    assert "fetched_at" not in merged["provenance"]["test_data"][0]["fetched"]
    owners = [0, 2] if absent != "none" else [0, 1, 2]
    assert block["dirs"] == ["worker"] * len(owners)
    assert block["run_sources"] == [{"dir_index": len(owners) - 1, "shard_id": 2}]
    assert block["provenance_sources"] == [
        {"dir_index": j, "shard_id": i} for j, i in enumerate(owners)
    ]
    assert owners == [x["shard_id"] for x in block["plan"]["shards"] if x["included"]]
    assert block["plan"]["vector_coverage"]["planned"] == 7
    assert merged["summary"]["incomplete"] is (absent != "none")


def test_no_leaf_attribution_in_a_nested_merge(tmp_path: Path) -> None:
    leaf = tmp_path / "leaf"
    leaf.mkdir()
    (leaf / "results.json").write_text(json.dumps(dict(_payload(), run=CLOCK)), encoding="utf-8")
    (leaf / "report.jsonl").write_bytes(b"")
    direct = merge_shard_dirs([leaf], tmp_path / "first")
    assert direct["shards"]["run_sources"] == [{"dir_index": 0}]
    nested = merge_shard_dirs([tmp_path / "first"], tmp_path / "nested")
    assert "runs" not in nested["shards"]
    assert "run_sources" not in nested["shards"]
    assert "provenance_sources" not in nested["shards"]


def test_merged_clocks_join_to_actual_attempt_receipts(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.test_vector_shard_cli import run_panel

    rows = run_panel(arithmetic, monkeypatch, k=2)
    root = arithmetic["root"]
    workers = [root / f"attempt-{i}" for i in range(2)]
    data = [json.loads((p / "results.json").read_bytes()) for p in workers]
    events = (root / "events.txt").read_bytes()
    reverse = root / "reverse"
    result = _merge_cli(
        ["--plan", str(root / "plan"), "-o", str(reverse), *map(str, reversed(workers))]
    )
    assert result.exit_code == 0, (result.exception, result.output)
    assert len(rows) == 7 and (root / "events.txt").read_bytes() == events
    for out in (root / "out", reverse):
        merged = json.loads((out / "results.json").read_bytes())
        assert "run" not in merged
        block = merged["shards"]
        expected = [{"dir_index": i, "shard_id": i} for i in range(2)]
        assert block["run_sources"] == expected
        # Clocks are real invocation records. The planned path does not
        # run the ordinary provenance collector: never fill from a plan.
        assert all("provenance" not in x for x in data)
        assert "provenance_sources" not in block and "provenance" not in merged
        assert block["runs"] == [x["run"] for x in data]
        for clock, source in zip(block["runs"], block["run_sources"], strict=True):
            assert clock["mode"] == "fresh" and clock["isolation"] == "file"
            assert clock["started_at"] and clock["finished_at"] and clock["wall_seconds"] >= 0
            assert block["dirs"][source["dir_index"]] == workers[source["shard_id"]].name
            disposition = block["plan"]["shards"][source["shard_id"]]
            assert disposition["included"] and len(disposition["receipt_sha256"]) == 64
            assert disposition["attempt_id"] == f"first-{source['shard_id']}"
