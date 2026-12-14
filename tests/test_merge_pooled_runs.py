"""S100: merging an already-merged artifact advises merging the originals.

A nested merge silently drops every leaf ``run`` block (only direct
inputs contribute ``shards.runs``). Until hierarchical pooling is a
supported, defined shape, the merge must say so during its load pass --
without changing the merged payload, its warnings-as-incomplete
semantics, or its exit behavior.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.core.merge import merge_shard_dirs


def _leaf(root: Path, name: str) -> Path:
    shard = root / name
    shard.mkdir(parents=True, exist_ok=True)
    (shard / "results.json").write_text(
        json.dumps(
            {
                "tool": "pkcs11-check",
                "kind": "test-run",
                "summary": {"passed": 1, "total": 1},
                "units": [{"target": f"{name}.py", "status": "passed"}],
                "run": {"marker": name},
            }
        ),
        encoding="utf-8",
    )
    (shard / "report.jsonl").write_text("", encoding="utf-8")
    return shard


def _merged_runs(out: Path) -> list[dict[str, object]]:
    payload = json.loads((out / "results.json").read_text(encoding="utf-8"))
    return list(payload.get("shards", {}).get("runs", []))


def test_flat_merge_retains_all_runs_without_advisory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    leaves = [_leaf(tmp_path, name) for name in ("a", "b", "c", "d")]
    out = tmp_path / "flat"
    merge_shard_dirs(leaves, out)
    assert [r["marker"] for r in _merged_runs(out)] == ["a", "b", "c", "d"]
    assert "original" not in capsys.readouterr().err


def test_nested_merge_advises_original_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    leaves = {name: _leaf(tmp_path, name) for name in ("a", "b", "c", "d")}
    p1 = tmp_path / "p1"
    p2 = tmp_path / "p2"
    merge_shard_dirs([leaves["a"], leaves["b"]], p1)
    merge_shard_dirs([leaves["c"], leaves["d"]], p2)
    capsys.readouterr()
    out = tmp_path / "nested"
    merge_shard_dirs([p1, p2], out)
    err = capsys.readouterr().err
    assert "original" in err
    # Advisory only: payload shape and counts stay as stock produced.
    payload = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert payload["summary"]["passed"] == 4
    assert payload["shards"]["count"] == 2
