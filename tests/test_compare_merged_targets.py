"""A file shared by accepted disjoint shards has an order-independent verdict."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

A = "test_a.py"
B = "test_b.py"


def _shard(root: Path, file: str, case: str, outcome: str) -> Path:
    folder = root / f"{file}-{case}-{outcome}"
    folder.mkdir()
    status = "failed" if outcome == "failed" else "passed"
    counts = {"passed": 0, "failed": 0, "xfailed": 0, "total": 1, outcome: 1}
    payload = {
        "tool": "pkcs11-check",
        "contract_version": "1",
        "kind": "test-run",
        "summary": {**counts, "incomplete": False},
        "units": [
            {
                "target": file,
                "status": status,
                "returncode": int(status == "failed"),
                "counts": counts,
            }
        ],
    }
    event = {
        "$report_type": "TestReport",
        "nodeid": f"{file}::test_{case}",
        "when": "call",
        "outcome": "skipped" if outcome == "xfailed" else outcome,
    }
    if outcome == "xfailed":
        event["wasxfail"] = "known issue"
    (folder / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    (folder / "report.jsonl").write_text(json.dumps(event) + "\n", encoding="utf-8")
    return folder


def _merge(root: Path, *inputs: Path) -> Path:
    response = PlainCliRunner().invoke(app, ["merge-shards", *map(str, inputs), "-o", str(root)])
    path = root / "results.json"
    assert response.exit_code == 1 and path.exists(), response.output
    data = json.loads(path.read_text(encoding="utf-8"))
    assert not data["summary"]["incomplete"] and not data["shards"].get("warnings")
    assert data["summary"]["failed"] == 1 and data["summary"]["total"] == len(inputs)
    return path


def _compare(before: Path, after: Path) -> tuple[int, str, list[str], list[str]]:
    response = PlainCliRunner().invoke(
        app, ["compare-results", str(before), str(after), "--output", "json"]
    )
    data = json.loads(response.stdout)
    assert not data["incomplete"] and all(row["delta"] == 0 for row in data["counts"].values())
    return response.exit_code, data["verdict"], data["new_failures"], data["fixed"]


@pytest.mark.parametrize("sibling", ["passed", "xfailed"])
@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
def test_same_results_do_not_cross(tmp_path: Path, sibling: str, reverse: bool) -> None:
    issue = _shard(tmp_path, B, "changed", "failed")
    other = _shard(tmp_path, B, "other", sibling)
    first = _merge(tmp_path / "first", issue, other)
    second = _merge(tmp_path / "second", other, issue)
    verdict = _compare(second, first) if reverse else _compare(first, second)
    assert verdict == (0, "no-regressions", [], []), "reordering created a transition"


@pytest.mark.parametrize("sibling", ["passed", "xfailed"])
@pytest.mark.parametrize("reverse", [False, True], ids=["failed-first", "failed-last"])
def test_balanced_change_keeps_both_targets(tmp_path: Path, sibling: str, reverse: bool) -> None:
    old_a = _shard(tmp_path, A, "changed", "failed")
    new_a = _shard(tmp_path, A, "changed", "passed")
    old_b = _shard(tmp_path, B, "changed", "passed")
    new_b = _shard(tmp_path, B, "changed", "failed")
    other = _shard(tmp_path, B, "other", sibling)
    base = _merge(tmp_path / "base", old_a, old_b, other)
    pair = (other, new_b) if reverse else (new_b, other)
    current = _merge(tmp_path / "current", new_a, *pair)
    assert _compare(base, current) == (1, "regressions", [B], [A]), "lost genuine target crossing"


def test_same_order_has_no_artificial_change(tmp_path: Path) -> None:
    issue = _shard(tmp_path, B, "changed", "failed")
    other = _shard(tmp_path, B, "other", "passed")
    first = _merge(tmp_path / "first", issue, other)
    second = _merge(tmp_path / "second", issue, other)
    assert _compare(first, second) == (0, "no-regressions", [], [])
