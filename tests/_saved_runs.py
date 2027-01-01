"""Real runs, cut down to a few test files, and copies of them with one thing changed."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

SAVED = Path(__file__).parent / "fixtures" / "ci"


def saved_run(
    folder: Path,
    name: str,
    *,
    profile: bool = False,
    results: Callable[[dict[str, Any]], object] = lambda data: None,
    log: Callable[[list[dict[str, Any]]], object] = lambda rows: None,
) -> Path:
    """A copy of ``name``. ``results`` and ``log`` change what is in its two files."""
    shutil.copytree(SAVED / name, folder)
    if profile:
        shutil.copytree(SAVED / "profile", folder / "profile")
    path = folder / "results.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    results(data)
    path.write_text(json.dumps(data), encoding="utf-8")
    path = folder / "report.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    log(rows)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return folder


def outcome_of(data: dict[str, Any], rows: list[dict[str, Any]], test: str, outcome: str) -> None:
    """Give one passed test of a run another result, in both of its files."""
    for row in rows:
        if row.get("$report_type") == "TestReport" and row["nodeid"].endswith(test):
            if row["when"] == "call":
                row["outcome"] = outcome
                nodeid = row["nodeid"]
    unit = next(one for one in data["units"] if nodeid.partition("::")[0] in one["target"])
    for counts in (unit["counts"], data["summary"]):
        counts["passed"] -= 1
        counts[outcome] = counts.get(outcome, 0) + 1
    unit.setdefault("tests", []).append({"nodeid": nodeid, "outcome": outcome})
    unit["status"] = "failed" if outcome == "failed" else unit["status"]
