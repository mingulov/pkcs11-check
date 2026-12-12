"""Positive or skipped collection is not a disabled-candidate error."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("outcome", ["passed", "skipped", "failed"])
def test_candidate_collection_status(tmp_path: Path, outcome: str) -> None:
    unit = "test_example.py"
    rows = [
        {"$report_type": "SessionStart"},
        {"$report_type": "CollectReport", "nodeid": "", "outcome": "passed"},
        {"$report_type": "CollectReport", "nodeid": unit, "outcome": outcome},
        {"$report_type": "SessionFinish", "exitstatus": 2 if outcome == "failed" else 0},
    ]
    if outcome == "passed":
        rows.insert(
            -1,
            {
                "$report_type": "TestReport",
                "nodeid": f"{unit}::test_clean",
                "when": "call",
                "outcome": "passed",
            },
        )
    (tmp_path / "report.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )
    root = Path(__file__).resolve().parents[1]
    review = tmp_path / "review.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(root / "scripts/generate-disabled-tests.py"),
            "--artifact-dir",
            str(tmp_path),
            "--review-output",
            str(review),
        ],
        env={**os.environ, "PYTHONPATH": str(root / "src")},
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=30,
    )
    payload = json.loads(review.read_text(encoding="utf-8"))
    expected = [unit] if outcome == "failed" else []
    assert proc.stdout.splitlines() == payload["candidates"] == expected
    assert [(r["nodeid"], r["outcome"]) for r in payload["records"]] == [
        (target, "error") for target in expected
    ]
