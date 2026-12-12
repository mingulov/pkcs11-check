"""Contract: root collection markers are not empty test node IDs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

_NODE = "src/pkcs11_check/testcases/acvp/test_demo.py::test_clean"


def _artifact(directory: Path, collection: dict[str, object] | None) -> Path:
    directory.mkdir()
    report = directory / "report.jsonl"
    rows: list[dict[str, object]] = [{"$report_type": "SessionStart"}]
    if collection is not None:
        rows.append(collection)
    rows.extend(
        [
            {"$report_type": "TestReport", "nodeid": _NODE, "when": "call", "outcome": "passed"},
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ]
    )
    report.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    data = {
        "framework": {"version": "example", "dirty": False},
        "test_data": [
            {
                "name": "demo",
                "repo": "offline/demo",
                "commit": "a" * 40,
                "archive_sha256": "b" * 64,
                "present": True,
            }
        ],
    }
    (directory / "results.json").write_text(json.dumps({"provenance": data}), encoding="utf-8")
    return report


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ({"$report_type": "CollectReport", "nodeid": "", "outcome": "passed"}, 0),
        ({"$report_type": "CollectReport", "nodeid": "test_demo.py", "outcome": "passed"}, 0),
        ({"$report_type": "CollectReport", "nodeid": "test_other.py", "outcome": "skipped"}, 0),
        ({"$report_type": "CollectReport", "nodeid": "test_other.py", "outcome": "failed"}, 2),
        ({"$report_type": "CollectReport", "nodeid": "", "outcome": "failed"}, 2),
        ({"$report_type": "CollectReport", "outcome": "passed"}, 2),
        ({"$report_type": "TestReport", "nodeid": "", "when": "call", "outcome": "passed"}, 2),
    ],
    ids=[
        "root-pass",
        "file-pass",
        "file-skip",
        "file-fail",
        "root-fail",
        "absent-id",
        "empty-test",
    ],
)
def test_differential_collection_shape(
    tmp_path: Path, record: dict[str, object], expected: int
) -> None:
    a = _artifact(tmp_path / "left", None)
    b = _artifact(tmp_path / "right", record)
    result = PlainCliRunner().invoke(app, ["differential", f"left={a}", f"right={b}"])
    assert result.exit_code == expected, result.output
    if expected == 0:
        assert "1 comparable deterministic KAT node-ids" in result.output
