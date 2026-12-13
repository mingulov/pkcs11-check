"""Preserve valid findings when a shard's summary cannot account for them."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner


def _write_stream(shard: Path, *, only_known: bool = False) -> None:
    base = {"$report_type": "TestReport", "when": "call", "duration": 0.1}
    calls = [
        {**base, "outcome": "passed", "nodeid": "test_part.py::test_pass"},
        {**base, "outcome": "failed", "nodeid": "test_part.py::test_fail"},
        {
            **base,
            "outcome": "skipped",
            "wasxfail": "known mismatch",
            "nodeid": "test_part.py::test_known",
        },
    ]
    rows = [
        {"$report_type": "SessionStart"},
        *(calls[2:] if only_known else calls),
        {"$report_type": "SessionFinish", "exitstatus": 0 if only_known else 1},
    ]
    shard.mkdir()
    (shard / "report.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )


@pytest.mark.parametrize(
    "damage",
    [
        "legacy",
        "missing",
        "ascii_cut",
        "array",
        "empty_object",
        "no_summary",
        "unbalanced",
        "boolean",
        "invalid_count",
        "unicode_cut",
    ],
)
def test_merge_keeps_recoverable_terminal_findings(damage: str, tmp_path: Path) -> None:
    shard = tmp_path / "input"
    _write_stream(shard)
    results = shard / "results.json"
    unit = {"target": "test_part.py", "status": "failed", "returncode": 1}
    payload = {
        "legacy": {"summary": {"passed": 1, "failed": 1, "xfailed": 1}, "units": [unit]},
        "array": [],
        "empty_object": {},
        "no_summary": {"units": [unit]},
        "unbalanced": {"summary": {"passed": 1, "total": 3}, "units": [unit]},
        "boolean": {"summary": {"passed": 1, "failed": False, "xfailed": 1, "total": 3}},
        "invalid_count": {"summary": {"failed": "one"}},
    }
    if damage == "unicode_cut":
        # Truncated mid-sequence UTF-8 (U+20AC cut after its first two bytes).
        results.write_bytes(b'{"message":"\xe2\x82')
    elif damage == "ascii_cut":
        results.write_bytes(b'{"message":"')
    elif damage != "missing":
        results.write_text(json.dumps(payload[damage]), encoding="utf-8")

    before = {p.name: p.read_bytes() for p in shard.iterdir()}
    output = tmp_path / "merged"
    result = PlainCliRunner().invoke(app, ["merge-shards", str(shard), "-o", str(output)])
    assert before == {p.name: p.read_bytes() for p in shard.iterdir()}
    assert (output / "results.json").is_file(), "recoverable stream produced no summary"
    merged = json.loads((output / "results.json").read_text(encoding="utf-8"))
    counts = merged["summary"]
    assert (
        result.exit_code,
        counts["total"],
        counts["passed"],
        counts["failed"],
        counts["xfailed"],
    ) == (1, 3, 1, 1, 1), "merge dropped observable findings"
    assert counts["incomplete"] is (damage != "legacy")
    assert bool(merged["shards"].get("warnings")) is (damage != "legacy")


def test_merge_sparse_summary_below_retained_unit_counts_salvages(tmp_path: Path) -> None:
    """S40: a sparse summary reading zero must not hide retained unit counts."""
    shard = tmp_path / "input"
    _write_stream(shard)
    (shard / "results.json").write_text(
        json.dumps(
            {
                "summary": {},
                "units": [
                    {
                        "target": "test_part.py",
                        "status": "failed",
                        "returncode": 1,
                        "counts": {"failed": 1},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    output = tmp_path / "merged"
    result = PlainCliRunner().invoke(app, ["merge-shards", str(shard), "-o", str(output)])
    merged = json.loads((output / "results.json").read_text(encoding="utf-8"))
    counts = merged["summary"]
    assert (
        result.exit_code,
        counts["total"],
        counts["passed"],
        counts["failed"],
        counts["xfailed"],
    ) == (1, 3, 1, 1, 1), "merge hid a retained failure behind a sparse summary"
    assert counts["incomplete"] is True
    assert bool(merged["shards"].get("warnings")) is True


def test_merge_sparse_summary_below_retained_counts_without_stream_is_loud(
    tmp_path: Path,
) -> None:
    """S40: no stream to salvage from still refuses a silent exit 0."""
    shard = tmp_path / "input"
    shard.mkdir()
    (shard / "report.jsonl").write_text("", encoding="utf-8")
    (shard / "results.json").write_text(
        json.dumps(
            {
                "summary": {},
                "units": [
                    {
                        "target": "test_part.py",
                        "status": "failed",
                        "returncode": 1,
                        "counts": {"failed": 1},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    output = tmp_path / "merged"
    result = PlainCliRunner().invoke(app, ["merge-shards", str(shard), "-o", str(output)])
    merged = json.loads((output / "results.json").read_text(encoding="utf-8"))
    assert result.exit_code == 1
    assert merged["summary"]["incomplete"] is True
    assert bool(merged["shards"].get("warnings")) is True


def test_merge_shows_known_issue_without_changing_exit(tmp_path: Path) -> None:
    shard = tmp_path / "input"
    _write_stream(shard, only_known=True)
    (shard / "results.json").write_text(
        json.dumps(
            {
                "summary": {"xfailed": 1, "total": 1},
                "units": [{"target": "test_part.py", "status": "passed", "returncode": 0}],
            }
        ),
        encoding="utf-8",
    )
    output = tmp_path / "merged"
    result = PlainCliRunner().invoke(app, ["merge-shards", str(shard), "-o", str(output)])
    merged = json.loads((output / "results.json").read_text(encoding="utf-8"))
    assert (result.exit_code, merged["summary"]["xfailed"]) == (0, 1)
    assert "xfailed=1" in "".join(result.stdout.lower().split()), "no visible XFAIL count"
