"""An unavailable measurement is not a measured zero in the public quality helper."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.file_runner import (
    extract_coverage_from_jsonl,
    postprocess_jsonl_to_unified,
)
from pkcs11_check.core.quality_audit import build_quality_audit
from tests._plain_cli_runner import PlainCliRunner


@pytest.mark.parametrize(
    ("coverage", "expect_zero"),
    [
        (None, False),
        ({"function_coverage": {"called_counts": {"C_Verify": 25}}}, False),
        ({"function_coverage": {"ok_counts": {}}}, True),
        ({"function_coverage": {"ok_counts": {"C_Verify": 0}}}, True),
    ],
    ids=("missing-coverage", "missing-domain", "measured-no-ok", "explicit-zero"),
)
def test_hollow_requires_productivity_domain(
    coverage: dict[str, Any] | None,
    expect_zero: bool,
) -> None:
    records = [
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": "passed",
            "nodeid": f"test_math.py::test_pass[{i}]",
            "user_properties": [["pkcs11_claimed_op", "C_Verify"]],
        }
        for i in range(25)
    ]
    quality = build_quality_audit(coverage=coverage, report_log_records=records)
    assert [row["productive_ok"] for row in quality["hollow_coverage"]] == (
        [0] if expect_zero else []
    )


def test_merge_marks_legacy_coverage_without_ok_domain_unmeasured(tmp_path: Path) -> None:
    """A legacy CoverageReport lacking ok_counts must not read as a measured zero.

    The merge keeps the summed counts but records that the productivity domain
    was not measured, so the hollow oracle stays silent instead of asserting a
    shortfall from absent telemetry.
    """
    shard = tmp_path / "batch0"
    shard.mkdir()
    rows: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    for i in range(25):
        rows.append(
            {
                "$report_type": "TestReport",
                "when": "call",
                "outcome": "passed",
                "nodeid": f"test_legacy.py::test_arithmetic[{i}]",
                "user_properties": [["pkcs11_claimed_op", "C_Verify"]],
            }
        )
    rows.append(
        {
            "$report_type": "CoverageReport",
            "function_coverage": {
                "available": 1,
                "called_names": ["C_Verify"],
                "called_counts": {"C_Verify": 25},
                "uncalled_names": [],
            },
            "mechanism_coverage": {},
        }
    )
    rows.append({"$report_type": "SessionFinish", "exitstatus": 0})
    log = shard / "report.jsonl"
    log.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    coverage = extract_coverage_from_jsonl(log)
    assert coverage is not None
    assert coverage["function_coverage"]["ok_counts"] == {}
    assert coverage["function_coverage"]["ok_counts_measured"] is False
    postprocess_jsonl_to_unified(log, shard / "results.json")
    out = tmp_path / "merged"
    result = PlainCliRunner().invoke(app, ["merge-shards", str(shard), "-o", str(out)])
    assert result.exit_code == 0, (result.exception, result.output)
    quality = json.loads((out / "quality.json").read_text(encoding="utf-8"))
    assert quality["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in quality["data_quality_warnings"])
