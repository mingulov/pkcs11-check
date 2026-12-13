"""Contract: the aggregate warning belongs in quality.json, not just the raw-data API."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.file_runner import postprocess_jsonl_to_unified
from tests._plain_cli_runner import PlainCliRunner


def _write_input(path: Path, count: int, ok: dict[str, int] | None) -> None:
    path.mkdir()
    rows: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    for i in range(count):
        rows.append(
            {
                "$report_type": "TestReport",
                "when": "call",
                "outcome": "passed",
                "nodeid": f"test_{path.name}.py::test_arithmetic[{i}]",
                "user_properties": [
                    ["irrelevant", "not a claim"],
                    ["pkcs11_claimed_op", "C_Verify"],
                ],
            }
        )
    if ok is not None:
        fn = next(iter(ok), "C_Verify")
        rows.append(
            {
                "$report_type": "CoverageReport",
                "function_coverage": {
                    "available": 1,
                    "called_names": [fn],
                    "called_counts": {fn: count},
                    "ok_counts": ok,
                    "uncalled_names": [],
                },
                "mechanism_coverage": {},
            }
        )
    rows.append({"$report_type": "SessionFinish", "exitstatus": 0})
    log = path / "report.jsonl"
    log.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    postprocess_jsonl_to_unified(log, path / "results.json")


@pytest.mark.parametrize(
    ("sizes", "ok", "flag"),
    [
        ((25,), {"C_Verify": 1}, True),
        ((10, 10), {"C_Verify": 1}, True),
        ((20,), {}, True),
        ((20,), {"C_Verify": 2}, False),
        ((19,), {}, False),
        ((25,), {"C_VerifyUpdate": 25}, False),
        ((25,), None, False),
    ],
    ids=("ratio", "pooled", "observed-zero", "exact-threshold", "small", "multipart", "unmeasured"),
)
def test_merge_emits_hollow_warning_only_on_measured_shortfall(
    tmp_path: Path,
    sizes: tuple[int, ...],
    ok: dict[str, int] | None,
    flag: bool,
) -> None:
    shards = []
    for i, count in enumerate(sizes):
        src = tmp_path / f"batch{i}"
        _write_input(src, count, ok if i == 0 else {})
        shards.append(str(src))
    out = tmp_path / "merged"
    result = PlainCliRunner().invoke(app, ["merge-shards", *shards, "-o", str(out)])
    assert result.exit_code == 0, (result.exception, result.output)
    summary = json.loads((out / "results.json").read_text(encoding="utf-8"))["summary"]
    assert summary["total"] == summary["passed"] == sum(sizes)
    assert not summary["incomplete"]
    if ok is not None:
        coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
        assert coverage["function_coverage"]["ok_counts"] == ok
    quality = json.loads((out / "quality.json").read_text(encoding="utf-8"))
    expected = []
    if flag:
        productive = sum((ok or {}).values())
        expected.append(
            {
                "operation": "C_Verify",
                "claimed_passes": sum(sizes),
                "productive_ok": productive,
                "ratio": productive / sum(sizes),
            }
        )
    assert quality["hollow_coverage"] == expected
    warnings = quality["data_quality_warnings"]
    assert any("HOLLOW COVERAGE" in w and "C_Verify" in w for w in warnings) is flag
