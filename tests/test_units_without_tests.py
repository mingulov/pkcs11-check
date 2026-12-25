"""A unit that stands for a whole run and has no test is no test target.

Planned shards, and merges of them, have a passed ``<collection>`` unit. A run without a
plan has none.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.compliance_report import _counts_from_results_data
from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.core.quality_audit import _count_units
from pkcs11_check.core.run_metrics import unit_has_no_test
from tests._plain_cli_runner import PIPED

_FILE = {"target": "test_a.py", "status": "passed", "counts": {"passed": 2}}


def _results(folder: Path, *run_units: dict[str, Any], outcome: str = "passed") -> Path:
    folder.mkdir()
    summary = {"passed": 1, outcome: 1} if outcome != "passed" else {"passed": 2}
    unit = {**_FILE, "counts": summary}
    if outcome != "passed":
        unit["tests"] = [{"nodeid": "test_a.py::test_0", "outcome": outcome}]
    data = {
        "tool": "pkcs11-check",
        "contract_version": "1",
        "kind": "test-run",
        "summary": {**summary, "total": 2, "incomplete": False},
        "units": [unit, *run_units],
    }
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": f"test_a.py::test_{number}",
            "when": "call",
            "outcome": "passed" if number or outcome == "passed" else "skipped",
            **({"wasxfail": "known"} if not number and outcome == "xfailed" else {}),
        }
        for number in range(2)
    ]
    (folder / "results.json").write_text(json.dumps(data), encoding="utf-8")
    text = "".join(json.dumps(record) + "\n" for record in records)
    (folder / "report.jsonl").write_text(text, encoding="utf-8")
    return folder / "results.json"


def _compare(before: Path, after: Path) -> tuple[int, dict[str, Any]]:
    response = PIPED.invoke(app, ["compare-results", str(before), str(after), "--output", "json"])
    return response.exit_code, json.loads(response.stdout)


@pytest.mark.parametrize("name", ["<collection>", "<lifecycle>"])
def test_a_plain_run_loses_nothing_against_a_merged_one(tmp_path: Path, name: str) -> None:
    merged = _results(tmp_path / "merged", {"target": name, "status": "passed"})
    plain = _results(tmp_path / "plain")
    for before, after in ((merged, plain), (plain, merged)):
        code, report = _compare(before, after)
        assert code == 0, report
        assert name not in json.dumps(report)


def test_a_test_that_got_worse_keeps_its_name_beside_such_a_unit(tmp_path: Path) -> None:
    unit = {"target": "<collection>", "status": "passed"}
    before = _results(tmp_path / "before", unit)
    code, report = _compare(before, _results(tmp_path / "after", unit, outcome="xfailed"))
    assert code == 1
    assert [each["target"] for each in report["no_longer_passing"]] == ["test_a.py::test_0"]
    assert "without test counts" not in json.dumps(report)


def test_a_failure_of_the_whole_run_stays_a_regression(tmp_path: Path) -> None:
    failed = {"target": "<collection>", "status": "failed", "counts": {"failed": 1}}
    code, report = _compare(_results(tmp_path / "a"), _results(tmp_path / "b", failed))
    assert code == 1
    assert "<collection>" in json.dumps(report)


@pytest.mark.parametrize(
    ("unit", "empty"),
    [
        ({"target": "<collection>", "status": "passed"}, True),
        ({"target": "<lifecycle>", "status": "passed", "counts": {"passed": 0}}, True),
        ({"target": "<lifecycle>", "status": "passed", "counts": {"passed": 1}}, False),
        ({"target": "<lifecycle>", "status": "passed", "tests": [{"nodeid": "x"}]}, False),
        ({"target": "<collection>", "status": "failed"}, False),
        ({"target": "<collection>", "status": "new-status"}, False),
        ({"target": "test_a.py", "status": "passed"}, False),
    ],
)
def test_which_units_have_no_test(unit: dict[str, Any], empty: bool) -> None:
    assert unit_has_no_test(unit) is empty


def test_other_readers_do_not_count_it_as_a_file_or_a_test(tmp_path: Path) -> None:
    unit = {"target": "<collection>", "status": "passed"}
    data = json.loads(_results(tmp_path / "one", unit).read_text(encoding="utf-8"))
    assert _count_units(data) == 1
    counts = _counts_from_results_data(data)
    assert sum(each["passed"] for each in counts.values()) == 2
    merge_shard_dirs([tmp_path / "one"], tmp_path / "out")
    merged = json.loads((tmp_path / "out" / "results.json").read_text(encoding="utf-8"))
    assert merged["shards"]["files_per_shard"] == [1]
