"""pkcs11-check-report does not say "no failures" when the log lacks those of the results."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.__main__ import main

_TESTS = {"test_a": "passed", "test_b": "failed", "test_c": "xfailed", "test_d": "error"}
_RAW: dict[str, dict[str, str]] = {
    "error": {"outcome": "failed", "when": "teardown"},
    "xfailed": {"outcome": "skipped", "wasxfail": "reason"},
}


def _export(folder: Path, *in_log: str, named: bool = True) -> tuple[int, dict[str, str]]:
    """Report on one session for each test, of which the log has only some."""
    records: list[dict[str, Any]] = []
    for name in in_log:
        report = {"outcome": _TESTS[name], "when": "call", **_RAW.get(_TESTS[name], {})}
        records += [
            {"$report_type": "SessionStart"},
            {"$report_type": "TestReport", "nodeid": f"test_x.py::{name}", **report},
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ]
    tests = [{"nodeid": f"test_x.py::{name}", "outcome": said} for name, said in _TESTS.items()]
    counts = dict(Counter(_TESTS.values()))
    unit = {"target": "test_x.py", "status": "failed", "counts": counts}
    if named:
        unit["tests"] = [test for test in tests if test["outcome"] != "passed"]
    results = {"summary": {**counts, "total": len(_TESTS)}, "units": [unit]}
    (folder / "results.json").write_text(json.dumps(results), encoding="utf-8")
    text = "".join(json.dumps(record) + "\n" for record in records)
    (folder / "report.jsonl").write_text(text, encoding="utf-8")
    args = ["--report-log", str(folder / "report.jsonl"), "--provider", "demo"]
    code = main(
        [*args, "--results-json", str(folder / "results.json"), "--out", str(folder / "out")]
    )
    files = {path.name: path.read_text(encoding="utf-8") for path in (folder / "out").iterdir()}
    return code, files


def test_failures_that_the_log_does_not_have_are_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, files = _export(tmp_path, "test_a")

    assert code == 0
    what = "no record of 2 failed test(s) and 1 expected failure(s) of results.json"
    assert what in files["demo.md"]
    assert (
        f"provider 'demo': the report log is incomplete: it has {what}" in capsys.readouterr().err
    )
    assert "no failures" not in files["demo.fail.md"]
    assert "- test_x.py::test_b\n- test_x.py::test_d\n" in files["demo.fail.md"]
    assert "no expected failures" not in files["demo.xfail.md"]
    assert "- test_x.py::test_c\n" in files["demo.xfail.md"]


def test_only_the_missing_one_is_named(tmp_path: Path) -> None:
    _code, files = _export(tmp_path, "test_a", "test_b", "test_c")

    assert "no record of 1 failed test(s) of results.json" in files["demo.md"]
    assert "\n- test_x.py::test_d\n" in files["demo.fail.md"]
    assert "no record of" not in files["demo.xfail.md"]


def test_results_without_names_still_have_their_number(tmp_path: Path) -> None:
    _code, files = _export(tmp_path, "test_a", named=False)

    assert "no record of 2 failed test(s) and 1 expected failure(s)" in files["demo.md"]
    assert "no failures" not in files["demo.fail.md"]
    assert "no expected failures" not in files["demo.xfail.md"]


@pytest.mark.parametrize("named", [True, False])
def test_a_complete_log_is_not_called_incomplete(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], named: bool
) -> None:
    _code, files = _export(tmp_path, *_TESTS, named=named)

    assert not any("no record of" in text for text in files.values())
    assert "log is incomplete" not in capsys.readouterr().err
