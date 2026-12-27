"""A damaged results.json is named as such: one line and exit code 2, never a traceback."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.report.__main__ import main as report
from tests._plain_cli_runner import PlainCliRunner

_UNIT = {"target": "test_a.py", "status": "passed", "counts": {"passed": 1}}
_GOOD = json.dumps({"kind": "test-run", "summary": {"passed": 1, "total": 1}, "units": [_UNIT]})
_ROW = {
    "$report_type": "TestReport",
    "nodeid": "test_a.py::test_b",
    "when": "call",
    "outcome": "passed",
}

DAMAGED = {
    "nested too deeply": '{"summary": ' + "[" * 200_000 + "]" * 200_000 + ', "units": []}',
    "no number": '{"summary": {"passed": NaN}, "units": []}',
    "a number of 10,000 digits": '{"summary": {"passed": ' + "9" * 10_000 + '}, "units": []}',
    "a list as a count": '{"summary": {"passed": [1]}, "units": []}',
    "a list as a count of a unit": _GOOD.replace('{"passed": 1}}', '{"passed": []}}'),
    "a summary that is a list": '{"summary": [1], "units": []}',
    "units that are a number": '{"summary": {"passed": 1}, "units": 7}',
}
_damaged = pytest.mark.parametrize("text", DAMAGED.values(), ids=DAMAGED)


def _report(tmp_path: Path, text: str) -> int:
    results, log = tmp_path / "results.json", tmp_path / "report.jsonl"
    results.write_text(text, encoding="utf-8")
    log.write_text(json.dumps(_ROW) + "\n", encoding="utf-8")
    paths = ["--report-log", str(log), "--results-json", str(results)]
    return report(["--provider", "p", *paths, "--out", str(tmp_path / "out")])


@_damaged
def test_the_report_tool(tmp_path: Path, text: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert text != _GOOD
    assert _report(tmp_path, text) == 2
    said = capsys.readouterr().err
    assert "results.json" in said and len(said) < 600
    assert not (tmp_path / "out").exists()


def test_the_report_tool_reads_a_good_file(tmp_path: Path) -> None:
    assert _report(tmp_path, _GOOD) == 0


def _compare(tmp_path: Path, candidate: str) -> tuple[int, str]:
    for name, text in (("old.json", _GOOD), ("new.json", candidate)):
        (tmp_path / name).write_text(text, encoding="utf-8")
    paths = [str(tmp_path / "old.json"), str(tmp_path / "new.json")]
    result = PlainCliRunner().invoke(app, ["compare-results", *paths])
    return result.exit_code, result.output


@_damaged
def test_the_comparison(tmp_path: Path, text: str) -> None:
    code, said = _compare(tmp_path, text)
    assert code == 2, said[-500:]


def test_an_empty_summary_is_no_result_without_regressions(tmp_path: Path) -> None:
    code, said = _compare(tmp_path, '{"kind": "test-run", "summary": {}, "units": []}')
    assert code == 2 and "NO REGRESSIONS" not in said


def test_the_comparison_reads_a_good_file(tmp_path: Path) -> None:
    assert _compare(tmp_path, _GOOD)[0] == 0
