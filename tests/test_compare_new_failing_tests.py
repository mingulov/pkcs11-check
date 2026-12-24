"""compare-results notices a failure that moves to another test of the same file."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

_FILE = "src/pkcs11_check/testcases/test_rng.py"


def _results(path: Path, *failing: str, outcome: str = "crashed", counted: int = 1) -> str:
    counts = {"passed": 2 - counted, outcome: counted}
    unit = {
        "target": _FILE,
        "status": "crashed" if outcome == "crashed" else "failed",
        "counts": counts,
        "tests": [{"nodeid": f"{_FILE}::{name}", "outcome": outcome} for name in failing],
    }
    summary: dict[str, Any] = {"total": 2, **counts}
    path.write_text(json.dumps({"summary": summary, "units": [unit]}), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("outcome", ["crashed", "failed", "timeout", "error"])
def test_a_failure_that_moves_is_a_regression(tmp_path: Path, outcome: str) -> None:
    base = _results(tmp_path / "base.json", "test_a", outcome=outcome)
    curr = _results(tmp_path / "curr.json", "test_b", outcome=outcome)

    result = PlainCliRunner().invoke(app, ["compare-results", base, curr, "--output", "json"])

    assert result.exit_code == 1, result.output
    assert json.loads(result.output)["new_failing_tests"] == ["test_rng.py::test_b"]
    text = PlainCliRunner().invoke(app, ["compare-results", base, curr]).output
    assert "REGRESSION: test_rng.py::test_b" in text
    assert "1 new failing test(s)" in text


@pytest.mark.parametrize(
    "before",
    [("test_a",), ()],
    ids=["same-test", "the-failure-had-no-name"],
)
def test_nothing_new_is_reported_when_it_may_be_the_same_failure(
    tmp_path: Path, before: tuple[str, ...]
) -> None:
    base = _results(tmp_path / "base.json", *before)
    curr = _results(tmp_path / "curr.json", "test_a")

    result = PlainCliRunner().invoke(app, ["compare-results", base, curr, "--output", "json"])

    assert result.exit_code == 0, result.output
    assert "new_failing_tests" not in json.loads(result.output)
