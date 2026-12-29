"""compare-results notices a failure that moves to another test of the same file."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.moved_tests import shipped_moved_tests
from tests._plain_cli_runner import PlainCliRunner
from tests.test_compare_require_complete import _run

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


@pytest.mark.parametrize(("now", "code"), [("test_b", 1), ("test_a", 0)], ids=["other", "same"])
def test_a_failure_that_moves_to_another_test_of_a_moved_file(
    tmp_path: Path, now: str, code: int
) -> None:
    old, new = next(iter(shipped_moved_tests().files.items()))

    def tests(failing: str) -> dict[str, str]:
        return {n: "failed" if n == failing else "xfailed" for n in ("test_a", "test_b")}

    base = _run(tmp_path / "a", {f"src/pkcs11_check/{old}": tests("test_a")})
    curr = _run(tmp_path / "b", {f"src/pkcs11_check/{new}": tests(now)})
    command = ["compare-results", str(base), str(curr), "--output", "json", "--require-complete"]
    result = PlainCliRunner().invoke(app, command)

    assert result.exit_code == code, result.output
    name = f"{new.removeprefix('testcases/')}::test_b"
    assert json.loads(result.output).get("new_failing_tests", []) == ([name] if code else [])


@pytest.mark.parametrize(
    ("before", "after", "code"),
    [
        ("AssertionError: wrong result", "module crashed with signal 11", 1),
        ("AssertionError: wrong result", "module hung", 1),
        ("module crashed with signal 11", "module crashed with signal 6", 0),
        ("module crashed with signal 11", "AssertionError: wrong result", 0),
    ],
    ids=["new-crash", "new-hang", "same", "fixed"],
)
def test_a_failed_test_whose_probe_crashes_now(
    tmp_path: Path, before: str, after: str, code: int
) -> None:
    """The test fails in both runs, so only the crash of its child process is new."""
    paths = [_results(tmp_path / f"{n}.json", "test_a", outcome="failed") for n in "ab"]
    for path, text in zip(paths, (before, after), strict=True):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        data["units"][0]["tests"][0]["longrepr"] = text
        Path(path).write_text(json.dumps(data), encoding="utf-8")

    result = PlainCliRunner().invoke(app, ["compare-results", *paths])

    assert result.exit_code == code, result.output
    assert ("crashes/timeouts in probes +1" in result.output) is bool(code)
    assert "Failed:      1 -> 1 (+0)" in result.output


_CRASH = "module crashed with signal 11"
_WRONG = "AssertionError: wrong result"


def _failures(path: Path, tests: dict[str, str], *, crashed: int = 0, file: str = _FILE) -> str:
    """A run of failed tests. A text is the reason of a failure, or else an outcome."""
    outcomes = {
        name: said if said in ("crashed", "timeout") else "failed" for name, said in tests.items()
    }
    values = [*outcomes.values(), *["crashed"] * crashed]
    counts = {outcome: values.count(outcome) for outcome in set(values)}
    unit = {
        "target": file,
        "status": "crashed" if "crashed" in values else "failed",
        "counts": counts,
        "tests": [
            {"nodeid": f"{file}::{name}", "outcome": outcomes[name], "longrepr": said}
            for name, said in tests.items()
        ],
    }
    summary: dict[str, Any] = {"total": len(values), **counts}
    path.write_text(json.dumps({"summary": summary, "units": [unit]}), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ({"test_a": _CRASH, "test_b": _WRONG}, {"test_a": _WRONG, "test_b": _CRASH}),
        ({"test_a": _CRASH, "test_b": _WRONG}, {"test_a": _WRONG, "test_b": "module hung"}),
        ({"test_a": "crashed", "test_b": _WRONG}, {"test_a": _WRONG, "test_b": _CRASH}),
        ({"test_a": _CRASH, "test_b": _WRONG}, {"test_a": _WRONG, "test_b": "crashed"}),
        ({"test_a": "timeout", "test_b": _WRONG}, {"test_a": _WRONG, "test_b": "crashed"}),
    ],
    ids=["probe", "probe-hangs", "file-to-other-probe", "probe-to-other-file", "file"],
)
def test_a_crash_that_moves_to_another_failing_test(
    tmp_path: Path, before: dict[str, str], after: dict[str, str]
) -> None:
    """Both tests fail in both runs, and the number of the crashes is the same."""
    paths = [
        _failures(tmp_path / "base.json", before),
        _failures(tmp_path / "curr.json", after),
    ]
    result = PlainCliRunner().invoke(app, ["compare-results", *paths, "--output", "json"])

    assert result.exit_code == 1, result.output
    assert json.loads(result.output)["newly_crashing_tests"] == ["test_rng.py::test_b"]
    text = PlainCliRunner().invoke(app, ["compare-results", *paths]).output
    assert "FAILING TESTS THAT CRASH OR HANG NOW (1):\n  REGRESSION: test_rng.py::test_b\n" in text
    assert "RESULT: REGRESSIONS DETECTED (1 failing test(s) with a new crash" in text


@pytest.mark.parametrize(
    ("before", "unnamed", "after"),
    [
        ({"test_a": "crashed"}, 0, {"test_a": _CRASH}),
        ({"test_a": "timeout"}, 0, {"test_a": _CRASH}),
        ({"test_a": _WRONG}, 1, {"test_a": _CRASH}),
        ({"test_a": _CRASH, "test_b": _WRONG}, 0, {"test_a": _WRONG, "test_b": _WRONG}),
    ],
    ids=["file-to-probe", "hang-to-probe", "crash-without-a-name", "repaired"],
)
def test_the_same_crash_in_another_place_is_no_regression(
    tmp_path: Path, before: dict[str, str], unnamed: int, after: dict[str, str]
) -> None:
    paths = [
        _failures(tmp_path / "base.json", before, crashed=unnamed),
        _failures(tmp_path / "curr.json", after),
    ]
    result = PlainCliRunner().invoke(app, ["compare-results", *paths, "--output", "json"])

    assert result.exit_code == 0, result.output
    assert "newly_crashing_tests" not in json.loads(result.output)


@pytest.mark.parametrize(("now", "code"), [("test_b", 1), ("test_a", 0)], ids=["other", "same"])
def test_a_crash_that_moves_to_another_test_of_a_moved_file(
    tmp_path: Path, now: str, code: int
) -> None:
    old, new = next(iter(shipped_moved_tests().files.items()))
    paths = []
    for folder, file, crashing in (("a", old, "test_a"), ("b", new, now)):
        path = _run(
            tmp_path / folder,
            {f"src/pkcs11_check/{file}": {"test_a": "failed", "test_b": "failed"}},
        )
        data = json.loads(path.read_text(encoding="utf-8"))
        for test in data["units"][0]["tests"]:
            test["longrepr"] = _CRASH if test["nodeid"].endswith(crashing) else _WRONG
        path.write_text(json.dumps(data), encoding="utf-8")
        paths.append(str(path))
    result = PlainCliRunner().invoke(app, ["compare-results", *paths, "--output", "json"])

    assert result.exit_code == code, result.output
    name = f"{new.removeprefix('testcases/')}::test_b"
    assert json.loads(result.output).get("newly_crashing_tests", []) == ([name] if code else [])


@pytest.mark.parametrize("outcome", ["failed", "crashed"])
@pytest.mark.parametrize(("now", "code"), [("test_a", 0), ("test_b", 1)], ids=["same", "other"])
@pytest.mark.parametrize("swapped", [False, True])
def test_your_own_test_is_the_same_whichever_folder_pytest_started_in(
    tmp_path: Path, outcome: str, now: str, code: int, swapped: bool
) -> None:
    """The file has the path that you gave, its tests a path from the root of pytest."""
    file = "/build/job/tests/test_own.py"

    def results(name: str, folder: str, failing: str) -> str:
        test = {"nodeid": f"{folder}/test_own.py::{failing}", "outcome": outcome}
        counts = {"passed": 1, outcome: 1}
        unit = {"target": file, "status": outcome, "counts": counts, "tests": [test]}
        path = tmp_path / name
        path.write_text(
            json.dumps({"summary": {"total": 2, **counts}, "units": [unit]}), encoding="utf-8"
        )
        return str(path)

    folders = ["tests", "build/job/tests"]
    before, after = reversed(folders) if swapped else folders
    base, curr = results("base.json", before, "test_a"), results("curr.json", after, now)
    result = PlainCliRunner().invoke(app, ["compare-results", base, curr, "--output", "json"])
    assert result.exit_code == code, result.output
    new = [f"{file}::{now}"] if code else None
    assert json.loads(result.output).get("new_failing_tests") == new
