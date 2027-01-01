"""compare-results names the tests that no longer pass, and does not call that all clear."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.deviations import outcome_word
from tests._plain_cli_runner import PIPED, PlainCliRunner

_FILE = "src/pkcs11_check/testcases/test_digest.py"
_KEYS = ("passed", "failed", "skipped", "xfailed", "xpassed", "error", "crashed", "timeout")


def _run(
    directory: Path,
    files: dict[str, dict[str, str]],
    *,
    log: bool = True,
    unnamed_skips: int = 0,
    **top: Any,
) -> Path:
    """A finished run as the runner writes it: names only for the tests that did not pass."""
    directory.mkdir()
    units: list[dict[str, Any]] = []
    totals: Counter[str] = Counter()
    lines: list[dict[str, Any]] = []
    for file, tests in files.items():
        counts = Counter(tests.values())
        counts["skipped"] += unnamed_skips
        totals.update(counts)
        failing = any(counts[key] for key in ("failed", "crashed", "timeout", "error"))
        units.append(
            {
                "target": f"/{directory.name}/{file}",
                "status": "failed" if failing else "passed",
                "counts": {key: counts[key] for key in _KEYS},
                "tests": [
                    {"nodeid": f"{file}::{name}", "outcome": outcome}
                    for name, outcome in tests.items()
                    if outcome not in ("passed", "skipped")
                ],
                "_logical_skip_reasons": {
                    f"/{directory.name}/{file}::{name}": "why"
                    for name, outcome in tests.items()
                    if outcome == "skipped"
                },
            }
        )
        for name, outcome in tests.items():
            record = {"$report_type": "TestReport", "nodeid": f"{file}::{name}"}
            raw: dict[str, Any] = {"outcome": outcome}
            if outcome == "xfailed":
                raw = {"outcome": "skipped", "wasxfail": "reason"}
            lines += [
                {**record, "when": "setup", "outcome": "passed"},
                {**record, "when": "call", **raw},
            ]
    summary = {key: totals[key] for key in _KEYS}
    summary["total"] = sum(summary.values())
    path = directory / "results.json"
    path.write_text(json.dumps({"units": units, "summary": summary, **top}), encoding="utf-8")
    if log:
        text = "".join(json.dumps(line) + "\n" for line in lines)
        (directory / "report.jsonl").write_text(text, encoding="utf-8")
    return path


def _compare(base: Path, curr: Path) -> tuple[int, dict[str, Any], str]:
    text = PlainCliRunner().invoke(app, ["compare-results", str(base), str(curr)])
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", "json"])
    assert result.exit_code == text.exit_code, text.output
    return result.exit_code, json.loads(result.stdout), text.output


_ALL_PASS = {"test_a": "passed", "test_b": "passed", "test_c[x]": "passed"}


@pytest.mark.parametrize("log", [True, False], ids=["with-log", "numbers-only"])
@pytest.mark.parametrize("outcome", ["xfailed", "skipped"])
def test_a_pass_that_becomes_xfail_or_skip_is_a_regression(
    tmp_path: Path, outcome: str, log: bool
) -> None:
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS}, log=log)
    curr = _run(tmp_path / "b", {_FILE: {**_ALL_PASS, "test_c[x]": outcome}}, log=log)

    code, report, text = _compare(base, curr)

    assert code == 1
    assert report["verdict"] == "regressions"
    name = "test_digest.py::test_c[x]"
    assert report["no_longer_passing"] == [
        {
            "target": name if log else "test_digest.py",
            "number": 1,
            "baseline": "passed",
            "current": outcome if log else "xfailed or skipped",
        }
    ]
    # Without the log nobody knows that this test is no new one.
    unknown = [] if log else [{"target": name, "current": outcome}]
    assert report.get("earlier_result_unknown", []) == unknown
    if log:
        assert f"REGRESSION: {name}: passed -> {outcome_word(outcome)}" in text
    else:
        assert (
            "REGRESSION: test_digest.py: at least 1 test(s), names not known: "
            "passed -> deviation or skipped"
        ) in text
        assert f"A DEVIATION OR SKIPPED NOW, EARLIER RESULT NOT KNOWN (1):\n  {name}: " in text
    assert "1 test(s) no longer passing" in text
    assert "NO REGRESSIONS" not in text
    assert ("passed_names_unknown" in report) is not log
    assert ("report.jsonl of that run" in text) is not log
    # A test that gets better is no regression.
    code, report, text = _compare(curr, base)
    assert code == 0
    assert "RESULT: NO REGRESSIONS\n" in text


@pytest.mark.parametrize("skips_named", [True, False], ids=["named-skips", "old-format"])
def test_a_test_that_was_skipped_before_is_never_called_passed(
    tmp_path: Path, skips_named: bool
) -> None:
    """Only one of eight tests got worse; without the old log only the number is known."""
    skipped = {f"test_s{number}": "skipped" for number in range(5)}
    before = {**_ALL_PASS, **skipped}
    after = {**before, "test_a": "skipped"}
    curr = _run(tmp_path / "b", {_FILE: after})
    with_log = _run(tmp_path / "a", {_FILE: before})
    without = _run(tmp_path / "c", {_FILE: before}, log=False)
    if not skips_named:  # up to 0.3.5 a results.json had no names of skipped tests
        for path in (with_log, without):
            data = json.loads(path.read_text(encoding="utf-8"))
            del data["units"][0]["_logical_skip_reasons"]
            path.write_text(json.dumps(data), encoding="utf-8")

    code, report, _ = _compare(with_log, curr)
    assert code == 1
    assert [c["target"] for c in report["no_longer_passing"]] == ["test_digest.py::test_a"]
    assert "earlier_result_unknown" not in report

    code, report, text = _compare(without, curr)
    assert code == 1
    assert [(c["target"], c["number"]) for c in report["no_longer_passing"]] == [
        ("test_digest.py", 1)
    ]
    unknown = [change["target"] for change in report["earlier_result_unknown"]]
    assert unknown == [
        f"test_digest.py::{name}"
        for name in (["test_a"] if skips_named else [n for n in after if after[n] == "skipped"])
    ]
    assert "REGRESSION: test_digest.py::" not in text


def test_a_regression_behind_a_repair_is_counted_without_names(tmp_path: Path) -> None:
    """As many tests pass as before, but one that is skipped now cannot have been skipped."""
    before = {**_ALL_PASS, "test_d": "failed"}
    after = {**_ALL_PASS, "test_a": "skipped", "test_d": "passed"}
    base = _run(tmp_path / "a", {_FILE: before}, log=False)
    code, report, _ = _compare(base, _run(tmp_path / "b", {_FILE: after}))
    assert code == 1
    assert [(c["target"], c["number"]) for c in report["no_longer_passing"]] == [
        ("test_digest.py", 1)
    ]


def test_a_pass_that_becomes_an_unexpected_pass_is_not_counted(tmp_path: Path) -> None:
    """The test that is skipped now was no pass before, and its name says so."""
    before = {**_ALL_PASS, "test_d": "xpassed"}
    after = {**_ALL_PASS, "test_a": "xpassed", "test_d": "skipped"}
    base = _run(tmp_path / "a", {_FILE: before}, log=False)
    code, report, _ = _compare(base, _run(tmp_path / "b", {_FILE: after}))
    assert code == 0
    assert "no_longer_passing" not in report


def _crash_in_teardown(path: Path, name: str) -> None:
    """The runner counts the result of the test and the crash."""
    data = json.loads(path.read_text(encoding="utf-8"))
    unit = data["units"][0]
    unit["counts"]["crashed"] += 1
    unit["status"] = "crashed"
    unit["tests"].append({"nodeid": f"{_FILE}::{name}", "outcome": "crashed"})
    data["summary"]["crashed"] += 1
    data["summary"]["total"] += 1
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize("outcome", ["passed", "xfailed", "failed", "skipped"])
def test_a_crash_in_a_teardown_is_no_second_test(tmp_path: Path, outcome: str) -> None:
    tests = {**_ALL_PASS, "test_a": outcome}
    crashed = _run(tmp_path / "a", {_FILE: tests})
    _crash_in_teardown(crashed, "test_a")
    clean = _run(tmp_path / "b", {_FILE: tests})
    for pair in ((crashed, clean), (clean, crashed)):
        _, report, text = _compare(*pair)
        assert "missing_tests" not in report
        assert "no_longer_passing" not in report
        assert "passed_names_unknown" not in report
        assert "NO RESULT NOW" not in text


def test_a_crash_that_can_count_twice_is_said_when_the_log_is_missing(tmp_path: Path) -> None:
    crashed = _run(tmp_path / "a", {_FILE: _ALL_PASS}, log=False)
    _crash_in_teardown(crashed, "test_a")
    _, report, text = _compare(crashed, _run(tmp_path / "b", {_FILE: _ALL_PASS}))
    assert report["missing_tests"] == [
        {
            "target": "test_digest.py",
            "number": 1,
            "baseline": None,
            "perhaps_counted_twice": 1,
        }
    ]
    assert "1 of them can be a test that counted twice because it crashed" in text
    assert "RESULT: NO RESULT NOW FOR UP TO 1 test(s) OF THE BASELINE" in text


def test_xfailed_tests_are_counted(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: {"test_a": "xfailed", "test_b": "xpassed"}})
    curr = _run(tmp_path / "b", {_FILE: {"test_a": "xfailed", "test_b": "xfailed"}})
    code, report, text = _compare(base, curr)
    assert code == 0
    assert "Deviations:  1 -> 2 (+1)" in text
    assert "Xpassed:     1 -> 0 (-1)" in text
    assert report["counts"]["xfailed"] == {"baseline": 1, "current": 2, "delta": 1}
    assert report["counts"]["xpassed"] == {"baseline": 1, "current": 0, "delta": -1}


def test_a_file_that_is_skipped_before_it_starts_is_a_regression(tmp_path: Path) -> None:
    """Its tests have no names then, only a number."""
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    curr = _run(tmp_path / "b", {_FILE: {}}, unnamed_skips=3)
    code, report, _ = _compare(base, curr)
    assert code == 1
    assert [change["target"] for change in report["no_longer_passing"]] == [
        f"test_digest.py::{name}" for name in _ALL_PASS
    ]
    assert "missing_tests" not in report
    # Without names on either side the number is left.
    base = _run(tmp_path / "c", {_FILE: _ALL_PASS}, log=False)
    code, report, text = _compare(base, curr)
    assert code == 1
    says = "test_digest.py: at least 3 test(s), names not known: passed -> deviation or skipped"
    assert says in text


def test_a_skipped_file_stays_skipped_without_names(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: dict.fromkeys(_ALL_PASS, "skipped")})
    curr = _run(tmp_path / "b", {_FILE: {}}, unnamed_skips=3)
    assert "RESULT: NO REGRESSIONS\n" in _compare(base, curr)[2]
    assert "RESULT: NO REGRESSIONS\n" in _compare(curr, base)[2]


def test_a_renamed_test_is_listed_and_is_no_regression(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    renamed = {"test_a": "passed", "test_b": "passed", "test_c[y]": "passed"}
    code, report, text = _compare(base, _run(tmp_path / "b", {_FILE: renamed}))
    assert code == 0
    assert report["missing_tests"] == [
        {"target": "test_digest.py::test_c[x]", "number": 1, "baseline": "passed"}
    ]
    assert "TESTS WITHOUT A RESULT NOW (1;" in text
    assert "RESULT: NO RESULT NOW FOR 1 test(s) OF THE BASELINE" in text
    assert "NO REGRESSIONS" not in text


def test_missing_tests_without_names_are_counted(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS}, log=False)
    curr = _run(tmp_path / "b", {_FILE: {"test_a": "passed"}}, log=False)
    code, report, text = _compare(base, curr)
    assert code == 0
    assert report["missing_tests"] == [{"target": "test_digest.py", "number": 2, "baseline": None}]
    assert "test_digest.py: 2 test(s), names not known" in text
    assert "NO REGRESSIONS" not in text


def test_a_new_test_that_is_xfailed_is_not_called_a_regression(tmp_path: Path) -> None:
    more = {**_ALL_PASS, "test_new": "xfailed"}
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    code, report, text = _compare(base, _run(tmp_path / "b", {_FILE: more}))
    assert code == 0
    assert "RESULT: NO REGRESSIONS\n" in text
    # Without the names of the passed tests nobody can say that it is new.
    base = _run(tmp_path / "c", {_FILE: _ALL_PASS}, log=False)
    code, report, text = _compare(base, tmp_path / "b" / "results.json")
    assert code == 0
    assert report["earlier_result_unknown"] == [
        {"target": "test_digest.py::test_new", "current": "xfailed"}
    ]
    assert "(earlier result of 1 test(s) not known)" in text


def test_a_log_of_another_run_is_not_used(tmp_path: Path) -> None:
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    curr = _run(tmp_path / "b", {_FILE: {**_ALL_PASS, "test_a": "xfailed"}})
    other = tmp_path / "a" / "other.json"
    other.write_bytes(curr.read_bytes())

    code, report, text = _compare(base, other)

    assert code == 1
    assert "cannot belong to both" in report["passed_names_unknown"]["baseline"]
    # One note that says what happened and what to do, and not the same words for each side.
    assert text.count("NOTE: ") == 1 and text.count("report.jsonl cannot belong") == 1
    assert "of both runs are not known" in text
    assert "Each run writes its own report.jsonl next to its results: use a folder for each" in text
    code, report, _ = _compare(curr, other)
    assert "does not agree with" in report["passed_names_unknown"]["current"]


@pytest.mark.parametrize("outcome", ["failed", "timeout"])
def test_a_failing_file_that_vanished_is_shown(tmp_path: Path, outcome: str) -> None:
    other = "src/pkcs11_check/testcases/test_rng.py"
    base = _run(tmp_path / "a", {_FILE: _ALL_PASS, other: {"test_x": outcome}})
    code, report, text = _compare(base, _run(tmp_path / "b", {_FILE: _ALL_PASS}))
    assert code == 0
    assert report["lost"] == ["test_rng.py"]
    assert "FAILING FILES WITHOUT A RESULT NOW (1):\n  test_rng.py: failed -> absent" in text
    assert "RESULT: NO RESULT NOW FOR 1 failing file(s) OF THE BASELINE" in text


def test_long_lists_are_cut_with_the_number_that_is_left_out(tmp_path: Path) -> None:
    tests = {f"test_{number}": "passed" for number in range(60)}
    base = _run(tmp_path / "a", {_FILE: tests})
    curr = _run(tmp_path / "b", {_FILE: dict.fromkeys(tests, "xfailed")})
    code, report, text = _compare(base, curr)
    assert len(report["no_longer_passing"]) == 60
    assert "NO LONGER PASSING (60):" in text
    assert "... and 10 more; --verbose shows all" in text
    result = PlainCliRunner().invoke(app, ["compare-results", str(base), str(curr), "-v"])
    assert result.output.count("REGRESSION:") == 60


@pytest.mark.parametrize(
    ("content", "says"),
    [
        (b"{}", "no list 'units'"),
        (b'{"hello": "world"}', "no list 'units'"),
        (b'{"function_coverage": {}, "mechanism_coverage": {}}', "no list 'units'"),
        (b"[]", "not a JSON object"),
        (b"null", "not a JSON object"),
        (b'{"units": null, "summary": {}}', "no list 'units'"),
        (b'{"units": []}', "no object 'summary'"),
        (b'{"units": [1], "summary": {}}', "has no 'target'"),
        (b'{"units": [], "summary": {"total": "NaN"}}', "no whole number for 'total'"),
        (b'{"units": [{"target": "a", "tests": [1]}], "summary": {}}', "tests of 'a'"),
        (b'{"units": [{"target": "a", "counts": {"passed": null}}], "summary": {}}', "counts of"),
        (b"\xff\xfe{}", "cannot read"),
        (b"", "invalid results JSON"),
        (b"[" * 200_000, "invalid results JSON"),
    ],
)
def test_a_file_that_is_no_results_file_is_refused(
    tmp_path: Path, content: bytes, says: str
) -> None:
    good = _run(tmp_path / "a", {_FILE: _ALL_PASS})
    bad = tmp_path / "bad [x].json"
    bad.write_bytes(content)
    for pair in ((bad, good), (good, bad), (bad, bad)):
        text = PlainCliRunner().invoke(app, ["compare-results", *map(str, pair)])
        assert text.exit_code == 2, text.output
        assert says in text.output and "bad [x].json" in text.output
        assert "REGRESSIONS" not in text.output
        result = PIPED.invoke(app, ["compare-results", *map(str, pair), "--output", "json"])
        assert result.exit_code == 2
        assert says in json.loads(result.stdout)["errors"][0]


@pytest.mark.parametrize("output", ["text", "json"])
@pytest.mark.parametrize(
    ("tests", "lost"),
    [
        ({"test_a": "skipped", "test_b": "skipped"}, False),
        ({"test_a": "skipped", "test_b": "passed"}, True),
        ({"test_a": "skipped", "test_b": "xfailed"}, True),
    ],
)
def test_a_file_that_is_absent_is_lost_only_if_a_test_of_it_ran(
    tmp_path: Path, tests: dict[str, str], lost: bool, output: str
) -> None:
    """A planned shard leaves out the files whose tests all need an option that is not set."""
    other = "src/pkcs11_check/testcases/test_rng.py"
    base = _run(tmp_path / "base", {_FILE: tests, other: {"test_c": "passed"}})
    current = _run(tmp_path / "current", {other: {"test_c": "passed"}})
    arguments = ["compare-results", str(base), str(current), "--output", output]
    result = PIPED.invoke(app, arguments)
    assert result.exit_code == lost, result.output
    if output == "json":
        report = json.loads(result.stdout)
        assert report["verdict"] == ("regressions" if lost else "no-regressions")
        assert report["lost"] == ["test_digest.py"]  # absent, as before
    else:
        assert ("NO REGRESSIONS" in result.output) is not lost


def test_a_file_that_says_nothing_about_its_tests_is_lost_if_it_is_absent(tmp_path: Path) -> None:
    other = "src/pkcs11_check/testcases/test_rng.py"
    base = _run(tmp_path / "base", {_FILE: {"test_a": "skipped"}, other: {"test_c": "passed"}})
    data = json.loads(base.read_text(encoding="utf-8"))
    del data["units"][0]["counts"]
    base.write_text(json.dumps(data), encoding="utf-8")
    current = _run(tmp_path / "current", {other: {"test_c": "passed"}})
    assert PIPED.invoke(app, ["compare-results", str(base), str(current)]).exit_code == 1
