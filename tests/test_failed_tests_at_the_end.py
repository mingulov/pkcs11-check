"""The end of a run names the failed and crashed tests completely."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from pkcs11_check.core._run_units import _failed_test_lines, time_limit_lines
from pkcs11_check.core.time_factor import ENV as TIME_FACTOR_ENV
from tests.test_report_failures import RUNS, command, folder  # noqa: F401  # a fixture


def _payload(*tests: tuple[str, str]) -> dict[str, object]:
    return {
        "units": [
            {"target": "b.py", "counts": {}},
            {"target": "a.py", "tests": [{"nodeid": n, "outcome": o} for n, o in tests]},
        ]
    }


def test_only_the_tests_that_went_wrong_are_named() -> None:
    lines = _failed_test_lines(
        _payload(("a.py::x", "failed"), ("a.py::y", "xfailed"), ("a.py::z", "crashed")), None
    )
    assert lines == ["Failed and crashed tests (2):", "  FAILED a.py::x", "  CRASHED a.py::z"]
    assert _failed_test_lines(_payload(("a.py::y", "skipped")), None) == []


@pytest.mark.parametrize(
    ("outcome", "returncode", "word"),
    [
        ("crashed", -9, "KILLED"),
        ("crashed", -15, "KILLED"),
        ("crashed", -11, "CRASHED"),
        ("crashed", 0xC0000005, "CRASHED"),
        ("crashed", None, "CRASHED"),
        ("timeout", -9, "TIMEOUT"),
        ("failed", 1, "FAILED"),
    ],
)
def test_a_process_killed_from_outside_did_not_crash(
    outcome: str, returncode: int | None, word: str
) -> None:
    test = {"nodeid": "a.py::x", "outcome": outcome, "returncode": returncode}
    assert _failed_test_lines({"units": [{"tests": [test]}]}, None)[1] == f"  {word} a.py::x"


@pytest.mark.parametrize("number", [50, 51, 3000])
def test_at_most_fifty_names_are_shown(number: int) -> None:
    payload = _payload(*((f"a.py::t[{i}]", "error") for i in range(number)))
    lines = _failed_test_lines(payload, Path("results.json"))
    assert lines[0] == f"Failed and crashed tests ({number}):"
    assert sum("ERROR a.py::t[" in line for line in lines) == 50
    more = [f"  and {number - 50} more, see results.json"] if number > 50 else []
    assert lines[51:] == more
    if more:
        assert "--output json" in _failed_test_lines(payload, None)[-1]


@pytest.mark.parametrize("kind", ["json", "junit"])
@pytest.mark.parametrize("mode", ["auto", "workers"])
def test_a_log_has_each_complete_name_in_one_line(
    folder: Path,  # noqa: F811  # the fixture
    mode: str,
    kind: str,
) -> None:
    name = "test_" + "long_name_" * 9 + "of_a_file.py"
    text = "import pytest\n@pytest.mark.parametrize('v', ['a b', '[red]'])\n"
    (folder / name).write_text(f"{text}def test_bad(v): assert 0\n", encoding="utf-8")
    argv, env = command(folder, *RUNS[mode], "-o", kind)
    del env["COLUMNS"]
    done = subprocess.run(
        [*argv, name], cwd=folder, env=env, capture_output=True, encoding="utf-8", timeout=240
    )
    assert done.returncode == 1, done.stderr
    lines = done.stderr.splitlines()
    end = lines[lines.index("Failed and crashed tests (2):") + 1 :]
    for line, case in zip(end, ("a b", "[red]"), strict=False):
        assert line.startswith("  FAILED ") and line.endswith(f"/{name}::test_bad[{case}]"), line
    # The line of the file, too.
    assert any(line.startswith("FAILED ") and name in line for line in lines)
    assert any(line.startswith("[") and line.endswith(name) for line in lines)


@pytest.mark.parametrize(
    ("summary", "factor", "line"),
    [
        ({"timeout": 1}, "1", "1 test reached a time limit"),
        ({"timeout": 1, "child_timeout": 2}, "1", "3 tests reached a time limit"),
        ({"child_timeout": 2}, "4", "above 4"),
        ({"timeout": 0, "child_timeout": 0, "failed": 3}, "1", ""),
        ({}, "1", ""),
    ],
)
def test_a_time_limit_names_the_option_for_slow_modules(
    monkeypatch: pytest.MonkeyPatch, summary: dict[str, int], factor: str, line: str
) -> None:
    monkeypatch.setenv(TIME_FACTOR_ENV, factor)
    lines = time_limit_lines({"summary": summary})
    assert len(lines) == bool(line)
    if line:
        assert line in lines[0] and "--time-factor" in lines[0]


def test_a_probe_that_took_too_much_memory_reached_no_time_limit() -> None:
    text = "it was ended after 7 s of 60 s, because its process had taken 2070 MiB of memory"
    tests = [{"nodeid": "a.py::x", "outcome": "failed", "longrepr": text}]
    payload = {"summary": {"child_timeout": 1}, "units": [{"target": "a.py", "tests": tests}]}
    assert time_limit_lines(payload) == []
    tests.append({"nodeid": "a.py::y", "outcome": "failed", "longrepr": "no answer after 60 s"})
    payload["summary"] = {"child_timeout": 2}
    assert time_limit_lines(payload)[0].startswith("1 test reached a time limit")


def test_a_planned_shard_gets_an_advice_that_works_there() -> None:
    (line,) = time_limit_lines({"summary": {"timeout": 1}}, planned=True)
    assert "file jobs" in line and TIME_FACTOR_ENV not in line
