"""Every run ends with the same lines, whatever kind of report it writes."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from pkcs11_check.raw import forbidden_pages, red_zones
from tests._child_crash import CRASH
from tests.test_report_failures import RUNS, command, folder  # noqa: F401  # a fixture

CRASHES = f"""
def test_good(): pass
def test_wrong(): assert 0
def test_crash(): {CRASH}
def test_after(): pass
"""
OUTPUTS = {
    "rich": [],
    "json": ["-o", "json", "--output-file", "out/results.json", "--junit-file", "out/more.xml"],
    "junit": ["-o", "junit", "--output-file", "out/results.xml"],
}


def _end(place: Path, kind: str, *args: str) -> list[str]:
    """Run the tests; return what the run said, without the note that only some systems need."""
    argv, env = command(place)
    del env["COLUMNS"]
    done = subprocess.run(
        [*argv[: argv.index("-o")], *OUTPUTS[kind], *args],
        cwd=place,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=240,
    )
    assert done.returncode == 1, done.stderr
    lines = done.stderr.splitlines()
    # It comes after the result, and only once. A run in one process that died cannot give it.
    if forbidden_pages.why_not() and red_zones.NOT_WATCHED in lines[-1]:
        lines.pop()
    assert not any(red_zones.NOT_WATCHED in line for line in lines)
    return lines


@pytest.mark.parametrize("mode", ["auto", "workers"])
@pytest.mark.parametrize("kind", list(OUTPUTS))
def test_a_run_with_isolation_ends_with_the_result(
    folder: Path,  # noqa: F811  # the fixture
    kind: str,
    mode: str,
) -> None:
    (folder / "test_c.py").write_text(CRASHES, encoding="utf-8")
    limit = "--max-crashes-per-file=1"
    names = ("test_a.py", "test_c.py")
    lines = _end(folder, kind, *RUNS[mode], limit, *names)
    end = lines[lines.index("Failed and crashed tests (2):") :]
    assert [line.split()[0] for line in end[1:3]] == ["FAILED", "CRASHED"]
    assert end[3].startswith("Report counters (incomplete): ")
    for part in ("1 failed", "1 crashed", "1 crash_limited"):
        assert part in end[3]
    said = [line for line in lines if "INCOMPLETE" in line]
    assert said == [end[4]]
    assert "1 test(s) not run after the last allowed crash of test_c.py" in end[4]
    assert end[5].startswith("Scheduler units | Totals: ")
    if kind == "rich":
        wanted = "Reports: none, --output json --output-file FILE writes them"
    else:
        files = {
            "json": ["out/results.json", "out/report.jsonl", "out/more.xml"],
            "junit": ["out/results.xml"],
        }[kind]
        wanted = f"Reports: {', '.join(str(Path(name)) for name in files)}"
        assert all((folder / name).is_file() for name in files)
    assert end[6:] == [wanted]


@pytest.mark.parametrize("kind", list(OUTPUTS))
def test_a_crash_without_isolation_ends_with_the_result(
    folder: Path,  # noqa: F811  # the fixture
    kind: str,
) -> None:
    (folder / "test_c.py").write_text(CRASHES, encoding="utf-8")
    lines = _end(folder, kind, *RUNS["none"], "test_c.py")
    end = lines[lines.index("Failed and crashed tests (2):") :]
    assert [line.split()[0] for line in end[1:3]] == ["FAILED", "CRASHED"]
    assert end[3] == "Report counters (incomplete): 1 passed, 1 failed, 1 crashed"
    assert end[4].startswith("INCOMPLETE the test process crashed with ")
    assert end[4].endswith("::test_crash; 1 test(s) have no final result")
    assert len([line for line in lines if "INCOMPLETE" in line]) == 1
    assert len(end) == 6 and end[5].startswith("Reports: ")


@pytest.mark.parametrize("kind", ["json", "junit"])
def test_a_normal_run_without_isolation_names_its_reports(
    folder: Path,  # noqa: F811  # the fixture
    kind: str,
) -> None:
    """pytest itself has already shown the totals and the failed tests."""
    (folder / "test_c.py").write_text("def test_wrong(): assert 0\n", encoding="utf-8")
    lines = _end(folder, kind, *RUNS["none"], "test_c.py")
    assert lines[-1].startswith(f"Reports: {Path('out/results.')}")
    assert not any(line.startswith("Failed and crashed") for line in lines)


def test_the_end_agrees_with_the_results(
    folder: Path,  # noqa: F811  # the fixture
) -> None:
    (folder / "test_c.py").write_text(CRASHES, encoding="utf-8")
    lines = _end(folder, "json", *RUNS["auto"], "test_a.py", "test_c.py")
    summary = json.loads((folder / "out" / "results.json").read_text(encoding="utf-8"))["summary"]
    (counters,) = [line for line in lines if line.startswith("Report counters")]
    shown = dict(reversed(part.split()) for part in counters.split(": ")[1].split(", "))
    assert {key: int(number) for key, number in shown.items()} == {
        key: value
        for key, value in summary.items()
        if value and key not in {"total", "incomplete", "child_crash", "child_timeout"}
    }


@pytest.mark.skipif(sys.platform == "win32", reason="pytest's own file is used there")
@pytest.mark.parametrize("mode", ["auto", "none"])
@pytest.mark.parametrize("given", ["option", "worker file"])
def test_a_crash_report_has_the_last_words_of_the_module(
    folder: Path,  # noqa: F811  # the fixture
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    given: str,
) -> None:
    """The C library, a sanitizer or a Rust panic says there what was wrong."""
    text = f"""
import os
def test_good(): os.write(2, b"said by a test that passed\\n")
def test_crash():
    os.write(2, b"PIN 7391845 free(): double free detected in tcache 2\\n")
    {CRASH}
"""
    (folder / "test_c.py").write_text(text, encoding="utf-8")
    pin = ["--pin", "7391845"]
    if given == "worker file":
        monkeypatch.setenv("LAB_PIN", "7391845")
        text = '[[worker]]\nid = "a"\nslot = 0\npin_env = "LAB_PIN"\n'
        (folder / "lab.toml").write_text(text, encoding="utf-8")
        pin = ["--worker-config", "lab.toml"]
    lines = _end(folder, "json", *RUNS[mode], *pin, "test_c.py")
    results = json.loads((folder / "out" / "results.json").read_text(encoding="utf-8"))
    assert "7391845" not in json.dumps(results) + "".join(lines)
    tests = {
        test["nodeid"].rpartition("::")[2]: test
        for unit in results["units"]
        for test in unit["tests"]
    }
    assert "double free detected" in tests["test_crash"]["longrepr"]
    assert "said by a test" not in tests["test_crash"]["longrepr"]
    assert any("double free detected" in line for line in lines)
    assert not [name for name in (folder / "out").iterdir() if name.suffix == ".stderr"]
