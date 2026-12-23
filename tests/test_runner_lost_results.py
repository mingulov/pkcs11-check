"""The runner neither loses nor doubles a result when test processes crash or hang.

Real child processes run small test files; ``ran.txt`` has a line for every started test.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import file_runner
from pkcs11_check.core._run_state import load_run_state
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core._unit_discovery import discover_pytest_units
from tests._child_crash import CRASH

pytestmark = pytest.mark.timeout(300)  # every test starts many processes

_ARGS = ["-q", "-p", "no:cacheprovider", "--timeout-method=thread"]
_HANG = "__import__('time').sleep(60)"


@pytest.fixture(autouse=True)
def _no_inherited_options(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTEST_ADDOPTS", "")


def _write(tmp_path: Path, name: str, **bodies: str) -> None:
    """Write a test file; each test notes that it started and then runs its body."""
    folder = tmp_path / "suite"
    folder.mkdir(exist_ok=True)
    lines = ["from pathlib import Path", "RAN = Path(__file__).with_name('ran.txt')"]
    for test, body in bodies.items():
        lines += [
            f"def test_{test}():",
            f"    with RAN.open('a') as out: out.write('{test} ')",
            f"    {body}",
        ]
    (folder / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def _run(tmp_path: Path, granularity: Any, *, timeout: int = 30, **options: Any) -> str:
    """Run the suite and return what the console shows."""
    args = [*_ARGS, f"--timeout={timeout}"]
    state_file = tmp_path / "state.json"
    if options.get("resume"):
        state = load_run_state(state_file)
        assert state is not None
        units = state.units
    else:
        found = "test" if granularity == "test" else "file"
        units = discover_pytest_units(
            [str(tmp_path / "suite")], tmp_path, granularity=found, pytest_args=args
        )
    output = io.StringIO()
    code = file_runner.run_isolated_pytest_units(
        units,
        args,
        timeout=60,
        state_file=state_file,
        policy_file=None,
        report_config=IsolatedReportConfig(
            "json", tmp_path / "results.json", tmp_path / "report.jsonl"
        ),
        console=Console(file=output, width=1000),
        granularity=granularity,
        **{"resume": False, "stop_on_failure": False, **options},
    )
    assert code == 1
    return output.getvalue()


def _ran(tmp_path: Path) -> list[str]:
    return (tmp_path / "suite" / "ran.txt").read_text(encoding="utf-8").split()


def _results(tmp_path: Path) -> dict[str, Any]:
    results: dict[str, Any] = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    return results


def _named(tmp_path: Path, outcome: str) -> list[str]:
    return [
        test["nodeid"].partition("::")[2]
        for unit in _results(tmp_path)["units"]
        for test in unit.get("tests", [])
        if test["outcome"] == outcome
    ]


def test_a_crash_that_is_run_again_after_a_resume_counts_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "test_a.py", one=CRASH, two=CRASH, three="pass")
    real = file_runner._run_outer_tee

    def killed_after_the_first_child(*args: Any, **kwargs: Any) -> Any:
        real(*args, **kwargs)  # the state now has the crashed process, but no result
        raise KeyboardInterrupt

    monkeypatch.setattr(file_runner, "_run_outer_tee", killed_after_the_first_child)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, "test", max_crashes_per_file=2)
    monkeypatch.setattr(file_runner, "_run_outer_tee", real)
    for _ in range(2):  # the second time, nothing is left to run
        _run(tmp_path, "test", max_crashes_per_file=2, resume=True)
        assert _ran(tmp_path) == ["one", "one", "two"]
        assert _named(tmp_path, "crashed") == ["test_one", "test_two"]
        assert _named(tmp_path, "crash_limited") == ["test_three"]
        assert _results(tmp_path)["summary"]["crashed"] == 2


def _started(role: str) -> Any:
    """Whether a child process has this role; ``test_b.py`` stands for the next unit."""

    def matches(kwargs: dict[str, Any]) -> bool:
        if role == "test_b.py":
            return str(kwargs["target"]).endswith(role)
        return bool(kwargs["role"] == role)

    return matches


@pytest.mark.parametrize("cut", ["confirmation", "retry", "test_b.py"])
def test_a_resumed_run_names_the_tests_that_crashed_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cut: str
) -> None:
    _write(tmp_path, "test_a.py", one="pass", two=CRASH, three="pass")
    _write(tmp_path, "test_b.py", other="pass")
    real, matches = file_runner._run_outer_tee, _started(cut)

    def cut_off(*args: Any, **kwargs: Any) -> Any:
        if matches(kwargs):
            raise KeyboardInterrupt
        return real(*args, **kwargs)

    monkeypatch.setattr(file_runner, "_run_outer_tee", cut_off)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, "mixed")
    assert _named(tmp_path, "crashed") == ["test_two"]
    monkeypatch.setattr(file_runner, "_run_outer_tee", real)
    for _ in range(2):  # the second time, nothing is left to run
        _run(tmp_path, "mixed", resume=True)
        assert _named(tmp_path, "crashed") == ["test_two"]
        assert _results(tmp_path)["summary"]["crashed"] == 1


def test_a_resumed_run_reports_what_the_first_run_reported(tmp_path: Path) -> None:
    _write(tmp_path, "test_a.py", one=CRASH, two=CRASH, three="pass")
    _run(tmp_path, "mixed", max_crashes_per_file=2)
    before = _results(tmp_path)
    _run(tmp_path, "mixed", max_crashes_per_file=2, resume=True)
    after = _results(tmp_path)
    assert after["summary"] == before["summary"]
    assert after["units"][0]["tests"] == before["units"][0]["tests"]


#: Crashes the first time and hangs the second time, when the test runs alone.
_CRASH_THEN_HANG = f"RAN.read_text().split().count('two') > 1 and {_HANG}; {CRASH}"
#: Hangs in the process of the file and passes alone.
_HANG_ONCE = f"RAN.read_text().split().count('two') > 1 or {_HANG}"


def _entry(tmp_path: Path, test: str) -> dict[str, Any]:
    """The one entry that the report has for the test."""
    entries = [
        entry
        for unit in _results(tmp_path)["units"]
        for entry in unit.get("tests", [])
        if entry["nodeid"].endswith(f"::test_{test}")
    ]
    assert len(entries) == 1
    found: dict[str, Any] = entries[0]
    return found


@pytest.mark.parametrize("before", ["pass", _HANG], ids=["crash", "crash-after-a-timeout"])
def test_a_confirmation_that_hangs_does_not_hide_the_crash(tmp_path: Path, before: str) -> None:
    _write(tmp_path, "test_a.py", one=before, two=_CRASH_THEN_HANG, three="pass")
    _run(tmp_path, "mixed", timeout=5)
    entry = _entry(tmp_path, "two")
    assert entry["outcome"] == "crashed" and entry["evidence_type"] == "provider"
    assert entry["isolation_outcome"] == "timeout-in-isolation"
    assert "confirmation timed out" in entry["longrepr"]
    summary = _results(tmp_path)["summary"]
    hangs = 0 if before == "pass" else 1
    assert (summary["crashed"], summary["timeout"], summary["error"]) == (1, hangs, 0)
    assert _ran(tmp_path)[-1] == "three"


@pytest.mark.parametrize(
    ("body", "alone"), [(_HANG, None), (_HANG_ONCE, "passed-in-isolation")], ids=["hang", "once"]
)
def test_a_hang_after_a_crash_is_a_timeout_of_the_test_that_hung(
    tmp_path: Path, body: str, alone: str | None
) -> None:
    _write(tmp_path, "test_a.py", one=CRASH, two=body, three="pass")
    _run(tmp_path, "mixed", timeout=5)
    entry = _entry(tmp_path, "two")
    assert entry["outcome"] == "timeout" and entry["evidence_type"] == "provider"
    assert entry.get("isolation_outcome") == alone
    assert _named(tmp_path, "crashed") == ["test_one"]
    before = _results(tmp_path)["summary"]
    assert (before["crashed"], before["timeout"], before["error"]) == (1, 1, 0)
    _run(tmp_path, "mixed", timeout=5, resume=True)
    assert _results(tmp_path)["summary"] == before
    assert _entry(tmp_path, "two") == entry


def test_a_stopped_run_says_how_many_files_have_no_result(tmp_path: Path) -> None:
    for name, body in (("test_a.py", CRASH), ("test_b.py", "pass"), ("test_c.py", "pass")):
        _write(tmp_path, name, one=body, two="pass")
    output = _run(tmp_path, "file", stop_on_failure=True)
    lines = [line for line in output.splitlines() if line.startswith("INCOMPLETE")]
    assert lines == [
        "INCOMPLETE 2 test unit(s): no final result, the run stopped at a failure",
        "INCOMPLETE 1 test(s): no final result, test process ended early",
    ]
    assert _results(tmp_path)["unfinished_units"] == 3
