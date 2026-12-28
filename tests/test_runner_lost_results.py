"""The runner neither loses nor doubles a result when test processes crash or hang.

Real child processes run small test files; ``ran.txt`` has a line for every started test.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import file_runner
from pkcs11_check.core._report_records import _report_record_cache_path
from pkcs11_check.core._run_state import load_run_state, save_run_state
from pkcs11_check.core._run_units import FileRunState, IsolatedReportConfig
from pkcs11_check.core._unit_details import _resume_exit_code
from pkcs11_check.core._unit_discovery import discover_pytest_units
from pkcs11_check.core._unit_tests import culprit_entries, remember_dead_tests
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
    first, second = (
        [
            {key: entry.get(key) for key in ("nodeid", "outcome", "isolation_outcome")}
            for entry in results["units"][0]["tests"]
        ]
        for results in (before, after)
    )
    assert first == second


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
    assert "in test_two" in entry["longrepr"]  # the stack says where it hung
    _run(tmp_path, "mixed", timeout=5, resume=True)
    assert _results(tmp_path)["summary"] == before
    again = _entry(tmp_path, "two")
    assert (again["outcome"], again.get("isolation_outcome")) == ("timeout", alone)
    assert "in test_two" in again["longrepr"]


def test_a_stopped_run_says_how_many_files_have_no_result(tmp_path: Path) -> None:
    for name, body in (("test_a.py", CRASH), ("test_b.py", "pass"), ("test_c.py", "pass")):
        _write(tmp_path, name, one=body, two="pass")
    output = _run(tmp_path, "file", stop_on_failure=True)
    lines = [line for line in output.splitlines() if line.startswith("INCOMPLETE")]
    assert lines == [
        "INCOMPLETE 2 test unit(s): no final result, the run stopped at a failure",
        "INCOMPLETE 1 test(s): no final result, test process ended early; "
        "--resume does not run them, a new run does",
    ]
    assert _results(tmp_path)["unfinished_units"] == 3


_KILL_RUNNER = "__import__('os').kill(int(__import__('os').environ['RUNNER_PID']), 15)"
_RUNNER = """
import os, sys
from pathlib import Path
from tests.test_runner_lost_results import _run
os.environ["RUNNER_PID"] = str(os.getpid())
_run(Path(sys.argv[1]), "mixed", timeout=5)
"""


def _again(test: str) -> str:
    return f"RAN.read_text().split().count('{test}') > 1"


def _run_until_killed(tmp_path: Path) -> None:
    """Run the suite in a runner of its own that one of the tests kills."""
    child = subprocess.run(
        [sys.executable, "-c", _RUNNER, str(tmp_path)],
        cwd=Path(__file__).parent.parent,
        env={**os.environ, "PYTEST_ADDOPTS": ""},
        capture_output=True,
        timeout=200,
        check=False,
    )
    assert child.returncode not in {0, 1}, child.stderr
    assert not (tmp_path / "results.json").exists()


@pytest.mark.parametrize(("died", "outcome"), [(CRASH, "crashed"), (_HANG, "timeout")])
@pytest.mark.parametrize("cut", ["confirmation", "retry"])
def test_a_killed_runner_keeps_the_name_of_the_test(
    tmp_path: Path, cut: str, died: str, outcome: str
) -> None:
    if cut == "confirmation":
        bodies = {"two": f"({_KILL_RUNNER}) if {_again('two')} else {died}", "three": "pass"}
    else:
        bodies = {"two": died, "three": _KILL_RUNNER}
    _write(tmp_path, "test_a.py", one="pass", **bodies)
    _run_until_killed(tmp_path)
    for _ in range(2):
        _run(tmp_path, "mixed", timeout=5, resume=True)
        entry = _entry(tmp_path, "two")
        assert entry["outcome"] == outcome
        if died == _HANG or os.name != "nt":  # TerminateProcess leaves no stack
            assert "in test_two" in entry["longrepr"]
        cut_off = "cut off before the test had run alone" in entry["longrepr"]
        assert cut_off is (cut == "confirmation")
        assert _results(tmp_path)["summary"][outcome] == 1


@pytest.mark.parametrize("granularity", ["test", "mixed"])
def test_a_crash_that_does_not_come_back_after_a_kill_stays_a_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, granularity: str
) -> None:
    _write(tmp_path, "test_a.py", one=f"{_again('one')} or {CRASH}")
    real = file_runner._run_outer_tee

    def killed_after_the_first_child(*args: Any, **kwargs: Any) -> Any:
        real(*args, **kwargs)
        raise KeyboardInterrupt

    monkeypatch.setattr(file_runner, "_run_outer_tee", killed_after_the_first_child)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, granularity)
    monkeypatch.setattr(file_runner, "_run_outer_tee", real)
    for _ in range(2):
        _run(tmp_path, granularity, resume=True)  # ends with exit code 1
        assert _ran(tmp_path) == ["one", "one"]
        summary = _results(tmp_path)["summary"]
        # In a file nothing says which test the lost process had; alone it was this one.
        assert (summary["passed"], summary["crashed"]) == (int(granularity == "mixed"), 1)
        assert _results(tmp_path)["units"][0]["status"] == "crashed"


def test_a_hang_in_the_file_stays_a_finding_of_every_test(tmp_path: Path) -> None:
    _write(tmp_path, "test_a.py", one=_HANG, two=_HANG_ONCE, three="pass")
    _run(tmp_path, "mixed", timeout=5)
    for _ in range(2):
        assert _named(tmp_path, "timeout") == ["test_one", "test_two"]
        assert _entry(tmp_path, "two")["isolation_outcome"] == "passed-in-isolation"
        assert _results(tmp_path)["summary"]["timeout"] == 2
        _run(tmp_path, "mixed", timeout=5, resume=True)


@pytest.mark.parametrize("outcome", ["passed", "failed"])
def test_a_failure_after_the_test_is_not_one_of_the_test(outcome: str) -> None:
    """The process can fail in C_Finalize, which is reported for itself."""
    (entry,) = culprit_entries(
        "test_a.py::test_x",
        "crashed",
        "",
        alone="failed",
        detail={"_logical_test_outcomes": {"test_a.py::test_x": outcome}},
        verified=True,
        died_with=-11,
        returncode=1,
        stdout="",
        stderr="",
    )
    assert entry["isolation_outcome"] == f"{outcome}-in-isolation"


@pytest.mark.parametrize("died", ["crashed", "timeout"])
@pytest.mark.parametrize(
    ("alone", "verified"),
    [("passed", True), ("failed", True), ("crashed", True), ("timeout", True), ("failed", False)],
)
def test_what_the_file_did_is_a_finding_whatever_the_test_does_alone(
    died: str, alone: str, verified: bool
) -> None:
    entries = culprit_entries(
        "test_a.py::test_x",
        died,
        "stack of the file",
        alone=alone,
        verified=verified,
        died_with=-11,
        returncode=1,
        stdout="",
        stderr="stack of the test",
    )
    outcomes = [entry["outcome"] for entry in entries]
    assert outcomes == (["crashed", died] if (died, alone) == ("timeout", "crashed") else [died])
    how = alone if verified else "incomplete"
    assert entries[-1].get("isolation_outcome") == (
        None if alone == died else f"{how}-in-isolation"
    )
    expected = "stack of the test" if alone == died else "stack of the file"
    assert expected in entries[-1]["longrepr"]
    assert all(entry["evidence_type"] == "provider" for entry in entries)


def test_the_state_keeps_a_limited_text_for_each_test(tmp_path: Path) -> None:
    text = "start" + "x" * 1_000_000 + "end"
    entry = {
        "nodeid": "test_a.py::test_x",
        "outcome": "crashed",
        "longrepr": text,
        "stderr": text,
    }
    state = FileRunState(["test_a.py"], "", [])
    remember_dead_tests(state, "test_a.py", {"tests": [entry], "counts": {"crashed": 1}})
    save_run_state(tmp_path / "state.json", state)
    assert (tmp_path / "state.json").stat().st_size < 10_000
    loaded = load_run_state(tmp_path / "state.json")
    assert loaded is not None and loaded.dead_tests["test_a.py"]["counts"] == {"crashed": 1}
    kept = loaded.dead_tests["test_a.py"]["tests"][0]["longrepr"]
    assert kept.startswith("start") and kept.endswith("end") and "characters left out" in kept


@pytest.mark.parametrize(
    "damaged",
    [
        [],
        {"a": 1},
        {"a": {"tests": 1, "counts": {}}},
        {"a": {"tests": [1, {}], "counts": {"x": ""}}},
    ],
)
def test_damaged_remembered_tests_are_left_out(tmp_path: Path, damaged: Any) -> None:
    path = tmp_path / "state.json"
    save_run_state(path, FileRunState(["a"], "", []))
    path.write_text(
        json.dumps({**json.loads(path.read_text(encoding="utf-8")), "dead_tests": damaged}),
        encoding="utf-8",
    )
    state = load_run_state(path)
    assert state is not None
    assert all(saved == {"tests": [], "counts": {}} for saved in state.dead_tests.values())


def test_the_test_that_an_interrupt_cut_off_is_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ctrl+C while the rest of a crashed file runs: each test has a result or is in the list."""
    third = f"{_again('three')} or __import__('os')._exit(9)"
    _write(tmp_path, "test_a.py", one="pass", two=CRASH, three=third, four="pass")
    real, processes = file_runner._run_outer_tee, []

    def interrupted_in_the_third_process(*args: Any, **kwargs: Any) -> Any:
        processes.append(1)
        result = real(*args, **kwargs)  # the file, test_two alone, the rest of the file
        if len(processes) == 3:
            raise KeyboardInterrupt
        return result

    monkeypatch.setattr(file_runner, "_run_outer_tee", interrupted_in_the_third_process)
    items: list[Any] = []
    file_runner.discover_auto_isolation_units(
        [str(tmp_path / "suite")], tmp_path, pytest_args=_ARGS, collected_out=items
    )
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, "mixed", collected_items=items)
    monkeypatch.setattr(file_runner, "_run_outer_tee", real)
    for resumed in (False, True):
        if resumed:
            _run(tmp_path, "mixed", resume=True, collected_items=items)
        results = _results(tmp_path)
        assert _ran(tmp_path) == ["one", "two", "two", "three"]
        assert (results["summary"]["passed"], results["summary"]["crashed"]) == (1, 1)
        left = [name.partition("::")[2] for name in results["unfinished_tests"]]
        assert sorted(left) == ["test_four", "test_three"]


@pytest.mark.parametrize("granularity", ["file", "mixed"])
def test_a_failure_that_was_seen_before_an_interrupt_stays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, granularity: str
) -> None:
    """After --resume the whole file runs again, and its first test passes then."""
    first_time = "RAN.read_text().split().count('{}') == 1"
    _write(
        tmp_path,
        "test_a.py",
        one=f"assert not {first_time.format('one')}, 'seen before the interrupt'",
        two=f"{first_time.format('two')} and __import__('os')._exit(9)",
        three="pass",
    )
    real = file_runner._run_outer_tee

    def interrupted(*args: Any, **kwargs: Any) -> Any:
        real(*args, **kwargs)  # the file ends in its second test, as if it was killed there
        raise KeyboardInterrupt

    monkeypatch.setattr(file_runner, "_run_outer_tee", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, granularity)
    (unit,) = _results(tmp_path)["units"]
    before = _results(tmp_path)["summary"]
    assert unit["status"] == "failed" and unit["incomplete"] is True
    assert (before["failed"], before["passed"], before["total"]) == (1, 0, 1), before
    assert before["incomplete"] is True and _named(tmp_path, "failed") == ["test_one"]
    assert _resume_exit_code(tmp_path / "state.json", 2) == 1
    monkeypatch.setattr(file_runner, "_run_outer_tee", real)
    _run(tmp_path, granularity, resume=True)
    assert _ran(tmp_path) == ["one", "two", "one", "two", "three"]
    after = _results(tmp_path)["summary"]
    assert (after["failed"], after["passed"], after["total"]) == (1, 2, 3), after
    assert after["incomplete"] is False and _named(tmp_path, "failed") == ["test_one"]


@pytest.mark.parametrize("damage", ["cut", "gone", "none"])
@pytest.mark.parametrize("granularity", ["file", "mixed"])
def test_lost_records_of_a_file_that_an_interrupt_cut_off_are_noticed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, granularity: str, damage: str
) -> None:
    """The file runs again and passes, so nothing else would tell that a failure is missing."""
    first_time = "RAN.read_text().split().count('{}') == 1"
    _write(
        tmp_path,
        "test_a.py",
        one=f"assert not {first_time.format('one')}, 'seen before the interrupt'",
        two=f"{first_time.format('two')} and __import__('os')._exit(9)",
    )
    real = file_runner._run_outer_tee

    def interrupted(*args: Any, **kwargs: Any) -> Any:
        real(*args, **kwargs)
        raise KeyboardInterrupt

    monkeypatch.setattr(file_runner, "_run_outer_tee", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, granularity)
    monkeypatch.setattr(file_runner, "_run_outer_tee", real)
    cache = _report_record_cache_path(tmp_path / "state.json", str(tmp_path / "suite/test_a.py"))
    assert cache.exists()
    if damage == "cut":
        cache.write_bytes(cache.read_bytes()[: cache.stat().st_size // 4])
    elif damage == "gone":
        cache.unlink()

    for _again_and_again in range(2):  # it stays known
        output = _run(tmp_path, granularity, resume=True)
        summary = _results(tmp_path)["summary"]
        assert summary["incomplete"] is (damage != "none"), output
        assert ("saved test records of test_a.py" in output) is (damage != "none"), output
        assert summary["failed"] == (damage == "none")


def test_an_interrupted_run_does_not_show_results_of_the_run_before_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "test_a.py", one="pass")
    _write(tmp_path, "test_b.py", two="assert False")
    _run(tmp_path, "file")
    assert _named(tmp_path, "failed") == ["test_two"]

    def interrupted(*_args: Any, **_kwargs: Any) -> Any:
        raise KeyboardInterrupt

    monkeypatch.setattr(file_runner, "_run_outer_tee", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, "file")
    assert _results(tmp_path)["summary"]["total"] == 0
    assert _named(tmp_path, "failed") == []
    assert _resume_exit_code(tmp_path / "state.json", 2) == 2


@pytest.mark.parametrize(
    ("damage", "passed", "incomplete"),
    [("cut", 0, True), ("no records", 0, True), ("only the cache", 1, False), ("none", 1, False)],
)
@pytest.mark.parametrize("rest", [False, True], ids=["nothing-left", "a-file-left"])
def test_a_resumed_run_with_cut_records_is_incomplete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    damage: str,
    passed: int,
    incomplete: bool,
    rest: bool,
) -> None:
    _write(tmp_path, "test_a.py", one="assert False", two="pass")
    if rest:
        _write(tmp_path, "test_b.py", three="pass")
        real, calls = file_runner._run_outer_tee, []

        def interrupted_in_the_second_file(*args: Any, **kwargs: Any) -> Any:
            if calls:
                raise KeyboardInterrupt
            calls.append(1)
            return real(*args, **kwargs)

        monkeypatch.setattr(file_runner, "_run_outer_tee", interrupted_in_the_second_file)
        with pytest.raises(KeyboardInterrupt):
            _run(tmp_path, "file")
        monkeypatch.setattr(file_runner, "_run_outer_tee", real)
    else:
        _run(tmp_path, "file")
    state = load_run_state(tmp_path / "state.json")
    assert state is not None
    cache = _report_record_cache_path(tmp_path / "state.json", state.units[0])
    text = cache.read_text(encoding="utf-8")
    if damage == "cut":
        cache.write_text(text[: text.index('test_two"') + 30], encoding="utf-8")
    elif damage != "none":
        cache.unlink()
    if damage == "no records":
        (tmp_path / "report.jsonl").unlink()

    output = _run(tmp_path, "file", resume=True)

    summary = _results(tmp_path)["summary"]
    assert (summary["passed"], summary["incomplete"]) == (passed + rest, incomplete), output
    assert ("saved test records" in output and "test_a.py" in output) is incomplete, output
