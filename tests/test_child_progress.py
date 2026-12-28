"""A test process that ends early leaves word of what it was doing."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import time
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import child_progress, file_runner
from pkcs11_check.core._crash_classify import _analyze_report_jsonl
from pkcs11_check.core._report_records import _LOGICAL_TEST_OUTCOMES
from pkcs11_check.core._unit_tests import culprit_entries
from pkcs11_check.core.file_runner import IsolatedReportConfig, run_isolated_pytest_units

# every test starts several processes
pytestmark = pytest.mark.timeout(300)

SOURCE = """
import os, pytest
from pathlib import Path
from pkcs11_check.core import loader

def die(code):
    os._exit(code) if code >= 0 else os.kill(os.getpid(), -code)

class Module:
    @staticmethod
    def from_lib(path, interface):
        die({code})

@pytest.fixture
def module(monkeypatch):
    monkeypatch.setattr(loader, "RawPKCS11", Module)
    loader.load_module(Path(__file__))

@pytest.fixture
def plugin():
    die({code})

"""


def _run(
    tmp_path: Path, code: int, body: str, granularity: Any = "mixed", options: tuple[str, ...] = ()
) -> dict[str, Any]:
    target = tmp_path / "test_a.py"
    target.write_text(SOURCE.replace("{code}", str(code)) + body, encoding="utf-8")
    results = tmp_path / "results.json"
    run_isolated_pytest_units(
        [str(target)],
        ["-p", "no:cacheprovider", *options],
        timeout=120,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", results, jsonl_path=tmp_path / "report.jsonl"),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO()),
        granularity=granularity,
    )
    payload: dict[str, Any] = json.loads(results.read_text(encoding="utf-8"))
    return payload


def _records(tmp_path: Path, kind: str) -> list[dict[str, Any]]:
    lines = (tmp_path / "report.jsonl").read_text(encoding="utf-8").splitlines()
    return [row for row in map(json.loads, lines) if row["$report_type"] == kind]


def _classified(tmp_path: Path) -> list[str]:
    return [
        entry["reason"]
        for row in _records(tmp_path, "TestReport")
        for name, value in row["user_properties"]
        if name == "pkcs11_classification"
        for entry in value
    ]


@pytest.mark.parametrize("code", [0, 1, 7])
def test_module_exit_in_the_first_setup_is_a_crash_of_that_test(tmp_path: Path, code: int) -> None:
    payload = _run(tmp_path, code, "def test_1(module): pass\ndef test_2(): pass\n", "file")
    assert _records(tmp_path, "HarnessError") == []
    (unit,) = payload["units"]
    said = unit["stderr"].partition("\n")[0]
    assert f"ended the test process with exit code {code} in " in said
    assert said.endswith("test_a.py::test_1.")
    summary = payload["summary"]
    assert (summary["crashed"], summary["failed"], summary["error"]) == (1, 0, 0)
    # The other test did not run; the one that ended the process is not among them.
    assert [name.rpartition("::")[2] for name in payload["unfinished_tests"]] == ["test_2"]


def test_exit_without_the_module_stays_a_harness_error(tmp_path: Path) -> None:
    payload = _run(tmp_path, 0, "def test_1(plugin): pass\n")
    assert _classified(tmp_path) == []
    assert len(_records(tmp_path, "HarnessError")) == 1
    assert (payload["summary"]["failed"], payload["summary"]["error"]) == (0, 1)


def test_module_exit_while_the_tests_are_collected_is_a_crash(tmp_path: Path) -> None:
    body = "loader.RawPKCS11 = Module\nloader.load_module(Path(__file__))\ndef test_1(): pass\n"
    summary = _run(tmp_path, 0, body, granularity="file")["summary"]
    assert (summary["crashed"], summary["failed"], summary["error"]) == (1, 0, 0)


def test_module_exit_in_a_later_test_counts_once(tmp_path: Path) -> None:
    payload = _run(tmp_path, 0, "def test_1(): pass\ndef test_2(): die(0)\n")
    assert (payload["summary"]["passed"], payload["summary"]["failed"]) == (1, 1)
    assert payload["summary"]["total"] == 2


PHASES = """
import atexit, os, pytest
from pathlib import Path
from pkcs11_check.core import child_progress

CODE = int(Path(__file__).stem[-1])

@pytest.fixture
def token():
    child_progress.note_module_load()
    if "{phase}" == "setup": os._exit(CODE)
    yield
    if "{phase}" == "teardown": os._exit(CODE)

def test_first(): pass
def test_second(token):
    if "{phase}" == "call": os._exit(CODE)
    if "{phase}" == "atexit": atexit.register(os._exit, CODE)
def test_third(): pass
"""

FINALIZE = """
import os, pytest
from pathlib import Path

@pytest.hookimpl(tryfirst=True)
def pytest_sessionfinish(session):
    from pkcs11_check.core import child_progress
    if "{phase}" == "finalize" and child_progress.module_was_loaded():
        os._exit(int(Path(session.items[0].path).stem[-1]))
"""

# As on Windows when the tests and the working folder are on two drives.
NO_FILE_IN_IDS = """
def pytest_itemcollected(item): item._nodeid = "::" + item.name
"""


def _run_phase(
    tmp_path: Path, phase: str, conftest: str = ""
) -> tuple[int, dict[int, dict[str, Any]]]:
    """Run a file for each of the exit codes 1 to 5; return the results by exit code.

    The code comes from the file name in the target of a unit, so each result is of its file.
    """
    conftest += FINALIZE.replace("{phase}", phase)
    (tmp_path / "conftest.py").write_text(conftest, encoding="utf-8")
    targets = [tmp_path / f"test_code{code}.py" for code in range(1, 6)]
    for target in targets:
        target.write_text(PHASES.replace("{phase}", phase), encoding="utf-8")
    results = tmp_path / "results.json"
    code = run_isolated_pytest_units(
        [str(target) for target in targets],
        ["-p", "no:cacheprovider"],
        timeout=120,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", results, jsonl_path=tmp_path / "report.jsonl"),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO()),
        granularity="mixed",
    )
    units = json.loads(results.read_text(encoding="utf-8"))["units"]
    return code, {int(Path(unit["target"]).stem[-1]): unit for unit in units}


@pytest.mark.parametrize("conftest", ["", NO_FILE_IN_IDS], ids=["", "no-file-in-ids"])
@pytest.mark.parametrize("phase", ["setup", "call", "teardown", "finalize"])
def test_every_exit_code_of_the_module_is_a_crash(
    tmp_path: Path, phase: str, conftest: str
) -> None:
    code, units = _run_phase(tmp_path, phase, conftest)
    assert code == 1
    assert _records(tmp_path, "HarnessError") == []
    for number, unit in units.items():
        (test,) = unit["tests"]
        file, _, running = test["nodeid"].partition("::")
        assert running == ("" if phase == "finalize" else "test_second")
        # The id is the one that pytest gives; without a file, the unit still names it.
        assert Path(file).name == f"test_code{number}.py" or (running and not file)
        assert test["outcome"] == unit["status"] == "crashed"
        assert f"exit code {number}" in test["longrepr"]


def test_another_exit_code_after_the_tests_is_never_a_good_result(tmp_path: Path) -> None:
    """pytest has ended normally here, so nothing shows whose exit handler it was."""
    code, units = _run_phase(tmp_path, "atexit")
    assert code != 0
    for unit in units.values():
        assert unit["incomplete"] is True
        assert (unit["counts"]["passed"], unit["counts"]["error"]) == (3, 1)


@pytest.mark.parametrize(
    ("raised", "code"),
    [("RuntimeError", 3), ("pytest.UsageError", 4), ("KeyboardInterrupt", 2)],
)
def test_an_exit_of_pytest_itself_is_no_crash_after_the_module_was_loaded(
    tmp_path: Path, raised: str, code: int
) -> None:
    """pytest removes the progress file on each way out of its own."""
    (tmp_path / "conftest.py").write_text(
        "import pytest\nfrom pkcs11_check.core import child_progress\n"
        "def pytest_runtest_protocol(item):\n"
        "    child_progress.note_module_load()\n"
        f"    if item.name == 'test_2': raise {raised}('broken')\n",
        encoding="utf-8",
    )
    payload = _run(tmp_path, 0, "def test_1(): pass\ndef test_2(): pass\n")
    assert _records(tmp_path, child_progress.CUT_OFF_TYPE) == []
    assert _classified(tmp_path) == []
    (error,) = _records(tmp_path, "HarnessError")
    assert error["returncode"] == code
    assert (payload["summary"]["failed"], payload["summary"]["error"]) == (0, 1)


def test_a_harness_error_names_the_test_that_was_running(tmp_path: Path) -> None:
    payload = _run(tmp_path, 3, "def test_1(plugin): pass\ndef test_2(): pass\n", "file")
    ((error,),) = [unit["tests"] for unit in payload["units"]]
    assert (error["outcome"], error["nodeid"].rpartition("::")[2]) == ("error", "test_1")
    assert [name.rpartition("::")[2] for name in payload["unfinished_tests"]] == ["test_2"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_crash_in_a_setup_counts_once(tmp_path: Path) -> None:
    body = "def test_1(): pass\ndef test_2(plugin): pass\ndef test_3(): pass\n"
    payload = _run(tmp_path, -11, body)
    summary = payload["summary"]
    assert (summary["passed"], summary["crashed"], summary["total"]) == (2, 1, 3)
    ((test,),) = [unit["tests"] for unit in payload["units"]]
    assert test["nodeid"].endswith("test_a.py::test_2")
    assert "crashed again when it ran alone" in test["longrepr"]
    assert "Original crash detail" in test["longrepr"]


@pytest.fixture
def limit_in_a_hang(monkeypatch: pytest.MonkeyPatch) -> None:
    """The limit of a process passes when a test hangs, however long the start took."""

    class _Child(subprocess.Popen[bytes]):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.progress = (kwargs.get("env") or {}).get(child_progress.PROGRESS_ENV)
            super().__init__(*args, **kwargs)

        def _hangs(self) -> bool:
            try:
                state = json.loads(Path(self.progress or "").read_bytes().split(b"\n", 1)[0])
            except (OSError, ValueError):  # not there yet, or being written
                return False
            return bool(state["nodeid"]) and not state["nodeid"].endswith("::test_first")

        def wait(self, timeout: float | None = None) -> int:
            if timeout is not None and self.progress:
                until = time.monotonic() + timeout
                while self.poll() is None and not self._hangs() and time.monotonic() < until:
                    time.sleep(0.02)
                timeout = 0.5
            return super().wait(timeout)

    monkeypatch.setattr(subprocess, "Popen", _Child)
    # Only a process that never gets to a test needs all of it.
    monkeypatch.setattr(file_runner, "_unit_timeout_seconds", lambda *_a, **_k: 40)


@pytest.mark.parametrize("first", ["pass", "die(-11)"])
def test_a_file_that_hangs_in_every_setup_is_split_into_its_tests(
    tmp_path: Path, limit_in_a_hang: None, first: str
) -> None:
    """The limit of a whole file is long, so it is not waited for again for each test."""
    if first != "pass" and sys.platform == "win32":
        pytest.skip("POSIX signals")
    hang = "@pytest.fixture\ndef hang():\n    import time; time.sleep(100)\n"
    tests = "".join(f"def test_{number}(hang): pass\n" for number in range(3))
    payload = _run(tmp_path, 0, f"def test_first(): {first}\n{hang}{tests}")
    timed_out = {
        test["nodeid"].rpartition("::")[2]
        for unit in payload["units"]
        for test in unit.get("tests", [])
        if test["outcome"] == "timeout"
    }
    assert {"test_0", "test_1", "test_2"} <= timed_out
    state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    hangs = [
        process["role"]
        for process in state["process_observations"]
        if process["termination"]["kind"] == "timeout" and "::" not in process["target"]
    ]
    assert len(hangs) <= 3, hangs


@pytest.mark.parametrize("first", ["", "def test_first(): die(-11)\n"])
def test_the_only_test_left_hangs_once(tmp_path: Path, limit_in_a_hang: None, first: str) -> None:
    if first and sys.platform == "win32":
        pytest.skip("POSIX signals")
    hang = "@pytest.fixture\ndef hang():\n    import time; time.sleep(100)\n"
    payload = _run(tmp_path, 0, f"{first}{hang}def test_hangs(hang): pass\n")
    timed_out = [
        test["nodeid"].rpartition("::")[2]
        for unit in payload["units"]
        for test in unit.get("tests", [])
        if test["outcome"] == "timeout"
    ]
    assert timed_out == ["test_hangs"]
    assert payload["summary"]["timeout"] == 1
    assert payload["summary"]["crashed"] == bool(first)


@pytest.fixture
def short_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every process gets 12 s, and a second more than the limit that a test sets itself."""
    monkeypatch.setattr(file_runner, "_unit_timeout_seconds", lambda *_a, **_k: 12)
    monkeypatch.setattr(file_runner, "_OWN_LIMIT_MARGIN_SECONDS", 1)


def _ends(payload: dict[str, Any]) -> dict[str, str]:
    return {
        test["nodeid"].rpartition("::")[2]: test["outcome"]
        for unit in payload["units"]
        for test in unit.get("tests", [])
    }


_LIMIT = ("--timeout", "90")
_SLOW = "import time\n@pytest.mark.timeout({limit})\ndef test_slow(): {body}\n"


@pytest.mark.parametrize("granularity", ["test", "file"])
def test_a_process_gets_the_time_that_its_test_asks_for(
    tmp_path: Path, short_limits: None, granularity: str
) -> None:
    body = "def test_first(): pass\n" + _SLOW.format(limit=60, body="time.sleep(13)")
    payload = _run(tmp_path, 0, body, granularity, _LIMIT)
    assert (payload["summary"]["passed"], payload["summary"]["timeout"]) == (2, 0)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_a_test_with_its_own_limit_is_not_cut_off_when_it_runs_alone(
    tmp_path: Path, short_limits: None
) -> None:
    """It dies in the process of its file, so it runs again in one of its own."""
    seen = tmp_path / "seen"
    slow = f"(Path({str(seen)!r}).exists() or (Path({str(seen)!r}).touch(), die(-11))"
    body = _SLOW.format(limit=60, body=f"{slow}) and time.sleep(13)")
    payload = _run(tmp_path, 0, body + "def test_last(): pass\n", options=_LIMIT)
    assert (payload["summary"]["crashed"], payload["summary"]["timeout"]) == (1, 0)
    (dead,) = [t for unit in payload["units"] for t in unit["tests"] if t["outcome"] == "crashed"]
    assert dead["isolation_outcome"] == "passed-in-isolation"


def test_a_hang_still_ends_after_the_limit_of_the_test(tmp_path: Path, short_limits: None) -> None:
    """The process cannot end itself: its own timers are away."""
    stops = "    __import__('threading').Timer.cancel(request.node._pkcs11_check_timeout_timer)\n"
    stops += "    __import__('faulthandler').cancel_dump_traceback_later(); time.sleep(100)\n"
    body = "import time\n@pytest.mark.timeout(14)\ndef test_hangs(request):\n" + stops
    start = time.monotonic()
    payload = _run(tmp_path, 0, body, "test", _LIMIT)
    assert payload["summary"]["timeout"] == 1
    assert 14 < time.monotonic() - start < 60


def test_the_limit_of_the_command_gives_a_process_no_more_time(
    tmp_path: Path, short_limits: None
) -> None:
    """Otherwise the limit of a file would grow with each of its tests."""
    body = "import time\ndef test_slow(): time.sleep(100)\n"
    payload = _run(tmp_path, 0, body, "file", _LIMIT)
    assert _ends(payload) == {"test_slow": "timeout"}


@pytest.mark.parametrize(("left", "wanted"), [(None, 100), (30, 30)])
def test_a_limit_of_a_test_does_not_exceed_the_budget_of_the_run(
    progress: Path, monkeypatch: pytest.MonkeyPatch, left: float | None, wanted: float
) -> None:
    now = [0.0]

    class Child:
        def wait(self, timeout: float) -> int:
            now[0] += timeout
            raise subprocess.TimeoutExpired("x", timeout)

    monkeypatch.setattr(file_runner.time, "monotonic", lambda: now[0])
    budget = lambda: None if left is None else left - now[0]  # noqa: E731
    monkeypatch.setattr(file_runner, "seconds_remaining", budget)
    child_progress.note_test("a.py::t")
    child_progress.note_own_limit(39)
    env = {child_progress.PROGRESS_ENV: str(child_progress.progress_file_for(progress))}
    with pytest.raises(subprocess.TimeoutExpired):
        file_runner._wait_for_child(Child(), 10.0, ["x", *_LIMIT], env)  # type: ignore[arg-type]
    assert now[0] == pytest.approx(wanted, abs=2)


@pytest.mark.parametrize(("left", "wanted"), [(None, 30), (25, 25)])
def test_the_time_of_a_test_with_its_own_limit_is_not_taken_from_the_others(
    progress: Path, monkeypatch: pytest.MonkeyPatch, left: float | None, wanted: float
) -> None:
    """A test uses 20 s of a file that has 10 s for all others: the file ends after 30 s."""
    now = [0.0]

    class Child:
        def wait(self, timeout: float) -> int:
            now[0] += timeout
            if now[0] >= 20 and child_progress.read_progress(path)["nodeid"] == "a.py::slow":
                child_progress.note_test(None)
                child_progress.note_test("a.py::next")
            raise subprocess.TimeoutExpired("x", timeout)

    monkeypatch.setattr(file_runner.time, "monotonic", lambda: now[0])
    budget = lambda: None if left is None else left - now[0]  # noqa: E731
    monkeypatch.setattr(file_runner, "seconds_remaining", budget)
    path = child_progress.progress_file_for(progress)
    child_progress.note_test("a.py::slow")
    child_progress.note_own_limit(39)
    env = {child_progress.PROGRESS_ENV: str(path)}
    with pytest.raises(subprocess.TimeoutExpired):
        file_runner._wait_for_child(Child(), 10.0, ["x", *_LIMIT], env)  # type: ignore[arg-type]
    assert now[0] == pytest.approx(wanted, abs=2)


def test_the_last_output_of_a_killed_process_is_read_after_a_longer_limit(
    tmp_path: Path, short_limits: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    graces: list[float] = []
    join = file_runner._join_readers_bounded

    def joins(threads: Any, *, grace: float) -> None:
        graces.append(grace)
        join(threads, grace=grace)

    monkeypatch.setattr(file_runner, "_join_readers_bounded", joins)
    monkeypatch.setattr(file_runner, "_wait_for_child", _never_ends)
    code = [sys.executable, "-c", "import time; print('last words', flush=True); time.sleep(60)"]
    returncode, out, *_ = file_runner._run_subprocess_tee(code, env=dict(os.environ), timeout=0)
    assert returncode != 0
    assert graces == [0.5] and "last words" in out


def _never_ends(proc: Any, *_args: Any) -> None:
    """The limit was extended: the process is stopped long after the first one."""
    time.sleep(1.5)
    raise subprocess.TimeoutExpired("x", 0)


@pytest.mark.parametrize("died", ["crashed", "timeout"])
def test_one_entry_has_the_output_of_both_runs(died: str) -> None:
    (entry,) = culprit_entries(
        "a.py::t",
        died,
        "in file",
        alone=died,
        verified=True,
        died_with=-11,
        returncode=-11,
        stdout="",
        stderr="B",
    )
    assert "B" in entry["longrepr"] and "in file" in entry["longrepr"]


@pytest.mark.parametrize("outcome", ["passed", "failed"])
@pytest.mark.parametrize(("died", "verb"), [("crashed", "crashed"), ("timeout", "timed out")])
def test_a_death_after_the_test_is_no_death_of_the_test(died: str, verb: str, outcome: str) -> None:
    """It ran alone and had its result, and then its process died, for example in C_Finalize."""
    codes = {"crashed": (-6, -11), "timeout": (124, 124)}[died]
    (entry,) = culprit_entries(
        "a.py::t",
        died,
        "in file",
        alone=died,
        closing="in C_Finalize",
        detail={"counts": {}, "tests": [], _LOGICAL_TEST_OUTCOMES: {"a.py::t": outcome}},
        verified=died == "crashed",
        died_with=codes[0],
        returncode=codes[1],
        stdout="",
        stderr="B",
    )
    assert (entry["outcome"], entry["returncode"]) == (died, codes[0])
    assert entry["isolation_outcome"] == f"{outcome}-in-isolation"
    text = entry["longrepr"]
    assert f"the test {outcome} in isolation, and then its process {verb} in C_Finalize." in text
    assert "again" not in text and "in file" in text and entry["stderr"] == "B"


def test_a_test_that_passed_alone_before_its_process_failed_has_passed() -> None:
    """The process can fail after the test, for example in the last C_Finalize."""

    def told(outcome: str) -> str:
        entries = culprit_entries(
            "a.py::t",
            "crashed",
            "in file",
            alone="failed",
            detail={"counts": {}, "tests": [], _LOGICAL_TEST_OUTCOMES: {"a.py::t": outcome}},
            verified=True,
            died_with=-11,
            returncode=1,
            stdout="",
            stderr="",
        )
        assert entries[0]["outcome"] == "crashed"
        return str(entries[0]["isolation_outcome"])

    assert told("passed") == "passed-in-isolation"
    assert told("failed") == "failed-in-isolation"


@pytest.fixture
def progress(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    log = tmp_path / "log.jsonl"
    monkeypatch.setattr(child_progress, "_progress", child_progress._Progress())
    monkeypatch.setenv(child_progress.PROGRESS_ENV, str(child_progress.progress_file_for(log)))
    child_progress.begin()
    return log


def test_a_process_that_ends_normally_leaves_nothing(progress: Path) -> None:
    assert child_progress.PROGRESS_ENV not in os.environ
    child_progress.note_test("a.py::t")
    child_progress.end()
    child_progress.settle(progress)
    assert list(progress.parent.iterdir()) == []


def _process_ends() -> None:
    """Close the file as the system does then: Windows does not delete an open one."""
    assert child_progress._progress.fd is not None
    os.close(child_progress._progress.fd)
    child_progress._progress.fd = None


def test_a_file_that_cannot_be_deleted_is_not_read_again(
    progress: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def in_use(*_args: Any, **_kwargs: Any) -> None:
        raise PermissionError(13, "in use")

    child_progress.note_test("a.py::one")
    _process_ends()
    with monkeypatch.context() as patch:
        patch.setattr(child_progress, "_WINDOWS", True)
        patch.setattr(Path, "unlink", in_use)
        child_progress.settle(progress)
        assert child_progress.running_test(_read(progress)) == "a.py::one"
    progress.write_text("", encoding="utf-8")
    child_progress.settle(progress)
    assert _read(progress) == []


def _read(log: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def test_the_running_test_is_the_culprit_after_a_cut_line(progress: Path) -> None:
    finished = {"$report_type": "TestReport", "nodeid": "a.py::one", "when": "teardown"}
    progress.write_text(json.dumps(finished) + '\n{"$report_ty', encoding="utf-8")
    child_progress.note_test("a.py::a_long_name")
    child_progress.note_test("a.py::two")
    _process_ends()
    child_progress.settle(progress)
    assert _analyze_report_jsonl(progress)[1:3] == ("a.py::two", ["a.py::one"])
    assert not child_progress.progress_file_for(progress).exists()


def test_no_test_is_blamed_between_tests(progress: Path) -> None:
    child_progress.note_test("a.py::one")
    child_progress.note_test(None)
    child_progress.note_module_load()
    _process_ends()
    child_progress.settle(progress)
    assert json.loads(progress.read_text(encoding="utf-8")) == {
        "$report_type": child_progress.CUT_OFF_TYPE,
        "module_loaded": True,
    }


def test_a_due_timeout_belongs_to_the_running_test_only(progress: Path) -> None:
    child_progress.note_timeout_exit(0)
    child_progress.note_test("a.py::one")
    assert child_progress.timeout_exit_was_due(progress)
    child_progress.note_test(None)
    child_progress.note_test("a.py::two")
    assert not child_progress.timeout_exit_was_due(progress)
    child_progress.note_timeout_exit(100)
    assert not child_progress.timeout_exit_was_due(progress)


def test_a_file_that_cannot_be_deleted_does_not_say_cut_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows refuses to delete the file while the parent looks into it."""
    report = tmp_path / "report.jsonl"
    report.write_text("{}\n", encoding="utf-8")
    progress = child_progress.progress_file_for(report)
    monkeypatch.setenv(child_progress.PROGRESS_ENV, str(progress))
    child_progress.begin()

    def refuse(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError(13, "used by another process")

    with monkeypatch.context() as patched:
        patched.setattr(Path, "unlink", refuse)
        child_progress.end()
    child_progress.settle(report)

    assert report.read_text(encoding="utf-8") == "{}\n"
    assert not progress.exists()


@pytest.mark.parametrize("end", ["pass", "os._exit(3)"])
def test_the_logs_of_the_processes_are_in_a_private_folder_that_goes_away(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    """Some files have a name that derives from the one of a log, so nobody may be there."""
    common, seen = tmp_path / "common", tmp_path / "seen"
    common.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(common))
    target = tmp_path / "test_a.py"
    target.write_text(
        "import os, time\n"
        "from pathlib import Path\n"
        "def test_one(request):\n"
        "    folder = Path(request.config.option.report_log).parent\n"
        f"    with open({str(seen)!r}, 'a', encoding='utf-8') as file:\n"
        "        file.write(f'{oct(folder.stat().st_mode & 0o777)} {folder}\\n')\n"
        f"    {end}\n"
        "def test_two(): pass\n",
        encoding="utf-8",
    )
    run_isolated_pytest_units(
        [str(target)],
        ["-p", "no:cacheprovider"],
        timeout=100,
        state_file=tmp_path / "state.json",
        policy_file=None,
        stop_on_failure=False,
        resume=False,
        granularity="mixed",
        console=Console(file=StringIO()),
        report_config=None,
    )
    logs = {line.partition(" ")[::2] for line in seen.read_text(encoding="utf-8").splitlines()}
    assert logs and all(Path(folder).parent == common for _, folder in logs)
    assert os.name == "nt" or {mode for mode, _ in logs} == {"0o700"}
    assert not [path.name for path in common.iterdir() if "log" in path.name or "json" in path.name]


@pytest.mark.parametrize("linked", [False, True])
def test_a_file_that_somebody_prepared_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, linked: bool
) -> None:
    if linked and os.name == "nt":
        pytest.skip("making a link needs a special right")
    other, name = tmp_path / "other", tmp_path / "report.jsonl.progress"
    other.write_text("not ours", encoding="utf-8")
    if linked:
        name.symlink_to(other)
    else:
        os.link(other, name)
    monkeypatch.setattr(child_progress, "_progress", child_progress._Progress())
    monkeypatch.setenv(child_progress.PROGRESS_ENV, str(name))
    child_progress.begin()
    child_progress.note_test("test_a.py::test_one")
    assert json.loads(name.read_text(encoding="utf-8"))["nodeid"] == "test_a.py::test_one"
    child_progress.end()
    assert other.read_text(encoding="utf-8") == "not ours" and not name.exists()


@pytest.mark.skipif(os.name == "nt", reason="Windows does not say who the owner is")
def test_the_file_of_another_user_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = tmp_path / "report.jsonl"
    report.write_text("{}\n", encoding="utf-8")
    words = report.with_name("report.jsonl.stderr")
    words.write_text("double free", encoding="utf-8")
    said = {"nodeid": "t", "module_loaded": True, "exit_at": 0, "after_tests": True}
    progress = child_progress.progress_file_for(report)
    progress.write_text(json.dumps(said) + "\n", encoding="utf-8")
    assert child_progress.after_tests(progress) and child_progress.timeout_exit_was_due(report)
    real = os.fstat

    def of_another(fd: int) -> os.stat_result:
        seen = list(real(fd))
        seen[stat.ST_UID] += 1
        return os.stat_result(seen)

    monkeypatch.setattr(os, "fstat", of_another)
    assert not child_progress.take_stderr(progress)
    assert not child_progress.after_tests(progress)
    assert not child_progress.timeout_exit_was_due(report)
    child_progress.settle(report)
    assert report.read_text(encoding="utf-8") == "{}\n"


@pytest.mark.skipif(os.name == "nt", reason="there is no such file")
@pytest.mark.parametrize("kind", ["link", "pipe"])
def test_the_last_words_come_from_an_ordinary_file_only(tmp_path: Path, kind: str) -> None:
    report, other = tmp_path / "report.jsonl", tmp_path / "other"
    other.write_text("not ours", encoding="utf-8")
    words = report.with_name("report.jsonl.stderr")
    if kind == "link":
        words.symlink_to(other)
    else:
        os.mkfifo(words)
    assert child_progress.take_stderr(child_progress.progress_file_for(report)) == ""
    assert not os.path.lexists(words) and other.read_text(encoding="utf-8") == "not ours"


@pytest.mark.skipif(os.name == "nt", reason="making a link needs a special right")
def test_a_link_that_cannot_be_removed_is_not_emptied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report, other = tmp_path / "report.jsonl", tmp_path / "other"
    other.write_text("not ours", encoding="utf-8")
    child_progress.progress_file_for(report).symlink_to(other)

    def refuse(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError(13, "the folder has the sticky bit")

    monkeypatch.setattr(Path, "unlink", refuse)
    child_progress.settle(report)
    assert other.read_text(encoding="utf-8") == "not ours"
