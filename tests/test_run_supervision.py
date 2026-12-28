"""A module cannot decide the result of a run without isolation by ending its process."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import _supervise
from pkcs11_check.raw import forbidden_pages, red_zones
from pkcs11_check.report.__main__ import _unit_deaths

# Both processes of the command get the answer of a working module from the capability check.
SITE = """
from pkcs11_check.core import preflight
def ready(*args, **kwargs):
    return preflight.CapabilityManifest(
        status="ok", module_path="dummy.so", requested_interface="auto",
        interface_version="3.2", slot_index=0, slot_count=1, mechanisms=[],
    )
preflight.run_preflight_subprocess = ready
"""

HEAD = """
import os, signal, time
from pathlib import Path
from pkcs11_check.core import child_progress

def test_first():
    child_progress.note_module_load()

"""
CLEAN = "def test_second(): pass\n"
EXIT_0 = "def test_second(): os._exit(0)\ndef test_third(): pass\n"
CRASH = "def test_second(): os.kill(os.getpid(), signal.SIGSEGV)\ndef test_third(): pass\n"
posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")


def _command(folder: Path, body: str, *args: str) -> tuple[list[str], dict[str, str]]:
    (folder / "site").mkdir(exist_ok=True)
    (folder / "site" / "sitecustomize.py").write_text(SITE, encoding="utf-8")
    (folder / "dummy.so").write_text("", encoding="utf-8")
    (folder / "test_a.py").write_text(HEAD + body, encoding="utf-8")
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join([str(folder / "site"), os.environ.get("PYTHONPATH", "")]),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    command = [sys.executable, "-m", "pkcs11_check", "test", "--module", "dummy.so"]
    return [*command, "--isolation", "none", *args, "test_a.py"], env


def _run(folder: Path, body: str, *args: str) -> subprocess.CompletedProcess[str]:
    command, env = _command(folder, body, *args)
    return subprocess.run(
        command,
        cwd=folder,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=240,
        check=False,
    )


def _json(folder: Path, body: str, *args: str) -> tuple[int, dict[str, Any]]:
    done = _run(folder, body, "-o", "json", "--output-file", "out/results.json", *args)
    assert "pkcs11-check feedback" not in done.stderr
    path = folder / "out" / "results.json"
    assert path.exists(), done.stderr
    return done.returncode, json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("output", ["rich", "junit", "json"])
def test_the_notice_of_a_missing_function_is_in_every_output(tmp_path: Path, output: str) -> None:
    reason = "no data objects [C_CreateObject for CKO_DATA: CKR_FUNCTION_NOT_SUPPORTED]"
    body = f"def test_no():\n    import pytest\n    pytest.skip({reason!r})\n"
    file = tmp_path / f"out.{output}"
    more = [] if output == "rich" else ["--output-file", str(file)]
    if output == "json":
        more += ["--junit-file", str(tmp_path / "out.junit")]
    done = _run(tmp_path, body, "-o", output, *more)
    said = "C_CreateObject"
    assert done.returncode == 0, done.stderr
    told = [line for line in done.stderr.splitlines() if line.startswith("Note:")]
    if forbidden_pages.why_not():
        assert red_zones.NOT_WATCHED in told.pop()
    assert len(told) == 1 and said in told[0]
    if output != "rich":
        suites = ET.parse(tmp_path / "out.junit").getroot().iter("testsuite")
        texts = [each.text or "" for suite in suites for each in suite.findall("system-out")]
        assert len(texts) == 1 and said in texts[0]


# The module of a run whose tests are over refuses the last C_Finalize.
LAST_FINALIZE = """
from collections import Counter
from pkcs11_check import plugin

class Raw:
    call_log, used_mechanisms = {}, set()
    mechanism_counts, mechanism_rv_counts = Counter(), {}
    def available_function_names(self): return set()
    def C_Finalize(self, reserved): return 5

def pytest_collection_finish(session): session.config.stash[plugin._RAW_INSTANCE] = Raw()
"""


@pytest.mark.parametrize("output", ["rich", "junit", "json"])
def test_a_refused_last_c_finalize_is_said_in_every_output(tmp_path: Path, output: str) -> None:
    (tmp_path / "conftest.py").write_text(LAST_FINALIZE, encoding="utf-8")
    file = tmp_path / f"out.{output}"
    more = [] if output == "rich" else ["--output-file", str(file)]
    done = _run(tmp_path, CLEAN, "-o", output, *more)
    assert done.returncode == 1
    lines = done.stderr.splitlines()
    first = lines.index("Failed and crashed tests (1):")
    said = "C_Finalize returned CKR_GENERAL_ERROR (0x00000005)"
    assert lines[first + 1] == f"  ERROR C_Finalize::teardown: {said}"
    if output == "junit":
        suite = next(ET.parse(file).getroot().iter("testsuite"))
        assert (suite.get("tests"), suite.get("errors")) == ("3", "1")
        ((case, error),) = [(c, e) for c in suite.iter("testcase") for e in c.findall("error")]
        assert (case.get("name"), error.get("message")) == ("C_Finalize::teardown", said)


def test_the_lines_of_the_command_come_after_those_of_pytest_in_a_file(tmp_path: Path) -> None:
    command, env = _command(tmp_path, CLEAN, "-o", "json", "--output-file", "results.json")
    with (tmp_path / "said.txt").open("wb") as said:
        subprocess.run(command, cwd=tmp_path, env=env, stdout=said, stderr=said, timeout=240)
    lines = (tmp_path / "said.txt").read_text(encoding="utf-8").splitlines()
    (summary,) = [index for index, line in enumerate(lines) if "2 passed" in line]
    (reports,) = [index for index, line in enumerate(lines) if line.startswith("Reports: ")]
    assert summary < reports


def _leftovers(folder: Path) -> list[str]:
    names = [path.name for path in (folder / "out").iterdir()]
    return [name for name in names if name.startswith(("pkcs11-check-jsonl", "pkcs11-check-prev"))]


def test_module_exit_0_replaces_an_earlier_good_result(tmp_path: Path) -> None:
    code, payload = _json(tmp_path, CLEAN)
    assert (code, payload["summary"]["passed"]) == (0, 2)
    assert payload["summary"].get("incomplete", False) is False

    code, payload = _json(tmp_path, EXIT_0)
    summary = payload["summary"]
    assert code == 1
    assert (summary["passed"], summary["crashed"], summary["incomplete"]) == (1, 1, True)
    ((test,),) = [unit["tests"] for unit in payload["units"]]
    assert test["nodeid"].endswith("test_a.py::test_second")
    assert "ended itself with exit code 0" in test["longrepr"]
    assert _leftovers(tmp_path) == []


@posix
@pytest.mark.parametrize("number", [9, 15])
def test_a_kill_from_outside_is_no_crash_of_the_module(tmp_path: Path, number: int) -> None:
    body = CRASH.replace("signal.SIGSEGV", str(number))
    code, payload = _json(tmp_path, body, "--junit-file", "out/results.xml")
    summary = payload["summary"]
    assert code == 1
    assert (summary["passed"], summary["crashed"], summary["incomplete"]) == (1, 1, True)
    (unit,) = payload["units"]
    (dead,) = [test for test in unit["tests"] if test["outcome"] == "crashed"]
    assert (unit["returncode"], dead["returncode"]) == (number, -number)
    assert f"was killed from outside with signal {number}" in dead["longrepr"]
    assert [record["reason"] for record in _unit_deaths(unit, "crashed")] == ["probe_incomplete"]
    junit = (tmp_path / "out" / "results.xml").read_text(encoding="utf-8")
    assert f"was killed from outside with signal {number}" in junit


@posix
def test_crash_replaces_an_earlier_good_result(tmp_path: Path) -> None:
    assert _json(tmp_path, CLEAN)[0] == 0
    code, payload = _json(tmp_path, CRASH)
    summary = payload["summary"]
    assert code == 1
    assert (summary["passed"], summary["crashed"], summary["incomplete"]) == (1, 1, True)
    (unit,) = payload["units"]
    assert (unit["status"], unit["returncode"]) == ("crashed", 11)
    assert _leftovers(tmp_path) == []


def test_exit_before_the_module_was_loaded_is_a_harness_error(tmp_path: Path) -> None:
    (tmp_path / "conftest.py").write_text(
        "import os\ndef pytest_collection_finish(): os._exit(0)\n", encoding="utf-8"
    )
    code, payload = _json(tmp_path, CLEAN)
    assert code == 1
    assert (payload["summary"]["error"], payload["summary"]["failed"]) == (1, 0)
    assert payload["summary"]["incomplete"] is True


def test_junit_and_terminal_output_do_not_look_good_either(tmp_path: Path) -> None:
    done = _run(tmp_path, EXIT_0, "-o", "junit", "--output-file", "out.xml")
    assert done.returncode == 1
    assert "test_second" in (tmp_path / "out.xml").read_text(encoding="utf-8")
    done = _run(tmp_path, EXIT_0, "-o", "rich")
    assert done.returncode == 1
    assert "INCOMPLETE" in done.stderr and "test_second" in done.stderr


@pytest.mark.parametrize(("body", "incomplete"), [(EXIT_0, 1), (CLEAN, 0)])
def test_both_junit_reports_say_that_a_run_is_incomplete(
    tmp_path: Path, body: str, incomplete: int
) -> None:
    _run(tmp_path, body, "-o", "junit", "--output-file", "a.xml")
    _run(tmp_path, body, "-o", "json", "--output-file", "r.json", "--junit-file", "b.xml")
    for name in ("a.xml", "b.xml"):
        report = (tmp_path / name).read_text(encoding="utf-8")
        assert report.count('type="incomplete"') == incomplete, name


def test_usage_error_keeps_the_earlier_result(tmp_path: Path) -> None:
    assert _json(tmp_path, CLEAN)[0] == 0
    before = (tmp_path / "out" / "results.json").read_bytes()
    done = _run(tmp_path, CLEAN, "--resume", "-o", "json", "--output-file", "out/results.json")
    assert done.returncode == 2
    assert (tmp_path / "out" / "results.json").read_bytes() == before


@pytest.mark.parametrize("code", [2, 3, 5])
def test_every_exit_code_of_the_module_is_a_crash(tmp_path: Path, code: int) -> None:
    status, payload = _json(tmp_path, EXIT_0.replace("_exit(0)", f"_exit({code})"))
    summary = payload["summary"]
    assert (status, summary["crashed"], summary["error"]) == (1, 1, 0)
    ((test,),) = [unit["tests"] for unit in payload["units"]]
    assert test["nodeid"].endswith("::test_second")
    assert f"ended itself with exit code {code}" in test["longrepr"]


@pytest.mark.parametrize("code", [1, 3, 5, 7])
def test_another_exit_code_after_the_tests_is_a_crash_of_the_module(
    tmp_path: Path, code: int
) -> None:
    """The same answer as with isolation, also for the exit codes that this command uses."""
    body = f"import atexit\ndef test_second(): atexit.register(os._exit, {code})\n"
    got, payload = _json(tmp_path, body, "--junit-file", "out/j.xml")
    summary = payload["summary"]
    assert (got, summary["passed"], summary["crashed"], summary["error"]) == (1, 2, 1, 0)
    assert summary["incomplete"] is False
    assert f"exit code {code}" in (tmp_path / "out" / "j.xml").read_text(encoding="utf-8")


@pytest.mark.parametrize(("rv", "counts"), [(0, (0, 2)), (5, (1, 3))])
def test_a_refused_final_finalize_is_one_error(
    tmp_path: Path, rv: int, counts: tuple[int, int]
) -> None:
    body = f"""
import pytest
import pkcs11_check.plugin as plugin

class Raw:
    def available_function_names(self): return set()
    def C_Finalize(self, _): return {rv}

@pytest.fixture(autouse=True)
def module(request): request.config.stash[plugin._RAW_INSTANCE] = Raw()

def test_second(): pass
"""
    status, payload = _json(tmp_path, body)
    summary = payload["summary"]
    assert (status, summary["error"], summary["total"]) == (int(rv != 0), *counts)
    assert summary["incomplete"] is False


@pytest.mark.parametrize(("code", "status"), [(1, 1), (3, 2), (5, 1)])
def test_another_exit_code_without_the_module_is_an_incomplete_run(
    tmp_path: Path, code: int, status: int
) -> None:
    body = "import atexit, os\ndef test_only(): atexit.register(os._exit, CODE)\n"
    command, env = _command(tmp_path, "", "-o", "json", "--output-file", "out/results.json")
    (tmp_path / "test_a.py").write_text(body.replace("CODE", str(code)), encoding="utf-8")
    command += ["--junit-file", "out/j.xml"]
    done = subprocess.run(
        command, cwd=tmp_path, env=env, capture_output=True, timeout=240, check=False
    )
    payload = json.loads((tmp_path / "out" / "results.json").read_text(encoding="utf-8"))
    summary = payload["summary"]
    assert (done.returncode, summary["passed"], summary["error"]) == (status, 1, 1)
    assert summary["incomplete"] is True
    (unit,) = payload["units"]
    assert (unit["incomplete"], unit["harness_error"], unit["returncode"]) == (True, True, code)
    log = (tmp_path / "out" / "report.jsonl").read_text(encoding="utf-8")
    assert log.count('"HarnessError"') == 1
    junit = (tmp_path / "out" / "j.xml").read_text(encoding="utf-8")
    assert junit.count('type="incomplete"') == 1


def test_another_exit_code_after_the_tests_is_in_the_junit_output(tmp_path: Path) -> None:
    body = "import atexit\ndef test_second(): atexit.register(os._exit, 1)\n"
    done = _run(tmp_path, body, "-o", "junit", "--output-file", "out.xml")
    assert done.returncode == 1
    report = (tmp_path / "out.xml").read_text(encoding="utf-8")
    assert "test_second" in report and 'type="incomplete"' in report


@pytest.mark.parametrize(
    "mark", ["@pytest.mark.timeout(0)\n", "@pytest.mark.timeout(100, method='thread')\n"]
)
def test_exit_1_is_no_timeout_before_the_limit(tmp_path: Path, mark: str) -> None:
    body = f"import pytest\n{mark}def test_second():\n    time.sleep(1.5)\n    os._exit(1)\n"
    summary = _json(tmp_path, body, "--timeout", "1")[1]["summary"]
    assert (summary["crashed"], summary["timeout"]) == (1, 0)


def test_the_exit_of_the_timeout_plugin_is_a_timeout(tmp_path: Path) -> None:
    mark = "import pytest\n@pytest.mark.timeout(1, method='thread')\n"
    body = f"{mark}def test_second(): time.sleep(100)\n"
    code, payload = _json(tmp_path, body)
    assert (code, payload["summary"]["timeout"], payload["summary"]["failed"]) == (1, 1, 0)


@posix
def test_the_run_gets_the_open_files_of_the_command(tmp_path: Path) -> None:
    """A shell gives ``<(...)`` to the command as an open file."""
    reader, writer = os.pipe()
    os.write(writer, b"from the shell")
    os.close(writer)
    command, env = _command(tmp_path, f"def test_second(): assert os.read({reader}, 99)\n")
    try:
        done = subprocess.run(
            command, cwd=tmp_path, env=env, pass_fds=[reader], timeout=240, check=False
        )
    finally:
        os.close(reader)
    assert done.returncode == 0


def test_a_report_that_cannot_be_written_does_not_look_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.cli import test_cmd

    results = tmp_path / "results.json"
    results.write_text('{"summary": {"passed": 2, "total": 2}, "units": []}', encoding="utf-8")
    earlier = test_cmd._EarlierReports.set_aside(str(results), None, {})
    log = tmp_path / "log.jsonl"
    log.write_text('{"$report_type": "SessionStart"}\n', encoding="utf-8")

    def full(*args: object, **kwargs: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(test_cmd, "postprocess_jsonl_to_unified", full)
    clock = dict.fromkeys(("started_at", "mode", "isolation"), "x")
    facts = {
        "report_log": str(log),
        "provenance": {},
        "clock": {**clock, "mono_start": 0.0, "selection": {}},
        "earlier": earlier.pairs,
    }
    code = test_cmd._finish_cut_off_run(
        facts,
        0,
        module=tmp_path / "dummy.so",
        output="json",
        output_file=str(results),
        junit_file=None,
        secrets=set(),
    )
    summary = json.loads(results.read_text(encoding="utf-8"))["summary"]
    assert (code, summary["passed"], summary["incomplete"]) == (1, 0, True)


@pytest.mark.parametrize(("returncode", "expected"), [(None, 2), (2, 2), (1, 1), (0, 1)])
def test_an_interrupt_before_the_first_test_is_an_incomplete_run(
    tmp_path: Path, returncode: int | None, expected: int
) -> None:
    from pkcs11_check.cli import test_cmd

    code = test_cmd._finish_cut_off_run(
        {},
        returncode,
        module=tmp_path / "dummy.so",
        output="text",
        output_file=None,
        junit_file=None,
        secrets=set(),
    )
    assert code == expected


@pytest.mark.parametrize("output", ["rich", "json", "junit"])
@pytest.mark.parametrize(("outcome", "expected"), [("failed", 1), ("passed", 2)])
def test_an_interrupted_run_keeps_the_code_of_a_failure_in_every_format(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str, outcome: str, expected: int
) -> None:
    from pkcs11_check.cli import test_cmd

    monkeypatch.chdir(tmp_path)
    log = tmp_path / "log.jsonl"
    record = {
        "$report_type": "TestReport",
        "nodeid": "test_demo.py::test_first",
        "location": ["test_demo.py", 0, "test_first"],
        "keywords": {},
        "outcome": outcome,
        "longrepr": "assert False" if outcome == "failed" else None,
        "when": "call",
        "user_properties": [],
        "sections": [],
        "duration": 0.1,
        "start": 0.0,
        "stop": 0.1,
    }
    lines = [{"$report_type": "SessionStart"}, record]
    log.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    clock = dict.fromkeys(("started_at", "mode", "isolation"), "x")
    facts = {
        "report_log": str(log),
        "provenance": {},
        "clock": {**clock, "mono_start": 0.0, "selection": {}},
        "earlier": test_cmd._EarlierReports.set_aside(None, None, {}).pairs,
    }
    code = test_cmd._finish_cut_off_run(
        facts,
        None,
        module=tmp_path / "dummy.so",
        output=output,
        output_file=None if output == "rich" else str(tmp_path / f"results.{output}"),
        junit_file=None,
        secrets=set(),
    )
    assert code == expected


def _full_disk_at(folder: Path, writer: str) -> None:
    """Let the function ``writer`` of the command find the disk full."""
    (folder / "conftest.py").write_text(
        "from pkcs11_check.cli import test_cmd\n"
        "def full(*args, **kwargs): raise OSError(28, 'No space left on device')\n"
        f"test_cmd.{writer} = full\n",
        encoding="utf-8",
    )


@pytest.mark.parametrize(
    ("output", "writer"),
    [
        ("json", "postprocess_jsonl_to_unified"),
        ("json", "replace_when_free"),
        ("json", "_ensure_nonisolated_completion_record"),
        ("junit", "append_junit_run_limits"),
    ],
)
def test_the_records_stay_if_no_report_can_be_written_after_the_tests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str, writer: str
) -> None:
    from pkcs11_check.report.__main__ import main

    _full_disk_at(tmp_path, writer)
    done = _run(tmp_path, CLEAN, "-o", output, "--output-file", f"out/results.{output}")
    assert done.returncode == 1
    said = done.stderr
    assert "No space left on device" in said and "could not be written" in said
    log = said.partition("records of the tests are in ")[2].partition(". When")[0]
    command = said.partition("`pkcs11-check-report ")[2].partition("`")[0]
    assert command == f"--provider module --report-log {log} --out report"
    # All tests have ended, and the message comes once.
    assert "remaining tests" not in done.stdout + said
    assert (done.stdout + said).count("records of the tests") == 1
    monkeypatch.chdir(tmp_path)
    assert main(command.split(" ")) == 0
    assert "test_second" in Path(log).read_text(encoding="utf-8")


def test_the_main_reports_are_named_if_a_later_one_cannot_be_written(tmp_path: Path) -> None:
    _full_disk_at(tmp_path, "write_quality_json_report")
    done = _run(tmp_path, CLEAN, "-o", "json", "--output-file", "out/results.json")
    assert done.returncode == 1
    assert "out/results.json and report.jsonl have all results of this run" in done.stderr
    assert _leftovers(tmp_path) == []


# After this the process cannot write to any file, as on a full disk.
FULL = "import resource; resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))"


@posix
@pytest.mark.parametrize("late", ["", "import atexit; atexit.register(os._exit, 1)"])
def test_a_full_disk_is_no_finding_against_the_running_test(tmp_path: Path, late: str) -> None:
    (tmp_path / "conftest.py").write_text(
        f"def pytest_runtest_setup(item):\n    if item.name == 'test_second':\n        {FULL}\n",
        encoding="utf-8",
    )
    code, payload = _json(tmp_path, f"def test_second(): {late or 'pass'}\n")
    summary = payload["summary"]
    assert (code, summary["passed"], summary["failed"], summary["crashed"]) == (1, 1, 0, 0)
    assert (summary["error"], summary["incomplete"]) == (1, True)
    assert _leftovers(tmp_path) == []


@posix
@pytest.mark.parametrize("end", ["os._exit(0)", "os._exit(3)", "os.kill(os.getpid(), 11)"])
def test_the_end_of_the_module_is_a_crash_on_a_full_disk_too(tmp_path: Path, end: str) -> None:
    code, payload = _json(tmp_path, f"def test_second():\n    {FULL}\n    {end}\n")
    summary = payload["summary"]
    assert (code, summary["passed"], summary["error"]) == (1, 1, 0)
    assert summary["crashed"] == 1
    ((test,),) = [unit["tests"] for unit in payload["units"]]
    assert test["nodeid"].endswith("::test_second")


@posix
def test_results_that_do_not_fit_leave_the_earlier_ones(tmp_path: Path) -> None:
    results = tmp_path / "out" / "results.json"
    assert _json(tmp_path, CLEAN)[0] == 0
    before = results.read_bytes()
    site = tmp_path / "site" / "sitecustomize.py"
    limit = """
import resource
from pkcs11_check.core import _jsonl_extract
def limited(function):
    def call(*args, **kwargs):
        resource.setrlimit(resource.RLIMIT_FSIZE, (1000, 1000))
        return function(*args, **kwargs)
    return call
name = "_assemble_none_units"
setattr(_jsonl_extract, name, limited(getattr(_jsonl_extract, name)))
"""
    command, env = _command(tmp_path, CLEAN, "-o", "json", "--output-file", str(results))
    site.write_text(SITE + limit, encoding="utf-8")
    done = subprocess.run(command, cwd=tmp_path, env=env, check=False)
    assert done.returncode != 0
    assert results.read_bytes() == before


@posix
def test_linked_results_stay_linked(tmp_path: Path) -> None:
    (tmp_path / "out").mkdir()
    real = tmp_path / "out" / "real.json"
    real.write_text("old", encoding="utf-8")
    (tmp_path / "out" / "results.json").symlink_to("real.json")
    code, payload = _json(tmp_path, EXIT_0)
    assert (code, payload["summary"]["incomplete"]) == (1, True)
    assert (tmp_path / "out" / "results.json").is_symlink()
    assert json.loads(real.read_text(encoding="utf-8")) == payload


@posix
def test_a_stopped_run_is_incomplete_and_leaves_no_process(tmp_path: Path) -> None:
    body = "def test_second():\n    Path('pid').write_text(str(os.getpid()))\n    time.sleep(200)\n"
    assert _json(tmp_path, CLEAN)[0] == 0
    command, env = _command(tmp_path, body, "-o", "json", "--output-file", "out/results.json")
    process = subprocess.Popen(command, cwd=tmp_path, env=env)
    pid = tmp_path / "pid"
    try:
        deadline = time.monotonic() + 200
        while (
            not (pid.exists() and pid.read_text(encoding="utf-8")) and time.monotonic() < deadline
        ):
            time.sleep(0.05)
        # Already now nobody can take the earlier result for the one of this run.
        during = json.loads((tmp_path / "out" / "results.json").read_text(encoding="utf-8"))
        assert (during["summary"]["passed"], during["summary"]["incomplete"]) == (0, True)
        process.terminate()
        assert process.wait(timeout=100) == -signal.SIGTERM
    finally:
        process.kill()
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid.read_text(encoding="utf-8")), 0)
    summary = json.loads((tmp_path / "out" / "results.json").read_text(encoding="utf-8"))["summary"]
    assert (summary["passed"], summary["crashed"], summary["incomplete"]) == (1, 0, True)


@posix
def test_a_stopped_run_leaves_no_probe(tmp_path: Path) -> None:
    """A probe that hangs would keep its session. Its lock on a file shows that it is there."""
    import fcntl

    probe = (
        "import fcntl, time; held = open('held', 'w'); fcntl.flock(held, fcntl.LOCK_EX); "
        "open('ready', 'w').close(); time.sleep(200)"
    )
    body = (
        "def test_second():\n    import subprocess, sys\n"
        f"    subprocess.run([sys.executable, '-c', {probe!r}])\n"
    )
    command, env = _command(tmp_path, body)
    process = subprocess.Popen(command, cwd=tmp_path, env=env)
    try:
        deadline = time.monotonic() + 200
        while not (tmp_path / "ready").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        process.terminate()
        assert process.wait(timeout=100) == -signal.SIGTERM
    finally:
        process.kill()
    with open(tmp_path / "held", "a", encoding="utf-8") as held:
        deadline = time.monotonic() + 20
        while True:
            try:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                assert time.monotonic() < deadline, "the probe still runs"
                time.sleep(0.05)


@posix
@pytest.mark.parametrize("answer", ["", "signal.signal(signal.SIGINT, lambda *_: os._exit(3))"])
def test_ctrl_c_is_an_interruption_and_no_crash(tmp_path: Path, answer: str) -> None:
    body = (
        "def test_second():\n"
        f"    {answer or 'pass'}\n    Path('ready').write_text('x')\n    time.sleep(200)\n"
    )
    command, env = _command(tmp_path, body, "-o", "json", "--output-file", "out/results.json")
    process = subprocess.Popen(
        command,
        cwd=tmp_path,
        env=env,
        start_new_session=True,
        # A shell starts a background command with Ctrl-C ignored.
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
    )
    try:
        deadline = time.monotonic() + 200
        while not (tmp_path / "ready").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        os.killpg(process.pid, signal.SIGINT)  # as a terminal does
        code = process.wait(timeout=100)
    finally:
        process.kill()
    assert code == 2
    payload = json.loads((tmp_path / "out" / "results.json").read_text(encoding="utf-8"))
    summary = payload["summary"]
    assert (summary["passed"], summary["failed"], summary["crashed"]) == (1, 0, 0)
    assert summary["incomplete"] is True


def test_an_interrupt_that_arrives_twice_is_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """The terminal sends Ctrl-C to both processes, and the waiting one passes it on."""
    clock = [100.0]
    monkeypatch.setattr(_supervise.time, "monotonic", lambda: clock[0])
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        _supervise._take_one_interrupt()
        interrupt: Any = signal.getsignal(signal.SIGINT)
        taken = []
        for wait in (0, 0.9, 0.1):
            clock[0] += wait
            try:
                interrupt(signal.SIGINT, None)
            except KeyboardInterrupt:
                taken.append(wait)
        assert taken == [0, 0.1]
    finally:
        signal.signal(signal.SIGINT, before)


@posix
def test_the_second_ctrl_c_ends_a_call_that_hangs(tmp_path: Path) -> None:
    """Python cannot react to the first one while a call of the module does not return."""
    hang = "signal.signal(signal.SIGINT, signal.SIG_IGN)"  # as good as a call in C
    body = f"def test_second():\n    {hang}\n    Path('ready').touch()\n    time.sleep(200)\n"
    command, env = _command(tmp_path, body, "-o", "json", "--output-file", "out/results.json")
    process = subprocess.Popen(
        command,
        cwd=tmp_path,
        env=env,
        stderr=subprocess.PIPE,
        start_new_session=True,
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
    )
    try:
        deadline = time.monotonic() + 200
        while not (tmp_path / "ready").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        for wait in (0.1, 1.2):  # the second one so soon is the first, sent twice
            os.killpg(process.pid, signal.SIGINT)
            time.sleep(wait)
            assert process.poll() is None
        os.killpg(process.pid, signal.SIGINT)
        said = process.communicate(timeout=100)[1].decode("utf-8", "replace")
    finally:
        process.kill()
    assert process.returncode == 2
    assert said.count("Press Ctrl+C again") == 1 and "test_a.py::test_second; " in said
    payload = json.loads((tmp_path / "out" / "results.json").read_text(encoding="utf-8"))
    summary = payload["summary"]
    assert (summary["passed"], summary["failed"], summary["crashed"]) == (1, 0, 0)
    assert summary["incomplete"] is True


_ENDS = {
    "clean": "pass",
    "exit": "os._exit(0)",
    "crash": "os.kill(os.getpid(), signal.SIGSEGV)",
    "hang": "time.sleep(200)",
    "interrupt": "time.sleep(200)",
}


@pytest.mark.parametrize("end", _ENDS)
def test_the_log_of_a_run_is_in_a_private_folder_that_goes_away(tmp_path: Path, end: str) -> None:
    """Some files have a name that derives from the one of the log, so nobody may be there."""
    if sys.platform == "win32" and end in ("crash", "interrupt"):
        pytest.skip("POSIX signals")
    common, seen = tmp_path / "common", tmp_path / "seen"
    common.mkdir()
    body = (
        "def test_second(request):\n"
        "    folder = Path(request.config.option.report_log).parent\n"
        "    said = f'{oct(folder.stat().st_mode & 0o777)} {folder}'\n"
        f"    Path({str(seen)!r}).write_text(said, encoding='utf-8')\n"
        f"    {_ENDS[end]}\n"
    )
    limit = "5" if end == "hang" else "150"
    command, env = _command(tmp_path, body, "--timeout", limit)
    env |= dict.fromkeys(("TMPDIR", "TEMP", "TMP"), str(common))
    process = subprocess.Popen(command, cwd=tmp_path, env=env, start_new_session=True)
    try:
        if end == "interrupt":
            deadline = time.monotonic() + 100
            while not seen.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            os.killpg(process.pid, signal.SIGINT)
        code = process.wait(timeout=200)
    finally:
        process.kill()
    mode, folder = seen.read_text(encoding="utf-8").split(" ", 1)
    assert Path(folder).parent == common and (sys.platform == "win32" or mode == "0o700")
    assert (code == 0) is (end == "clean")
    left = [path.name for path in common.iterdir()]
    assert not [name for name in left if name.startswith("pkcs11-check-")], left


@pytest.mark.parametrize("output", ["json", "junit"])
def test_the_tests_after_a_crash_have_no_result_and_are_named(tmp_path: Path, output: str) -> None:
    body = "def test_b(): os.abort()\ndef test_c(): pass\ndef test_d(): pass\n"
    more = ["--junit-file", "j.xml"] if output == "json" else []
    file = "out/results" if output == "json" else "j.xml"
    done = _run(tmp_path, body, "-o", output, "--output-file", file, *more)
    assert "::test_b; 2 test(s) have no final result" in done.stderr
    if output == "json":
        payload = json.loads((tmp_path / "out" / "results").read_text(encoding="utf-8"))
        names = [name.partition("::")[2] for name in payload["unfinished_tests"]]
        assert names == ["test_c", "test_d"] and payload["unfinished_units"] == 2
    texts = [
        str(error.get("message"))
        for error in ET.parse(tmp_path / "j.xml").getroot().iter("error")
        if error.get("type") == "incomplete"
    ]
    assert any("test_a.py::test_c, " in text and "::test_d" in text for text in texts), texts


def test_windows_looks_for_ctrl_c_while_it_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    """There, a wait without a limit runs no signal handler before the process has ended."""

    class Process:
        returncode: int | None = None
        waits: list[int | None] = []

        def wait(self, timeout: int | None = None) -> None:
            self.waits.append(timeout)
            if len(self.waits) < 3:
                raise subprocess.TimeoutExpired("run", timeout or 0)
            self.returncode = 0

    process: Any = Process()
    monkeypatch.setattr(_supervise.sys, "platform", "win32")
    assert _supervise._wait(process) == (None, False, False)
    assert process.waits == [1, 1, 1]
