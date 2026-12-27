"""A test process takes the module out of memory before it ends."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import plugin
from pkcs11_check.core import child_progress
from pkcs11_check.core._crash_classify import crash_classification
from pkcs11_check.core.process_observation import build_process_observation
from pkcs11_check.raw import api, red_zones
from pkcs11_check.raw.api import RawPKCS11
from tests.test_native_contract_fixture import contract_fixture_so as contract_fixture_so

_TEST = """
def test_session(p11_raw_session):
    assert p11_raw_session is not None

def test_after_it():
    pass
"""
_NO_UNLOAD = "this C library never takes a module out of memory (musl)"


@pytest.fixture
def leaves_the_memory(
    contract_fixture_so: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """The module, where the C library takes it out of memory at all.

    Other tests of this process may have the module open, or stand-ins without a library. So
    this is a file of its own, and only what a test opens itself is known as open.
    """
    monkeypatch.setattr(api, "_with_a_library", [])
    own = tmp_path / f"own-{contract_fixture_so.name}"
    shutil.copyfile(contract_fixture_so, own)
    own.chmod(0o700)
    raw = RawPKCS11.from_lib(str(own))
    if not raw.unload_library():
        pytest.skip(_NO_UNLOAD)
    return own


def _run(
    module: Path, folder: Path, *options: str, mode: str = "random-own-thread", unload: str = "true"
) -> tuple[Any, str]:
    """Run two files with the command. Return the results and the output."""
    files = [folder / "test_one.py", folder / "test_two.py"]
    for file in files:
        file.write_text(_TEST, encoding="utf-8")
    results = folder / "results.json"
    done = subprocess.run(
        [
            *(sys.executable, "-m", "pkcs11_check", "test", "--module", str(module)),
            *("--slot", "0", "--output", "json", "--output-file", str(results)),
            *("--state-file", str(folder / "state"), "--policy-file", str(folder / "policy")),
            *options,
            *map(str, files),
        ],
        env=os.environ | {"PKCS11_CONTRACT_FIXTURE_MODE": mode, "P11TEST_UNLOAD_MODULE": unload},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
        timeout=240,
    )
    assert results.is_file(), done.stdout
    return json.loads(results.read_text(encoding="utf-8")), done.stdout


def _report(folder: Path) -> str:
    """The Markdown report about the run."""
    subprocess.run(
        [
            *(sys.executable, "-m", "pkcs11_check.report", "--provider", "module"),
            *("--report-log", str(folder / "report.jsonl")),
            *("--results-json", str(folder / "results.json"), "--out", str(folder / "report")),
        ],
        check=True,
        capture_output=True,
        timeout=60,
    )
    texts = [each.read_text(encoding="utf-8") for each in (folder / "report").glob("*.md")]
    return "\n".join(texts)


only_posix = pytest.mark.skipif(sys.platform == "win32", reason="the fault is built for POSIX")


@only_posix
@pytest.mark.timeout(300)
@pytest.mark.parametrize("isolation", ["file", "auto"])
def test_a_module_that_leaves_a_thread_behind_crashes_when_it_is_unloaded(
    leaves_the_memory: Path, tmp_path: Path, isolation: str
) -> None:
    results, output = _run(leaves_the_memory, tmp_path, "--isolation", isolation)
    summary = results["summary"]
    assert (summary["passed"], summary["crashed"]) == (4, 1), output
    assert output.count("The module crashed with SIGSEGV") == 1, output
    assert "The other test processes of this run do not unload it." in output
    assert "promote this file" not in output and "retrying" not in output, "no test is left to try"
    assert "2 passed" in output.split("The module crashed")[0], "pytest's last line is not lost"
    report = _report(tmp_path)
    assert "process crashed with SIGSEGV" in report, report
    assert "unloaded, after its last test had ended" in report, report


@only_posix
@pytest.mark.timeout(300)
def test_with_one_process_for_each_test_the_entry_names_the_last_test(
    leaves_the_memory: Path, tmp_path: Path
) -> None:
    """A user takes this mode to find the test after which the module cannot close."""
    junit_file = tmp_path / "junit.xml"
    options = ("--isolation", "test", "--junit-file", str(junit_file))
    results, output = _run(leaves_the_memory, tmp_path, *options)
    assert results["summary"]["passed"] == 4, output
    (dead,) = [
        test
        for unit in results["units"]
        for test in unit.get("tests", [])
        if test["outcome"] == "crashed"
    ]
    assert "::" not in dead["nodeid"], "the test itself keeps its result"
    named = re.search(r"after (\S+::test_\w+)", dead["longrepr"])
    assert named, dead["longrepr"]
    assert "the module was unloaded" in dead["longrepr"]
    for text in (output, junit_file.read_text(encoding="utf-8"), _report(tmp_path)):
        assert named[1].rpartition("::")[2] in text, text


@only_posix
@pytest.mark.timeout(300)
@pytest.mark.parametrize("isolation", ["file", "auto"])
def test_the_crash_has_an_entry_and_a_text_of_its_own(
    leaves_the_memory: Path, tmp_path: Path, isolation: str
) -> None:
    junit_file = tmp_path / "junit.xml"
    options = ("--isolation", isolation, "--junit-file", str(junit_file))
    results, output = _run(leaves_the_memory, tmp_path, *options)
    (dead,) = [test for unit in results["units"] for test in unit.get("tests", [])]
    assert dead["outcome"] == "crashed" and "::" not in dead["nodeid"]
    assert "no test was running" in dead["longrepr"] and "was unloaded" in dead["longrepr"]
    listed = output.split("Failed and crashed tests")
    assert len(listed) == 2 and "test_one.py" in listed[1], output
    junit = junit_file.read_text(encoding="utf-8")
    # The thread can hit the missing memory before the unload returns, or later.
    assert 'errors="1"' in junit and re.search("(while|after) it was unloaded", junit), junit


@only_posix
@pytest.mark.timeout(300)
def test_a_test_alone_in_its_process_keeps_its_result(
    leaves_the_memory: Path, tmp_path: Path
) -> None:
    results, output = _run(leaves_the_memory, tmp_path, "--isolation", "test")
    assert (results["summary"]["passed"], results["summary"]["crashed"]) == (4, 1), output
    (dead,) = [
        test
        for unit in results["units"]
        for test in unit.get("tests", [])
        if test["outcome"] == "crashed"
    ]
    assert dead["nodeid"].endswith("test_one.py") and "was unloaded" in dead["longrepr"]


@only_posix
@pytest.mark.timeout(300)
def test_a_module_that_ends_the_process_with_success(
    leaves_the_memory: Path, tmp_path: Path
) -> None:
    results, output = _run(leaves_the_memory, tmp_path, "--isolation", "file", mode="exit0-unload")
    assert (results["summary"]["passed"], results["summary"]["crashed"]) == (4, 1), output
    assert "The module ended the process with exit code 0 while it was unloaded" in output


_CRASH_AFTER_ANOTHER = """
import os

def test_before(p11_raw_session):
    os.environ["CRASH_NOW"] = "1"

def test_it(p11_raw_session):
    if os.environ.pop("CRASH_NOW", ""):
        os.abort()
"""


@only_posix
@pytest.mark.timeout(300)
def test_a_test_that_passes_alone_did_not_crash_again(
    leaves_the_memory: Path, tmp_path: Path
) -> None:
    """The process that runs one test again says nothing about the unload."""
    (tmp_path / "test_three.py").write_text(_CRASH_AFTER_ANOTHER, encoding="utf-8")
    results, output = _run(leaves_the_memory, tmp_path, str(tmp_path / "test_three.py"))
    (dead,) = [
        test
        for unit in results["units"]
        for test in unit.get("tests", [])
        if test["nodeid"].endswith("test_three.py::test_it")
    ]
    assert dead["isolation_outcome"] == "passed-in-isolation", dead
    assert "crashed again" not in dead["longrepr"] and "unloaded" not in dead["longrepr"]
    assert output.count("The other test processes of this run do not unload it.") == 1


@only_posix
@pytest.mark.timeout(300)
def test_the_option_switches_it_off(leaves_the_memory: Path, tmp_path: Path) -> None:
    results, output = _run(leaves_the_memory, tmp_path, "--isolation", "file", unload="false")
    assert (results["summary"]["passed"], results["summary"]["crashed"]) == (4, 0), output


@only_posix
@pytest.mark.timeout(300)
def test_the_command_itself_does_not_unload(leaves_the_memory: Path, tmp_path: Path) -> None:
    """Without isolation the tests run in the process that still has to write the reports."""
    results, output = _run(leaves_the_memory, tmp_path, "--isolation", "none")
    assert results["summary"]["passed"] == 4, output


@pytest.mark.parametrize("wanted", [True, False])
def test_the_setting_is_read_before_the_module_can_change_it(
    monkeypatch: pytest.MonkeyPatch, wanted: bool
) -> None:
    monkeypatch.setenv("P11TEST_UNLOAD_MODULE", str(int(wanted)))
    config = SimpleNamespace(add_cleanup=lambda _end: None, stash={})
    plugin._use_settings(config)  # type: ignore[arg-type]
    red_zones.watch_memory(False)
    assert config.stash[plugin._UNLOAD_WANTED] is wanted


@pytest.mark.timeout(300)
def test_a_healthy_module(contract_fixture_so: Path, tmp_path: Path) -> None:
    results, output = _run(contract_fixture_so, tmp_path, "--isolation", "file", mode="healthy")
    assert (results["summary"]["passed"], results["summary"]["crashed"]) == (4, 0), output
    assert "unload" not in output


def test_every_reference_of_this_process_is_given_back(leaves_the_memory: Path) -> None:
    """Some tests open the module a second time and keep it."""
    path = str(leaves_the_memory)
    first, second = RawPKCS11.from_lib(path), RawPKCS11.from_lib(path)
    assert api.unload_all() is True
    for raw in (first, second):
        assert raw.available_function_names() == set()
        with pytest.raises(RuntimeError, match="not loaded"):
            raw.unload_library()
    assert api.unload_all() is None, "nothing is open any more"


@pytest.mark.parametrize(
    ("step", "text"),
    [
        ("C_Finalize", "in C_Finalize"),
        ("unload", "while the module was unloaded"),
        ("unloaded", "after the module was unloaded"),
        ("exit", "while the process ended"),
    ],
)
def test_the_text_says_what_the_process_did_last(tmp_path: Path, step: Any, text: str) -> None:
    code, name = -11, "SIGSEGV"
    if sys.platform == "win32":
        code, name = 0xC0000005, "Windows exception EXCEPTION_ACCESS_VIOLATION"
    observed = {**build_process_observation("a.py", "unit", 0, code), "closing": step}
    crash = crash_classification(returncode=code, target="a.py", observation=observed)
    assert crash["summary"] == (
        f"a.py: process crashed with {name} {text}, after its last test had ended"
    )
    hung = build_process_observation("a.py", "unit", 0, 124, timed_out=True)
    hung |= {"after_tests": True, "closing": step}
    timeout = crash_classification(returncode=124, target="a.py", observation=hung)
    assert text in str(timeout["summary"]) and "timed out" in str(timeout["summary"])


def test_the_steps_are_told_to_the_parent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = tmp_path / "log"
    log.write_text("", encoding="utf-8")
    file = child_progress.progress_file_for(log)
    monkeypatch.setenv(child_progress.PROGRESS_ENV, str(file))
    monkeypatch.setenv("PKCS11_CHECK_UNIT_CHILD", "1")
    child_progress.begin()
    try:
        assert child_progress.closing_step(file) is None
        child_progress.note_after_tests()
        assert child_progress.closing_step(file) == "C_Finalize"
        child_progress.note_closing("unload")
        assert child_progress.closing_step(file) == "unload"
    finally:
        child_progress.end()
    assert child_progress.closing_step(file) == "unload", "the parent still reads it"
