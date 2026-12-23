"""A module cannot decide the result of a run without isolation by ending its process."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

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


def _json(folder: Path, body: str) -> tuple[int, dict[str, Any]]:
    done = _run(folder, body, "-o", "json", "--output-file", "out/results.json")
    path = folder / "out" / "results.json"
    assert path.exists(), done.stderr
    return done.returncode, json.loads(path.read_text(encoding="utf-8"))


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
    assert (summary["passed"], summary["failed"], summary["incomplete"]) == (1, 1, True)
    ((test,),) = [unit["tests"] for unit in payload["units"]]
    assert test["nodeid"].endswith("test_a.py::test_second")
    log = (tmp_path / "out" / "report.jsonl").read_text(encoding="utf-8")
    assert '"reason": "crash"' in log or '\\"reason\\": \\"crash\\"' in log
    assert _leftovers(tmp_path) == []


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


def test_usage_error_keeps_the_earlier_result(tmp_path: Path) -> None:
    assert _json(tmp_path, CLEAN)[0] == 0
    before = (tmp_path / "out" / "results.json").read_bytes()
    done = _run(tmp_path, CLEAN, "--resume", "-o", "json", "--output-file", "out/results.json")
    assert done.returncode == 2
    assert (tmp_path / "out" / "results.json").read_bytes() == before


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
