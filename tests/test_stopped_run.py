"""When the command is stopped, no test process stays behind with the token."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.test_report_failures import RUNS, command, folder  # noqa: F401  # a fixture

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")

# A test that waits in native code for a call that never returns, with a process of its own.
HANG = """
import ctypes, os, subprocess, sys
from pathlib import Path
def test_last():
    helper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
    Path("pids.new").write_text(f"{os.getpid()} {helper.pid}")
    os.rename("pids.new", "pids")
    while True:
        ctypes.CDLL(None).sleep(600)
"""


def _is_running(pid: int) -> bool:
    asked = subprocess.run(
        ["ps", "-o", "stat=", "-p", str(pid)],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    return asked.stdout.strip()[:1] not in ("", "Z")


def _wait_for(what: str, condition: object, limit: float = 200) -> None:
    assert callable(condition)
    end = time.monotonic() + limit
    while not condition():
        assert time.monotonic() < end, what
        time.sleep(0.1)


def _with_the_usual_signals() -> None:
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, signal.SIG_DFL)


@pytest.mark.parametrize(
    ("mode", "name"),
    [("auto", "SIGTERM"), ("workers", "SIGHUP"), ("auto", "SIGKILL"), ("workers", "SIGKILL")],
)
def test_no_process_stays_behind(folder: Path, mode: str, name: str) -> None:  # noqa: F811
    number = getattr(signal, name)
    (folder / "test_b.py").write_text(HANG, encoding="utf-8")
    argv, env = command(folder, *RUNS[mode])
    pids: list[int] = []
    with (folder / "output.txt").open("w", encoding="utf-8") as output:
        run = subprocess.Popen(
            argv,
            cwd=folder,
            env=env,
            stdout=output,
            stderr=output,
            # These tests may run under ``nohup``, and the command then rightly ignores SIGHUP.
            preexec_fn=_with_the_usual_signals,
        )
    try:
        _wait_for("the test did not start", (folder / "pids").exists)
        pids = [int(pid) for pid in (folder / "pids").read_text(encoding="utf-8").split()]
        assert all(map(_is_running, pids))
        run.send_signal(number)
        assert run.wait(timeout=100) == -number
        _wait_for("a process stayed", lambda: not any(map(_is_running, pids)), 60)
    finally:
        run.kill()
        for pid in filter(_is_running, pids):
            os.kill(pid, signal.SIGKILL)
    if name != "SIGKILL":
        assert "run incomplete" in (folder / "output.txt").read_text(encoding="utf-8")
