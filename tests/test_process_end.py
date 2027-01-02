"""The end of a child process is noticed at once, and a limit still ends the wait."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import child_progress, file_runner, process_end
from pkcs11_check.core.process_end import wait_for_end
from pkcs11_check.testcases._probes import runner

#: So long that `subprocess` alone would look only every 50 ms by then.
_CODE = "import time; time.sleep(0.4); raise SystemExit(7)"


@pytest.fixture()
def child() -> Iterator[Callable[[str], subprocess.Popen[bytes]]]:
    started: list[subprocess.Popen[bytes]] = []

    def start(code: str) -> subprocess.Popen[bytes]:
        started.append(subprocess.Popen([sys.executable, "-c", code]))
        return started[-1]

    yield start
    for process in started:
        process.kill()
        process.wait()


@pytest.fixture()
def naps(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """How long each sleep between two looks at the process was."""
    found: list[float] = []
    sleep = time.sleep

    def note(seconds: float) -> None:
        found.append(seconds)
        sleep(seconds)

    monkeypatch.setattr(time, "sleep", note)
    return found


def _of_the_runner(progress: str | None, *_: Any) -> int:
    command = [sys.executable, "-c", _CODE, *(["--timeout=5"] if progress else [])]
    env = dict(os.environ)
    if progress:
        env[child_progress.PROGRESS_ENV] = progress
    return file_runner._run_subprocess_tee(command, env=env, timeout=30)[0]


@pytest.mark.parametrize("where", ["function", "runner", "runner with progress", "helper"])
def test_the_end_is_noticed_without_a_look_from_time_to_time(
    tmp_path: Path, child: Any, naps: list[float], where: str
) -> None:
    if where == "function":
        code = wait_for_end(child(_CODE), 30)
    elif where == "helper":
        process = child(_CODE)
        runner._wait_for(process, 30, [])
        code = process.returncode
    else:
        code = _of_the_runner(str(tmp_path / "progress") if "progress" in where else None)
    assert code == 7
    assert max(naps, default=0) < 0.01


def test_a_limit_ends_the_wait_and_not_the_process(child: Any) -> None:
    process = child("import time; time.sleep(60)")
    begin = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        wait_for_end(process, 0.3)
    # Windows counts a wait in steps of up to 16 ms, so it can end a little early.
    assert 0.28 <= time.monotonic() - begin < 10 and process.poll() is None


def test_a_process_that_has_ended_before_is_not_waited_for(child: Any) -> None:
    process = child("raise SystemExit(7)")
    while not process_end_seen(process):
        time.sleep(0.01)
    assert wait_for_end(process, 30) == 7
    assert wait_for_end(process, 30) == 7  # its number can belong to another process now


def process_end_seen(process: subprocess.Popen[bytes]) -> bool:
    """Whether it has ended, without taking its exit code."""
    if sys.platform == "win32":
        return process.poll() is not None
    return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


@pytest.mark.skipif(sys.platform != "linux", reason="asks Linux")
def test_a_system_that_refuses_to_tell_is_asked_in_the_old_way(
    child: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(_pid: int) -> int:
        raise PermissionError("seccomp")

    monkeypatch.setattr(process_end.os, "pidfd_open", refuse, raising=False)
    assert wait_for_end(child(_CODE), 30) == 7


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")
def test_an_interrupted_wait_leaves_no_file_open(
    child: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Interrupted:
        def register(self, *_: Any) -> None:
            raise KeyboardInterrupt

    process = child("import time; time.sleep(60)")
    monkeypatch.setattr(process_end.select, "poll", Interrupted)
    before = os.listdir("/proc/self/fd")
    with pytest.raises(KeyboardInterrupt):
        wait_for_end(process, 30)
    assert len(os.listdir("/proc/self/fd")) == len(before)
