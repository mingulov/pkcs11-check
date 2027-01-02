"""A forked process that crashes is told as a crash, also if its core dump takes long."""

from __future__ import annotations

import os
import signal
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check.core.time_factor import stretched
from pkcs11_check.testcases._probes import subprocess_safety as probe


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX waitpid semantics")
@pytest.mark.parametrize(
    ("status", "ends_after", "expected"),
    [
        ("CoreDumping:\t1\n", 2.0, ("signal", int(signal.SIGSEGV))),
        ("CoreDumping:\t1\n", 1000.0, ("timeout", None)),  # it does not wait for ever
        ("CoreDumping:\t0\n", 2.0, ("timeout", None)),
        ("", 2.0, ("timeout", None)),  # an old kernel, or another system
    ],
)
def test_a_core_dump_that_takes_long_is_no_hang(
    monkeypatch: pytest.MonkeyPatch, status: str, ends_after: float, expected: object
) -> None:
    """The child crashed. Its end comes when the system has written the dump."""
    now = [0.0]
    killed: list[int] = []

    def waitpid(pid: int, _options: int) -> tuple[int, int]:
        if killed:
            return pid, int(signal.SIGKILL)  # this signal replaces the first one
        return (pid, int(signal.SIGSEGV)) if now[0] >= 10 + ends_after else (0, 0)

    def read_text(path: Path, **_encoding: str) -> str:
        assert path == Path("/proc/17/status")
        if not status:
            raise FileNotFoundError(path)
        return f"Name:\tpython\n{status}"

    clock = SimpleNamespace(
        monotonic=lambda: now[0], sleep=lambda seconds: now.append(now.pop() + seconds)
    )
    monkeypatch.setattr(os, "waitpid", waitpid)
    monkeypatch.setattr(os, "kill", lambda _pid, sent: killed.append(sent))
    monkeypatch.setattr(Path, "read_text", read_text)
    monkeypatch.setattr(probe, "time", clock)
    assert probe._wait_child_bounded(17, 10.0) == expected
    assert now[0] < 10 + stretched(5)
