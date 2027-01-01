"""A process that was started for one task ends with it, also after an error nobody expected.

Without that a probe waited for a child that had no reason to end, and the others left it alone.
"""

from __future__ import annotations

import ast
import io
import os
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import pkcs11_check
from pkcs11_check.cli import _ci_process
from pkcs11_check.core import doctor_probe, file_runner, operator_command
from pkcs11_check.testcases import _throwaway_token
from pkcs11_check.testcases._probes import runner

#: Far longer than any test may take: nobody waits for this child to end by itself.
_CHILD_SECONDS = 600


@pytest.fixture()
def children(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[subprocess.Popen[Any]]]:
    """Every process started now only sleeps; it is here, and does not outlive the test.

    Not so the programs with which others find or end a process and those below it: ``taskkill``
    on Windows, and ``ps`` where there is no ``/proc``.
    """
    started: list[subprocess.Popen[Any]] = []

    class Sleeper(subprocess.Popen):  # type: ignore[type-arg]
        def __init__(self, command: Any, **options: Any) -> None:
            if command[0] in ("taskkill", "ps"):
                super().__init__(command, **options)
                return
            code = f"import time; time.sleep({_CHILD_SECONDS})"
            super().__init__([sys.executable, "-S", "-c", code], **options)
            started.append(self)

    monkeypatch.setattr(subprocess, "Popen", Sleeper)
    yield started
    for child in started:
        child.kill()
        subprocess.Popen.wait(child)


def _probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: Callable[..., Any]) -> None:
    monkeypatch.setattr(runner, "_wait_for", fail)
    runner.run_probe("digest_length", {"module_path": "none"}, timeout=5)


def _login(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: Callable[..., Any]) -> None:
    monkeypatch.setattr(subprocess.Popen, "communicate", fail)
    doctor_probe.run_login_probe_subprocess(
        Path("none"), interface="auto", slot=0, pin=b"1234", timeout=5
    )


def _mint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: Callable[..., Any]) -> None:
    monkeypatch.setattr(subprocess.Popen, "communicate", fail)
    monkeypatch.setattr(_throwaway_token.tempfile, "tempdir", str(tmp_path))
    capability = _throwaway_token.ThrowawayCapability("none", "mint", "CONF")
    try:
        _throwaway_token.mint_throwaway_token(capability, prefix="token-", timeout=5)
    finally:
        assert not list(tmp_path.glob("token-*"))


def _unit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: Callable[..., Any]) -> None:
    monkeypatch.setattr(file_runner, "_wait_for_child", fail)
    file_runner._run_subprocess_tee(["unit"], env={}, timeout=5)


def _command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: Callable[..., Any]) -> None:
    wait = subprocess.Popen.wait

    def broken_off(process: Any, timeout: float | None = None) -> int:
        if timeout == 5:
            fail()
        return wait(process, timeout)

    monkeypatch.setattr(subprocess.Popen, "wait", broken_off)
    operator_command.run_operator_command(["stop"], seconds=5)


def _phase(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: Callable[..., Any]) -> None:
    processes = _ci_process.Processes(io.BytesIO(), set())
    processes.stopped_by = "SIGTERM"
    monkeypatch.setattr(processes, "_hand_on", fail)
    processes.run(["test"], os.environ)


@pytest.mark.parametrize("launch", [_probe, _login, _mint, _unit, _command, _phase])
@pytest.mark.parametrize("error", [OSError("no answer"), KeyboardInterrupt()], ids=["error", "^C"])
def test_the_child_ends_when_the_wait_for_it_is_broken_off(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    children: list[subprocess.Popen[Any]],
    launch: Callable[..., None],
    error: BaseException,
) -> None:
    def fail(*_args: object, **_options: object) -> None:
        raise error

    begun = time.monotonic()
    with pytest.raises(type(error)):
        launch(tmp_path, monkeypatch, fail)

    (child,) = children
    assert child.returncode is not None, "the child was left running"
    assert time.monotonic() - begun < _CHILD_SECONDS / 2


_STARTS = {
    "subprocess.Popen",
    "fork_server.start",
    "fork_server.start_helper",
    "prepared_processes.start",
}
#: Functions that start a process and leave its end to others, with who ends it.
_ENDED_ELSEWHERE = {
    "cli/_supervise.py:supervise": "the run itself: _wait passes signals and Ctrl-C on to it",
    "core/fork_server.py:start": "any command: its caller has it, as from subprocess.Popen",
    "core/fork_server.py:start_server": "the prepared process: it ends when the one that asks does",
    "core/prepared_processes.py:start": "a test process: its caller has it in the same way",
    "testcases/_probes/several_processes.py:__init__": "a worker: its group calls kill()",
}


def _starts_a_process(function: ast.AST) -> bool:
    return any(
        isinstance(node, ast.Call) and ast.unparse(node.func) in _STARTS
        for node in ast.walk(function)
    )


def _ends_it_after_any_error(function: ast.AST) -> bool:
    return any(
        isinstance(node, ast.ExceptHandler)
        and node.type is not None
        and ast.unparse(node.type) == "BaseException"
        and any(word in ast.unparse(node) for word in (".kill()", "_kill_"))
        for node in ast.walk(function)
    )


def test_whoever_starts_a_process_ends_it_after_any_error() -> None:
    source = Path(pkcs11_check.__file__).parent
    starting, not_ending = set(), set()
    for path in source.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef) and _starts_a_process(node):
                name = f"{path.relative_to(source).as_posix()}:{node.name}"
                starting.add(name)
                if not _ends_it_after_any_error(node):
                    not_ending.add(name)

    assert len(starting) >= 9, "the search finds no processes any more"
    assert not_ending == set(_ENDED_ELSEWHERE)
