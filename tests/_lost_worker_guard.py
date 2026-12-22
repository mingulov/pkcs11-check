"""Fail a parallel run that lost a worker, even when every test had already reported.

xdist fails the test a dead worker was running. Everything later is lost: a worker that
dies while its session shuts down only prints "node down", one that dies after reporting
itself finished prints nothing, and an exception in a closing hook never leaves the
worker. The controller then exits 0 where a serial run fails.

So a worker turns an exception in a closing hook into its own abnormal exit, and the
controller checks the exit status of every worker process once all of them have ended.
The hooks are inert without xdist.
"""

from __future__ import annotations

import os
import sys
import traceback
from collections.abc import Generator
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from _pytest.terminal import TerminalReporter

_LOST: pytest.StashKey[list[str]] = pytest.StashKey()
_NODES: pytest.StashKey[list[Any]] = pytest.StashKey()
_CLOSING_HOOK_FAILED = 70


def _is_worker(config: pytest.Config) -> bool:
    return hasattr(config, "workerinput")


@pytest.hookimpl(optionalhook=True, specname="pytest_testnodeready")
def pytest_testnodeready_lost_worker(node: Any) -> None:
    node.config.stash.setdefault(_NODES, []).append(node)


@pytest.hookimpl(optionalhook=True, specname="pytest_testnodedown")
def pytest_testnodedown_lost_worker(node: Any, error: object | None) -> None:
    if error:
        node.config.stash.setdefault(_LOST, []).append(f"{node.gateway.id}: {error}")


def _exit_status(node: Any) -> int | None:
    process = getattr(getattr(node.gateway, "_io", None), "popen", None)
    return None if process is None else process.poll()


@pytest.hookimpl(wrapper=True, trylast=True, specname="pytest_sessionfinish")
def pytest_sessionfinish_lost_worker(session: pytest.Session) -> Generator[None, object, object]:
    """Judge the workers after xdist has ended them and before the summary is printed."""
    result = yield
    lost = session.config.stash.setdefault(_LOST, [])
    for node in session.config.stash.get(_NODES, []):
        status = _exit_status(node)
        if status and not any(entry.startswith(f"{node.gateway.id}:") for entry in lost):
            lost.append(f"{node.gateway.id}: exit status {status} after its last test")
    if lost and session.exitstatus == pytest.ExitCode.OK:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
    return result


@pytest.hookimpl(wrapper=True, tryfirst=True, specname="pytest_sessionfinish")
def pytest_sessionfinish_worker_error(session: pytest.Session) -> Generator[None, object, object]:
    try:
        return (yield)
    except BaseException:
        if _is_worker(session.config):
            _leave_worker()
        raise


@pytest.hookimpl(wrapper=True, tryfirst=True, specname="pytest_unconfigure")
def pytest_unconfigure_worker_error(config: pytest.Config) -> Generator[None, object, object]:
    try:
        return (yield)
    except BaseException:
        if _is_worker(config):
            _leave_worker()
        raise


def _leave_worker() -> None:
    traceback.print_exc(file=sys.__stderr__)
    if sys.__stderr__ is not None:
        sys.__stderr__.flush()
    os._exit(_CLOSING_HOOK_FAILED)


@pytest.hookimpl(specname="pytest_terminal_summary")
def pytest_terminal_summary_lost_worker(
    terminalreporter: TerminalReporter, config: pytest.Config
) -> None:
    for detail in config.stash.get(_LOST, []):
        terminalreporter.write_line(f"lost test worker {detail}", red=True)
