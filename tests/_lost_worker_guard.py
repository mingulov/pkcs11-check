"""Fail a parallel run that lost a worker, even when every test had already reported.

xdist fails the test a dead worker was running. Everything later is lost: a worker that
dies while its session shuts down only prints "node down", one that dies after reporting
itself finished prints nothing, and an exception in a closing hook never leaves the
worker. The controller then exits 0 where a serial run fails.

So a worker turns an exception in a closing hook into its own abnormal exit, and the
controller checks the exit status of every worker process once all of them have ended.
The traceback travels in a file, because a worker has no usable stderr on Windows. So does
the stack of a worker that takes long to exit after the closing hooks, and an exception that ends
its interpreter. An error in an ``atexit`` callback does not end it and stays silent.
xdist gives a worker 5 seconds to finish and 10 to exit. A large worker on macOS needs up to 6 for
its exit, and more on a busy machine, so the limit for that is longer here. A slower one is lost.
An error in a ``config.add_cleanup`` callback of a worker stays silent. The hooks are
inert without xdist.
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import traceback
from collections.abc import Generator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from tests._stack_dump import format_stacks

if TYPE_CHECKING:
    from _pytest.terminal import TerminalReporter

_LOST: pytest.StashKey[list[str]] = pytest.StashKey()
_NODES: pytest.StashKey[list[Any]] = pytest.StashKey()
_REPORTS: pytest.StashKey[tempfile.TemporaryDirectory[str]] = pytest.StashKey()
_REPORT_FILE = "closing_error_file"
_CLOSING_HOOK_FAILED = 70
_SLOW_EXIT = 4  # seconds
_LAST_EXIT = 60  # seconds; then the controller kills a worker


def _is_worker(config: pytest.Config) -> bool:
    return hasattr(config, "workerinput")


@pytest.hookimpl(optionalhook=True, specname="pytest_configure_node")
def pytest_configure_node_lost_worker(node: Any) -> None:
    stash = node.config.stash
    if _REPORTS not in stash:
        stash[_REPORTS] = tempfile.TemporaryDirectory(
            prefix="pkcs11-check-workers-",
            ignore_cleanup_errors=True,  # Windows: a killed worker can still hold its file
        )
    node.workerinput[_REPORT_FILE] = str(Path(stash[_REPORTS].name) / node.gateway.id)


@pytest.hookimpl(optionalhook=True, specname="pytest_testnodeready")
def pytest_testnodeready_lost_worker(node: Any) -> None:
    node.nodemanager.EXIT_TIMEOUT = _LAST_EXIT
    node.config.stash.setdefault(_NODES, []).append(node)


@pytest.hookimpl(optionalhook=True, specname="pytest_testnodedown")
def pytest_testnodedown_lost_worker(node: Any, error: object | None) -> None:
    if error:
        node.config.stash.setdefault(_LOST, []).append(f"{node.gateway.id}: {error}")


def _closing_error(node: Any) -> str:
    report = Path(node.workerinput[_REPORT_FILE])
    return "\n" + report.read_text(encoding="utf-8") if report.exists() else ""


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
            detail = f"exit status {status} after its last test{_closing_error(node)}"
            lost.append(f"{node.gateway.id}: {detail}")
    if (reports := session.config.stash.get(_REPORTS, None)) is not None:
        reports.cleanup()
    if lost and session.exitstatus == pytest.ExitCode.OK:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
    return result


@pytest.hookimpl(wrapper=True, tryfirst=True, specname="pytest_sessionfinish")
def pytest_sessionfinish_worker_error(session: pytest.Session) -> Generator[None, object, object]:
    try:
        return (yield)
    except BaseException:
        if _is_worker(session.config):
            _leave_worker(session.config)
        raise


@pytest.hookimpl(wrapper=True, tryfirst=True, specname="pytest_unconfigure")
def pytest_unconfigure_worker_error(config: pytest.Config) -> Generator[None, object, object]:
    try:
        result = yield
    except BaseException:
        if _is_worker(config):
            _leave_worker(config)
        raise
    if _is_worker(config):
        _explain_a_bad_exit(config)
    return result


def _explain_a_bad_exit(config: Any) -> None:
    """Keep what goes wrong between the last closing hook and the end of the process."""
    report = Path(config.workerinput[_REPORT_FILE]).open("w", encoding="utf-8")  # noqa: SIM115

    def write(kind: type[BaseException], error: BaseException, trace: Any) -> None:
        traceback.print_exception(kind, error, trace, file=report)
        report.flush()

    def slow() -> None:
        report.write(f"still running {_SLOW_EXIT} s after the closing hooks:\n{format_stacks()}")
        report.flush()

    sys.excepthook = write
    # A Python thread holds the GIL while it reads the frames; the watchdog of faulthandler
    # does not, and can crash a worker that would have ended well. A daemon thread no longer
    # runs once the interpreter is finalizing, so a hang there prints nothing.
    timer = threading.Timer(_SLOW_EXIT, slow)
    timer.daemon = True
    timer.start()


def _leave_worker(config: Any) -> None:
    try:
        Path(config.workerinput[_REPORT_FILE]).write_text(traceback.format_exc(), encoding="utf-8")
    finally:
        os._exit(_CLOSING_HOOK_FAILED)


@pytest.hookimpl(specname="pytest_terminal_summary")
def pytest_terminal_summary_lost_worker(
    terminalreporter: TerminalReporter, config: pytest.Config
) -> None:
    for detail in config.stash.get(_LOST, []):
        terminalreporter.write_line(f"lost test worker {detail}", red=True)
