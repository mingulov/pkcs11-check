"""Fail a parallel run that lost a worker, even when every test had already reported.

xdist fails the test a dead worker was running. When the worker dies later, while its
session shuts down, xdist prints "node down" and the controller still exits 0. A serial
run fails on the same crash. The hooks are inert without xdist and inside its workers.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from _pytest.terminal import TerminalReporter

_LOST: pytest.StashKey[list[str]] = pytest.StashKey()


@pytest.hookimpl(optionalhook=True, specname="pytest_testnodedown")
def pytest_testnodedown_lost_worker(node: Any, error: object | None) -> None:
    if error:
        node.config.stash.setdefault(_LOST, []).append(f"{node.gateway.id}: {error}")


@pytest.hookimpl(tryfirst=True, specname="pytest_sessionfinish")
def pytest_sessionfinish_lost_worker(session: pytest.Session) -> None:
    if session.config.stash.get(_LOST, []) and session.exitstatus == pytest.ExitCode.OK:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.hookimpl(specname="pytest_terminal_summary")
def pytest_terminal_summary_lost_worker(
    terminalreporter: TerminalReporter, config: pytest.Config
) -> None:
    for detail in config.stash.get(_LOST, []):
        terminalreporter.write_line(f"lost test worker {detail}", red=True)
