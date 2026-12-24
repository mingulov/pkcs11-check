"""Print the stacks of a test that is about to reach its own time limit.

A hanging test must show where it hangs in the CI log. pytest-timeout alone does not do that
everywhere: under xdist its thread method (Windows) writes to the worker's discarded output
and ends the process, and its signal method (Linux, macOS) cannot report while the main
thread does not return from a native call.

``faulthandler_timeout`` did print it, but its watchdog reads the frames without the GIL, so
it can crash an interpreter that is busy rather than hanging. The timer here is a Python
thread: it holds the GIL while it reads. So a hang inside native code that keeps the GIL
prints nothing.
"""

from __future__ import annotations

import os
import sys
import threading
import traceback
from collections.abc import Generator

import pytest

_OUTPUT: pytest.StashKey[int] = pytest.StashKey()
_BEFORE_LIMIT = 5.0  # seconds


def format_stacks() -> str:
    """The stack of every other thread, read while holding the GIL."""
    names = {thread.ident: thread.name for thread in threading.enumerate()}
    return "".join(
        f"Thread {names.get(ident, '?')} ({ident}), most recent call last:\n"
        + "".join(traceback.format_stack(frame))
        for ident, frame in sys._current_frames().items()
        if ident != threading.get_ident()
    )


def time_limit(item: pytest.Item) -> float | None:
    """The limit that pytest-timeout applies to this test: marker, option, variable, ini."""
    try:
        ini = item.config.getini("timeout")
    except ValueError:  # pytest-timeout is not loaded: nothing limits the test
        return None
    marker = item.get_closest_marker("timeout")
    value: object = None
    if marker is not None:
        value = marker.args[0] if marker.args else marker.kwargs.get("timeout")
    if value is None:
        value = item.config.getoption("timeout", None)
    if value is None:
        value = os.environ.get("PYTEST_TIMEOUT") or ini or None
    limit = float(str(value)) if value is not None else 0.0
    return limit if limit > 0 else None


def dump_after(limit: float) -> float:
    return limit - min(_BEFORE_LIMIT, limit / 5)


def _dump(output: int, nodeid: str, limit: float) -> None:
    text = f"\n+++ {nodeid} is near its time limit of {limit:g} s +++\n{format_stacks()}+++\n"
    data = text.encode("utf-8", errors="replace")
    while data:
        data = data[os.write(output, data) :]


@pytest.hookimpl(specname="pytest_configure")
def pytest_configure_stack_dump(config: pytest.Config) -> None:
    # A copy of the real stderr: capture and xdist replace sys.stderr later.
    try:
        descriptor = sys.stderr.fileno()
        if descriptor < 0:
            raise ValueError(descriptor)
    except (AttributeError, ValueError, OSError):
        assert sys.__stderr__ is not None
        descriptor = sys.__stderr__.fileno()
    config.stash[_OUTPUT] = os.dup(descriptor)


@pytest.hookimpl(specname="pytest_unconfigure")
def pytest_unconfigure_stack_dump(config: pytest.Config) -> None:
    if _OUTPUT in config.stash:
        os.close(config.stash[_OUTPUT])
        del config.stash[_OUTPUT]


@pytest.hookimpl(wrapper=True, tryfirst=True, specname="pytest_runtest_protocol")
def pytest_runtest_protocol_stack_dump(item: pytest.Item) -> Generator[None, object, object]:
    limit = time_limit(item)
    if limit is None or _OUTPUT not in item.config.stash:
        return (yield)
    timer = threading.Timer(
        dump_after(limit), _dump, (item.config.stash[_OUTPUT], item.nodeid, limit)
    )
    timer.daemon = True
    timer.start()
    try:
        return (yield)
    finally:
        timer.cancel()
        timer.join()
