"""How the tests of a file run in a process of their own, for plugin.py."""

from __future__ import annotations

import contextlib
import os
import time
from collections.abc import Iterator

import pytest

from pkcs11_check._plugin_state import UNIT_CHILD_ENV

#: So often, in seconds, the parent gets what the terminal reporter wrote while tests run.
_OUTPUT_EVERY = 0.25


@contextlib.contextmanager
def _output_in_portions(config: pytest.Config) -> Iterator[None]:
    """pytest sends each dot by itself, and each one wakes the process that reads them."""
    writer = getattr(config.pluginmanager.get_plugin("terminalreporter"), "_tw", None)
    if writer is None or config.getoption("capture") == "no":  # what tests print is between them
        yield
        return
    send, sent = writer.flush, 0.0

    def flush() -> None:
        nonlocal sent
        if (now := time.monotonic()) - sent >= _OUTPUT_EVERY:
            sent = now
            send()

    writer.flush = flush
    try:
        yield
    finally:
        del writer.flush
        send()


@pytest.hookimpl(specname="pytest_runtestloop", tryfirst=True)
def pytest_runtestloop_of_our_tests(session: pytest.Session) -> bool | None:
    """Run the tests in our own loop, or leave them to the one of pytest."""
    from pkcs11_check import _test_loop

    if not os.environ.get(UNIT_CHILD_ENV) or not _test_loop.usable(session):
        return None
    _test_loop.TestLoop(session).run()
    return True
