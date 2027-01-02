"""The prepared processes of a run, for the test processes that it starts (see `fork_server`)."""

from __future__ import annotations

import contextvars
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from pkcs11_check.core import fork_server

#: What every test process imports before it reads its test file.
_IN_EACH_TEST_PROCESS = (
    "pytest",
    "pytest_timeout",
    "pkcs11_check.plugin",
    f"{fork_server.IMPORTS_OF}pkcs11_check.testcases.conftest",
)
_SERVERS: contextvars.ContextVar[fork_server.ForkServers | None] = contextvars.ContextVar(
    "pkcs11_check_prepared_processes", default=None
)


@contextmanager
def of_a_run(units: int = 0) -> Iterator[None]:
    """Meanwhile test processes begin with their modules imported, where that is possible.

    Each of the ``units`` of the run needs a process of its own.
    """
    servers = fork_server.ForkServers(_IN_EACH_TEST_PROCESS, units)
    before = _SERVERS.set(servers)
    try:
        yield
    finally:
        _SERVERS.reset(before)
        servers.close()


def start(args: list[str], *, env: dict[str, str], **options: Any) -> subprocess.Popen[Any]:
    """Start a test process as `subprocess.Popen` does."""
    servers = _SERVERS.get()
    # Pytest changes the asserts of the plugins that it finds by itself, when it imports them.
    if not env.get("PYTEST_DISABLE_PLUGIN_AUTOLOAD"):
        servers = None
    server = servers.get(env) if servers is not None else None
    return fork_server.start(server, args, env=env, **options)
