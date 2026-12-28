"""Run a command from the user's own settings: no shell, a time limit, and no secrets.

What the command prints is not kept, because it may name what the user wants to keep private.
A process that it leaves running after it ended well stays: it may be a service that the
command had to start. If the time is over, everything that it started is ended.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping, Sequence

from pkcs11_check.core.time_factor import stretched


def limit_seconds() -> int:
    """Long enough to stop or start a service."""
    return stretched(30)


def without_secrets(env: Mapping[str, str], *, keep: str = "") -> dict[str, str]:
    """The environment without PINs and keys, and without the variables of a probe process.

    ``keep`` is the one secret that a command needs. The settings accept each name in lower
    case too.
    """

    def goes_on(name: str) -> bool:
        secret = name.startswith("P11TEST_") and name.endswith(("PIN", "KEY_VALUE"))
        return name == keep or not (secret or name.startswith("_P11CHECK_"))

    return {name: value for name, value in env.items() if goes_on(name.upper())}


def run_operator_command(argv: Sequence[str], *, seconds: float | None = None) -> str | None:
    """Run ``argv``. None if it ended with exit code 0, and otherwise what went wrong."""
    try:
        process = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=without_secrets(os.environ),
            start_new_session=True,
        )
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "strerror", None) or type(exc).__name__
        return f"the command could not be started: {reason}"
    limit = limit_seconds() if seconds is None else seconds
    try:
        code = process.wait(timeout=limit)
    except BaseException as exc:
        from pkcs11_check.core.file_runner import _kill_process_tree

        _kill_process_tree(process)
        process.wait()
        if not isinstance(exc, subprocess.TimeoutExpired):
            raise
        return f"the command did not end within {limit:g} s and was ended"
    return None if code == 0 else f"the command ended with exit code {code}"
