"""A CliRunner whose captured output carries no ANSI escapes and no terminal line wrapping.

CLI tests here assert on message CONTENT ("PKCS#11 preflight error",
'"fingerprint": "abc123"', "0 node-ids matched"), never on presentation. Rich's default
highlighter styles substrings inside those messages -- notably any run of digits -- so
`"PKCS#11 preflight error" in result.output` fails against the actual bytes

    PKCS#\x1b[1;36m11\x1b[0m preflight error

That is not a defect in the CLI: Rich strips styling for a non-tty, so a normal pipe is
unaffected, and a user who exports FORCE_COLOR is asking for colour. It is a defect in an
assertion that compares a plain string against styled output.

A fixture cannot fix this. The CLI's consoles are module-level (`console = Console()` in
each cli/*_cmd.py), so each one's colour system is resolved from the environment at IMPORT
time. Rich re-reads the environment for `is_terminal` afterwards, but the colour system --
which is what decides whether escapes are emitted -- is already fixed, so unsetting
FORCE_COLOR from a fixture that runs after collection changes nothing.

Stripping at the runner boundary keeps every existing assertion working, makes the whole
suite independent of the caller's terminal environment, and means a test added later cannot
reintroduce the trap.

Line wrapping is the same kind of trap. Rich breaks a message at 80 columns when there is no
terminal, so a message that quotes a temporary path wraps at a place that depends on how
deep the temp root is. `"different module" in result.output` then fails under pytest-xdist,
which adds one directory level, and `"..." not in result.output` passes without checking
anything. The runner therefore supplies a width no message reaches. A test about wrapping
sets COLUMNS itself, through `env=` or the environment, and that value wins.

Output that another program reads is the opposite case: JSON, node IDs and identities must
never be wrapped, and only a narrow terminal shows when they are. Tests of such output use
`PIPED`, which keeps the 80 columns a pipe gets.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Any

from rich.console import Console
from typer.testing import CliRunner

# Matches CSI sequences (colour, bold, cursor moves), which is all Rich emits here.
_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

# Wider than any single CLI message, including two quoted paths near the platform limit.
_UNWRAPPED_COLUMNS = "10000"
_PIPED_COLUMNS = "80"


def strip_ansi(text: str) -> str:
    """Return `text` with ANSI CSI escape sequences removed."""
    return _ANSI_CSI.sub("", text)


def _forget_console_widths() -> None:
    """Let every command read COLUMNS again.

    A command is imported when it is first used, and a Rich console keeps the COLUMNS it is
    created with. The first test that ran a command would set the width for all later ones.
    """
    for name, module in list(sys.modules.items()):
        console = getattr(module, "console", None)
        if name.startswith("pkcs11_check.") and isinstance(console, Console):
            console._width = None


class PlainCliRunner(CliRunner):
    """`CliRunner` that removes ANSI escapes and wrapping from the captured streams.

    `Result.output` is derived from `output_bytes`, and `stdout`/`stderr` from their own
    byte attributes, so all three are rewritten to keep them consistent with each other.
    """

    def __init__(self, *, columns: str = _UNWRAPPED_COLUMNS) -> None:
        super().__init__()
        self._columns = columns

    def invoke(self, *args: Any, **kwargs: Any) -> Any:
        env = dict(kwargs.get("env") or {})
        if "COLUMNS" not in os.environ:
            env.setdefault("COLUMNS", self._columns)
        kwargs["env"] = env
        _forget_console_widths()
        result = super().invoke(*args, **kwargs)
        for attribute in ("stdout_bytes", "stderr_bytes", "output_bytes"):
            raw = getattr(result, attribute, None)
            if isinstance(raw, bytes):
                cleaned = strip_ansi(raw.decode("utf-8", "replace")).encode("utf-8")
                object.__setattr__(result, attribute, cleaned)
        return result


PIPED = PlainCliRunner(columns=_PIPED_COLUMNS)
