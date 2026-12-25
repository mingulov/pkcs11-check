"""Shared constrained CLI option types.

Annotating a ``typer.Option`` with one of these aliases makes typer validate
the value as a Choice at parse time: a typo is a usage error (exit 2 with
"Invalid value") instead of a downstream failure. ``Literal`` (rather than
``Enum``) keeps the received value a plain ``str``, so no call site changes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

# Must stay in sync with SUPPORTED_INTERFACES in core/loader.py; guarded by
# tests/test_cli_choices.py::TestInterfaceChoiceDrift.
InterfaceChoice = Literal["auto", "2.40", "3.0", "3.1", "3.2"]

LogLevelChoice = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]

# test --output. The same values as the setting `output` in config.py.
ReportChoice = Literal["rich", "json", "junit"]

# fetch-data --status output: human report vs machine-readable JSON.
StatusOutputChoice = Literal["rich", "json"]


def absolute_path(path: Path | None) -> Path | None:
    """Callback of every ``--module`` option: all later steps load the file that was named.

    The system loader looks for a bare file name in its own folders, so a relative path
    could load another module, which would then get the PIN. Links stay as they are.
    """
    return None if path is None else path.absolute()


def slow_selection_conflict(*, skip_slow: bool, only_slow: bool) -> str | None:
    """Preserve each command's failure precedence, not conflicting slow filters."""
    if skip_slow and only_slow:
        return "--skip-slow and --only-slow are mutually exclusive"
    return None
