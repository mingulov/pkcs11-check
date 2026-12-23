"""What a test process was doing when it ended early.

The report log gets the first record of a test when its setup has finished, so a process that
dies in a setup leaves no word about it there. The process therefore keeps a small file beside
the log with the running test and whether it has begun to load the module. It removes the file
when pytest ends normally. For a process that did not get that far, the parent turns the file
into a ``ProcessCutOff`` record at the end of the log.
"""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

PROGRESS_ENV = "PKCS11_CHECK_PROGRESS_FILE"

#: Report record of a process that ended early. ``nodeid`` is the test that was running, if one
#: was; ``module_loaded`` says that the process had begun to load the module.
CUT_OFF_TYPE = "ProcessCutOff"


class _Progress:
    """The file of this process; nothing is written before :func:`begin`."""

    def __init__(self) -> None:
        self.path: Path | None = None
        self.fd: int | None = None
        self.state: dict[str, Any] = {}

    def save(self, **change: Any) -> None:
        if self.fd is None:
            return
        self.state.update(change)
        line = (json.dumps(self.state) + "\n").encode()
        # No sync: the file has to survive the process, not the machine.
        with contextlib.suppress(OSError):
            os.lseek(self.fd, 0, os.SEEK_SET)
            os.write(self.fd, line)
            os.ftruncate(self.fd, len(line))


_progress = _Progress()


def progress_file_for(report_path: Path) -> Path:
    """Return the progress file of the process that writes this report log."""
    return Path(f"{report_path}.progress")


def begin() -> None:
    """Start the file that the parent asked for. Processes of the tests do not inherit it."""
    raw = os.environ.pop(PROGRESS_ENV, "")
    if not raw:
        return
    end()
    with contextlib.suppress(OSError):
        _progress.fd = os.open(raw, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        _progress.path = Path(raw)
        _progress.state = {"nodeid": None, "module_loaded": False}


def note_test(nodeid: str | None) -> None:
    """Say which test is running now."""
    _progress.save(nodeid=nodeid)


def note_module_load() -> None:
    """Say that the module gets control from here on. Call it before the library is loaded."""
    _progress.save(module_loaded=True)


def end() -> None:
    """Remove the file: pytest has ended normally."""
    if _progress.fd is None or _progress.path is None:
        return
    with contextlib.suppress(OSError):
        os.close(_progress.fd)
    with contextlib.suppress(OSError):
        _progress.path.unlink(missing_ok=True)
    _progress.fd = _progress.path = None


def settle(report_path: Path) -> None:
    """Parent side, after the process has ended: move what the file says into the report log."""
    path = progress_file_for(report_path)
    try:
        state = json.loads(path.read_bytes().split(b"\n", 1)[0])
    except (OSError, ValueError):
        state = None
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)
    if not isinstance(state, dict):
        return
    record: dict[str, Any] = {
        "$report_type": CUT_OFF_TYPE,
        "module_loaded": state.get("module_loaded") is True,
    }
    nodeid = state.get("nodeid")
    if isinstance(nodeid, str) and nodeid:
        record["nodeid"] = nodeid
    with contextlib.suppress(OSError), report_path.open("a+b") as log:
        # The process can have died in the middle of a line.
        if log.seek(0, os.SEEK_END):
            log.seek(-1, os.SEEK_END)
            if log.read(1) != b"\n":
                log.write(b"\n")
        log.write((json.dumps(record) + "\n").encode())


def is_started_test(record: Mapping[str, Any]) -> bool:
    """Whether a report record shows that its ``nodeid`` had started."""
    return record.get("$report_type") == "TestReport" or (
        record.get("$report_type") == CUT_OFF_TYPE and "nodeid" in record
    )
