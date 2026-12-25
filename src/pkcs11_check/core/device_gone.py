"""The device that stopped answering, for all test processes of a run.

A module can lose its device for some seconds, for example while a daemon restarts, so a test
that cannot open a session waits for it (``fixtures._open_or_reinit``). If the whole wait was
in vain, each later test tries only once: thousands of tests would otherwise wait as long, one
after the other. A session that opens ends this, and the next loss gets the whole wait again.

The test processes of one target run one after the other. They share a small file, which exists
only after a loss: a line for each test that could not open a session, and one when the device
was back.
"""

from __future__ import annotations

import contextlib
import json
import os
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape

DEVICE_GONE_ENV = "PKCS11_CHECK_DEVICE_GONE_FILE"


class _Device:
    def __init__(self) -> None:
        self.path: Path | None = None
        self.gone = False


_device = _Device()


def begin() -> None:
    """Take over what earlier processes saw. Processes of the tests do not inherit the file."""
    raw = os.environ.pop(DEVICE_GONE_ENV, "")
    _device.path = Path(raw) if raw else None
    lines = _read(_device.path) if _device.path else []
    _device.gone = bool(lines) and "back" not in lines[-1]


def is_gone() -> bool:
    """Whether a whole wait was in vain and no session has opened since."""
    return _device.gone


def note_wait_in_vain() -> None:
    """Remember it, in a run that has a file for it."""
    _device.gone = _device.path is not None


def note_failed_test(nodeid: str | None, since: float) -> None:
    """Count a test that has tried in vain to open a session since the time ``since``."""
    if _device.gone:
        _write({"test": nodeid or "", "time": since})


def note_open_session() -> None:
    """The device answers (again)."""
    if _device.gone:
        _device.gone = False
        _write({"back": True, "time": time.time()})


def _write(event: dict[str, Any]) -> None:
    assert _device.path is not None
    with contextlib.suppress(OSError), _device.path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")


def _read(path: Path) -> list[dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return []
    events = []
    for line in text.splitlines():
        with contextlib.suppress(ValueError):  # the process can have died while it wrote
            events.append(json.loads(line))
    return [event for event in events if isinstance(event, dict) and "time" in event]


def describe(files: Iterable[tuple[str, Path]]) -> list[str]:
    """Say at the end of a run, for each worker's file, since when its device was gone."""
    texts = []
    for worker, path in files:
        events = _read(path)
        failed = [event for event in events if "test" in event]
        if not failed:
            continue
        first, count = failed[0], len({event["test"] for event in failed})
        number = "1 test" if count == 1 else f"{count} tests"
        text = (
            f"{f'worker {worker}: ' if worker else ''}the device stopped answering at "
            f"{_clock(first)}, in {first['test'] or 'a test without a name'}. {number} could not "
            "open a session; see their errors. "
        )
        if "back" in events[-1]:
            text += f"It answered again at {_clock(events[-1])}."
        else:
            text += "It did not answer again until the end of the run."
        texts.append(text)
    return texts


def print_device_gone(console: Console, files: Iterable[tuple[str, Path]]) -> None:
    for text in describe(files):
        console.print(f"[red]DEVICE GONE[/red] {escape(text)}", highlight=False, soft_wrap=True)


def _clock(event: dict[str, Any]) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event["time"]))
