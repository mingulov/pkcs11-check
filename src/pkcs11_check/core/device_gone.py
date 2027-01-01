"""The device that stopped answering, for all test processes of a run.

A module can lose its device for some seconds, for example while a daemon restarts, so a test
that cannot open a session waits for it (``fixtures._open_or_reinit``). If the whole wait was
in vain, each later test tries only once: thousands of tests would otherwise wait as long, one
after the other. A session that opens ends this, and the next loss gets the whole wait again.

The test processes of one target run one after the other. They share a small file, which exists
only after a loss: a line for each test that could not open a session, and one when the device
was back. A run without isolation has one process and needs no file.
"""

from __future__ import annotations

import contextlib
import json
import os
import time
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from rich.console import Console

DEVICE_GONE_ENV = "PKCS11_CHECK_DEVICE_GONE_FILE"

#: Instead of a file, for a run in one process.
ONE_PROCESS = "one-process"


class _Device:
    def __init__(self) -> None:
        self.path: Path | None = None
        self.in_a_run = False
        self.gone = False
        self.events: list[dict[str, Any]] = []
        self.limit: float | None = None


_device = _Device()


def begin() -> None:
    """Take over what earlier processes saw. Processes of the tests do not inherit the file."""
    raw = os.environ.pop(DEVICE_GONE_ENV, "")
    _device.path = Path(raw) if raw not in ("", ONE_PROCESS) else None
    _device.in_a_run = bool(raw)
    _device.events = read_events(_device.path) if _device.path else []
    _device.gone = bool(_device.events) and "back" not in _device.events[-1]


def end() -> list[dict[str, Any]]:
    """End a run in one process: return what it saw, and forget it."""
    events = _device.events
    os.environ.pop(DEVICE_GONE_ENV, None)
    begin()
    return events


def is_gone() -> bool:
    """Whether a whole wait was in vain and no session has opened since."""
    return _device.gone


def note_time_limit(seconds: float | None) -> None:
    """The test that starts now may take so long; None or 0 for no limit."""
    _device.limit = time.monotonic() + seconds if seconds else None


def longest_wait(usual: float) -> float:
    """How long a test may wait for the device: at most half of the time that it has left.

    A wait that the time limit cuts off would look like a test that hangs, one after the other.
    """
    if _device.limit is None:
        return usual
    return max(0.0, min(usual, (_device.limit - time.monotonic()) / 2))


def note_wait_in_vain() -> None:
    """Remember it, in a run."""
    _device.gone = _device.in_a_run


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
    _device.events.append(event)
    if _device.path is None:
        return
    with contextlib.suppress(OSError), _device.path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")


def read_events(path: Path) -> list[dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return []
    events = []
    for line in text.splitlines():
        with contextlib.suppress(ValueError):  # the process can have died while it wrote
            events.append(json.loads(line))
    return [event for event in events if isinstance(event, dict) and "time" in event]


def describe(losses: Iterable[tuple[str, list[dict[str, Any]]]]) -> list[str]:
    """Say at the end of a run, for each worker, since when its device was gone."""
    texts = []
    for worker, events in losses:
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


def print_losses(console: Console, losses: Iterable[tuple[str, list[dict[str, Any]]]]) -> None:
    from rich.markup import escape  # a test process has no console to write to

    for text in describe(losses):
        console.print(f"[red]DEVICE GONE[/red] {escape(text)}", highlight=False, soft_wrap=True)


def _clock(event: dict[str, Any]) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event["time"]))
