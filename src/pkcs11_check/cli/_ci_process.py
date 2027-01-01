"""The processes of `ci`, one after the other: their output as it comes, and what a signal does."""

from __future__ import annotations

import contextlib
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Collection, Iterator, Mapping, Sequence
from types import FrameType
from typing import IO, BinaryIO

from pkcs11_check.cli import _supervise
from pkcs11_check.core._secrets import HideInParts, Secret, hide_pins
from pkcs11_check.core.file_runner import _kill_process_tree
from pkcs11_check.core.time_factor import stretched

#: So much of the output of a process is kept for the message about its failure.
_TAIL_BYTES = 8192
#: A service that a process left behind can hold its output open. Nobody waits longer for it.
_GRACE_SECONDS = 5


class _CommandsOff:
    """Puts a space into what a CI service would obey, in output that comes in parts.

    GitHub obeys a line that begins with two colons, and GitHub and Azure ``##[`` or ``##vso[``
    anywhere. A module can print such words, for example in the name of a token.
    """

    _COMMAND = re.compile(rb"#(?=#[\[vV])|[\r\n][^!-~\r\n]*:(?=:)")
    _BEGIN = re.compile(rb"##?\Z|(?<=[^!-~]):\Z")
    _EMPTY_LINE = re.compile(rb"[\r\n][^!-~\r\n]*\Z")

    def __init__(self) -> None:
        self._held = b""
        #: One byte for the line so far: a line break, or a letter if it has visible text.
        self._before = b"\n"

    def feed(self, part: bytes) -> bytes:
        """What to show now. Only the first half of such a word waits for the next part."""
        data = self._before + self._held + part
        begin = self._BEGIN.search(data)
        cut = begin.start() if begin else len(data)
        self._held, data = data[cut:], data[:cut]
        self._before = b"\n" if self._EMPTY_LINE.search(data) else b"x"
        return self._COMMAND.sub(rb"\g<0> ", data)[1:]

    def finish(self) -> bytes:
        return self._held


def one_line(text: str, secrets: Collection[Secret]) -> str:
    """A message of `ci` itself, and never a command: it can have the name of a token or a build."""
    shown = "".join(one if one.isprintable() else " " for one in hide_pins(text, secrets))
    return re.sub("#(?=#)", "# ", shown)


class Processes:
    """Runs one process at a time, shows its output and hands a signal on to it.

    The first signal lets the process write its results. Later processes do not start. A second
    signal ends the process and all that it started. ``stopped_by`` is the name of the first.
    """

    def __init__(self, log: BinaryIO, secrets: Collection[Secret]) -> None:
        self.stopped_by = ""
        self._secrets = secrets
        self._sinks: list[IO[bytes]] = [log]
        with contextlib.suppress(AttributeError):  # a caller in Python can have replaced it
            self._sinks.append(sys.stdout.buffer)
        self._process: subprocess.Popen[bytes] | None = None
        self._first_signal = 0.0
        self._told = False
        self._tail = bytearray()

    def say(self, text: str) -> None:
        """Show a line of `ci` itself, in the order of the output of its processes."""
        with contextlib.suppress(OSError, ValueError):
            sys.stdout.flush()
        self._show(f"{one_line(text, self._secrets)}\n".encode())

    def run(self, arguments: Sequence[str], environment: Mapping[str, str]) -> int:
        """Run ``pkcs11-check`` with ``arguments`` to its end and return its exit code."""
        self._tail.clear()
        self._told = False
        self._process = process = subprocess.Popen(
            [*_supervise.program("-u"), *arguments],
            env=dict(environment),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            # A terminal would give Ctrl-C to both, and the process would get it twice.
            start_new_session=sys.platform != "win32",
        )
        try:
            reader = threading.Thread(target=self._read, args=(process.stdout,), daemon=True)
            reader.start()
            if self.stopped_by:  # the signal came while the process was made
                self._hand_on(getattr(signal, self.stopped_by))
            while process.returncode is None:
                # Without a limit, Windows runs no handler until the process has ended.
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=1 if sys.platform == "win32" else None)
        except BaseException:
            _kill_with_children(process)
            process.wait()
            raise
        finally:
            self._process = None
        reader.join(stretched(_GRACE_SECONDS))
        return process.returncode

    def last_error(self) -> str:
        """What the process said last about a fault, in one line."""
        text = self._tail.decode("utf-8", "replace").replace("\r", "\n")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        errors = [line for line in lines if line.startswith("Error: ")]
        return (errors or lines or [""])[-1].removeprefix("Error: ")

    @contextlib.contextmanager
    def signals(self) -> Iterator[None]:
        """Take the signals that end a program, until the decision is written."""
        names = ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK")  # the last is Ctrl-Break of Windows
        numbers = [getattr(signal, name) for name in names if hasattr(signal, name)]
        before = {
            number: signal.signal(number, self._take)
            for number in numbers
            if signal.getsignal(number) != signal.SIG_IGN  # `nohup`, or a shell with `&`
        }
        try:
            yield
        finally:
            for number, handler in before.items():
                signal.signal(number, handler)

    def _take(self, number: int, _frame: FrameType | None) -> None:
        now = time.monotonic()
        if not self.stopped_by:
            self.stopped_by, self._first_signal = signal.Signals(number).name, now
            self._hand_on(number)
        elif now - self._first_signal < _supervise.ONE_INTERRUPT_S:
            return  # the same one, which a wrapper sent as well
        elif self._process is not None:
            _kill_with_children(self._process)
        else:
            signal.signal(number, signal.SIG_DFL)
            signal.raise_signal(number)

    def _hand_on(self, number: int) -> None:
        # Windows gives Ctrl-C to both, and has nothing else that a process could answer.
        if self._process is not None and not self._told and sys.platform != "win32":
            self._told = True
            self._process.send_signal(number)

    def _read(self, stream: IO[bytes]) -> None:
        hider, commands = HideInParts(self._secrets), _CommandsOff()
        read = getattr(stream, "read1", stream.read)
        with contextlib.suppress(OSError, ValueError), stream:
            while part := read(65536):
                self._show(commands.feed(hider.feed(part)))
        self._show(commands.feed(hider.finish()) + commands.finish())

    def _show(self, data: bytes) -> None:
        self._tail += data
        del self._tail[:-_TAIL_BYTES]
        for sink in tuple(self._sinks):
            try:
                sink.write(data)
                sink.flush()
            except (OSError, ValueError):  # a full disk, or nobody reads any more
                self._sinks.remove(sink)


def _kill_with_children(process: subprocess.Popen[bytes]) -> None:
    """End a process and all below it: a test process has a session of its own."""
    below = _supervise.started_by(process.pid)
    _kill_process_tree(process)
    for pid in below:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
