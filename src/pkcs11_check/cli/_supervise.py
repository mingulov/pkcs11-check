"""A second process for ``--isolation none``, so that the module cannot decide the exit code.

Without isolation the tests run in the process of the command. A module that crashes or calls
``exit(0)`` there ends the command itself, and nothing in that process can still report it. The
command therefore starts itself again: the second process does the run, and the first one only
waits. It passes on the exit code when the run came to its end, and reports the end of the
process as a finding when it did not.

Only the ``pkcs11-check`` program does this. A caller of the Python functions stays in one process.
"""

from __future__ import annotations

import codecs
import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

RUN_ENV = "PKCS11_CHECK_SUPERVISED_RUN"

# The first process makes the empty file ``running``. The run renames it to ``exit-<code>`` when
# it ends by itself: a new name needs no free space, so a full disk does not look like a crash.
_RUNNING, _EXIT, _HANDOFF = "running", "exit-", "run.json"
_TESTS = "tests.json"


class _Role:
    """What this process is: the one that waits (or may become it), the run, or neither."""

    program = False
    folder: Path | None = None


def run_main(app: Callable[[], Any]) -> None:
    """Call the command line program, and in the run process note its exit code."""
    raw = os.environ.pop(RUN_ENV, "")  # not for the processes that the run starts
    if isinstance(sys.stdout, io.TextIOWrapper) and _can_refuse(sys.stdout):
        # A path can contain bytes that are not UTF-8, and the C locale can have no character
        # for our marks. ``stderr`` is like this by default.
        sys.stdout.reconfigure(errors="backslashreplace")
    if not raw:
        _Role.program = True
        with _stopped_like_ctrl_c():
            _call(app)
        return
    _Role.folder = folder = Path(raw)
    _end_with_parent()
    _take_one_interrupt()
    code = 1
    try:
        _call(app)
        code = 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else int(exc.code is not None)
        raise
    finally:
        with contextlib.suppress(OSError):
            (folder / _RUNNING).rename(folder / f"{_EXIT}{code}")


def _can_refuse(stream: io.TextIOWrapper) -> bool:
    """Whether some text ends in an error on this stream instead of an escape."""
    if stream.errors == "surrogateescape":  # only gives back the bytes of a path
        return codecs.lookup(stream.encoding).name != "utf-8"
    return stream.errors == "strict"


def _call(app: Callable[[], Any]) -> None:
    """Call the program. An error of the operating system ends it with its reason, not a traceback.

    A full disk or a missing permission is nothing that a reader of our code could explain. The
    notes of the error say what it means for the run.
    """
    try:
        app()
    except OSError as exc:
        from rich.console import Console

        console = Console(stderr=True)
        with contextlib.suppress(OSError):  # it can be this output that is gone
            for line in (f"Error: {exc}", *getattr(exc, "__notes__", ())):
                console.print(line, markup=False, highlight=False, soft_wrap=True)
        raise SystemExit(1) from None
    except Exception as exc:
        # Preserve the traceback. Exit codes and module crashes never pass through here.
        exc.add_note(
            "Unexpected CLI error. Run 'pkcs11-check feedback' for reporting instructions."
        )
        raise


@contextlib.contextmanager
def _stopped_like_ctrl_c() -> Iterator[None]:
    """Let SIGTERM and SIGHUP stop the command in the same orderly way as Ctrl-C.

    They would end only this process, and a test process that hangs in the module would stay.
    Afterwards the command ends by that signal, as a process without a handler does.
    """
    received: list[int] = []

    def stop(number: int, _frame: Any) -> None:
        if not received:
            received.append(number)
            raise KeyboardInterrupt

    for name in () if sys.platform == "win32" else ("SIGTERM", "SIGHUP"):
        number = getattr(signal, name)
        if signal.getsignal(number) == signal.SIG_DFL:  # ``nohup`` ignores SIGHUP
            signal.signal(number, stop)
    try:
        yield
    finally:
        if received:
            for stream in (sys.stdout, sys.stderr):
                with contextlib.suppress(OSError, ValueError):
                    stream.flush()
            signal.signal(received[0], signal.SIG_DFL)
            os.kill(os.getpid(), received[0])


def can_supervise() -> bool:
    """Whether this process is the program itself and has not started the run yet."""
    return _Role.program


def is_run() -> bool:
    """Whether another process waits for this one."""
    return _Role.folder is not None


def hand_off(facts: Mapping[str, Any]) -> None:
    """Tell the waiting process what it needs to finish the reports of this run."""
    if _Role.folder is not None:
        path = _Role.folder / _HANDOFF
        path.write_text(json.dumps(facts, default=str), encoding="utf-8")


def hand_off_tests(names: list[str]) -> None:
    """Tell the waiting process which tests there are: it names those without a result."""
    if _Role.folder is not None:
        with contextlib.suppress(OSError):  # the end of the run then has no number
            (_Role.folder / _TESTS).write_text(json.dumps(names), encoding="utf-8")


def program(*options: str) -> list[str]:
    """How to start this program again, with ``options`` for Python."""
    # As the interpreter was started: only ``python -m`` puts the current folder first.
    safe = [] if sys.path[0] in ("", os.getcwd()) else ["-P"]
    return [sys.executable, *options, *safe, "-m", "pkcs11_check"]


def supervise(finish: Callable[[dict[str, Any], int | None], int]) -> int:
    """Do the command in a second process and return its exit code.

    ``finish(facts, returncode)`` reports a run whose process ended early; the code is ``None``
    when a signal to this process, or Ctrl-C, stopped it. ``facts["planned"]`` is the exit code
    that the run chose, or ``None`` if it was cut off, and ``facts["raised"]`` says that an error
    came out of pytest, for example because the report log could not be written.
    """
    with tempfile.TemporaryDirectory(prefix="pkcs11-check-run-") as raw:
        Path(raw, _RUNNING).touch()
        process = subprocess.Popen(
            [*program(), *sys.argv[1:]],
            env={**os.environ, RUN_ENV: raw},
            close_fds=False,  # a shell gives ``<(...)`` to the command as an open file
        )
        stopped_by, interrupted, killed = _wait(process)
        returncode = process.returncode
        # An ordinary exit after Ctrl-C is the answer to it, not a decision of the module.
        stopped = (
            stopped_by is not None
            or killed
            or (interrupted and _is_answer_to_interrupt(returncode))
        )
        planned = None
        for path in Path(raw).glob(f"{_EXIT}*"):
            planned = int(path.name.removeprefix(_EXIT))
        facts: dict[str, Any] = {}
        with contextlib.suppress(OSError, ValueError):
            facts = json.loads(Path(raw, _HANDOFF).read_text(encoding="utf-8"))
            facts["tests"] = json.loads(Path(raw, _TESTS).read_text(encoding="utf-8"))
        # The run removes its report log itself, but leaves it here when pytest raised an error.
        log = facts.get("report_log")
        raised = (
            planned is not None
            and log is not None
            and not facts.get("reported")
            and Path(log).exists()
        )
        if stopped_by is None and planned is not None and returncode == planned and not raised:
            return planned
        code = finish(
            {**facts, "planned": planned, "raised": raised}, None if stopped else returncode
        )
    if stopped_by is not None:
        # End as a process without a handler would.
        signal.signal(stopped_by, signal.SIG_DFL)
        os.kill(os.getpid(), stopped_by)
    return code


def _is_answer_to_interrupt(returncode: int) -> bool:
    control_c_exit = 0xC000013A  # Windows
    return returncode in (-signal.SIGINT, control_c_exit) or 0 <= returncode < 256


def _wait(process: subprocess.Popen[bytes]) -> tuple[int | None, bool, bool]:
    """Wait for the run and pass on signals.

    Return the signal that was sent to end it, whether there was a Ctrl-C, and whether it took a
    second one: Python cannot react to the first while a call of the module does not return, so
    the second ends the process.
    """
    stopped_by: list[int] = []
    interrupts: list[float] = []
    killed: list[bool] = []
    below: list[int] = []

    def pass_on(number: int, _frame: Any) -> None:
        if number == signal.SIGINT:
            now = time.monotonic()
            if interrupts and now - interrupts[0] >= ONE_INTERRUPT_S:
                killed.append(True)
                below.extend(started_by(process.pid))
                process.kill()
                return
            if not interrupts:
                with contextlib.suppress(OSError):
                    os.write(2, b"\nInterrupted. Press Ctrl+C again to end a call that hangs.\n")
            interrupts.append(now)
        else:
            stopped_by.append(number)
            below.extend(started_by(process.pid))
        if sys.platform != "win32":  # Windows gives Ctrl-C to both processes
            process.send_signal(number)

    names = ("SIGINT",) if sys.platform == "win32" else ("SIGINT", "SIGTERM", "SIGHUP")
    previous = {}
    for name in names:
        number = getattr(signal, name)
        if signal.getsignal(number) != signal.SIG_IGN:
            previous[number] = signal.signal(number, pass_on)
    try:
        if sys.platform != "win32":
            process.wait()
        while process.returncode is None:
            # Without a limit, Windows runs no handler until the process has ended.
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=1)
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
    # A run that still reached its end was not stopped by the signal.
    ended = bool(stopped_by) and process.returncode == -stopped_by[0]
    if sys.platform != "win32" and (ended or killed):
        # A probe that hangs in the module would keep its session on the token.
        for pid in below:
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)
    return stopped_by[0] if ended else None, bool(interrupts), bool(killed)


def started_by(pid: int) -> list[int]:
    """The processes that ``pid`` started, and those that they started."""
    if sys.platform == "win32":
        return []
    parents: dict[int, int] = {}
    for stat in Path("/proc").glob("[0-9]*/stat"):
        with contextlib.suppress(OSError, ValueError, IndexError):  # it ended just now
            parents[int(stat.parent.name)] = int(stat.read_bytes().rpartition(b")")[2].split()[1])
    if not parents:  # macOS
        from pkcs11_check.core.time_factor import stretched

        with contextlib.suppress(OSError, ValueError, subprocess.SubprocessError):
            command = ["ps", "-A", "-o", "pid=,ppid="]
            done = subprocess.run(command, capture_output=True, timeout=stretched(5), check=False)
            numbers = [int(each) for each in done.stdout.split()]
            parents = dict(zip(numbers[::2], numbers[1::2], strict=True))
    found = [pid]
    for each in found:  # it grows
        found += [child for child, parent in parents.items() if parent == each]
    return found[1:]


#: Two interrupts in this time are one Ctrl-C that arrived twice.
ONE_INTERRUPT_S = 1.0


def _take_one_interrupt() -> None:
    """Take one Ctrl-C once: the terminal and the waiting process both send it."""
    if signal.getsignal(signal.SIGINT) == signal.SIG_IGN:
        return
    last = [float("-inf")]

    def interrupt(number: int, frame: Any) -> None:
        now = time.monotonic()
        if now - last[0] >= ONE_INTERRUPT_S:
            last[0] = now
            signal.default_int_handler(number, frame)

    signal.signal(signal.SIGINT, interrupt)


def _end_with_parent() -> None:
    """Let the system end this process if the waiting one is killed (Linux only)."""
    if not sys.platform.startswith("linux"):
        return
    from pkcs11_check.core import linux_process

    with contextlib.suppress(OSError, AttributeError):
        linux_process.set_option(linux_process.PARENT_DEATH_SIGNAL, signal.SIGKILL)
