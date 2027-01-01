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
import stat
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Literal, get_args

from pkcs11_check.core.bounded_output import BoundedCapture

_WINDOWS = os.name == "nt"

PROGRESS_ENV = "PKCS11_CHECK_PROGRESS_FILE"

#: Report record of a process that ended early. ``nodeid`` is the test that was running, if one
#: was; ``module_loaded`` says that the process had begun to load the module.
CUT_OFF_TYPE = "ProcessCutOff"


#: What the process does after its last test. "unloaded" is the rest, without the module, and
#: "exit" the rest with the module still in memory.
ClosingStep = Literal["C_Finalize", "unload", "unloaded", "exit"]


class _Progress:
    """The file of this process; nothing is written before :func:`begin`."""

    def __init__(self) -> None:
        self.path: Path | None = None
        self.fd: int | None = None
        self.state: dict[str, Any] = {}
        #: Bytes in the file. It only grows: a shorter text is filled up with spaces, so one
        #: write replaces all of it, and a reader never finds a part of the text before.
        self.size = 0

    def save(self, **change: Any) -> None:
        if self.fd is None:
            return
        self.state.update(change)
        text = json.dumps(self.state).encode()
        if len(text) >= self.size:
            self.size = len(text) + 64
        line = text.ljust(self.size - 1) + b"\n"
        # No sync: the file has to survive the process, not the machine.
        with contextlib.suppress(OSError):
            if _WINDOWS:
                os.lseek(self.fd, 0, os.SEEK_SET)
                os.write(self.fd, line)
            else:
                os.pwrite(self.fd, line, 0)


_progress = _Progress()


def progress_file_for(report_path: Path) -> Path:
    """Return the progress file of the process that writes this report log."""
    return Path(f"{report_path}.progress")


def _stderr_file_for(progress: Path) -> Path:
    return progress.with_suffix(".stderr")


def keep_stderr(config: Any) -> None:
    """Let pytest collect the standard error output in a file that outlives this process.

    pytest uses a file without a name, which is gone when the module ends the process. That is
    where the C library, a sanitizer, a failed ``assert`` or a Rust panic tells the reason. A
    test that ends takes its own text out of the file, so only the last test is in it.
    """
    if _WINDOWS or _progress.path is None:  # Windows deletes no file that is still open
        return
    path = _stderr_file_for(_progress.path)
    # Without ``--capture=fd`` there is no such file, and the text goes to the parent directly.
    with contextlib.suppress(AttributeError, OSError, ValueError):
        capture = config.pluginmanager.getplugin("capturemanager")._global_capturing.err
        theirs = capture.tmpfile.fileno()
        path.unlink(missing_ok=True)
        ours = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(ours, os.pread(theirs, os.fstat(theirs).st_size, 0))
            os.dup2(ours, theirs, inheritable=False)
            if capture._state == "started":
                os.dup2(ours, capture.targetfd)
        finally:
            os.close(ours)


def take_stderr(progress: Path) -> str:
    """Parent side, after the process has ended: what :func:`keep_stderr` kept of its last test.

    The folder can be one where others can write, so a link, a pipe and a file of another user
    say nothing.
    """
    if _WINDOWS:
        return ""
    path = _stderr_file_for(progress)
    kept = BoundedCapture("stderr")
    with contextlib.suppress(OSError):
        with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
            _check_owner(path, file.fileno())
            if stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                while chunk := file.read(1024 * 1024):
                    kept.write(chunk)
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)
    return kept.getvalue().decode("utf-8", errors="replace")


def begin() -> None:
    """Start the file that the parent asked for. Processes of the tests do not inherit it."""
    raw = os.environ.pop(PROGRESS_ENV, "")
    if not raw:
        return
    end()
    with contextlib.suppress(OSError):
        # The name can be guessed, and the report may be in a folder where others can write:
        # never use a file, or follow a link, that is there already.
        Path(raw).unlink(missing_ok=True)
        _progress.fd = os.open(raw, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        _progress.path = Path(raw)
        _progress.state = {"nodeid": None, "module_loaded": False, "exit_at": None}
        _progress.size = 0
        _progress.save()  # the file has its space now, also if the disk gets full later


def note_test(nodeid: str | None) -> None:
    """Say which test is running now."""
    # pytest-timeout starts its clock before the test starts.
    ended = {"exit_at": None, "own_limit": None} if nodeid is None else {}
    _progress.save(nodeid=nodeid, **ended)


def note_timeout_exit(seconds: float) -> None:
    """Say that pytest-timeout ends the process if the running test takes this long."""
    _progress.save(exit_at=time.time() + seconds)


def note_own_limit(seconds: float) -> None:
    """Say that the running test has a time limit of its own, whatever the command says."""
    _progress.save(own_limit=seconds)


def note_module_load() -> None:
    """Say that the module gets control from here on. Call it before the library is loaded."""
    _progress.save(module_loaded=True)


def module_was_loaded() -> bool:
    """In the test process: whether it has begun to load the module."""
    return _progress.state.get("module_loaded") is True


def note_after_tests() -> None:
    """Say that no test is left: the parent now gives the process a limit of its own."""
    _progress.save(after_tests=True, closing="C_Finalize")


def note_closing(step: ClosingStep) -> None:
    """Say which step of its end the process begins. A crash there is no test's."""
    _progress.save(closing=step)


def note_fault(text: str) -> None:
    """Say what the module did wrong in its end, in a process that has no report for it."""
    _progress.save(fault=text)


def _read(path: Path) -> Any:
    """Parent side: what the file says. A file of another user says nothing."""
    with path.open("rb") as file:
        _check_owner(path, file.fileno())
        return json.loads(file.readline())


def _check_owner(path: Path, fd: int) -> None:
    """Raise if another user made ``path``, a file beside the report log that ``fd`` reads."""
    if _WINDOWS:
        return
    log = path.with_suffix("")
    # A network drive may give all files of a user another owner, so ask the log first.
    owner = log.stat().st_uid if log.exists() else os.getuid()
    if os.fstat(fd).st_uid != owner:
        raise PermissionError("somebody else made this file")


def read_progress(path: Path) -> dict[str, Any]:
    """Parent side, while the process runs: what the file says now, or nothing."""
    try:
        state = _read(path)
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def after_tests(path: Path) -> bool:
    """Parent side, while the process runs: whether :func:`note_after_tests` was said."""
    return read_progress(path).get("after_tests") is True


def closing_step(path: Path) -> ClosingStep | None:
    """Parent side: the last step that :func:`note_closing` told, or None with tests left."""
    step = read_progress(path).get("closing")
    return step if step in get_args(ClosingStep) else None


def ended_in_the_unload(path: Path) -> bool:
    """Parent side, after the process has ended: whether it did not come back from the unload."""
    state = read_progress(path)
    return state.get("closing") == "unload" and state.get("ended") is not True


def end() -> None:
    """Remove the file: pytest has ended normally.

    An isolated test process keeps it, marked as ended: its parent still has to see that no
    test is left if the process then hangs on the way out, and removes the file itself.
    """
    if _progress.fd is None or _progress.path is None:
        return
    with contextlib.suppress(OSError):
        _stderr_file_for(_progress.path).unlink(missing_ok=True)
    keep = _progress.state.get("after_tests") and os.environ.get("PKCS11_CHECK_UNIT_CHILD")
    # Also in a file that is deleted next: Windows refuses that while the parent looks into it.
    _progress.save(ended=True)
    with contextlib.suppress(OSError):
        os.close(_progress.fd)
    if not keep:
        with contextlib.suppress(OSError):
            _progress.path.unlink(missing_ok=True)
    _progress.fd = _progress.path = None


def timeout_exit_was_due(report_path: Path) -> bool:
    """Parent side, before :func:`settle`: whether pytest-timeout had to end the process."""
    try:
        state = _read(progress_file_for(report_path))
        return time.time() >= float(state["exit_at"]) - 0.1  # its clock is not exactly this one
    except (OSError, ValueError, KeyError, TypeError):
        return False


def settle(report_path: Path, *, timed_out: bool = False) -> None:
    """Parent side, after the process has ended: move what the file says into the report log.

    With ``timed_out`` the time limit of the running test ended the process, and the process
    could not write that into the log itself.
    """
    path = progress_file_for(report_path)
    try:
        state = _read(path)
    except (OSError, ValueError):
        state = None
    try:
        path.unlink(missing_ok=True)
    except OSError:
        if _WINDOWS:  # it does not delete a file that another program has open
            with contextlib.suppress(OSError):
                os.truncate(path, 0)  # nobody reads this state a second time
    if not isinstance(state, dict) or state.get("ended") is True:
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
        if timed_out and "nodeid" in record:
            timeout = {"$report_type": "TimeoutExpired", "nodeid": record["nodeid"]}
            log.write((json.dumps(timeout) + "\n").encode())
        log.write((json.dumps(record) + "\n").encode())


def running_test(records: Iterable[Mapping[str, Any]]) -> str | None:
    """The test that was running when the process ended early."""
    for record in records:
        if record.get("$report_type") == CUT_OFF_TYPE and "nodeid" in record:
            return str(record["nodeid"])
    return None


def is_started_test(record: Mapping[str, Any]) -> bool:
    """Whether a report record shows that its ``nodeid`` had started."""
    return record.get("$report_type") == "TestReport" or (
        record.get("$report_type") == CUT_OFF_TYPE and "nodeid" in record
    )
