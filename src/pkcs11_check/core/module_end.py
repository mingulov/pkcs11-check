"""How a process that only looks at a module ends it: C_Finalize, and then the unload.

A test process does the same, see ``_plugin_finalize``. The process saves its answer first, so a
module that crashes, hangs or gives an error there loses nothing. The parent reads the step from a
small file beside the answer, and says what the module did.
"""

from __future__ import annotations

import contextlib
import os
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

from pkcs11_check.core import child_progress
from pkcs11_check.core.call_counters import (
    CounterPersistenceError,
    counted_bucket,
    flush_counters,
)
from pkcs11_check.core.child_progress import PROGRESS_ENV, ClosingStep
from pkcs11_check.core.crash_codes import (
    AT_THE_END,
    crash_detail_name,
    ctypes_access_violation_code,
    is_external_kill,
    text_of_end,
)
from pkcs11_check.core.loader import P11Module
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.api import unload_all
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import CKR_OK

_WHERE = {
    "C_Finalize": "in C_Finalize",
    "unload": "while it was unloaded",
    "unloaded": "after it was unloaded",
}
_WAITS = {
    "C_Finalize": "did not return from C_Finalize",
    "unload": "did not return from its unload",
}

#: A module that takes longer than this for one step of its end is left there. The first look at a
#: module may take minutes, but nobody waits that long for an answer that is there already.
CLOSING_SECONDS = 30
_GAVE_UP = 1

#: The module that this process has to end, and whether it takes it out of memory then.
_opened: Any = None
_unload_wanted = True


def begin() -> None:
    """Call this first: a module may change the folder, and with it the settings file."""
    global _opened, _unload_wanted
    from pkcs11_check.config import P11TestConfig

    _opened = None
    child_progress.begin()
    with contextlib.suppress(ValueError):  # the command itself says what is wrong in a setting
        _unload_wanted = P11TestConfig(module=Path("no module")).unload_module


def to_close(module: P11Module) -> P11Module:
    """Remember the module that :func:`close` has to end."""
    global _opened
    _opened = module
    return module


def close(
    tell: Callable[[ClosingStep], None] = child_progress.note_closing,
    blame: Callable[[str], None] = child_progress.note_fault,
) -> None:
    """End the module, if this process started it.

    ``tell`` gets each step before it begins, and ``blame`` what the module did wrong.
    """
    global _opened
    module, _opened = _opened, None
    if module is None or not module.owns_initialization:
        return
    tell("C_Finalize")
    try:
        with _limit("C_Finalize", blame):
            fault = _finalize(module.raw)
        flush_counters()
    except CounterPersistenceError:  # not the module's fault; the last flush tells it
        tell("exit")
        return
    if fault is None:
        with _limit("unload", blame):
            unload(tell)
    else:
        tell("exit")
        blame(fault)


@contextlib.contextmanager
def _limit(step: ClosingStep, blame: Callable[[str], None]) -> Iterator[None]:
    """End this process if the module does not come back. All that it had to say is saved."""
    seconds = stretched(CLOSING_SECONDS)

    def give_up() -> None:
        blame(f"{_WAITS[step]} within {seconds:g}s")
        os._exit(_GAVE_UP)

    timer = threading.Timer(seconds, give_up)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


def _finalize(raw: Any) -> str | None:
    try:
        with counted_bucket("module_init"):
            rv = int(raw.C_Finalize(None))
    except CounterPersistenceError:
        raise
    except Exception as exc:  # noqa: BLE001 -- whatever a module does here is only told
        status = ctypes_access_violation_code(exc)
        if status is not None:
            return f"crashed ({crash_detail_name(status)}) in C_Finalize"
        return f"failed in C_Finalize ({type(exc).__name__}: {exc})"
    return None if rv == CKR_OK else f"returned {ckr_name(rv)} from C_Finalize"


def unload(tell: Callable[[ClosingStep], None]) -> None:
    """Take the module out of memory after a good C_Finalize, unless the setting forbids it."""
    if not _unload_wanted:
        tell("exit")
        return
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(OSError, ValueError):
            stream.flush()
    tell("unload")
    tell("unloaded" if unload_all() else "exit")


class End(NamedTuple):
    """What the parent knows of the end of such a process."""

    #: The last step, or None if the process had not saved its answer yet.
    step: ClosingStep | None
    #: What the module did there, for "the module ...", or None if all was well.
    text: str | None


def end_environment(answer: Path) -> dict[str, str]:
    """For the environment of the process that writes ``answer``."""
    return {PROGRESS_ENV: str(child_progress.progress_file_for(answer.absolute()))}


def take_end(answer: Path, returncode: int | None, seconds: float) -> End:
    """After the process has ended: its last step. ``returncode`` is None after a timeout."""
    file = child_progress.progress_file_for(answer.absolute())
    state = child_progress.read_progress(file)
    step = child_progress.closing_step(file)
    with contextlib.suppress(OSError):
        file.unlink(missing_ok=True)
    return End(step, text_of(step, returncode, seconds, state.get("fault")))


def text_of(
    step: ClosingStep | None, returncode: int | None, seconds: float, fault: str | None
) -> str | None:
    """What a module did at the end; None also for a process that something else killed."""
    if fault is not None and step in _WAITS:  # the process did not wait any longer
        return fault
    if returncode is None:
        return f"{_WAITS.get(str(step), 'did not let the process end')} within {seconds:g}s"
    if returncode == 0 and step not in _WAITS:
        return fault
    if is_external_kill(returncode):
        return None
    return text_of_end(returncode, _WHERE.get(str(step), AT_THE_END))
