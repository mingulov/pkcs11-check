"""The module leaves the memory as the last step of a process.

A thread that the module started and C_Finalize did not end has no code any more then. It crashes
the process as soon as it wakes up. The process itself needs only a few milliseconds to its end, so
without a wait it would be luck whether the crash comes first. A thread that sleeps for longer than
this wait is not noticed.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from pkcs11_check.core.child_progress import ClosingStep
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw._platform import count_native_threads
from pkcs11_check.raw.api import unload_all

#: A thread that the module left behind has this time to wake up. Without one nobody waits.
LEFT_THREAD_SECONDS = 0.3
_LOOK_AGAIN_SECONDS = 0.01


def unload(tell: Callable[[ClosingStep], None]) -> None:
    """Take the module out of memory. ``tell`` gets each step before it begins."""
    tell("unload")
    if not unload_all():
        tell("exit")
        return
    tell("unloaded")
    ends = time.monotonic() + stretched(LEFT_THREAD_SECONDS)
    while threads_are_left() and time.monotonic() < ends:
        time.sleep(_LOOK_AGAIN_SECONDS)


def threads_are_left() -> bool:
    """Whether this process has threads that Python did not start, or the system does not say."""
    native = count_native_threads()
    # Python also lists a thread of the module that has called it, for example to lock a mutex.
    ours = [one for one in threading.enumerate() if not isinstance(one, threading._DummyThread)]
    return native is None or native > len(ours)
