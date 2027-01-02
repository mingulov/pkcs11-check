"""Notice the end of a child process at once.

If a wait has a limit, `subprocess` only looks from time to time whether the process has ended,
in the end every 50 ms. In a run with hundreds of short processes that adds up. Linux and macOS
can wake us instead, and on Windows `subprocess` waits for the process itself.
"""

from __future__ import annotations

import math
import os
import select
import sys
import time
from contextlib import closing, suppress
from subprocess import Popen
from typing import Any

#: The longest sleep in milliseconds that the system takes, about 24 days.
_LONGEST_MS = 2**31 - 1


def wait_for_end(process: Popen[Any], timeout: float) -> int:
    """``process.wait(timeout)`` that does not notice the end later than it is."""
    ends = time.monotonic() + timeout
    until_end(process, timeout)
    return process.wait(timeout=max(0.0, ends - time.monotonic()))


def until_end(process: Popen[Any], seconds: float) -> None:
    """Sleep until the process has ended, but no longer than this.

    It returns early if the system cannot tell, so a real wait has to follow.
    """
    # The number of a process that was waited for can belong to another one by now, and the
    # number of a stand-in says nothing.
    if seconds <= 0 or not isinstance(process, Popen) or process.returncode is not None:
        return
    with suppress(OSError):
        if sys.platform == "linux" and hasattr(os, "pidfd_open"):
            watched = os.pidfd_open(process.pid)
            try:
                poll = select.poll()
                poll.register(watched, select.POLLIN)
                poll.poll(min(math.ceil(seconds * 1000), _LONGEST_MS))
            finally:
                os.close(watched)
        elif sys.platform == "darwin":
            end = select.kevent(
                process.pid,
                filter=select.KQ_FILTER_PROC,
                flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                fflags=select.KQ_NOTE_EXIT,
            )
            with closing(select.kqueue()) as queue:
                queue.control([end], 1, seconds)
