"""Objects that live until the end of a process, and the garbage collector of Python."""

from __future__ import annotations

import atexit
import gc


def freeze_until_the_end() -> None:
    """The collector leaves all objects of now alone, and sees them again when the process ends.

    Without the second part the process would not end like any other Python program: only the
    collector finds what a test left in a class or a closure, such as an open file with text that
    is not written yet, or a temporary file that has to be removed.
    """
    gc.collect()
    gc.freeze()
    atexit.register(gc.unfreeze)
