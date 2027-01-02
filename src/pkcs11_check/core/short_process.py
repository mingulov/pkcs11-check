"""For a program of ours that makes very many objects, writes its result and ends."""

from __future__ import annotations

import atexit
import gc
import os
import sys
from collections.abc import Callable
from typing import NoReturn


def keep_all_objects() -> None:
    """Nothing of now is garbage, so the next search for it, as at the end of pytest, is short."""
    gc.freeze()


def run(main: Callable[[], object]) -> NoReturn:
    """Run a program and end it. Only for one that loaded no module and has no threads.

    Python does not look for garbage on the way: nearly all objects live until the end.
    At a normal end Python takes all objects apart one by one, which needs seconds for a million
    of them. Here only what has to happen at the end does: exit functions, and the output.
    """
    gc.disable()
    code = 0
    try:
        main()
    except SystemExit as end:
        if not isinstance(end.code, int):
            raise
        code = end.code
    run_exit_functions = getattr(atexit, "_run_exitfuncs", None)
    if run_exit_functions is None:
        raise SystemExit(code)
    run_exit_functions()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)
