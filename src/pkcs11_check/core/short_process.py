"""For a program of ours that makes very many objects, writes its result and ends."""

from __future__ import annotations

import atexit
import gc
import os
import sys
from collections.abc import Callable
from typing import NoReturn

#: So many new objects make Python look for garbage. Nearly all objects here live until the end,
#: so to look more often finds nothing.
_OBJECTS = 20_000


def run(main: Callable[[], object]) -> NoReturn:
    """Run a program and end it. Only for one that loaded no module and has no threads.

    At a normal end Python takes all objects apart one by one, which needs seconds for a million
    of them. Here only what has to happen at the end does: exit functions, and the output.
    """
    gc.set_threshold(_OBJECTS)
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
