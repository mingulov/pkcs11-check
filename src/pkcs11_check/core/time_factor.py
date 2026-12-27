"""One factor for every time limit and every waiting time, for a module that is slow.

A simulator, such as OP-TEE under QEMU, or a device behind a slow line can need many times as long
as other modules. Limits that are right for those would call it a hang.

Each fixed time in the code goes through :func:`stretched`; ``tests/test_time_factor.py`` finds
one that does not. ``test`` multiplies ``--timeout`` itself, so what is made from that limit has
the factor already.
"""

from __future__ import annotations

import math
import os
from collections.abc import Callable

#: The setting ``time_factor``. Child processes get it with their environment.
ENV = "P11TEST_TIME_FACTOR"

#: The largest factor. Windows cannot wait for longer than 49 days.
MOST = 100


def time_factor() -> float:
    """The factor of this run; 1 if there is none, or none that the settings would take."""
    try:
        factor = float(os.environ.get(ENV) or 1)
    except ValueError:
        return 1.0
    return factor if 1 <= factor <= MOST else 1.0


def refused_factor() -> str:
    """Why the variable cannot be used, for a command that does not read the settings."""
    given = os.environ.get(ENV)
    if given is None or time_factor() != 1:
        return ""
    try:
        if float(given) == 1:
            return ""
    except ValueError:
        pass
    return f"{ENV} has to be a number from 1 to {MOST}, not {given[:40]!r}"


def stretched[T: (int, float)](seconds: T) -> T:
    """``seconds``, which are right for a usual module, for the one that is tested.

    In a test or a probe a constant can have the result: the factor is known before they are
    imported. The rest of the code asks when it needs the time.
    """
    factor = time_factor()
    if factor == 1:
        return seconds
    return math.ceil(seconds * factor) if isinstance(seconds, int) else seconds * factor


#: A probe that was ended for its memory has this in its text. The summary counts it as a timeout.
MEMORY_NOTE = "because its process had taken"

#: What to do for a slow module in planned shards. They refuse the factor and another ``--timeout``.
IN_PLANNED_SHARDS = (
    "planned shards have fixed time limits, because all of them must judge alike; "
    "test a slow module with file jobs and --time-factor (see docs/ci-sharding.md)"
)


def slow_module_advice() -> str:
    """What to do about a limit that was reached, for the end of a text about it."""
    return (
        f"if the module is only slow, as a simulator is, set {ENV} "
        f"(or --time-factor of test) above {time_factor():g}"
    )


def use_time_factor(factor: float) -> Callable[[], None]:
    """Use ``factor`` here and in new child processes, until the function that is returned."""
    before = os.environ.get(ENV)
    os.environ[ENV] = str(factor)

    def end() -> None:
        if before is None:
            os.environ.pop(ENV, None)
        else:
            os.environ[ENV] = before

    return end
