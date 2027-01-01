"""What only Linux can set for a process (``prctl``)."""

from __future__ import annotations

import ctypes
from functools import cache
from typing import Any

PARENT_DEATH_SIGNAL = 1
CHILD_SUBREAPER = 36


@cache
def _prctl() -> Any:
    return ctypes.CDLL(None).prctl


def set_option(option: int, value: int) -> None:
    _prctl()(option, ctypes.c_ulong(value), 0, 0, 0)
