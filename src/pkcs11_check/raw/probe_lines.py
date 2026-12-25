"""Lines with which a probe process tells its parent something besides its observations."""

from __future__ import annotations

import io
import json
import os
import re
import sys
from typing import Any


def listen() -> None:
    """This is a probe process: from now on only what Python prints is an answer of it.

    The module has the same standard output and may write to it at any time, also a text
    without an end of line. It gets standard error instead, where its text is still to be seen
    if it crashes.
    """
    given = sys.stdout
    if given is not sys.__stdout__ or given is None:
        return  # in a unit test, which has replaced it
    given.flush()
    answers = os.dup(1)
    os.dup2(2, 1)
    # Without a buffer, as with `python -u`: a crash must not take an answer with it.
    sys.stdout = io.TextIOWrapper(
        io.FileIO(answers, "w"), given.encoding, given.errors, write_through=True
    )


def tell(prefix: str, what: object) -> None:
    # One write, so that threads do not mix their lines.
    print(f"{prefix}{json.dumps(what)}\n", end="", flush=True)


def take(prefix: str, stdout: str) -> tuple[list[Any], str]:
    """What the lines with ``prefix`` say, and the output without them.

    A line that a crash cut off is left out: the crash has its own verdict.
    """
    told: list[Any] = []

    def note(line: re.Match[str]) -> str:
        try:
            told.append(json.loads(line[1]))
        except ValueError:
            pass
        return ""

    return told, re.sub(rf"(?m)^{re.escape(prefix)}(.*?)\r?(?:\n|\Z)", note, stdout)


_RV_TRACE = "P11_RV_TRACE_JSON:"


def take_only(prefix: str, stdout: str) -> Any:
    """What the line with ``prefix`` says, or None if the probe reported anything besides it.

    That may be an observation of the module that nobody has judged yet.
    """
    told, rest = take(prefix, stdout)
    others = [line for line in rest.splitlines() if line.strip()]
    if len(told) != 1 or not all(line.startswith(_RV_TRACE) for line in others):
        return None
    return told[0]


__all__ = ["listen", "take", "take_only", "tell"]
