"""Lines with which a probe process tells its parent something besides its observations.

The module runs in the probe process too and may write to the same stdout, also a text without
an end of line. So each of these lines starts a new one, and only what the probe itself wrote
counts as an observation, see `own_output`.
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any, TextIO


def tell(prefix: str, what: object) -> None:
    # One write, so that threads do not mix their lines.
    print(f"\n{prefix}{json.dumps(what)}\n", end="", flush=True)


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

    # With the empty line that `tell` makes if nothing unfinished was before it.
    line = rf"(?m)(?:^\r?\n)?^{re.escape(prefix)}(.*?)\r?(?:\n|\Z)"
    return told, re.sub(line, note, stdout)


class _Listener:
    """The stdout of a probe process, which notes what Python writes to it."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream
        self.said: list[str] = []

    def write(self, text: str) -> int:
        self.said.append(text)
        return self._stream.write(text)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def listen() -> None:
    """This is a probe process: from now on its own lines can be told from the module's."""
    if not isinstance(sys.stdout, _Listener):
        sys.stdout = _Listener(sys.stdout)


_ALONE = "NO_OBSERVATIONS:"
_RV_TRACE = "P11_RV_TRACE_JSON:"


def tell_if_alone(*prefixes: str) -> None:
    """Tell the parent if the probe wrote only lines with ``prefixes`` since `listen`.

    Whatever else is in its output is then from the module.
    """
    said = "".join(getattr(sys.stdout, "said", ("unknown",)))
    if all(line.startswith((*prefixes, _RV_TRACE)) for line in said.splitlines() if line.strip()):
        tell(_ALONE, True)


def take_only(prefix: str, stdout: str) -> Any:
    """What the line with ``prefix`` says, or None if the probe reported anything besides it.

    That may be an observation of the module that nobody has judged yet.
    """
    told, rest = take(prefix, stdout)
    alone, rest = take(_ALONE, rest)
    others = [line for line in rest.splitlines() if line.strip()]
    if len(told) != 1 or not (alone or all(line.startswith(_RV_TRACE) for line in others)):
        return None
    return told[0]


__all__ = ["listen", "take", "take_only", "tell", "tell_if_alone"]
