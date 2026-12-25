"""One limit for the output of a test process and of a test that is kept in the reports.

A module can write any amount of text. Its beginning and its end are kept with the number of bytes
that were left out, and also the lines of the omitted part that tell about a crash.
"""

from __future__ import annotations

import re
from collections import deque

MAX_BYTES = 1024 * 1024
HEAD_BYTES = 512 * 1024

_MAX_HINTS = 20
_BEFORE, _AFTER = 100, 300  # bytes of the line around a hint
# No part may repeat without a limit: a line can be as long as the whole output.
_HINT = re.compile(
    rb"Fatal Python error|Traceback \(most recent call last\)|Sanitizer: |runtime error: "
    rb"|[Ss]egmentation fault|SIG(?:SEGV|ABRT|BUS|ILL|FPE)|[Aa]ccess violation|panicked at"
    rb"|terminate called|stack smashing|double free|(?:malloc|realloc|free)\(\): "
    rb"|Assertion .{1,200}failed|_P11CHECK_SUBPROCESS_ABRUPT_EXIT"
)


class BoundedCapture:
    """Keep at most ``max_bytes`` of a stream: its first ``head_bytes`` and its end."""

    def __init__(
        self, label: str, *, max_bytes: int = MAX_BYTES, head_bytes: int = HEAD_BYTES
    ) -> None:
        self._label = label
        self._max_bytes = max_bytes
        self._head_bytes = min(head_bytes, max_bytes)
        self._head = bytearray()
        self._tail: deque[bytes] = deque()
        self._tail_bytes = 0
        self._total = 0
        self._hints: list[bytes] = []
        self._omitted = bytearray()  # the end of the omitted part, not searched yet
        self._searched = 0

    def write(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._total += len(chunk)
        if len(self._head) < self._head_bytes:
            room = self._head_bytes - len(self._head)
            self._head += chunk[:room]
            chunk = chunk[room:]
            if not chunk:
                return
        self._tail.append(chunk)
        self._tail_bytes += len(chunk)
        while (over := self._tail_bytes - (self._max_bytes - self._head_bytes)) > 0:
            first = self._tail.popleft()
            if len(first) > over:
                self._tail.appendleft(first[over:])
                first = first[:over]
            self._tail_bytes -= len(first)
            self._omit(first)

    def getvalue(self) -> bytes:
        tail = b"".join(self._tail)
        if self._total <= self._max_bytes:
            return bytes(self._head) + tail
        shown = len(self._head) + len(tail)
        marker = (
            f"\n... [pkcs11-check: {self._label} truncated, {self._total - shown} bytes omitted "
            f"(showing {shown} of {self._total} bytes)] ...\n"
        ).encode("utf-8", "replace")
        if hints := (self._hints + self._find_hints(len(self._omitted)))[:_MAX_HINTS]:
            marker += b"... in the omitted part:\n" + b"\n".join(hints) + b"\n...\n"
        return bytes(self._head) + marker + tail

    def _omit(self, chunk: bytes) -> None:
        if len(self._hints) >= _MAX_HINTS:
            return
        self._omitted += chunk
        if len(self._omitted) < 64 * 1024:
            return
        end = len(self._omitted) - _AFTER  # a hint after it may not be complete yet
        self._hints += self._find_hints(end)
        del self._omitted[: end - _BEFORE]
        self._searched = _BEFORE

    def _find_hints(self, end: int) -> list[bytes]:
        """The lines with a hint that starts before ``end`` and was not found before."""
        lines: list[bytes] = []
        position = self._searched
        while (hint := _HINT.search(self._omitted, position)) and hint.start() < end:
            start = max(0, hint.start() - _BEFORE)
            start = max(start, self._omitted.rfind(b"\n", start, hint.start()) + 1)
            stop = self._omitted.find(b"\n", hint.end(), hint.end() + _AFTER)
            stop = stop if stop >= 0 else hint.end() + _AFTER
            lines.append(bytes(self._omitted[start:stop]))
            position = stop
        return lines


def shorten(label: str, text: str) -> str:
    """Return ``text``, without its middle if it is over the limit."""
    if len(text) * 4 <= MAX_BYTES:  # no character has more than four bytes
        return text
    raw = text.encode("utf-8", "replace")
    if len(raw) <= MAX_BYTES:
        return text
    capture = BoundedCapture(label)
    for start in range(0, len(raw), 64 * 1024):
        capture.write(raw[start : start + 64 * 1024])
    return capture.getvalue().decode("utf-8", "replace")
