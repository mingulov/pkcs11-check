"""Collect the output of a child process that loads a module, without pipes.

A module may leave a process of its own behind. That process inherits the standard
streams, so a pipe does not end when the child does, and the reader waits until its
time limit. A file has no such end to wait for: the child is over when it has exited.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import IO, Any


@dataclass(frozen=True)
class ChildOutput:
    """The files that take a child's ``stdout`` and ``stderr``."""

    stdout: IO[bytes]
    stderr: IO[bytes]

    def read(self, communicated: tuple[Any, Any]) -> tuple[bytes | str, bytes | str]:
        """What the child wrote, given what ``communicate`` or ``run`` returned.

        Those are ``None`` for a child that was given these files.
        """
        out, err = communicated
        return (
            _contents(self.stdout) if out is None else out,
            _contents(self.stderr) if err is None else err,
        )

    def read_text(self, communicated: tuple[Any, Any]) -> tuple[str, str]:
        """:meth:`read` as UTF-8 text with universal newlines; a stray byte is replaced."""
        out, err = self.read(communicated)
        return _text(out), _text(err)


def _contents(stream: IO[bytes]) -> bytes:
    # Bounded by the size now: a process left behind may go on writing.
    size = os.fstat(stream.fileno()).st_size
    stream.seek(0)
    return stream.read(size)


def _text(value: bytes | str) -> str:
    if isinstance(value, str):
        return value
    return value.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


@contextmanager
def child_output() -> Iterator[ChildOutput]:
    """Files to pass as ``stdout`` and ``stderr``; they are gone after the block."""
    # Append mode: reading must not move the place where a late writer writes.
    with tempfile.TemporaryFile("a+b") as out, tempfile.TemporaryFile("a+b") as err:
        yield ChildOutput(out, err)
