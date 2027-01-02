"""Append-only JSONL writer primitive (stdlib-only leaf).

Shared crash-survivable append transport: one cached fd, ``O_APPEND``
writes, torn-tail-tolerant readers elsewhere. Used by the counter WAL
and the RV-trace journal. A leaf by layering (``call_counters`` owns
the counter state; this owns bytes only), so it takes no pkcs11
imports and raises plain :class:`OSError` subclasses for callers to
wrap.

Callers must serialize appends themselves (the counter WAL holds its
module lock; the RV journal keeps its current behavior).
"""

from __future__ import annotations

import errno
import os
import sys
from pathlib import Path
from typing import Any, Literal

if sys.platform != "win32":
    import fcntl

_TRANSIENT_ERRNOS = frozenset(
    {errno.EAGAIN, errno.EINTR, getattr(errno, "EWOULDBLOCK", errno.EAGAIN)}
)

_DEFAULT_MAX_ATTEMPTS = 3

_pid_cache: tuple[Any, int | None] = (None, None)


def cached_pid() -> int:
    """Return ``os.getpid()`` without a syscall in the steady state.

    Fork-safe two ways: an ``os.register_at_fork`` hook clears the cache
    in the child, and the cache keys on the identity of ``os.getpid``
    itself, so a replaced implementation (tests patch it to fake forks)
    can never read stale. The hook covers ``os.fork``/``forkpty``/
    ``preexec_fn`` only: a fork done in C (ctypes, extension module)
    bypasses it and would read stale -- no such fork exists on today's
    code paths, but the boundary is real. Costs one attribute read plus
    an identity compare instead of a ~280ns syscall; every hot-path pid
    check (registration match, WAL role, appender fd ownership) rides
    this. The single-tuple store keeps concurrent readers tear-free.
    """
    global _pid_cache
    func = os.getpid
    cached_func, pid = _pid_cache
    if pid is None or cached_func is not func:
        pid = func()
        _pid_cache = (func, pid)
    return pid


def _reset_pid_cache() -> None:
    """Drop the cached pid (the fork hook; tests may call it directly)."""
    global _pid_cache
    _pid_cache = (None, None)


_register_at_fork = getattr(os, "register_at_fork", None)
if _register_at_fork is not None:
    _register_at_fork(after_in_child=_reset_pid_cache)


class AppendError(OSError):
    """A line failed to land; ``bytes_written`` says how much did."""

    def __init__(self, msg: str, *, bytes_written: int) -> None:
        super().__init__(msg)
        self.bytes_written = bytes_written


def _with_a_high_number(file: int) -> int:
    """The same open file with a number that the system does not give to the next one.

    A module that closes a file twice closes the one that got its number in between. If that was
    ours, the next file of the module got the number again, and our lines went there.
    """
    if sys.platform != "win32":
        for least in (500, 100):  # macOS allows 256 files at first
            try:
                high = fcntl.fcntl(file, fcntl.F_DUPFD_CLOEXEC, least)
            except OSError:
                continue
            os.close(file)
            return high
    return file


class JsonlAppender:
    """One append-only ``*.jsonl`` file with a cached fd.

    ``binary=True`` opens with ``O_BINARY`` where available (LF bytes on
    every platform); ``False`` preserves text-mode translation.
    ``on_fork="reopen"`` reopens after a pid change (fork children get a
    fresh fd); ``"inherit"`` keeps writing through the inherited
    description. Transient ``EAGAIN``/``EINTR`` retries up to
    ``max_attempts``; anything else raises :class:`AppendError`
    carrying the partial byte count.
    """

    def __init__(
        self,
        path: Path | str,
        *,
        binary: bool = True,
        on_fork: Literal["reopen", "inherit"] = "reopen",
        max_attempts: int = _DEFAULT_MAX_ATTEMPTS,
    ) -> None:
        if on_fork not in ("reopen", "inherit"):
            raise ValueError(f"invalid on_fork: {on_fork!r}")
        if max_attempts < 1:
            raise ValueError(f"invalid max_attempts: {max_attempts!r}")
        self._path = Path(path)
        self._binary = binary
        self._on_fork = on_fork
        self._max_attempts = max_attempts
        self._fd: int | None = None
        self._fd_pid: int | None = None
        self._closed = False
        self._ensure_open()

    def fileno(self) -> int:
        """Return the cached fd (primarily for tests)."""
        if self._fd is None:
            raise ValueError("appender is closed")
        return self._fd

    def append_line(self, line: str) -> int:
        """Append one ``line`` plus ``"\\n"``; return bytes written.

        Raises :class:`ValueError` for embedded line breaks (they would
        split the logical line for line-based readers) or use after
        :meth:`close`, and :class:`AppendError` when the bytes cannot
        land.
        """
        if self._closed:
            raise ValueError("appender is closed")
        if "\n" in line or "\r" in line:
            raise ValueError("append_line rejects embedded line breaks")
        return self.append_ready((line + "\n").encode("utf-8"))

    def append_ready(self, data: bytes) -> int:
        """Append the bytes of one whole line, which the caller knows to be one.

        The same as :meth:`append_line` in all else.
        """
        if self._closed:
            raise ValueError("appender is closed")
        self._ensure_open()
        assert self._fd is not None
        written_total = 0
        attempts = 0
        while True:
            try:
                while written_total < len(data):
                    done = os.write(self._fd, data[written_total:])
                    if done <= 0:
                        raise OSError(errno.EAGAIN, "zero-length write")
                    written_total += done
                return written_total
            except OSError as exc:
                attempts += 1
                if attempts >= self._max_attempts or exc.errno not in _TRANSIENT_ERRNOS:
                    why = f"cannot append to {self._path}: {exc}"
                    if exc.errno == errno.EBADF:
                        why += "; something in this process closed the file, perhaps the module"
                    raise AppendError(why, bytes_written=written_total) from exc

    def close(self) -> None:
        """Close the fd, ignoring errors. Idempotent."""
        self._closed = True
        fd, self._fd = self._fd, None
        self._fd_pid = None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def _ensure_open(self) -> None:
        pid = cached_pid()
        if self._fd is not None and (self._on_fork == "inherit" or self._fd_pid == pid):
            return
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if self._binary:
            flags |= int(getattr(os, "O_BINARY", 0))
        try:
            self._fd = _with_a_high_number(os.open(self._path, flags, 0o666))
        except OSError as exc:
            raise AppendError(f"cannot open {self._path}: {exc}", bytes_written=0) from exc
        self._fd_pid = pid
