"""Inter-process guards for run artifacts (F-038).

Two `test` runs sharing one directory used to delete each other's state and
outputs: fixed CWD defaults plus a fresh-run reset with no lock. The guard
holds one OS file lock per artifact path (POSIX flock / Windows LockFile via
msvcrt) from the first reset to run end. A second run sharing any artifact is
refused before it can reset or write anything.

Lock files (`<name>.lock` next to each guarded path) stay on disk after
release: the OS drops the lock on close/process death, so they can never go
stale, and they are never unlinked (unlink-while-another-opens races).
"""

from __future__ import annotations

import contextlib
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import BinaryIO

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

_POLL_SECONDS = 0.05


class RunArtifactsLockedError(RuntimeError):
    """Raised when another live run holds a needed artifact guard."""

    def __init__(self, guard_path: Path, target: Path) -> None:
        super().__init__(
            f"another run holds the artifact guard for {target} "
            f"({guard_path.name}); wait for it to finish or rerun with a "
            "different --state-file and --output-file in separate directories"
        )
        self.guard_path = guard_path
        self.target = target


def guard_path_for(target: Path) -> Path:
    """Return the guard-file path protecting one artifact path."""
    resolved = target.resolve(strict=False)
    return resolved.parent / (resolved.name + ".lock")


def _try_lock(fh: BinaryIO) -> bool:
    """Attempt one non-blocking lock; True when held."""
    fileno = fh.fileno()
    if sys.platform == "win32":
        # Byte-range locks are positional: always contend on byte 0 so every
        # holder and waiter serializes on the same byte. Locking at the
        # current (EOF) offset lets concurrent creators each lock a different
        # byte -- no mutual exclusion at all.
        fh.seek(0)
        try:
            msvcrt.locking(fileno, msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True
    try:
        fcntl.flock(fileno, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _unlock(fh: BinaryIO) -> None:
    fileno = fh.fileno()
    if sys.platform == "win32":
        # Mirror _try_lock: the held byte is byte 0 regardless of where the
        # file position moved while the lock was held.
        with contextlib.suppress(OSError):
            fh.seek(0)
            msvcrt.locking(fileno, msvcrt.LK_UNLCK, 1)
    else:
        with contextlib.suppress(OSError):
            fcntl.flock(fileno, fcntl.LOCK_UN)


def try_lock_file(
    path: Path, *, marker: bytes = b"pkcs11-check run-artifact guard\n"
) -> BinaryIO | None:
    """Open ``path`` and take its inter-process lock once, non-blocking.

    Returns the held handle (call :func:`unlock_file` to release and
    close it), or None when another process holds the lock. Same
    no-stale guarantee as the run guards: the OS drops the lock on
    close/process death, and the file is never unlinked. Raises
    OSError when the lock file cannot be created or opened (distinct
    from contention, which returns None). The marker names the
    file's purpose on first creation; the write happens under the
    lock like :func:`_locked_guard`.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = path.open("a+b")
    try:
        if not _try_lock(fh):
            with contextlib.suppress(OSError):
                fh.close()
            return None
        fh.seek(0, 2)
        if fh.tell() == 0:
            fh.write(marker)
            fh.flush()
    except BaseException:
        with contextlib.suppress(OSError):
            fh.close()
        raise
    return fh


def unlock_file(fh: BinaryIO) -> None:
    """Release a :func:`try_lock_file` handle and close it. Never raises."""
    try:
        _unlock(fh)
    finally:
        with contextlib.suppress(OSError):
            fh.close()


@contextlib.contextmanager
def wait_lock_file(
    path: Path,
    *,
    marker: bytes = b"pkcs11-check inter-process guard\n",
    on_wait: Callable[[], None] | None = None,
) -> Iterator[None]:
    """Hold ``path``'s inter-process lock, waiting out contention (EX2).

    Same no-stale guarantee as :func:`try_lock_file`: the OS drops the
    lock on close/process death, and the file is never unlinked. Unlike
    the run guards (fail fast) this polls in short sleeps until the
    lock is held (KeyboardInterrupt-friendly, unlike a raw blocking
    flock): fetch-data waits for a concurrent fetch instead of failing
    it. ``on_wait`` fires once when the first attempt contends, so the
    caller can say what it is waiting for instead of hanging silently.
    The marker names the file's purpose on first creation; the write
    happens under the lock like :func:`_locked_guard`.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as fh:
        if not _try_lock(fh):
            if on_wait is not None:
                on_wait()
            while not _try_lock(fh):
                time.sleep(_POLL_SECONDS)
        try:
            fh.seek(0, 2)
            if fh.tell() == 0:
                fh.write(marker)
                fh.flush()
            yield
        finally:
            _unlock(fh)


@contextlib.contextmanager
def _locked_guard(guard_path: Path, target: Path, *, timeout: float) -> Iterator[None]:
    """Hold the OS lock for one guard file, failing fast or after `timeout`."""
    # The run is committed to writing beside the guard; create the directory
    # the run itself would create (idempotent, race-safe with exist_ok). A
    # refused run may leave an empty directory behind; that litter is benign.
    guard_path.parent.mkdir(parents=True, exist_ok=True)
    with guard_path.open("a+b") as fh:
        deadline = time.monotonic() + timeout
        while True:
            if _try_lock(fh):
                break
            if time.monotonic() >= deadline:
                raise RunArtifactsLockedError(guard_path, target)
            time.sleep(_POLL_SECONDS)
        try:
            # The marker write happens under the lock: on Windows a
            # concurrent creator's append could otherwise land on a byte
            # another handle already locked (ERROR_LOCK_VIOLATION, surfacing
            # as PermissionError), and locking first also removes the
            # concurrent double-write. (Locking byte 0 of the still-empty
            # file is legal: byte-range locks may cover bytes past EOF.)
            fh.seek(0, 2)
            if fh.tell() == 0:
                fh.write(b"pkcs11-check run-artifact guard\n")
                fh.flush()
            yield
        finally:
            _unlock(fh)


@contextlib.contextmanager
def run_artifact_guard(*paths: Path | None, timeout: float = 0.0) -> Iterator[None]:
    """Hold inter-process guards for run artifact paths (F-038).

    Acquires one OS lock per path, in sorted order. `None` entries are
    skipped (unset outputs). With `timeout=0` (default) a contended guard
    raises RunArtifactsLockedError immediately; with `timeout>0` acquisition
    polls until the deadline (KeyboardInterrupt-friendly, unlike a raw
    blocking flock). Partial acquisition unwinds: if a later path contends,
    earlier ones are released before raising.
    """
    targets = sorted({path.resolve(strict=False) for path in paths if path is not None}, key=str)
    pairs = sorted(
        {(guard_path_for(target), target) for target in targets},
        key=lambda pair: str(pair[0]),
    )
    with contextlib.ExitStack() as stack:
        for guard, target in pairs:
            stack.enter_context(_locked_guard(guard, target, timeout=timeout))
        yield
