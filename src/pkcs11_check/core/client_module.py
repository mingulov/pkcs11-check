"""Observe local client-module bytes, not the backend reached by the client."""

from __future__ import annotations

import hashlib
import os
import stat
from typing import TYPE_CHECKING

from pkcs11_check.core.worker_observations import ClientModuleObservation

if TYPE_CHECKING:
    from pathlib import Path


def _identity(row: os.stat_result) -> tuple[int, ...]:
    return row.st_dev, row.st_ino, row.st_mode, row.st_size, row.st_mtime_ns, row.st_ctime_ns


def observe_client_module(path: Path) -> ClientModuleObservation:
    """Read a stable regular local file, or return a bounded, path-free reason."""
    try:
        before = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return ClientModuleObservation(unavailable_reason="not_available")
    except OSError:
        return ClientModuleObservation(unavailable_reason="unreadable")
    if not stat.S_ISREG(before.st_mode):
        return ClientModuleObservation(unavailable_reason="not_regular")
    expected = _identity(before)
    changed = ClientModuleObservation(unavailable_reason="changed_during_read")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
    except (FileNotFoundError, NotADirectoryError):
        return changed
    except OSError:
        return ClientModuleObservation(unavailable_reason="unreadable")
    try:
        with os.fdopen(fd, "rb", closefd=False) as handle:
            if _identity(os.fstat(fd)) != expected:
                return changed
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
            if _identity(os.fstat(fd)) != expected or _identity(path.stat()) != expected:
                return changed
    except (FileNotFoundError, NotADirectoryError):
        return changed
    except OSError:
        return ClientModuleObservation(unavailable_reason="unreadable")
    finally:
        os.close(fd)
    return ClientModuleObservation(sha256=digest)
