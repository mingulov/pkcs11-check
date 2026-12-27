"""Private, owner-only cache directories for regenerable on-disk caches.

Caches (parsed vectors, collection metadata) must never live under a
world-writable location such as /tmp: another local user could plant a file
that alters what a different user's run collects or parses -- silently dropping
tests, which for a conformance/bug-finding tool means hiding findings. These
helpers return a per-user cache dir created mode 0o700 and refuse to use it
unless it is owned by the current user and not group/other-accessible. On any
failure the caller bypasses caching (and recomputes from source).

On Windows the owner-only guarantee rests on the per-user ``%LOCALAPPDATA%``
profile directory (NTFS default ACL), not on POSIX mode bits: ``os.chmod`` cannot
set an owner-only ACL there, so the mode-bit tightening below is a harmless
near-noop on Windows and the profile directory is the trust boundary.
"""

from __future__ import annotations

import os
import stat
import sys
import time
from contextlib import suppress
from functools import cache
from pathlib import Path


def _cache_root() -> Path:
    if sys.platform == "win32":
        # Windows has no XDG cache dir; %LOCALAPPDATA% is the per-user, NTFS-ACL-
        # protected profile location (owner-only by OS default). See module docstring.
        base = os.environ.get("LOCALAPPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Local"
        return root / "pkcs11-check" / "cache"
    base = os.environ.get("XDG_CACHE_HOME")
    root = Path(base) if base else Path.home() / ".cache"
    return root / "pkcs11-check"


def secure_cache_dir(name: str) -> Path | None:
    """Return a private (owner-only, 0o700) cache subdirectory, or None if one
    cannot be created and verified private."""
    target = _cache_root() / name
    try:
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = target.stat()
    except OSError:
        return None

    getuid = getattr(os, "getuid", None)
    if getuid is not None and st.st_uid != getuid():
        return None  # someone else owns it -- do not trust its contents

    if stat.S_IMODE(st.st_mode) & 0o077:
        # Pre-existing dir is group/other-accessible; tighten it or refuse.
        try:
            os.chmod(target, 0o700)
        except OSError:
            return None
    return target


#: A cached file that no run used for this long is removed. Each version of the test data and
#: each folder with an installation has files of its own, about 300 MB for all vectors.
_UNUSED_SECONDS = 30 * 86400
_DAY_SECONDS = 86400
_CACHED_SUFFIXES = frozenset({".marshal", ".json", ".tmp"})


@cache  # once per process
def drop_unused(folder: Path) -> None:
    """Remove the files of one cache folder that no run used for a month."""
    oldest = time.time() - _UNUSED_SECONDS
    with suppress(OSError):
        for entry in list(os.scandir(folder)):
            if Path(entry.name).suffix not in _CACHED_SUFFIXES:
                continue
            with suppress(OSError):  # another process removed it, or has it open on Windows
                if entry.is_file(follow_symlinks=False) and entry.stat().st_mtime < oldest:
                    os.unlink(entry.path)


def mark_used(cached: Path) -> None:
    """Note once a day that a cached file is still in use."""
    with suppress(OSError):
        if time.time() - cached.stat().st_mtime > _DAY_SECONDS:
            os.utime(cached)
