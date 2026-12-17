"""Pin individual empty-token fixture files. Never bind a caller's entire token store."""

from __future__ import annotations

import contextlib
import ctypes
import fcntl
import os
import re
import stat
from collections.abc import Iterator
from pathlib import Path

from .isolation import FixtureUnavailableError
from .schema import Pins

SOFTHSM_CONFIG = (
    b"directories.tokendir = /tokens\nobjectstore.backend = file\n"
    b"log.level = ERROR\nslots.removable = false\n"
)
UUID_COMPONENT = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")


def require(ok: object) -> None:
    if not ok:
        raise FixtureUnavailableError("invalid-disposable-softhsm-store")


def _memory_owned(fd: int, *, directory: bool) -> None:
    s = os.fstat(fd)
    b = (ctypes.c_long * 32)()
    require(
        ctypes.CDLL(None, use_errno=True).fstatfs(fd, ctypes.byref(b)) == 0 and b[0] == 0x01021994
    )
    require(s.st_uid == os.geteuid() and (s.st_mode & 0o077) == 0)
    if directory:
        require(stat.S_ISDIR(s.st_mode) and s.st_mode & 0o777 == 0o700)
    else:
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size <= 65536)


@contextlib.contextmanager
def sealed_store(path: Path | None) -> Iterator[Pins]:
    if path is None:
        yield ()
        return
    p = Path(path).absolute()
    require(
        p.parent in (Path("/tmp"), Path("/dev/shm"))
        and re.fullmatch(r"p11-active-empty-[a-zA-Z0-9_-]{6,80}", p.name)
    )
    with contextlib.ExitStack() as stack:

        def keep(fd: int) -> int:
            stack.callback(os.close, fd)
            return fd

        mode = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        root = keep(os.open(p, mode | os.O_DIRECTORY))
        _memory_owned(root, directory=True)
        names = os.listdir(root)
        require(len(names) == 1 and UUID_COMPONENT.fullmatch(names[0]))
        name = names[0]
        token = keep(os.open(name, mode | os.O_DIRECTORY, dir_fd=root))
        _memory_owned(token, directory=True)
        leaves = set(os.listdir(token))
        require("token.object" in leaves and leaves <= {"token.object", "token.lock", "generation"})
        pairs = []
        for leaf in sorted(leaves):
            # Reject nonregular nodes before open, revalidate the opened inode,
            # and pin it; a subsequent directory rename cannot change the mount.
            meta = os.stat(leaf, dir_fd=token, follow_symlinks=False)
            require(stat.S_ISREG(meta.st_mode))
            fd = keep(os.open(leaf, mode, dir_fd=token))
            _memory_owned(fd, directory=False)
            pinned = os.fstat(fd)
            require((pinned.st_dev, pinned.st_ino) == (meta.st_dev, meta.st_ino))
            pairs.append((fd, "/tokens/" + name + "/" + leaf))
        require(set(os.listdir(token)) == leaves and os.listdir(root) == names)
        cfg = keep(
            os.memfd_create(
                "pkcs11-check-public-fixture-config", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
            )
        )
        require(os.write(cfg, SOFTHSM_CONFIG) == len(SOFTHSM_CONFIG))
        os.lseek(cfg, 0, os.SEEK_SET)
        # Linux UAPI constants used even if an otherwise supported CPython was
        # compiled against headers that omit the symbolic constants.
        fcntl.fcntl(cfg, getattr(fcntl, "F_ADD_SEALS", 1033), 0x0F)
        require(fcntl.fcntl(cfg, getattr(fcntl, "F_GET_SEALS", 1034)) & 0x0F == 0x0F)
        yield tuple(pairs + [(cfg, "/fixture/softhsm.conf")])
