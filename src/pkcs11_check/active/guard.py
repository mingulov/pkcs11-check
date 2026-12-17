"""Mandatory restrictions for the trusted software-fixture worker, before dlopen."""

import ctypes
import errno
import fcntl
import os
import resource
import stat
from pathlib import Path

from .isolation import SYSCALLS, FixtureUnavailableError


def base_checks(softhsm: bool = False) -> None:
    expected = {"PWD", "LC_CTYPE"}
    if softhsm:
        if (
            os.environ.get("SOFTHSM2_CONF") != "/fixture/softhsm.conf"
            or not os.statvfs("/tokens").f_flag & os.ST_RDONLY
        ):
            raise FixtureUnavailableError("fixture-store-not-readonly")
        expected.add("SOFTHSM2_CONF")
    libc = ctypes.CDLL(None, use_errno=True)
    hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)
    caps = (ctypes.c_uint32 * 6)()
    if (
        os.geteuid() == 0
        or libc.capget(ctypes.byref(hdr), ctypes.byref(caps)) != 0
        or any(caps)
        or libc.prctl(39, 0, 0, 0, 0) != 1
        or set(os.environ) - expected
        or any(Path(p).exists() for p in ("/proc", "/etc", "/dev", "/home", "/workspace"))
    ):
        raise FixtureUnavailableError("fixture-namespace-not-verified")
    for fd in range(3, 256):
        try:
            fcntl.fcntl(fd, fcntl.F_GETFD)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                continue
        raise FixtureUnavailableError("inherited-descriptor")
    sin, sout, serr = (os.fstat(fd) for fd in (0, 1, 2))
    if not (
        stat.S_ISFIFO(sout.st_mode)
        and stat.S_ISCHR(sin.st_mode)
        and sin.st_rdev == os.makedev(1, 3)
        and stat.S_ISCHR(serr.st_mode)
        and serr.st_rdev == os.makedev(1, 3)
    ):
        raise FixtureUnavailableError("unexpected-standard-descriptor")


def harden(seconds: int, *, readonly_locks: bool = False) -> None:
    if not 1 <= seconds <= 300:
        raise FixtureUnavailableError("budget-out-of-bounds")
    for key, value in (
        (resource.RLIMIT_CPU, seconds),
        (resource.RLIMIT_AS, 384 << 20),
        (resource.RLIMIT_NOFILE, 32),
        (resource.RLIMIT_FSIZE, 0),
        (resource.RLIMIT_CORE, 0),
    ):
        _, hard = resource.getrlimit(key)
        limit = value if hard == resource.RLIM_INFINITY else min(hard, value)
        resource.setrlimit(key, (limit, limit))
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x00050000 | errno.EPERM)
    if not ctx:
        raise FixtureUnavailableError("seccomp-init")
    try:
        for name in SYSCALLS:
            nr = lib.seccomp_syscall_resolve_name(name.encode())
            if nr >= 0 and lib.seccomp_rule_add(ctx, 0x7FFF0000, nr, 0) != 0:
                raise FixtureUnavailableError("seccomp-rule")
        if readonly_locks:

            class Arg(ctypes.Structure):
                _fields_ = [
                    ("arg", ctypes.c_uint),
                    ("op", ctypes.c_uint),
                    ("a", ctypes.c_uint64),
                    ("b", ctypes.c_uint64),
                ]

            lib.seccomp_rule_add_array.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_int,
                ctypes.c_uint,
                ctypes.POINTER(Arg),
            ]
            for cmd in (fcntl.F_GETFL, fcntl.F_GETFD, fcntl.F_SETLK, fcntl.F_SETLKW):
                exact = Arg(1, 4, cmd, 0)
                if lib.seccomp_rule_add_array(
                    ctx,
                    0x7FFF0000,
                    lib.seccomp_syscall_resolve_name(b"fcntl"),
                    1,
                    ctypes.byref(exact),
                ):
                    raise FixtureUnavailableError("seccomp-lock-rule")
        if lib.seccomp_load(ctx) != 0:
            raise FixtureUnavailableError("seccomp-load")
    finally:
        lib.seccomp_release(ctx)
