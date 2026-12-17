"""Check a physically empty fixture namespace, kernel call allowlist, and deadlines. No provider."""

import ctypes
import errno
import fcntl
import json
import os
import resource
import socket
import sys
from pathlib import Path

sys.path.insert(0, "/checked")
from isolation import SYSCALLS


def denied(fn):
    try:
        fn()
    except OSError as exc:
        return exc.errno in (errno.ENOENT, errno.EACCES, errno.EPERM, errno.EROFS)
    return False


# These checks occur BEFORE loading any native provider. No `/proc`, host dirs,
# system config, device directory, program home, or unrelated files exposed.
libc = ctypes.CDLL(None, use_errno=True)
cap_header = (ctypes.c_uint32 * 2)(0x20080522, 0)
cap_data = (ctypes.c_uint32 * 6)()
ret = libc.capget(ctypes.byref(cap_header), ctypes.byref(cap_data))
before = {
    "capabilities_zero": ret == 0 and not any(cap_data),
    "not_root": os.geteuid() != 0,
    "no_new_privs": libc.prctl(39, 0, 0, 0, 0) == 1,
    "empty_environment": set(os.environ) <= {"PWD", "LC_CTYPE"},
    "public_file_only": Path("/checked/public.txt").read_bytes() == b"public-fixture",
    "original_tree_absent": all(
        not Path(x).exists() for x in ("/workspace", "/home", "/proc", "/etc", "/dev")
    ),
    "unrelated_file_absent": not Path("/checked/unrelated.txt").exists(),
    "ro_mount": denied(lambda: open("/checked/public.txt", "ab").close()),
}


def is_open(fd):
    try:
        fcntl.fcntl(fd, fcntl.F_GETFD)
        return True
    except OSError as exc:
        assert exc.errno == errno.EBADF
        return False


before["empty_fds"] = not any(is_open(i) for i in range(3, 256))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
resource.setrlimit(resource.RLIMIT_AS, (192 << 20, 192 << 20))
resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
lib = ctypes.CDLL("libseccomp.so.2")
lib.seccomp_init.argtypes = [ctypes.c_uint32]
lib.seccomp_init.restype = ctypes.c_void_p
lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
lib.seccomp_load.argtypes = [ctypes.c_void_p]
lib.seccomp_release.argtypes = [ctypes.c_void_p]
ctx = lib.seccomp_init(0x00050000 | errno.EPERM)
assert ctx
for s in SYSCALLS:
    n = lib.seccomp_syscall_resolve_name(s.encode())
    if n >= 0:
        assert lib.seccomp_rule_add(ctx, 0x7FFF0000, n, 0) == 0
assert lib.seccomp_load(ctx) == 0
lib.seccomp_release(ctx)


def harmless_fork():
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)


def syscall_is_denied(name):
    n = lib.seccomp_syscall_resolve_name(name.encode())
    assert n >= 0
    return libc.syscall(n, 0, 0, 0, 0, 0, 0) == -1 and ctypes.get_errno() == errno.EPERM


checks = {
    **before,
    "inet_denied": denied(lambda: socket.socket(socket.AF_INET).close()),
    "unix_denied": denied(lambda: socket.socket(socket.AF_UNIX).close()),
    "netlink_denied": denied(lambda: socket.socket(socket.AF_NETLINK).close()),
    "fork_denied": denied(harmless_fork),
    "clone3_denied": syscall_is_denied("clone3"),
    "exec_denied": denied(lambda: os.execve("/usr/bin/python3.13", ["python", "-c", "pass"], {})),
    "device_ioctl_denied": syscall_is_denied("ioctl"),
    "mount_denied": syscall_is_denied("mount"),
    "ptrace_denied": syscall_is_denied("ptrace"),
}
print(json.dumps(checks), flush=True)
if not all(checks.values()):
    sys.exit(1)
if "--hold" in sys.argv:
    while True:
        pass
