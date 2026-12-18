"""Fixed bare-root placement contract for an inert Linux capsule rehearsal.

This source can stage reviewed bytes for a bounded process, but the only
entry point rehearses an inert stand-in. It grants no fixture admission.
"""

from __future__ import annotations

import errno
import os
import platform
import struct
import subprocess
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager

from pkcs11_check.core.characterization import disposable_transport as transport
from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

_CONFIG = (
    b"directories.tokendir = /fixture/tokens\nobjectstore.backend = file\nslots.removable = false\n"
)
_INERT_INPUT = b"inert input only"
_RESULT = b"isolated inert capsule confirmed\n"
_NAMESPACES = transport._NAMESPACES
_MAX_INPUT = 16 * 1024**2


def _seccomp() -> bytes:
    """Pre-exec, Linux x86-64 only, with socket and namespace changes denied.

    A full framework worker still needs its own reviewed post-launch policy.
    """
    load, eq, ge, ret = 0x20, 0x15, 0x35, 0x06
    kill, allow, refuse = 0x80000000, 0x7FFF0000, 0x00050000 | errno.EPERM
    audit_arch_x86_64 = 0xC000003E
    operations = [
        (load, 0, 0, 4),
        (eq, 1, 0, audit_arch_x86_64),
        (ret, 0, 0, kill),
        (load, 0, 0, 0),
        (ge, 0, 1, 0x40000000),
        (ret, 0, 0, kill),  # Block x32 ABI.
    ]
    syscall_numbers = (
        41,
        53,  # socket, socketpair
        101,
        155,
        165,
        166,  # ptrace, pivot_root, mount, umount2
        248,
        249,
        250,
        272,  # add_key, request_key, keyctl, unshare
        298,
        303,
        304,
        308,  # perf_event_open, name_to_handle_at, open_by_handle_at, setns
        321,
        323,  # bpf, userfaultfd
        425,
        426,
        427,  # io_uring_setup, io_uring_enter, io_uring_register
        428,
        429,
        430,
        431,
        432,
        433,
        442,  # new mount API and mount_setattr
    )
    for number in syscall_numbers:
        operations.extend(((eq, 0, 1, number), (ret, 0, 0, refuse)))
    operations.append((ret, 0, 0, allow))
    return b"".join(struct.pack("<HBBI", *instruction) for instruction in operations)


@contextmanager
def _sealed_input(data: bytes) -> Iterator[int]:
    import fcntl

    if not 0 < len(data) <= _MAX_INPUT:
        raise CapsuleTransportError("An inert sandbox input is outside its byte bound.")
    fd = os.memfd_create("p11-approved-input", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        if os.write(fd, data) != len(data):
            raise CapsuleTransportError("Did not copy the complete approved input.")
        fcntl.fcntl(fd, transport._F_ADD_SEALS, transport._REQUIRED_SEALS)
        if (
            fcntl.fcntl(fd, transport._F_GET_SEALS) & transport._REQUIRED_SEALS
            != transport._REQUIRED_SEALS
        ):
            raise CapsuleTransportError("The staged input could not be sealed.")
        os.lseek(fd, 0, os.SEEK_SET)
        yield fd
    finally:
        os.close(fd)


def _mount_plan(program: int, provider_input: int, config: int, bpf: int) -> list[str]:
    """No caller-controlled mount targets, inherited environment, or shell."""
    command = [
        "/usr/bin/unshare",
        "--user",
        "--map-root-user",
        "--net",
        "--",
        "/usr/bin/bwrap",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/fixture",
        "--perms",
        "0700",
        "--dir",
        "/fixture/tokens",
        "--dir",
        "/capsule",
        "--perms",
        "0500",
        "--ro-bind-data",
        str(program),
        "/capsule/inert-program",
        "--perms",
        "0400",
        "--ro-bind-data",
        str(provider_input),
        "/capsule/input",
        "--perms",
        "0400",
        "--ro-bind-data",
        str(config),
        "/fixture/softhsm2.conf",
        "--remount-ro",
        "/",
        "--chdir",
        "/fixture",
        "--setenv",
        "LC_ALL",
        "C",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "SOFTHSM2_CONF",
        "/fixture/softhsm2.conf",
    ]
    for name in _NAMESPACES:
        outside = os.readlink(f"/proc/self/ns/{name}")
        command.extend(("--setenv", f"P11_OUTER_{name.upper()}", outside))
    return [*command, "--seccomp", str(bpf), "--", "/capsule/inert-program"]


def _rehearse(inert_program: bytes) -> bytes:
    """Execute the test-built inert substitute, never a provider or utility."""
    transport._platform_check()
    if platform.machine() != "x86_64":
        raise CapsuleTransportError("The inert seccomp rehearsal requires Linux x86-64.")
    try:
        with ExitStack() as stack:
            fds = tuple(
                stack.enter_context(_sealed_input(data))
                for data in (inert_program, _INERT_INPUT, _CONFIG, _seccomp())
            )
            result = subprocess.run(
                _mount_plan(fds[0], fds[1], fds[2], fds[3]),
                env={"LC_ALL": "C"},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=15,
                pass_fds=fds,
                umask=0o077,
                check=False,
            )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CapsuleTransportError("The fixed inert sandbox launch is unavailable.") from exc
    if result.returncode != 0 or result.stdout != _RESULT:
        raise CapsuleTransportError(
            f"The inert mount/namespace rehearsal declined (exit {result.returncode})."
        )
    return result.stdout
