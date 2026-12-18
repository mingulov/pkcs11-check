"""Inert Linux parent/worker descriptor rehearsal, not disposable admission.

The worker understands one fixed synthetic effect only. It cannot import a
provider, run a user command, or accept paths or operation names.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

_SCOPE = "pkcs11-check/inert-disposable-transport/1"
_MARKER = "synthetic-worker-marker"
_NAMESPACES = ("mnt", "net", "pid", "user", "ipc", "uts")
_HEX_NONCE = re.compile(r"[0-9a-f]{64}\Z")
_MAX_PROOF = 4096

# Stable Linux UAPI in include/uapi/linux/fcntl.h and asm-generic/fcntl.h.
# CPython conditionally exports these names based on its build-time headers.
# Actual sealing still uses and checks the Linux kernel; there is no emulation.
_F_ADD_SEALS = 1024 + 9
_F_GET_SEALS = 1024 + 10
_REQUIRED_SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008  # SEAL, SHRINK, GROW, WRITE


class CapsuleTransportError(ValueError):
    """The fixed synthetic transport could not be verified."""


def _platform_check() -> None:
    names = ("memfd_create", "MFD_CLOEXEC", "MFD_ALLOW_SEALING")
    if sys.platform != "linux" or not all(hasattr(os, name) for name in names):
        raise CapsuleTransportError("Synthetic transport requires Linux sealed memfd support.")


def _identity(state: int) -> dict[str, Any]:
    item = os.fstat(state)
    if (
        not stat.S_ISDIR(item.st_mode)
        or stat.S_IMODE(item.st_mode) != 0o700
        or item.st_uid != os.geteuid()
    ):
        raise CapsuleTransportError("The synthetic directory is not private to this account.")
    info = Path(f"/proc/self/fdinfo/{state}").read_text(encoding="ascii")
    mounts = re.findall(r"^mnt_id:\s+([0-9]+)\s*$", info, flags=re.MULTILINE)
    if len(mounts) != 1:
        raise CapsuleTransportError("The synthetic directory's mount identity is unavailable.")
    return {
        "directory": [item.st_dev, item.st_ino, int(mounts[0])],
        "namespaces": {name: os.readlink(f"/proc/self/ns/{name}") for name in _NAMESPACES},
    }


def _sealed(payload: bytes) -> int:
    import fcntl

    if not 0 < len(payload) <= _MAX_PROOF:
        raise CapsuleTransportError("Synthetic proof exceeds its byte bound.")
    fd = os.memfd_create("pkcs11-check-inert-proof", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        if os.write(fd, payload) != len(payload):
            raise CapsuleTransportError("Synthetic proof was not written completely.")
        fcntl.fcntl(fd, _F_ADD_SEALS, _REQUIRED_SEALS)
        if fcntl.fcntl(fd, _F_GET_SEALS) & _REQUIRED_SEALS != _REQUIRED_SEALS:
            raise CapsuleTransportError("The kernel did not apply every required seal.")
    except (OSError, CapsuleTransportError):
        os.close(fd)
        raise
    return fd


def _issue(state: int) -> tuple[int, str]:
    if os.listdir(state):
        raise CapsuleTransportError("Synthetic writable state is not fresh.")
    nonce = secrets.token_hex(32)
    proof = {"scope": _SCOPE, "nonce": nonce, "identity": _identity(state)}
    return _sealed(json.dumps(proof, sort_keys=True).encode("ascii")), nonce


def _worker(proof: int, state: int) -> None:
    import fcntl

    if proof == state:
        raise CapsuleTransportError("Synthetic proof and state descriptors must be distinct.")
    seals = fcntl.fcntl(proof, _F_GET_SEALS)
    if seals & _REQUIRED_SEALS != _REQUIRED_SEALS:
        raise CapsuleTransportError("Synthetic proof is not sealed.")
    if not 0 < os.fstat(proof).st_size <= _MAX_PROOF:
        raise CapsuleTransportError("Synthetic proof exceeds its byte bound.")
    stamp = json.loads(os.pread(proof, _MAX_PROOF + 1, 0))
    if not isinstance(stamp, dict) or set(stamp) != {"scope", "nonce", "identity"}:
        raise CapsuleTransportError("Unexpected synthetic proof format.")
    nonce = stamp["nonce"]
    if (
        stamp["scope"] != _SCOPE
        or type(nonce) is not str
        or _HEX_NONCE.fullmatch(nonce) is None
        or stamp["identity"] != _identity(state)
    ):
        raise CapsuleTransportError("Synthetic proof scope or capsule identity does not match.")
    if os.listdir(state):
        raise CapsuleTransportError("Synthetic transport state was reused or changed.")

    # Atomic one-shot effect, anchored to the exact inherited directory FD.
    marker = os.open(
        _MARKER,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=state,
    )
    with os.fdopen(marker, "w", encoding="ascii") as handle:
        handle.write(nonce)


def check_synthetic_transport() -> None:
    """Test the same-mount and same-instance Linux channel with no provider."""
    _platform_check()
    try:
        with tempfile.TemporaryDirectory(prefix="p11-inert-transport-", dir="/tmp") as directory:
            state = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                proof, nonce = _issue(state)
                try:
                    raw = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            "-B",
                            str(Path(__file__).resolve()),
                            str(proof),
                            str(state),
                        ],
                        cwd=directory,
                        env={},
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        timeout=15,
                        pass_fds=(proof, state),
                        check=False,
                    )
                    if raw.returncode != 0:
                        raise CapsuleTransportError(
                            "The synthetic worker did not verify the channel."
                        )
                finally:
                    os.close(proof)
                if os.listdir(state) != [_MARKER]:
                    raise CapsuleTransportError(
                        "The synthetic worker did not use the exact directory."
                    )
                marker = os.open(_MARKER, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=state)
                with os.fdopen(marker, "rb") as handle:
                    if handle.read(65) != nonce.encode("ascii"):
                        raise CapsuleTransportError("The synthetic worker's proof did not match.")
            finally:
                os.close(state)
    except CapsuleTransportError:
        raise
    except (OSError, subprocess.SubprocessError) as exc:
        raise CapsuleTransportError("Synthetic transport is unavailable on this host.") from exc


def _main() -> int:
    """Private worker entry point; the only effect is the inert one-shot marker."""
    try:
        _platform_check()
        if len(sys.argv) != 3 or not all(arg.isdecimal() and len(arg) <= 8 for arg in sys.argv[1:]):
            return 2
        proof, state = map(int, sys.argv[1:])
        if min(proof, state) < 3:
            return 2
        _worker(proof, state)
    except (OSError, ValueError, UnicodeError, RecursionError):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
