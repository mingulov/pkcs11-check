"""One private child's checked observation. This is not device attestation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from pkcs11_check.core.target_runtime import (
    TARGET_ATTEST_NONCE_ENV,
    TARGET_ATTEST_PATH_ENV,
    ChildTarget,
    PrivateTargetProof,
)
from pkcs11_check.core.target_selection import ResolvedTarget

_NAME = "target-attestation.json"
_STAMP = re.compile(r"([0-9a-f]{48}):([0-9]{1,24}):([0-9]{1,24})")


@dataclass(frozen=True, slots=True)
class TargetAttestation:
    path: Path = field(repr=False)
    nonce: str = field(repr=False)
    directory: tuple[int, int] = field(repr=False)
    proof: PrivateTargetProof = field(repr=False)

    def environment(self) -> dict[str, str]:
        dev, ino = self.directory
        return {
            TARGET_ATTEST_PATH_ENV: str(self.path),
            TARGET_ATTEST_NONCE_ENV: f"{self.nonce}:{dev}:{ino}",
        }


@contextmanager
def _directory(path: Path) -> Iterator[tuple[int, tuple[int, int]]]:
    if (
        os.name != "posix"
        or path.name != _NAME
        or not path.is_absolute()
        or path.parent.resolve(strict=True) != path.parent
    ):
        raise ValueError
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError
        yield fd, (info.st_dev, info.st_ino)
    finally:
        os.close(fd)


def prepare_target_attestation(path: Path, binding: ChildTarget) -> TargetAttestation:
    """Bind the existing private unit directory, without a leaf write."""
    try:
        with _directory(path) as (fd, directory):
            try:
                os.stat(_NAME, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return TargetAttestation(path, secrets.token_hex(24), directory, binding[1])
            raise ValueError
    except (OSError, RuntimeError, TypeError, ValueError):
        raise ValueError("Cannot prepare private target observation") from None


def _bytes(nonce: str, proof: PrivateTargetProof, slot_index: int, raw_id: int) -> bytes:
    return (
        json.dumps(
            {
                "schema": 1,
                "nonce": nonce,
                "binding": proof.binding,
                "slot_index": slot_index,
                "raw_id": raw_id,
            },
            separators=(",", ":"),
        ).encode("ascii")
        + b"\n"
    )


def publish_target_attestation(
    env: Mapping[str, str], binding: ChildTarget | None, target: ResolvedTarget | None
) -> None:
    """Call only after confirming the fixture's actual target against its parent binding."""
    path, stamp = env.get(TARGET_ATTEST_PATH_ENV), env.get(TARGET_ATTEST_NONCE_ENV)
    if path is None and stamp is None:
        return
    try:
        if path is None or stamp is None or binding is None or target is None:
            raise ValueError
        match = _STAMP.fullmatch(stamp)
        proof = binding[1]
        if (
            match is None
            or type(target.slot_index) is not int
            or type(target.raw_id) is not int
            or (target.slot_index, target.raw_id) != (proof.slot_index, proof.raw_id)
        ):
            raise ValueError
        nonce, dev, ino = match.groups()
        data = _bytes(nonce, proof, target.slot_index, target.raw_id)
        with _directory(Path(path)) as (directory_fd, directory):
            if directory != (int(dev), int(ino)):
                raise ValueError
            flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL
            fd = os.open(_NAME, flags, 0o600, dir_fd=directory_fd)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(directory_fd)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise ValueError("Cannot publish private target observation") from None


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mode,
        info.st_uid,
        info.st_nlink,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def verify_target_attestation(ticket: TargetAttestation) -> str:
    """Read the exact issued leaf once; refuse missing, stale or substituted data."""
    expected = _bytes(ticket.nonce, ticket.proof, ticket.proof.slot_index, ticket.proof.raw_id)
    try:
        with _directory(ticket.path) as (directory_fd, directory):
            if directory != ticket.directory:
                raise ValueError
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(_NAME, flags, dir_fd=directory_fd)
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(before.st_mode)
                    or before.st_uid != os.getuid()
                    or before.st_mode & 0o077
                    or before.st_nlink != 1
                    or before.st_size != len(expected)
                ):
                    raise ValueError
                data = stream.read(len(expected) + 1)
                after = os.fstat(stream.fileno())
                named = os.stat(_NAME, dir_fd=directory_fd, follow_symlinks=False)
                if _identity(before) != _identity(after) or _identity(after) != _identity(named):
                    raise ValueError
            if data != expected:
                raise ValueError
            return hashlib.sha256(data).hexdigest()
    except (OSError, RuntimeError, TypeError, ValueError):
        raise ValueError("Cannot verify private target observation") from None
