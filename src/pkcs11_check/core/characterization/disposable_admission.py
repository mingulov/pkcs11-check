"""Bind explicit operator opt-in to a native profile invocation and target.

This is not a sandbox or an assertion about what a provider's configuration
points to. The operator separately supplies the authorized disposable system.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

SCHEMA = "pkcs11-check/profile-disposable-admission/1"
NATIVE_OPTION = "--p11-profile-disposable-receipt"
NATIVE_DEST = "p11_profile_disposable_receipt"
_SCOPE = "public-ro-session-objects-only"
_INTERFACES = {"auto", "2.40", "3.0", "3.1", "3.2"}
_HEX64 = re.compile("[0-9a-f]{64}")
_HEX32 = re.compile("[0-9a-f]{32}")
_MAX_FILE = 8192
_MAX_MODULE = 512 * 1024**2
_TTL = 24 * 3600


class AdmissionError(ValueError):
    """Explicit disposable profile could not be bound before native calls."""


def _stat_tuple(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _open_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )


def _module_path_stat(path: Path) -> os.stat_result:
    info = path.stat(follow_symlinks=False)
    if os.name != "nt" or not stat.S_ISREG(info.st_mode):
        return info

    # CPython's Windows path stat aliases ctime to birthtime, while fstat
    # reports the handle's actual metadata change time (CPython #157671).
    # Keep the full descriptor stamp, and tie it to the same regular path
    # before and after opening using their shared file identity and size/mtime.
    fd = os.open(path, _open_flags())
    try:
        opened = os.fstat(fd)
        later = path.stat(follow_symlinks=False)
    finally:
        os.close(fd)
    if (
        not stat.S_ISREG(opened.st_mode)
        or not stat.S_ISREG(later.st_mode)
        or not opened.st_ino
        or _stat_tuple(info) != _stat_tuple(later)
        or _stat_tuple(info)[:4] != _stat_tuple(opened)[:4]
    ):
        raise AdmissionError("The selected profile module changed during verification.")
    return opened


def _module_identity(module: Path) -> tuple[Path, str, tuple[int, ...]]:
    try:
        path = module.resolve(strict=True)
        if not path.is_file():
            raise AdmissionError("The selected profile module is not a regular file.")
        # Times are compared only between answers of the same call: under QEMU user emulation
        # fstat has whole seconds, and stat of the same file has nanoseconds.
        named = _module_path_stat(path)
        with os.fdopen(os.open(path, _open_flags()), "rb") as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= _MAX_MODULE:
                raise AdmissionError("The selected profile module is not a bounded regular file.")
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
            after = os.fstat(handle.fileno())
        stamp = _stat_tuple(named)
        current = _module_path_stat(path)
        if (
            not stat.S_ISREG(current.st_mode)
            or stamp != _stat_tuple(current)
            or stamp[:3] != _stat_tuple(before)[:3]
            or _stat_tuple(before) != _stat_tuple(after)
        ):
            raise AdmissionError("The selected profile module changed during verification.")
        return path, digest, stamp
    except OSError as exc:
        raise AdmissionError("The selected profile module cannot be verified.") from exc


@dataclass(frozen=True)
class DisposableAdmission:
    """A verified assertion of scope/bytes, not verified provider isolation."""

    module: Path
    slot: int
    interface: str
    _stamp: tuple[int, ...]

    def check_unchanged(self) -> None:
        try:
            current = _module_path_stat(self.module)
        except OSError as exc:
            raise AdmissionError("The selected profile module changed or is missing.") from exc
        if not stat.S_ISREG(current.st_mode) or _stat_tuple(current) != self._stamp:
            raise AdmissionError("The selected profile module changed after admission.")


def _check_selection(slot: int, interface: str) -> None:
    if type(slot) is not int or not 0 <= slot < 2**31 or interface not in _INTERFACES:
        raise AdmissionError("The disposable profile requires a concrete slot index and interface.")


def create_disposable_receipt(path: Path, *, module: Path, slot: int, interface: str) -> None:
    """Create fresh bounded native input *after* a separate explicit owner opt-in."""
    _check_selection(slot, interface)
    target, digest, _ = _module_identity(module)
    payload = json.dumps(
        {
            "schema": SCHEMA,
            "scope": _SCOPE,
            "issued": int(time.time()),
            "nonce": secrets.token_hex(16),
            "module": str(target),
            "sha256": digest,
            "slot": slot,
            "interface": interface,
        },
        sort_keys=True,
    ).encode("utf-8")
    if len(payload) > _MAX_FILE:
        raise AdmissionError("The disposable profile receipt is outside its input bound.")
    created: tuple[int, int] | None = None
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            info = os.fstat(fd)
            created = info.st_dev, info.st_ino
            handle = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with handle:
            if handle.write(payload) != len(payload):
                raise OSError("Incomplete disposable profile receipt write")
    except BaseException as exc:
        if created is not None:
            # O_EXCL failed before establishing `created` for an existing file.
            # Never remove a path that no longer names our just-created inode.
            try:
                found = path.lstat()
                if stat.S_ISREG(found.st_mode) and created == (found.st_dev, found.st_ino):
                    path.unlink()
            except OSError:
                pass  # A retained incomplete private receipt will not validate.
        if not isinstance(exc, OSError):
            raise
        raise AdmissionError("Could not create a new private disposable profile receipt.") from exc


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise AdmissionError("Duplicate field in disposable profile receipt.")
        value[key] = item
    return value


def _read(path: Path) -> dict[str, Any]:
    try:
        if path.is_symlink() or not path.is_file():
            raise AdmissionError("Disposable profile receipt must be a regular file, not a link.")
        with os.fdopen(os.open(path, _open_flags()), "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= _MAX_FILE:
                raise AdmissionError("Disposable profile receipt is not a bounded regular file.")
            if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise AdmissionError("Disposable profile receipt is not owner-private.")
            payload = handle.read(_MAX_FILE + 1)
            if len(payload) != info.st_size or _stat_tuple(info) != _stat_tuple(
                os.fstat(handle.fileno())
            ):
                raise AdmissionError("Disposable profile receipt changed during verification.")
        observed = json.loads(payload, object_pairs_hook=_unique)
    except (OSError, json.JSONDecodeError, UnicodeError, RecursionError) as exc:
        raise AdmissionError("Cannot read the disposable profile receipt.") from exc
    if not isinstance(observed, dict) or set(observed) != {
        "schema",
        "scope",
        "issued",
        "nonce",
        "module",
        "sha256",
        "slot",
        "interface",
    }:
        raise AdmissionError("Invalid disposable profile receipt shape.")
    return observed


def verify_disposable_receipt(
    path: Path,
    *,
    module: Path,
    slot: int,
    interface: str,
) -> DisposableAdmission:
    """Refuse an absent, altered, expired, or different-target admission before load."""
    _check_selection(slot, interface)
    observed = _read(path)
    issued = observed["issued"]
    if (
        observed["schema"] != SCHEMA
        or observed["scope"] != _SCOPE
        or type(issued) is not int
        or not 0 <= int(time.time()) - issued < _TTL
        or not isinstance(observed["nonce"], str)
        or not _HEX32.fullmatch(observed["nonce"])
        or not isinstance(observed["sha256"], str)
        or not _HEX64.fullmatch(observed["sha256"])
        or type(observed["slot"]) is not int
    ):
        raise AdmissionError("Disposable profile receipt has invalid scope or lifetime.")
    if observed["slot"] != slot or observed["interface"] != interface:
        raise AdmissionError(
            "Disposable profile receipt does not match the selected slot/interface."
        )
    target, digest, stamp = _module_identity(module)
    if observed["module"] != str(target) or observed["sha256"] != digest:
        raise AdmissionError("Disposable profile receipt does not match the selected module bytes.")
    return DisposableAdmission(target, slot, interface, stamp)


def verify_profile_targets(targets: list[str]) -> None:
    """Require explicit real dedicated profile paths; no target expansion."""
    from pkcs11_check.core.test_selection import get_testcases_root
    from pkcs11_check.testcases.characterization import probe_files
    from pkcs11_check.testcases.characterization_disposable import disposable_probe_files

    if not targets:
        raise AdmissionError("Disposable profiling requires explicit dedicated case targets.")
    root = get_testcases_root()
    allowed = {*probe_files(root), *disposable_probe_files(root)}
    if any(Path(target.partition("::")[0]).resolve() not in allowed for target in targets):
        raise AdmissionError("Disposable profiling admission only covers dedicated profile cases.")


_NATIVE_SCOPE: pytest.StashKey[DisposableAdmission] = pytest.StashKey()


def config_admission(config: pytest.Config) -> DisposableAdmission | None:
    """Only pytest invocation argv may carry the receipt; addopts is not approval."""
    value = config.getoption(NATIVE_DEST, default=None)
    if value is None:
        return None
    cached = config.stash.get(_NATIVE_SCOPE, None)
    if cached is not None:
        cached.check_unchanged()
        return cached
    occurrences = []
    args = config.invocation_params.args
    for idx, arg in enumerate(args):
        if arg == NATIVE_OPTION and idx + 1 < len(args):
            occurrences.append(args[idx + 1])
        elif arg.startswith(f"{NATIVE_OPTION}="):
            occurrences.append(arg.split("=", 1)[1])
    if occurrences != [value]:
        raise AdmissionError("Disposable profile requires one explicit native receipt argument.")
    module = config.getoption("p11_module", default=None)
    slot = config.getoption("p11_slot", default=None)
    interface = config.getoption("p11_interface", default=None)
    if module is None or slot is None or interface is None:
        raise AdmissionError(
            "Disposable profile requires explicit native module, slot, and interface."
        )
    admission = verify_disposable_receipt(
        Path(value), module=Path(module), slot=slot, interface=interface
    )
    config.stash[_NATIVE_SCOPE] = admission
    return admission
