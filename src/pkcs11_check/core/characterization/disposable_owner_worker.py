"""Private worker for one exact owner-run Debian software capsule.

No environment variable, command-line module, path alias, or skip marker can
create an admission. The native fixture only reads an in-process capability
issued after the worker has checked its isolated instance and fresh store.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
import socket
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager, redirect_stdout
from contextvars import ContextVar
from ctypes import byref
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pkcs11_check.core.characterization import disposable_transport as transport
from pkcs11_check.core.characterization.disposable_debian import _MEMBERS, PROFILE
from pkcs11_check.core.characterization.disposable_owner_export import (
    _MAX_REPORT,
    _ROSTER,
    safe_report,
)
from pkcs11_check.core.characterization.disposable_sandbox import _CONFIG
from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

if TYPE_CHECKING:
    from pkcs11_check.fixtures import RawSession
    from pkcs11_check.raw.api import RawPKCS11

_MODULE = Path("/capsule/provider/libsofthsm2.so")
_MODULE_SHA256 = next(m.sha256 for m in _MEMBERS if m.target == _MODULE.name)
_TOKENS = Path("/fixture/tokens")
_CONFIG_FILE = Path("/fixture/softhsm2.conf")
_PROOF_FILE = Path("/capsule/launch-proof.json")
_PYTHON = Path("/usr/bin/python3.13")
_PYTHON_SHA256 = "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9"
_SCOPE = "pkcs11-check/reviewed-debian-disposable/1"
_ENV = {
    "HOME": "/tmp",
    "LC_ALL": "C",
    "PWD": "/",
    "SOFTHSM2_CONF": str(_CONFIG_FILE),
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
}


def _hash(file: Path) -> str:
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        status = os.fstat(stream.fileno())
        if not stat.S_ISREG(status.st_mode) or not 0 < status.st_size <= 32 * 1024**2:
            raise CapsuleTransportError("An approved byte input is not a bounded regular file.")
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _check_fresh_inputs(tokens: Path, module: Path, digest: str) -> None:
    """Check the token dir before any module inspection that could load it."""
    try:
        fd = os.open(tokens, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            transport._identity(fd)
            if os.listdir(fd):
                raise CapsuleTransportError("The disposable token store is not empty.")
        finally:
            os.close(fd)
        if _hash(module) != digest:
            raise CapsuleTransportError("The exact disposable module bytes do not match.")
    except OSError as exc:
        raise CapsuleTransportError(
            "The reviewed disposable token store or module is missing."
        ) from exc


def _mount_type(fd: int) -> str:
    identity = transport._identity(fd)
    mount_id = str(identity["directory"][2])
    records = []
    for line in Path("/proc/self/mountinfo").read_text(encoding="ascii").splitlines():
        left, separator, right = line.partition(" - ")
        if separator and left.split()[0] == mount_id:
            records.append(right.split()[0])
    if len(records) != 1:
        raise CapsuleTransportError("The disposable store mount is not uniquely identified.")
    return records[0]


def _no_sockets() -> None:
    # Test only whether creation is permitted; never connect, bind or send.
    for family in (socket.AF_UNIX, socket.AF_INET):
        try:
            probe = socket.socket(family, socket.SOCK_STREAM)
        except PermissionError:
            pass
        else:
            probe.close()
            raise CapsuleTransportError("The disposable worker's socket deny was not verified.")


def _standard_fds_only() -> None:
    for name in os.listdir("/proc/self/fd"):
        descriptor = int(name)
        if descriptor <= 2:
            continue
        try:
            os.fstat(descriptor)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                continue  # `/proc/self/fd` enumeration already closed its own descriptor.
            raise
        raise CapsuleTransportError("Unexpected inherited descriptor in the disposable worker.")


def _readonly(file: Path) -> bool:
    return bool(os.statvfs(file).f_flag & os.ST_RDONLY)


def _verify_inner(*, inert: bool = False) -> None:
    if sys.platform != "linux" or not sys.flags.isolated or not sys.flags.no_site:
        raise CapsuleTransportError("The reviewed isolated Python worker is required.")
    if dict(os.environ) != _ENV or Path.cwd() != Path("/"):
        raise CapsuleTransportError("Disposable worker environment is not the fixed environment.")
    if any(Path(path).exists() for path in ("/etc", "/home", "/var", "/workspace", "/dev/tpm0")):
        raise CapsuleTransportError(
            "Unexpected host filesystem or device in the disposable worker."
        )
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    if (
        status.get("NoNewPrivs", "").strip() != "1"
        or status.get("Seccomp", "").strip() != "2"
        or any(int(status.get(key, "-1"), 16) != 0 for key in ("CapEff", "CapPrm", "CapAmb"))
    ):
        raise CapsuleTransportError("The worker does not have the reviewed capability boundary.")
    _standard_fds_only()
    _no_sockets()
    paths = (_PROOF_FILE, _CONFIG_FILE, _PYTHON, Path("/runtime/site-packages"))
    if not all(_readonly(path) for path in paths):
        raise CapsuleTransportError("Disposable worker inputs are not read-only mounts.")
    if _PROOF_FILE.stat().st_size > 4096 or _CONFIG_FILE.read_bytes() != _CONFIG:
        raise CapsuleTransportError("The fixed disposable configuration or receipt does not match.")
    mounted = _PROOF_FILE.read_bytes()
    if sys.stdin.buffer.read(4097) != mounted:
        raise CapsuleTransportError("Owner subprocess channel does not match the sealed receipt.")
    proof = json.loads(mounted)
    if not isinstance(proof, dict) or set(proof) != {
        "scope",
        "profile",
        "nonce",
        "outer_namespaces",
    }:
        raise CapsuleTransportError("Unexpected owner-launch receipt form.")
    if (
        not isinstance(proof["nonce"], str)
        or transport._HEX_NONCE.fullmatch(proof["nonce"]) is None
    ):
        raise CapsuleTransportError("The sealed owner-launch nonce is not valid.")
    outer = proof["outer_namespaces"]
    if (
        proof["scope"] != _SCOPE
        or proof["profile"] != PROFILE
        or not isinstance(outer, dict)
        or set(outer) != set(transport._NAMESPACES)
        or any(
            not isinstance(value, str)
            or re.fullmatch(rf"{name}:\[[0-9]+\]", value) is None
            or os.readlink(f"/proc/self/ns/{name}") == value
            for name, value in outer.items()
        )
    ):
        raise CapsuleTransportError(
            "The six isolated namespaces do not match the owner-launch scope."
        )
    if Path(sys.executable) != _PYTHON or _hash(_PYTHON) != _PYTHON_SHA256:
        raise CapsuleTransportError("Unexpected isolated Debian Python interpreter.")
    if inert:
        if _MODULE.exists() or os.listdir(_TOKENS):
            raise CapsuleTransportError("Inert qualification must not contain a module or token.")
        return
    if not _readonly(_MODULE):
        raise CapsuleTransportError("The reviewed provider bytes are not on a read-only mount.")
    for native in _MEMBERS:
        if native.target in {_MODULE.name, "softhsm2-util"}:
            continue
        artifact = Path("/usr/lib/x86_64-linux-gnu") / native.target
        if not _readonly(artifact) or _hash(artifact) != native.sha256:
            raise CapsuleTransportError("A reviewed provider dependency differs in the worker.")
    _check_fresh_inputs(_TOKENS, _MODULE, _MODULE_SHA256)


@dataclass(frozen=True)
class _Admission:
    raw: RawPKCS11 = field(repr=False)
    store_fd: int
    identity: object
    module_stat: tuple[int, int]
    slot: int
    pin: bytearray = field(repr=False)

    def check(self) -> None:
        current = _MODULE.stat(follow_symlinks=False)
        named = os.open(_TOKENS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            store_matches = (
                transport._identity(named) == transport._identity(self.store_fd) == self.identity
            )
        finally:
            os.close(named)
        if not store_matches or (current.st_dev, current.st_ino) != self.module_stat:
            raise CapsuleTransportError(
                "The reviewed disposable state is not the admitted instance."
            )


_CURRENT: ContextVar[_Admission | None] = ContextVar("reviewed_disposable_admission", default=None)


def current_admission() -> _Admission | None:
    scope = _CURRENT.get()
    if scope is not None:
        scope.check()
    return scope


def _slot_rows(raw: RawPKCS11) -> list[tuple[int, bytes, int]]:
    from pkcs11_check.raw.rv import expect_rv
    from pkcs11_check.raw.types_std import CK_SLOT_ID, CK_TOKEN_INFO, CK_ULONG, CKR_OK

    count = CK_ULONG()
    expect_rv(raw.C_GetSlotList(0, None, byref(count)), CKR_OK)
    if not 0 < count.value <= 4:
        raise CapsuleTransportError("Unexpected number of slots in the fixed software fixture.")
    buf = (CK_SLOT_ID * count.value)()
    expect_rv(raw.C_GetSlotList(0, buf, byref(count)), CKR_OK)
    if not 0 < count.value <= len(buf):
        raise CapsuleTransportError("Unstable slot inventory in the fixed software fixture.")
    rows = []
    for index in range(count.value):
        info = CK_TOKEN_INFO()
        expect_rv(raw.C_GetTokenInfo(buf[index], byref(info)), CKR_OK)
        rows.append((int(buf[index]), bytes(info.label), int(info.flags)))
    return rows


def _fresh_token(raw: RawPKCS11, so: bytearray, pin: bytearray, label: bytes) -> int:
    from pkcs11_check.raw.bootstrap import login_user, logout, open_session
    from pkcs11_check.raw.rv import expect_rv
    from pkcs11_check.raw.types_std import (
        CK_UTF8CHAR,
        CKF_RW_SESSION,
        CKF_SERIAL_SESSION,
        CKF_TOKEN_INITIALIZED,
        CKF_USER_PIN_INITIALIZED,
        CKR_OK,
        CKU_SO,
    )

    slots = _slot_rows(raw)
    if len(slots) != 1 or any(flags & int(CKF_TOKEN_INITIALIZED) for _, _, flags in slots):
        raise CapsuleTransportError("Refusing to initialize anything except the one fresh slot.")
    so_buf = (CK_UTF8CHAR * len(so)).from_buffer(so)
    label_buf = (CK_UTF8CHAR * len(label)).from_buffer_copy(label)
    expect_rv(raw.C_InitToken(slots[0][0], so_buf, len(so), label_buf), CKR_OK)
    initialized = [
        (slot, seen) for slot, seen, flags in _slot_rows(raw) if flags & int(CKF_TOKEN_INITIALIZED)
    ]
    if len(initialized) != 1 or initialized[0][1] != label:
        raise CapsuleTransportError("New token did not resolve to the unique expected slot label.")
    slot = initialized[0][0]
    session = open_session(raw, slot, CKF_RW_SESSION | CKF_SERIAL_SESSION)
    try:
        login_user(raw, session, CKU_SO, so)
        try:
            pin_buf = (CK_UTF8CHAR * len(pin)).from_buffer(pin)
            expect_rv(raw.C_InitPIN(session, pin_buf, len(pin)), CKR_OK)
        finally:
            logout(raw, session)
    finally:
        expect_rv(raw.C_CloseSession(session), CKR_OK)
    after = [
        (found, flags)
        for found, seen, flags in _slot_rows(raw)
        if seen == label and flags & int(CKF_TOKEN_INITIALIZED)
    ]
    if len(after) != 1 or after[0][0] != slot or not after[0][1] & int(CKF_USER_PIN_INITIALIZED):
        raise CapsuleTransportError(
            "Fresh test token is not bound to its initialized PIN and slot."
        )
    return slot


@contextmanager
def owner_session() -> Iterator[RawSession]:
    from pkcs11_check.fixtures import RawSession
    from pkcs11_check.raw.bootstrap import login_user, logout, open_session
    from pkcs11_check.raw.rv import expect_rv
    from pkcs11_check.raw.types_std import CKF_RW_SESSION, CKF_SERIAL_SESSION, CKR_OK, CKU_USER

    scope = current_admission()
    if scope is None:
        raise CapsuleTransportError("No reviewed disposable case is admitted to this process.")
    session = open_session(scope.raw, scope.slot, CKF_RW_SESSION | CKF_SERIAL_SESSION)
    try:
        login_user(scope.raw, session, CKU_USER, scope.pin)
        try:
            yield RawSession(scope.raw, session, scope.slot)
        finally:
            logout(scope.raw, session)
    finally:
        expect_rv(scope.raw.C_CloseSession(session), CKR_OK)


def _run_cases() -> tuple[int, bytes]:
    import pytest

    from pkcs11_check.testcases import characterization_disposable

    root = Path(characterization_disposable.__file__).parent
    paths = sorted(root.glob("probe_*.py"))
    if {p.name for p in paths} != _ROSTER or any(p.is_symlink() for p in paths):
        raise CapsuleTransportError("The installed disposable case roster does not match review.")
    rows: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]

    class Receipts:
        def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
            if len(rows) >= 510:
                raise CapsuleTransportError("The reviewed receipt exceeded its phase bound.")
            rows.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": report.nodeid,
                    "when": report.when,
                    "outcome": report.outcome,
                    "user_properties": report.user_properties,
                }
            )

    status = int(
        pytest.main(
            [
                "-c",
                os.devnull,
                "--rootdir",
                "/runtime/site-packages",
                "--confcutdir",
                str(root),
                "-p",
                "no:cacheprovider",
                "-p",
                "no:terminal",
                *map(str, paths),
            ],
            plugins=[Receipts()],
        )
    )
    rows.append({"$report_type": "SessionFinish", "exitstatus": status})
    return status, safe_report(rows)


def _run_reviewed_inner() -> tuple[int, bytes]:
    # This routine is called only by the fixed owner launcher in a bare root.
    # Direct invocation must prove the physical boundary before _any_ raw call.
    _verify_inner()
    store_fd = os.open(_TOKENS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if _mount_type(store_fd) != "tmpfs" or os.listdir(store_fd):
            raise CapsuleTransportError("The exact disposable token store is not fresh tmpfs.")
        identity = transport._identity(store_fd)
        module = _MODULE.stat(follow_symlinks=False)
        from pkcs11_check.raw.api import RawPKCS11
        from pkcs11_check.raw.rv import expect_rv
        from pkcs11_check.raw.types_std import CKR_OK

        so = bytearray(secrets.token_hex(16), "ascii")
        pin = bytearray(secrets.token_hex(16), "ascii")
        label = ("p11-disposable-" + secrets.token_hex(8)).encode("ascii").ljust(32)
        raw = RawPKCS11.from_lib(str(_MODULE), interface="2.40")
        expect_rv(raw.C_Initialize(None), CKR_OK)
        try:
            slot = _fresh_token(raw, so, pin, label)
            so[:] = bytes(len(so))
            scope = _Admission(raw, store_fd, identity, (module.st_dev, module.st_ino), slot, pin)
            active = _CURRENT.set(scope)
            try:
                return _run_cases()
            finally:
                _CURRENT.reset(active)
        finally:
            so[:] = bytes(len(so))
            pin[:] = bytes(len(pin))
            expect_rv(raw.C_Finalize(None), CKR_OK)
    finally:
        os.close(store_fd)


def _inert_entry() -> int:
    try:
        _verify_inner(inert=True)
        descriptor = os.open(_TOKENS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if _mount_type(descriptor) != "tmpfs":
                raise CapsuleTransportError("Inert worker did not receive a tmpfs fixture.")
        finally:
            os.close(descriptor)
        from pkcs11_check.core.characterization.disposable_rehearsal import rehearse

        rehearse()
        print("reviewed runtime inert fixture confirmed")
        return 0
    except (CapsuleTransportError, OSError, ValueError):
        return 2


def _owner_entry() -> int:
    import resource  # The explicitly launched owner worker is Linux-only.

    try:
        # Limit file writes in this fresh sandbox (including its parent-owned
        # anonymous output spool) before any provider byte is loaded.
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (_MAX_REPORT, _MAX_REPORT))
        with redirect_stdout(sys.stderr):
            status, report = _run_reviewed_inner()
        sys.stdout.buffer.write(report)
        return status
    except (CapsuleTransportError, OSError, ValueError):
        return 2
