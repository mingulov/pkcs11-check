"""Provider-free fixture provisioning and native subprocess rehearsal.

The only allowed executable is this package's fixed Python child. The only
allowed case writes one marker from an inert bootstrap record; no provider,
external credential, caller-supplied paths, or real admission is accepted.
"""

from __future__ import annotations

import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from pkcs11_check.core.characterization import disposable_transport as transport
from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

_SCOPE = "pkcs11-check/inert-disposable-fixture/1"
_CONFIG_NAME = "softhsm2.conf"
_CONFIG = b"directories.tokendir = tokens\nobjectstore.backend = file\nslots.removable = false\n"
_STORE = "tokens"
_BOOTSTRAP = "inert-bootstrap"
_EFFECT = "inert-case-effect"
_ENV = {"LC_ALL": "C", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
_MAX_BYTE_FILE = 4096


@contextmanager
def _directory(path: str, *, parent: int | None = None) -> Iterator[int]:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _write(parent: int, name: str, content: bytes) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as file:
        file.write(content)


def _read(parent: int, name: str) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or not 0 < info.st_size <= _MAX_BYTE_FILE
        ):
            raise CapsuleTransportError(
                "The fixed fixture file is not privately owned and bounded."
            )
        data = file.read(_MAX_BYTE_FILE + 1)
        if len(data) != info.st_size:
            raise CapsuleTransportError("The fixed fixture file changed during readback.")
        return data


def _issue(state: int) -> int:
    identity = transport._identity(state)
    if os.listdir(state):
        raise CapsuleTransportError("The fixture directory is not fresh.")
    os.mkdir(_STORE, mode=0o700, dir_fd=state)
    _write(state, _CONFIG_NAME, _CONFIG)
    with _directory(_STORE, parent=state) as store:
        proof = {
            "scope": _SCOPE,
            "state": identity,
            "store": transport._identity(store),
            "nonce": secrets.token_hex(32),
        }
    return transport._sealed(json.dumps(proof, sort_keys=True).encode("ascii"))


@contextmanager
def _verified_store(proof: int, state: int) -> Iterator[tuple[int, bytes]]:
    import fcntl

    if proof == state:
        raise CapsuleTransportError(
            "The fixture proof and directory cannot be the same descriptor."
        )
    seals = fcntl.fcntl(proof, transport._F_GET_SEALS)
    if seals & transport._REQUIRED_SEALS != transport._REQUIRED_SEALS:
        raise CapsuleTransportError("The fixture proof is not sealed.")
    size = os.fstat(proof).st_size
    if not 0 < size <= transport._MAX_PROOF:
        raise CapsuleTransportError("The fixture proof exceeds its byte bound.")
    stamp = json.loads(os.pread(proof, size, 0))
    if not isinstance(stamp, dict) or set(stamp) != {"scope", "state", "store", "nonce"}:
        raise CapsuleTransportError("Unexpected fixture proof format.")
    nonce = stamp["nonce"]
    if (
        stamp["scope"] != _SCOPE
        or type(nonce) is not str
        or transport._HEX_NONCE.fullmatch(nonce) is None
        or stamp["state"] != transport._identity(state)
    ):
        raise CapsuleTransportError("Fixture capsule identity does not match.")
    if set(os.listdir(state)) != {_CONFIG_NAME, _STORE} or _read(state, _CONFIG_NAME) != _CONFIG:
        raise CapsuleTransportError("The generated configuration is not the exact fixture.")
    try:
        with _directory(_STORE, parent=state) as store:
            if stamp["store"] != transport._identity(store):
                raise CapsuleTransportError("Fixture store identity does not match.")
            if stamp["store"]["directory"][2] != stamp["state"]["directory"][2]:
                raise CapsuleTransportError("The fixture store is not on the same private mount.")
            yield store, nonce.encode("ascii")
    except NotADirectoryError as exc:
        raise CapsuleTransportError("The fixture store is not the prepared directory.") from exc


def _bootstrap(proof: int, state: int) -> None:
    """Fixed inert executable substitute; never initializes a PKCS#11 token."""
    with _verified_store(proof, state) as (store, nonce):
        if os.listdir(store):
            raise CapsuleTransportError("The bootstrap store is not empty.")
        _write(store, _BOOTSTRAP, nonce)


def _consume(proof: int, state: int) -> None:
    """Fixed inert library substitute invoked by exactly one packaged pytest case."""
    with _verified_store(proof, state) as (store, nonce):
        if os.listdir(store) != [_BOOTSTRAP] or _read(store, _BOOTSTRAP) != nonce:
            raise CapsuleTransportError("Bootstrap evidence is missing, changed or already used.")
        _write(store, _EFFECT, nonce)


def _read_effect(proof: int, state: int) -> None:
    with _verified_store(proof, state) as (store, nonce):
        if set(os.listdir(store)) != {_BOOTSTRAP, _EFFECT} or _read(store, _EFFECT) != nonce:
            raise CapsuleTransportError("The synthetic test did not use the prepared store.")


def _worker_command(phase: str, proof: int, state: int) -> list[str]:
    # -I ignores inherited Python setup. Import only the current installation;
    # locating it via this file also permits running from a source checkout.
    launch = (
        "import sys; sys.path.insert(0, sys.argv.pop(1)); "
        "from pkcs11_check.core.characterization.disposable_rehearsal import _main; "
        "raise SystemExit(_main())"
    )
    package_root = Path(__file__).resolve().parents[3]
    return [
        sys.executable,
        "-I",
        "-B",
        "-c",
        launch,
        str(package_root),
        phase,
        str(proof),
        str(state),
    ]


def rehearse() -> None:
    """Launch one provider-free fixture case through the native child runner."""
    from pkcs11_check.core.file_runner import _run_subprocess_tee

    transport._platform_check()
    try:
        with tempfile.TemporaryDirectory(prefix="p11-inert-fixture-", dir="/tmp") as directory:
            with _directory(directory) as state:
                proof = _issue(state)
                try:
                    boot = subprocess.run(
                        _worker_command("bootstrap", proof, state),
                        cwd=directory,
                        env=_ENV,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=15,
                        pass_fds=(proof, state),
                        check=False,
                    )
                    if boot.returncode != 0:
                        raise CapsuleTransportError("The inert fixture bootstrap was unsuccessful.")
                    rc, _, _, _ = _run_subprocess_tee(
                        _worker_command("case", proof, state),
                        cwd=Path(directory),
                        env=_ENV,
                        pass_fds=(proof, state),
                        timeout=15,
                    )
                    if rc != 0:
                        raise CapsuleTransportError("The inert case was not admitted and executed.")
                    _read_effect(proof, state)
                finally:
                    os.close(proof)
    except (OSError, subprocess.SubprocessError) as exc:
        raise CapsuleTransportError(
            "Synthetic fixture rehearsal is unavailable on this host."
        ) from exc


def _run_case(proof: int, state: int) -> int:
    import pytest

    class Fixture:
        @pytest.fixture
        def p11_fixture_rehearsal(self) -> Callable[[], None]:
            return lambda: _consume(proof, state)

    case = Path(__file__).with_name("_disposable_rehearsal_case.py")
    return int(
        pytest.main(
            [
                "-c",
                os.devnull,
                "--rootdir",
                ".",
                "--noconftest",
                "-p",
                "no:cacheprovider",
                "-p",
                "no:terminal",
                f"{case}::test_inert_fixture",
            ],
            plugins=[Fixture()],
        )
    )


def _main() -> int:
    try:
        transport._platform_check()
        if dict(os.environ) != _ENV:
            return 2
        if len(sys.argv) != 4 or not all(arg.isdecimal() and len(arg) <= 8 for arg in sys.argv[2:]):
            return 2
        phase, proof, state = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
        if min(proof, state) < 3:
            return 2
        with _directory(".") as current:
            if transport._identity(current) != transport._identity(state):
                return 2
        if phase == "bootstrap":
            _bootstrap(proof, state)
            return 0
        if phase == "case":
            return _run_case(proof, state)
    except (OSError, ValueError, UnicodeError, RecursionError):
        pass
    return 2
