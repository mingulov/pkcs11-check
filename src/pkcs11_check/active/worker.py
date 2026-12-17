"""Internal worker. Never import or load the target native module in the CLI."""

import ctypes
import errno
import hashlib
import json
import os
import socket
import sys
from collections.abc import Callable
from pathlib import Path

from pkcs11_check.raw.api import RawPKCS11

from .catalog import CASES
from .guard import base_checks, harden
from .metadata_schedule import decode
from .probes import collect


def main() -> None:
    name, mode, strategy, limit_s, seconds_s, slot_s, expected, fixture, prior_s, info_s = sys.argv[
        1:
    ]
    limit, seconds, slot = map(int, (limit_s, seconds_s, slot_s))
    if strategy not in ("static", "breadth"):
        raise ValueError("unknown choice of case schedule")
    info_limit, info_targets = decode(info_s)
    if info_targets is not None and mode != "passive":
        raise ValueError("Named metadata requires passive mode.")
    soft = fixture == "softhsm-readonly"
    base_checks(soft)
    # Capture only the typed channel; do not allow provider stdout/stderr into reports.
    pipe = os.dup(1)
    os.dup2(0, 1)

    def emit(obj: list[object]) -> None:
        data = (json.dumps(obj, separators=(",", ":")) + "\n").encode()
        while data:
            written = os.write(pipe, data)
            if not written:
                raise RuntimeError("pipe-write")
            data = data[written:]

    try:
        harden(seconds, readonly_locks=soft)
        emit(["ready"])
        path = Path("/fixture") / name
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                return
            stream.seek(0)
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        emit(["identity", digest])
        emit(["fixture", fixture])
        if expected and digest != expected:
            emit(["blocked", "module-digest-mismatch"])
            return
        if mode == "selfcheck":
            # Use the exact same guard, namespace, mounts, descriptors and digest as
            # a real run. No native provider is opened or invoked by this control.
            def denied(fn: Callable[[], object]) -> bool:
                try:
                    fn()
                except OSError as exc:
                    return exc.errno in (errno.ENOENT, errno.EACCES, errno.EPERM, errno.EROFS)
                return False

            def safe_fork() -> None:
                pid = os.fork()
                if pid == 0:
                    os._exit(0)
                os.waitpid(pid, 0)

            lib = ctypes.CDLL(None, use_errno=True)
            out = [
                denied(lambda: socket.socket(fam).close())
                for fam in (socket.AF_INET, socket.AF_UNIX, socket.AF_NETLINK)
            ]
            out += [
                denied(safe_fork),
                denied(lambda: os.execve(sys.executable, [sys.executable, "-c", "pass"], {})),
                denied(lambda: path.open("ab").close()),
                not Path("/fixture/unrelated.txt").exists(),
                lib.syscall(435, 0, 0) == -1 and ctypes.get_errno() == errno.EPERM,
                lib.syscall(16, 0, 0, 0) == -1 and ctypes.get_errno() == errno.EPERM,
            ]
            if soft:
                import fcntl

                # Check the only sealed metadata file without reading its contents.
                leaf = next(Path("/tokens").glob("*/token.object"))
                with leaf.open("rb") as f:
                    fcntl.lockf(f.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
                    out += [
                        denied(lambda: fcntl.fcntl(f.fileno(), fcntl.F_DUPFD, 5)),
                        denied(lambda: fcntl.fcntl(f.fileno(), fcntl.F_SETFL, 0)),
                        denied(lambda: leaf.open("ab").close()),
                        denied(lambda: Path("/tokens/new").open("xb").close()),
                    ]
                    fcntl.lockf(f.fileno(), fcntl.LOCK_UN)
            emit(["selfcheck", out])
            emit(["done"])
            return
        raw = RawPKCS11.from_lib(str(path))
        emit(["interface", raw.interface_version])
        # Already inspected by RawPKCS11 when it chose the ABI table; no new native calls.
        from .views import table_result

        emit(
            [
                "function-table",
                *table_result(
                    raw.selected_function_list_names(), raw.missing_function_list_names()
                ),
            ]
        )
        mask = int(prior_s)
        assert 0 <= mask < 1 << len(CASES)
        prior = {
            c.case_id: "previous-attempt-not-repeated" for i, c in enumerate(CASES) if mask & 1 << i
        }
        collect(
            raw,
            slot_index=slot,
            active=mode == "active",
            ceiling=limit,
            strategy="static" if strategy == "static" else "breadth",
            fixture="standard" if soft else fixture,
            emit=emit,
            prior=prior,
            info_limit=info_limit,
            info_targets=info_targets,
        )
        emit(["done"])
    finally:
        os.close(pipe)
