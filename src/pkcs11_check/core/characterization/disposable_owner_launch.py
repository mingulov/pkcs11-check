"""Explicit owner-run entry for the fixed reviewed Debian software fixture."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

from pkcs11_check.core.characterization import disposable_owner_worker as worker
from pkcs11_check.core.characterization import disposable_sandbox as sandbox
from pkcs11_check.core.characterization import disposable_transport as transport
from pkcs11_check.core.characterization.disposable_debian import PROFILE
from pkcs11_check.core.characterization.disposable_owner_export import _MAX_REPORT, verify_export
from pkcs11_check.core.characterization.disposable_owner_runtime import prepared_runtime
from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

_BOOT = (
    "import sys; sys.path.insert(0, '/runtime/site-packages'); "
    "from pkcs11_check.core.characterization.disposable_owner_worker import _owner_entry; "
    "raise SystemExit(_owner_entry())"
)
_INERT = (
    "import sys; sys.path.insert(0, '/runtime/site-packages'); "
    "from pkcs11_check.core.characterization.disposable_owner_worker import _inert_entry; "
    "raise SystemExit(_inert_entry())"
)


def _receipt() -> bytes:
    return json.dumps(
        {
            "scope": worker._SCOPE,
            "profile": PROFILE,
            "nonce": secrets.token_hex(32),
            "outer_namespaces": {
                name: os.readlink(f"/proc/self/ns/{name}") for name in transport._NAMESPACES
            },
        },
        sort_keys=True,
    ).encode("ascii")


def _run_in_root(usr: Path, site: Path, module: bytes | None) -> subprocess.CompletedProcess[bytes]:
    """Mount the verified runtime only; no provider input for the inert route."""
    transport._platform_check()
    receipt = _receipt()
    with ExitStack() as stack:
        runtime_fds = []
        for directory in (usr, site):
            fd = os.open(directory, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
            runtime_fds.append(fd)
            stack.callback(os.close, fd)
        bpf, cfg, stamp = (
            stack.enter_context(sandbox._sealed_input(data))
            for data in (
                sandbox._seccomp(),
                sandbox._CONFIG,
                receipt,
            )
        )
        mounts = [
            "/usr/bin/unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--",
            "/usr/bin/bwrap",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-ipc",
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
            "0400",
            "--ro-bind-data",
            str(cfg),
            str(worker._CONFIG_FILE),
            "--perms",
            "0400",
            "--ro-bind-data",
            str(stamp),
            str(worker._PROOF_FILE),
            "--ro-bind-fd",
            str(runtime_fds[0]),
            "/usr",
            "--dir",
            "/runtime",
            "--ro-bind-fd",
            str(runtime_fds[1]),
            "/runtime/site-packages",
            "--symlink",
            "usr/lib",
            "/lib",
            "--dir",
            "/lib64",
            "--symlink",
            "../usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/lib64/ld-linux-x86-64.so.2",
            "--chdir",
            "/",
            "--setenv",
            "LC_ALL",
            "C",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "SOFTHSM2_CONF",
            str(worker._CONFIG_FILE),
            "--setenv",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
            "1",
        ]
        descriptors = (*runtime_fds, bpf, cfg, stamp)
        if module is not None:
            provider = stack.enter_context(sandbox._sealed_input(module))
            mounts += [
                "--dir",
                "/capsule/provider",
                "--perms",
                "0400",
                "--ro-bind-data",
                str(provider),
                str(worker._MODULE),
            ]
            descriptors += (provider,)
        with tempfile.TemporaryFile(dir="/tmp") as spool:
            observed = subprocess.run(
                [
                    *mounts,
                    "--remount-ro",
                    "/",
                    "--seccomp",
                    str(bpf),
                    "--",
                    str(worker._PYTHON),
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    _BOOT if module is not None else _INERT,
                ],
                env={"LC_ALL": "C"},
                input=receipt,
                stdout=spool,
                stderr=subprocess.DEVNULL,
                timeout=180,
                pass_fds=descriptors,
                umask=0o077,
                check=False,
            )
            spool.seek(0)
            return subprocess.CompletedProcess(
                observed.args, observed.returncode, spool.read(_MAX_REPORT + 1)
            )


def inspect_runtime(bundle: Path) -> None:
    """Check exact input signatures/lock, runtime and framework bytes; no child launch."""
    with prepared_runtime(bundle):
        pass


def run_reviewed_owner(bundle: Path) -> tuple[int, Path | None]:
    """One explicit owner dispatch; never uses an ambient module or host token."""
    try:
        with prepared_runtime(bundle) as (usr, site, module):
            # The synthetic worker has no provider path even mounted. Keep this
            # first gate as a runtime qualification before owner execution.
            inert = _run_in_root(usr, site, None)
            if inert.returncode or inert.stdout != b"reviewed runtime inert fixture confirmed\n":
                raise CapsuleTransportError(
                    "The reviewed runtime failed the provider-free qualification."
                )
            observed = _run_in_root(usr, site, module)
    except (OSError, subprocess.SubprocessError) as exc:
        raise CapsuleTransportError(
            "The reviewed owner capsule could not start or finish in time."
        ) from exc
    if not observed.stdout:
        return observed.returncode or 2, None
    if verify_export(observed.stdout) != observed.returncode:
        raise CapsuleTransportError("The reviewed report and isolated process exit disagree.")
    # Only the native report is copied out. No token files, PINs, stdout from
    # the provider, or tmpfs contents are carried back to the host.
    with tempfile.NamedTemporaryFile(
        prefix="pkcs11-reviewed-softhsm-",
        suffix=".jsonl",
        dir=Path.cwd(),
        delete=False,
    ) as output:
        output.write(observed.stdout)
        report = Path(output.name)
    return observed.returncode, report
