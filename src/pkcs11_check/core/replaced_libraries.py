"""Find a library of the module that it does not get in our processes, only in one of its own.

Python loads OpenSSL for its modules `hashlib` and `ssl`. If that is a shared library, as with the
Python of most Linux systems, the loader gives it to each later file that asks for the same name.
The `RPATH` of the module does not count then: a module with its own OpenSSL is tested with the one
of the system. This file is also the process that looks. It must not import the package or
`hashlib`, or both views would be the same.
"""

from __future__ import annotations

import ctypes
import filecmp
import json
import os
import re
import signal
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

#: Seconds for a module to load. One that needs more is not looked at.
_LOAD_SECONDS = 30
#: The name that the loader goes by: ``libcrypto.so.3`` for the file ``libcrypto.so.3.2.1``.
_ASKED_NAME = re.compile(r".*\.so(?:\.\d+)?(?=$|\.)")
REMEDY = (
    "Install pkcs11-check with a Python that has its OpenSSL inside: "
    "`uv tool install --managed-python pkcs11-check`"
)


def replaced_libraries(module: Path) -> list[dict[str, str]]:
    """Each library that the module has alone (``own``) and the one in our processes (``used``).

    Only on Linux, which says what a process has loaded. Empty if nothing is wrong, and if the
    module does not load: others say that. A library that the module loads later is not seen.
    """
    if sys.platform != "linux":
        return []
    from pkcs11_check.core.time_factor import stretched  # not in the process that looks

    seconds = stretched(_LOAD_SECONDS)
    command = [sys.executable, "-I", "-S", __file__, os.path.abspath(module), str(seconds)]
    try:
        run = subprocess.run(
            command,
            capture_output=True,
            timeout=2 * seconds,
            check=False,
            stdin=subprocess.DEVNULL,
        )
        alone, ours = (json.loads(line) for line in run.stdout.splitlines())
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    return _replaced(alone, ours)


def told(module: Path, tell: Callable[[str], None]) -> dict[str, Any]:
    """The same for ``provenance.module``, with a warning for each. Empty if nothing is wrong."""
    found = replaced_libraries(module)
    for one in found:
        tell(f"{words(one)}. {REMEDY}")
    return {"replaced_libraries": found} if found else {}


def words(one: Mapping[str, Any]) -> str:
    """One of them as a sentence without its end."""
    return (
        f"the module runs with {one.get('used')}, which Python has loaded, "
        f"and not with its own {one.get('own')}"
    )


def _replaced(alone: list[str], ours: list[str]) -> list[dict[str, str]]:
    by_name = {_asked_name(path): path for path in ours}
    return [
        {"own": _short(path), "used": _short(used)}
        for path in alone
        if path not in ours and (used := by_name.get(_asked_name(path))) and not _same(path, used)
    ]


def _asked_name(path: str) -> str:
    name = os.path.basename(path)
    return found[0] if (found := _ASKED_NAME.match(name)) else name


def _same(one: str, other: str) -> bool:
    try:
        return filecmp.cmp(one, other, shallow=False)
    except OSError:
        return False


def _short(path: str) -> str:
    """Without the name of a person: reports are often public."""
    home = os.path.expanduser("~").rstrip("/")
    return f"~{path[len(home) :]}" if home and path.startswith(f"{home}/") else path


def _files_with(module: str, *, alone: bool, seconds: int) -> list[str]:
    """Load the module as the tests do, and give the files of this process."""
    signal.alarm(seconds)  # It ends this process also while the module hangs.
    try:
        ctypes.CDLL(module)
    except OSError:
        # Beside the library of Python it can miss a function that only its own one has.
        if alone:
            raise
    with open("/proc/self/maps", encoding="utf-8", errors="surrogateescape") as maps:
        fields = [line.rstrip("\n").split(None, 5) for line in maps]
    return list(dict.fromkeys(one[5] for one in fields if len(one) == 6 and one[5][0] == "/"))


def _look(module: str, seconds: int) -> None:
    """Write one line for the module alone, and one for it beside the libraries of Python."""
    answer = os.dup(1)
    os.dup2(2, 1)  # The module can write too.
    child = os.fork()
    if child:
        os.waitpid(child, 0)
        import hashlib  # noqa: F401
        import ssl  # noqa: F401
    try:
        files = _files_with(module, alone=child == 0, seconds=seconds)
        os.write(answer, json.dumps(files).encode() + b"\n")
    finally:
        os._exit(0)  # without the end of the module


if __name__ == "__main__":
    _look(sys.argv[1], int(sys.argv[2]))
