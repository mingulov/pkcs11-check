"""The C compiler for the native test modules: it must build for the running interpreter.

On Windows on ARM the ``gcc`` on PATH can be an x64 one, whose DLL an ARM64 Python
cannot load. There a compiler is used only when its target is ARM64.
"""

from __future__ import annotations

import shutil
import subprocess
import sysconfig


def native_compiler() -> str | None:
    """First of gcc, cc and clang that builds loadable modules here, or None."""
    for name in ("gcc", "cc", "clang"):
        found = shutil.which(name)
        if found is None:
            continue
        if sysconfig.get_platform() != "win-arm64" or _target(found).startswith(
            ("aarch64", "arm64")
        ):
            return found
    return None


def _target(compiler: str) -> str:
    result = subprocess.run(
        [compiler, "-dumpmachine"], capture_output=True, encoding="utf-8", timeout=60
    )
    return result.stdout.strip() if result.returncode == 0 else ""
