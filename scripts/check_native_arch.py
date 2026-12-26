"""CI gate: the interpreter and the modules really are the CPU type the job claims.

A platform job proves nothing when Python or the provider runs emulated or in
another width: Windows on ARM runs x64 programs, and a container can silently use
the host image. ``platform.machine()`` cannot tell (it reports the machine, not the
process), so this reads the machine field of the PE or ELF header of the running
interpreter and of every module given, and the ctypes sizes of this process.

Usage: python scripts/check_native_arch.py {windows-arm64,i386,armv7,s390x} FILE...
"""

from __future__ import annotations

import ctypes
import struct
import sys
import sysconfig
from pathlib import Path

#: arch -> (binary format, header machine field, pointer bytes, CK_ULONG bytes)
ARCHES: dict[str, tuple[str, int, int, int]] = {
    "windows-arm64": ("PE", 0xAA64, 8, 4),
    "i386": ("ELF32", 0x03, 4, 4),
    "armv7": ("ELF32", 0x28, 4, 4),
    "s390x": ("ELF64", 0x16, 8, 8),
}


def binary_machine(path: Path) -> tuple[str, int]:
    """(format, machine field) of a PE or ELF file."""
    with path.open("rb") as stream:
        head = stream.read(64)
        if head[:4] == b"\x7fELF" and len(head) >= 20:
            bits = {1: "ELF32", 2: "ELF64"}.get(head[4])
            order = {1: "<H", 2: ">H"}.get(head[5])
            if bits is not None and order is not None:
                return bits, struct.unpack_from(order, head, 18)[0]
        elif head[:2] == b"MZ" and len(head) >= 64:
            stream.seek(struct.unpack_from("<I", head, 60)[0])
            signature = stream.read(6)
            if len(signature) == 6 and signature[:4] == b"PE\0\0":
                return "PE", struct.unpack_from("<H", signature, 4)[0]
    raise ValueError(f"not a PE or ELF file: {path}")


def wrong_files(arch: str, files: list[Path]) -> list[str]:
    """Why these binaries are not of ``arch``; empty when all of them are."""
    form, machine = ARCHES[arch][:2]
    found = []
    for path in files:
        actual = binary_machine(path)
        if actual != (form, machine):
            found.append(f"{path}: {actual[0]} machine {actual[1]:#x}, not {form} {machine:#x}")
    return found


def main(arguments: list[str]) -> int:
    from pkcs11_check.raw.types_std import CK_ULONG

    arch, *modules = arguments
    if not modules:
        raise SystemExit("name at least one module to check")
    pointer, ulong = ARCHES[arch][2:]
    interpreter = Path(getattr(sys, "_base_executable", None) or sys.executable).resolve()
    found = wrong_files(arch, [interpreter, *map(Path, modules)])
    for label, actual, expected in (
        ("pointer", ctypes.sizeof(ctypes.c_void_p), pointer),
        ("CK_ULONG", ctypes.sizeof(CK_ULONG), ulong),
    ):
        if actual != expected:
            found.append(f"{label} is {actual} bytes, not {expected}")
    for line in found:
        print(f"::error::{line}")
    if found:
        return 1
    print(
        f"{arch}: {sysconfig.get_platform()} interpreter and {len(modules)} module(s), "
        f"pointer {pointer} bytes, CK_ULONG {ulong} bytes"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
