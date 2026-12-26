"""The CI platform gate must refuse a binary of another CPU type or width."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_native_arch as gate  # noqa: E402

sys.path.pop(0)


def _pe(machine: int) -> bytes:
    head = bytearray(64)
    head[:2] = b"MZ"
    struct.pack_into("<I", head, 60, 64)
    return bytes(head) + b"PE\0\0" + struct.pack("<H", machine)


def _elf(bits: int, machine: int, *, big_endian: bool = False) -> bytes:
    head = bytearray(64)
    head[:6] = b"\x7fELF" + bytes((bits, 2 if big_endian else 1))
    struct.pack_into(">H" if big_endian else "<H", head, 18, machine)
    return bytes(head)


@pytest.mark.parametrize(
    ("arch", "good", "bad"),
    [
        ("windows-arm64", _pe(0xAA64), _pe(0x8664)),
        ("i386", _elf(1, 0x03), _elf(2, 0x3E)),
        ("armv7", _elf(1, 0x28), _elf(2, 0xB7)),
        ("s390x", _elf(2, 0x16, big_endian=True), _elf(2, 0x3E)),
        ("s390x", _elf(2, 0x16, big_endian=True), _elf(1, 0x16, big_endian=True)),
    ],
)
def test_only_the_claimed_cpu_type_passes(
    tmp_path: Path, arch: str, good: bytes, bad: bytes
) -> None:
    right, wrong = tmp_path / "right", tmp_path / "wrong"
    right.write_bytes(good)
    wrong.write_bytes(bad)
    assert gate.wrong_files(arch, [right]) == []
    (line,) = gate.wrong_files(arch, [right, wrong])
    assert str(wrong) in line


@pytest.mark.parametrize("data", [b"", b"MZ", b"\x7fELF", b"text" * 32])
def test_an_unreadable_binary_is_refused(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "module"
    path.write_bytes(data)
    with pytest.raises(ValueError, match="not a PE"):
        gate.binary_machine(path)


def test_the_running_interpreter_is_readable() -> None:
    if sys.platform == "darwin":
        pytest.skip("Mach-O interpreter: no platform job here reads it")
    interpreter = Path(getattr(sys, "_base_executable", None) or sys.executable)
    assert gate.binary_machine(interpreter.resolve())[0] in ("PE", "ELF32", "ELF64")
