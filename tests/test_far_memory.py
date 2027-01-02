"""Memory of a file that is far from all other memory, with a closed range around it."""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from pkcs11_check.core import _far_memory
from pkcs11_check.core._far_memory import far_memory

_LINUX = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc/self/maps")
#: 64 KiB is a whole number of pages on every system.
SIZE = 1 << 16


def _file(path: Path, size: int = SIZE) -> int:
    file = os.open(path, os.O_RDWR | os.O_CREAT | int(getattr(os, "O_BINARY", 0)))
    os.write(file, bytes(size))
    return file


def _places(path: Path) -> list[tuple[int, int, str]]:
    """Where a file is in the memory of this process, with what lies directly on both sides."""
    found = []
    for line in Path("/proc/self/maps").read_text(encoding="utf-8").splitlines():
        place, access, *_ = line.split()
        start, end = (int(each, 16) for each in place.split("-"))
        found.append((start, end, access, line.endswith(f" {path}")))
    own = [each for each in found if each[3]]
    ends = {end for each in own for end in each[:2]}
    return [each[:3] for each in found if each in own or ends & set(each[:2])]


def _closed() -> list[str]:
    lines = Path("/proc/self/maps").read_text(encoding="utf-8").splitlines()
    return [line for line in lines if "---p" in line]


@pytest.mark.parametrize("is_far", [True, False])
def test_a_change_is_in_the_file(
    tmp_path: Path, is_far: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_args: object) -> int:
        raise OSError("no")

    if not is_far:
        monkeypatch.setattr(_far_memory, "map_memory", refuse)
    file = _file(tmp_path / "a", 2 * SIZE)
    memory = far_memory(file, SIZE)
    os.close(file)
    assert len(memory) == SIZE and memory.format == "B"
    memory[10:14] = b"here"
    assert (tmp_path / "a").read_bytes() == bytes(10) + b"here" + bytes(2 * SIZE - 14)


@_LINUX
def test_on_both_sides_nobody_can_write(tmp_path: Path) -> None:
    file = _file(tmp_path / "a")
    memory = far_memory(file, SIZE)
    os.close(file)
    here = ctypes.addressof(ctypes.c_char.from_buffer(memory))
    below, own, above = _places(tmp_path / "a")
    assert own == (here, here + SIZE, "rw-s")
    for side in (below, above):
        assert side[2] == "---p" and side[1] - side[0] >= 1 << 24
    a_function = ctypes.cast(ctypes.pythonapi.Py_GetVersion, ctypes.c_void_p).value or 0
    others = [id(object()), ctypes.addressof(ctypes.c_int()), a_function]
    if sys.maxsize > 1 << 32:  # with addresses of 32 bits nothing can be so far away
        assert all(abs(each - here) > 1 << 32 for each in others)


@_LINUX
def test_it_goes_when_nobody_has_a_part_of_it(tmp_path: Path) -> None:
    file, before = _file(tmp_path / "a"), _closed()
    memory = far_memory(file, SIZE)
    os.close(file)
    numbers = memory[8:24].cast("Q")
    assert _closed() != before
    del memory
    numbers[1] = 7
    assert int.from_bytes((tmp_path / "a").read_bytes()[16:24], sys.byteorder) == 7
    del numbers
    assert _places(tmp_path / "a") == [] and _closed() == before


@_LINUX
def test_if_the_file_is_refused_nothing_is_left_behind(tmp_path: Path) -> None:
    (tmp_path / "a").write_bytes(bytes(SIZE))
    before = _closed()
    only_to_read = os.open(tmp_path / "a", os.O_RDONLY)
    with pytest.raises(OSError, match="denied"):
        far_memory(only_to_read, SIZE)
    os.close(only_to_read)
    assert _closed() == before


_WRITES_TOO_FAR = """
import ctypes, os, sys
from pkcs11_check.core._far_memory import far_memory
memory = far_memory(os.open(sys.argv[1], os.O_RDWR), 1 << 16)
memory[:4] = b"kept"
here = ctypes.addressof(ctypes.c_char.from_buffer(memory))
ctypes.memset(here + int(sys.argv[2]), 0x41, 1 << 20)
"""


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no closed range")
@pytest.mark.parametrize("start", [-(1 << 20), 1 << 16, 1 << 23])
def test_a_long_write_ends_the_process_before_it_gets_here(tmp_path: Path, start: int) -> None:
    os.close(_file(tmp_path / "a"))
    done = subprocess.run(
        [sys.executable, "-c", _WRITES_TOO_FAR, str(tmp_path / "a"), str(start)],
        check=False,
        capture_output=True,
    )
    assert done.returncode in (-signal.SIGSEGV, -signal.SIGBUS), done.stderr
    assert (tmp_path / "a").read_bytes() == b"kept" + bytes(SIZE - 4)
