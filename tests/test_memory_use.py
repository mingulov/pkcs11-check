"""The memory that this process uses at the moment, from the system itself."""

from __future__ import annotations

import mmap
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import memory_use

_MIB = 1024 * 1024
_BLOCK = 64 * _MIB
#: What else may change between two readings. In a long run on Windows it was 11 MiB.
_OTHER = _BLOCK // 4


def _now() -> int:
    used = memory_use.resident_bytes()
    assert used is not None
    return used


def test_it_follows_what_the_process_takes_and_gives_back() -> None:
    """In a small process: macOS moves other memory of a large one away at any time."""
    call = "from tests.test_memory_use import _take_and_give_back; _take_and_give_back()"
    root = Path(__file__).resolve().parents[1]
    done = subprocess.run(
        [sys.executable, "-c", call], cwd=root, capture_output=True, encoding="utf-8", timeout=50
    )
    assert done.returncode == 0, done.stderr


def _take_and_give_back() -> None:
    before = _now()
    with mmap.mmap(-1, _BLOCK) as block:
        assert abs(_now() - before) < _OTHER, "memory that nobody touched is not in use"
        # In small pieces: macOS counts a second block of this size even after it was freed.
        for _ in range(_BLOCK // _MIB):
            block.write(b"x" * _MIB)
        full = _now()
    assert abs(full - before - _BLOCK) < _OTHER
    assert abs(_now() - before) < _OTHER, "the highest value of the past is not asked for"


@pytest.mark.parametrize(("page", "expected"), [(4096, 69_632), (65_536, 1_114_112)])
def test_linux_counts_in_pages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, page: int, expected: int
) -> None:
    statm = tmp_path / "statm"
    statm.write_text("240 17 4 1 0 9 0\n", encoding="ascii")
    monkeypatch.setattr(memory_use, "_STATM", statm)
    monkeypatch.setattr(memory_use.mmap, "PAGESIZE", page)
    assert memory_use._from_proc() == expected


def _has_a_full_ps() -> bool:
    ps = shutil.which("ps")
    return ps is not None and Path(ps).resolve().name != "busybox"


@pytest.mark.skipif(not _has_a_full_ps(), reason="no ps here, or a small one without -p")
def test_ps_tells_the_same(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    usual = _now()
    monkeypatch.setattr(memory_use, "_STATM", tmp_path / "missing")
    assert abs(_now() - usual) < _OTHER


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no ps")
def test_a_system_without_both_has_no_number(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(memory_use, "_STATM", tmp_path / "missing")
    monkeypatch.setenv("PATH", str(tmp_path))
    assert memory_use.resident_bytes() is None


@pytest.mark.parametrize("answer", ["", "  \n", "RSS\n"])
def test_an_answer_that_is_no_number_is_an_error(
    monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    def run(command: list[str], **_: Any) -> Any:
        return subprocess.CompletedProcess(command, 0, stdout=answer)

    monkeypatch.setattr(memory_use.subprocess, "run", run)
    with pytest.raises(ValueError, match="invalid literal"):
        memory_use._from_ps()
