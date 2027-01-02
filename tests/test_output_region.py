"""Gigabytes of output need only a few MiB of memory, and what is missing in them is still seen."""

from __future__ import annotations

import ctypes
import errno
import mmap
import os
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check.core import _far_memory
from pkcs11_check.testcases._probes import _emit, _progress, honeypot

_WINDOW = honeypot._REPEATED_BYTES
_LENGTH = 40 * _WINDOW + 8

pytestmark = pytest.mark.skipif(
    not hasattr(mmap, "MAP_ANONYMOUS"), reason="output regions need POSIX mmap"
)


@pytest.fixture(autouse=True)
def _state_of_the_probe_child(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_emit, "_large_region", False)


@pytest.fixture()
def region() -> Iterator[honeypot.OutputRegion]:
    made = honeypot.output_region(_LENGTH)
    yield made
    made.close()


@pytest.fixture()
def repeated(region: honeypot.OutputRegion) -> honeypot.OutputRegion:
    if not region.own_from:
        pytest.skip("this system does not map the same memory many times")
    return region


def _write(region: honeypot.OutputRegion, start: int, data: bytes) -> None:
    ctypes.memmove(ctypes.addressof(region.view) + start, data, len(data))


def test_every_byte_of_the_region_is_there(region: honeypot.OutputRegion) -> None:
    assert len(region.view) == region.length == _LENGTH
    for at in (0, _WINDOW - 1, _WINDOW, region.own_from, _LENGTH - 1):
        region.view[at] = 0xA5
        assert region.mapping[at] == 0xA5
    assert _emit._large_region


def test_linux_repeats_the_memory(region: honeypot.OutputRegion) -> None:
    if not os.path.exists("/proc/self/status"):
        pytest.skip("Linux only")
    assert region.own_from == 39 * _WINDOW


def test_the_end_has_memory_of_its_own(repeated: honeypot.OutputRegion) -> None:
    """What was written early must not count as written at the end."""
    assert repeated.length - repeated.own_from >= honeypot._OWN_BYTES
    size = repeated.length - repeated.own_from
    repeated.mark_unwritten(repeated.own_from, size)

    _write(repeated, 0, b"\x5a" * repeated.own_from)

    assert repeated.first_unwritten(repeated.own_from, size) == repeated.own_from
    assert repeated.mapping[_WINDOW + 5] == 0x5A  # the same memory as at 5


def test_a_missing_piece_is_found_where_it_is(region: honeypot.OutputRegion) -> None:
    start = region.length - 1032
    region.mark_unwritten(start, 1032)
    assert region.first_unwritten(start, 1032) == start
    _write(region, start, b"\x5a" * 1024)
    assert region.first_unwritten(start, 1032) == region.length - 8
    _write(region, start + 1024, bytes(8))
    assert region.first_unwritten(start, 1032) == region.length - 8
    assert region.first_unwritten(start, 1032, zeros_are_data=True) is None
    _write(region, region.length - 1, b"\x01")
    assert region.first_unwritten(start, 1032) is None


@pytest.mark.skipif(not _progress.can_measure(), reason="memory is measured on Linux only")
def test_a_full_region_takes_little_memory(
    monkeypatch: pytest.MonkeyPatch, repeated: honeypot.OutputRegion
) -> None:
    monkeypatch.setattr(_progress, "_SHARED_BYTES", 64 << 20)
    before = _progress.take_sample(os.getpid())
    ctypes.memset(repeated.view, 7, repeated.length)
    after = _progress.take_sample(os.getpid())

    assert before is not None and after is not None
    if not os.access("/proc/self/smaps_rollup", os.R_OK):
        pytest.skip("this kernel does not count shared pages once")
    assert after.memory_bytes - before.memory_bytes < 4 * _WINDOW


@pytest.mark.skipif(not _progress.can_measure(), reason="memory is measured on Linux only")
@pytest.mark.parametrize("kind", ["MAP_PRIVATE", "MAP_SHARED"])
def test_memory_that_is_really_taken_is_counted(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    monkeypatch.setattr(_progress, "_SHARED_BYTES", 16 << 20)
    if kind == "MAP_SHARED" and not os.access("/proc/self/smaps_rollup", os.R_OK):
        pytest.skip("this kernel does not count shared pages once")
    size = 64 << 20
    before = _progress.take_sample(os.getpid())
    with mmap.mmap(-1, size, flags=getattr(mmap, kind) | mmap.MAP_ANONYMOUS) as taken:
        for page in range(0, size, mmap.PAGESIZE):
            taken[page] = 1
        after = _progress.take_sample(os.getpid())

    assert before is not None and after is not None
    assert after.memory_bytes - before.memory_bytes > size * 3 // 4


def test_without_a_count_of_shared_pages_only_the_own_ones_count() -> None:
    """A process is not ended for a number that may stand for the same few pages."""
    gigabytes = str(4 << 20)
    status = {"VmRSS": f"{int(gigabytes) + 1000} kB", "VmSwap": "24 kB", "RssShmem": gigabytes}
    assert _progress._memory_bytes(-1, status) == 1024 * 1024
    assert _progress._memory_bytes(-1, {"VmRSS": "5 kB"}) == 5 * 1024


def _fails(*_args: Any, **_kwargs: Any) -> Any:
    raise OSError(errno.ENOMEM, "not here")


@pytest.mark.parametrize("step", ["memory", "first mapping", "later mapping", "no function"])
def test_a_system_that_does_not_repeat_memory_gives_a_plain_region(
    monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    """The mapping that failed may have left a hole, so all of the region is new."""
    real = honeypot._reserve
    reserved: list[int] = []

    def reserve(length: int) -> Any:
        reserved.append(length)
        return real(length)

    def repeat(address: int, _count: int) -> None:
        libc = ctypes.CDLL(None)
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        assert libc.munmap(address + _WINDOW, _WINDOW) == 0
        raise OSError(errno.ENOMEM, "too many mappings")

    monkeypatch.setattr(honeypot, "_reserve", reserve)
    if step == "memory":
        monkeypatch.setattr(honeypot, "_shared_memory", _fails)
    elif step == "first mapping":
        monkeypatch.setattr(honeypot, "_repeat_memory", _fails)
    elif step == "later mapping":
        monkeypatch.setattr(honeypot, "_repeat_memory", repeat)
    else:
        _far_memory._system.cache_clear()
        monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: object())

    region = honeypot.output_region(3 * _WINDOW)
    try:
        assert region.own_from == 0
        assert reserved == [3 * _WINDOW] * 2
        for at in range(0, region.length, mmap.PAGESIZE):
            region.view[at] = 1
        assert region.mapping[_WINDOW] == region.mapping[region.length - mmap.PAGESIZE] == 1
    finally:
        region.close()


def test_a_file_stands_in_where_there_is_no_memory_file(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(os, "memfd_create", raising=False)
    memory = honeypot._shared_memory(4096)
    try:
        # No hole: writing to one on a full disk ends the process.
        assert os.fstat(memory).st_size == 4096
        assert os.pread(memory, 4096, 0) == bytes(4096)
        with mmap.mmap(memory, 4096) as first, mmap.mmap(memory, 4096) as second:
            first[7] = 9
            assert second[7] == 9
    finally:
        os.close(memory)


def test_no_region_at_all_is_said(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mmap, "mmap", _fails)
    with pytest.raises(honeypot.HoneypotUnavailable, match="not here"):
        honeypot.output_region(_LENGTH)
    monkeypatch.delattr(mmap, "MAP_ANONYMOUS")
    with pytest.raises(honeypot.HoneypotUnavailable, match="POSIX"):
        honeypot.output_region(_LENGTH)
    assert not _emit._large_region
