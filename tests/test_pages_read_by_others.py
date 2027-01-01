"""Another process may read all the memory of this one. That is no read by the module.

Tools for debugging do it, and so does a process on the runners of GitHub: it reads each mapping
of a process from its first page to its last one, through ``/proc/PID/mem``.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check.raw import forbidden_pages
from pkcs11_check.raw.forbidden_pages import PAGE, Pool

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="only Linux has these regions")


@pytest.fixture
def memory() -> Iterator[int]:
    """What the other process would open. It reads in the same way."""
    opened = os.open("/proc/self/mem", os.O_RDONLY)
    yield opened
    os.close(opened)


class Reader:
    """It reads the pages of a pool in a row, so many more before each look at them."""

    def __init__(self, pool: Pool, memory: int, steps: list[int], *, backwards: bool = False):
        self.pool, self.memory, self.steps = pool, memory, steps
        self.pages = list(range(len(pool._touched)))
        if backwards:
            self.pages.reverse()
        self.look = pool._mincore
        pool._mincore = self

    def __call__(self, *args: Any) -> int:
        count = self.steps.pop(0) if self.steps else 0
        for page in self.pages[:count]:
            os.pread(self.memory, 1, self.pool._base + page * PAGE)
        del self.pages[:count]
        return int(self.look(*args))


@pytest.mark.parametrize("backwards", [False, True])
@pytest.mark.parametrize("seen", [1, 2, 3, 9, 10, 11, 12, 13, 1000])
def test_a_look_in_the_middle_of_such_a_read(memory: int, seen: int, backwards: bool) -> None:
    pool = Pool(slots=8)
    early = pool.place(b"an argument of an earlier call", tag="early")
    assert early is not None and pool.give_back([early]) == []
    region = pool.place(b"data", tag="now")
    assert region is not None
    Reader(pool, memory, [seen, 1, 0, 1000], backwards=backwards)
    assert pool.take_hits() == []
    assert pool.content(region) == b"data"
    assert pool.give_back([region]) == []
    assert pool.take_hits() == []


def test_a_call_that_ends_in_the_middle_of_such_a_read(memory: int) -> None:
    """What is forgotten at the end of the call was already read, and the reader goes on."""
    pool = Pool(slots=8)
    region = pool.place(b"data")
    assert region is not None
    Reader(pool, memory, [0, 1000])
    assert pool.give_back([region]) == []
    assert pool.take_hits() == []


def test_regions_that_start_again_in_the_middle_of_such_a_read(memory: int) -> None:
    pool = Pool(slots=8)
    reader = Reader(pool, memory, [])
    pool.place(b"data")
    for page in reader.pages[:9]:
        os.pread(memory, 1, pool._base + page * PAGE)
    del reader.pages[:9]
    reader.steps = [5, 1000]
    pool.start_again()
    assert pool.take_hits() == []


@pytest.mark.parametrize("end_of_call", ["take_hits", "start_again"])
def test_the_next_round_begins_while_the_last_one_is_forgotten(
    memory: int, monkeypatch: pytest.MonkeyPatch, end_of_call: str
) -> None:
    """The end of that round is forgotten as well, so only pages in the middle tell of it."""
    pool = Pool(slots=8)
    for slot in range(4):
        assert pool.place(b"data", tag=slot) is not None
    os.pread(memory, len(pool._memory), pool._base)
    forget, late = pool._forget, [12]

    def and_read_again(first: int, last: int) -> None:
        forget(first, last)
        if late and first <= late[0] <= last:
            os.pread(memory, 1, pool._base + late.pop() * PAGE)

    monkeypatch.setattr(pool, "_forget", and_read_again)
    getattr(pool, end_of_call)()
    assert pool.take_hits() == []


@pytest.mark.parametrize("backwards", [False, True])
def test_the_rest_of_a_round_whose_beginning_is_forgotten(memory: int, backwards: bool) -> None:
    """First there is no end of the memory, and then only the one where the round stops."""
    pool = Pool(slots=8)
    region = pool.place(b"data")
    assert region is not None
    os.pread(memory, len(pool._memory), pool._base)
    assert pool.take_hits() == []
    reader = Reader(pool, memory, [5, 0, 0, 1000], backwards=backwards)
    del reader.pages[:12]
    assert pool.take_hits() == []
    assert pool.give_back([region]) == []


def test_a_read_by_the_module_is_found_after_that_of_another(
    memory: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(forbidden_pages, "_OTHERS_TAKE_SECONDS", 0.05)
    pool = Pool(slots=8)
    os.pread(memory, len(pool._memory), pool._base)
    assert pool.take_hits() == []
    for number in range(3):
        region = pool.place(b"data", tag=number)
        assert region is not None
        ctypes.string_at(region.address + 4, 1)
        assert [(hit.region.tag, hit.where) for hit in pool.give_back([region])] == [
            (number, "behind")
        ]


def test_a_long_read_by_the_module_is_found_a_while_after_that_of_another(
    memory: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It goes to the end of the memory, as the other process did."""
    monkeypatch.setattr(forbidden_pages, "_OTHERS_TAKE_SECONDS", 0.05)
    pool = Pool(slots=8)
    os.pread(memory, len(pool._memory), pool._base)
    assert pool.take_hits() == []
    time.sleep(0.1)
    for number in range(3):
        region = pool.place(b"data", tag=number)
        assert region is not None
        ctypes.string_at(region.address, pool._base + len(pool._memory) - region.address)
        (hit,) = pool.give_back([region])
        assert (hit.region.tag, hit.where, hit.access) == (number, "behind", "read")


def test_the_last_region_is_given_back_while_another_one_reads(memory: int) -> None:
    pool = Pool(slots=3)
    regions = [pool.place(b"data", tag=number) for number in range(3)]
    take_hits = pool.take_hits

    def and_then_it_reads() -> list[forbidden_pages.Hit]:
        hits = take_hits()
        os.pread(memory, len(pool._memory), pool._base)
        return hits

    pool.take_hits = and_then_it_reads  # type: ignore[method-assign]
    assert pool.give_back([each for each in regions if each is not None]) == []
    assert take_hits() == []


def test_a_write_by_the_module_is_still_found_then(memory: int) -> None:
    pool = Pool(slots=8)
    region = pool.place(b"data", tag="now")
    assert region is not None
    ctypes.memset(region.address + 4, 7, 3)
    Reader(pool, memory, [1000])
    (hit,) = pool.take_hits()
    assert (hit.region.tag, hit.where, hit.access, hit.first, hit.last) == (
        "now",
        "behind",
        "write",
        1,
        3,
    )


@pytest.mark.parametrize("slot", range(4))
@pytest.mark.parametrize("side", ["behind", "in front of"])
def test_a_read_by_the_module_is_found_in_each_region(side: str, slot: int) -> None:
    pool = Pool(slots=4)
    regions = [
        pool.place(b"data", tag=number, side="end" if side == "behind" else "start")
        for number in range(4)
    ]
    region = regions[slot]
    assert region is not None
    ctypes.string_at(region.address + 4 if side == "behind" else region.address - 1, 1)
    assert [(hit.region.tag, hit.where, hit.access) for hit in pool.take_hits()] == [
        (slot, side, "read")
    ]


def test_a_module_that_reads_to_one_end_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only a read of everything, from one end to the other, is the work of somebody else."""
    monkeypatch.setattr(forbidden_pages, "_OTHERS_TAKE_SECONDS", 0.05)
    pool = Pool(slots=3)
    region = pool.place(b"data", tag="now")
    assert region is not None
    ctypes.string_at(region.address, pool._base + len(pool._memory) - region.address)
    (hit,) = pool.take_hits()
    assert (hit.region.tag, hit.where, hit.access) == ("now", "behind", "read")


def test_calls_while_another_one_reads_all_the_time(memory: int) -> None:
    pool = Pool(slots=16)
    done = threading.Event()

    def read() -> None:
        while not done.is_set():
            os.pread(memory, len(pool._memory), pool._base)

    reader = threading.Thread(target=read)
    reader.start()
    try:
        for number in range(3000):
            region = pool.place(b"data", tag=number)
            assert region is not None
            assert pool.take_hits() == []
            assert pool.give_back([region]) == []
    finally:
        done.set()
        reader.join()
