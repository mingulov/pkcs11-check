"""Loops that find a leak: memory that a module takes again and again."""

from __future__ import annotations

from collections.abc import Iterator
from time import monotonic

import pytest

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.memory_use import resident_bytes
from pkcs11_check.testcases._timed_rounds import timed_rounds

_MIB = 1 << 20
#: Less than this is no proof: an allocator keeps memory, and other parts of the process work too.
LEAK_BYTES = 50 * _MIB
#: How often the memory is read in all rounds, and after how many seconds with slow calls.
_READINGS = 20
_SECONDS = 0.5


def _used() -> int:
    used = resident_bytes()
    if used is None:
        pytest.skip("this system does not tell how much memory a process uses")
    return used


def rounds_without_leak(count: int, what: str) -> Iterator[int]:
    """The rounds of ``timed_rounds``, then a failure if the memory of the process went on growing.

    A module may make a cache or a table once, at any time and of any size. So the largest step
    between two readings does not count, and only what the others add up to can be a leak.
    """
    readings = [_used()]
    done, last = 0, monotonic()
    for index in timed_rounds(count, what):
        yield index
        done = index + 1
        if done % max(1, count // _READINGS) == 0 or monotonic() - last > _SECONDS:
            readings.append(_used())
            last = monotonic()
    readings.append(_used())
    grown = readings[-1] - readings[0]
    if grown < LEAK_BYTES:
        return
    largest = max(after - before for before, after in zip(readings, readings[1:], strict=False))
    assert grown - largest < LEAK_BYTES, (
        f"{what}: the memory of the process grew by {grown // _MIB} MB in {done} rounds, and not "
        f"at once: the largest step between two of {len(readings)} readings was "
        f"{largest // _MIB} MB"
    )
    note(
        f"{what}: the process took {largest // _MIB} MB at once in {done} rounds and nearly "
        "nothing in the others, like for a cache, so this is no leak",
        ComplianceLevel.EXTENDED,
        test_id=what,
    )
