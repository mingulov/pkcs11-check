"""The longest file first: the order of the files, and what it changes for several workers."""

from __future__ import annotations

import io
import itertools
from collections.abc import Iterable, Mapping

import pytest
from rich.console import Console

from pkcs11_check.core._run_units import _unit_file_key
from pkcs11_check.core.file_order import FileOrder, longest_first
from pkcs11_check.core.nodeids import testcases_tail as tail_of
from pkcs11_check.core.provider_workers import RunWorker, WorkerLane, WorkerPool

_ROOT = "/opt/venv/lib/python3.14/site-packages/pkcs11_check/testcases"
_LARGE = tuple(f"test_{name}_length_truncation.py" for name in ("digest", "output", "random"))


def _order(
    files: Iterable[str], seconds: Mapping[str, float], tests: Mapping[str, int]
) -> list[str]:
    """The names of the files in their order. Short names are used everywhere here."""
    order = longest_first(
        [f"{_ROOT}/{name}" for name in files],
        {f"testcases/{name}": value for name, value in seconds.items()},
        {f"{_ROOT}/{name}": count for name, count in tests.items()},
    )
    assert order.seconds == {f"{_ROOT}/{n}": seconds[n] for n in files if n in seconds}
    assert sorted(order.turn.values()) == list(range(len(order.turn)))
    in_order = sorted(order.turn, key=order.turn.__getitem__)
    return [file.removeprefix(f"{_ROOT}/") for file in in_order]


@pytest.mark.parametrize(
    ("seconds", "tests", "expected"),
    [
        ({"a": 1, "b": 3, "c": 2}, {}, "bca"),
        ({"a": 1, "b": 3, "c": 2}, {"a": 900, "b": 1, "c": 1}, "bca"),
        ({"a": 2, "b": 2, "c": 2}, {}, "abc"),
        ({}, {"a": 1, "b": 3, "c": 2}, "bca"),
        ({}, {}, "abc"),
        # 2 seconds for a test, so b is expected to take 6.
        ({"a": 10, "c": 4}, {"a": 5, "b": 3, "c": 2}, "abc"),
        ({"a": 10, "c": 8}, {"a": 5, "b": 3, "c": 4}, "acb"),
        # Nothing is known about b.
        ({"a": 10, "c": 4}, {"a": 5, "c": 2}, "bac"),
        ({"a": 0, "c": 0}, {"a": 5, "b": 1, "c": 2}, "bac"),
        ({"a": 1, "b": 3, "c": 2, "other": 9}, {"other": 9}, "bca"),
    ],
)
def test_the_longest_file_is_first(
    seconds: dict[str, float], tests: dict[str, int], expected: str
) -> None:
    assert "".join(_order("abc", seconds, tests)) == expected


def test_a_file_that_others_wait_for_counts_with_them() -> None:
    """Files that need much memory run one after another, so their times add up."""
    first, second, third = _LARGE
    seconds = {"a": 40, "b": 25, "c": 5, first: 10, second: 30, third: 10}
    # 50 seconds are left when the first of them starts, then 20 and 10.
    assert _order([*seconds, "d"], {**seconds, "d": 15}, {}) == [
        *(second, "a", "b", first, "d", third, "c"),
    ]


def test_files_that_need_much_memory_are_long_if_nothing_is_known() -> None:
    tests = {"a": 5000, **dict.fromkeys(_LARGE, 4), "b": 20}
    assert _order(tests, {}, tests) == [*_LARGE, "a", "b"]


def _time(units: list[str], seconds: Mapping[str, float], workers: int, order: FileOrder) -> float:
    """How long the workers need, each in turn as soon as it is free. No process runs here."""
    pool = WorkerPool(
        [RunWorker(str(n), (), {}) for n in range(workers)],
        Console(file=io.StringIO()),
        kill_tree=lambda _: None,
        order=order,
    )
    ends: dict[WorkerLane, float] = dict.fromkeys(pool.lanes, 0.0)
    left = set(pool.lanes)
    with pool.lock:
        while left:
            lane = min(left, key=ends.__getitem__)
            index = lane.next_index(units, units, [])
            if index == len(units):
                left.remove(lane)
            else:
                ends[lane] += seconds[units[index]]
    return max(ends.values())


@pytest.mark.parametrize("workers", [2, 3, 5])
def test_the_workers_end_together(workers: int) -> None:
    """Also if each file is divided into its tests, which stay together in their order."""
    files = [_unit_file_key(f"/suite/test_{n:02}.py") for n in range(20)]
    seconds = {file: 1.0 + n for n, file in enumerate(files)}  # the longest is the last
    order = longest_first(files, {tail_of(file): seconds[file] for file in files}, {})
    shortest = sum(seconds.values()) / workers
    took = _time(files, seconds, workers, order)
    assert took < shortest * 1.05 and took < _time(files, seconds, workers, FileOrder())

    tests = [f"{file}::test_{n}" for file, n in itertools.product(files, range(3))]
    each = {test: seconds[test.partition("::")[0]] / 3 for test in tests}
    assert _time(tests, each, workers, order) < shortest * 1.05


def test_the_pool_knows_how_long_a_file_took() -> None:
    unit = _unit_file_key("/suite/test_a.py")
    pool = WorkerPool(
        [RunWorker("one", (), {})],
        Console(file=io.StringIO()),
        kill_tree=lambda _: None,
        order=longest_first([unit], {tail_of(unit): 2.5}, {}),
    )
    assert pool.expected_seconds(unit) == pool.expected_seconds(f"{unit}::test_x") == 2.5
    assert pool.expected_seconds("/suite/test_b.py") is None
