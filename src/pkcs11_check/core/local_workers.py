"""Private fixed-roster scheduling over already reserved independent targets.

This module does not discover, interpret, or share resources. Only the child
waiter callback runs concurrently; the calling parent owns every artifact
and canonical output decision. Each callback must retain raw process evidence
privately before reporting; the ordered buffer holds references, not bytes.
"""

from __future__ import annotations

import heapq
import math
import signal
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Self


@dataclass(frozen=True, slots=True)
class WorkUnit:
    key: str
    compatible: tuple[str, ...] = ()  # Empty means every prepared target.
    estimated_cost: float = 1.0
    exclusive: bool = False  # For an existing explicit global resource fence.


@dataclass(frozen=True, slots=True)
class PreparedTarget:
    alias: str
    reservation: str
    generation: str


@dataclass(frozen=True, slots=True)
class Assignment:
    unit: WorkUnit
    unit_index: int
    target: PreparedTarget
    issue_order: int


@dataclass(frozen=True, slots=True)
class Handback[T]:
    assignment: Assignment
    raw_code: int | None
    cleanup_verified: bool
    payload: T


@dataclass(frozen=True, slots=True)
class UnitOutcome[T]:
    assignment: Assignment
    handback: Handback[T] | None
    rejection: str | None

    @property
    def accepted(self) -> bool:
        return self.rejection is None


@dataclass(frozen=True, slots=True)
class ScheduleResult:
    requested: int
    admitted: int
    peak: int  # Overlapping execute callbacks, not native process intervals.
    unissued: tuple[str, ...]
    quarantined: tuple[str, ...]
    stopped: bool
    observed_child_peak: int | None = None  # Populated only by an observing runner.


class WorkerStop:
    """One monotonic cut shared with the waiters, including a parent SIGINT."""

    def __init__(self) -> None:
        # setdefault records the first published cut in one operation. Unlike
        # a threading.Event there is no lock to reacquire from the signal handler.
        self._state: dict[str, int] = {}

    def request(self) -> None:
        self._state.setdefault("cut", time.monotonic_ns())

    @property
    def cut_ns(self) -> int | None:
        return self._state.get("cut")

    @property
    def requested(self) -> bool:
        return self.cut_ns is not None

    @contextmanager
    def capture_interrupt(self) -> Iterator[Self]:
        if threading.current_thread() is not threading.main_thread():
            yield self
            return
        previous = signal.signal(signal.SIGINT, lambda _signum, _frame: self.request())
        try:
            yield self
        finally:
            signal.signal(signal.SIGINT, previous)


def _width(requested: int, host_limit: int | None, units: int, targets: int) -> int:
    if type(requested) is not int or requested <= 0:
        raise ValueError("Requested worker count must be a positive integer")
    if host_limit is not None and (type(host_limit) is not int or host_limit < 0):
        raise ValueError("Invalid worker host limit")
    return min(requested, 1 if host_limit is None else host_limit, units, targets)


def _ranks(
    units: tuple[WorkUnit, ...], targets: tuple[PreparedTarget, ...]
) -> dict[str, list[tuple[float, int]]]:
    aliases = [target.alias for target in targets]
    reservations = [target.reservation for target in targets]
    if (
        any(not a for a in aliases)
        or len({a.lower() for a in aliases}) != len(aliases)
        or len(set(reservations)) != len(reservations)
        or any(not t.reservation or not t.generation for t in targets)
    ):
        raise ValueError("Prepared targets require distinct aliases and reservations")
    if any(not unit.key for unit in units) or len({unit.key for unit in units}) != len(units):
        raise ValueError("The admitted roster must have distinct nonempty unit keys")
    by_alias: dict[str, list[tuple[float, int]]] = {alias: [] for alias in aliases}
    for i, unit in enumerate(units):
        if (
            type(unit.estimated_cost) not in (int, float)
            or not math.isfinite(unit.estimated_cost)
            or unit.estimated_cost < 0
            or type(unit.exclusive) is not bool
        ):
            raise ValueError("Invalid scheduling hint")
        compatible = unit.compatible or aliases
        if len(set(compatible)) != len(compatible) or not set(compatible) <= by_alias.keys():
            raise ValueError("Unit references an invalid prepared target")
        for alias in compatible:
            by_alias[alias].append((-unit.estimated_cost, i))
    for queue in by_alias.values():
        heapq.heapify(queue)
    return by_alias


def _classify[T](
    assignment: Assignment,
    handback: Handback[T] | None,
    finished_ns: int,
    stop: WorkerStop,
    verify: Callable[[Assignment, Handback[T]], bool] | None,
) -> str | None:
    if handback is None:
        return "unconfirmed-handback"
    actual = handback.assignment
    if (
        type(actual.issue_order) is not int
        or type(actual.unit_index) is not int
        or actual != assignment
        or type(handback.raw_code) is not int
    ):
        return "unbound-handback"
    if handback.raw_code < 0:
        return "signaled-child"
    cut = stop.cut_ns
    if cut is not None and finished_ns >= cut:
        return "late-handback"
    if handback.cleanup_verified is not True:
        return "unconfirmed-cleanup"
    if verify is not None and verify(assignment, handback) is not True:
        return "unverified-evidence"
    return None


def schedule_units[T](
    units: tuple[WorkUnit, ...],
    targets: tuple[PreparedTarget, ...],
    *,
    requested: int,
    host_limit: int | None,
    record_issue: Callable[[Assignment], None],
    execute: Callable[[Assignment, WorkerStop], Handback[T] | None],
    stage: Callable[[UnitOutcome[T]], None],
    commit: Callable[[UnitOutcome[T]], None],
    stop: WorkerStop | None = None,
    verify: Callable[[Assignment, Handback[T]], bool] | None = None,
) -> ScheduleResult:
    """Run the frozen schedule once, never retry or remap an issued unit.

    Booking does not prove a launch. The parent verifies and stages before a
    target can be reused. Non-accepted observations keep their original raw
    handback but cannot appear as ordinary case evidence. A caller supplies
    the production verifier and ensures in its waiter that a requested stop
    prevents new child starts or safely drains its already-owned process.
    """
    stop = WorkerStop() if stop is None else stop
    width = _width(requested, host_limit, len(units), len(targets))
    queues = _ranks(units, targets)
    claimed: set[int] = set()
    quarantined: set[str] = set()
    finished: dict[int, UnitOutcome[T]] = {}
    next_commit = peak = running = 0
    active: dict[Future[tuple[Handback[T] | None, int]], Assignment] = {}
    activity = threading.Lock()

    def run(assignment: Assignment) -> tuple[Handback[T] | None, int]:
        nonlocal peak, running
        if stop.requested:
            return None, time.monotonic_ns()
        with activity:
            running += 1
            peak = max(peak, running)
        try:
            try:
                handback = execute(assignment, stop)
            except Exception:
                handback = None  # The waiter owns private diagnostics and closure.
            return handback, time.monotonic_ns()
        finally:
            with activity:
                running -= 1

    def dispatch(pool: ThreadPoolExecutor) -> None:
        occupied = {a.target.alias for a in active.values()}
        if any(a.unit.exclusive for a in active.values()):
            return
        for target in targets:
            if stop.requested or len(active) >= width:
                break
            if target.alias in occupied or target.alias in quarantined:
                continue
            queue = queues[target.alias]
            while queue and queue[0][1] in claimed:
                heapq.heappop(queue)
            if not queue:
                continue
            i = queue[0][1]
            unit = units[i]
            if unit.exclusive and active:
                continue
            heapq.heappop(queue)
            assignment = Assignment(unit, i, target, len(claimed))
            record_issue(assignment)
            claimed.add(i)
            active[pool.submit(run, assignment)] = assignment
            if unit.exclusive:
                break

    def commit_ready() -> None:
        nonlocal next_commit
        while next_commit in finished:
            commit(finished.pop(next_commit))
            next_commit += 1

    if width and not stop.requested:
        with stop.capture_interrupt(), ThreadPoolExecutor(max_workers=width) as pool:
            try:
                while True:
                    dispatch(pool)
                    commit_ready()
                    if not active:
                        break
                    done, _ = wait(active, return_when=FIRST_COMPLETED)
                    for future in sorted(done, key=lambda f: active[f].issue_order):
                        assignment = active.pop(future)
                        handback, finished_ns = future.result()
                        rejection = _classify(assignment, handback, finished_ns, stop, verify)
                        outcome = UnitOutcome(assignment, handback, rejection)
                        stage(outcome)
                        if not outcome.accepted:
                            quarantined.add(assignment.target.alias)
                        finished[assignment.unit_index] = outcome
                # Permanently unavailable earlier slots no longer block later
                # verified output. Never synthesize a process or case for them.
                for i in sorted(finished):
                    commit(finished[i])
            except BaseException:
                stop.request()
                raise  # The executor still waits for all already-owned work.
    return ScheduleResult(
        requested,
        width,
        peak,
        tuple(unit.key for i, unit in enumerate(units) if i not in claimed),
        tuple(t.alias for t in targets if t.alias in quarantined),
        stop.requested,
    )
