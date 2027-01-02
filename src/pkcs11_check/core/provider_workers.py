"""Run the units of one isolated run on several independent provider targets.

Every worker owns one target (its own token, and usually its own provider
configuration) and drives the ordinary run loop of ``core.file_runner`` in a
thread. There is no second runner: crash confirmation, retries, escalation and
the crash limit are the same code as in a run without workers.

Three rules keep the results those of a run without workers:

* A file belongs to one worker for the whole run, together with every unit that
  is added for it later. A sequence is never divided or reordered, and the crash
  limit of a file counts exactly what it counts without workers. Only which file
  starts next can differ, see ``core.file_order``.
* A target that is lost gets no further files. Before a worker takes a new file after
  one that did not pass, and once more at its end, it confirms that its target is still
  there. The other workers run the files that are left; the last worker goes on like a
  run without workers. A lost target is named in the results and fails the run.
* Only the wait for a test process happens in parallel. Everything else, above
  all every change of the run state, happens while holding the run lock.
"""

from __future__ import annotations

import contextvars
import io
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from rich.console import Console
from rich.markup import escape

from pkcs11_check.core._run_units import FileRunResult, FileRunState, _unit_file_key
from pkcs11_check.core.file_order import is_large
from pkcs11_check.core.worker_env import WORKER_ENV as WORKER_ENV

_SPOOL_BYTES = 1 << 20
_JOIN_POLL_S = 0.2
_WAIT_POLL_S = 0.2
#: Results that give no reason to doubt the target.
_CLEAN = frozenset({"passed", "skipped", "empty"})
#: Confirms a target: gets a function that must be given the started process, returns
#: what is wrong or None.
Check = Callable[[Callable[[subprocess.Popen[bytes]], None]], "str | None"]


@dataclass(frozen=True)
class RunWorker:
    """One independent target. Only the values that differ between targets."""

    id: str
    #: Complete pytest arguments, with this target's slot and manifest.
    pytest_args: tuple[str, ...] = field(repr=False)
    #: Changes to the environment of the run; ``None`` removes a variable.
    env: Mapping[str, str | None] = field(repr=False)
    #: What was observed about the target, for ``results.json``.
    description: Mapping[str, Any] = field(default_factory=dict)
    check: Check | None = field(default=None, repr=False, compare=False)


class WorkerStoppedError(BaseException):
    """The run is stopping: what this worker was doing has no result.

    Not an ``Exception``, so that no handler can turn the killed test process
    into a provider finding.
    """


class WorkerLane:
    """What one worker thread needs from the pool."""

    def __init__(self, pool: WorkerPool, worker: RunWorker) -> None:
        self.worker = worker
        self.units: list[str] = []
        #: What this worker does now. None: nothing, or it looks for its next file.
        self.unit: str | None = None
        #: Why the target is no longer used, for ``results.json``.
        self.lost: dict[str, Any] | None = None
        self._unconfirmed: list[str] = []
        self._pool = pool
        self._process: subprocess.Popen[bytes] | None = None
        self._output_lock = threading.Lock()
        self._spool = tempfile.SpooledTemporaryFile(max_size=_SPOOL_BYTES)  # noqa: SIM115
        main = pool.console
        self.console = Console(
            file=io.TextIOWrapper(
                io.BufferedWriter(_LaneBytes(self)),
                encoding="utf-8",
                errors="backslashreplace",
                write_through=True,
            ),
            width=main.width,
            soft_wrap=main.soft_wrap,
            force_terminal=main.is_terminal,
            no_color=main.no_color,
            legacy_windows=False,
        )

    # -- choosing work (run lock held) --

    def next_index(
        self, units: Sequence[str], pending: Sequence[str], results: Sequence[FileRunResult]
    ) -> int:
        """Position of this worker's next unit, or ``len(units)`` when it has none.

        The rest of a file the worker already owns comes first, in order. Then the free file whose
        turn it is. One that needs much memory has to wait for such a file in another worker.
        """
        self.flush()
        self.unit = None
        if self._pool.stopping:
            return len(units)
        index = self._find(units, pending)
        if index == len(units) or self._pool.owner_of(units[index]) is not self:
            if self._check_is_due(results, last=index == len(units)):
                self._confirm_target(last=index == len(units))
                # The other workers went on meanwhile.
                index = len(units) if self.lost else self._find(units, pending)
        return index if index == len(units) else self._start(index, units[index])

    def _find(self, units: Sequence[str], pending: Sequence[str]) -> int:
        """Position of the next unit. This waits if the only ones that are left have to wait."""
        while (index := self._look(units, pending)) is None:
            with self.child_running():
                time.sleep(_WAIT_POLL_S)
            if self._pool.stopping:
                raise WorkerStoppedError
        return index

    def _look(self, units: Sequence[str], pending: Sequence[str]) -> int | None:
        """Choose the next unit, and change nothing. None: what is left has to wait."""
        pool = self._pool
        waiting = set(pending) - pool.started
        free: dict[str, int] = {}  # each file that nobody has, and its first unit
        for index, unit in enumerate(units):
            if unit not in waiting:
                continue
            owner = pool.owner_of(unit)
            if owner is self:
                return index
            if owner is None:
                free.setdefault(pool.file_key(unit), index)
        if not free:
            return len(units)
        if any(lane.unit is not None and is_large(lane.unit) for lane in pool.lanes):
            free = {file: index for file, index in free.items() if not is_large(file)}
        return free[min(free, key=pool.turn_of)] if free else None

    def started_by_now(self, units: Sequence[str], pending: Sequence[str]) -> int:
        """For the output. The place of a unit in the list does not say how far the run is."""
        return len(units) - len(set(pending) - self._pool.started)

    # -- the target itself --

    def _check_is_due(self, results: Sequence[FileRunResult], *, last: bool) -> bool:
        if self.worker.check is None or not self._unconfirmed:
            return False
        if last:
            return True
        recent = set(self._unconfirmed)
        return self._pool.has_other(self) and any(
            result.target in recent and result.status not in _CLEAN for result in results
        )

    def _confirm_target(self, *, last: bool) -> None:
        assert self.worker.check is not None
        try:
            with self.child_running():
                problem = self.worker.check(self.attach)
        finally:
            self.detach()
        if problem is None:
            self._unconfirmed.clear()
        elif last or self._pool.has_other(self):
            self.lost = {"reason": problem, "unconfirmed_units": list(self._unconfirmed)}
            self._pool.console.print(
                f"[red]worker {self.worker.id}: target lost[/red] ({escape(problem)}). "
                "Results since it was last confirmed can be wrong: "
                f"{escape(', '.join(self._unconfirmed))}"
            )

    def _start(self, index: int, unit: str) -> int:
        self._pool.take(self, unit)
        self.unit = unit
        self.units.append(unit)
        self._unconfirmed.append(unit)
        self._pool.console.print(f"[dim]worker {self.worker.id}: started {unit}[/dim]")
        self.console.print(f"[dim]worker {self.worker.id}[/dim]")
        return index

    # -- running a test process --

    @contextmanager
    def child_running(self) -> Iterator[None]:
        """Let the other workers continue while this one waits for its process."""
        self._pool.lock.release()
        try:
            yield
        finally:
            self._pool.lock.acquire()

    def attach(self, process: subprocess.Popen[bytes]) -> None:
        with self._pool.process_lock:
            self._process = process
            stopping = self._pool.stopping
        if stopping:
            self._pool.kill_tree(process)

    def detach(self) -> None:
        """Forget the reaped process; refuse its result when the run is stopping."""
        with self._pool.process_lock:
            self._process = None
            stopping = self._pool.stopping
        if stopping:
            raise WorkerStoppedError

    def running_process(self) -> subprocess.Popen[bytes] | None:
        return self._process

    # -- output, shown one unit at a time --

    def write(self, data: bytes) -> None:
        with self._output_lock:
            self._spool.write(data)

    def flush(self) -> None:
        with self._output_lock:
            if self._spool.tell() == 0:
                return
            self._spool.seek(0)
            out = self._pool.console.file
            binary = getattr(out, "buffer", None)
            if binary is None:
                out.write(self._spool.read().decode("utf-8", errors="replace"))
            else:
                out.flush()
                shutil.copyfileobj(self._spool, binary)
            out.flush()
            self._spool.seek(0)
            self._spool.truncate()


class _LaneBytes(io.RawIOBase):
    """Byte stream behind a lane's console."""

    def __init__(self, lane: WorkerLane) -> None:
        super().__init__()
        self._lane = lane

    def writable(self) -> bool:
        return True

    def write(self, data: Any) -> int:
        self._lane.write(bytes(data))
        return len(data)


class WorkerPool:
    """The workers of one run and what they share."""

    def __init__(
        self,
        workers: Sequence[RunWorker],
        console: Console,
        *,
        kill_tree: Callable[[subprocess.Popen[bytes]], None],
        turns: Mapping[str, int] | None = None,
    ) -> None:
        """``turns``: see ``core.file_order``. A file without one comes after all that have one."""
        if len({worker.id for worker in workers}) != len(workers) or not workers:
            raise ValueError("workers need unique names")
        self.console = console
        self.kill_tree = kill_tree
        self._turns = turns or {}
        #: Held by whoever runs the loop; released only while a process runs.
        self.lock = threading.Lock()
        self.process_lock = threading.Lock()
        self.stopping = False
        self.started: set[str] = set()
        self._owners: dict[str, WorkerLane] = {}
        self._file_keys: dict[str, str] = {}
        self._error: BaseException | None = None
        self.lanes = [WorkerLane(self, worker) for worker in workers]

    def file_key(self, unit: str) -> str:
        key = self._file_keys.get(unit)
        if key is None:
            key = self._file_keys[unit] = _unit_file_key(unit)
        return key

    def turn_of(self, file: str) -> int:
        """When a free worker should take this file: the lowest number is next."""
        return self._turns.get(file, len(self._turns))

    def owner_of(self, unit: str) -> WorkerLane | None:
        return self._owners.get(self.file_key(unit))

    def has_other(self, lane: WorkerLane) -> bool:
        """Whether another worker could run the files that ``lane`` leaves."""
        return any(other is not lane and other.lost is None for other in self.lanes)

    def take(self, lane: WorkerLane, unit: str) -> None:
        if self._owners.setdefault(self.file_key(unit), lane) is not lane or unit in self.started:
            raise RuntimeError(f"unit {unit!r} was taken twice")
        self.started.add(unit)

    def stop(self) -> None:
        """Start nothing more and end the running test processes."""
        with self.process_lock:
            self.stopping = True
            running = [process for lane in self.lanes if (process := lane.running_process())]
        for process in running:
            self.kill_tree(process)

    def _work(self, drive: Callable[[WorkerLane], object], lane: WorkerLane) -> None:
        with self.lock:
            try:
                drive(lane)
            except WorkerStoppedError:
                pass
            except BaseException as error:  # noqa: BLE001  # re-raised by run()
                if self._error is None:
                    self._error = error
                self.stop()
            finally:
                lane.flush()

    def run(self, drive: Callable[[WorkerLane], object]) -> None:
        """Run ``drive`` once per worker; raise the first error like a direct call."""
        threads = [
            threading.Thread(
                target=contextvars.copy_context().run,
                args=(self._work, drive, lane),
                name=f"provider-worker-{lane.worker.id}",
                daemon=True,
            )
            for lane in self.lanes
        ]
        try:
            for thread in threads:
                thread.start()
            for thread in threads:
                # Waiting in steps keeps Ctrl-C working on every platform.
                while thread.is_alive():
                    thread.join(_JOIN_POLL_S)
        except BaseException:
            self.stop()
            for thread in threads:
                if thread.ident is not None:
                    thread.join()
            raise
        if self._error is not None:
            raise self._error

    def report(self) -> dict[str, Any]:
        """Which target ran what, for ``results.json``."""
        return {
            "count": len(self.lanes),
            "targets": [
                {
                    "id": lane.worker.id,
                    **lane.worker.description,
                    "units": list(lane.units),
                    **({"lost": lane.lost} if lane.lost else {}),
                }
                for lane in self.lanes
            ],
        }


def worker_environment(env: Mapping[str, str], worker: RunWorker) -> dict[str, str]:
    merged: dict[str, str | None] = {**env, **worker.env, WORKER_ENV: worker.id}
    return {name: value for name, value in merged.items() if value is not None}


def order_by_unit(state: FileRunState) -> None:
    """Put what several workers recorded into the order of the units."""
    position: dict[str, int] = {}
    for index, unit in enumerate(state.units):
        # Tests given up at the crash limit are not units: they follow their file.
        position[_unit_file_key(unit)] = index
    position.update({unit: index for index, unit in enumerate(state.units)})

    def place(target: str) -> int:
        return position.get(target, position.get(_unit_file_key(target), len(state.units)))

    state.results.sort(key=lambda result: place(result.target))
    state.process_observations.sort(key=lambda seen: place(str(seen.get("target"))))
