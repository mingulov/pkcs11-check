"""Run the units of one isolated run on several independent provider targets.

Every worker owns one target (its own token, and usually its own provider
configuration) and drives the ordinary run loop of ``core.file_runner`` in a
thread. There is no second runner: crash confirmation, retries, escalation and
the crash limit are the same code as in a run without workers.

Two rules keep the results those of a run without workers:

* A file belongs to one worker for the whole run, together with every unit that
  is added for it later. A sequence is never divided or reordered, and the crash
  limit of a file counts exactly what it counts without workers.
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
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from rich.console import Console

from pkcs11_check.core._run_units import _unit_file_key

_SPOOL_BYTES = 1 << 20
_JOIN_POLL_S = 0.2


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
        #: The unit this worker has begun and not finished.
        self.current: str | None = None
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
            force_terminal=main.is_terminal,
            no_color=main.no_color,
            legacy_windows=False,
        )

    # -- choosing work (run lock held) --

    def next_index(self, units: Sequence[str], pending: Sequence[str]) -> int:
        """Position of this worker's next unit, or ``len(units)`` when it has none.

        The rest of a file the worker already owns comes first, in order.
        """
        self.flush()
        self.current = None
        pool = self._pool
        if pool.stopping:
            return len(units)
        waiting = set(pending) - pool.started
        free: int | None = None
        for index, unit in enumerate(units):
            if unit not in waiting:
                continue
            owner = pool.owner_of(unit)
            if owner is self:
                return self._start(index, unit)
            if owner is None and free is None:
                free = index
        return len(units) if free is None else self._start(free, units[free])

    def _start(self, index: int, unit: str) -> int:
        self._pool.take(self, unit)
        self.current = unit
        self.units.append(unit)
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
    ) -> None:
        if len({worker.id for worker in workers}) != len(workers) or not workers:
            raise ValueError("workers need unique names")
        self.console = console
        self.kill_tree = kill_tree
        #: Held by whoever runs the loop; released only while a process runs.
        self.lock = threading.Lock()
        self.process_lock = threading.Lock()
        self.stopping = False
        self.started: set[str] = set()
        self._owners: dict[str, WorkerLane] = {}
        self._file_keys: dict[str, str] = {}
        self._error: BaseException | None = None
        self.lanes = [WorkerLane(self, worker) for worker in workers]

    def _file_key(self, unit: str) -> str:
        key = self._file_keys.get(unit)
        if key is None:
            key = self._file_keys[unit] = _unit_file_key(unit)
        return key

    def owner_of(self, unit: str) -> WorkerLane | None:
        return self._owners.get(self._file_key(unit))

    def take(self, lane: WorkerLane, unit: str) -> None:
        if self._owners.setdefault(self._file_key(unit), lane) is not lane or unit in self.started:
            raise RuntimeError(f"unit {unit!r} was taken twice")
        self.started.add(unit)

    def unfinished(self, units: Sequence[str], pending: Sequence[str]) -> int:
        """How many units have no result: never started, or cut off while running."""
        cut_off = {lane.current for lane in self.lanes}
        return len(set(pending).intersection(units) - (self.started - cut_off))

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
                }
                for lane in self.lanes
            ],
        }
