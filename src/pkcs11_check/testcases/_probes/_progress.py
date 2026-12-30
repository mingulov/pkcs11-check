"""What a probe child was doing when its time was over.

PKCS#11 sets no time limit for a call, so a module that still works on a very large request
has not hung. From outside, only the CPU time and the memory of the process tell work from an
endless loop, and neither is a proof. They are read from ``/proc``, so on Linux only.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

#: A probe of a request that can take more memory every second is ended early at this size.
MEMORY_LIMIT_BYTES = 1 << 30
#: The same in its first seconds, when it may still give the memory back and return. A module
#: can take a gigabyte in a second, so without a limit it would take all memory of the machine.
EARLY_MEMORY_LIMIT_BYTES = 2 << 30

_MIB = 1 << 20
#: Up to here it does not matter if shared pages are counted more than once.
_SHARED_BYTES = 256 << 20
#: Less new memory than this in the last half of the time is no sign of work.
_LITTLE_BYTES = 16 << 20


@dataclass(frozen=True)
class Sample:
    """The use of CPU time and memory of a process up to now."""

    at: float
    cpu_seconds: float
    memory_bytes: int
    #: So much of its memory the process has touched so far and still has.
    reached_bytes: int


def can_measure() -> bool:
    return os.path.exists(f"/proc/{os.getpid()}/stat")


def _memory_bytes(pid: int, status: dict[str, str]) -> int:
    """The memory that the process really takes, with what is in the swap space.

    VmRSS counts a shared page each time the process maps it. The output region of a probe maps
    a few MiB many times (`honeypot.output_region`), so gigabytes would stand there. The
    kernel divides Pss by the number of the mappings, but walks through all pages for it, so
    this is read only if there is much shared memory. Without it only the pages that belong to
    the process alone are counted.
    """
    sizes = {
        name: int(status.get(name, "0").split()[0]) * 1024
        for name in ("VmRSS", "VmSwap", "RssFile", "RssShmem")
    }
    taken = sizes["VmRSS"] + sizes["VmSwap"]
    shared = sizes["RssFile"] + sizes["RssShmem"]
    if shared <= _SHARED_BYTES:
        return taken
    try:
        with open(f"/proc/{pid}/smaps_rollup", encoding="ascii", errors="replace") as handle:
            pss = next(line for line in handle if line.startswith("Pss:"))
        return int(pss.split()[1]) * 1024 + sizes["VmSwap"]
    except (OSError, ValueError, IndexError, StopIteration):
        return taken - shared


def _reached_bytes(status: dict[str, str], page_faults: int) -> int:
    """How much memory the process has read or written, as far as it still has it.

    The tables of the kernel for it have eight bytes for each page. They grow also where a
    module only reads zeros, which takes no memory. They shrink when memory is given back, so a
    loop that takes and returns memory stays where it is. The number of page faults grows there
    too, and it is used only where the kernel does not tell the size of the tables.
    """
    page = os.sysconf("SC_PAGE_SIZE")
    tables = status.get("VmPTE")
    return page_faults * page if tables is None else int(tables.split()[0]) * 1024 // 8 * page


def take_sample(pid: int) -> Sample | None:
    """Measure the process, or ``None`` where this is not possible."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as handle:
            # The name of the program stands in parentheses and may have spaces.
            stat = handle.read().rpartition(")")[2].split()
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as handle:
            status = dict(line.split(":", 1) for line in handle if ":" in line)
        return Sample(
            at=time.monotonic(),
            cpu_seconds=(int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"),
            memory_bytes=_memory_bytes(pid, status),
            reached_bytes=_reached_bytes(status, page_faults=int(stat[7]) + int(stat[9])),
        )
    except (OSError, ValueError, IndexError, AttributeError):
        return None


#: What the text about a call says if the call went on to memory that it had not read before.
NEW_MEMORY_NOTE = "so it was using new memory"


@dataclass(frozen=True)
class Progress:
    """What the process did in the last part of its time."""

    seconds: float
    cpu_seconds: float
    memory_bytes: int
    reached_bytes: int

    @property
    def is_advancing(self) -> bool:
        """It went on to memory that it had not touched before, and keeps it."""
        return self.reached_bytes >= _LITTLE_BYTES

    def __str__(self) -> str:
        used = (
            f"in the last {self.seconds:.0f} s its process used "
            f"{self.cpu_seconds:.1f} s of CPU time"
        )
        if self.is_advancing:
            return (
                f"{used} and went on to {self.reached_bytes / _MIB:.0f} MiB that it had not "
                f"touched before (its memory changed by {self.memory_bytes / _MIB:+.0f} MiB), "
                f"{NEW_MEMORY_NOTE}"
            )
        if self.cpu_seconds >= self.seconds / 4:
            return (
                f"{used} and reached no new memory: so does an endless loop, and so does a long "
                "computation on data that it had read before"
            )
        return (
            f"{used} and reached no new memory: it was waiting, for example for a device, or for "
            "something that never comes"
        )


def progress(samples: Sequence[Sample]) -> Progress | None:
    """Compare the last sample with the one from about half of the time before."""
    if len(samples) < 2:
        return None
    last = samples[-1]
    middle = (samples[0].at + last.at) / 2
    before = [sample for sample in samples[:-1] if sample.at <= middle][-1]
    then = (before.at + last.at) / 2
    first = [sample for sample in samples if before.at <= sample.at <= then]
    second = [sample for sample in samples if sample.at > then]

    def kept(size: Callable[[Sample], int]) -> int:
        """The least of each half: a loop may just have taken what it gives back."""
        return min(map(size, second)) - min(map(size, first))

    return Progress(
        seconds=last.at - before.at,
        cpu_seconds=last.cpu_seconds - before.cpu_seconds,
        memory_bytes=last.memory_bytes - before.memory_bytes,
        # New memory may also be between pages that were in use, and needs no new table then.
        reached_bytes=max(kept(lambda one: one.reached_bytes), kept(lambda one: one.memory_bytes)),
    )
