"""What a probe child was doing when its time was over.

PKCS#11 sets no time limit for a call, so a module that still works on a very large request
has not hung. From outside, only the CPU time and the memory of the process tell work from an
endless loop, and neither is a proof. They are read from ``/proc``, so on Linux only.
"""

from __future__ import annotations

import os
import time
from collections.abc import Sequence
from dataclasses import dataclass

#: A probe of a request that can take more memory every second is ended early at this size.
MEMORY_LIMIT_BYTES = 1 << 30
#: The same in its first seconds, when it may still give the memory back and return. A module
#: can take a gigabyte in a second, so without a limit it would take all memory of the machine.
EARLY_MEMORY_LIMIT_BYTES = 2 << 30

_MIB = 1 << 20
#: Fewer new pages than this in the whole time are no sign of work (stack, allocator).
_FEW_PAGES = 16


@dataclass(frozen=True)
class Sample:
    """The use of CPU time and memory of a process up to now."""

    at: float
    cpu_seconds: float
    memory_bytes: int
    page_faults: int


def can_measure() -> bool:
    return os.path.exists(f"/proc/{os.getpid()}/stat")


def take_sample(pid: int) -> Sample | None:
    """Measure the process, or ``None`` where this is not possible."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as handle:
            # The name of the program stands in parentheses and may have spaces.
            stat = handle.read().rpartition(")")[2].split()
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as handle:
            status = dict(line.split(":", 1) for line in handle if ":" in line)
        memory = sum(int(status.get(name, "0").split()[0]) for name in ("VmRSS", "VmSwap"))
        return Sample(
            at=time.monotonic(),
            cpu_seconds=(int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"),
            memory_bytes=memory * 1024,
            page_faults=int(stat[7]) + int(stat[9]),
        )
    except (OSError, ValueError, IndexError, AttributeError):
        return None


@dataclass(frozen=True)
class Progress:
    """What the process did in the last part of its time."""

    seconds: float
    cpu_seconds: float
    memory_bytes: int
    page_faults: int

    @property
    def is_advancing(self) -> bool:
        """It got new memory pages. A loop that takes and returns memory does so too."""
        return self.page_faults > _FEW_PAGES

    def __str__(self) -> str:
        used = (
            f"in the last {self.seconds:.0f} s its process used "
            f"{self.cpu_seconds:.1f} s of CPU time"
        )
        if self.is_advancing:
            return (
                f"{used} and went on to {self.page_faults} new memory pages (its memory changed by "
                f"{self.memory_bytes / _MIB:+.0f} MiB), so it was using new memory"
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
    before = samples[0]
    for sample in samples[:-1]:
        if sample.at <= middle:
            before = sample
    return Progress(
        seconds=last.at - before.at,
        cpu_seconds=last.cpu_seconds - before.cpu_seconds,
        memory_bytes=last.memory_bytes - before.memory_bytes,
        page_faults=last.page_faults - before.page_faults,
    )
