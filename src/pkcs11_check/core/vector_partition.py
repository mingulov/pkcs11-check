"""Deterministic safe units for a cold, independently declared vector workload.

The declaration is a semantic contract, never a guess based on a filename,
a skip, the number of cases or a historical duration. Non-declared files
remain atomic. A vector node represents one complete case, not an iteration
inside its computation. No setup, duration or support model is assumed.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

ALGORITHM = "spread-vectors-v1"
VECTOR_MARK = "independent_vector"
_VECTOR_SUFFIX = re.compile(r"[^][\r\n]+\[([a-zA-Z0-9._:=/-]+)\]")


def vector_id(nodeid: str) -> str:
    """Extract the explicit case ID; the file and test name remain its namespace."""
    _, sep, tail = nodeid.partition("::")
    match = _VECTOR_SUFFIX.fullmatch(tail)
    if not sep or not match:
        raise ValueError(f"vector case requires a stable bracketed ID: {nodeid!r}")
    return match[1]


def partition_cases(
    groups: Mapping[str, Sequence[str]],
    vector_files: tuple[str, ...],
    workers: int,
) -> tuple[tuple[str, ...], ...]:
    """Assign one file or vector exactly once. Return sorted portable IDs.

    A vector file larger than an equal share of the independent population
    is striped across slots. The remaining files stay whole unless additional
    nonempty slots are needed. Rank-snake whole files by selected case count.
    Then stripe each selected file from the least occupied slot; a heavy or
    entirely unsupported prefix cannot concentrate on one worker by default.
    These are *case* counts, not seconds. Each file is opened at most once
    per assigned slot. This does not claim optimal placement or speedup.
    """
    if type(workers) is not int or workers < 1:
        raise ValueError("worker count must be a positive integer")
    if (
        type(vector_files) is not tuple
        or not vector_files
        or not all(isinstance(s, str) and s in groups for s in vector_files)
        or tuple(sorted(set(vector_files))) != vector_files
    ):
        raise ValueError("vector files must be unique, sorted admitted file names")
    if not all(groups.values()):
        raise ValueError("an empty file cannot be a work unit")
    vectors = set(vector_files)
    total = sum(len(groups[f]) for f in vectors)
    capacity = len(groups) - len(vectors) + total
    if workers > capacity:
        raise ValueError(f"shard count {workers} exceeds nonempty work units {capacity}")
    for f in vector_files:
        for node in groups[f]:
            vector_id(node)
    striped = {f for f in vectors if len(groups[f]) * workers > total}
    capacity = len(groups) + sum(len(groups[f]) - 1 for f in striped)

    def order(name: str) -> tuple[int, str]:
        return -len(groups[name]), name

    if capacity < workers:
        for f in sorted(vectors - striped, key=order):
            striped.add(f)
            capacity += len(groups[f]) - 1
            if capacity >= workers:
                break
    buckets: list[list[str]] = [[] for _ in range(workers)]
    for i, f in enumerate(sorted(set(groups) - striped, key=order)):
        row, col = divmod(i, workers)
        buckets[workers - 1 - col if row % 2 else col].extend(groups[f])
    for f in sorted(striped, key=order):
        slots = sorted(range(workers), key=lambda j: (len(buckets[j]), j))
        for i, node in enumerate(sorted(groups[f])):
            buckets[slots[i % workers]].append(node)
    if not all(buckets):
        raise ValueError("partition would leave an empty shard")
    return tuple(tuple(sorted(bucket)) for bucket in buckets)
