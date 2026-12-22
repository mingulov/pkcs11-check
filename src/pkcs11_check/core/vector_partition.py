"""Deterministic safe units for a cold, independently declared vector workload.

The declaration is a semantic contract, never a guess based on a filename,
a skip, the number of cases or a historical duration. Non-declared files
remain atomic. A vector node represents one complete case, not an iteration
inside its computation. No measured setup, duration or support is assumed.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

ALGORITHM = "spread-vectors-v1"
DIGITAL = "digit-sum-v1"
PAIR = "pair-minimax-v1"
WIDE = "wide-stripe-v1"
PARTITIONS = (ALGORITHM, DIGITAL, PAIR, WIDE)
VECTOR_MARK = "independent_vector"
#: Permits splitting only. It never turns on the checked-effect audit.
SPLIT_MARK = "split_vectors"
WHOLE_STREAMS = "whole-streams-v1"
_VECTOR_SUFFIX = re.compile(r"[^][\r\n]+\[([a-zA-Z0-9._:=/-]+)\]")


def default_vector_algorithm(vector_files: tuple[str, ...]) -> str:
    """Never narrow one independent file just because another was added.

    Wide stripes every declared file. With only one, the original policy
    already gives that placement; retain its existing plan identity.
    """
    return WIDE if len(vector_files) > 1 else ALGORITHM


def vector_id(nodeid: str) -> str:
    """Extract the explicit case ID; the file and test name remain its namespace."""
    _, sep, tail = nodeid.partition("::")
    match = _VECTOR_SUFFIX.fullmatch(tail)
    if not sep or not match:
        raise ValueError(f"vector case requires a stable bracketed ID: {nodeid!r}")
    return match[1]


def vector_source(nodeid: str) -> str:
    """The part of a case ID before its first colon, for example its vector file."""
    source, sep, _ = vector_id(nodeid).partition(":")
    if not sep or not source:
        raise ValueError(f"streamed vector case requires a source prefix: {nodeid!r}")
    return source


def _whole_streams(nodes: Sequence[str], streams: Mapping[str, str]) -> list[list[str]]:
    """Group the cases of one file by stream, largest stream first.

    The map must name exactly the sources present. A missing source would
    need a guess, and an unused one would leave a claim nobody checks.
    """
    if not streams or not all(isinstance(v, str) and v for v in streams.values()):
        raise ValueError("a stream map requires nonempty stream names")
    members: dict[str, list[str]] = {}
    seen = set()
    for node in sorted(nodes):
        source = vector_source(node)
        if source not in streams:
            raise ValueError(f"no stream recorded for vector source {source!r}")
        seen.add(source)
        members.setdefault(streams[source], []).append(node)
    if seen != set(streams):
        raise ValueError("stream map names a source without an admitted case")
    return [members[name] for name in sorted(members, key=lambda s: (-len(members[s]), s))]


def _digit_sum(number: int, workers: int) -> int:
    """Sum base-K digits modulo K. Caller has K >= 2."""
    result = 0
    while number:
        number, digit = divmod(number, workers)
        result += digit
    return result % workers


def _pair_slots(a: Sequence[str], b: Sequence[str], workers: int) -> tuple[tuple[str, ...], ...]:
    """Minimax when each file has one unknown setup and one unknown case cost.

    Among disjoint placements, dedicate r slots to the first file. Its peak
    case count, relative to using every slot, is ceil(len(a)/r) / qa.
    Concentrating the entire cost on that file realizes this lower bound.
    Any overlap costs at least twice optimum for equal setup-only costs.
    Prefer fewer file/worker openings at equal worst-case ratio. No claim
    for heterogeneous costs within a file or nonadditive setup.
    """
    if workers == 1:
        return (tuple(sorted((*a, *b))),)

    def peak(size: int, slots: int) -> int:
        return (size + slots - 1) // slots

    na, nb = len(a), len(b)
    qa, qb = peak(na, workers), peak(nb, workers)

    def score(width: int) -> tuple[int, int, int, int]:
        xa, xb = peak(na, width), peak(nb, workers - width)
        # Compare ratios with the common denominator qa * qb.
        return max(xa * qb, xb * qa), max(xa, xb), abs(2 * width - workers), width

    limit, _, _, width = min(
        score(r) for r in range(max(1, workers - nb), min(na, workers - 1) + 1)
    )
    buckets: list[list[str]] = [[] for _ in range(workers)]
    if limit <= 2 * qa * qb:
        for nodes, start, count in ((a, 0, width), (b, width, workers - width)):
            for i, node in enumerate(sorted(nodes)):
                buckets[start + i % count].append(node)
    else:
        # Only possible at K=2h+1 when each file needs h+1 slots
        # for a peak <= 2q. Put q on one shared slot; each of its
        # h exclusive slots gets at most 2q. Thus no slot exceeds
        # twice the single-file lower bound, even with setup.
        half = workers // 2
        for nodes, start in ((a, 0), (b, half)):
            for i, node in enumerate(sorted(nodes)):
                rank = i % workers
                slot = workers - 1 if rank == 0 else start + (rank - 1) % half
                buckets[slot].append(node)
    if not all(buckets):
        raise ValueError("pair partition would leave an empty shard")
    return tuple(tuple(sorted(bucket)) for bucket in buckets)


def partition_cases(
    groups: Mapping[str, Sequence[str]],
    vector_files: tuple[str, ...],
    workers: int,
    *,
    algorithm: str | None = None,
    split_files: Mapping[str, Mapping[str, str] | None] | None = None,
) -> tuple[tuple[str, ...], ...]:
    """Assign one file, stream or vector exactly once. Return sorted portable IDs.

    The compact algorithm stripes files larger than an equal share of the
    admitted vector cases. The wide algorithm stripes every declared file.
    Resolve a first-use default only when no algorithm is given; readers
    always supply the bound algorithm. Compact can split extra declarations
    to fill slots, never an ordinary file. Rank-snake unsplit files by case
    count, then stripe each split file from the least occupied slot.
    These are *case* counts, not seconds. Each file is opened at most once
    per assigned slot. This does not claim optimal placement or speedup.

    A split-only file maps each case source to a stream, or to None when no
    case depends on another. Its whole streams go to the least occupied slot,
    largest first. Without streams it is striped over all slots, like wide.
    """
    split = dict(split_files or {})
    if algorithm is not None and algorithm not in PARTITIONS:
        raise ValueError("unknown vector assignment algorithm")
    if type(workers) is not int or workers < 1:
        raise ValueError("worker count must be a positive integer")
    if (
        type(vector_files) is not tuple
        or not (vector_files or split)
        or not all(isinstance(s, str) and s in groups for s in vector_files)
        or tuple(sorted(set(vector_files))) != vector_files
    ):
        raise ValueError("vector files must be unique, sorted admitted file names")
    if not set(split) <= set(groups) - set(vector_files):
        raise ValueError("split files must be admitted and not also independent vector files")
    if algorithm is not None and not vector_files:
        raise ValueError("a vector layout requires independent vector files")
    if algorithm is None:
        algorithm = default_vector_algorithm(vector_files)
    if not all(groups.values()):
        raise ValueError("an empty file cannot be a work unit")
    vectors = set(vector_files)
    total = sum(len(groups[f]) for f in vectors)
    for f in split:
        for node in groups[f]:
            vector_id(node)
    streams = {f: _whole_streams(groups[f], m) for f, m in split.items() if m is not None}
    alone = [f for f, m in split.items() if m is None]
    # Units a split-only file adds beyond the one that every file provides.
    extra = sum(len(s) - 1 for s in streams.values()) + sum(len(groups[f]) - 1 for f in alone)
    capacity = len(groups) - len(vectors) + total + extra
    if workers > capacity:
        raise ValueError(f"shard count {workers} exceeds nonempty work units {capacity}")
    for f in vector_files:
        for node in groups[f]:
            vector_id(node)
    if algorithm == PAIR:
        if len(vectors) != 2 or len(groups) != 2:
            raise ValueError(
                "pair layout requires exactly two declared vector files and no other work"
            )
        first, second = vector_files
        return _pair_slots(groups[first], groups[second], workers)
    striped = {f for f in vectors if algorithm == WIDE or len(groups[f]) * workers > total}
    capacity = len(groups) + extra + sum(len(groups[f]) - 1 for f in striped)

    def order(name: str) -> tuple[int, str]:
        return -len(groups[name]), name

    if capacity < workers:
        for f in sorted(vectors - striped, key=order):
            striped.add(f)
            capacity += len(groups[f]) - 1
            if capacity >= workers:
                break
    buckets: list[list[str]] = [[] for _ in range(workers)]
    for i, f in enumerate(sorted(set(groups) - striped - set(split), key=order)):
        row, col = divmod(i, workers)
        buckets[workers - 1 - col if row % 2 else col].extend(groups[f])
    for f in sorted(streams, key=order):
        for members in streams[f]:
            min(buckets, key=len).extend(members)
    for f in sorted(striped.union(alone), key=order):
        slots = sorted(range(workers), key=lambda j: (len(buckets[j]), j))
        ordered = sorted(groups[f])
        if f in split or algorithm != DIGITAL or workers == 1:
            for i, node in enumerate(ordered):
                buckets[slots[i % workers]].append(node)
            continue
        # Rotate each complete row by the sum of its row-index digits.
        # Anchor the short row at zero so it still uses the least loaded
        # slots. This is only a cyclic relabeling, not a change of count.
        full, remainder = divmod(len(ordered), workers)
        anchor = _digit_sum(full, workers) if remainder else 0
        for start in range(0, len(ordered), workers):
            shift = _digit_sum(start // workers, workers) - anchor
            for col in range(min(workers, len(ordered) - start)):
                buckets[slots[(col + shift) % workers]].append(ordered[start + col])
    if not all(buckets):
        raise ValueError("partition would leave an empty shard")
    return tuple(tuple(sorted(bucket)) for bucket in buckets)
