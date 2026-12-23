"""Do two groups of answers look alike? For tests of what a module tells by its answers.

A module without a leak draws its answers for both groups from the same distribution, for
example one code always, or a random key of random length and now and then a refusal. An
answer that one group gets clearly more often than the other one is a leak.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Hashable, Sequence
from math import comb


def chance(ones: int, size: int, others: int, other_size: int) -> float:
    """How likely one group gets at least ``ones`` of the hits when both are alike.

    The one-sided exact test of Fisher: the hits of both groups are spread at random.
    """
    hits, total = ones + others, size + other_size
    ways = sum(
        comb(size, count) * comb(other_size, hits - count)
        for count in range(ones, min(size, hits) + 1)
        if hits - count <= other_size
    )
    return ways / comb(total, hits)


def tells_apart[T: Hashable](
    one: Sequence[frozenset[T]], other: Sequence[frozenset[T]], limit: float
) -> dict[T, tuple[int, int]]:
    """The properties that one group has more often than chance allows, with their counts."""
    mine, theirs = (
        Counter(label for answer in group for label in answer) for group in (one, other)
    )
    return {
        label: (mine[label], theirs[label])
        for label in mine | theirs
        if min(
            chance(mine[label], len(one), theirs[label], len(other)),
            chance(theirs[label], len(other), mine[label], len(one)),
        )
        < limit
    }
