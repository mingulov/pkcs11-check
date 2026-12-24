"""Do two groups of answers look alike? For tests of what a module tells by its answers.

A module without a leak draws its answers for both groups from the same distribution, for
example one code always, or a random key of random length and now and then a refusal. An
answer that one group gets clearly more often than the other one is a leak.

Take two looks. A difference in the first one is only a reason to ask again, with new questions
in a random order, and the second look alone decides. So a module that gives one answer to all
gets no additional call, and one that now and then gives another answer by chance is not blamed.
"""

from __future__ import annotations

import secrets
from collections import Counter
from collections.abc import Hashable, Mapping, Sequence
from math import comb

#: A difference this unlikely in the second look is a leak.
PROVEN = 0.0001

#: For two groups that differ in their return codes only. Two of 50 against none is worth a
#: second look. That finds a code that every fifth question of one group gets in 99.9% of the
#: runs, and one that every tenth gets in 93%. A code that comes by chance is taken for a leak
#: in less than 1 of 20,000 runs, whatever its share.
CODES_FIRST_LOOK = 50
CODES_SUSPICIOUS = 0.25
CODES_SECOND_LOOK = 200

_shuffle = secrets.SystemRandom().shuffle


def in_random_order[K](counts: Mapping[K, int]) -> list[K]:
    """Each kind as often as ``counts`` says, in a random order.

    Then the exact test holds for whatever pattern the module has in its answers: one that
    changes after some calls, or two servers that answer in turns. One question of each kind
    per turn would give the two servers' codes to one kind each, so often that it is no chance.
    """
    kinds = [kind for kind, count in counts.items() for _ in range(count)]
    _shuffle(kinds)
    return kinds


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


def codes_told_apart[T: Hashable](
    one: Sequence[T], other: Sequence[T], limit: float
) -> dict[T, tuple[int, int]]:
    """:func:`tells_apart` for answers that are nothing but a code."""
    return tells_apart(
        [frozenset({code}) for code in one], [frozenset({code}) for code in other], limit
    )
