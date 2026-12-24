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
import time
from collections import Counter
from collections.abc import Callable, Hashable, Mapping, Sequence
from itertools import chain
from math import comb

#: A difference this unlikely in the second look is a leak.
PROVEN = 0.0001

#: For two groups that differ in their return codes only. Any difference between the first 50
#: answers of each is worth a second look, which has two stages: the questions of each group so
#: far, and the limit below which a difference is a leak then. After the first stage it goes on
#: only when the groups still look different. That finds a code that every tenth question of one
#: group gets in 99% of the runs, and one that every twentieth gets in 89%. One of two codes
#: that come by chance is taken for a leak in less than 1 of 20,000 runs, whatever its share.
#: Whatever the pattern is in time, and also when the look ends early, it is less than 1 of
#: 10,000: twice the sum of the limits.
CODES_FIRST_LOOK = 50
CODES_STAGES = ((200, 0.00001), (500, 0.00003))
CODES_ALIKE = 0.05

_shuffle = secrets.SystemRandom().shuffle
now = time.monotonic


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


def look_different[T: Hashable](one: Sequence[T], other: Sequence[T]) -> bool:
    """Whether a code has another share in one group than in the other."""
    return any(
        one.count(code) * len(other) != other.count(code) * len(one) for code in {*one, *other}
    )


def _stage(one: Sequence[object], other: Sequence[object]) -> int:
    """The number of the stage that the second look is in, after these answers."""
    asked = max(len(one), len(other))
    return next(number for number, (size, _) in enumerate(CODES_STAGES) if asked <= size)


def proven_codes[T: Hashable](one: Sequence[T], other: Sequence[T]) -> dict[T, tuple[int, int]]:
    """The codes that are a leak, by the answers of the second look alone."""
    return codes_told_apart(one, other, CODES_STAGES[_stage(one, other)][1])


def questions_left[T: Hashable](one: Sequence[T], other: Sequence[T]) -> tuple[int, int]:
    """What the second look still has to ask each group; nothing once it is decided."""
    if proven_codes(one, other):
        return 0, 0
    stage = _stage(one, other)
    if len(one) == len(other) == CODES_STAGES[stage][0]:
        stage += 1
        if stage == len(CODES_STAGES) or not codes_told_apart(one, other, CODES_ALIKE):
            return 0, 0
    size = CODES_STAGES[stage][0]
    return size - len(one), size - len(other)


class TwoLooks[T: Hashable]:
    """The codes that ``ask`` gets for new questions of two kinds, in one or two looks.

    The first look is always completed. The second one stops when a question as slow as the
    slowest so far would last beyond ``end``, a time of :func:`now`. Then :attr:`unfinished`
    says how far it came, unless a leak is proved already.
    """

    def __init__(self, kinds: tuple[str, str], ask: Callable[[str], T], end: float) -> None:
        self.first: dict[str, list[T]] = {kind: [] for kind in kinds}
        self.again: dict[str, list[T]] = {kind: [] for kind in kinds}
        self.unfinished: str | None = None
        self._ask = ask
        self._end = end
        self._slowest = 0.0

    def _put(self, kind: str, answers: dict[str, list[T]]) -> None:
        start = now()
        answers[kind].append(self._ask(kind))
        self._slowest = max(self._slowest, now() - start)

    def look(self) -> None:
        for kind in in_random_order(dict.fromkeys(self.first, CODES_FIRST_LOOK)):
            self._put(kind, self.first)

    def look_again(self) -> None:
        """Ask new questions, but only if the first answers of the two kinds differ."""
        if not look_different(*self.first.values()):
            return
        while any(left := questions_left(*self.again.values())):
            asked = sum(map(len, self.again.values()))
            wanted = asked + sum(left)
            for kind in in_random_order(dict(zip(self.again, left, strict=True))):
                if now() + self._slowest > self._end:
                    if any(questions_left(*self.again.values())):
                        self.unfinished = f"{asked} of {wanted} questions asked"
                    return
                self._put(kind, self.again)
                asked += 1

    @property
    def leak(self) -> dict[T, tuple[int, int]]:
        return proven_codes(*self.again.values())

    @property
    def answers(self) -> list[T]:
        """All answers of both looks."""
        return list(chain(*self.first.values(), *self.again.values()))
