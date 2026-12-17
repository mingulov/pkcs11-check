"""Which independently declared questions can the same observation answer?

Solve a two-group evidence question, not a placement recommendation. An
observation can be reused for both groups. Only explicitly movable questions
may be reassigned. No inference about interoperability or independent trials.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from itertools import combinations

from pkcs11_check.core.characterization.codec import Document, require
from pkcs11_check.core.characterization.question import MAX_NEEDS


@dataclass(frozen=True)
class Grouping:
    first: tuple[str, ...]
    second: tuple[str, ...]
    may_move: tuple[str, ...]


class CoveredSets:
    """A bit at offset m means some source covered every role in subset m.

    With twelve distinct requirements this uses 4,096 bits per family.
    OR takes the union of witnessed combinations, not of individual roles.
    AND restricts to combinations witnessed independently at every step.
    """

    def __init__(self, names: tuple[str, ...]) -> None:
        require(0 < len(names) <= MAX_NEEDS and len(names) == len(set(names)))
        self.names = tuple(sorted(names))
        self.bits = {name: 1 << i for i, name in enumerate(self.names)}
        self.full = (1 << len(names)) - 1
        self.down = [1]
        for bit in self.bits.values():
            # For each known combination, either include the next role or omit it.
            self.down.extend([group | (group << bit) for group in self.down])

    def mask(self, items: Iterable[str]) -> int:
        return sum(self.bits[k] for k in set(items))

    def unpack(self, value: int) -> list[str]:
        return [k for k in self.names if value & self.bits[k]]

    def support(self, observations: Iterable[Iterable[str]]) -> int:
        family = 1  # The empty request is vacuous even when a step is missing.
        for members in observations:
            family |= self.down[self.mask(members)]
        return family

    def gaps(self, family: int) -> int:
        missing = self.down[self.full] ^ family
        # A nonminimal gap has an immediate predecessor that is already missing.
        larger = 0
        for bit in self.bits.values():
            larger |= (missing & self.down[self.full ^ bit]) << bit
        return missing & ~larger

    def members(self, selection: int) -> list[list[str]]:
        result = []
        for subset in _indices(selection):
            result.append(self.unpack(subset))
        return sorted(result, key=lambda group: (len(group), group))


def _indices(selection: int) -> Iterable[int]:
    while selection:
        bit = selection & -selection
        yield bit.bit_length() - 1
        selection ^= bit


def solve(inputs: Mapping[str, frozenset[str]], question: Grouping) -> Document:
    family = CoveredSets(question.first + question.second)
    keys = sorted(inputs)
    counts = [0] * (family.full + 1)
    owners = [0] * (family.full + 1)
    together = []
    for i, source in enumerate(keys):
        signature = family.mask(inputs[source])
        counts[signature] += 1
        owners[signature] ^= i
        if signature == family.full:
            together.append(source)

    # Superset sums: for each requested set, count all covering sources. At
    # each step the two subfamilies differ on one as-yet-unprocessed bit and
    # are disjoint. The XOR is an exact index ONLY when the total is one.
    for bit in family.bits.values():
        for subset in range(family.full + 1):
            if not subset & bit:
                counts[subset] += counts[subset | bit]
                owners[subset] ^= owners[subset | bit]
    return _frontier(question, family, keys, counts, owners, together)


def solve_families(inputs: Mapping[str, int], question: Grouping) -> Document:
    # A track can have more than one maximal combination. Count it once for
    # every set it actually supports, not once for each underlying observation.
    family = CoveredSets(question.first + question.second)
    keys = sorted(inputs)
    counts = [0] * (family.full + 1)
    owners = [0] * (family.full + 1)
    together = []
    for i, track in enumerate(keys):
        selection = inputs[track]
        require(0 < selection <= family.down[family.full])
        for subset in _indices(selection):
            counts[subset] += 1
            owners[subset] = i  # Used only when the count is exactly one.
        if selection & (1 << family.full):
            together.append(track)
    return _frontier(question, family, keys, counts, owners, together)


def _frontier(
    question: Grouping,
    family: CoveredSets,
    keys: list[str],
    counts: list[int],
    owners: list[int],
    together: list[str],
) -> Document:
    require(question.first and question.second and set(question.may_move) <= set(family.names))
    full = family.full
    bits = family.bits
    original = family.mask(question.first)
    allowed = family.mask(question.may_move)
    separated = {
        pair for side in (question.first, question.second) for pair in combinations(sorted(side), 2)
    }
    essential = set(keys)
    feasible = 0
    # can[m] means some subset of m is feasible. A proper subset, if one
    # exists, omits some set bit. Its answer has already been computed.
    can = bytearray(full + 1)
    minimal: list[Document] = []
    for move in range(full + 1):
        if move & ~allowed:
            continue
        implied = any(can[move ^ b] for b in bits.values() if b & move)
        can[move] = implied
        left = original ^ move
        right = full ^ left
        if not (left and right and counts[left] and counts[right]):
            continue
        can[move] = 1
        feasible += 1
        # Dependencies and separations must be computed BEFORE dropping
        # nonminimal alternatives. A larger move might survive a deletion.
        sole = {keys[owners[x]] for x in (left, right) if counts[x] == 1}
        essential.intersection_update(sole)
        separated = {(a, b) for a, b in separated if bool(left & bits[a]) != bool(left & bits[b])}
        if not implied:
            minimal.append(
                {
                    "move": family.unpack(move),
                    "first": family.unpack(left),
                    "second": family.unpack(right),
                    "first_sources": counts[left],
                    "second_sources": counts[right],
                }
            )
    minimal.sort(key=lambda item: (len(item["move"]), item["move"]))
    return {
        "feasible": feasible,
        "minimal_moves": minimal,
        "essential_sources": sorted(essential) if feasible else [],
        "forced_apart": [list(pair) for pair in sorted(separated)] if feasible else [],
        "single_sources": together,
    }
