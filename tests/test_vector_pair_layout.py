"""Two declared files, exact ownership and a setup-aware minimax control."""

from __future__ import annotations

import itertools
from fractions import Fraction
from pathlib import Path

import pytest

from pkcs11_check.core.shard_plan import ShardPlanError, load_shard_plan
from pkcs11_check.core.vector_partition import partition_cases
from tests.test_shard_plan import _reseal_plan_and_transport
from tests.test_vector_shard_plan import CHAIN, FILE, cases, vector_plan

PAIR = "pair-minimax-v1"
WIDE = "wide-stripe-v1"


def allocation(n: int, m: int, k: int, algorithm: str | None = PAIR) -> list[tuple[int, int]]:
    files = CHAIN, FILE
    groups = {CHAIN: cases(CHAIN, n), FILE: cases(FILE, m)}
    result = partition_cases(groups, files, k, algorithm=algorithm)
    assert len(result) == k and all(result)
    assert sorted(itertools.chain.from_iterable(result)) == sorted(groups[CHAIN] + groups[FILE])
    assert all(tuple(sorted(row)) == row for row in result)
    unordered = {f: tuple(reversed(g)) for f, g in reversed(list(groups.items()))}
    assert partition_cases(unordered, files, k, algorithm=algorithm) == result
    observed = []
    for row in result:
        first = sum(n.startswith(CHAIN + "::") for n in row)
        observed.append((first, len(row) - first))
    return observed


@pytest.mark.parametrize("k", [1, 2, 3, 4, 5, 6, 8, 12, 16, 32])
def test_two_families_exact_and_support_agnostic(k: int) -> None:
    rows = allocation(1500, 456, k)
    if k > 1:
        assert sum(bool(a) + bool(b) for a, b in rows) == k + k % 2
    for i, n in enumerate([1500, 456]):
        ideal = -(-n // k)
        assert all(r[i] <= (1 if all(r) else 2) * ideal for r in rows)


def test_large_unsupported_family_cannot_force_a_fourfold_tail() -> None:
    threshold = allocation(1500, 456, 4, "spread-vectors-v1")
    robust = allocation(1500, 456, 4)
    wide = allocation(1500, 456, 4, WIDE)
    assert max(r[1] for r in threshold) == 456
    assert robust == [(750, 0), (750, 0), (0, 228), (0, 228)]
    assert wide == [(375, 114)] * 4
    assert allocation(1500, 456, 4, None) == wide
    assert [sum(bool(a) + bool(b) for a, b in rows) for rows in (threshold, robust, wide)] == [
        5,
        4,
        8,
    ]


def shapes(n: int, m: int, k: int, low: tuple[int, int] = (0, 1)):
    """All nonempty schedules up to permutation of identical workers."""
    if k == 1:
        if (n, m) >= low:
            yield ((n, m),)
        return
    for a in range(n + 1):
        for b in range(m + 1):
            if (a, b) < low or n + m - a - b < k - 1:
                continue
            for rest in shapes(n - a, m - b, k - 1, (a, b)):
                yield ((a, b), *rest)


def cost(row: tuple[int, int], prices: tuple[int, ...]) -> int:
    a, b = row
    sa, pa, sb, pb = prices
    return (sa if a else 0) + a * pa + (sb if b else 0) + b * pb


def test_brute_simultaneous_setup_and_work_extrema() -> None:
    # Exhaustive unlabeled placements, no production scoring or helper.
    # Includes two disjoint lower-bound witnesses plus setup-only costs.
    for n in range(1, 6):
        for m in range(1, n + 1):
            for k in range(1, min(6, n + m) + 1):
                candidates = list(shapes(n, m, k))
                observed = tuple(sorted(allocation(n, m, k)))
                assert observed in candidates
                levels = [Fraction(0)] * len(candidates)
                for prices in itertools.product((0, 1, 7), repeat=4):
                    if not any(prices):
                        continue
                    spans = [max(cost(row, prices) for row in chart) for chart in candidates]
                    opt = min(spans)
                    assert opt > 0
                    levels = [max(w, Fraction(s, opt)) for w, s in zip(levels, spans, strict=True)]

                def openings(rows: tuple[tuple[int, int], ...]) -> int:
                    return sum(bool(a) + bool(b) for a, b in rows)

                paired = list(zip(levels, map(openings, candidates), strict=True))
                assert paired[candidates.index(observed)] == min(paired), (n, m, k)


@pytest.mark.parametrize("algorithm", [PAIR, WIDE])
@pytest.mark.parametrize(
    "n,m,k", [(1, 1, 2), (1, 4, 3), (1, 1, 1), (3, 2, 4), (4, 5, 9), (7, 7, 5), (100, 1, 100)]
)
def test_extreme_or_sparse_width(tmp_path: Path, algorithm: str, n: int, m: int, k: int) -> None:
    plan = vector_plan(
        tmp_path / "plan", k, m, extra=n, vector_files=(CHAIN, FILE), vector_algorithm=algorithm
    )
    assert plan == load_shard_plan(tmp_path / "plan") and plan.vector_algorithm == algorithm
    rows = allocation(n, m, k, algorithm)
    assert all(sum(r) == s.estimated_cost for r, s in zip(rows, plan.shards, strict=True))


@pytest.mark.parametrize("n,m,k", [(0, 5, 2), (5, 0, 2), (0, 0, 2), (1, 1, 3), (4, 5, 0)])
def test_no_empty_owners_or_invented_work(n: int, m: int, k: int) -> None:
    with pytest.raises(ValueError):
        partition_cases(
            {CHAIN: cases(CHAIN, n), FILE: cases(FILE, m)}, (CHAIN, FILE), k, algorithm=PAIR
        )


def test_never_splits_a_chain_or_assumes_independence(tmp_path: Path) -> None:
    with pytest.raises(ShardPlanError, match="two"):
        vector_plan(tmp_path / "invalid", 2, 3, extra=1000, vector_algorithm=PAIR)
    assert not (tmp_path / "invalid").exists()
    groups = {CHAIN: cases(CHAIN, 1000), FILE: cases(FILE, 7)}
    wide = partition_cases(groups, (FILE,), 4, algorithm=WIDE)
    assert [sum(x.startswith(CHAIN + "::") for x in group) for group in wide].count(1000) == 1
    third = "test_extra.py"
    groups[third] = cases(third, 2)
    with pytest.raises(ValueError, match="two"):
        partition_cases(groups, (CHAIN, FILE, third), 4, algorithm=PAIR)


def test_resealed_change_of_objective_refused(tmp_path: Path) -> None:
    path = tmp_path / "plan"
    vector_plan(path, 4, 48, extra=192, vector_files=(CHAIN, FILE), vector_algorithm=PAIR)
    _reseal_plan_and_transport(path, lambda x: x["assignment"]["partition"].update(algorithm=WIDE))
    with pytest.raises(ShardPlanError, match="deterministic"):
        load_shard_plan(path)
