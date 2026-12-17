"""Exact whole-file ordering and fallback costs, never a wall-time assertion."""

from __future__ import annotations

import math
import statistics
from itertools import product
from unittest.mock import patch

import pytest

from pkcs11_check.core import sharding, test_selection


def reference(
    units: list[str], k: int, durations: dict[str, float], heavy: tuple[str, ...] | None
) -> tuple[list[list[str]], dict[str, float]]:
    """Straight scan, deliberately not using live weight or scheduling helpers."""
    positives = [cost for cost in durations.values() if cost > 0]
    fallback = statistics.median(positives) if positives else 1.0
    weights = {
        u: max(durations[u], 0.0)
        if u in durations
        else 660.0
        if u.rsplit("/", 1)[-1] in (heavy or ())
        else fallback
        for u in units
    }
    if k == 1:
        return [list(units)], weights
    bins = [[] for _ in range(k)]
    loads = [0.0] * k
    for u in sorted(units, key=lambda v: (-weights[v], v)):
        j = min(range(k), key=lambda i: (loads[i], i))
        bins[j].append(u)
        loads[j] += weights[u]
    if len(units) >= k and any(not group for group in bins):
        empty = [i for i, x in enumerate(loads) if x == 0]
        zeros = [s for i in empty for s in bins[i]]
        for j, i in enumerate(empty):
            bins[i] = zeros[j :: len(empty)]
    return bins, weights


def test_full_placement_equal_to_scan_with_unknown_and_zero() -> None:
    heavy = ("test_group.py",)
    for n in range(6):
        files = [f"{n - i}/test_{'group' if i % 3 == 0 else 'small'}.py" for i in range(n)]
        for prices in product((None, 0.0, 1.0, 4.0), repeat=n):
            d = {u: v for u, v in zip(files, prices, strict=True) if v is not None}
            for k in range(1, n + 3):
                expected = reference(files, k, d, heavy)
                assert (
                    sharding.place_whole_files(files, k, duration_by_unit=d, heavy_basenames=heavy)
                    == expected
                )
                assert (
                    sharding.plan_shards(files, k, duration_by_unit=d, heavy_basenames=heavy)
                    == expected[0]
                )


def test_only_one_partial_history_median_per_placement() -> None:
    files = [f"x{i}.py" for i in range(74)]
    costs = dict(zip(files, [1.0, 3.0, 12.0, 16.0, 0.0]))
    with patch.object(test_selection.statistics, "median", wraps=statistics.median) as median:
        sharding.plan_shards(files, 6, duration_by_unit=costs)
        assert median.call_count == 1
    with patch.object(test_selection.statistics, "median", wraps=statistics.median) as median:
        assert sharding.estimate_shard_load(files, duration_by_unit=costs) == 32 + 69 * 7.5
        assert median.call_count == 1
    with patch.object(test_selection.statistics, "median", side_effect=AssertionError):
        sharding.plan_shards(files[:5], 2, duration_by_unit=costs)


@pytest.mark.parametrize("heavy", [None, (), ("t.py",)])
def test_preserve_duplicate_units_and_known_overrides(heavy: tuple[str, ...] | None) -> None:
    files = ["z/t.py", "x.py", "b/t.py", "x.py", "a.py", "z/t.py"]
    costs = {"z/t.py": -1.0, "other.py": 2.5, "a.py": 0.0}
    expected = reference(files, 3, costs, heavy)
    assert (
        sharding.place_whole_files(files, 3, duration_by_unit=costs, heavy_basenames=heavy)
        == expected
    )
    assert sharding.estimate_shard_load(
        files, duration_by_unit=costs, heavy_basenames=heavy
    ) == sum(expected[1][u] for u in files)
    for u in files:
        assert (
            sharding.estimate_unit_weight(u, duration_by_unit=costs, heavy_basenames=heavy)
            == expected[1][u]
        )


def test_legacy_selection_with_unordered_keys_preserved() -> None:
    files = ["b", "a", "q", "x", "k", "r"]
    # Planned history refuses non-finite times before this layer. A direct
    # legacy API caller can supply a NaN. Do not silently change its routing.
    for src in files:
        costs = dict.fromkeys(files, 1.0)
        costs[src] = math.nan
        assert (
            sharding.plan_shards(files, 3, duration_by_unit=costs)
            == reference(files, 3, costs, None)[0]
        )


def test_worker_count_refusal_and_single_original_order() -> None:
    with pytest.raises(ValueError):
        sharding.place_whole_files([], 0)
    with pytest.raises(ValueError):
        sharding.plan_shards([], 0)
    assert sharding.plan_shards(["z", "a"], 1) == [["z", "a"]]


@pytest.mark.parametrize(("k", "expected"), [(5, 54), (6, 45), (8, 88)])
def test_cold_guard_changes_only_the_single_owner_cliff(k: int, expected: int) -> None:
    tagged = ["nested/" + f for f in sharding.DEFAULT_HEAVY_BASENAMES[:5]]
    names = [*tagged, *(f"test_plain_{i}.py" for i in range(264))]
    members = {n: [n + "::test_one"] for n in names}
    old, costs = reference(sorted(names), k, {}, sharding.DEFAULT_HEAVY_BASENAMES)
    for mapping in (members, dict(reversed(members.items()))):
        bins, weights, applied = sharding.place_planned_files(
            mapping, k, duration_by_unit=None, guard_single_owner=True
        )
        assert weights == costs and applied == (k == 6)
        assert sorted(n for row in bins for n in row) == sorted(names)
        assert max(map(len, bins)) == expected
        assert all(bins)
        for i, row in enumerate(bins):
            assert [n for n in row if n in tagged] == [n for n in old[i] if n in tagged]
        if k == 6:
            assert [sum(n not in tagged for n in row) for row in bins] == [44] * k
            assert max(sum(costs[n] for n in row) for row in bins) == 704
        else:
            assert bins == old


def test_cold_guard_prioritizes_the_original_owner_then_smaller_tagged_rosters() -> None:
    # The old owner gets the largest ordinary stripe. The next stripe
    # should go to the worker carrying just one tagged ID, not 10.
    t, u = sorted(sharding.DEFAULT_HEAVY_BASENAMES[:2])
    names = {t: 10, u: 1, "a": 1, "b": 8, "c": 7, "d": 1}
    members = {f: [str(i) for i in range(n)] for f, n in names.items()}
    bins, _, changed = sharding.place_planned_files(
        members, 3, duration_by_unit=None, guard_single_owner=True
    )
    assert changed and bins == [[t, "a"], [u, "c"], ["b", "d"]]


def test_cold_guard_does_not_rebalance_an_explicit_cost_or_sole_ordinary_file() -> None:
    tagged = sharding.DEFAULT_HEAVY_BASENAMES[0]
    for n in (0, 1, 2, 4):
        members = {x: [x] for x in (tagged, *(str(i) for i in range(n)))}
        prices = {f: 660.0 if f == tagged else 1.0 for f in members}
        for k in range(1, len(members) + 1):
            for enabled, history in (
                (False, None),
                (True, prices),
                (True, dict.fromkeys(members, 0.0)),
                (True, {tagged: 0.0}),
            ):
                old = reference(sorted(members), k, history or {}, sharding.DEFAULT_HEAVY_BASENAMES)
                assert sharding.place_planned_files(
                    members, k, duration_by_unit=history, guard_single_owner=enabled
                ) == (*old, False)
            if n < 2 or k == 1:
                old = reference(sorted(members), k, {}, sharding.DEFAULT_HEAVY_BASENAMES)
                assert sharding.place_planned_files(
                    members, k, duration_by_unit=None, guard_single_owner=True
                ) == (*old, False)
