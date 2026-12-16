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
