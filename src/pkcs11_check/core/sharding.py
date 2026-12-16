"""Balance test files across N shards for parallel multi-container runs.

This module selects **whole-file** assignments. It does not divide
fixtures or certify that each file's cases are independent. Legacy LPT
uses known file prices, a static hint for specific unmeasured basenames
and a median (or one) for other unmeasured files. Without a history,
these are policy weights, not a forecast in wall-clock seconds.

Weight estimation is sole-owned by ``core.test_selection`` (FW7); this
module owns only the LPT placement and re-exports the estimators for
existing callers.
"""

from __future__ import annotations

from collections.abc import Mapping
from heapq import heapreplace

from pkcs11_check.core.test_selection import (
    DEFAULT_HEAVY_BASENAMES,
    duration_by_unit_from_results,
    estimate_shard_load,
    estimate_unit_weight,
    estimate_unit_weights,
)

__all__ = [
    "DEFAULT_HEAVY_BASENAMES",
    "duration_by_unit_from_results",
    "estimate_shard_load",
    "estimate_unit_weight",
    "plan_shards",
    "place_whole_files",
]


def plan_shards(
    units: list[str],
    num_shards: int,
    *,
    duration_by_unit: dict[str, float] | None = None,
    heavy_basenames: tuple[str, ...] | None = DEFAULT_HEAVY_BASENAMES,
) -> list[list[str]]:
    """Partition ``units`` into ``num_shards`` balanced groups (LPT).

    Returns a list of ``num_shards`` lists. Deterministic: ties broken by unit
    name so the same inputs always produce the same shards. Known-heavy files
    (``heavy_basenames``) lacking a measured duration are weighted so they land in
    separate batches rather than concentrating in one (straggler avoidance);
    pass ``heavy_basenames=None`` to disable.

    When enough units exist but LPT still strands an empty shard (zero-weight
    ties pile onto the first bin), the zero-load bins share their units
    round-robin (S37): a blank line in ``lines`` output would launch the
    default suite instead of idling. The rule only triggers on an empty
    shard, so already-nonempty plans -- including every positive-weight
    plan -- keep their exact LPT assignment; the file multiset and every
    per-shard load sum stay identical either way.
    """
    # Retain this legacy single-slot shortcut: it needs no costs and
    # preserves input order. The plan writer also needs weights at K=1.
    if num_shards == 1:
        return [list(units)]
    groups, _ = place_whole_files(
        units, num_shards, duration_by_unit=duration_by_unit, heavy_basenames=heavy_basenames
    )
    return groups


def place_whole_files(
    units: list[str],
    num_shards: int,
    *,
    duration_by_unit: Mapping[str, float] | None = None,
    heavy_basenames: tuple[str, ...] | None = DEFAULT_HEAVY_BASENAMES,
) -> tuple[list[list[str]], dict[str, float]]:
    """One placement policy for CLI recomposition and plan materialization.

    Return both assignment and weights so writers can total the *same*
    values. Cost validation and history eligibility remain with callers.
    """
    if num_shards < 1:
        raise ValueError("num_shards must be >= 1")
    weights = estimate_unit_weights(
        units, duration_by_unit=duration_by_unit, heavy_basenames=heavy_basenames
    )
    if num_shards == 1:
        return [list(units)], weights
    shards: list[list[str]] = [[] for _ in range(num_shards)]
    # Already a min-heap. (Current load, original index) preserves every
    # old tie, including zero weights, independent of heap storage order.
    slots = [(0.0, i) for i in range(num_shards)]
    # Planned histories must be finite. Direct legacy calls can have NaN;
    # preserve the ordinal scan there instead of heapifying a partial order.
    ordered = all(w == w for w in weights.values())
    for unit in sorted(units, key=lambda u: (-weights[u], u)):
        if ordered:
            load, target = slots[0]
            heapreplace(slots, (load + weights[unit], target))
        else:
            load, target = min(slots)
            slots[target] = (load + weights[unit], target)
        shards[target].append(unit)
    if len(units) >= num_shards and any(not group for group in shards):
        zero_bins = sorted(i for load, i in slots if load == 0)
        zero_items = [item for i in zero_bins for item in shards[i]]
        for offset, i in enumerate(zero_bins):
            shards[i] = zero_items[offset :: len(zero_bins)]
    return shards, weights
