"""Balance test files across N shards for parallel multi-container runs.

This module selects **whole-file** assignments. It does not divide
fixtures or certify that each file's cases are independent. Legacy LPT
uses known file prices, a static hint for specific unmeasured basenames
and a median (or one) for other unmeasured files. Without a history,
these are policy weights, not a forecast in wall-clock seconds.

Weight estimation is sole-owned by ``core.test_selection`` (FW7); this
module owns placement policy and re-exports the estimators for
existing callers.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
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
    "place_planned_files",
    "place_whole_files",
    "place_weighted_files",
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
    """LPT placement shared by legacy and planned whole-file modes.

    Return both assignment and weights so writers can total the *same*
    values. Cost validation and history eligibility remain with callers.
    """
    if num_shards < 1:
        raise ValueError("num_shards must be >= 1")
    weights = estimate_unit_weights(
        units, duration_by_unit=duration_by_unit, heavy_basenames=heavy_basenames
    )
    return place_weighted_files(units, num_shards, weights), weights


def place_weighted_files(
    units: list[str], num_shards: int, weights: Mapping[str, float]
) -> list[list[str]]:
    """Place files by one caller-supplied metric (e.g. counts, not estimated seconds)."""
    if num_shards < 1:
        raise ValueError("num_shards must be >= 1")
    if num_shards == 1:
        return [list(units)]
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
    return shards


def place_planned_files(
    members: Mapping[str, Sequence[str]],
    num_shards: int,
    *,
    duration_by_unit: Mapping[str, float] | None,
    guard_single_owner: bool,
) -> tuple[list[list[str]], dict[str, float], bool]:
    """Place admitted files, preserving every tagged owner and hint weight.

    When the cold LPT bins give just one worker *all* ordinary files,
    spread that lane only. File counts are known; durations and which
    operations will be supported are not. Do not disturb priced plans.
    Return whether the guard actually moved files.
    """
    groups, weights = place_whole_files(
        sorted(members), num_shards, duration_by_unit=duration_by_unit
    )
    if not guard_single_owner or duration_by_unit is not None or num_shards == 1:
        return groups, weights, False
    ordinary = {f for f in members if f.rsplit("/", 1)[-1] not in DEFAULT_HEAVY_BASENAMES}
    if len(ordinary) < 2:
        return groups, weights, False
    owners = {i for i, row in enumerate(groups) for f in row if f in ordinary}
    if len(owners) != 1:
        return groups, weights, False

    # The old owner may have no tagged work; keep it nonempty. Pair
    # the remaining descending ID-count stripes with ascending tagged
    # counts. This minimizes their peak ID count for those fixed stripes.
    owner = owners.pop()
    groups[owner] = [f for f in groups[owner] if f not in ordinary]
    slots = [owner] + sorted(
        (i for i in range(num_shards) if i != owner),
        key=lambda i: sum(len(members[f]) for f in groups[i]),
    )
    for rank, file in enumerate(sorted(ordinary, key=lambda f: (-len(members[f]), f))):
        groups[slots[rank % num_shards]].append(file)
    return groups, weights, True
