"""Balance test files across N shards for parallel multi-container runs.

Sharding is at **whole-file** granularity (preserves per-file isolation and
file-scoped fixtures). Balance uses Longest-Processing-Time-first (LPT)
bin-packing over per-file durations from a prior run's ``results.json`` so the
heavy files (e.g. the ACVP-AES MCT files, ~11 min each on slow modules) are spread
across shards rather than piling onto one — the difference between a ~Nx and a
~2x speedup. Files with no known duration get the median (so a first run with
no history still balances by count).

Weight estimation is sole-owned by ``core.test_selection`` (FW7); this
module owns only the LPT placement and re-exports the estimators for
existing callers.
"""

from __future__ import annotations

from pkcs11_check.core.test_selection import (
    DEFAULT_HEAVY_BASENAMES,
    duration_by_unit_from_results,
    estimate_shard_load,
    estimate_unit_weight,
)

__all__ = [
    "DEFAULT_HEAVY_BASENAMES",
    "duration_by_unit_from_results",
    "estimate_shard_load",
    "estimate_unit_weight",
    "plan_shards",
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
    if num_shards < 1:
        raise ValueError("num_shards must be >= 1")
    if num_shards == 1:
        return [list(units)]

    weights = {
        unit: estimate_unit_weight(
            unit,
            duration_by_unit=duration_by_unit,
            heavy_basenames=heavy_basenames,
        )
        for unit in units
    }

    shards: list[list[str]] = [[] for _ in range(num_shards)]
    loads = [0.0] * num_shards
    # Heaviest first; tie-break on name for determinism.
    for unit in sorted(units, key=lambda u: (-weights[u], u)):
        target = min(range(num_shards), key=lambda i: (loads[i], i))
        shards[target].append(unit)
        loads[target] += weights[unit]
    if len(units) >= num_shards and any(not group for group in shards):
        zero_bins = [i for i, load in enumerate(loads) if load == 0]
        zero_items = [item for i in zero_bins for item in shards[i]]
        for offset, i in enumerate(zero_bins):
            shards[i] = zero_items[offset :: len(zero_bins)]
    return shards
