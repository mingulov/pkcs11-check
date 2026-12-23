"""Shared workload identity for checked-vector preservation and cost projection."""

from __future__ import annotations

from dataclasses import fields
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pkcs11_check.core.shard_plan import ShardPlan

_PLACEMENT = frozenset({"plan_id", "transport_id", "shards", "vector_algorithm"})


def vector_workload(plan: ShardPlan) -> dict[str, Any]:
    """Retain every execution field, not assignment or ignored receipt provenance."""
    ignored = _PLACEMENT
    if plan.duration_history.status in ("absent", "ignored"):
        # Verified vector plans do not consume file timings. Their receipts
        # still identify the exact transport, not a different set of work.
        ignored = ignored | {"duration_history"}
    if not plan.split_files:
        # Keep the identity of every plan without a split-only file.
        ignored = ignored | {"split_files"}
    data = {
        field.name: getattr(plan, field.name) for field in fields(plan) if field.name not in ignored
    }
    data.update(
        selection=plan.selection.to_dict(),
        capability_identity=plan.capability_identity.to_dict(),
    )
    if "duration_history" in data:
        data["duration_history"] = plan.duration_history.to_dict()
    return data
