"""Shared workload identity for checked-vector preservation and cost scopes."""

from __future__ import annotations

from typing import Any

from pkcs11_check.core.shard_plan import INDEPENDENT_SCHEMA, ShardPlan

# This exact projection produced the published legacy positive-mask scopes.
# Future dataclass fields are not automatically execution constraints.
_SCOPE_FIELDS = (
    "corpus_receipt_sha256",
    "product_tree_sha256",
    "package_version",
    "runtime_equivalence_sha256",
    "requested_interface",
    "slot_selector_value",
    "eligible",
    "selected",
    "admitted",
    "exclusions",
    "vector_files",
    "observed_flags",
)


def vector_workload(plan: ShardPlan) -> dict[str, Any]:
    """Retain semantic execution scope, not placement or independent client identity."""
    data = {field: getattr(plan, field) for field in _SCOPE_FIELDS}
    data.update(
        selection=plan.selection.to_dict(),
        capability_identity=plan.capability_identity.to_dict(),
    )
    if plan.schema == INDEPENDENT_SCHEMA:
        if plan.target_policy is None:
            raise ValueError("Missing independent vector target policy")
        data.update(schema=INDEPENDENT_SCHEMA, target_policy=plan.target_policy.to_dict())
    else:
        data["module_sha256"] = plan.module_sha256
    if plan.duration_history.status not in ("absent", "ignored"):
        data["duration_history"] = plan.duration_history.to_dict()
    return data
