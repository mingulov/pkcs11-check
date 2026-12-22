"""Read-only, executor-neutral diagnostics for a verified shard plan.

External annotations are review hints. They cannot alter an admission,
vector declaration, affinity, allocation, runtime comparison or exit verdict.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from pkcs11_check.core.shard_plan import INDEPENDENT_SCHEMA, ShardPlan

_REVIEW_FIELDS = frozenset({"schema", "plan_id", "atomic", "independent_cases", "elapsed_ms"})


def _review_fields(
    plan: ShardPlan, review: dict[str, Any] | None
) -> tuple[dict[str, str], dict[str, int], dict[str, int]]:
    if review is None:
        return {}, {}, {}
    if (
        set(review) - _REVIEW_FIELDS
        or type(review.get("schema")) is not int
        or review["schema"] != 1
        or review.get("plan_id") != plan.plan_id
    ):
        raise ValueError("review requires schema 1, matching plan_id and known fields")
    atomic = review.get("atomic", {})
    cases = review.get("independent_cases", {})
    elapsed = review.get("elapsed_ms", {})
    if not all(isinstance(d, dict) for d in (atomic, cases, elapsed)):
        raise ValueError("review entries must be objects")
    present = {name for shard in plan.shards for name in shard.files}
    vectors = set(plan.vector_files)
    if not set(atomic) <= present - vectors or not set(elapsed) <= present:
        raise ValueError("unknown or conflicting file entry")
    for why in atomic.values():
        if not isinstance(why, str) or not why.strip() or len(why) > 1024:
            raise ValueError("atomic file requires a reason of 1–1024 characters")
        why.encode("utf-8")
    if cases and not set(cases).issubset(plan.admitted):
        raise ValueError("independent_cases requires admitted IDs")
    for node, n in cases.items():
        name = node.partition("::")[0]
        if name in vectors or name in atomic:
            raise ValueError("loop count conflicts with file declaration")
        if type(n) is not int or n < 1 or n > 2**63 - 1:
            raise ValueError("loop count requires a positive 63-bit integer")
    for t in elapsed.values():
        if type(t) is not int or t < 0 or t > 2**63 - 1:
            raise ValueError("elapsed_ms requires a nonnegative 63-bit integer")
    return atomic, cases, elapsed


def expected_pool(plan: ShardPlan) -> dict[str, Any]:
    """Report the plan's compatibility requirements, not worker observations."""
    pool: dict[str, Any] = dict(
        product_tree_sha256=plan.product_tree_sha256,
        corpus_receipt_sha256=plan.corpus_receipt_sha256,
        module_sha256=plan.module_sha256,
        capability_sha256=plan.capability_identity.digest(),
        runtime_equivalence_sha256=plan.runtime_equivalence_sha256,
        requested_interface=plan.requested_interface,
        slot_selector_value=plan.slot_selector_value,
        isolation=plan.selection.isolation,
        package_version=plan.package_version,
        isolation_policy_sha256=plan.selection.isolation_policy_sha256,
        destructive=plan.selection.destructive,
        ckr_strict=plan.selection.ckr_strict,
    )
    if plan.schema == INDEPENDENT_SCHEMA:
        if plan.target_policy is None or plan.planner_module_observation is None:
            raise ValueError("Missing independent plan observations or target policy")
        del pool["module_sha256"]
        pool.update(
            plan_schema=plan.schema,
            target_policy=plan.target_policy.to_dict(),
            client_module_policy="advisory",
            planner_module_observation=plan.planner_module_observation.to_dict(),
            planner_preflight_kind=plan.planner_preflight_kind,
        )
    return pool


def inspect_plan(
    plan: ShardPlan,
    *,
    review: dict[str, Any] | None = None,
    review_above: int | None = None,
    warn_above_ms: int | None = None,
) -> dict[str, Any]:
    """Project validated assignment counts. Never estimate time from a node count."""
    for threshold in (review_above, warn_above_ms):
        if threshold is not None and (type(threshold) is not int or threshold < 1):
            raise ValueError("review and warning thresholds must be positive integers")
    atomic, cases, elapsed = _review_fields(plan, review)
    declared = set(plan.vector_files)
    known_loop = {node.partition("::")[0] for node in cases}
    node_count: Counter[str] = Counter()
    slots: Counter[str] = Counter()
    largest: Counter[str] = Counter()
    jobs = []
    declared_nodes = 0
    for s in plan.shards:
        workload: Counter[str] = Counter()
        vectors = 0
        for node in s.nodeids:
            name = node.partition("::")[0]
            node_count[name] += 1
            workload[name] += cases.get(node, 1)
            vectors += int(name in declared)
        declared_nodes += vectors
        for name, cost in workload.items():
            slots[name] += 1
            largest[name] = max(largest[name], cost)
        jobs.append(
            dict(
                shard_id=s.shard_id,
                node_digest=s.node_digest,
                nodes=len(s.nodeids),
                vector_nodes=vectors,
                files=len(s.files),
                weight=s.estimated_cost,
            )
        )
    eligible = Counter(n.partition("::")[0] for n in plan.eligible)
    selected = Counter(n.partition("::")[0] for n in plan.selected)
    excluded = Counter(n.partition("::")[0] for n, _ in plan.exclusions)
    files = {}
    required = []
    warnings = []
    for name in sorted(eligible):
        kind = "unknown" if node_count[name] else "not-admitted"
        if name in declared:
            kind = "independent-vector"
        elif name in atomic:
            kind = "reviewed-atomic"
        elif name in known_loop:
            kind = "reported-loop"
        if review_above is not None and largest[name] > review_above and name not in atomic:
            required.append(name)
        if warn_above_ms is not None and elapsed.get(name, 0) > warn_above_ms:
            warnings.append(name)
        files[name] = dict(
            disposition=kind,
            reason=atomic.get(name),
            nodes=node_count[name],
            eligible_nodes=eligible[name],
            selected_nodes=selected[name],
            excluded_nodes=excluded[name],
            assigned_slots=slots[name],
            largest_bundle=largest[name],
            elapsed_ms=elapsed.get(name),
        )
    history = plan.duration_history.status == "accepted"
    basis = (
        "admitted-node-count"
        if declared
        else "file-history-weight"
        if history
        else "whole-file-policy"
    )
    return dict(
        schema=1,
        status="review-required" if required else "ok",
        plan_id=plan.plan_id,
        transport_id=plan.transport_id,
        pool=expected_pool(plan),
        basis=basis,
        history=plan.duration_history.to_dict(),
        vector_algorithm=plan.vector_algorithm,
        predicted_wall_s=None,
        uncertainty=dict(
            duration="supplied-history" if history else "unknown", applicability="unknown"
        ),
        counts=dict(
            eligible=len(plan.eligible),
            selected=len(plan.selected),
            excluded=len(plan.exclusions),
            admitted=len(plan.admitted),
            declared_vectors=declared_nodes,
        ),
        jobs=jobs,
        files=files,
        review_required=required,
        elapsed_warnings=warnings,
    )
