"""Look up an application's case IDs in a verified plan, without collecting or executing tests."""

from __future__ import annotations

from collections.abc import Collection
from pathlib import Path

from pkcs11_check.core.characterization import application, occurrences
from pkcs11_check.core.characterization.codec import Document, ProfileError, digest, require
from pkcs11_check.core.shard_plan import ShardPlanError, load_shard_plan


def _placement(keys: Collection[str], owners: dict[str, int]) -> Document:
    shards: set[int] = set()
    assigned = 0
    for key in keys:
        if key in owners:
            assigned += 1
            shards.add(owners[key])
    return {
        "placement": "not_fully_assigned"
        if assigned != len(keys)
        else "assigned_together"
        if len(shards) == 1
        else "split_across_shards",
        "distinct_cases": len(keys),
        "assigned": assigned,
        "owner_shards": sorted(shards),
    }


def review(path: Path, request: application.Request) -> Document:
    require(
        request.basis == "case_triplets" and request.grouping is None,
        "Plan lookup needs case-triplet requirements without a grouping.",
    )
    try:
        # The native reader validates identities, file hashes, and exact roster partition.
        # No testcases_root: never consult a checkout or collect the current corpus here.
        plan = load_shard_plan(path)
    except (OSError, ShardPlanError):
        raise ProfileError("The native plan bundle is unreadable or failed validation.") from None

    wanted = {k for members in request.members.values() for k in members}
    # Hash each eligible ID only once; retain raw names only for matches during the lookup.
    matched: dict[str, str] = {}
    states = dict.fromkeys(wanted, "outside_eligible_roster")
    for node in plan.eligible:
        key = occurrences.native_case_id(node)
        if key in wanted:
            matched[node] = key
            states[key] = "eligible_not_selected"
    for node in plan.selected:
        if node in matched:
            states[matched[node]] = "selected_not_admitted"
    owners: dict[str, int] = {}
    for shard in plan.shards:
        for node in shard.nodeids:
            if node in matched:
                key = matched[node]
                owners[key] = shard.shard_id
                states[key] = "assigned"
    return {
        "schema": "pkcs11-check/characterization-plan-lookup/1",
        "plan_id": plan.plan_id,
        "transport_id": plan.transport_id,
        "execution_evidence": False,
        "request_digest": digest(
            {"schema": application.SCHEMA, "basis": request.basis, "require": request.members}
        ),
        "references": sum(map(len, request.members.values())),
        "distinct_requested": len(wanted),
        "workload": _placement(wanted, owners),
        "requirements": {name: _placement(keys, owners) for name, keys in request.members.items()},
        "items": {k: {"state": states[k], "owner_shard": owners.get(k)} for k in sorted(wanted)},
        "meaning": "Owner shards are the exact union of planned owners of assigned IDs. "
        "Look for their archives; a plan does not establish that any archive exists, "
        "that a shard ran, or that a provider passed or failed.",
    }


def summary(data: Document) -> list[str]:
    w = data["workload"]
    owners = ", ".join(map(str, w["owner_shards"])) or "none"
    return [
        f"Plan places {w['assigned']} of {w['distinct_cases']} requested case IDs. "
        f"Owner shards to look for: {owners}.",
        w["placement"].replace("_", " ").capitalize() + ".",
        data["meaning"],
    ]
