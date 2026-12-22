"""Advisory counterfactual, only inside a verified planned merge.

Do not read a loose history or an earlier results.json: use the exact
coverage file just generated from the source attempts. This never changes
selection, placement, support classification or the merge verdict.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pkcs11_check.core.shard_plan import INDEPENDENT_SCHEMA, ShardPlan, load_shard_plan
from pkcs11_check.core.vector_receipts import COVERAGE_FILE, _records, accepted_vector_measurement
from pkcs11_check.core.vector_workload import vector_workload


def _ignored(reason: str) -> dict[str, Any]:
    return {"schema": 1, "status": "ignored", "reason": reason}


@dataclass
class _Calls:
    count: int = 0
    known: int = 0
    below: int = 0

    def add(self, us: int) -> None:
        self.count += 1
        self.known += us
        self.below += int(us == 0)

    def report(self) -> dict[str, int | None]:
        return {
            "count": self.count,
            "known_call_us": self.known or None,
            "below_resolution": self.below,
        }


@dataclass
class _Estimate:
    shard_id: int
    ordinary_unknown: int = 0
    checked: _Calls = field(default_factory=_Calls)
    unsupported: _Calls = field(default_factory=_Calls)

    def report(self) -> dict[str, Any]:
        known = self.checked.known + self.unsupported.known
        unresolved = self.checked.below + self.unsupported.below
        return {
            "shard_id": self.shard_id,
            "ordinary_unknown": self.ordinary_unknown,
            "checked": self.checked.report(),
            "unsupported": self.unsupported.report(),
            "projected_vector_call_us": None if unresolved else (known or None),
        }


def project_vector_costs_v1(
    staging: Path,
    source: ShardPlan,
    target_path: Path,
    block: dict[str, Any],
    summary: Any,
) -> dict[str, Any]:
    """Project historical vector call envelopes, never forecast wall time."""
    if not accepted_vector_measurement(source, block, summary):
        return _ignored("unaccepted-source")
    if source.schema == INDEPENDENT_SCHEMA:
        # A checked mask scopes correctness, not a compatible performance domain.
        # Independent targets can share a client and capability view yet differ here.
        return _ignored("independent-performance-domain-unconfirmed")
    try:
        target = load_shard_plan(target_path)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, OverflowError):
        return _ignored("invalid-target")
    if target.schema == INDEPENDENT_SCHEMA:
        return _ignored("independent-performance-domain-unconfirmed")
    # Same execution scope as --preserve-vector-checks. Structural comparison
    # avoids hashing the full rosters solely to decide advisory compatibility.
    if vector_workload(source) != vector_workload(target):
        return _ignored("incompatible-workload")

    declared = set(source.vector_files)
    estimates = [_Estimate(a.shard_id) for a in target.shards]
    owners = {}
    for assignment, estimate in zip(target.shards, estimates, strict=True):
        for node in assignment.nodeids:
            if node.partition("::")[0] in declared:
                owners[node] = estimate
            else:
                estimate.ordinary_unknown += 1
    coverage = block["vector_coverage"]
    expected = (
        (a.shard_id, node)
        for a in source.shards
        for node in a.nodeids
        if node.partition("::")[0] in declared
    )
    # Digest mismatch in newly staged source evidence is fatal, not an
    # ignored target. Iterate to EOF before producing any projection.
    observed = _records(staging / COVERAGE_FILE, coverage["sha256"])
    setup = teardown = 0
    for (index, node), row in zip(expected, observed, strict=True):
        state = row["state"]
        checked = state == "checked"
        times = row["phase_us"]
        if (
            row["nodeid"] != node
            or row["shard_id"] != index
            or row["attempt_id"] != block["shards"][index]["attempt_id"]
            or state not in ("checked", "unsupported")
            or row["verdict"] != ("passed" if checked else "skipped")
            or row["attempted"] is not checked
            or row["checked"] is not checked
            or row["phase_outcomes"] != ["passed", row["verdict"], "passed"]
            or len(times) != 3
            or any(type(t) is not int or t < 0 for t in times)
        ):
            raise ValueError("inconsistent staged vector coverage")
        dest = owners.pop(node)
        (dest.checked if checked else dest.unsupported).add(times[1])
        setup += times[0]
        teardown += times[2]
    if owners:
        raise ValueError("incomplete staged vector coverage")

    unresolved = any(s.checked.below or s.unsupported.below for s in estimates)
    return {
        "schema": 1,
        "status": "projected",
        "basis": "single-prior-vector-call",
        "source_plan_id": source.plan_id,
        "target_plan_id": target.plan_id,
        "source_transport_id": source.transport_id,
        "target_transport_id": target.transport_id,
        "coverage_sha256": coverage["sha256"],
        "applicability": coverage["status"],
        "prior_setup_us": setup,
        "prior_teardown_us": teardown,
        "peak_vector_call_us": None
        if unresolved
        else max(s.checked.known + s.unsupported.known for s in estimates),
        "predicted_wall_us": None,
        "shards": [s.report() for s in estimates],
    }
