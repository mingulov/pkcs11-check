"""Reconcile independently closed vector-batch observations without issuing work."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pkcs11_check.core.independent_attempt import _case_aliases, _read_verified_sessions
from pkcs11_check.core.independent_vector_scope import IndependentVectorBatch, _vector_batch_key
from pkcs11_check.core.report_log import lifecycle_failed
from pkcs11_check.core.shard_plan import INDEPENDENT_SCHEMA
from pkcs11_check.core.test_selection import compute_collection_sha256
from pkcs11_check.core.vector_coverage import VectorAudit

if TYPE_CHECKING:
    from pkcs11_check.core.local_workers import Assignment, PreparedTarget
    from pkcs11_check.core.shard_execution import ShardBinding


@dataclass(frozen=True, slots=True)
class VectorBatchReport:
    """One trusted parent-staged report snapshot and its original issued assignment."""

    assignment: Assignment
    raw_code: int
    records: tuple[Mapping[str, Any], ...]


@dataclass(frozen=True, slots=True)
class ReconciledVectorBatches:
    batch_owners: Mapping[str, str]
    outcomes: Mapping[str, str]
    checked_nodeids: tuple[str, ...]
    unaccounted_nodeids: tuple[str, ...]


def _validate_batches(
    binding: ShardBinding, batches: tuple[IndependentVectorBatch, ...], root: Path
) -> set[str]:
    plan = binding.plan
    assigned = set(binding.assignment.nodeids)
    sources = set(binding.assignment.files)
    if (
        plan.schema != INDEPENDENT_SCHEMA
        or plan.selection.isolation != "file"
        or not root.is_absolute()
        or ".." in root.parts
        or not sources <= set(plan.vector_files)
        or not assigned
        or any(node.partition("::")[0] in sources for node, _ in plan.exclusions)
    ):
        raise ValueError("Expected one frozen independent vector assignment")
    seen: set[str] = set()
    parents: dict[str, set[str]] = {head: set() for head in sources}
    for node in plan.admitted:
        head = node.partition("::")[0]
        if head in parents:
            parents[head].add(node)
    observed_parents: dict[str, tuple[tuple[str, ...], str]] = {}
    for batch in batches:
        nodes = batch.portable_ids
        head = nodes[0].partition("::")[0] if nodes else ""
        parent = batch.parent_portable_ids
        if (
            not nodes
            or head not in sources
            or batch.source != root / head
            or batch.display_ids != nodes
            or batch.parent_display_ids != parent
            or len(nodes) != len(set(nodes))
            or any(node.partition("::")[0] != head for node in nodes)
            or not assigned.issuperset(nodes)
            or not seen.isdisjoint(nodes)
        ):
            raise ValueError("Batch no longer matches its frozen portable vector scope")
        if head not in observed_parents:
            if len(parent) != len(parents[head]) or set(parent) != parents[head]:
                raise ValueError("Batch parent no longer matches its admitted vector scope")
            observed_parents[head] = parent, compute_collection_sha256(parent)
        expected_parent, parent_digest = observed_parents[head]
        if parent != expected_parent or batch.key != _vector_batch_key(
            binding, head, nodes, parent_count=len(parent), parent_sha256=parent_digest
        ):
            raise ValueError("Batch no longer matches its frozen portable vector scope")
        seen.update(nodes)
    if seen != assigned:
        raise ValueError("Vector batches do not cover the exact external assignment")
    return assigned


def reconcile_vector_batches(
    binding: ShardBinding,
    batches: tuple[IndependentVectorBatch, ...],
    reports: tuple[VectorBatchReport, ...],
    *,
    issued: tuple[Assignment, ...],
    root: Path,
) -> ReconciledVectorBatches:
    """Check exact same-source batches and stock phase/effect evidence before aggregation.

    The caller owns frozen collection and immutable report snapshots from issued,
    reaped, independently qualified children. This reducer does not launch them,
    verify native target/cleanup/physical independence, or publish a receipt. A
    missing handback stays unaccounted; a contradictory handback refuses. Input
    order does not change canonical ownership or grow the admitted scope.
    """
    assigned = _validate_batches(binding, batches, root)
    aliases = _case_aliases(batches, distinct_sources=False)
    booked = {row.worker_id for row in binding.worker_bindings}
    targets: dict[str, PreparedTarget] = {}
    expected: dict[int, Assignment] = {}
    for ordered, issue in enumerate(issued):
        i, owner = issue.unit_index, issue.target.alias
        if (
            type(i) is not int
            or not 0 <= i < len(batches)
            or i in expected
            or type(issue.issue_order) is not int
            or issue.issue_order != ordered
            or owner not in booked
            or targets.setdefault(owner, issue.target) != issue.target
            or issue.unit.key != batches[i].key
            or (issue.unit.compatible and owner not in issue.unit.compatible)
        ):
            raise ValueError("Invalid parent issue order or independent vector ownership")
        expected[i] = issue
    received: dict[int, str] = {}
    outcomes: dict[str, str] = {}
    checked: set[str] = set()
    for report in reports:
        issue = report.assignment
        i = issue.unit_index
        if (
            type(i) is not int
            or type(issue.issue_order) is not int
            or i in received
            or expected.get(i) != issue
            or type(report.raw_code) is not int
            or report.raw_code not in (0, 1)
        ):
            raise ValueError("Vector handback does not match its original issued batch")
        batch = batches[i]
        audit = VectorAudit(
            assigned=batch.portable_ids,
            vector_files=(batch.portable_ids[0].partition("::")[0],),
            capability=binding.plan.capability_identity,
            observed_flags=binding.plan.observed_flags,
            allow_planner_absence=False,
        )

        def audited_reports() -> Iterator[Mapping[str, Any]]:
            for row in report.records:
                if not isinstance(row, Mapping):
                    raise ValueError("Invalid vector report record")
                kind = row.get("$report_type")
                if (
                    lifecycle_failed(row)
                    or kind == "TimeoutExpired"
                    or (kind == "CollectReport" and row.get("outcome") != "passed")
                ):
                    raise ValueError("Diagnostic contradicts a verified vector handback")
                audit.observe(row)
                yield row

        votes = _read_verified_sessions(
            audited_reports(), units=batches, aliases=aliases, verified={i: report.raw_code}
        )
        measured = audit.finish(votes)
        checked.update(node for node, row in measured.items() if row["state"] == "checked")
        outcomes.update(votes)
        received[i] = issue.target.alias
    return ReconciledVectorBatches(
        MappingProxyType(
            {batch.key: received[i] for i, batch in enumerate(batches) if i in received}
        ),
        MappingProxyType(dict(sorted(outcomes.items()))),
        tuple(sorted(checked)),
        tuple(sorted(assigned - outcomes.keys())),
    )
