"""Reconcile independently closed vector-batch observations without issuing work."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pkcs11_check.core.independent_attempt import (
    IndependentAttemptProjection,
    _case_aliases,
    _outcome_records,
    _project_independent_units,
    _read_verified_sessions,
)
from pkcs11_check.core.independent_vector_scope import IndependentVectorBatch, _vector_batch_key
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.report_log import _ISOLATED_UNIT_REPORT_TYPE, lifecycle_failed
from pkcs11_check.core.shard_plan import INDEPENDENT_SCHEMA
from pkcs11_check.core.test_selection import compute_collection_sha256
from pkcs11_check.core.vector_coverage import VectorAudit

if TYPE_CHECKING:
    from pkcs11_check.core.file_runner import IndependentUnitDisposition
    from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
    from pkcs11_check.core.local_workers import Assignment, PreparedTarget, WorkUnit
    from pkcs11_check.core.shard_execution import ShardBinding
    from pkcs11_check.core.worker_observations import (
        ClientModuleObservation,
        WorkerResourceObservation,
    )


@dataclass(frozen=True, slots=True)
class VectorBatchReport:
    """One trusted parent-staged report snapshot and its original issued assignment."""

    assignment: Assignment
    raw_code: int
    records: Path | tuple[Mapping[str, Any], ...]


@dataclass(frozen=True, slots=True)
class ReconciledVectorBatches:
    batch_owners: Mapping[str, str]
    outcomes: Mapping[str, str]
    checked_nodeids: tuple[str, ...]
    unaccounted_nodeids: tuple[str, ...]
    case_evidence_sha256: str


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


def _proof_digest(proofs: Mapping[str, Any]) -> str:
    digest = hashlib.sha256()
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False)
    for chunk in encoder.iterencode(proofs):
        digest.update(chunk.encode("utf-8"))
    return digest.hexdigest()


def _vector_audit(binding: ShardBinding, cases: Iterable[str]) -> VectorAudit:
    return VectorAudit(
        assigned=tuple(sorted(cases)),
        vector_files=binding.plan.vector_files,
        capability=binding.plan.capability_identity,
        observed_flags=binding.plan.observed_flags,
        allow_planner_absence=False,
    )


def _vector_proofs(audit: VectorAudit, votes: Mapping[str, str]) -> dict[str, dict[str, Any]]:
    return {
        node: {**proof, "stage": audit.effects.get(node, ("idle", None))[0]}
        for node, proof in audit.finish(votes).items()
    }


def _verified_batch_evidence(
    binding: ShardBinding,
    batches: tuple[IndependentVectorBatch, ...],
    aliases: Mapping[str, tuple[int, str]],
    report: VectorBatchReport,
    *,
    markers: tuple[str, ...],
) -> tuple[Mapping[str, str], dict[str, dict[str, Any]]]:
    i = report.assignment.unit_index
    audit = _vector_audit(binding, batches[i].portable_ids)

    def audited_reports() -> Iterator[Mapping[str, Any]]:
        for row in _outcome_records(report.records):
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
        audited_reports(),
        units=batches,
        aliases=aliases,
        verified={i: report.raw_code},
        unit_markers=markers,
    )
    return votes, _vector_proofs(audit, votes)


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
    proofs: dict[str, dict[str, Any]] = {}
    markers = tuple(batch.key for batch in batches)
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
        votes, measured = _verified_batch_evidence(
            binding, batches, aliases, report, markers=markers
        )
        proofs.update(measured)
        outcomes.update(votes)
        received[i] = issue.target.alias
    return ReconciledVectorBatches(
        MappingProxyType(
            {batch.key: received[i] for i, batch in enumerate(batches) if i in received}
        ),
        MappingProxyType(dict(sorted(outcomes.items()))),
        tuple(sorted(node for node, row in proofs.items() if row["state"] == "checked")),
        tuple(sorted(assigned - outcomes.keys())),
        _proof_digest(proofs),
    )


def project_independent_vector_attempt(
    binding: ShardBinding,
    batches: tuple[IndependentVectorBatch, ...],
    reports: tuple[VectorBatchReport, ...],
    *,
    root: Path,
    scheduled: tuple[WorkUnit, ...],
    prepared_targets: tuple[PreparedTarget, ...],
    worker_bindings: tuple[ReceiptWorkerBinding, ...],
    local_module: ClientModuleObservation | None,
    resources: tuple[WorkerResourceObservation, ...],
    dispositions: tuple[IndependentUnitDisposition, ...],
) -> tuple[ReconciledVectorBatches, IndependentAttemptProjection]:
    """Bind vector case/effect evidence to the same V3 receipt units as whole files.

    All arguments are parent-owned snapshots. An unconfirmed or known-unstarted
    unit can have no report eligible for analysis. This does not discover or
    launch workers, establish cleanup, or write a terminal receipt.
    """
    if tuple(unit.key for unit in scheduled) != tuple(batch.key for batch in batches) or any(
        type(item.assignment.issue_order) is not int for item in dispositions
    ):
        raise ValueError("Invalid independent vector booking roster")
    ordered = tuple(sorted(dispositions, key=lambda item: item.assignment.issue_order))
    expected_reports = {
        item.assignment.unit_index: (item.assignment, item.raw_code)
        for item in ordered
        if item.status == "verified"
    }
    actual_reports = {
        report.assignment.unit_index: (report.assignment, report.raw_code) for report in reports
    }
    if len(actual_reports) != len(reports) or expected_reports != actual_reports:
        raise ValueError("Vector reports do not match the verified parent dispositions")
    reconciled = reconcile_vector_batches(
        binding,
        batches,
        reports,
        issued=tuple(item.assignment for item in ordered),
        root=root,
    )
    portable = _project_independent_units(
        binding,
        units=batches,
        expected_units=scheduled,
        prepared_targets=prepared_targets,
        worker_bindings=worker_bindings,
        local_module=local_module,
        resources=resources,
        dispositions=ordered,
        outcome_by_node=reconciled.outcomes,
    )
    return reconciled, portable


def read_independent_vector_canonical(
    records: Iterable[Mapping[str, Any]],
    *,
    binding: ShardBinding,
    batches: tuple[IndependentVectorBatch, ...],
    root: Path,
    dispositions: tuple[IndependentUnitDisposition, ...],
) -> ReconciledVectorBatches:
    """Re-read stock canonical sessions with exact batch markers and effect witnesses."""
    assigned = _validate_batches(binding, batches, root)
    aliases = _case_aliases(batches, distinct_sources=False)
    markers = tuple(b.key for b in batches)
    marker_indices = {key: i for i, key in enumerate(markers)}
    seen: set[int] = set()
    verified: dict[int, int] = {}
    owners: dict[int, str] = {}
    for d in dispositions:
        a = d.assignment
        i, raw = a.unit_index, d.raw_code
        if (
            type(i) is not int
            or not 0 <= i < len(batches)
            or i in seen
            or a.unit.key != markers[i]
            or d.portable_ids != batches[i].portable_ids
            or d.status not in ("verified", "unconfirmed", "not-started")
        ):
            raise ValueError("Canonical vector disposition does not bind to a unique batch")
        seen.add(i)
        if d.status == "verified":
            if type(raw) is not int or raw not in (0, 1):
                raise ValueError("Canonical vector session requires the original terminal exit")
            verified[i] = raw
            owners[i] = a.target.alias
    audit = _vector_audit(binding, (node for i in verified for node in batches[i].portable_ids))

    def attributed() -> Iterator[Mapping[str, Any]]:
        active = saw_case = inner_marker = False
        pending: int | None = None
        current: int | None = None
        for row in records:
            if not isinstance(row, Mapping):
                raise ValueError("Invalid canonical vector report record")
            kind = row.get("$report_type")
            if (
                kind == "TimeoutExpired"
                or (kind == "CollectReport" and row.get("outcome") != "passed")
                or (kind != "HarnessError" and lifecycle_failed(row))
            ):
                raise ValueError("Lifecycle diagnostic is not canonical vector case evidence")
            if kind == _ISOLATED_UNIT_REPORT_TYPE:
                target = row.get("target")
                if (
                    not isinstance(target, str)
                    or type(row.get("attempt")) is not int
                    or row["attempt"] != 0
                    or row.get("supplement") is True
                    or row.get("skipped") is not None
                    or row.get("reason") is not None
                ):
                    raise ValueError("Invalid canonical vector batch marker")
                index = marker_indices.get(target)
                if index is None and (active or target != "<independent-workers>"):
                    raise ValueError("Unknown canonical vector report owner")
                if active:
                    if inner_marker or saw_case or (current is not None and index != current):
                        raise ValueError("Conflicting canonical vector batch marker")
                    inner_marker, current = True, index
                else:
                    if pending in verified:
                        raise ValueError("Verified vector marker has no closing session")
                    pending = index
            elif kind == "SessionStart":
                active, saw_case, inner_marker = True, False, False
                current, pending = pending, None
            elif kind == "TestReport":
                node = row.get("nodeid")
                match = aliases.get(normalize_nodeid(node)) if isinstance(node, str) else None
                if not active or match is None or current not in verified or match[0] != current:
                    raise ValueError(
                        "Canonical case does not match the stocked vector batch marker"
                    )
                saw_case = True
            elif kind == "SessionFinish":
                active, current = False, None
            audit.observe(row)
            yield row
        if pending in verified:
            raise ValueError("Verified vector marker has no closing session")

    votes = _read_verified_sessions(
        attributed(),
        units=batches,
        aliases=aliases,
        verified=verified,
        unit_markers=markers,
    )
    proofs = _vector_proofs(audit, votes)
    return ReconciledVectorBatches(
        MappingProxyType({markers[i]: owners[i] for i in sorted(owners)}),
        votes,
        tuple(sorted(node for node, proof in proofs.items() if proof["state"] == "checked")),
        tuple(sorted(assigned - votes.keys())),
        _proof_digest(proofs),
    )
