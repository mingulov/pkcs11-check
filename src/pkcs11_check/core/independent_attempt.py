"""Pure binding of independently staged unit evidence to one existing V3 shard."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pkcs11_check.core.independent_receipt_evidence import (
    IndependentReceiptEvidence,
    IssuedUnitEvidence,
    ReceiptWorkerBinding,
)
from pkcs11_check.core.local_workers import PreparedTarget, WorkUnit
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from pkcs11_check.core.shard_plan import INDEPENDENT_SCHEMA, _node_digest

if TYPE_CHECKING:
    from pkcs11_check.core.file_runner import IndependentFileUnit, IndependentUnitDisposition
    from pkcs11_check.core.shard_execution import ShardBinding
    from pkcs11_check.core.worker_observations import (
        ClientModuleObservation,
        WorkerResourceObservation,
    )

_HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)


@dataclass(frozen=True, slots=True)
class IndependentAttemptProjection:
    """A closed portable envelope; no output, cleanup, or terminal-state decision."""

    worker_evidence: IndependentReceiptEvidence
    unaccounted_nodeids: tuple[str, ...]
    _issued: tuple[tuple[int, str, tuple[str, ...]], ...] = field(repr=False)

    @property
    def independent_worker_units(self) -> list[dict[str, Any]]:
        """Fresh JSON containers so a consumer cannot mutate the proven scopes."""
        return [
            {"ordinal": ordinal, "worker_id": worker, "nodeids": list(nodes)}
            for ordinal, worker, nodes in self._issued
        ]


def _prepared_workers(
    initial: tuple[ReceiptWorkerBinding, ...],
    final: tuple[ReceiptWorkerBinding, ...],
    prepared_targets: tuple[PreparedTarget, ...],
) -> dict[str, PreparedTarget]:
    aliases = tuple(row.worker_id for row in initial)
    if (
        not aliases
        or tuple(row.worker_id for row in final) != aliases
        or tuple(target.alias for target in prepared_targets) != aliases
        or len({alias.lower() for alias in aliases}) != len(aliases)
        or len({target.reservation for target in prepared_targets}) != len(aliases)
        or any(not target.reservation or not target.generation for target in prepared_targets)
    ):
        raise ValueError("Independent attempt does not match the started worker reservations")
    if any(
        (before.slot_index is not None and before.slot_index != after.slot_index)
        or (before.raw_slot_id is not None and before.raw_slot_id != after.raw_slot_id)
        for before, after in zip(initial, final, strict=True)
    ):
        raise ValueError("Independent attempt changed a known worker slot binding")
    return dict(zip(aliases, prepared_targets, strict=True))


def _attempt_roster(
    units: tuple[IndependentFileUnit, ...], *, assigned: frozenset[str], files: frozenset[str]
) -> tuple[WorkUnit, ...]:
    """The parent already resolved portable and display heads against their roots."""
    seen: set[str] = set()
    seen_heads: set[str] = set()
    seen_files: set[str] = set()
    expected_units = []
    for unit in units:
        nodes = unit.portable_ids
        head = nodes[0].partition("::")[0] if nodes else ""
        key = str(unit.source)
        if (
            not head
            or head not in files
            or head in seen_heads
            or not unit.source.is_absolute()
            or key in seen_files
            or type(nodes) is not tuple
            or len(nodes) != len(set(nodes))
            or seen.intersection(nodes)
            or any(node not in assigned or node.partition("::")[0] != head for node in nodes)
        ):
            raise ValueError("Independent units do not partition the exact assigned whole files")
        seen.update(nodes)
        seen_heads.add(head)
        seen_files.add(key)
        expected_units.append(WorkUnit(key, unit.compatible, unit.estimated_cost, unit.exclusive))
    if seen != assigned or seen_heads != files:
        raise ValueError("Independent units do not cover the exact shard assignment")
    return tuple(expected_units)


def project_independent_attempt(
    binding: ShardBinding,
    *,
    units: tuple[IndependentFileUnit, ...],
    prepared_targets: tuple[PreparedTarget, ...],
    worker_bindings: tuple[ReceiptWorkerBinding, ...],
    local_module: ClientModuleObservation | None,
    resources: tuple[WorkerResourceObservation, ...],
    dispositions: tuple[IndependentUnitDisposition, ...],
    outcome_by_node: Mapping[str, str],
) -> IndependentAttemptProjection:
    """Project the booked units and separately recomputed stock outcome ledger.

    Worker capabilities, private attestations, and target cleanup have already
    been checked by the parent runner. This projection neither repeats those
    I/O checks nor invents missing outcomes. Started bindings are closed in
    order, known numeric fields are immutable, and aliases alone are not proof.
    """
    if binding.plan.schema != INDEPENDENT_SCHEMA:
        raise ValueError("Independent attempt projection requires a version-3 plan")
    workers = _prepared_workers(binding.worker_bindings, worker_bindings, prepared_targets)
    assigned = frozenset(binding.assignment.nodeids)
    expected_units = _attempt_roster(
        units, assigned=assigned, files=frozenset(binding.assignment.files)
    )
    if any(
        not isinstance(node, str) or node not in assigned or outcome not in RESULT_OUTCOME_KEYS
        for node, outcome in outcome_by_node.items()
    ):
        raise ValueError("Canonical outcome ledger is not within the assigned case roster")
    accounted = frozenset(outcome_by_node)
    seen_orders: set[int] = set()
    seen_units: set[int] = set()
    evidence_rows = []
    ledger_rows = []
    for observed in dispositions:
        issue = observed.assignment
        i = issue.unit_index
        ordinal = issue.issue_order
        worker = issue.target.alias
        if (
            type(i) is not int
            or not 0 <= i < len(units)
            or i in seen_units
            or type(ordinal) is not int
            or not 0 <= ordinal < len(dispositions)
            or ordinal in seen_orders
            or workers.get(worker) != issue.target
            or issue.unit != expected_units[i]
            or (issue.unit.compatible and worker not in issue.unit.compatible)
            or observed.portable_ids != units[i].portable_ids
        ):
            raise ValueError("Independent disposition does not bind to its original issued unit")
        seen_units.add(i)
        seen_orders.add(ordinal)
        raw, seal = observed.raw_code, observed.target_observation_sha256
        if raw is not None and type(raw) is not int:
            raise ValueError("Independent handback has an invalid return code")
        if observed.status == "not-started":
            # A booking can be real even though no child was ever launched.
            # Its ordinal remains accounted for privately, not in the receipt.
            if raw is not None or seal is not None:
                raise ValueError("A known unstarted worker cannot claim a process or target result")
            continue
        if observed.status == "verified":
            if (
                raw not in (0, 1)
                or not isinstance(seal, str)
                or _HEX.fullmatch(seal) is None
                or observed.reason is not None
            ):
                raise ValueError("Verified worker unit lacks positive sealed handback")
        elif observed.status != "unconfirmed" or seal is not None:
            raise ValueError("Invalid unconfirmed worker disposition")
        nodes = tuple(sorted(units[i].portable_ids))
        evidence_rows.append(
            IssuedUnitEvidence(ordinal, worker, _node_digest(nodes), len(nodes), observed.status)
        )
        ledger_rows.append((ordinal, worker, nodes))
    resource_order = {alias: index for index, alias in enumerate(workers)}
    evidence = IndependentReceiptEvidence(
        bindings=worker_bindings,
        local_module=local_module,
        resources=tuple(
            sorted(
                resources, key=lambda row: resource_order.get(row.worker_id, len(resource_order))
            )
        ),
        units=tuple(sorted(evidence_rows, key=lambda row: row.ordinal)),
    )
    projection = IndependentAttemptProjection(
        evidence, tuple(sorted(assigned - accounted)), tuple(sorted(ledger_rows))
    )
    evidence.validate_for(binding.attempt_id, state="incomplete", outcome_count=len(accounted))
    evidence.verify_issued_scopes(
        projection.independent_worker_units, assigned=assigned, accounted=accounted
    )
    return projection
