"""Pure binding of independently staged unit evidence to one existing V3 shard."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pkcs11_check.core.independent_receipt_evidence import (
    IndependentReceiptEvidence,
    IssuedUnitEvidence,
    ReceiptWorkerBinding,
)
from pkcs11_check.core.local_workers import PreparedTarget, WorkUnit
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.report_log import (
    _ISOLATED_UNIT_REPORT_TYPE,
    is_stock_warning_record,
    lifecycle_failed,
    logical_test_vote,
    map_report_record_outcome,
    outcome_is_higher,
)
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from pkcs11_check.core.shard_plan import INDEPENDENT_SCHEMA, _node_digest, _strict_parse_json

if TYPE_CHECKING:
    from pkcs11_check.core.file_runner import IndependentFileUnit, IndependentUnitDisposition
    from pkcs11_check.core.independent_vector_scope import IndependentVectorBatch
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
    expected_units = _attempt_roster(
        units,
        assigned=frozenset(binding.assignment.nodeids),
        files=frozenset(binding.assignment.files),
    )
    return _project_independent_units(
        binding,
        units=units,
        expected_units=expected_units,
        prepared_targets=prepared_targets,
        worker_bindings=worker_bindings,
        local_module=local_module,
        resources=resources,
        dispositions=dispositions,
        outcome_by_node=outcome_by_node,
    )


def _project_independent_units(
    binding: ShardBinding,
    *,
    units: tuple[IndependentFileUnit | IndependentVectorBatch, ...],
    expected_units: tuple[WorkUnit, ...],
    prepared_targets: tuple[PreparedTarget, ...],
    worker_bindings: tuple[ReceiptWorkerBinding, ...],
    local_module: ClientModuleObservation | None,
    resources: tuple[WorkerResourceObservation, ...],
    dispositions: tuple[IndependentUnitDisposition, ...],
    outcome_by_node: Mapping[str, str],
) -> IndependentAttemptProjection:
    """Share the V3 wire fold only after the caller validates its complete unit roster."""
    workers = _prepared_workers(binding.worker_bindings, worker_bindings, prepared_targets)
    assigned = frozenset(binding.assignment.nodeids)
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


def _outcome_records(
    source: Path | Iterable[Mapping[str, Any]],
) -> Iterator[Mapping[str, Any]]:
    if not isinstance(source, Path):
        yield from source
        return
    with source.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = _strict_parse_json(line, "canonical independent report")
            if not isinstance(row, dict):
                raise ValueError("Invalid canonical independent report record")
            yield row


def _case_aliases(
    units: tuple[IndependentFileUnit | IndependentVectorBatch, ...], *, distinct_sources: bool
) -> dict[str, tuple[int, str]]:
    aliases: dict[str, tuple[int, str]] = {}
    files: set[Path] = set()
    seen: set[str] = set()
    for i, unit in enumerate(units):
        if (
            not unit.source.is_absolute()
            or (distinct_sources and unit.source in files)
            or not unit.portable_ids
            or len(unit.portable_ids) != len(unit.display_ids)
        ):
            raise ValueError("Invalid independent outcome file roster")
        files.add(unit.source)
        for display, portable in zip(unit.display_ids, unit.portable_ids, strict=True):
            head, sep, tail = display.partition("::")
            portable_head, portable_sep, portable_tail = portable.partition("::")
            if (
                not (head and sep and tail and portable_head and portable_sep)
                or portable_tail != tail
                or portable in seen
            ):
                raise ValueError("Invalid or duplicate independent outcome case roster")
            seen.add(portable)
            identity = (i, portable)
            canonical = normalize_nodeid(f"{unit.source.as_posix()}::{tail}")
            for alias in (normalize_nodeid(display), canonical):
                if aliases.setdefault(alias, identity) != identity:
                    raise ValueError("Ambiguous alias in independent outcome roster")
    return aliases


def _outcome_authority(
    units: tuple[IndependentFileUnit, ...],
    dispositions: tuple[IndependentUnitDisposition, ...],
) -> tuple[dict[str, tuple[int, str]], dict[int, int]]:
    aliases = _case_aliases(units, distinct_sources=True)
    issued: set[int] = set()
    verified: dict[int, int] = {}
    for item in dispositions:
        i = item.assignment.unit_index
        if (
            type(i) is not int
            or not 0 <= i < len(units)
            or i in issued
            or item.assignment.unit.key != str(units[i].source)
            or item.portable_ids != units[i].portable_ids
        ):
            raise ValueError("Independent outcome disposition does not match the admitted file")
        issued.add(i)
        if item.status == "verified":
            raw = item.raw_code
            seal = item.target_observation_sha256
            if type(raw) is not int or raw not in (0, 1) or not seal or not _HEX.fullmatch(seal):
                raise ValueError("Independent outcome disposition lacks a verified handback")
            verified[i] = raw
        elif item.status not in {"unconfirmed", "not-started"}:
            raise ValueError("Unknown independent outcome disposition")
    return aliases, verified


def read_independent_outcomes(
    source: Path | Iterable[Mapping[str, Any]],
    *,
    units: tuple[IndependentFileUnit, ...],
    dispositions: tuple[IndependentUnitDisposition, ...],
) -> Mapping[str, str]:
    """Reduce only exact verified case phases from one trusted parent report.

    Supply the whole canonical snapshot or its equivalent ordered records,
    including pytest session bookends. The parent has already proved the
    display/portable roots and admitted scopes; no path lookup, basename
    matching, repair, private child report, or aggregate count is used here.
    Diagnostics stay in the original snapshot, not in this portable ledger.
    """
    aliases, verified = _outcome_authority(units, dispositions)
    return _read_verified_sessions(source, units=units, aliases=aliases, verified=verified)


def _read_verified_sessions(
    source: Path | Iterable[Mapping[str, Any]],
    *,
    units: tuple[IndependentFileUnit | IndependentVectorBatch, ...],
    aliases: Mapping[str, tuple[int, str]],
    verified: Mapping[int, int],
    unit_markers: tuple[str, ...] | None = None,
) -> Mapping[str, str]:
    closed: set[int] = set()
    ledger: dict[str, str] = {}
    active = failed = False
    owner: int | None = None
    target: str | None = None
    # On a passing setup the call is mandatory. A terminal setup may go
    # straight to teardown. A completed case cannot be visited again.
    progress: dict[str, str] = {}
    for row in _outcome_records(source):
        if not isinstance(row, Mapping) or not isinstance(kind := row.get("$report_type"), str):
            raise ValueError("Untyped canonical independent report record")
        when = row.get("when")
        if kind == "SessionStart":
            if active:
                raise ValueError("Mixed independent report sessions")
            active, failed, owner, target = True, False, None, None
            progress.clear()
        elif kind == "SessionFinish":
            exitstatus = row.get("exitstatus")
            if (
                not active
                or owner is None
                or type(exitstatus) is not int
                or exitstatus != verified[owner]
                or failed != (exitstatus == 1)
                or len(progress) != len(units[owner].portable_ids)
                or any(step != "closed" for step in progress.values())
            ):
                raise ValueError("Independent report session did not account for its exact cases")
            closed.add(owner)
            active = False
        elif kind == _ISOLATED_UNIT_REPORT_TYPE and active:
            marker_target, marker_attempt = row.get("target"), row.get("attempt")
            if (
                target is not None
                or progress
                or not isinstance(marker_target, str)
                or type(marker_attempt) is not int
                or marker_attempt != 0
                or row.get("supplement") is True
                or row.get("reason") is not None
                or row.get("skipped") is not None
            ):
                raise ValueError("Unexpected framing inside an independent report session")
            target = marker_target
        elif kind == "TestReport":
            raw_id, outcome = row.get("nodeid"), row.get("outcome")
            match = aliases.get(normalize_nodeid(raw_id)) if isinstance(raw_id, str) else None
            if (
                not active
                or match is None
                or match[0] not in verified
                or match[0] in closed
                or (owner is not None and owner != match[0])
                or (
                    target is not None
                    and target
                    != (
                        unit_markers[match[0]]
                        if unit_markers is not None
                        else str(units[match[0]].source)
                    )
                )
                or outcome not in ("passed", "failed", "skipped")
                or row.get("lifecycle") is not None
            ):
                raise ValueError("Case phase is not bound to a verified independent report session")
            owner, node = match
            failed |= outcome == "failed"
            step = progress.get(node)
            if when == "setup" and step is None:
                progress[node] = "need-call" if outcome == "passed" else "need-teardown"
            elif when == "call" and step == "need-call":
                progress[node] = "need-teardown"
            elif when == "teardown" and step == "need-teardown":
                progress[node] = "closed"
            else:
                raise ValueError("Duplicate, missing or unordered independent case phase")
            vote = logical_test_vote(when, map_report_record_outcome(row))
            if vote is not None and outcome_is_higher(vote, ledger.get(node)):
                ledger[node] = vote
        elif kind == "WarningMessage":
            if not active or not is_stock_warning_record(row):
                raise ValueError("Invalid diagnostic in an independent report")
        elif active and (
            lifecycle_failed(row)
            or kind == "TimeoutExpired"
            or (kind == "CollectReport" and progress)
            or (kind != "CollectReport" and when is not None)
        ):
            raise ValueError("Diagnostic contradicts a verified independent session")
    expected = {node for i in verified for node in units[i].portable_ids}
    if active or closed != verified.keys() or ledger.keys() != expected:
        raise ValueError("Canonical independent report is missing verified case outcomes")
    return MappingProxyType(dict(sorted(ledger.items())))
