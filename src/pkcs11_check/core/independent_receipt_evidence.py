"""Portable per-attempt independent-worker mapping and actual handback evidence."""

from __future__ import annotations

import re
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any, Literal, Self

from pkcs11_check.core.shard_plan import _node_digest
from pkcs11_check.core.worker_observations import ClientModuleObservation, WorkerResourceObservation

_WORKER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", re.ASCII)
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)


def _mapping(data: object, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(data, dict) or data.keys() != fields:
        raise ValueError(f"Invalid {label} fields")
    return data


def _worker_id(value: object) -> None:
    if not isinstance(value, str) or not _WORKER.fullmatch(value):
        raise ValueError("Invalid worker alias")


def _number(value: object, maximum: int) -> bool:
    return type(value) is int and 0 <= value <= maximum


@dataclass(frozen=True, slots=True)
class ReceiptWorkerBinding:
    """One local alias. The ordinal and observed physical number are distinct."""

    worker_id: str
    slot_index: int | None
    raw_slot_id: int | None

    def __post_init__(self) -> None:
        _worker_id(self.worker_id)
        if self.slot_index is not None and not _number(self.slot_index, (1 << 31) - 1):
            raise ValueError("Invalid worker ordinal binding")
        if self.raw_slot_id is not None and (
            self.slot_index is None or not _number(self.raw_slot_id, (1 << 64) - 1)
        ):
            raise ValueError("Invalid worker physical binding")

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "slot_index": self.slot_index,
            "raw_slot_id": self.raw_slot_id,
        }

    @classmethod
    def from_dict(cls, data: object) -> Self:
        row = _mapping(data, {"worker_id", "slot_index", "raw_slot_id"}, "worker binding")
        return cls(row["worker_id"], row["slot_index"], row["raw_slot_id"])


@dataclass(frozen=True, slots=True)
class IssuedUnitEvidence:
    """Bind the assigned scope to its original target. Never infer a replay."""

    ordinal: int
    worker_id: str
    scope_sha256: str
    count: int
    disposition: Literal["verified", "unconfirmed"]

    def __post_init__(self) -> None:
        _worker_id(self.worker_id)
        if not _number(self.ordinal, (1 << 31) - 1):
            raise ValueError("Invalid worker unit ordinal")
        if not _number(self.count, (1 << 31) - 1) or self.count == 0:
            raise ValueError("Invalid worker unit scope count")
        if not isinstance(self.scope_sha256, str) or not _SHA256.fullmatch(self.scope_sha256):
            raise ValueError("Invalid worker unit scope digest")
        if self.disposition not in ("verified", "unconfirmed"):
            raise ValueError("Invalid worker disposition")

    def to_dict(self) -> dict[str, Any]:
        return {
            "ordinal": self.ordinal,
            "worker_id": self.worker_id,
            "scope_sha256": self.scope_sha256,
            "count": self.count,
            "disposition": self.disposition,
        }

    @classmethod
    def from_dict(cls, data: object) -> Self:
        row = _mapping(
            data, {"ordinal", "worker_id", "scope_sha256", "count", "disposition"}, "worker unit"
        )
        return cls(
            row["ordinal"], row["worker_id"], row["scope_sha256"], row["count"], row["disposition"]
        )


@dataclass(frozen=True, slots=True)
class IndependentReceiptEvidence:
    """Closed receipt payload; not proof of the underlying service or device."""

    bindings: tuple[ReceiptWorkerBinding, ...]
    local_module: ClientModuleObservation | None = None
    resources: tuple[WorkerResourceObservation, ...] = ()
    units: tuple[IssuedUnitEvidence, ...] = ()

    def __post_init__(self) -> None:
        if (
            type(self.bindings) is not tuple
            or not self.bindings
            or not all(isinstance(row, ReceiptWorkerBinding) for row in self.bindings)
        ):
            raise ValueError("Missing or invalid attempt worker bindings")
        by_id = {row.worker_id: row for row in self.bindings}
        if len({key.lower() for key in by_id}) != len(self.bindings):
            raise ValueError("Duplicate attempt worker alias")
        if self.local_module is not None and not isinstance(
            self.local_module, ClientModuleObservation
        ):
            raise ValueError("Invalid local module observation")
        if type(self.resources) is not tuple or not all(
            isinstance(row, WorkerResourceObservation) for row in self.resources
        ):
            raise ValueError("Invalid attempt worker observations")
        observed: set[str] = set()
        for row in self.resources:
            binding = by_id.get(row.worker_id)
            if binding is None:
                raise ValueError("Observation names an unknown worker")
            if row.worker_id in observed:
                raise ValueError("Duplicate attempt worker observation")
            observed.add(row.worker_id)
            if (row.slot_index, row.raw_slot_id) != (binding.slot_index, binding.raw_slot_id):
                raise ValueError("Observed worker target changed")
        if type(self.units) is not tuple or not all(
            isinstance(row, IssuedUnitEvidence) for row in self.units
        ):
            raise ValueError("Invalid issued worker units")
        if len({row.ordinal for row in self.units}) != len(self.units) or len(
            {row.scope_sha256 for row in self.units}
        ) != len(self.units):
            raise ValueError("Duplicate issued worker unit")
        for unit in self.units:
            binding = by_id.get(unit.worker_id)
            if binding is None:
                raise ValueError("Unit names an unknown worker")
            if unit.disposition == "verified" and (
                binding.raw_slot_id is None
                or unit.worker_id not in observed
                or self.local_module is None
            ):
                raise ValueError("Verified worker unit lacks actual target or module evidence")

    def validate_for(self, attempt_id: str, *, state: str, outcome_count: int) -> None:
        if not _number(outcome_count, (1 << 31) - 1):
            raise ValueError("Invalid worker outcome count")
        if type(state) is not str or state not in ("started", "completed", "incomplete"):
            raise ValueError("Invalid attempt evidence state")
        if state == "started" and (self.local_module is not None or self.resources or self.units):
            raise ValueError("Started receipt cannot claim observed worker or module evidence")
        if any(row.attempt_id != attempt_id for row in self.resources):
            raise ValueError("Worker observation belongs to a different attempt")
        if state == "completed" and any(row.disposition != "verified" for row in self.units):
            raise ValueError("Unconfirmed worker unit cannot complete the attempt")
        if sum(row.count for row in self.units if row.disposition == "verified") != outcome_count:
            raise ValueError("Worker outcome coverage does not match the accounted roster")

    def verify_issued_scopes(
        self, ledger: object, *, assigned: Collection[str], accounted: Collection[str]
    ) -> None:
        """Prove disjoint membership for every issued scope, including unconfirmed units."""
        if not isinstance(ledger, list) or len(ledger) != len(self.units):
            raise ValueError("Worker unit ledger does not match the issued units")
        expected = {unit.ordinal: unit for unit in self.units}
        assigned_set = frozenset(assigned)
        seen: set[str] = set()
        verified: set[str] = set()
        for value in ledger:
            row = _mapping(value, {"ordinal", "worker_id", "nodeids"}, "issued scope")
            ordinal = row["ordinal"]
            unit = expected.pop(ordinal, None) if type(ordinal) is int else None
            raw = row["nodeids"]
            if (
                unit is None
                or row["worker_id"] != unit.worker_id
                or not isinstance(raw, list)
                or len(raw) != unit.count
                or not all(isinstance(node, str) and node in assigned_set for node in raw)
                or len(set(raw)) != len(raw)
                or _node_digest(raw) != unit.scope_sha256
            ):
                raise ValueError("Worker issued scope does not match the authorized assignment")
            if seen.intersection(raw):
                raise ValueError("Worker issued scopes overlap")
            seen.update(raw)
            if unit.disposition == "verified":
                verified.update(raw)
        if expected or verified != set(accounted):
            raise ValueError("Worker verified scopes do not match the accounted roster")

    def to_dict(self) -> dict[str, Any]:
        return {
            "bindings": [row.to_dict() for row in self.bindings],
            "local_module": None if self.local_module is None else self.local_module.to_dict(),
            "resources": [row.to_dict() for row in self.resources],
            "units": [row.to_dict() for row in self.units],
        }

    @classmethod
    def from_dict(cls, data: object) -> Self:
        row = _mapping(data, {"bindings", "local_module", "resources", "units"}, "worker evidence")
        if any(not isinstance(row[name], list) for name in ("bindings", "resources", "units")):
            raise ValueError("Invalid worker evidence collections")
        return cls(
            tuple(ReceiptWorkerBinding.from_dict(item) for item in row["bindings"]),
            None
            if row["local_module"] is None
            else ClientModuleObservation.from_dict(row["local_module"]),
            tuple(WorkerResourceObservation.from_dict(item) for item in row["resources"]),
            tuple(IssuedUnitEvidence.from_dict(item) for item in row["units"]),
        )
