"""Closed portable observations, not proof of backend identity or equivalence."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal, Self, cast

type ModuleUnavailableReason = Literal[
    "not_available", "unreadable", "not_regular", "changed_during_read"
]
type ObservationComparison = Literal["same", "different", "unavailable"]
type Version = tuple[int, int]

_REASONS = frozenset({"not_available", "unreadable", "not_regular", "changed_during_read"})
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", re.ASCII)
_ATTEMPT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", re.ASCII)
_INTERFACE = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}", re.ASCII)
_RESOURCE_KEYS = frozenset(
    {
        "worker_id",
        "attempt_id",
        "provider_description",
        "provider_version",
        "interface",
        "slot_index",
        "raw_slot_id",
        "token_model",
        "token_firmware",
    }
)
_PUBLIC_TEXT_PUNCTUATION = frozenset(" .,_()-+!'")


class WorkerObservationError(ValueError):
    """Invalid portable observation, with no supplied values included in diagnostics."""


def _closed(payload: object, keys: frozenset[str], label: str) -> dict[str, Any]:
    # The caller owns strict JSON framing (including duplicate object keys).
    if not isinstance(payload, dict) or payload.keys() != keys:
        raise WorkerObservationError(f"Invalid {label} fields")
    return cast(dict[str, Any], payload)


@dataclass(frozen=True, slots=True)
class ClientModuleObservation:
    """Hash of the local client file, or an explicit bounded reason it is unknown."""

    sha256: str | None = None
    unavailable_reason: ModuleUnavailableReason | None = None

    def __post_init__(self) -> None:
        if self.sha256 is None:
            if (
                not isinstance(self.unavailable_reason, str)
                or self.unavailable_reason not in _REASONS
            ):
                raise WorkerObservationError(
                    "Expected a known module digest or a reason it is unavailable"
                )
        elif (
            not isinstance(self.sha256, str)
            or not _SHA256.fullmatch(self.sha256)
            or self.unavailable_reason is not None
        ):
            raise WorkerObservationError("Invalid client module digest observation")

    def to_dict(self) -> dict[str, str | None]:
        return {"sha256": self.sha256, "unavailable_reason": self.unavailable_reason}

    @classmethod
    def from_dict(cls, payload: object) -> Self:
        row = _closed(payload, frozenset({"sha256", "unavailable_reason"}), "client module")
        return cls(sha256=row["sha256"], unavailable_reason=row["unavailable_reason"])


def _compare(left: object, right: object) -> ObservationComparison:
    if left is None or right is None:
        return "unavailable"
    return "same" if left == right else "different"


def compare_client_modules(
    planner: ClientModuleObservation,
    actual: ClientModuleObservation,
) -> ObservationComparison:
    """Advisory comparison only: equal client builds may reach different services."""
    return _compare(planner.sha256, actual.sha256)


def public_metadata_text(value: str | None, *, max_bytes: int) -> str | None:
    """Project a confirmed metadata field to a bounded public text shape or unknown."""
    if not isinstance(value, str):
        return None
    if any(not c.isalnum() and c not in _PUBLIC_TEXT_PUNCTUATION for c in value):
        return None
    if len(value.encode("utf-8")) > max_bytes:
        return None
    return value


def public_metadata_version(value: object) -> Version | None:
    """Project a confirmed two-byte native version without filling missing values."""
    if not isinstance(value, (tuple, list)) or len(value) != 2:
        return None
    major, minor = value
    if (
        type(major) is not int
        or type(minor) is not int
        or not (0 <= major <= 255 and 0 <= minor <= 255)
    ):
        return None
    return major, minor


def _check_text(value: object, max_bytes: int, label: str) -> None:
    if value is not None and (
        not isinstance(value, str) or public_metadata_text(value, max_bytes=max_bytes) is None
    ):
        raise WorkerObservationError(f"Invalid observed {label}")


def _bounded_int(value: object, maximum: int, label: str) -> None:
    if type(value) is not int or not 0 <= value <= maximum:
        raise WorkerObservationError(f"Invalid observed {label}")


def _version(value: object, label: str) -> None:
    if value is not None:
        if not isinstance(value, tuple) or len(value) != 2:
            raise WorkerObservationError(f"Invalid observed {label}")
        for number in value:
            _bounded_int(number, 255, label)


def _version_from_wire(value: object, label: str) -> Version | None:
    if value is None:
        return None
    if not isinstance(value, list) or len(value) != 2:
        raise WorkerObservationError(f"Invalid observed {label}")
    version = (value[0], value[1])
    _version(version, label)
    return version


@dataclass(frozen=True, slots=True)
class WorkerResourceObservation:
    """Only actual public observations, retaining explicit unknowns and raw zero."""

    worker_id: str
    attempt_id: str
    provider_description: str | None = None
    provider_version: Version | None = None
    interface: str | None = None
    slot_index: int | None = None
    raw_slot_id: int | None = None
    token_model: str | None = None
    token_firmware: Version | None = None

    def __post_init__(self) -> None:
        for value, rule in ((self.worker_id, _ALIAS), (self.attempt_id, _ATTEMPT)):
            if not isinstance(value, str) or not rule.fullmatch(value):
                raise WorkerObservationError("Invalid worker or attempt alias")
        _check_text(self.provider_description, 32, "provider description")
        _check_text(self.token_model, 16, "token model")
        _version(self.provider_version, "provider version")
        _version(self.token_firmware, "token firmware")
        if self.interface is not None and (
            not isinstance(self.interface, str)
            or not _INTERFACE.fullmatch(self.interface)
            or any(int(part) > 255 for part in self.interface.split("."))
        ):
            raise WorkerObservationError("Invalid observed interface version")
        if self.slot_index is not None:
            _bounded_int(self.slot_index, (1 << 31) - 1, "slot index")
        if self.raw_slot_id is not None:
            # This is portable output. A 32-bit reader can receive a 64-bit worker's ID.
            _bounded_int(self.raw_slot_id, (1 << 64) - 1, "raw slot ID")

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "attempt_id": self.attempt_id,
            "provider_description": self.provider_description,
            "provider_version": list(self.provider_version)
            if self.provider_version is not None
            else None,
            "interface": self.interface,
            "slot_index": self.slot_index,
            "raw_slot_id": self.raw_slot_id,
            "token_model": self.token_model,
            "token_firmware": list(self.token_firmware)
            if self.token_firmware is not None
            else None,
        }

    @classmethod
    def from_dict(cls, payload: object) -> Self:
        row = _closed(payload, _RESOURCE_KEYS, "worker resource")
        return cls(
            worker_id=row["worker_id"],
            attempt_id=row["attempt_id"],
            provider_description=row["provider_description"],
            provider_version=_version_from_wire(row["provider_version"], "provider version"),
            interface=row["interface"],
            slot_index=row["slot_index"],
            raw_slot_id=row["raw_slot_id"],
            token_model=row["token_model"],
            token_firmware=_version_from_wire(row["token_firmware"], "token firmware"),
        )


@dataclass(frozen=True, slots=True)
class WorkerObservations:
    """One actual client observation shared by this invocation's attributed workers."""

    module: ClientModuleObservation
    workers: tuple[WorkerResourceObservation, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.module, ClientModuleObservation):
            raise WorkerObservationError("Invalid invocation client module observation")
        if (
            not isinstance(self.workers, tuple)
            or not self.workers
            or not all(isinstance(row, WorkerResourceObservation) for row in self.workers)
        ):
            raise WorkerObservationError("Invalid invocation worker observations")
        keys = {(w.attempt_id, w.worker_id.lower()) for w in self.workers}
        if len(keys) != len(self.workers):
            raise WorkerObservationError("Duplicate worker alias within an attempt")

    def to_dict(self) -> dict[str, Any]:
        return {"module": self.module.to_dict(), "workers": [w.to_dict() for w in self.workers]}

    @classmethod
    def from_dict(cls, payload: object) -> Self:
        row = _closed(payload, frozenset({"module", "workers"}), "invocation observations")
        if not isinstance(row["workers"], list):
            raise WorkerObservationError("Invalid invocation worker observations")
        return cls(
            ClientModuleObservation.from_dict(row["module"]),
            tuple(WorkerResourceObservation.from_dict(w) for w in row["workers"]),
        )


def compare_worker_resources(
    left: WorkerResourceObservation,
    right: WorkerResourceObservation,
) -> dict[str, ObservationComparison]:
    """Compare only recorded fields; matching observations do not identify a backend."""
    return {
        key: _compare(getattr(left, key), getattr(right, key))
        for key in sorted(_RESOURCE_KEYS - {"worker_id", "attempt_id"})
    }


def summarize_worker_comparison(
    workers: Sequence[WorkerResourceObservation],
) -> dict[str, Any]:
    """Describe observed fields without asserting backend equivalence or filling unknowns."""
    fields: dict[str, dict[str, int | ObservationComparison]] = {}
    for key in (
        "provider_description",
        "provider_version",
        "interface",
        "token_model",
        "token_firmware",
    ):
        known = [value for worker in workers if (value := getattr(worker, key)) is not None]
        unknown = len(workers) - len(known)
        state: ObservationComparison = "unavailable"
        if len(set(known)) > 1:
            state = "different"
        elif len(known) > 1 and not unknown:
            state = "same"
        fields[key] = {"state": state, "known": len(known), "unknown": unknown}
    return {"scope": "workers-with-verified-units", "workers": len(workers), "fields": fields}
