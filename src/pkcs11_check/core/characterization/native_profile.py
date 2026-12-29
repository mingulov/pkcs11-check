"""Fresh characterization from native pytest artifacts; no provider code or archive database."""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from itertools import count
from pathlib import Path
from typing import Any, BinaryIO

from pkcs11_check.core.characterization.admission import (
    ADMISSION_PROPERTY,
    ERROR_PROPERTY,
    PREREQUISITE_PROPERTY,
    PRODUCER_DIAGNOSTIC_PROPERTY,
    contradicts_inventory,
    valid_admission,
    valid_error,
    valid_prerequisite,
    valid_producer_diagnostic,
)
from pkcs11_check.core.characterization.codec import (
    ProfileError,
    canonical,
    decode,
    open_regular,
    require,
)
from pkcs11_check.core.characterization.discovery import DISCOVERY_RECORD, valid_discovery_record
from pkcs11_check.core.characterization.fields import (
    FIELD_PROPERTY,
    describe_fields,
    field_node,
    valid_fields,
)
from pkcs11_check.core.characterization.inventory import (
    CHECKPOINT,
    INVENTORY_PROPERTY,
    InventoryTrace,
    inventory_failed,
    inventory_node,
    valid_inventory,
)
from pkcs11_check.core.characterization.mechanisms import comparison_identity
from pkcs11_check.core.characterization.observation import (
    OBSERVATION_PROPERTY,
    OBSERVED_CONTEXT_FIELDS,
    comparison_of,
    observed_label,
    signature_cancel_status,
    valid_observation,
)
from pkcs11_check.core.characterization.profile_selection import profile_node
from pkcs11_check.core.characterization.validation import (
    VALIDATION_PROPERTY,
    describe_validation,
    valid_validation,
)
from pkcs11_check.core.child_progress import CUT_OFF_TYPE
from pkcs11_check.core.nodeids import normalize_nodeid, testcases_tail
from pkcs11_check.core.report_log import (
    SessionCompletionTracker,
    map_report_record_outcome,
    marker_attempt_scope,
    user_property_values,
)
from pkcs11_check.raw.types_std import CKR_FUNCTION_NOT_SUPPORTED

PROFILE_SCHEMA = "pkcs11-check/native-characterization-profile/1"
# Bound one pathological JSON record, not the evidence stream or case count.
MAX_RECORD_BYTES = 16 * 1024**2
_MAX_DISCOVERY_RECORDS = 128
_LIFECYCLE = frozenset({"TimeoutExpired", "HarnessError", "ProcessReport", "TeardownFinalize"})
_DEDICATED_DIRECTORIES = frozenset({"characterization", "characterization_disposable"})


def is_dedicated_node(node: str) -> bool:
    file, sep, _ = node.partition("::")
    parts = file.split("/")
    return (
        bool(sep)
        and len(parts) > 1
        and (
            parts[0] in _DEDICATED_DIRECTORIES
            or any(
                parts[i] == "testcases" and parts[i + 1] in _DEDICATED_DIRECTORIES
                for i in range(len(parts) - 2)
            )
        )
    )


def _cleanup_facts(record: dict[str, Any], node: str) -> list[dict[str, Any]]:
    """Project exact native fixture cleanup facts; omit foreign/orphaned rows."""
    cleaned: list[dict[str, Any]] = []
    disposable = (
        testcases_tail(node).removeprefix("testcases/").startswith("characterization_disposable/")
    )
    session_fixture = (
        "p11_characterization_disposable_session" if disposable else "p11_public_raw_session"
    )
    for value in user_property_values(record, "pkcs11_process_observations"):
        if not isinstance(value, list):
            continue
        for event in value:
            if not isinstance(event, dict):
                continue
            owner = event.get("parent_nodeid")
            operation = event.get("operation")
            if (
                event.get("kind") != "fixture_cleanup"
                or event.get("phase") != "teardown"
                or event.get("orphaned", False) is not False
                or not isinstance(owner, str)
                or normalize_nodeid(owner) != node
            ):
                continue
            fixture = event.get("fixture")
            if operation == "destroy_object":
                if not disposable or fixture != "disposable_objects":
                    continue
            elif operation not in ("close_session", "logout") or fixture != session_fixture:
                continue
            rv, outcome = event.get("rv"), event.get("outcome")
            if type(rv) is not int or not 0 <= rv < 2**64:
                rv = None
            if outcome not in ("ok", "error", "crashed", "timeout"):
                outcome = None
            if outcome == "ok" and rv != 0:
                outcome = None
            cleaned.append({"operation": operation, "ckr": rv, "outcome": outcome})
    return cleaned


def _is_import_prerequisite(value: dict[str, Any]) -> bool:
    """A real refused import is not a measurement of the skipped crypto operation."""
    context = value["context"]
    return bool(
        value["operation"] == "C_CreateObject"
        and value["behavior"] in {"refused", "rejected"}
        and value["mechanism"] is None
        and value["oracle"] is None
        and context.get("profile") == "disposable"
        and context.get("fixture") == "disposable_serial_session"
        and context.get("call_shape") == "single"
        and context.get("returned_stage") == "C_CreateObject"
        and "advertised" not in context
    )


@dataclass
class _Attempt:
    node: str
    segment: int
    unit: dict[str, Any] | None
    phase_lines: dict[str, int] = field(default_factory=dict)
    phases: dict[str, str] = field(default_factory=dict)
    setup_observations: set[bytes] = field(default_factory=set)
    observations: list[dict[str, Any]] = field(default_factory=list)
    setup_admissions: set[bytes] = field(default_factory=set)
    admission: dict[str, Any] | None = None
    setup_errors: set[bytes] = field(default_factory=set)
    measurement_error: dict[str, Any] | None = None
    cleanup: list[dict[str, Any]] = field(default_factory=list)
    inventory: InventoryTrace = field(default_factory=InventoryTrace)
    setup_fields: set[bytes] = field(default_factory=set)
    field_evidence: dict[str, Any] | None = None
    setup_producer_diagnostics: set[bytes] = field(default_factory=set)
    producer_diagnostics: list[dict[str, Any]] = field(default_factory=list)
    setup_validations: set[bytes] = field(default_factory=set)
    validation: list[dict[str, Any]] = field(default_factory=list)

    def _cleanup_resolved(self) -> bool:
        statuses = {signature_cancel_status(row) for row in self.observations}
        if statuses.intersection({"failed", "interrupted"}):
            return False
        # A deferred object/operation belongs to this attempt, regardless of
        # which probe recorded it. Do not treat a receipt as a completed
        # measurement on the strength of the terminal call alone.
        needs_close = "unavailable" in statuses or any(
            row["context"].get("cleanup_deferred_to_session_close") is True
            for row in self.observations
        )
        case = testcases_tail(self.node).removeprefix("testcases/").split("[", 1)[0]
        if case in {
            "characterization_disposable/probe_aead_message.py::test_aead_message_public_answer",
            "characterization_disposable/probe_dual_operations.py::test_dual_operation_known_answer",
        }:
            for row in self.observations:
                context = row["context"]
                stage = context.get("cleanup_stage")
                rv = context.get("cleanup_cancel_ckr")
                if context.get("cleanup_deferred_to_session_close"):
                    # The close of the session ends what C_SessionCancel cannot.
                    unsupported = ("C_SessionCancel", CKR_FUNCTION_NOT_SUPPORTED)
                    if (stage, rv) not in ((None, None), unsupported):
                        return False
                elif (stage is not None or rv is not None) and (stage, rv) != (
                    "C_SessionCancel",
                    0,
                ):
                    return False
        if needs_close:
            close = [row for row in self.cleanup if row["operation"] == "close_session"]
            return close == [{"operation": "close_session", "ckr": 0, "outcome": "ok"}]
        return True

    def as_record(self) -> dict[str, Any]:
        statuses = set(self.phases.values())
        # The common rules can turn an error of the module into an expected failure. For a profile
        # it stays what it is: the measurement stopped there.
        if self.measurement_error is not None or statuses.intersection(
            {"failed", "error", "crashed", "timeout"}
        ):
            state = "failed"
        elif statuses.intersection({"xfailed", "xpassed", "unknown"}):
            state = "inconclusive"
        elif not {"setup", "teardown"} <= self.phases.keys():
            state = "incomplete" if "setup" in self.phases else "inconclusive"
        elif "skipped" in statuses and (
            not self.observations or self.phases.get("call") == "skipped"
        ):
            state = "skipped"
        elif self.phases == {"setup": "passed", "call": "passed", "teardown": "passed"}:
            unproven_open = any(
                row["operation"] == "C_OpenSession"
                and row["context"].get("session_handle_confirmed") is False
                for row in self.observations
            )
            state = (
                "passed"
                if (
                    self.observations
                    and self._cleanup_resolved()
                    and not unproven_open
                    and not self.producer_diagnostics
                )
                else "inconclusive"
            )
        else:
            state = "inconclusive"
        return {
            "node": self.node,
            "segment": self.segment,
            "unit": self.unit,
            "phase_lines": self.phase_lines,
            "phases": self.phases,
            "collection": state,
            "observations": self.observations,
            "admission": self.admission,
            **({"measurement_error": self.measurement_error} if self.measurement_error else {}),
            "cleanup": self.cleanup,
            **(
                {"producer_diagnostics": self.producer_diagnostics}
                if self.producer_diagnostics
                else {}
            ),
            **(
                {
                    "field_evidence": {
                        **self.field_evidence,
                        "field_status": describe_fields(self.field_evidence),
                        "binding": "recorded-segment" if "setup" in self.phases else "call-only",
                    }
                }
                if self.field_evidence is not None
                else {}
            ),
            **(
                {"validation": [describe_validation(record) for record in self.validation]}
                if self.validation
                else {}
            ),
            "_inventories": self.inventory.retained(),
        }


@dataclass
class _Read:
    size: int = 0
    sha: Any = field(default_factory=hashlib.sha256)
    malformed: int = 0
    native: int = 0  # records with a type, as every record of a report log has

    def records(self, f: BinaryIO) -> Iterator[tuple[int, dict[str, Any] | None]]:
        for number in count(1):
            block = f.readline(MAX_RECORD_BYTES + 1)
            if not block:
                break
            self.sha.update(block)
            self.size += len(block)
            if len(block) > MAX_RECORD_BYTES:
                while block and not block.endswith(b"\n"):
                    block = f.readline(MAX_RECORD_BYTES + 1)
                    self.sha.update(block)
                    self.size += len(block)
                self.malformed += 1
                yield number, None
                continue
            if not block.strip():
                continue
            try:
                row = decode(block)
            except ProfileError:
                self.malformed += 1
                yield number, None
                continue
            self.native += isinstance(row.get("$report_type"), str)
            yield number, row


def profile_report(
    report: Path, *, selected: Iterable[str] = (), merged_unbound: bool = False
) -> dict[str, Any]:
    """Interpret one native report; identity is SHA-256 + line within these bytes.

    Placement (unit, native attempt marker) is observational, not a forever
    unique identifier. Never join separate streams using these labels. When
    the report is a merge without bound constituent offsets, only retain
    self-contained call observations, never a joined pytest attempt.
    """
    planned = {normalize_nodeid(node) for node in selected}
    seen: set[str] = set()
    planned_discovery = {profile_node(node) for node in planned}
    discovery: list[dict[str, Any]] = []
    reader = _Read()
    completion = SessionCompletionTracker()
    lifecycle: Counter[str] = Counter()
    invalid_observations = 0
    duplicate_observations = 0
    setup_echoes = 0
    unit: dict[str, Any] | None = None
    segment = 0
    marker_pending = False
    scope_active = False
    advertised: set[str] = set()
    scoped_inventory: dict[int, set[str]] = {}
    has_advertisement = False
    pending: dict[str, _Attempt] = {}
    finished: list[dict[str, Any]] = []
    ended_early: list[dict[str, Any]] = []

    def boundary() -> None:
        nonlocal segment
        finished.extend(attempt.as_record() for attempt in pending.values())
        pending.clear()
        segment += 1

    with open_regular(report) as f:
        for number, row in reader.records(f):
            if row is None:
                completion.invalidate()
                boundary()
                unit = None
                marker_pending = False
                scope_active = False
                continue
            completion.observe(row)
            kind = row.get("$report_type")
            if kind == DISCOVERY_RECORD:
                if not valid_discovery_record(row):
                    invalid_observations += 1
                elif not planned or row["nodeid"] in planned_discovery:
                    if len(discovery) >= _MAX_DISCOVERY_RECORDS:
                        invalid_observations += 1
                        continue
                    entry = {
                        **row,
                        "line": number,
                        "binding": "unbound-discovery-record"
                        if merged_unbound
                        else "preflight-record",
                    }
                    if (fields := entry.get("field_evidence")) is not None:
                        entry["field_evidence"] = {
                            **fields,
                            "field_status": describe_fields(fields),
                        }
                    discovery.append(entry)
                continue
            if kind == "IsolatedUnitReport":
                boundary()
                target, attempt = marker_attempt_scope(row)
                unit = {"target": target, "attempt": attempt}
                marker_pending = True
                scope_active = bool(target) and attempt is not None and attempt >= 0
                continue
            if kind in ("SessionStart", "SessionFinish"):
                boundary()
                if kind == "SessionFinish" or not marker_pending:
                    unit = None
                marker_pending = False
                scope_active = kind == "SessionStart"
                continue
            if kind in ("TimeoutExpired", CUT_OFF_TYPE):
                running = row.get("nodeid")
                ended = {
                    "node": normalize_nodeid(running) if isinstance(running, str) else None,
                    "timeout": kind == "TimeoutExpired",
                    "segment": segment,
                }
                # After a timeout that the process recorded, its parent records the end as well.
                timed_out = {**ended, "timeout": True, "segment": segment - 1}
                if kind == "TimeoutExpired" or ended_early[-1:] != [timed_out]:
                    ended_early.append(ended)
            if isinstance(kind, str) and kind in _LIFECYCLE:
                lifecycle[kind] += 1
                if kind == "HarnessError":
                    completion.invalidate()
                if kind in {"TimeoutExpired", "HarnessError"}:
                    boundary()
                    marker_pending = False
                    scope_active = False
                continue
            if kind == CHECKPOINT:
                if not merged_unbound:
                    key = row.get("nodeid")
                    owner = pending.get(normalize_nodeid(key)) if isinstance(key, str) else None
                    if (
                        owner is None
                        or not inventory_node(owner.node)
                        or owner.phases != {"setup": "passed"}
                        or not owner.inventory.checkpoint(row, number)
                    ):
                        invalid_observations += 1
                continue
            if kind == "CoverageReport":
                coverage = row.get("mechanism_coverage")
                names = coverage.get("advertised_names") if isinstance(coverage, dict) else None
                if isinstance(names, list) and all(isinstance(n, str) for n in names):
                    has_advertisement = True
                    advertised.update(names)
                    scoped_inventory.setdefault(segment, set()).update(names)
                continue
            if kind != "TestReport":
                continue
            raw_node = row.get("nodeid")
            phase = row.get("when")
            if not isinstance(raw_node, str) or phase not in ("setup", "call", "teardown"):
                continue
            node = normalize_nodeid(raw_node)
            if (planned and node not in planned) or (not planned and not is_dedicated_node(node)):
                continue
            seen.add(node)
            marker_pending = False
            bind_phases = scope_active and not merged_unbound
            if not bind_phases and phase != "call":
                continue
            if bind_phases:
                previous = pending.get(node)
                if previous is not None and (phase == "setup" or phase in previous.phases):
                    finished.append(pending.pop(node).as_record())
                if node not in pending:
                    pending[node] = _Attempt(node, segment, unit)
                current = pending[node]
            else:
                current = _Attempt(node, segment, None)
            status = map_report_record_outcome(row) if row.get("outcome") is not None else "unknown"
            if status not in {
                "passed",
                "failed",
                "skipped",
                "xfailed",
                "xpassed",
                "crashed",
                "timeout",
                "error",
            }:
                status = "unknown"
            current.phases[phase] = status
            current.phase_lines[phase] = number
            # pytest can copy properties across phases. An echo from setup
            # doesn't establish where the measurement was made. Teardown can
            # never contribute a new characterization property.
            if phase == "setup":
                current.setup_producer_diagnostics.update(
                    canonical(v)
                    for v in user_property_values(row, PRODUCER_DIAGNOSTIC_PROPERTY)
                    if valid_producer_diagnostic(v)
                )
                current.setup_validations.update(
                    canonical(v)
                    for v in user_property_values(row, VALIDATION_PROPERTY)
                    if valid_validation(v)
                )
                current.setup_fields.update(
                    canonical(v)
                    for v in user_property_values(row, FIELD_PROPERTY)
                    if valid_fields(v)
                )
                current.inventory.setup.update(
                    canonical(v)
                    for v in user_property_values(row, INVENTORY_PROPERTY)
                    if valid_inventory(v)
                )
                current.setup_observations.update(
                    canonical(value)
                    for value in user_property_values(row, OBSERVATION_PROPERTY)
                    if valid_observation(value)
                )
                current.setup_admissions.update(
                    canonical(value) for value in _admission_values(row) if value is not None
                )
                current.setup_errors.update(
                    canonical(value)
                    for value in user_property_values(row, ERROR_PROPERTY)
                    if valid_error(value)
                )
            same_setup = bind_phases and current.phases.get("setup") == "passed"
            if phase == "call":
                diagnostics = user_property_values(row, PRODUCER_DIAGNOSTIC_PROPERTY)
                seen_diagnostics: set[bytes] = set()
                for diagnostic in diagnostics:
                    if not valid_producer_diagnostic(diagnostic):
                        invalid_observations += 1
                        continue
                    identity = canonical(diagnostic)
                    if identity in current.setup_producer_diagnostics:
                        setup_echoes += 1
                    elif identity in seen_diagnostics:
                        duplicate_observations += 1
                    else:
                        seen_diagnostics.add(identity)
                        current.producer_diagnostics.append(diagnostic)
                fields = user_property_values(row, FIELD_PROPERTY)
                if fields:
                    kept, bad, dupes, echoes = _unique_claim(
                        [
                            v if valid_fields(v) and field_node(node, v["operation"]) else None
                            for v in fields
                        ],
                        current.setup_fields,
                        accept=(
                            row.get("wasxfail") is None
                            and status in {"passed", "failed"}
                            and (
                                same_setup
                                or merged_unbound
                                or (status == "passed" and not bind_phases)
                            )
                        ),
                    )
                    invalid_observations += bad
                    duplicate_observations += dupes
                    setup_echoes += echoes
                    current.field_evidence = kept
                errors = user_property_values(row, ERROR_PROPERTY)
                if errors:
                    kept, bad, dupes, echoes = _unique_claim(
                        [v if valid_error(v) else None for v in errors],
                        current.setup_errors,
                        # The common rules skip a test after some refusals. The error stays one.
                        accept=status in {"failed", "xfailed", "skipped"} and same_setup,
                    )
                    invalid_observations += bad
                    duplicate_observations += dupes
                    setup_echoes += echoes
                    current.measurement_error = kept
                found = _admission_values(row)
                if found:
                    admitted = (
                        status == "skipped"
                        and row.get("wasxfail") is None
                        and (same_setup or not bind_phases)
                    )
                    kept, bad, dupes, echoes = _unique_claim(
                        found,
                        current.setup_admissions,
                        accept=admitted,
                    )
                    if kept and any(
                        valid_observation(v)
                        and ("source" in kept or not _is_import_prerequisite(v))
                        for v in user_property_values(row, OBSERVATION_PROPERTY)
                    ):
                        bad += 1
                        kept = None
                    invalid_observations += bad
                    duplicate_observations += dupes
                    setup_echoes += echoes
                    current.admission = kept
            # A complete inventory travels as one property. Even in an
            # unbound merge it can describe a failed call, with no phase join
            # and no promotion of the call's operation observations.
            if (
                phase == "call"
                and row.get("wasxfail") is None
                and status in {"passed", "failed"}
                and (same_setup or merged_unbound or (status == "passed" and not bind_phases))
            ):
                for snapshot in user_property_values(row, INVENTORY_PROPERTY):
                    if (
                        not inventory_node(node)
                        or not valid_inventory(snapshot)
                        or (status == "passed" and inventory_failed(snapshot))
                    ):
                        invalid_observations += 1
                    elif current.inventory.echoed(snapshot):
                        setup_echoes += 1
                    elif any(
                        entry["snapshot"] == snapshot for entry in current.inventory.snapshots
                    ):
                        duplicate_observations += 1
                    else:
                        current.inventory.record(snapshot, number, bound=bind_phases)
            if (
                phase == "call"
                and row.get("wasxfail") is None
                and (
                    (status == "passed" and (same_setup or not bind_phases))
                    # An unwrapped failed call can contain a literal already
                    # recorded by the producer before a later failure. Never
                    # admit such a receipt without exact setup/segment scope;
                    # the attempt still remains failed in as_record().
                    or (status in {"failed", "skipped"} and same_setup)
                )
            ):
                values = user_property_values(row, OBSERVATION_PROPERTY)
                if status != "skipped":
                    for record in user_property_values(row, VALIDATION_PROPERTY):
                        if not valid_validation(record):
                            invalid_observations += 1
                        elif canonical(record) in current.setup_validations:
                            setup_echoes += 1
                        elif record in current.validation:
                            duplicate_observations += 1
                        else:
                            current.validation.append(record)
                seen_receipts: set[bytes] = set()
                for value in values:
                    if not valid_observation(value):
                        invalid_observations += 1
                        continue
                    if status == "skipped" and not _is_import_prerequisite(value):
                        continue
                    identity = canonical(value)
                    if identity in current.setup_observations:
                        setup_echoes += 1
                        continue
                    if identity in seen_receipts:
                        duplicate_observations += 1
                        continue
                    seen_receipts.add(identity)
                    current.observations.append(value)
            if not bind_phases:
                finished.append(current.as_record())
            elif phase == "teardown":
                current.cleanup = _cleanup_facts(row, node)
                finished.append(pending.pop(node).as_record())
    boundary()

    require(
        bool(reader.native),
        "No record of a report log in this file. Use the report.jsonl of a run.",
    )

    # Only an inventory recorded in the claim's own session scope can disprove it; another
    # shard's or session's inventory says nothing about this slot.
    names = sorted(advertised) if has_advertisement else None
    for record in finished:
        claim = record["admission"]
        if claim is not None and contradicts_inventory(
            claim, scoped_inventory.get(record["segment"])
        ):
            record["admission"] = None
            invalid_observations += 1

    # Sorted by native occurrence, not by whether (or when) teardown arrived.
    finished.sort(key=lambda result: min(result["phase_lines"].values()))
    inventories = [
        {
            **entry,
            "node": item["node"],
            "segment": item["segment"],
            "unit": item["unit"],
            # A checkpoint only survives here if it lacks an agreeing
            # terminal snapshot. It cannot inherit a passing call verdict.
            "collection": (
                "inconclusive"
                if entry["binding"] == "checkpoint" and item["collection"] == "passed"
                else item["collection"]
            ),
        }
        for item in finished
        for entry in item.pop("_inventories")
    ]
    return {
        "schema": PROFILE_SCHEMA,
        "inventories": inventories,
        "discovery": discovery,
        "source": {
            "sha256": reader.sha.hexdigest(),
            "bytes": reader.size,
            "malformed_records": reader.malformed,
            "invalid_observations": invalid_observations,
            "duplicate_observations": duplicate_observations,
            "setup_echoes": setup_echoes,
            "session_complete": completion.complete,
            "phase_binding": "call-only" if merged_unbound else "recorded-segment",
            "lifecycle_records": dict(sorted(lifecycle.items())),
            "ended_early": [{"node": e["node"], "timeout": e["timeout"]} for e in ended_early],
        },
        "attempts": finished,
        "not_seen": sorted(planned - seen),
        # Inventory membership is not evidence that an operation was executed.
        "advertised_mechanisms": names,
    }


def _admission_values(row: dict[str, Any]) -> list[Any]:
    """Validate each claim against its own property version before deduplication."""
    old = user_property_values(row, ADMISSION_PROPERTY)
    new = user_property_values(row, PREREQUISITE_PROPERTY)
    return [v if valid_admission(v) else None for v in old] + [
        v if valid_prerequisite(v) else None for v in new
    ]


def _unique_claim(
    values: list[Any],
    setup: set[bytes],
    *,
    accept: bool,
) -> tuple[dict[str, Any] | None, int, int, int]:
    """Return one call claim and invalid, duplicate, setup-echo counts."""
    invalid = duplicates = echoes = 0
    distinct: dict[bytes, dict[str, Any]] = {}
    for value in values:
        if value is None or not accept:
            invalid += 1
            continue
        identity = canonical(value)
        if identity in setup:
            echoes += 1
        elif identity in distinct:
            duplicates += 1
        else:
            distinct[identity] = value
    if not distinct:
        return None, invalid, duplicates, echoes
    if len(distinct) > 1:
        return None, invalid + len(distinct), duplicates, echoes
    (kept,) = distinct.values()
    return kept, invalid, duplicates, echoes


def _comparison_scope(observation: dict[str, Any]) -> dict[str, Any]:
    oracle = observation["oracle"]
    return {
        "operation": observation["operation"],
        "mechanism": observation["mechanism"],
        "parameters": observation["parameters"],
        # Advertised states are evidence per provider, not part of the attempted
        # operation. Likewise the stage at which a refusal happened is a result.
        "context": {
            k: v for k, v in observation["context"].items() if k not in OBSERVED_CONTEXT_FIELDS
        },
        "oracle": oracle["id"] if oracle is not None else None,
    }


def _matrix_cell(cell: dict[str, Any] | None) -> dict[str, Any] | None:
    if cell is None:
        return None
    return {**cell, "outcomes": [val for _, val in sorted(cell["outcomes"].items())]}


# These are snapshots of a potentially changing native state, not regressions
# by themselves. The exact values remain in observations and field evidence.
_VOLATILE_OUTCOME_FACTS = {
    "C_GetTokenInfo": frozenset(
        {
            "session_count",
            "rw_session_count",
            "free_public_memory",
            "free_private_memory",
        }
    ),
    "C_GetSessionInfo": frozenset({"device_error"}),
}


def compare_profiles(profiles: Mapping[str, dict[str, Any] | None]) -> list[dict[str, Any]]:
    """Compare exactly matching observed tuples; no interpolation or union of support."""
    data: dict[bytes, dict[str, Any]] = {}
    for name, profile in profiles.items():
        if profile is None:
            continue
        for attempt in profile["attempts"]:
            for observation in attempt["observations"]:
                scope = _comparison_scope(observation)
                if observation["mechanism"] is not None:
                    scope.update(comparison_identity(observation["mechanism"], name))
                identity = canonical(scope)
                row = data.setdefault(identity, {"scope": scope, "profiles": {}})
                cell = row["profiles"].setdefault(
                    name, {"recorded": Counter(), "partial": 0, "outcomes": {}}
                )
                cell["recorded"][observed_label(observation)] += 1
                facts = {
                    "ckr": observation["ckr"],
                    "behavior": observation["behavior"],
                    "comparison": comparison_of(observation),
                    "observed_context": {
                        k: v
                        for k, v in observation["context"].items()
                        if k in OBSERVED_CONTEXT_FIELDS
                        and k not in _VOLATILE_OUTCOME_FACTS.get(observation["operation"], ())
                    },
                }
                outcome = cell["outcomes"].setdefault(canonical(facts), {**facts, "count": 0})
                outcome["count"] += 1
                if attempt["collection"] != "passed":
                    cell["partial"] += 1
                    outcome["partial"] = outcome.get("partial", 0) + 1
                if attempt["collection"] == "skipped":
                    cell["skipped"] = cell.get("skipped", 0) + 1
    return [
        {
            "scope": row["scope"],
            "profiles": {name: _matrix_cell(row["profiles"].get(name)) for name in profiles},
        }
        for _, row in sorted(data.items())
    ]


def format_profile(profile: Mapping[str, Any]) -> Iterator[str]:
    """Render without copying free-form report text into the terminal."""
    attempts = profile["attempts"]
    observed = Counter(observed_label(obs) for row in attempts for obs in row["observations"])
    source = profile["source"]
    sha = source["sha256"]
    call_only = source["phase_binding"] == "call-only"
    if call_only:
        receipts = sum(observed.values())
        yield f"Native report SHA-256 {sha}: {receipts} call receipt(s), attempts unbound"
        yield f"{len(attempts)} recorded call row(s); attempt phases not joined."
    else:
        collections = Counter(row["collection"] for row in attempts)
        yield f"Native report SHA-256 {sha}: {len(attempts)} profiling attempt(s)"
        counts = ", ".join(f"{k}={v}" for k, v in sorted(collections.items()))
        yield "Collection: " + (counts or "none")
    observed_label_text = "Observed call receipts: " if call_only else "Observed: "
    yield observed_label_text + (
        ", ".join(f"{k}={v}" for k, v in sorted(observed.items())) or "none"
    )
    lifecycle = source["lifecycle_records"]
    if lifecycle:
        yield "Native lifecycle records: " + ", ".join(f"{k}={v}" for k, v in lifecycle.items())
    if source["malformed_records"] or source["invalid_observations"]:
        yield (
            f"Excluded {source['malformed_records']} malformed record(s) and "
            f"{source['invalid_observations']} invalid observation property value(s)."
        )
    diagnostics = sum(len(attempt.get("producer_diagnostics", [])) for attempt in attempts)
    if diagnostics:
        yield f"{diagnostics} Profile producer diagnostic(s); inspect the native report."
    cleanup_alerts = sum(item["outcome"] != "ok" for row in attempts for item in row["cleanup"])
    if cleanup_alerts:
        yield f"{cleanup_alerts} recorded cleanup alert(s); call observations remain separate."
    if profile["not_seen"]:
        yield f"{len(profile['not_seen'])} selected case(s) not seen; behavior unknown."
    if call_only:
        yield "Shard boundaries unbound: showing recorded calls without joining their phases."
    if not source["session_complete"]:
        yield "Native session framing incomplete; retained observations are not a completed run."
