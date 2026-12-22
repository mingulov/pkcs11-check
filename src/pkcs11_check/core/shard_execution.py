"""QE1-seam + CI4 shard execution binding (CI4 core lifecycle lands here).

This module owns the worker-side shard binding, the schema-2 receipt
contract, and static admission validation shared by ``test`` planned
mode. The lifecycle wiring (started/terminal receipts around dispatch)
is CI4 core; the seam pieces here are inert when no binding is present.

Design agreement (2026-12-15): Claude tier-2 R2 (C1-C9 + 7 corrections),
Codex tier-2 R4 AGREE, tier-1 AGREE-WITH-CHANGES (10 pins). Durable record:
ws docs/execution/2026-12-15-040-task0/admission-record.md CI4 addendum.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core.independent_receipt_evidence import (
    IndependentReceiptEvidence,
    ReceiptWorkerBinding,
)
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.shard_plan import (
    INDEPENDENT_SCHEMA,
    ReconciliationProblem,
    ShardPlan,
    ShardPlanError,
    ShardReceipt,
    _node_digest,
    _require_int,
    _require_sha256,
    _strict_parse_json,
    load_shard_plan,
)
from pkcs11_check.core.worker_observations import (
    ClientModuleObservation,
    ObservationComparison,
    compare_client_modules,
)

ATTEMPT_ID_ENV = "PKCS11_CHECK_ATTEMPT_ID"
ALLOWED_NODEIDS_ENV = "PKCS11_CHECK_SHARD_ALLOWED_NODEIDS"
RECEIPT_FILENAME = "shard-receipt.json"
RESULTS_FILENAME = "results.json"

_BOUNDED_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_TERMINAL_REASON_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")

#: Ambient environment refused in planned mode (mirrors the planner list).
AMBIENT_REFUSED_ENV = (
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "PKCS11_CHECK_DESELECT_FILE",
    "PKCS11_CHECK_SELECTION_MANIFEST",
)

_EXIT_CLASSES = ("clean", "finding_or_incomplete", "harness_or_config", "module_unloadable")
_RECEIPT_STATES = ("started", "completed", "incomplete")
_COMPLETION_EVIDENCE = ("complete", "prefix", "none")
_CLEANUP_EVIDENCE = ("verified", "failed", "unknown")
_ARTIFACT_KEYS = ("report", "results", "outcomes", "diagnostics")


class ShardAdmissionError(ShardPlanError):
    """Worker admission refused (drift/config): planned exit 2 territory."""


def validate_bounded_id(value: object, label: str) -> str:
    if not isinstance(value, str) or _BOUNDED_ID_RE.fullmatch(value) is None:
        raise ShardAdmissionError(
            f"{label} must match [A-Za-z0-9][A-Za-z0-9._-]{{0,127}}: {value!r}"
        )
    return value


@dataclass(frozen=True)
class ShardBinding:
    """One verified plan + selected shard + caller attempt/resource ids."""

    plan: ShardPlan
    shard_index: int
    attempt_id: str
    resource_id: str
    options_digest: str | None = None
    #: CI4-core dispatch fields (never part of identity/fingerprint):
    #: the attempt directory this binding owns, and per-unit raw-nodeid
    #: scopes for the per-child allowlist hook, keyed by unit target
    #: (absolute file path or absolute canonical nodeid).
    attempt_dir: Path | None = None
    raw_nodeids_by_file: tuple[tuple[str, tuple[str, ...]], ...] = ()
    #: For declared files only: reprove the full admitted file before
    #: projecting this worker. Never count sibling cases as disabled.
    vector_parents: tuple[tuple[str, tuple[str, ...]], ...] = ()
    worker_bindings: tuple[ReceiptWorkerBinding, ...] = ()

    def __post_init__(self) -> None:
        target = self.plan.target_policy
        if target is not None and target.observation_only:
            raise ShardAdmissionError("Planner URI plan is observation-only and cannot be executed")
        _require_int(self.shard_index, "shard_index")
        if not 0 <= self.shard_index < len(self.plan.shards):
            raise ShardAdmissionError(
                f"shard_index {self.shard_index} out of bounds for {len(self.plan.shards)} shards"
            )
        validate_bounded_id(self.attempt_id, "attempt_id")
        validate_bounded_id(self.resource_id, "resource_id")
        if self.worker_bindings:
            if self.plan.schema != INDEPENDENT_SCHEMA:
                raise ShardAdmissionError("Legacy plan cannot bind independent workers")
            try:
                IndependentReceiptEvidence(self.worker_bindings)
            except ValueError as exc:
                raise ShardAdmissionError(str(exc)) from exc
        if self.options_digest is not None:
            _require_sha256(self.options_digest, "binding options digest")
        if self.attempt_dir is not None and not isinstance(self.attempt_dir, Path):
            raise ShardAdmissionError("binding attempt_dir must be a Path or None")
        if type(self.raw_nodeids_by_file) is not tuple or not all(
            type(pair) is tuple
            and len(pair) == 2
            and isinstance(pair[0], str)
            and pair[0]
            and type(pair[1]) is tuple
            and all(isinstance(n, str) and n for n in pair[1])
            for pair in self.raw_nodeids_by_file
        ):
            raise ShardAdmissionError("binding raw_nodeids_by_file must be (target, nodeids) pairs")
        if len({pair[0] for pair in self.raw_nodeids_by_file}) != len(self.raw_nodeids_by_file):
            raise ShardAdmissionError("binding raw_nodeids_by_file targets must be unique")
        if type(self.vector_parents) is not tuple or not all(
            type(pair) is tuple
            and len(pair) == 2
            and isinstance(pair[0], str)
            and pair[0]
            and type(pair[1]) is tuple
            and pair[1]
            and all(isinstance(n, str) and n for n in pair[1])
            for pair in self.vector_parents
        ):
            raise ShardAdmissionError("invalid vector parent binding")
        if len({normalize_nodeid(path) for path, _ in self.vector_parents}) != len(
            self.vector_parents
        ):
            raise ShardAdmissionError("duplicate vector parent binding")

    @property
    def assignment(self) -> Any:
        return self.plan.shards[self.shard_index]

    @property
    def shard_id(self) -> int:
        return int(self.assignment.shard_id)

    @property
    def expected_count(self) -> int:
        return len(self.assignment.nodeids)

    @property
    def expected_digest(self) -> str:
        return str(self.assignment.node_digest)

    def fingerprint_payload(self) -> dict[str, Any]:
        """Resume-identity payload; resource_id is deliberately excluded
        (spec01:118) and enforced by the monotonic receipt writer instead."""
        return {
            "plan_id": self.plan.plan_id,
            "transport_id": self.plan.transport_id,
            "shard_id": self.shard_id,
            "attempt_id": self.attempt_id,
            "node_digest": self.expected_digest,
        }

    def identity_tuple(self) -> tuple[Any, ...]:
        return (
            self.plan.plan_id,
            self.plan.transport_id,
            self.shard_id,
            self.attempt_id,
            self.resource_id,
            self.plan.runtime_equivalence_sha256,
            self.plan.module_sha256,
            self.expected_count,
            self.expected_digest,
            self.options_digest,
        )


def _require_count(value: Any, label: str) -> int:
    number = _require_int(value, label)
    if number < 0:
        raise ShardAdmissionError(f"{label} must be non-negative: {value!r}")
    return number


def _optional_sha256(value: Any, label: str) -> str | None:
    if value is None:
        return None
    return _require_sha256(value, label)


@dataclass(frozen=True)
class ShardReceiptV2:
    """Legacy receipt or explicitly versioned independent worker evidence."""

    schema: int
    plan_id: str
    transport_id: str
    shard_id: int
    attempt_id: str
    resource_id: str
    runtime_equivalence_sha256: str | None
    expected_module_sha256: str | None
    observed_module_sha256: str | None
    state: str
    expected_count: int
    expected_digest: str
    observed_count: int | None
    observed_digest: str | None
    outcome_count: int
    accounted_digest: str | None
    unaccounted_count: int
    unaccounted_digest: str | None
    unaccounted_nodeids: tuple[str, ...]
    artifact_sha256: dict[str, str | None]
    completion_evidence: str
    cleanup_evidence: str
    terminal_reason: str | None
    public_exit_class: str | None
    worker_exit_code: int | None
    options_digest: str | None
    planner_module_observation: ClientModuleObservation | None = None
    worker_evidence: IndependentReceiptEvidence | None = None

    @property
    def module_difference(self) -> ObservationComparison | None:
        if self.planner_module_observation is None or self.worker_evidence is None:
            return None
        actual = self.worker_evidence.local_module
        return (
            None
            if actual is None
            else compare_client_modules(self.planner_module_observation, actual)
        )

    @property
    def usable_local_module_observation(self) -> bool:
        if self.schema != INDEPENDENT_SCHEMA:
            return self.observed_module_sha256 == self.expected_module_sha256
        actual = None if self.worker_evidence is None else self.worker_evidence.local_module
        return actual is not None and actual.unavailable_reason != "changed_during_read"

    def _is_completed_shape(self) -> bool:
        """The full completed predicate, shared by both terminal branches."""
        return (
            self.unaccounted_count == 0
            and self.unaccounted_digest is None
            and self.usable_local_module_observation
            and self.observed_count == self.expected_count
            and self.observed_digest == self.expected_digest
            and self.completion_evidence == "complete"
            and self.cleanup_evidence == "verified"
            and self.accounted_digest == self.expected_digest
            and all(v is not None for v in self.artifact_sha256.values())
            and _terminal_consistent(self.worker_exit_code, self.public_exit_class, "completed")
        )

    def identity_tuple(self) -> tuple[Any, ...]:
        return (
            self.plan_id,
            self.transport_id,
            self.shard_id,
            self.attempt_id,
            self.resource_id,
            self.runtime_equivalence_sha256,
            self.expected_module_sha256,
            self.expected_count,
            self.expected_digest,
            self.options_digest,
        )

    def __post_init__(self) -> None:
        if type(self.schema) is not int or self.schema not in (2, INDEPENDENT_SCHEMA):
            raise ShardAdmissionError(f"unsupported shard receipt schema: {self.schema!r}")
        _require_int(self.shard_id, "receipt shard_id")
        validate_bounded_id(self.attempt_id, "receipt attempt_id")
        validate_bounded_id(self.resource_id, "receipt resource_id")
        if self.schema == INDEPENDENT_SCHEMA:
            _optional_sha256(self.runtime_equivalence_sha256, "receipt runtime equivalence")
            if (
                not isinstance(self.planner_module_observation, ClientModuleObservation)
                or not isinstance(self.worker_evidence, IndependentReceiptEvidence)
                or self.planner_module_observation.sha256 != self.expected_module_sha256
            ):
                raise ShardAdmissionError("Invalid independent receipt observation envelope")
            actual = self.worker_evidence.local_module
            if (None if actual is None else actual.sha256) != self.observed_module_sha256:
                raise ShardAdmissionError("Independent receipt local module fields disagree")
            try:
                self.worker_evidence.validate_for(
                    self.attempt_id, state=self.state, outcome_count=self.outcome_count
                )
            except ValueError as exc:
                raise ShardAdmissionError(str(exc)) from exc
        else:
            if self.planner_module_observation is not None or self.worker_evidence is not None:
                raise ShardAdmissionError("Legacy receipt cannot carry independent worker evidence")
            _require_sha256(self.runtime_equivalence_sha256, "receipt runtime equivalence")
            _require_sha256(self.expected_module_sha256, "receipt expected module")
        _require_sha256(self.expected_digest, "receipt expected digest")
        object.__setattr__(
            self,
            "observed_module_sha256",
            _optional_sha256(self.observed_module_sha256, "receipt observed module"),
        )
        object.__setattr__(
            self,
            "observed_digest",
            _optional_sha256(self.observed_digest, "receipt observed digest"),
        )
        object.__setattr__(
            self,
            "unaccounted_digest",
            _optional_sha256(self.unaccounted_digest, "receipt unaccounted digest"),
        )
        object.__setattr__(
            self,
            "accounted_digest",
            _optional_sha256(self.accounted_digest, "receipt accounted digest"),
        )
        _require_sha256(self.plan_id, "receipt plan_id")
        _require_sha256(self.transport_id, "receipt transport_id")
        if type(self.shard_id) is not int or self.shard_id < 0:
            raise ShardAdmissionError(
                f"receipt shard_id must be a non-negative int: {self.shard_id!r}"
            )
        if self.state not in _RECEIPT_STATES:
            raise ShardAdmissionError(f"unknown receipt state: {self.state!r}")
        object.__setattr__(
            self, "expected_count", _require_count(self.expected_count, "expected_count")
        )
        object.__setattr__(
            self, "outcome_count", _require_count(self.outcome_count, "outcome_count")
        )
        object.__setattr__(
            self, "unaccounted_count", _require_count(self.unaccounted_count, "unaccounted_count")
        )
        if self.observed_count is not None:
            object.__setattr__(
                self, "observed_count", _require_count(self.observed_count, "observed_count")
            )
        if type(self.unaccounted_nodeids) is not tuple or not all(
            isinstance(n, str) and n for n in self.unaccounted_nodeids
        ):
            raise ShardAdmissionError("receipt unaccounted_nodeids must be a tuple of ids")
        if len(set(self.unaccounted_nodeids)) != len(self.unaccounted_nodeids):
            raise ShardAdmissionError("receipt unaccounted_nodeids contain duplicates")
        if set(self.artifact_sha256) != set(_ARTIFACT_KEYS):
            raise ShardAdmissionError(
                f"receipt artifact_sha256 keys must be exactly {sorted(_ARTIFACT_KEYS)}"
            )
        for key, value in self.artifact_sha256.items():
            if value is not None:
                _require_sha256(value, f"receipt artifact {key}")
        if self.completion_evidence not in _COMPLETION_EVIDENCE:
            raise ShardAdmissionError(f"unknown completion evidence: {self.completion_evidence!r}")
        if self.cleanup_evidence not in _CLEANUP_EVIDENCE:
            raise ShardAdmissionError(f"unknown cleanup evidence: {self.cleanup_evidence!r}")
        if self.terminal_reason is not None and (
            not isinstance(self.terminal_reason, str)
            or _TERMINAL_REASON_RE.fullmatch(self.terminal_reason) is None
        ):
            raise ShardAdmissionError(f"bad terminal_reason: {self.terminal_reason!r}")
        if self.public_exit_class is not None and self.public_exit_class not in _EXIT_CLASSES:
            raise ShardAdmissionError(f"unknown public exit class: {self.public_exit_class!r}")
        if self.worker_exit_code is not None and (
            type(self.worker_exit_code) is not int or self.worker_exit_code not in (0, 1, 2, 3)
        ):
            raise ShardAdmissionError(f"bad worker exit code: {self.worker_exit_code!r}")
        if self.options_digest is not None:
            _require_sha256(self.options_digest, "receipt options digest")
        if self.outcome_count + self.unaccounted_count != self.expected_count:
            raise ShardAdmissionError(
                "receipt counts do not partition expected_count: "
                f"{self.outcome_count}+{self.unaccounted_count}!={self.expected_count}"
            )
        if self.unaccounted_count != len(self.unaccounted_nodeids) and self.state != "started":
            raise ShardAdmissionError("unaccounted_nodeids length != unaccounted_count")
        if self.state == "started":
            if (
                self.worker_exit_code is not None
                or self.public_exit_class is not None
                or self.terminal_reason is not None
                or self.outcome_count != 0
                or self.unaccounted_count != self.expected_count
                or self.observed_module_sha256 is not None
                or self.accounted_digest is not None
                or self.observed_count is not None
                or self.observed_digest is not None
                or self.unaccounted_digest is not None
                or self.unaccounted_nodeids != ()
                or any(v is not None for v in self.artifact_sha256.values())
                or self.completion_evidence != "none"
                or self.cleanup_evidence != "unknown"
            ):
                raise ShardAdmissionError("started receipt carries terminal/observed evidence")
        elif self.state == "completed":
            if self.terminal_reason is not None:
                raise ShardAdmissionError("completed receipt must carry null terminal_reason")
            if not self._is_completed_shape():
                raise ShardAdmissionError("completed receipt is missing completion evidence")
        else:  # incomplete
            if self.terminal_reason is None:
                raise ShardAdmissionError("incomplete receipt requires a terminal_reason")
            if self._is_completed_shape():
                raise ShardAdmissionError("incomplete receipt satisfies every completed condition")
            if self.completion_evidence == "complete" and self.unaccounted_count > 0:
                raise ShardAdmissionError(
                    "incomplete receipt claims complete evidence with unaccounted nodes"
                )
            if self.completion_evidence == "prefix" and self.accounted_digest is None:
                raise ShardAdmissionError("prefix-accounted receipt requires accounted_digest")
            if self.outcome_count > 0 and self.accounted_digest is None:
                raise ShardAdmissionError(
                    "incomplete receipt with outcomes requires accounted_digest"
                )
            if not _terminal_consistent(self.worker_exit_code, self.public_exit_class):
                raise ShardAdmissionError("incomplete receipt exit code/class inconsistent")
            if self.unaccounted_count > 0:
                if self.unaccounted_digest != _node_digest(self.unaccounted_nodeids):
                    raise ShardAdmissionError("unaccounted digest does not bind nodeids")
            elif self.unaccounted_digest is not None:
                raise ShardAdmissionError("zero unaccounted must carry null digest")


def _terminal_consistent(code: int | None, cls: str | None, state: str = "incomplete") -> bool:
    # CI2 _exit_consistent semantics: completed allows exits 0/1 only,
    # incomplete allows 1/2/3 (exit 0/clean is never a terminal failure).
    if state == "completed":
        return (code, cls) in {(0, "clean"), (1, "finding_or_incomplete")}
    return (code, cls) in {
        (1, "finding_or_incomplete"),
        (2, "harness_or_config"),
        (3, "module_unloadable"),
    }


_RECEIPT_KEYS = frozenset(
    {
        "schema",
        "plan_id",
        "transport_id",
        "shard_id",
        "attempt_id",
        "resource_id",
        "runtime_equivalence_sha256",
        "expected_module_sha256",
        "observed_module_sha256",
        "state",
        "expected_count",
        "expected_digest",
        "observed_count",
        "observed_digest",
        "outcome_count",
        "accounted_digest",
        "unaccounted_count",
        "unaccounted_digest",
        "unaccounted_nodeids",
        "artifact_sha256",
        "completion_evidence",
        "cleanup_evidence",
        "terminal_reason",
        "public_exit_class",
        "worker_exit_code",
        "options_digest",
    }
)


_INDEPENDENT_KEYS = (_RECEIPT_KEYS - {"expected_module_sha256", "observed_module_sha256"}) | {
    "planner_module_observation",
    "worker_evidence",
}


def receipt_to_canonical_dict(receipt: ShardReceiptV2) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": receipt.schema,
        "plan_id": receipt.plan_id,
        "transport_id": receipt.transport_id,
        "shard_id": receipt.shard_id,
        "attempt_id": receipt.attempt_id,
        "resource_id": receipt.resource_id,
        "runtime_equivalence_sha256": receipt.runtime_equivalence_sha256,
        "expected_module_sha256": receipt.expected_module_sha256,
        "observed_module_sha256": receipt.observed_module_sha256,
        "state": receipt.state,
        "expected_count": receipt.expected_count,
        "expected_digest": receipt.expected_digest,
        "observed_count": receipt.observed_count,
        "observed_digest": receipt.observed_digest,
        "outcome_count": receipt.outcome_count,
        "accounted_digest": receipt.accounted_digest,
        "unaccounted_count": receipt.unaccounted_count,
        "unaccounted_digest": receipt.unaccounted_digest,
        "unaccounted_nodeids": list(receipt.unaccounted_nodeids),
        "artifact_sha256": {k: receipt.artifact_sha256[k] for k in _ARTIFACT_KEYS},
        "completion_evidence": receipt.completion_evidence,
        "cleanup_evidence": receipt.cleanup_evidence,
        "terminal_reason": receipt.terminal_reason,
        "public_exit_class": receipt.public_exit_class,
        "worker_exit_code": receipt.worker_exit_code,
        "options_digest": receipt.options_digest,
    }
    if receipt.schema == INDEPENDENT_SCHEMA:
        assert (
            receipt.planner_module_observation is not None and receipt.worker_evidence is not None
        )
        del payload["expected_module_sha256"], payload["observed_module_sha256"]
        payload["planner_module_observation"] = receipt.planner_module_observation.to_dict()
        payload["worker_evidence"] = receipt.worker_evidence.to_dict()
    return payload


def _canonical_receipt_bytes(payload: Mapping[str, Any]) -> bytes:
    return (
        json.dumps(
            dict(payload),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        + b"\n"
    )


def shard_file_sha256(path: Path) -> str:
    """Hash exact file bytes without holding a full module or report in memory.

    Callers decide whether an unreadable input is fatal or an explicitly
    missing digest during salvage.
    """
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def publish_receipt_results(source: Path, expected: str) -> None:
    """Materialize the receipt-bound name under the same attempt guard.

    Only a custom --output-file needs a copy. Stage it as part of receipt
    publication: a kill may leave a recognized, never-consumed receipt temp.
    Never change the bytes a caller requested or guess a name at merge.
    """
    target = source.with_name(RESULTS_FILENAME)
    if source == target:
        return
    fd, temporary = tempfile.mkstemp(
        prefix=".shard-receipt-results-", suffix=".tmp", dir=target.parent
    )
    try:
        digest = hashlib.sha256()
        with os.fdopen(fd, "wb") as output, source.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
                output.write(chunk)
            if digest.hexdigest() != expected:
                raise ShardAdmissionError("results changed before receipt publication")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def write_shard_receipt(path: Path, receipt: ShardReceiptV2) -> None:
    """Monotonic atomic receipt publication (temp + fsync + replace).

    Refuses: overwriting a terminal receipt, started->started with a
    different identity, any identity change versus the started row, and
    terminal publication without a prior started row. Callers hold the
    attempt artifact guard (CI4 core); started publish is additionally
    link-exclusive so concurrent starters cannot both win.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if receipt.state != "started" and not path.exists():
        raise ShardAdmissionError("terminal receipt requires a prior started receipt")
    if path.exists():
        existing = load_shard_receipt(path)
        if existing.state != "started":
            raise ShardAdmissionError("refusing to overwrite a terminal shard receipt")
        if (
            existing.schema != receipt.schema
            or existing.identity_tuple() != receipt.identity_tuple()
            or existing.planner_module_observation != receipt.planner_module_observation
        ):
            raise ShardAdmissionError("receipt identity does not match the started receipt")
        if receipt.schema == INDEPENDENT_SCHEMA:
            assert existing.worker_evidence is not None and receipt.worker_evidence is not None
            before, after = existing.worker_evidence.bindings, receipt.worker_evidence.bindings
            if len(before) != len(after) or any(
                a.worker_id != b.worker_id
                or (a.slot_index is not None and a.slot_index != b.slot_index)
                or (a.raw_slot_id is not None and a.raw_slot_id != b.raw_slot_id)
                for a, b in zip(before, after, strict=True)
            ):
                raise ShardAdmissionError(
                    "Independent worker mapping differs from the started receipt"
                )
        if receipt.state == "started":
            raise ShardAdmissionError("started receipt already published for this attempt")
    data = _canonical_receipt_bytes(receipt_to_canonical_dict(receipt))
    fd, tmp_name = tempfile.mkstemp(prefix=".shard-receipt-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if receipt.state == "started":
            # Exclusive publish: a racing second starter loses loudly
            # instead of silently overwriting the first started row.
            try:
                os.link(tmp_name, path)
            except FileExistsError as exc:
                raise ShardAdmissionError(
                    "started receipt already published for this attempt (concurrent starter?)"
                ) from exc
            os.unlink(tmp_name)
        else:
            # Terminal replace is safe only under the attempt artifact
            # guard (CI4 core contract); identity was verified above.
            os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass  # dir fsync unsupported on some platforms; file fsync already done


def load_shard_receipt(path: Path) -> ShardReceiptV2:
    """Strict closed-key receipt load."""
    return load_shard_receipt_with_digest(path)[0]


def load_shard_receipt_with_digest(path: Path) -> tuple[ShardReceiptV2, str]:
    """Identify the exact bytes parsed, not an earlier or subsequent path read."""
    raw = path.read_bytes()
    try:
        payload = _strict_parse_json(raw, f"shard receipt {path}")
    except (ShardPlanError, ValueError, RecursionError) as exc:
        raise ShardAdmissionError(f"malformed shard receipt {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ShardAdmissionError(f"shard receipt {path} is not an object")
    keys = _INDEPENDENT_KEYS if payload.get("schema") == INDEPENDENT_SCHEMA else _RECEIPT_KEYS
    if set(payload) != keys:
        raise ShardAdmissionError(f"shard receipt {path} has missing/unknown keys")
    nodeids = payload["unaccounted_nodeids"]
    if not isinstance(nodeids, list) or not all(isinstance(n, str) for n in nodeids):
        raise ShardAdmissionError("receipt unaccounted_nodeids must be a list of strings")
    artifacts = payload["artifact_sha256"]
    if not isinstance(artifacts, dict) or set(artifacts) != set(_ARTIFACT_KEYS):
        raise ShardAdmissionError("receipt artifact_sha256 must have exactly the artifact keys")
    try:
        return _receipt_from_payload(payload), hashlib.sha256(raw).hexdigest()
    except (ShardPlanError, ValueError, RecursionError) as exc:
        raise ShardAdmissionError(str(exc)) from exc


def _receipt_from_payload(payload: dict[str, Any]) -> ShardReceiptV2:
    nodeids = payload["unaccounted_nodeids"]
    artifacts = payload["artifact_sha256"]
    planner = None
    workers = None
    if payload["schema"] == INDEPENDENT_SCHEMA:
        planner = ClientModuleObservation.from_dict(payload["planner_module_observation"])
        workers = IndependentReceiptEvidence.from_dict(payload["worker_evidence"])
    return ShardReceiptV2(
        schema=payload["schema"],
        plan_id=payload["plan_id"],
        transport_id=payload["transport_id"],
        shard_id=payload["shard_id"],
        attempt_id=payload["attempt_id"],
        resource_id=payload["resource_id"],
        runtime_equivalence_sha256=payload["runtime_equivalence_sha256"],
        expected_module_sha256=payload["expected_module_sha256"]
        if planner is None
        else planner.sha256,
        observed_module_sha256=(
            payload["observed_module_sha256"]
            if workers is None
            else (None if workers.local_module is None else workers.local_module.sha256)
        ),
        state=payload["state"],
        expected_count=payload["expected_count"],
        expected_digest=payload["expected_digest"],
        observed_count=payload["observed_count"],
        observed_digest=payload["observed_digest"],
        outcome_count=payload["outcome_count"],
        accounted_digest=payload["accounted_digest"],
        unaccounted_count=payload["unaccounted_count"],
        unaccounted_digest=payload["unaccounted_digest"],
        unaccounted_nodeids=tuple(nodeids),
        artifact_sha256={k: artifacts[k] for k in _ARTIFACT_KEYS},
        completion_evidence=payload["completion_evidence"],
        cleanup_evidence=payload["cleanup_evidence"],
        terminal_reason=payload["terminal_reason"],
        public_exit_class=payload["public_exit_class"],
        worker_exit_code=payload["worker_exit_code"],
        options_digest=payload["options_digest"],
        planner_module_observation=planner,
        worker_evidence=workers,
    )


def adapt_receipt(
    plan: ShardPlan, receipt: ShardReceiptV2
) -> tuple[ShardReceipt | None, ReconciliationProblem | None]:
    """Convert schema-2 receipt to CI2 schema-1 for validate_shard_receipts.

    Rules (Claude R2 #5): started -> nonterminal problem (never invent a
    class); completed with observed != expected -> foreign problem;
    terminal incomplete (missing/mismatched module, drift) converts with
    the EXPECTED module hash so CI2 reports incomplete_shard, not foreign.
    """
    schema = INDEPENDENT_SCHEMA if plan.schema == INDEPENDENT_SCHEMA else 2
    if (
        receipt.schema != schema
        or receipt.planner_module_observation != plan.planner_module_observation
        or receipt.plan_id != plan.plan_id
        or receipt.transport_id != plan.transport_id
        or receipt.runtime_equivalence_sha256 != plan.runtime_equivalence_sha256
        or receipt.expected_module_sha256 != plan.module_sha256
        or not 0 <= receipt.shard_id < len(plan.shards)
        or receipt.expected_count != len(plan.shards[receipt.shard_id].nodeids)
        or receipt.expected_digest != plan.shards[receipt.shard_id].node_digest
    ):
        return None, ReconciliationProblem(
            "foreign_receipt",
            receipt.shard_id,
            f"receipt does not bind to plan shard {receipt.shard_id}",
        )
    if receipt.state == "started":
        return None, ReconciliationProblem(
            "nonterminal_receipt",
            receipt.shard_id,
            f"shard {receipt.shard_id} receipt never reached a terminal state",
        )
    _assignment = plan.shards[receipt.shard_id]
    if not set(receipt.unaccounted_nodeids) <= set(_assignment.nodeids):
        return None, ReconciliationProblem(
            "foreign_receipt",
            receipt.shard_id,
            f"receipt unaccounted ids are not within shard {receipt.shard_id} roster",
        )
    if receipt.accounted_digest is not None:
        _accounted = set(_assignment.nodeids) - set(receipt.unaccounted_nodeids)
        if receipt.accounted_digest != _node_digest(sorted(_accounted)):
            return None, ReconciliationProblem(
                "foreign_receipt",
                receipt.shard_id,
                f"receipt accounted digest does not bind shard {receipt.shard_id} outcomes",
            )
    elif receipt.outcome_count > 0 and receipt.state == "incomplete":
        return None, ReconciliationProblem(
            "foreign_receipt",
            receipt.shard_id,
            f"incomplete receipt with outcomes lacks accounted digest (shard {receipt.shard_id})",
        )
    if receipt.state == "completed" and not receipt.usable_local_module_observation:
        return None, ReconciliationProblem(
            "foreign_receipt",
            receipt.shard_id,
            f"completed receipt observed module hash differs from plan shard {receipt.shard_id}",
        )
    assert receipt.public_exit_class is not None  # validated for terminal states
    return (
        ShardReceipt(
            schema=INDEPENDENT_SCHEMA if schema == INDEPENDENT_SCHEMA else 1,
            plan_id=receipt.plan_id,
            transport_id=receipt.transport_id,
            shard_id=receipt.shard_id,
            attempt_id=receipt.attempt_id,
            resource_id=receipt.resource_id,
            runtime_equivalence_sha256=receipt.runtime_equivalence_sha256,
            module_sha256=receipt.expected_module_sha256,
            state=receipt.state,
            expected_count=receipt.expected_count,
            expected_digest=receipt.expected_digest,
            outcome_count=receipt.outcome_count,
            unaccounted_count=receipt.unaccounted_count,
            unaccounted_digest=receipt.unaccounted_digest,
            public_exit_class=receipt.public_exit_class,
            worker_exit_code=receipt.worker_exit_code,
        ),
        None,
    )


def _is_owned_counters_name(state_file_name: str | None, candidate_name: str) -> bool:
    """Run-owned counters forms beside the state file.

    Mirrors file_runner's allocated forms: ``{state}.counters`` with an
    optional ``.{8 hex}`` nonce, the barrier lock ``<that>.lock``, and
    per-unit ``{state}.{sha256(unit)}.recovery-counters.jsonl`` journals.
    """
    if state_file_name is None:
        return False
    recovery_prefix = f"{state_file_name}."
    recovery_suffix = ".recovery-counters.jsonl"
    if candidate_name.startswith(recovery_prefix) and candidate_name.endswith(recovery_suffix):
        digest = candidate_name[len(recovery_prefix) : -len(recovery_suffix)]
        return len(digest) == 64 and all(char in "0123456789abcdef" for char in digest)
    name = candidate_name
    if name.endswith(".lock"):
        name = name[: -len(".lock")]
    canonical = f"{state_file_name}.counters"
    if name == canonical:
        return True
    if name.startswith(f"{canonical}."):
        nonce = name[len(canonical) + 1 :]
        return len(nonce) == 8 and all(char in "0123456789abcdef" for char in nonce)
    return False


def _is_results_tmp_name(results_file_name: str | None, candidate_name: str) -> bool:
    """Exact ``<results>.tmp-<pid>-<8hex nonce>`` residue shape.

    Tier-2 R13 F2: the completed-run stamp stages the results
    file through this sibling before rename; a kill mid-publish strands
    it beside a started receipt and --resume must not refuse the
    attempt as foreign. Near misses (non-digit pid, wrong nonce
    shape) stay foreign.
    """
    if results_file_name is None:
        return False
    prefix = f"{results_file_name}.tmp-"
    if not candidate_name.startswith(prefix):
        return False
    tail = candidate_name[len(prefix) :]
    pid, sep, nonce = tail.partition("-")
    return (
        bool(sep)
        and pid.isascii()
        and pid.isdigit()
        and len(nonce) == 8
        and all(char in "0123456789abcdef" for char in nonce)
    )


def admit_attempt_dir(
    path: Path,
    *,
    binding: ShardBinding,
    resume: bool,
    guard_file_names: Collection[str] = frozenset(),
    state_file_name: str | None = None,
    artifact_file_names: Collection[str] = frozenset(),
    results_file_name: str | None = None,
) -> str:
    """Attempt-directory admission. Returns "new" or "resume".

    Guard-first semantics: callers hold the artifact guard, then this
    check ignores exactly ``guard_file_names`` (the guard's own lock
    files for this run's paths). Terminal receipts and foreign/started
    mismatches refuse; a same-binding started receipt admits only with
    resume=True.
    """
    if not path.exists():
        return "new"
    if not path.is_dir():
        raise ShardAdmissionError(f"attempt path is not a directory: {path}")
    entries = {entry.name for entry in path.iterdir()}
    receipt_path = path / RECEIPT_FILENAME
    if receipt_path.name in entries:
        existing = load_shard_receipt(receipt_path)
        if existing.state != "started":
            raise ShardAdmissionError("terminal shard receipt already exists; refusing reopen")
        if existing.identity_tuple() != binding.identity_tuple():
            raise ShardAdmissionError("started receipt belongs to a different binding")
        # Uniform residue policy (files and directories alike): only
        # guard locks, this receipt, writer temp residue, the run's own
        # counters directories, the state file, and caller-declared
        # artifact files may exist beside a started receipt.
        _allowed = set(guard_file_names) | {RECEIPT_FILENAME} | set(artifact_file_names)
        if state_file_name is not None:
            _allowed.add(state_file_name)
            # Writer temp residue (tier-2 R12): a kill mid-publish
            # strands the exact tmp sibling of the state writer and
            # the merged report writer; both are overwritten via
            # tmp+replace on resume and never read as evidence.
            _allowed.add(state_file_name + ".tmp")
        _allowed.add("report.jsonl.tmp")
        _residue = {
            _entry.name
            for _entry in path.iterdir()
            if _entry.name not in _allowed
            and not (_entry.name.startswith(".shard-receipt-") and _entry.name.endswith(".tmp"))
            and not _is_results_tmp_name(results_file_name, _entry.name)
            and not _is_owned_counters_name(state_file_name, _entry.name)
        }
        if _residue:
            raise ShardAdmissionError(
                f"attempt directory contains foreign entries: {sorted(_residue)}"
            )
        if not resume:
            raise ShardAdmissionError(
                "started receipt exists; pass --resume to reopen this attempt"
            )
        return "resume"
    # Kill-9 writer residue: orphaned temp files from atomic publishes
    # are not foreign entries.
    _fresh_tmp_names = {"report.jsonl.tmp"}
    if state_file_name is not None:
        _fresh_tmp_names.add(state_file_name + ".tmp")
    residue_visible = {
        name
        for name in entries
        if not (name.startswith(".shard-receipt-") and name.endswith(".tmp"))
        and not _is_results_tmp_name(results_file_name, name)
        and name not in _fresh_tmp_names
    }
    residue = residue_visible - set(guard_file_names)
    if residue:
        raise ShardAdmissionError(
            f"attempt directory is not empty (foreign entries: {sorted(residue)})"
        )
    return "new"


#: Effective fields that must equal safe defaults in planned mode
#: (refuse-non-default disposition; values are compared, never echoed).
_REFUSE_NONDEFAULT: tuple[tuple[str, Any], ...] = (
    ("key_inject", "off"),
    ("wrap_key_source", "bootstrap"),
    ("wrap_key_label", None),
    ("wrap_key_handle", None),
    ("wrap_mech", None),
    ("wrap_rsa_bits", 2048),
    ("wrap_oaep_hash", "auto"),
    ("allow_external_provision", False),
    ("external_provision_cmd", None),
    ("rv_trace", False),
    ("rv_trace_compact", None),
    ("max_sessions", 1),
    ("skip_unsupported", True),
    ("timeout_operation", 30),
)


def validate_effective_options(plan: ShardPlan, effective: Mapping[str, Any]) -> None:
    """Compare effective (CLI+env+TOML resolved) options against the plan.

    Plan-bound fields must match the plan; stimulus-changing fields
    outside the plan must hold their safe defaults. PIN material is
    never part of ``effective`` here (allowed runtime input, never echoed).

    CI4-core-owned (recorded): ``isolation_policy_sha256`` recomputation
    against the closed collection policy and corpus/product-tree drift
    checks happen at worker recollection, not in this static validation.
    """
    selection = plan.selection
    bound: tuple[tuple[str, Any], ...] = (
        ("interface", plan.requested_interface),
        ("isolation", selection.isolation),
        ("destructive", selection.destructive),
        ("ckr_strict", selection.ckr_strict),
        ("match", selection.match),
        ("marker", selection.marker),
        ("category", selection.category),
        ("skip_slow", selection.skip_slow),
        ("only_slow", selection.only_slow),
        ("disabled_baseline_sha256", selection.disabled_baseline_sha256),
    )
    if plan.schema != INDEPENDENT_SCHEMA or plan.slot_selector_value is not None:
        bound = (*bound, ("slot", plan.slot_selector_value))
    if plan.schema == INDEPENDENT_SCHEMA:
        if plan.target_policy is None:
            raise ShardAdmissionError("Independent plan has no target policy")
        if plan.target_policy.intent_sha256 is not None:
            if effective.get("target_intent_sha256") != plan.target_policy.intent_sha256:
                raise ShardAdmissionError("Effective private target intent does not match plan")
    for field_name, expected in bound:
        if field_name not in effective:
            raise ShardAdmissionError(f"effective options missing required field {field_name}")
        actual = effective[field_name]
        if actual != expected:
            raise ShardAdmissionError(
                f"effective option {field_name}={actual!r} does not match plan value {expected!r}"
            )
    for field_name, expected in _REFUSE_NONDEFAULT:
        if field_name not in effective:
            raise ShardAdmissionError(f"effective options missing required field {field_name}")
        actual = effective[field_name]
        if actual != expected:
            raise ShardAdmissionError(
                f"effective option {field_name} must hold its planned-mode default"
            )
    if "wrap_key_value_present" not in effective:
        raise ShardAdmissionError("effective options missing required field wrap_key_value_present")
    if effective["wrap_key_value_present"]:
        raise ShardAdmissionError("wrap_key_value must hold its planned-mode default")


def options_digest_of(effective: Mapping[str, Any]) -> str:
    """Digest of nonsecret effective options recorded in the receipt."""
    safe = {
        str(k): v
        for k, v in sorted(effective.items())
        if not any(secret in str(k).lower() for secret in ("pin", "secret", "password"))
        and k != "wrap_key_value_present"
    }
    if effective.get("wrap_key_value_present"):
        safe["wrap_key_value_present"] = True
    payload = json.dumps(safe, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def admit_shard_binding(
    *,
    plan_path: Path,
    shard_index: int | None,
    attempt_id: str | None,
    resource_id: str | None,
    runtime_equivalence_sha256: str | None,
    effective: Mapping[str, Any],
    env: Mapping[str, str],
    testcases_root: Path | None = None,
) -> ShardBinding:
    """Static admission: pairing, IDs, plan load/verify, runtime equality,
    ambient refusal, effective-option disposition. Raises
    ShardAdmissionError (exit-2 territory) before anything is written."""
    if shard_index is None:
        raise ShardAdmissionError("--shard-plan requires --shard-index")
    for env_var in AMBIENT_REFUSED_ENV:
        if env.get(env_var):
            raise ShardAdmissionError(
                f"ambient {env_var} refused in planned mode; unset it so policy is closed"
            )
    for env_var in ("PKCS11_CHECK_RV_TRACE", "PKCS11_CHECK_RV_TRACE_COMPACT"):
        if env.get(env_var):
            raise ShardAdmissionError(
                f"ambient {env_var} refused in planned mode; unset it so policy is closed"
            )
    if attempt_id is None:
        raise ShardAdmissionError("--shard-plan requires --shard-attempt-id")
    if resource_id is None:
        raise ShardAdmissionError("--shard-plan requires --shard-resource-id")
    validate_bounded_id(attempt_id, "attempt_id")
    validate_bounded_id(resource_id, "resource_id")
    plan = load_shard_plan(plan_path, testcases_root=testcases_root)
    if runtime_equivalence_sha256 is None and (
        plan.schema != INDEPENDENT_SCHEMA or plan.runtime_equivalence_sha256 is not None
    ):
        raise ShardAdmissionError("--shard-plan requires --runtime-equivalence-sha256")
    if runtime_equivalence_sha256 is not None:
        _require_sha256(runtime_equivalence_sha256, "--runtime-equivalence-sha256")
    if runtime_equivalence_sha256 != plan.runtime_equivalence_sha256:
        raise ShardAdmissionError(
            "runtime-equivalence-sha256 does not match the plan runtime identity"
        )
    validate_effective_options(plan, effective)
    return ShardBinding(
        plan=plan,
        shard_index=shard_index,
        attempt_id=attempt_id,
        resource_id=resource_id,
        options_digest=options_digest_of(effective),
    )


def build_started_receipt(binding: ShardBinding) -> ShardReceiptV2:
    """The started row: identity only, every observed field null."""
    plan = binding.plan
    independent = plan.schema == INDEPENDENT_SCHEMA
    workers = None
    if independent:
        workers = IndependentReceiptEvidence(
            binding.worker_bindings
            or (ReceiptWorkerBinding("worker-1", plan.slot_selector_value, None),)
        )
    return ShardReceiptV2(
        schema=INDEPENDENT_SCHEMA if independent else 2,
        plan_id=plan.plan_id,
        transport_id=plan.transport_id,
        shard_id=binding.shard_id,
        attempt_id=binding.attempt_id,
        resource_id=binding.resource_id,
        runtime_equivalence_sha256=plan.runtime_equivalence_sha256,
        expected_module_sha256=plan.module_sha256,
        observed_module_sha256=None,
        state="started",
        expected_count=binding.expected_count,
        expected_digest=binding.expected_digest,
        observed_count=None,
        observed_digest=None,
        outcome_count=0,
        accounted_digest=None,
        unaccounted_count=binding.expected_count,
        unaccounted_digest=None,
        unaccounted_nodeids=(),
        artifact_sha256={key: None for key in _ARTIFACT_KEYS},
        completion_evidence="none",
        cleanup_evidence="unknown",
        terminal_reason=None,
        public_exit_class=None,
        worker_exit_code=None,
        options_digest=binding.options_digest,
        planner_module_observation=plan.planner_module_observation,
        worker_evidence=workers,
    )


def build_terminal_receipt(
    binding: ShardBinding,
    *,
    state: str,
    observed_module_sha256: str | None,
    observed_count: int | None,
    observed_digest: str | None,
    accounted_nodeids: Collection[str],
    unaccounted_nodeids: tuple[str, ...],
    artifact_sha256: Mapping[str, str | None],
    completion_evidence: str,
    cleanup_evidence: str,
    terminal_reason: str | None,
    public_exit_class: str,
    worker_exit_code: int,
    worker_evidence: IndependentReceiptEvidence | None = None,
) -> ShardReceiptV2:
    """Terminal row binding the observed roster, outcomes, and artifacts.

    Digests are derived here (accounted/unaccounted) so callers cannot
    publish a digest that disagrees with the named rosters; the
    dataclass invariants re-check every partition rule.
    """
    plan = binding.plan
    accounted = tuple(sorted(set(accounted_nodeids)))
    unaccounted = tuple(sorted(set(unaccounted_nodeids)))
    independent = plan.schema == INDEPENDENT_SCHEMA
    if independent and worker_evidence is not None:
        actual = worker_evidence.local_module
        observed = None if actual is None else actual.sha256
        if observed_module_sha256 is not None and observed_module_sha256 != observed:
            raise ShardAdmissionError(
                "Explicit local module digest conflicts with worker observation"
            )
        observed_module_sha256 = observed
    return ShardReceiptV2(
        schema=INDEPENDENT_SCHEMA if independent else 2,
        plan_id=plan.plan_id,
        transport_id=plan.transport_id,
        shard_id=binding.shard_id,
        attempt_id=binding.attempt_id,
        resource_id=binding.resource_id,
        runtime_equivalence_sha256=plan.runtime_equivalence_sha256,
        expected_module_sha256=plan.module_sha256,
        observed_module_sha256=observed_module_sha256,
        state=state,
        expected_count=binding.expected_count,
        expected_digest=binding.expected_digest,
        observed_count=observed_count,
        observed_digest=observed_digest,
        outcome_count=len(accounted),
        accounted_digest=_node_digest(accounted) if accounted else None,
        unaccounted_count=len(unaccounted),
        unaccounted_digest=_node_digest(unaccounted) if unaccounted else None,
        unaccounted_nodeids=unaccounted,
        artifact_sha256={key: artifact_sha256.get(key) for key in _ARTIFACT_KEYS},
        completion_evidence=completion_evidence,
        cleanup_evidence=cleanup_evidence,
        terminal_reason=terminal_reason,
        public_exit_class=public_exit_class,
        worker_exit_code=worker_exit_code,
        options_digest=binding.options_digest,
        planner_module_observation=plan.planner_module_observation,
        worker_evidence=worker_evidence,
    )
