"""Publish closed independent-worker evidence through stock shard receipts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import ExitStack
from itertools import chain
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from pkcs11_check.core.independent_attempt import (
    IndependentAttemptProjection,
    project_independent_attempt,
    read_independent_outcomes,
)
from pkcs11_check.core.merge import _assigned_report_owner, _unusable_summary_reason
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.report_log import map_teardown_finalize_outcome
from pkcs11_check.core.run_metrics import (
    MERGE_FAILURE_OUTCOMES,
    RESULT_OUTCOME_KEYS,
    compute_child_subprocess_counts,
)
from pkcs11_check.core.shard_execution import (
    RECEIPT_FILENAME,
    RESULTS_FILENAME,
    ShardAdmissionError,
    ShardBinding,
    ShardReceiptV2,
    build_started_receipt,
    build_terminal_receipt,
    load_shard_receipt,
    shard_file_sha256,
    write_shard_receipt,
)
from pkcs11_check.core.shard_plan import INDEPENDENT_SCHEMA, _node_digest, _strict_parse_json

if TYPE_CHECKING:
    from pkcs11_check.core.file_runner import IndependentFileUnit, IndependentUnitDisposition
    from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
    from pkcs11_check.core.independent_vector_evidence import (
        ReconciledVectorBatches,
        VectorBatchReport,
    )
    from pkcs11_check.core.independent_vector_scope import IndependentVectorBatch
    from pkcs11_check.core.local_workers import PreparedTarget, WorkUnit
    from pkcs11_check.core.worker_observations import (
        ClientModuleObservation,
        WorkerResourceObservation,
    )

_ARTIFACTS = {
    "report": "report.jsonl",
    "results": RESULTS_FILENAME,
    "outcomes": "outcomes.jsonl",
    "diagnostics": "diagnostics.jsonl",
}
_EXIT_CLASSES = ("clean", "finding_or_incomplete", "harness_or_config", "module_unloadable")
_HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)
_BAD_CUSTODY = "Cannot validate retained vector report custody"
_CUSTODY_JSON_MAX_BYTES = 4096


def _regular_exists(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ShardAdmissionError("Independent attempt requires its own regular artifacts")
    return True


def _private_parent(owned_attempt: Path, source: Path) -> None:
    if os.name != "posix" or source != owned_attempt / "private" / "parent":
        raise ShardAdmissionError("Expected the invocation-owned private parent directory")
    for path in (source.parent, source):
        mode = path.lstat()
        if (
            path.resolve(strict=True) != path
            or not stat.S_ISDIR(mode.st_mode)
            or mode.st_uid != os.getuid()
            or mode.st_mode & 0o077
        ):
            raise ShardAdmissionError("Independent source directory is not owned and private")


def _retained_vector_file(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
        raise ShardAdmissionError(_BAD_CUSTODY)


def _retained_vector_json(path: Path) -> dict[str, Any]:
    _retained_vector_file(path)
    with path.open("rb") as stream:
        raw = stream.read(_CUSTODY_JSON_MAX_BYTES + 1)
    if len(raw) > _CUSTODY_JSON_MAX_BYTES:
        raise ShardAdmissionError(_BAD_CUSTODY)
    value = _strict_parse_json(raw, "retained vector ticket")
    if not isinstance(value, dict):
        raise ShardAdmissionError(_BAD_CUSTODY)
    return value


def _retained_vector_bookend(
    private: Path,
    reports: tuple[VectorBatchReport, ...],
    dispositions: tuple[IndependentUnitDisposition, ...],
) -> dict[Path, str]:
    """Bind each verified report to the owning parent issue and retained byte seal."""
    booked = [item for item in dispositions if item.status == "verified"]
    by_issue = {item.assignment.issue_order: item for item in booked}
    if len(by_issue) != len(booked) or len(reports) != len(booked):
        raise ShardAdmissionError(_BAD_CUSTODY)
    sealed: dict[Path, str] = {}
    seen_issues: set[int] = set()
    for report in reports:
        assignment = report.assignment
        issue_order, unit_index = assignment.issue_order, assignment.unit_index
        observed = by_issue.get(issue_order)
        path = report.records
        if (
            type(issue_order) is not int
            or type(unit_index) is not int
            or issue_order in seen_issues
            or observed is None
            or observed.assignment != assignment
            or type(report.raw_code) is not int
            or report.raw_code not in (0, 1)
            or type(observed.raw_code) is not int
            or observed.raw_code != report.raw_code
            or not isinstance(path, Path)
            or not path.is_absolute()
            or path in sealed
        ):
            raise ShardAdmissionError(_BAD_CUSTODY)
        unit_dir = path.parent.parent
        if (
            path.name != "report.jsonl"
            or path.parent.name != "verified"
            or unit_dir.parent != private
            or not unit_dir.name.startswith("unit-")
            or unit_dir.name == "unit-"
        ):
            raise ShardAdmissionError(_BAD_CUSTODY)
        target_digest = observed.target_observation_sha256
        if not isinstance(target_digest, str) or _HEX.fullmatch(target_digest) is None:
            raise ShardAdmissionError(_BAD_CUSTODY)
        try:
            for directory in (private, unit_dir, path.parent):
                info = directory.lstat()
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_mode & 0o077
                ):
                    raise ShardAdmissionError(_BAD_CUSTODY)
            if path.resolve(strict=True) != path:
                raise ShardAdmissionError(_BAD_CUSTODY)
            _retained_vector_file(path)
            issue = _retained_vector_json(unit_dir / "issue.json")
            verdict = _retained_vector_json(unit_dir / "verdict.json")
            if (
                type(issue.get("issue")) is not int
                or type(issue.get("unit")) is not int
                or issue
                != {
                    "issue": issue_order,
                    "unit": unit_index,
                    "worker": assignment.target.alias,
                    "unit_key": assignment.unit.key,
                }
            ):
                raise ShardAdmissionError(_BAD_CUSTODY)
            digest = verdict.get("report_sha256")
            if (
                not isinstance(digest, str)
                or _HEX.fullmatch(digest) is None
                or type(verdict.get("raw_code")) is not int
                or verdict
                != {
                    "status": "verified",
                    "raw_code": report.raw_code,
                    "reason": None,
                    "target_observation_sha256": target_digest,
                    "report_sha256": digest,
                }
                or shard_file_sha256(path) != digest
            ):
                raise ShardAdmissionError(_BAD_CUSTODY)
        except (OSError, ValueError, RecursionError, RuntimeError):
            raise ShardAdmissionError(_BAD_CUSTODY) from None
        seen_issues.add(issue_order)
        sealed[path] = digest
    return sealed


def _binary_chunks(path: Path) -> Iterator[bytes]:
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            yield chunk


def _report_input(
    path: Path,
    observe: Callable[[bytes], None],
    *,
    aliases: Mapping[str, str],
    assigned: frozenset[str],
    diagnostics: Counter[tuple[str, str]],
) -> Iterator[Mapping[str, Any]]:
    """Read the exact stock raw bytes; diagnostics never carry a case vote."""
    with path.open("rb") as stream:
        for line in stream:
            observe(line)
            if not line.strip():
                continue
            row = _strict_parse_json(line, "canonical independent report")
            if not isinstance(row, dict):
                raise ShardAdmissionError("Canonical independent report record is not an object")
            kind = row.get("$report_type")
            if kind == "TestReport" and isinstance(node := row.get("nodeid"), str):
                # The stock reducer already checks exact aliases and scope.
                # Separately require the unchanged report to name the same
                # portable owner when read by strict planned merge.
                if (portable := aliases.get(normalize_nodeid(node))) is not None and (
                    _assigned_report_owner(node, assigned) != portable
                ):
                    raise ShardAdmissionError(
                        "Canonical case spelling cannot be merged as assigned"
                    )
            elif kind == "HarnessError":
                diagnostics["harness", "error"] += 1
            elif kind == "CollectReport" and row.get("outcome") == "failed":
                diagnostics["collection", "error"] += 1
            elif kind == "TeardownFinalize" and (failure := map_teardown_finalize_outcome(row)):
                diagnostics["lifecycle", failure] += 1
            yield row


def _results_summary(
    payload: Any, *, votes: Mapping[str, str], diagnostics: Counter[tuple[str, str]]
) -> bool:
    if not isinstance(payload, dict) or "independent_worker_units" in payload:
        raise ShardAdmissionError("Expected the original stock independent results")
    units = payload.get("units")
    summary = payload.get("summary")
    if (
        not isinstance(units, list)
        or any(not isinstance(unit, dict) for unit in units)
        or not isinstance(summary, dict)
        or type(summary.get("incomplete")) is not bool
        or "total" not in summary
        or _unusable_summary_reason(summary, units) is not None
    ):
        raise ShardAdmissionError("Canonical independent summary is not a closed stock result")
    for field, value in summary.items():
        if field != "incomplete" and (
            type(value) is not int
            or value < 0
            or (
                value
                and field not in RESULT_OUTCOME_KEYS
                and field not in {"total", "child_crash", "child_timeout"}
            )
        ):
            raise ShardAdmissionError("Invalid independent summary counter")
    child_counts = compute_child_subprocess_counts(units)
    if any(
        field in summary and summary[field] != observed
        for field, observed in zip(("child_crash", "child_timeout"), child_counts, strict=True)
    ):
        raise ShardAdmissionError("Independent child counts contradict retained units")
    counted = Counter(votes.values())
    for (_kind, outcome), count in diagnostics.items():
        counted[outcome] += count
    if any(summary.get(name, 0) != counted[name] for name in RESULT_OUTCOME_KEYS):
        raise ShardAdmissionError("Canonical independent summary contradicts verified evidence")
    return not summary["incomplete"]


def _jsonl(records: Iterable[Mapping[str, Any]]) -> Iterator[bytes]:
    for row in records:
        yield (
            json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode()


def _stage(directory: Path, chunks: Iterable[bytes], scope: ExitStack) -> tuple[Path, str]:
    fd, filename = tempfile.mkstemp(
        prefix=".shard-receipt-independent-", suffix=".tmp", dir=directory
    )
    path = Path(filename)
    scope.callback(path.unlink, missing_ok=True)
    digest = hashlib.sha256()
    with os.fdopen(fd, "wb") as stream:
        for chunk in chunks:
            digest.update(chunk)
            stream.write(chunk)
        stream.flush()
        os.fsync(stream.fileno())
    return path, digest.hexdigest()


def finalize_independent_attempt(
    binding: ShardBinding,
    *,
    units: tuple[IndependentFileUnit, ...],
    prepared_targets: tuple[PreparedTarget, ...],
    worker_bindings: tuple[ReceiptWorkerBinding, ...],
    local_module: ClientModuleObservation | None,
    resources: tuple[WorkerResourceObservation, ...],
    dispositions: tuple[IndependentUnitDisposition, ...],
    observed_nodeids: tuple[str, ...] | None,
    stock_exit_code: int,
    cleanup_evidence: Literal["verified", "unknown", "failed"],
    source_dir: Path | None = None,
) -> ShardReceiptV2:
    """Finalize a fresh guarded v3 attempt with closed parent-owned inputs.

    The caller holds the stock attempt and artifact guards throughout and
    supplies actual collection, worker and cleanup observations. No child
    files, resumed generations, legacy/vector plans or path overrides are
    admitted. If supplied, source_dir is this attempt's owned private parent
    generation; its original report and results are never moved or rewritten.
    A fault before the stock terminal replace leaves the started
    receipt authoritative; any staged/published sidecars are then unbound.
    """

    def read_report(
        records: Iterable[Mapping[str, Any]],
    ) -> tuple[Mapping[str, str], None]:
        return read_independent_outcomes(records, units=units, dispositions=dispositions), None

    def project(votes: Mapping[str, str], _source_evidence: None) -> IndependentAttemptProjection:
        return project_independent_attempt(
            binding,
            units=units,
            prepared_targets=prepared_targets,
            worker_bindings=worker_bindings,
            local_module=local_module,
            resources=resources,
            dispositions=dispositions,
            outcome_by_node=votes,
        )

    return _finalize_guarded_independent_attempt(
        binding,
        units=units,
        dispositions=dispositions,
        observed_nodeids=observed_nodeids,
        stock_exit_code=stock_exit_code,
        cleanup_evidence=cleanup_evidence,
        source_dir=source_dir,
        local_module=local_module,
        vector=False,
        read_report=read_report,
        project=project,
    )


def finalize_independent_vector_attempt(
    binding: ShardBinding,
    *,
    batches: tuple[IndependentVectorBatch, ...],
    reports: tuple[VectorBatchReport, ...],
    root: Path,
    scheduled: tuple[WorkUnit, ...],
    prepared_targets: tuple[PreparedTarget, ...],
    worker_bindings: tuple[ReceiptWorkerBinding, ...],
    local_module: ClientModuleObservation | None,
    resources: tuple[WorkerResourceObservation, ...],
    dispositions: tuple[IndependentUnitDisposition, ...],
    observed_nodeids: tuple[str, ...] | None,
    stock_exit_code: int,
    cleanup_evidence: Literal["verified", "unknown", "failed"],
    source_dir: Path,
) -> ShardReceiptV2:
    """Seal one guarded V3 vector attempt from a closed private parent generation.

    The caller holds the stock guards and owns the retained private reports,
    closure evidence, and exact scheduled bindings. Only the original owned
    path with its stock issue, verdict and byte digest can supply a report.
    Both the original batch
    evidence and the unmodified stock canonical stream must independently
    support the same votes, scopes and typed effects before any publication.
    """
    from pkcs11_check.core.independent_vector_evidence import (
        project_independent_vector_attempt,
        read_independent_vector_canonical,
    )

    retained: dict[Path, str] | None = None

    def read_report(
        records: Iterable[Mapping[str, Any]],
    ) -> tuple[Mapping[str, str], ReconciledVectorBatches]:
        nonlocal retained
        retained = _retained_vector_bookend(source_dir.parent, reports, dispositions)
        canonical = read_independent_vector_canonical(
            records, binding=binding, batches=batches, root=root, dispositions=dispositions
        )
        return canonical.outcomes, canonical

    def project(
        votes: Mapping[str, str], canonical: ReconciledVectorBatches | None
    ) -> IndependentAttemptProjection:
        before = retained
        if before is None:
            before = _retained_vector_bookend(source_dir.parent, reports, dispositions)
        original, projection = project_independent_vector_attempt(
            binding,
            batches,
            reports,
            root=root,
            scheduled=scheduled,
            prepared_targets=prepared_targets,
            worker_bindings=worker_bindings,
            local_module=local_module,
            resources=resources,
            dispositions=dispositions,
        )
        if _retained_vector_bookend(source_dir.parent, reports, dispositions) != before:
            raise ShardAdmissionError("The retained vector report changed during reconciliation")
        if original.outcomes != votes or (canonical is not None and canonical != original):
            raise ShardAdmissionError(
                "Canonical vector evidence disagrees with verified batch reports"
            )
        return projection

    return _finalize_guarded_independent_attempt(
        binding,
        units=batches,
        dispositions=dispositions,
        observed_nodeids=observed_nodeids,
        stock_exit_code=stock_exit_code,
        cleanup_evidence=cleanup_evidence,
        source_dir=source_dir,
        local_module=local_module,
        vector=True,
        read_report=read_report,
        project=project,
    )


def _finalize_guarded_independent_attempt[Evidence](
    binding: ShardBinding,
    *,
    units: tuple[IndependentFileUnit | IndependentVectorBatch, ...],
    dispositions: tuple[IndependentUnitDisposition, ...],
    observed_nodeids: tuple[str, ...] | None,
    stock_exit_code: int,
    cleanup_evidence: Literal["verified", "unknown", "failed"],
    source_dir: Path | None,
    local_module: ClientModuleObservation | None,
    vector: bool,
    read_report: Callable[[Iterable[Mapping[str, Any]]], tuple[Mapping[str, str], Evidence]],
    project: Callable[[Mapping[str, str], Evidence | None], IndependentAttemptProjection],
) -> ShardReceiptV2:
    """Share the exact source capture, ledger staging and terminal-last write."""
    directory = binding.attempt_dir
    if (
        binding.plan.schema != INDEPENDENT_SCHEMA
        or bool(binding.plan.vector_files) is not vector
        or (vector and source_dir is None)
        or directory is None
        or not directory.is_absolute()
        or directory.resolve(strict=True) != directory
        or not directory.is_dir()
    ):
        kind = "vector" if vector else "ordinary"
        raise ShardAdmissionError(f"Expected a guarded {kind} independent attempt directory")
    receipt_path = directory / RECEIPT_FILENAME
    if not _regular_exists(receipt_path) or load_shard_receipt(
        receipt_path
    ) != build_started_receipt(binding):
        raise ShardAdmissionError("Expected the exact started independent attempt receipt")
    if type(stock_exit_code) is not int or not 0 <= stock_exit_code < len(_EXIT_CLASSES):
        raise ShardAdmissionError("Missing or unknown independent parent exit disposition")
    if cleanup_evidence not in ("verified", "unknown", "failed") or (
        cleanup_evidence == "verified" and any(d.status == "unconfirmed" for d in dispositions)
    ):
        raise ShardAdmissionError("Independent cleanup has not been verified")
    assigned = frozenset(binding.assignment.nodeids)
    if observed_nodeids is not None and (
        type(observed_nodeids) is not tuple
        or len(observed_nodeids) != len(assigned)
        or any(not isinstance(node, str) for node in observed_nodeids)
        or frozenset(observed_nodeids) != assigned
    ):
        raise ShardAdmissionError("Observed independent roster differs from the assignment")
    if observed_nodeids is None and any(d.status == "verified" for d in dispositions):
        raise ShardAdmissionError("Verified handback requires the observed collection roster")

    paths = {kind: directory / filename for kind, filename in _ARTIFACTS.items()}
    for key in ("outcomes", "diagnostics"):
        if _regular_exists(paths[key]):
            raise ShardAdmissionError("Independent attempt ledgers already exist")
    source_paths = paths
    if source_dir is not None:
        _private_parent(directory, source_dir)
        for key in ("report", "results"):
            if _regular_exists(paths[key]):
                raise ShardAdmissionError("Public independent output already exists")
        source_paths = {key: source_dir / _ARTIFACTS[key] for key in ("report", "results")}
    report_exists = _regular_exists(source_paths["report"])
    results_exists = _regular_exists(source_paths["results"])
    if report_exists != results_exists:
        raise ShardAdmissionError("Canonical independent generation is missing a source artifact")

    hashes: dict[str, str | None] = dict.fromkeys(paths)
    votes: Mapping[str, str] = {}
    source_evidence: Evidence | None = None
    diagnostics: Counter[tuple[str, str]] = Counter()
    summary_complete = False
    original_results_sha = None
    payload: dict[str, Any] = {}
    if report_exists:
        aliases = {
            normalize_nodeid(alias): portable
            for unit in units
            for display, portable in zip(unit.display_ids, unit.portable_ids, strict=True)
            for alias in (display, f"{unit.source.as_posix()}::{display.partition('::')[2]}")
        }
        digest = hashlib.sha256()
        votes, source_evidence = read_report(
            _report_input(
                source_paths["report"],
                digest.update,
                aliases=aliases,
                assigned=assigned,
                diagnostics=diagnostics,
            )
        )
        hashes["report"] = digest.hexdigest()
        original_results = source_paths["results"].read_bytes()
        original_results_sha = hashlib.sha256(original_results).hexdigest()
        payload = _strict_parse_json(original_results, "canonical independent results")
        del original_results
        summary_complete = _results_summary(payload, votes=votes, diagnostics=diagnostics)
    elif any(d.status == "verified" for d in dispositions):
        raise ShardAdmissionError("Verified independent handback lacks its canonical generation")

    projection = project(votes, source_evidence)
    finding = any(value in MERGE_FAILURE_OUTCOMES for value in votes.values())
    complete_shape = (
        summary_complete
        and not projection.unaccounted_nodeids
        and not diagnostics
        and cleanup_evidence == "verified"
        and local_module is not None
        and local_module.unavailable_reason != "changed_during_read"
    )
    if stock_exit_code == 0 and (not complete_shape or finding):
        raise ShardAdmissionError("Clean independent exit contradicts retained evidence")
    if stock_exit_code == 1 and complete_shape and not finding:
        raise ShardAdmissionError("Finding exit lacks a verified independent outcome")
    completed = complete_shape and stock_exit_code in (0, 1)
    reason = (
        "module_unloadable"
        if stock_exit_code == 3
        else "harness_error"
        if stock_exit_code == 2
        else "cleanup_failed"
        if cleanup_evidence == "failed"
        else "incomplete_evidence"
    )
    with ExitStack() as staged:
        pending: dict[str, Path] = {}
        if report_exists:
            payload["independent_worker_units"] = projection.independent_worker_units
            encoder = json.JSONEncoder(indent=2, ensure_ascii=False, allow_nan=False)
            result_chunks = chain(
                (chunk.encode("utf-8") for chunk in encoder.iterencode(payload)), (b"\n",)
            )
            outcome_chunks = _jsonl({"nodeid": n, "outcome": v} for n, v in votes.items())
            diag_chunks = _jsonl(
                {"kind": kind, "outcome": outcome, "count": count, "nodeid": None}
                for (kind, outcome), count in sorted(diagnostics.items())
            )
            for key, chunks in (
                ("outcomes", outcome_chunks),
                ("diagnostics", diag_chunks),
                ("results", result_chunks),
            ):
                pending[key], hashes[key] = _stage(directory, chunks, staged)

        if report_exists and source_dir is not None:
            pending["report"], report_sha = _stage(
                directory, _binary_chunks(source_paths["report"]), staged
            )
            if report_sha != hashes["report"]:
                raise ShardAdmissionError("Private independent report changed during staging")

        terminal = build_terminal_receipt(
            binding,
            state="completed" if completed else "incomplete",
            observed_module_sha256=None,
            observed_count=None if observed_nodeids is None else len(observed_nodeids),
            observed_digest=None if observed_nodeids is None else _node_digest(observed_nodeids),
            accounted_nodeids=votes.keys(),
            unaccounted_nodeids=projection.unaccounted_nodeids,
            artifact_sha256=hashes,
            completion_evidence="complete" if completed else "prefix" if votes else "none",
            cleanup_evidence=cleanup_evidence,
            terminal_reason=None if completed else reason,
            public_exit_class=_EXIT_CLASSES[stock_exit_code],
            worker_exit_code=stock_exit_code,
            worker_evidence=projection.worker_evidence,
        )
        if pending:
            if shard_file_sha256(source_paths["results"]) != original_results_sha:
                raise ShardAdmissionError("Stock independent results changed during publication")
            if source_dir is not None and (
                not _regular_exists(source_paths["report"])
                or shard_file_sha256(source_paths["report"]) != hashes["report"]
                or any(_regular_exists(path) for path in paths.values())
            ):
                raise ShardAdmissionError(
                    "Private independent generation changed before publication"
                )
            for key, scratch in pending.items():
                os.replace(scratch, paths[key])
            if any(
                not _regular_exists(path) or shard_file_sha256(path) != hashes[key]
                for key, path in paths.items()
            ):
                raise ShardAdmissionError(
                    "Independent attempt generation changed during publication"
                )
        write_shard_receipt(receipt_path, terminal)
    return terminal
