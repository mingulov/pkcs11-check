"""One private vector attempt from a frozen roster to a guarded terminal receipt."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pkcs11_check.core.file_runner import IsolatedReportConfig, run_independent_file_units
from pkcs11_check.core.independent_attempt_publication import finalize_independent_vector_attempt
from pkcs11_check.core.local_workers import WorkUnit
from pkcs11_check.core.shard_execution import ShardAdmissionError

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from pathlib import Path

    from rich.console import Console

    from pkcs11_check.core.file_runner import (
        IndependentFileWorker,
        IndependentRunAccounting,
        IndependentUnitDisposition,
        _AttestationTicket,
    )
    from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
    from pkcs11_check.core.independent_vector_evidence import VectorBatchReport
    from pkcs11_check.core.independent_vector_scope import IndependentVectorBatch
    from pkcs11_check.core.local_workers import ScheduleResult, WorkerStop
    from pkcs11_check.core.shard_execution import ShardBinding, ShardReceiptV2
    from pkcs11_check.core.worker_observations import (
        ClientModuleObservation,
        WorkerResourceObservation,
    )


@dataclass(frozen=True, slots=True)
class IndependentVectorResult:
    exit_code: int
    schedule: ScheduleResult
    receipt: ShardReceiptV2


def run_guarded_independent_vector_attempt[Binding, Ticket: _AttestationTicket](
    binding: ShardBinding,
    *,
    batches: tuple[IndependentVectorBatch, ...],
    workers: tuple[IndependentFileWorker[Binding], ...],
    root: Path,
    requested: int,
    host_limit: int | None,
    timeout: int,
    prepare_attestation: Callable[[Path, Binding], Ticket],
    verify_attestation: Callable[[Ticket], str],
    bind_environment: Callable[[Mapping[str, str], Binding], Mapping[str, str]],
    console: Console,
    accounting: IndependentRunAccounting,
    worker_bindings: tuple[ReceiptWorkerBinding, ...],
    local_module: ClientModuleObservation | None,
    resources: tuple[WorkerResourceObservation, ...],
    verify_inputs: Callable[[], None],
    stop: WorkerStop | None = None,
) -> IndependentVectorResult:
    """Run one frozen assignment, not a public provider-admission entry point.

    The caller holds the stock attempt/artifact guards across the original
    started receipt and this call, and owns the already authorized collection
    roster, targets, private directories, and pinned configuration.
    ``verify_inputs`` must refuse if governing input facts no longer hold.
    No terminal receipt or canonical publication follows a refusal.
    """
    if binding.attempt_dir is None:
        raise ShardAdmissionError("Expected an owned independent vector attempt")
    private = binding.attempt_dir / "private"
    parent = private / "parent"
    dispositions: list[IndependentUnitDisposition] = []
    reports: list[VectorBatchReport] = []
    verify_inputs()
    code, schedule = run_independent_file_units(
        batches,
        workers,
        collection_root=root,
        private_root=private,
        state_file=private / "state.json",
        report_config=IsolatedReportConfig(
            "json", parent / "results.json", parent / "report.jsonl"
        ),
        requested=requested,
        host_limit=host_limit,
        timeout=timeout,
        prepare_attestation=prepare_attestation,
        verify_attestation=verify_attestation,
        bind_environment=bind_environment,
        console=console,
        stop=stop,
        retain_disposition=dispositions.append,
        accounting=accounting,
        pinned_ini=private / "pytest.ini",
        vector_binding=binding,
        retain_vector_report=reports.append,
    )
    verify_inputs()
    cleanup_verified = (
        not schedule.stopped
        and not schedule.unissued
        and not schedule.quarantined
        and len(dispositions) == len(batches)
        and all(row.status == "verified" for row in dispositions)
    )
    receipt = finalize_independent_vector_attempt(
        binding,
        batches=batches,
        reports=tuple(reports),
        root=root,
        scheduled=tuple(WorkUnit(batch.key) for batch in batches),
        prepared_targets=tuple(worker.target for worker in workers),
        worker_bindings=worker_bindings,
        local_module=local_module,
        resources=resources,
        dispositions=tuple(dispositions),
        observed_nodeids=tuple(node for batch in batches for node in batch.portable_ids),
        stock_exit_code=code,
        cleanup_evidence="verified" if cleanup_verified else "unknown",
        source_dir=parent,
    )
    return IndependentVectorResult(code, schedule, receipt)
