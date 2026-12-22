"""One fresh whole-file independent attempt, never a second layer of sharding."""

from __future__ import annotations

import os
import sys
import uuid
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

from pkcs11_check.cli._independent_test import (
    _FILES,
    _OPTIONS,
    _host_bound,
    require_independent_installation,
)
from pkcs11_check.core._run_guard import run_artifact_guard
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core.client_module import observe_client_module
from pkcs11_check.core.disabled_baseline import resolve_disabled_nodeids
from pkcs11_check.core.file_runner import (
    IndependentRunAccounting,
    IndependentUnitDisposition,
    run_independent_file_units,
)
from pkcs11_check.core.independent_attempt_publication import finalize_independent_attempt
from pkcs11_check.core.independent_ordinary import (
    bind_independent_file_workers,
    confirm_independent_file_collection,
)
from pkcs11_check.core.independent_planned_admission import (
    IndependentPlanAdmission,
    freeze_independent_plan_admission,
    verify_independent_plan_bookend,
)
from pkcs11_check.core.independent_receipt_evidence import (
    IndependentReceiptEvidence,
    ReceiptWorkerBinding,
)
from pkcs11_check.core.private_target_attestation import (
    prepare_target_attestation,
    verify_target_attestation,
)
from pkcs11_check.core.shard_execution import (
    RECEIPT_FILENAME,
    ShardBinding,
    build_started_receipt,
    build_terminal_receipt,
    write_shard_receipt,
)
from pkcs11_check.core.target_runtime import child_target_environment, require_request_module
from pkcs11_check.core.test_selection import get_testcases_root
from pkcs11_check.core.worker_config import WorkerSpec, bind_worker_environments, read_worker_config
from pkcs11_check.core.worker_observations import (
    WorkerResourceObservation,
    public_metadata_text,
    public_metadata_version,
)
from pkcs11_check.core.worker_preparation import (
    WorkerCapabilityContract,
    prepare_local_workers,
    verify_worker_capabilities,
)
from pkcs11_check.testcases.data import resolve_data_dir

if TYPE_CHECKING:
    import typer
    from rich.console import Console


@dataclass(frozen=True, slots=True)
class PlannedIndependentRequest:
    admission: IndependentPlanAdmission
    module: Path
    output: Path
    workers: tuple[WorkerSpec, ...] = field(repr=False)
    requested: int


_PLAN_OPTIONS = _OPTIONS | {
    "shard_plan",
    "shard_index",
    "shard_attempt_id",
    "shard_resource_id",
    "shard_runtime_equivalence_sha256",
}


def admit_planned_independent_test(
    ctx: typer.Context,
    binding: ShardBinding,
    *,
    config: Path,
    module: Path,
    output_file: str,
    requested: int,
) -> PlannedIndependentRequest:
    if sys.platform != "linux" or type(requested) is not int or requested < 1:
        raise ValueError("Independent public-file attempts need Linux and a positive width")
    for key in ctx.params.keys() - _PLAN_OPTIONS:
        source = ctx.get_parameter_source(key)
        if source is not None and source.name != "DEFAULT":
            raise ValueError("Independent planned workers cannot change other run settings")
    if os.path.lexists("pkcs11_check.toml") or any(
        key.upper().startswith(("P11TEST_", "PKCS11_CHECK_"))
        and key.upper() != "PKCS11_CHECK_DATA_DIR"
        for key in os.environ
    ):
        raise ValueError(
            "Independent planned workers refuse global test settings or a run-wide selector"
        )
    require_independent_installation()
    disabled, _ = resolve_disabled_nodeids(disabled_tests_file=None)
    if disabled:
        raise ValueError("Independent public pilot cannot bypass an active disabled baseline")
    output = Path(output_file).absolute()
    parent = output.parent
    if (
        output.name != "results.json"
        or os.path.lexists(parent)
        or not parent.parent.is_dir()
        or parent.parent.resolve(strict=True) != parent.parent
    ):
        raise ValueError("Independent attempts need results.json in a fresh direct directory")
    module = module.resolve(strict=True)
    if not module.is_file():
        raise ValueError("One external provider module file is required")
    workers = read_worker_config(config)
    if any(worker.pin_env is not None or worker.so_pin_env is not None for worker in workers):
        raise ValueError("The independent public pilot does not take PIN references")
    admitted = freeze_independent_plan_admission(
        binding,
        get_testcases_root(),
        Path(__file__).resolve().parents[1],
        resolve_data_dir().resolve(),
        public_files=_FILES,
    )
    return PlannedIndependentRequest(admitted, module, output, workers, requested)


def _publish_preparation_refusal(binding: ShardBinding, receipt: Path) -> int:
    refusal = build_terminal_receipt(
        binding,
        state="incomplete",
        observed_module_sha256=None,
        observed_count=None,
        observed_digest=None,
        accounted_nodeids=(),
        unaccounted_nodeids=tuple(sorted(binding.assignment.nodeids)),
        artifact_sha256={},
        completion_evidence="none",
        cleanup_evidence="unknown",
        terminal_reason="preparation_refused",
        public_exit_class="harness_or_config",
        worker_exit_code=2,
        worker_evidence=IndependentReceiptEvidence(binding.worker_bindings),
    )
    write_shard_receipt(receipt, refusal)
    return 2


def run_planned_independent_test(request: PlannedIndependentRequest, console: Console) -> int:
    from pkcs11_check.cli.test_cmd import _new_run_id

    admission = request.admission
    verify_independent_plan_bookend(admission)
    directory = request.output.parent
    receipt = directory / RECEIPT_FILENAME
    public_report = directory / "report.jsonl"
    binding = replace(
        admission.binding,
        attempt_dir=directory,
        worker_bindings=tuple(
            ReceiptWorkerBinding(worker.id, worker.selector.slot, None)
            for worker in request.workers
        ),
    )
    started = build_started_receipt(binding)
    directory.mkdir(mode=0o700)
    with run_artifact_guard(
        receipt,
        request.output,
        public_report,
        directory / "outcomes.jsonl",
        directory / "diagnostics.jsonl",
    ):
        write_shard_receipt(receipt, started)
        private = directory / "private"
        discovery = private / "targets"
        counts = private / "counters"
        records = private / "parent"
        pinned_ini = private / "pytest.ini"
        try:
            private.mkdir(mode=0o700)
            for path in (discovery, counts, records):
                path.mkdir(mode=0o700)
            with pinned_ini.open("xb") as ini:
                ini.write(b"[pytest]\n")
            module_open = observe_client_module(request.module)
            if module_open.unavailable_reason not in (None, "unreadable"):
                raise ValueError("Unstable local client module")
            configured = bind_worker_environments(
                request.workers, baseline=os.environ, source_env={}
            )
            prepared = prepare_local_workers(
                request.module, binding.plan.requested_interface, configured, discovery, timeout=120
            )
            verify_worker_capabilities(
                tuple(entry.manifest for entry in prepared),
                expected=WorkerCapabilityContract(
                    binding.plan.capability_identity, admission.expected_flags
                ),
            )
            workers = bind_independent_file_workers(
                prepared,
                request.module,
                binding.plan.requested_interface,
                ("--timeout", "180", "-q", "--tb=short", "--no-header"),
                generation=uuid.uuid4().hex,
                pinned_ini=pinned_ini,
                collection_root=admission.root,
            )
            workers = tuple(
                replace(
                    worker,
                    environment=MappingProxyType(
                        {**worker.environment, "PKCS11_CHECK_DATA_DIR": str(admission.data)}
                    ),
                )
                for worker in workers
            )

            units = confirm_independent_file_collection(
                admission.root,
                admission.files,
                workers,
                bind_environment=lambda env, target: child_target_environment(env, binding=target),
                collection_timeout=120,
            )
            observed = tuple(sorted(nodeid for unit in units for nodeid in unit.portable_ids))
            if observed != tuple(sorted(binding.assignment.nodeids)):
                raise ValueError("Independent worker collection differs from the assignment")
            verify_independent_plan_bookend(admission)
        except (OSError, RuntimeError, TypeError, ValueError):
            return _publish_preparation_refusal(binding, receipt)

        dispositions: list[IndependentUnitDisposition] = []
        report = IsolatedReportConfig(
            "json", records / "results.json", jsonl_path=records / "report.jsonl"
        )
        code, schedule = run_independent_file_units(
            units,
            workers,
            collection_root=admission.root,
            private_root=private,
            state_file=private / "state.json",
            report_config=report,
            requested=request.requested,
            host_limit=_host_bound(),
            timeout=180,
            prepare_attestation=prepare_target_attestation,
            verify_attestation=verify_target_attestation,
            bind_environment=lambda env, target: child_target_environment(env, binding=target),
            console=console,
            accounting=IndependentRunAccounting(_new_run_id(), counts),
            retain_disposition=dispositions.append,
            pinned_ini=pinned_ini,
        )

        # A failed closing identity leaves only the original started receipt
        # and private evidence. A caller cannot turn invalid inputs into salvage.
        verify_independent_plan_bookend(admission)
        for worker in workers:
            require_request_module(
                worker.binding[0], request.module, binding.plan.requested_interface
            )
        module_close = observe_client_module(request.module)
        if (
            module_close.unavailable_reason not in (None, "unreadable")
            or module_open != module_close
        ):
            raise ValueError("Local client module changed during the independent attempt")
        worker_bindings = tuple(
            ReceiptWorkerBinding(
                worker.alias, worker.binding[1].slot_index, worker.binding[1].raw_id
            )
            for worker in prepared
        )
        resources = tuple(
            WorkerResourceObservation(
                worker.alias,
                binding.attempt_id,
                interface=worker.manifest.interface_version,
                slot_index=worker.binding[1].slot_index,
                raw_slot_id=worker.binding[1].raw_id,
                token_model=public_metadata_text(worker.manifest.local_token_model, max_bytes=16),
                token_firmware=public_metadata_version(worker.manifest.local_token_firmware),
            )
            for worker in prepared
        )

        cleanup: Literal["verified", "unknown"] = (
            "verified"
            if len(dispositions) == len(units)
            and all(row.status == "verified" for row in dispositions)
            else "unknown"
        )
        completed = finalize_independent_attempt(
            binding,
            units=units,
            prepared_targets=tuple(worker.target for worker in workers),
            worker_bindings=worker_bindings,
            local_module=module_close,
            resources=resources,
            dispositions=tuple(dispositions),
            observed_nodeids=observed,
            stock_exit_code=code,
            cleanup_evidence=cleanup,
            source_dir=records,
        )
        console.print(
            f"Independent workers: requested {schedule.requested}, admitted {schedule.admitted}, "
            f"peak {schedule.peak} in flight (scheduler observation)."
        )
        assert completed.worker_exit_code is not None
        return completed.worker_exit_code
