"""Refusals across the independent vector wrapper's input bookends; no children."""

import json
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
from rich.console import Console

from pkcs11_check.core import independent_vector_execution as execution
from pkcs11_check.core._run_guard import run_artifact_guard
from pkcs11_check.core.file_runner import (
    IndependentFileWorker,
    IndependentRunAccounting,
    IndependentUnitDisposition,
)
from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
from pkcs11_check.core.independent_vector_evidence import VectorBatchReport
from pkcs11_check.core.local_workers import Assignment, PreparedTarget, ScheduleResult, WorkUnit
from pkcs11_check.core.shard_execution import (
    RECEIPT_FILENAME,
    ShardAdmissionError,
    build_started_receipt,
    load_shard_receipt,
    write_shard_receipt,
)
from pkcs11_check.core.worker_observations import ClientModuleObservation
from tests.test_independent_vector_scope import _Fixture
from tests.test_independent_vector_scope import scenario as scenario


@pytest.mark.parametrize("when", ["before-booking", "after-handback"])
def test_input_bookend_refusal_never_seals_vector_attempt(
    scenario: _Fixture, when: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempt = tmp_path / "attempt"
    private = attempt / "private"
    parent = private / "parent"
    for folder in (attempt, private, parent):
        folder.mkdir(mode=0o700)
    receipt = attempt / RECEIPT_FILENAME
    public = tuple(
        attempt / leaf
        for leaf in ("report.jsonl", "results.json", "outcomes.jsonl", "diagnostics.jsonl")
    )
    bookings = (ReceiptWorkerBinding("one", 0, None), ReceiptWorkerBinding("two", 1, None))
    actual = tuple(replace(booked, raw_slot_id=booked.slot_index) for booked in bookings)
    binding = replace(scenario.binding, attempt_dir=attempt, worker_bindings=bookings)
    batches = replace(scenario, binding=binding).freeze()
    workers = tuple(
        IndependentFileWorker(
            PreparedTarget(row.worker_id, f"toy-{i}", "recorded"), row.worker_id, {}, ()
        )
        for i, row in enumerate(bookings)
    )
    pinned = private / "pytest.ini"
    pinned.write_bytes(b"[pytest]\n")
    expected = b"frozen arithmetic input\n"
    governing = private / "input-observation"
    changed = b"changed arithmetic input\n"
    governing.write_bytes(changed if when == "before-booking" else expected)
    retained: dict[Path, bytes] = {}
    events: list[str] = []

    def store(path: Path, data: bytes) -> None:
        path.write_bytes(data)
        retained[path] = data

    def verify_inputs() -> None:
        events.append("verify")
        if governing.read_bytes() != expected:
            raise ShardAdmissionError(f"Fixture input changed {when}")

    def forbidden(*_args, **_kwargs):
        pytest.fail("A refused inert bookend must not spawn or publish")

    def record_runner(seen_batches, seen_workers, **kwargs):
        assert when == "after-handback" and events == ["verify"]
        assert seen_batches == batches and seen_workers == workers
        assert kwargs["vector_binding"] == binding and kwargs["private_root"] == private
        assert kwargs["pinned_ini"] == pinned
        config = kwargs["report_config"]
        assert config.jsonl_path == parent / "report.jsonl"
        assert config.output_path == parent / "results.json"
        events.append("book")
        for i, (batch, worker) in enumerate(zip(batches, workers, strict=True)):
            assignment = Assignment(WorkUnit(batch.key), i, worker.target, i)
            directory = private / f"unit-recorded-{i}"
            directory.mkdir(mode=0o700)
            verified = directory / "verified"
            verified.mkdir(mode=0o700)
            store(directory / "issue.json", json.dumps({"unit_key": batch.key}).encode())
            observed = verified / "report.jsonl"
            store(observed, b'{"$report_type":"SessionStart"}\n')
            kwargs["retain_disposition"](
                IndependentUnitDisposition(
                    assignment, batch.portable_ids, "verified", 0, "a" * 64, None
                )
            )
            kwargs["retain_vector_report"](VectorBatchReport(assignment, 0, observed))
        store(config.jsonl_path, b'{"$report_type":"SessionStart"}\n')
        store(config.output_path, b'{"summary":{"incomplete":false}}\n')
        governing.write_bytes(changed)
        events.append("handback")
        return 0, ScheduleResult(2, 2, 2, (), (), False)

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(execution, "finalize_independent_vector_attempt", forbidden)
    monkeypatch.setattr(execution, "run_independent_file_units", record_runner)
    with run_artifact_guard(*public, receipt):
        started = build_started_receipt(binding)
        write_shard_receipt(receipt, started)
        original = receipt.read_bytes()
        with pytest.raises(ShardAdmissionError, match=f"Fixture input changed {when}"):
            execution.run_guarded_independent_vector_attempt(
                binding,
                batches=batches,
                workers=workers,
                root=scenario.root,
                requested=2,
                host_limit=2,
                timeout=12,
                prepare_attestation=forbidden,
                verify_attestation=forbidden,
                bind_environment=forbidden,
                console=Console(quiet=True),
                accounting=IndependentRunAccounting("20261222T123400000000Z-p123-a1b2c3d4"),
                worker_bindings=actual,
                local_module=ClientModuleObservation(unavailable_reason="not_available"),
                resources=(),
                verify_inputs=verify_inputs,
            )
    assert receipt.read_bytes() == original and load_shard_receipt(receipt) == started
    assert not any(path.exists() for path in public)
    assert governing.read_bytes() == changed and pinned.read_bytes() == b"[pytest]\n"
    if when == "before-booking":
        assert events == ["verify"]
        assert not retained and not list(parent.iterdir()) and not list(private.glob("unit-*"))
    else:
        assert events == ["verify", "book", "handback", "verify"]
        assert len(retained) == 6 and all(
            path.read_bytes() == data for path, data in retained.items()
        )
