"""Same-source vector children with exact batch scopes and privately owned counters."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path

import pytest
from rich.console import Console

from pkcs11_check import provenance
from pkcs11_check.core import file_runner as runner
from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
from pkcs11_check.core.independent_vector_evidence import read_independent_vector_canonical
from pkcs11_check.core.local_workers import PreparedTarget
from pkcs11_check.core.shard_execution import (
    ALLOWED_NODEIDS_ENV,
    RECEIPT_FILENAME,
    build_started_receipt,
    write_shard_receipt,
)
from pkcs11_check.core.vector_coverage import EVIDENCE
from pkcs11_check.core.vector_partition import vector_id
from tests.test_independent_vector_scope import _Fixture, scenario

vector_scenario = scenario


@dataclass(frozen=True)
class _RecordedTarget:
    path: Path
    alias: str

    def environment(self) -> dict[str, str]:
        return {"SYNTHETIC_ATTESTATION": str(self.path)}


def _seal(ticket: _RecordedTarget) -> str:
    data = ticket.path.read_bytes()
    if data != ticket.alias.encode("ascii"):
        raise ValueError("Synthetic record is not owned by its booked target")
    return hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize(
    "mode", ["verified", "foreign-cleanup", "missing-effect", "aliased-parent"]
)
def test_vector_runner_keeps_same_source_batches_and_counter_roots_distinct(
    vector_scenario: _Fixture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    def no_popen(*_args, **_kwargs):
        pytest.fail("recorded arithmetic should not start a child")

    monkeypatch.setattr(subprocess, "Popen", no_popen)
    monkeypatch.setattr(provenance, "framework_repo_root", lambda: None)
    attempt = tmp_path / "attempt"
    private = attempt / "private"
    records, counters = private / "parent", private / "counters"
    for directory in (attempt, private, records, counters):
        directory.mkdir(mode=0o700)
    pin = private / "pytest.ini"
    pin.write_bytes(b"[pytest]\n")
    bindings = (ReceiptWorkerBinding("one", 0, None), ReceiptWorkerBinding("two", 1, None))
    binding = replace(vector_scenario.binding, attempt_dir=attempt, worker_bindings=bindings)
    batches = replace(vector_scenario, binding=binding).freeze()
    write_shard_receipt(attempt / RECEIPT_FILENAME, build_started_receipt(binding))
    workers = tuple(
        runner.IndependentFileWorker(
            PreparedTarget(row.worker_id, f"reserved-{row.worker_id}", "known-generation"),
            row.worker_id,
            {
                "PYTHONSAFEPATH": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                "SYNTHETIC_ALIAS": row.worker_id,
            },
            runner.independent_pytest_args(vector_scenario.root, pin),
        )
        for row in bindings
    )
    booked = []
    actual = []
    run_id = "20261222T123400000000Z-p123-a1b2c3d4"

    def recorded(argv, *, cwd, env, **_kwargs):
        from pkcs11_check.core._counters_durability import register_worker
        from pkcs11_check.core.cleanup_evidence import CLEANUP_EVIDENCE_ENV
        from pkcs11_check.core.process_observation import build_process_observation

        path = Path(env[ALLOWED_NODEIDS_ENV])
        assert path.parent == cwd and path.name.endswith(".vectors.json")
        scope = json.loads(path.read_bytes())
        (batch,) = [b for b in batches if list(b.display_ids) == scope["assigned"]]
        assert scope == {
            "schema": 1,
            "parent": list(batch.parent_display_ids),
            "assigned": list(batch.display_ids),
        }
        assert Path(argv[3]) == batch.source and cwd.parent == private
        child_root = Path(env[runner.COUNTERS_DIR_ENV])
        assert child_root.parent == counters and env[runner.COUNTERS_UNIT_ENV] == batch.key
        assert env[runner.RUN_ID_ENV] == run_id
        index = batches.index(batch)
        worker_uuid = "ab"[index] * 32
        pid = os.getpid()
        register_worker(
            child_root,
            run_id=run_id,
            unit=batch.key,
            attempt=0,
            role="unit",
            isolation="file",
            worker_uuid=worker_uuid,
            pid=pid,
        )
        booked.append((batch.key, child_root, path))
        Path(env["SYNTHETIC_ATTESTATION"]).write_text(env["SYNTHETIC_ALIAS"], encoding="ascii")
        report = cwd / "report.jsonl"
        n = index + 2
        session = {
            "$report_type": "CallCountersReport",
            "pid": pid,
            "worker_uuid": worker_uuid,
            "isolation": "file",
            "run_id": run_id,
            "total_calls": n,
            "probes_lost": 0,
            "by_module": {
                "": {
                    "calls": n,
                    "buckets": {
                        "test": {
                            "calls": n,
                            "by_fn": {
                                "C_GetInfo": {
                                    "calls": n,
                                    "by_rv": {"0": {"name": "CKR_OK", "count": n}},
                                }
                            },
                        }
                    },
                }
            },
        }
        rows = [{"$report_type": "SessionStart"}]
        for node in batch.display_ids:
            for phase in ("setup", "call", "teardown"):
                rows.append(
                    {
                        "$report_type": "TestReport",
                        "nodeid": node,
                        "when": phase,
                        "outcome": "passed",
                        "duration": 0.001,
                        "user_properties": [
                            [
                                EVIDENCE,
                                {
                                    "schema": 1,
                                    "id": vector_id(node),
                                    "stage": "checked",
                                    "reason": None,
                                },
                            ]
                        ]
                        if phase == "call" and not (mode == "missing-effect" and index == 0)
                        else [],
                    }
                )
        rows.extend((session, {"$report_type": "SessionFinish", "exitstatus": 0}))
        report.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="ascii")
        teardown = Path(env[CLEANUP_EVIDENCE_ENV])
        teardown.write_text(
            "".join(
                json.dumps(
                    {
                        "schema": 1,
                        "seq": i,
                        "pid": pid + int(mode == "foreign-cleanup" and index == 0),
                        "kind": kind,
                        "phase": phase,
                        **({"outcome": "ok", "rv": 0} if phase == "outcome" else {}),
                    }
                )
                + "\n"
                for i, (kind, phase) in enumerate(
                    (
                        (k, p)
                        for k in ("session_close", "module_finalize")
                        for p in ("intent", "outcome")
                    ),
                    1,
                )
            ),
            encoding="ascii",
        )
        observation = build_process_observation("", "unit", 0, 0)
        observation["pid"] = pid
        return 0, "", "", observation

    monkeypatch.setattr(runner, "_run_subprocess_tee", recorded)
    report = runner.IsolatedReportConfig("json", records / "results.json", records / "report.jsonl")
    dispositions = []

    def invoke_runner():
        return runner.run_independent_file_units(
            batches,
            workers,
            collection_root=vector_scenario.root,
            private_root=private,
            state_file=private / "state.json",
            report_config=report,
            requested=2,
            host_limit=2,
            timeout=16,
            prepare_attestation=_RecordedTarget,
            verify_attestation=_seal,
            bind_environment=lambda env, _alias: dict(env),
            console=Console(quiet=True),
            accounting=runner.IndependentRunAccounting(run_id, counters),
            pinned_ini=pin,
            retain_disposition=dispositions.append,
            vector_binding=binding,
            retain_vector_report=actual.append,
        )

    if mode == "aliased-parent":
        other = tmp_path / "not-owned-parent"
        other.mkdir(mode=0o700)
        records.rmdir()
        records.symlink_to(other, target_is_directory=True)
        with pytest.raises(ValueError, match="output directories must be owned and private"):
            invoke_runner()
        assert not booked and not actual and not dispositions and not any(other.iterdir())
        return
    code, schedule = invoke_runner()
    assert code == int(mode != "verified") and schedule.observed_child_peak is None
    accepted = batches if mode == "verified" else batches[1:]
    assert {key for key, _, _ in booked} == {b.key for b in batches}
    assert len({root for _, root, _ in booked}) == len({path for _, _, path in booked}) == 2
    assert len(actual) == len(accepted) and {item.assignment.unit.key for item in actual} == {
        b.key for b in accepted
    }
    for item in actual:
        own = item.records.parent.parent
        verdict = json.loads((own / "verdict.json").read_bytes())
        assert verdict["report_sha256"] == hashlib.sha256(item.records.read_bytes()).hexdigest()
        issue = json.loads((own / "issue.json").read_bytes())
        assert issue["unit_key"] == item.assignment.unit.key
    assert {row.status for row in dispositions} == (
        {"verified"} if mode == "verified" else {"unconfirmed", "verified"}
    )
    summary = json.loads(report.output_path.read_bytes())
    checked = {node for batch in accepted for node in batch.portable_ids}
    assert summary["summary"]["passed"] == len(checked)
    assert summary["summary"]["incomplete"] == (mode != "verified")
    assert summary["call_counters"]["total_calls"] == (5 if mode == "verified" else 3)
    assert summary["call_counters"]["complete"] == (mode == "verified")
    raw = [json.loads(line) for line in (records / "report.jsonl").read_text().splitlines()]
    reconciled = read_independent_vector_canonical(
        raw,
        binding=binding,
        batches=batches,
        root=vector_scenario.root,
        dispositions=tuple(dispositions),
    )
    assert set(reconciled.checked_nodeids) == checked
