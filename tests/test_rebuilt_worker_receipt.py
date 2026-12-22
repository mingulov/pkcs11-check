"""Rebuilt receipt tests use exact deterministic arithmetic report rows only."""

import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest

from pkcs11_check.core import shard_execution as se
from pkcs11_check.core import shard_plan as sp
from pkcs11_check.core.independent_receipt_evidence import (
    IndependentReceiptEvidence,
    IssuedUnitEvidence,
    ReceiptWorkerBinding,
)
from pkcs11_check.core.worker_observations import ClientModuleObservation, WorkerResourceObservation
from tests.test_independent_plan import _options
from tests.test_receipt_index import invoke, packet
from tests.test_shard_execution import HEX_A, HEX_B, _binding, _completed, _effective
from tests.test_shard_plan import _build


def _prepared(tmp: Path, **options) -> se.ShardBinding:
    plan = _build(tmp / "plan", **_options(**options))
    return se.ShardBinding(
        plan,
        0,
        "attempt-a",
        "resource-a",
        worker_bindings=(ReceiptWorkerBinding("worker-a", 1, None),),
    )


def _seal(tmp: Path, binding: se.ShardBinding, relation: str, mode: str) -> Path:
    roster = tuple(binding.assignment.nodeids)
    incomplete = mode != "clean"
    known, unknown = (roster[:-1], roster[-1:]) if incomplete else (roster, ())
    actual = (
        ClientModuleObservation(sha256=HEX_B)
        if relation == "different"
        else ClientModuleObservation(unavailable_reason="unreadable")
    )
    unit = IssuedUnitEvidence(7, "worker-a", sp._node_digest(known), len(known), "verified")
    evidence = IndependentReceiptEvidence(
        bindings=(ReceiptWorkerBinding("worker-a", 1, 0),),
        local_module=actual,
        resources=(
            WorkerResourceObservation("worker-a", binding.attempt_id, slot_index=1, raw_slot_id=0),
        ),
        units=(unit,),
    )
    reports = [
        {"$report_type": "TestReport", "nodeid": n, "when": "call", "outcome": "passed"}
        for n in known
    ]
    if mode == "untyped":
        reports.append({"nodeid": unknown[0], "when": "call", "outcome": "passed"})
    elif mode == "outside":
        reports.append(
            {
                "$report_type": "TestReport",
                "nodeid": unknown[0],
                "when": "call",
                "outcome": "passed",
            }
        )
    elif mode == "missing":
        reports.clear()
    passes = 0 if mode == "missing" else (2 * len(known) if mode == "double" else len(known))
    report = [{"$report_type": "SessionStart"}, *reports, {"$report_type": "SessionFinish"}]
    artifacts = {
        "report": ("report.jsonl", "".join(json.dumps(row) + "\n" for row in report)),
        "outcomes": (
            "outcomes.jsonl",
            "".join(json.dumps({"nodeid": n, "outcome": "passed"}) + "\n" for n in known),
        ),
        "diagnostics": ("diagnostics.jsonl", ""),
        "results": (
            "results.json",
            json.dumps(
                {
                    "tool": "pkcs11-check",
                    "kind": "test-run",
                    "summary": {"passed": passes, "total": passes, "incomplete": incomplete},
                    "units": [],
                    "independent_worker_units": [
                        {
                            "ordinal": 7,
                            "worker_id": "unissued" if mode == "wrong-owner" else "worker-a",
                            "nodeids": known,
                        }
                    ],
                }
            ),
        ),
    }
    out = tmp / f"worker-{binding.shard_id}"
    out.mkdir()
    for name, raw in artifacts.values():
        (out / name).write_text(raw, encoding="utf-8")
    terminal = se.build_terminal_receipt(
        binding,
        state="incomplete" if incomplete else "completed",
        observed_module_sha256=None,
        observed_count=len(roster),
        observed_digest=binding.expected_digest,
        accounted_nodeids=known,
        unaccounted_nodeids=unknown,
        artifact_sha256={
            k: sha256(value.encode()).hexdigest() for k, (_, value) in artifacts.items()
        },
        completion_evidence="prefix" if incomplete else "complete",
        cleanup_evidence="unknown" if incomplete else "verified",
        terminal_reason="interrupted" if incomplete else None,
        public_exit_class="finding_or_incomplete" if incomplete else "clean",
        worker_exit_code=int(incomplete),
        worker_evidence=evidence,
    )
    destination = out / se.RECEIPT_FILENAME
    se.write_shard_receipt(destination, se.build_started_receipt(binding))
    se.write_shard_receipt(destination, terminal)
    assert se.load_shard_receipt(destination) == terminal
    return out


@pytest.mark.parametrize(
    ("mode", "kept", "reason"),
    [
        ("clean", True, None),
        ("partial", True, None),
        ("outside", False, "outside verified worker scope"),
        ("untyped", False, "lacks an explicit record type"),
        ("missing", False, "ledger pass without a winning passing call"),
        ("double", False, "distinct winning passing calls"),
        ("wrong-owner", False, "worker receipt scope refused"),
    ],
)
def test_sealed_independent_merge_never_invents_ordinary_outcomes(
    tmp_path, mode, kept, reason
) -> None:
    binding = _prepared(tmp_path, planner_module_observation=ClientModuleObservation(sha256=HEX_A))
    second = replace(binding, shard_index=1, attempt_id="attempt-b", resource_id="resource-b")
    dirs = [
        _seal(tmp_path, binding, "different", mode),
        _seal(tmp_path, second, "unavailable", "clean"),
    ]
    result = invoke(
        tmp_path,
        dirs,
        index=packet(binding.plan, dirs),
        code=int(mode != "clean"),
        flags=("--case-junit",),
    )
    rows = result["shards"]["plan"]["shards"]
    assert rows[0]["module_difference"] == "different"
    assert rows[1]["module_difference"] == "unavailable"
    assert rows[0]["included"] is kept
    assert (reason or "") in rows[0].get("exclusion_reason", "")
    owed = binding.expected_count - int(mode != "clean")
    assert result["summary"]["passed"] == second.expected_count + (owed if kept else 0)
    if kept:
        assert len(rows[0]["worker_units"][0]["nodeids"]) == owed
        assert rows[0]["worker_observations"][0]["raw_slot_id"] == 0
    assert (tmp_path / "merged" / "junit.xml").is_file()


def test_runtime_assertion_is_separate_and_old_reader_stays_strict(tmp_path: Path) -> None:
    binding = _prepared(tmp_path / "new")
    legacy = _binding(tmp_path / "old")
    inputs = dict(shard_index=0, attempt_id="a", resource_id="res", effective=_effective(), env={})
    assert (
        se.admit_shard_binding(
            **inputs,
            plan_path=tmp_path / "new" / "plan",
            runtime_equivalence_sha256=None,
        ).plan
        == binding.plan
    )
    with pytest.raises(se.ShardAdmissionError, match="requires --runtime"):
        se.admit_shard_binding(
            **inputs, plan_path=tmp_path / "old" / "plan", runtime_equivalence_sha256=None
        )
    with pytest.raises(se.ShardAdmissionError, match="does not match"):
        se.admit_shard_binding(
            **inputs, plan_path=tmp_path / "new" / "plan", runtime_equivalence_sha256=HEX_B
        )
    with pytest.raises(se.ShardAdmissionError, match="missing completion"):
        replace(_completed(legacy), observed_module_sha256=HEX_B)
