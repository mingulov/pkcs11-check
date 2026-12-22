"""Pure plan/receipt projection on a fixed arithmetic roster, no child or provider."""

from dataclasses import replace
from pathlib import Path

import pytest

from pkcs11_check.core import shard_execution as se
from pkcs11_check.core.file_runner import IndependentFileUnit, IndependentUnitDisposition
from pkcs11_check.core.independent_attempt import project_independent_attempt
from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
from pkcs11_check.core.local_workers import Assignment, PreparedTarget, WorkUnit
from pkcs11_check.core.worker_observations import ClientModuleObservation, WorkerResourceObservation
from tests.test_independent_plan import _options
from tests.test_shard_plan import _build

_SCOPE = (
    "test_a.py::test_sum[1]",
    r"test_a.py::test_sum[2\\expected]",
    "test_b.py::test_product",
    "test_c.py::test_difference",
)
_HEX = "a" * 64


def _setup(tmp: Path):
    groups = (("test_a.py", _SCOPE[:2]), ("test_b.py", _SCOPE[2:3]), ("test_c.py", _SCOPE[3:]))
    plan = _build(
        tmp / "plan",
        **_options(
            eligible=_SCOPE,
            selected=_SCOPE,
            admitted=_SCOPE,
            exclusions={},
            affinity_groups=groups,
            num_shards=1,
        ),
    )
    workers = (
        PreparedTarget("a", "private-reservation-a", "private-generation-a"),
        PreparedTarget("b", "private-reservation-b", "private-generation-b"),
    )
    start = (ReceiptWorkerBinding("a", 1, None), ReceiptWorkerBinding("b", None, None))
    actual = (ReceiptWorkerBinding("a", 1, 0), ReceiptWorkerBinding("b", 3, 5))
    binding = se.ShardBinding(plan, 0, "test-attempt", "parent-resource", worker_bindings=start)
    units = tuple(IndependentFileUnit(tmp / name, nodes, nodes) for name, nodes in groups)
    # Finished callbacks arrive in nonissue order. The physical unit order is
    # a third order, intentionally not inferred from callback or issue ordinal.
    seen = []
    for i, sequence, worker, disposition, raw, sha in (
        (2, 0, workers[0], "unconfirmed", None, None),
        (0, 2, workers[0], "verified", 0, _HEX),
        (1, 1, workers[1], "not-started", None, None),
    ):
        assignment = Assignment(WorkUnit(str(units[i].source)), i, worker, sequence)
        seen.append(
            IndependentUnitDisposition(
                assignment,
                units[i].portable_ids,
                disposition,
                raw,
                sha,
                None if disposition == "verified" else "private observation detail",
            )
        )
    resources = tuple(
        WorkerResourceObservation(
            w.worker_id, binding.attempt_id, slot_index=w.slot_index, raw_slot_id=w.raw_slot_id
        )
        for w in actual
    )
    kwargs = dict(
        units=units,
        prepared_targets=workers,
        worker_bindings=actual,
        local_module=ClientModuleObservation(unavailable_reason="unreadable"),
        resources=resources,
        dispositions=tuple(seen),
        outcome_by_node={_SCOPE[0]: "passed", _SCOPE[1]: "skipped"},
    )
    return binding, kwargs


def test_projected_partial_receipt_is_portable_and_monotonic(tmp_path: Path):
    binding, kwargs = _setup(tmp_path)
    projection = project_independent_attempt(binding, **kwargs)
    assert projection.unaccounted_nodeids == tuple(sorted(_SCOPE[2:]))
    ledger = projection.independent_worker_units
    assert [row["ordinal"] for row in ledger] == [0, 2]
    assert ledger[0] == {"ordinal": 0, "worker_id": "a", "nodeids": [_SCOPE[3]]}
    assert sorted(ledger[1]["nodeids"]) == sorted(_SCOPE[:2])
    assert [unit.disposition for unit in projection.worker_evidence.units] == [
        "unconfirmed",
        "verified",
    ]
    assert projection.worker_evidence.bindings[0].raw_slot_id == 0
    projection.worker_evidence.verify_issued_scopes(
        ledger, assigned=binding.assignment.nodeids, accounted=kwargs["outcome_by_node"]
    )
    ledger[0]["nodeids"].append("different_file.py::test_unknown")
    assert projection.independent_worker_units[0]["nodeids"] == [_SCOPE[3]]
    terminal = se.build_terminal_receipt(
        binding,
        state="incomplete",
        observed_module_sha256=None,
        observed_count=binding.expected_count,
        observed_digest=binding.expected_digest,
        accounted_nodeids=tuple(kwargs["outcome_by_node"]),
        unaccounted_nodeids=projection.unaccounted_nodeids,
        artifact_sha256={k: _HEX for k in ("report", "results", "outcomes", "diagnostics")},
        completion_evidence="prefix",
        cleanup_evidence="unknown",
        terminal_reason="interrupted",
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
        worker_evidence=projection.worker_evidence,
    )
    path = tmp_path / "receipt.json"
    se.write_shard_receipt(path, se.build_started_receipt(binding))
    se.write_shard_receipt(path, terminal)
    assert se.load_shard_receipt(path) == terminal
    payload = path.read_text()
    assert "private-reservation" not in payload and "private-generation" not in payload
    assert str(tmp_path) not in payload and "private observation detail" not in payload


@pytest.mark.parametrize(
    "change",
    [
        "foreign-case",
        "missing-case",
        "unverified-ledger",
        "equal-count-foreign-ledger",
        "duplicate-issue",
        "duplicate-unit",
        "wrong-reservation",
        "wrong-generation",
        "bool-ordinal",
        "bool-returncode",
        "wrong-scope",
        "changed-known-slot",
        "missing-prepared-worker",
        "undeclared-start-roster",
        "wrong-attempt",
        "no-attestation",
        "fake-unstarted",
        "issue-gap",
        "wrong-unit-file",
    ],
)
def test_projection_refuses_unbound_accounting(tmp_path: Path, change: str):
    binding, kwargs = _setup(tmp_path)
    dispositions = list(kwargs["dispositions"])
    unknown, verified, unstarted = dispositions
    units = list(kwargs["units"])
    if change == "foreign-case":
        units[2] = replace(units[2], portable_ids=("elsewhere.py::test_other",))
    elif change == "missing-case":
        units.pop()
    elif change == "unverified-ledger":
        kwargs["outcome_by_node"] = {**kwargs["outcome_by_node"], _SCOPE[3]: "passed"}
    elif change == "equal-count-foreign-ledger":
        kwargs["outcome_by_node"] = {_SCOPE[0]: "passed", _SCOPE[3]: "skipped"}
    elif change == "duplicate-issue":
        dispositions[1] = replace(verified, assignment=replace(verified.assignment, issue_order=0))
    elif change == "duplicate-unit":
        dispositions.append(
            replace(
                unknown,
                assignment=replace(unknown.assignment, issue_order=3),
            )
        )
    elif change in ("wrong-reservation", "wrong-generation"):
        field = "reservation" if change == "wrong-reservation" else "generation"
        target = replace(verified.assignment.target, **{field: "different-parent"})
        dispositions[1] = replace(verified, assignment=replace(verified.assignment, target=target))
    elif change == "bool-ordinal":
        dispositions[0] = replace(
            unknown, assignment=replace(unknown.assignment, issue_order=False)
        )
    elif change == "bool-returncode":
        dispositions[1] = replace(verified, raw_code=False)
    elif change == "wrong-scope":
        dispositions[1] = replace(verified, portable_ids=(_SCOPE[3],))
    elif change == "changed-known-slot":
        final = kwargs["worker_bindings"]
        kwargs["worker_bindings"] = (replace(final[0], slot_index=4), final[1])
    elif change == "missing-prepared-worker":
        kwargs["prepared_targets"] = kwargs["prepared_targets"][:1]
    elif change == "undeclared-start-roster":
        binding = replace(binding, worker_bindings=())
    elif change == "wrong-attempt":
        original = kwargs["resources"]
        kwargs["resources"] = (replace(original[0], attempt_id="different-attempt"), original[1])
    elif change == "no-attestation":
        dispositions[1] = replace(verified, target_observation_sha256=None)
    elif change == "fake-unstarted":
        dispositions[2] = replace(unstarted, raw_code=0)
    elif change == "issue-gap":
        dispositions[1] = replace(verified, assignment=replace(verified.assignment, issue_order=3))
    elif change == "wrong-unit-file":
        dispositions[1] = replace(
            verified, assignment=replace(verified.assignment, unit=WorkUnit(str(units[2].source)))
        )
    else:
        raise AssertionError(change)
    kwargs["units"] = tuple(units)
    kwargs["dispositions"] = tuple(dispositions)
    with pytest.raises(ValueError):
        project_independent_attempt(binding, **kwargs)


def test_complete_projection_preserves_declared_order_and_stock_terminal(tmp_path: Path):
    binding, kwargs = _setup(tmp_path)
    old = kwargs["dispositions"]
    kwargs["dispositions"] = tuple(
        replace(
            row,
            status="verified",
            raw_code=1 if i == 2 else 0,
            target_observation_sha256=_HEX,
            reason=None,
        )
        for i, row in enumerate(reversed(old))
    )
    kwargs["resources"] = tuple(reversed(kwargs["resources"]))
    outcomes = dict.fromkeys(_SCOPE, "passed")
    outcomes[_SCOPE[3]] = "failed"
    kwargs["outcome_by_node"] = outcomes
    result = project_independent_attempt(binding, **kwargs)
    assert result.unaccounted_nodeids == ()
    assert [row["ordinal"] for row in result.independent_worker_units] == [0, 1, 2]
    assert [row.worker_id for row in result.worker_evidence.resources] == ["a", "b"]
    assert {node for row in result.independent_worker_units for node in row["nodeids"]} == set(
        _SCOPE
    )
    receipt = se.build_terminal_receipt(
        binding,
        state="completed",
        observed_module_sha256=None,
        observed_count=binding.expected_count,
        observed_digest=binding.expected_digest,
        accounted_nodeids=tuple(outcomes),
        unaccounted_nodeids=(),
        artifact_sha256={k: _HEX for k in ("report", "results", "outcomes", "diagnostics")},
        completion_evidence="complete",
        cleanup_evidence="verified",
        terminal_reason=None,
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
        worker_evidence=result.worker_evidence,
    )
    path = tmp_path / "receipt.json"
    se.write_shard_receipt(path, se.build_started_receipt(binding))
    se.write_shard_receipt(path, receipt)
    assert se.load_shard_receipt(path) == receipt
