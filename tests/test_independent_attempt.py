"""Pure plan/receipt projection on a fixed arithmetic roster, no child or provider."""

from dataclasses import replace
from pathlib import Path

import pytest

from pkcs11_check.core import independent_attempt as ia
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


def _phase(node: str, phase: str, result: str, **fields):
    return {
        "$report_type": "TestReport",
        "nodeid": node,
        "when": phase,
        "outcome": result,
        **fields,
    }


def _outcome_fixture(root: Path):
    display = ("suite/test_sum.py::test_sum[1]", r"suite/test_sum.py::test_sum[2\expected]")
    portable = ("test_sum.py::test_sum[1]", r"test_sum.py::test_sum[2\expected]")
    source = root / "suite" / "test_sum.py"
    units = (
        IndependentFileUnit(source, display, portable),
        IndependentFileUnit(
            root / "test_wait.py", ("test_wait.py::test_wait",), ("test_wait.py::test_wait",)
        ),
    )
    target = PreparedTarget("a", "reservation", "generation")
    dispositions = (
        IndependentUnitDisposition(
            Assignment(WorkUnit(str(source)), 0, target, 0),
            portable,
            "verified",
            1,
            _HEX,
            None,
        ),
        IndependentUnitDisposition(
            Assignment(WorkUnit(str(units[1].source)), 1, target, 1),
            units[1].portable_ids,
            "unconfirmed",
            2,
            None,
            "not sealed",
        ),
    )
    canonical = f"{source}::test_sum[1]"
    phases = [
        _phase(canonical, "setup", "passed"),
        _phase(canonical, "call", "passed"),
        _phase(canonical, "teardown", "failed"),
        _phase(display[1], "setup", "skipped", wasxfail="ordinary expected absence"),
        _phase(display[1], "teardown", "passed"),
    ]
    rows = [
        {"$report_type": "ProcessReport", "observation": {"outcome": "passed"}},
        {"$report_type": "IsolatedUnitReport", "target": str(source), "attempt": 0},
        {"$report_type": "SessionStart"},
        {"$report_type": "IsolatedUnitReport", "target": str(source), "attempt": 0},
        *phases,
        {"$report_type": "SessionFinish", "exitstatus": 1},
        {"$report_type": "HarnessError", "nodeid": "test_wait.py::test_wait", "outcome": "error"},
    ]
    return units, dispositions, rows


def test_read_verified_independent_outcomes_changes_neither_snapshot_nor_diagnostics(tmp_path):
    import json

    units, dispositions, rows = _outcome_fixture(tmp_path)
    raw = "".join(json.dumps(row) + "\n" for row in rows)
    snapshot = tmp_path / "report.jsonl"
    snapshot.write_text(raw)
    expected = {
        "test_sum.py::test_sum[1]": "error",
        r"test_sum.py::test_sum[2\expected]": "xfailed",
    }
    ledger = ia.read_independent_outcomes(snapshot, units=units, dispositions=dispositions)
    assert ledger == expected
    assert (
        ia.read_independent_outcomes(iter(rows), units=units, dispositions=dispositions) == expected
    )
    with pytest.raises(TypeError):
        ledger["not-a-case"] = "passed"
    assert snapshot.read_text() == raw
    assert "HarnessError" in raw and "ProcessReport" in raw


@pytest.mark.parametrize(
    ("raw", "marker", "expected"),
    [
        ("passed", None, "passed"),
        ("passed", "expected", "xpassed"),
        ("skipped", "expected", "xfailed"),
        ("skipped", None, "skipped"),
        ("failed", "strict xfail", "failed"),
    ],
)
def test_independent_call_outcome_matches_stock_votes(tmp_path, raw, marker, expected):
    from pkcs11_check.core._report_records import _build_detail_from_report_records

    units, dispositions, rows = _outcome_fixture(tmp_path)
    first, second = units[0].display_ids
    cases = [
        _phase(first, "setup", "passed"),
        _phase(first, "call", raw, wasxfail=marker),
        _phase(first, "teardown", "passed"),
        _phase(second, "setup", "passed"),
        _phase(second, "call", "passed"),
        _phase(second, "teardown", "passed"),
    ]
    rc = 1 if raw == "failed" else 0
    dispositions = (replace(dispositions[0], raw_code=rc), *dispositions[1:])
    report = [*rows[:4], *cases, {**rows[-2], "exitstatus": rc}]
    stock = _build_detail_from_report_records(report)
    assert stock is not None
    assert stock["_logical_test_outcomes"] == {first: expected, second: "passed"}
    assert ia.read_independent_outcomes(report, units=units, dispositions=dispositions) == {
        units[0].portable_ids[0]: expected,
        units[0].portable_ids[1]: "passed",
    }


@pytest.mark.parametrize(
    "change",
    [
        "unverified",
        "missing-case",
        "missing-call",
        "duplicate",
        "missing-teardown",
        "wrong-order",
        "cross-session",
        "second-session",
        "wrong-marker",
        "wrong-exit",
        "untyped",
        "invalid-outcome",
        "invalid-phase",
        "unbound-short-name",
        "nodeid-ambiguous",
        "missing-finish",
        "diagnostics-only",
        "duplicate-ownership",
        "conflicting-disposition",
    ],
)
def test_independent_outcome_reader_never_invents_or_reassigns_cases(tmp_path, change):
    units, dispositions, rows = _outcome_fixture(tmp_path)
    if change == "unverified":
        rows[4]["nodeid"] = units[1].display_ids[0]
    elif change == "missing-case":
        del rows[7:9]
    elif change == "missing-call":
        del rows[5]
    elif change == "duplicate":
        rows.insert(6, rows[5])
    elif change == "missing-teardown":
        del rows[6]
    elif change == "wrong-order":
        rows[5], rows[6] = rows[6], rows[5]
    elif change == "cross-session":
        rows[6:6] = [rows[-2], rows[2], rows[3]]
    elif change == "second-session":
        rows.extend(rows[2:-1])
    elif change == "wrong-marker":
        rows[3]["target"] = str(units[1].source)
    elif change == "wrong-exit":
        rows[-2]["exitstatus"] = 0
    elif change == "untyped":
        del rows[5]["$report_type"]
    elif change == "invalid-outcome":
        rows[5]["outcome"] = "timeout"
    elif change == "invalid-phase":
        rows[5]["when"] = "ordinary"
    elif change == "unbound-short-name":
        rows[5]["nodeid"] = units[0].portable_ids[0]
    elif change == "nodeid-ambiguous":
        one = units[0]
        units = (one, replace(units[1], display_ids=(rows[4]["nodeid"],)))
    elif change == "missing-finish":
        del rows[-2]
    elif change == "diagnostics-only":
        rows = [rows[0], {**rows[-1], "nodeid": units[0].display_ids[0]}]
    elif change == "duplicate-ownership":
        units = (units[0], replace(units[1], portable_ids=(units[0].portable_ids[0],)))
    elif change == "conflicting-disposition":
        dispositions = (*dispositions, dispositions[0])
    else:
        raise AssertionError(change)
    with pytest.raises(ValueError):
        ia.read_independent_outcomes(iter(rows), units=units, dispositions=dispositions)


def test_independent_outcome_reader_refuses_invalid_snapshot_tail(tmp_path):
    import json

    units, dispositions, rows = _outcome_fixture(tmp_path)
    snapshot = tmp_path / "report.jsonl"
    snapshot.write_text("".join(json.dumps(row) + "\n" for row in rows) + "{unfinished\n")
    with pytest.raises(ValueError):
        ia.read_independent_outcomes(snapshot, units=units, dispositions=dispositions)


def test_read_independent_outcomes_uses_actual_stock_parent_serialization(tmp_path):
    import json

    from pkcs11_check.core._report_records import (
        _write_report_jsonl_from_record_sources,
        _write_unit_report_record_cache_from_jsonl_paths,
    )

    units, dispositions, rows = _outcome_fixture(tmp_path)
    dispositions = (
        dispositions[0],
        replace(
            dispositions[1],
            status="verified",
            raw_code=0,
            target_observation_sha256=_HEX,
            reason=None,
        ),
    )
    second = units[1].display_ids[0]
    state = tmp_path / "manifest.json"
    scopes = tuple(str(u.source) for u in units)
    for i, events in enumerate(
        [
            [rows[2], *rows[4:10]],
            [
                {"$report_type": "SessionStart"},
                *(_phase(second, p, "passed") for p in ("setup", "call", "teardown")),
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
        ]
    ):
        child = tmp_path / f"arithmetic-{i}.jsonl"
        child.write_text("".join(json.dumps(row) + "\n" for row in events), encoding="utf-8")
        _write_unit_report_record_cache_from_jsonl_paths(state, scopes[i], (child,))
    parent = tmp_path / "report.jsonl"
    assert _write_report_jsonl_from_record_sources(
        state,
        units=(*scopes, "<independent-workers>"),
        inline_records_by_unit={"<independent-workers>": [rows[-1]]},
        output_path=parent,
    )
    before = parent.read_bytes()
    assert b"HarnessError" in before and b"IsolatedUnitReport" in before
    assert ia.read_independent_outcomes(parent, units=units, dispositions=dispositions) == {
        "test_sum.py::test_sum[1]": "error",
        r"test_sum.py::test_sum[2\expected]": "xfailed",
        "test_wait.py::test_wait": "passed",
    }
    assert parent.read_bytes() == before


def test_independent_outcomes_leave_unverified_diagnostics_out_of_empty_ledger(tmp_path):
    units, dispositions, rows = _outcome_fixture(tmp_path)
    assert (
        ia.read_independent_outcomes(
            iter([rows[0], rows[-1]]),
            units=units,
            dispositions=dispositions[1:],
        )
        == {}
    )


@pytest.mark.parametrize("foreign_outcome", [False, True])
def test_stock_warning_does_not_vote_in_independent_ledger(tmp_path, foreign_outcome):
    units, dispositions, rows = _outcome_fixture(tmp_path)
    expected = ia.read_independent_outcomes(rows, units=units, dispositions=dispositions)
    warning = {
        "$report_type": "WarningMessage",
        "category": "UserWarning",
        "filename": "test_sum.py",
        "lineno": 3,
        "message": "fixed arithmetic warning",
        "when": "runtest",
        "location": None,
    }
    if foreign_outcome:
        warning.update(nodeid=units[1].display_ids[0], outcome="passed")
    rows.insert(-2, warning)
    if foreign_outcome:
        with pytest.raises(ValueError):
            ia.read_independent_outcomes(rows, units=units, dispositions=dispositions)
    else:
        assert (
            ia.read_independent_outcomes(rows, units=units, dispositions=dispositions) == expected
        )
