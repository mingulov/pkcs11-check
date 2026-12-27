"""Static declaration review and pure arithmetic effect controls, no provider."""

from __future__ import annotations

import ast
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check._vector_effect import VectorCase
from pkcs11_check.cli import shard_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import preflight
from pkcs11_check.core.shard_plan import load_shard_plan
from pkcs11_check.core.vector_coverage import VectorAudit
from tests.test_shard_plan import _capability
from tests.test_shard_plan_merge import _merge_cli, _planned_shard
from tests.test_vector_coverage import N, W, event
from tests.test_vector_merge import reports
from tests.test_vector_shard_cli import CLI, HEX_RUNTIME, IDS, SOURCE, make_plan
from tests.test_vector_shard_cli import _planner_env as _planner_env
from tests.test_vector_shard_cli import arithmetic as arithmetic
from tests.test_vector_shard_plan import vector_plan

FILE = Path(__file__).resolve().parents[1] / "src/pkcs11_check/testcases/acvp/test_acvp_slhdsa.py"
REASON = {"kind": "operation-not-advertised", "name": "TEST", "id": 1, "flag": 4}


def test_declaration_preserves_one_opaque_case_per_id() -> None:
    tree = ast.parse(FILE.read_text(encoding="utf-8"))
    (assignment,) = (
        node
        for node in tree.body
        if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "pytestmark"
    )
    assert "pytest.mark.independent_vector" in ast.unparse(assignment.value)
    tests = {
        n.name: n
        for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
    }
    assert set(tests) == {f"test_slhdsa_{label}" for label in ("keygen", "siggen", "sigver")}
    for name, item in tests.items():
        assert [x.arg for x in item.args.args] == [
            "p11_module_session",
            "vec_id",
            "vec",
            "p11_vector",
        ]
        (decorator,) = item.decorator_list
        assert (
            isinstance(decorator, ast.Call)
            and ast.unparse(decorator.func) == "pytest.mark.parametrize"
        )
        assert ast.literal_eval(decorator.args[0]) == "vec_id,vec"
        assert (
            ast.unparse(decorator.args[1])
            == "_" + name.removeprefix("test_slhdsa_").upper() + "_VECTORS"
        )
        calls = sorted(
            (r.lineno, ast.unparse(r.func)) for r in ast.walk(item) if isinstance(r, ast.Call)
        )
        observed = [(n, q) for n, q in calls if q.startswith("p11_vector.")]
        terminal_calls = ["p11_vector.checked"]
        if name == "test_slhdsa_siggen":
            # An early mismatch is terminal. A first match is not: only
            # the other path can reach the final comparison marker.
            (early,) = [
                node
                for node in ast.walk(item)
                if isinstance(node, ast.If) and ast.unparse(node.test) == "not verified"
            ]
            assert len(early.body) == 2 and not early.orelse
            assert [
                ast.unparse(stmt.value.func)
                for stmt in early.body
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
            ] == ["p11_vector.checked", "fail_as"]
            terminal_calls.append("p11_vector.checked")
        assert [q for n, q in observed] == [
            "p11_vector.note_missing_mechanism",
            "p11_vector.prepare",
            "p11_vector.begin",
            *terminal_calls,
        ]
        assert not any(
            isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) for n in ast.walk(item)
        )
        if name.endswith("_sigver"):
            (flag_call,) = [
                n
                for n in ast.walk(item)
                if isinstance(n, ast.Call) and ast.unparse(n.func) == "skip_unless_mechanism_flag"
            ]
            assert [(kw.arg, ast.unparse(kw.value)) for kw in flag_call.keywords] == [
                ("on_missing_flag", "p11_vector.note_missing_flag")
            ]
            assert flag_call.lineno < observed[1][0]


def test_bookkeeping_only_before_the_attempt() -> None:
    case = VectorCase()
    case.note_missing_flag("TEST", 1, 4)
    assert case.stage == "unsupported" and case.reason == REASON
    with pytest.raises(pytest.fail.Exception):
        case.begin()
    case = VectorCase()
    case.begin()
    with pytest.raises(pytest.fail.Exception):
        case.note_missing_flag("TEST", 1, 4)
    with pytest.raises(pytest.fail.Exception):
        case.note_missing_mechanism("TEST", 1)


@pytest.mark.parametrize(
    "change",
    [
        "ok",
        "observed-zero",
        "unobserved-zero",
        "missing",
        "probe-error",
        "mismatched-id",
        "mismatched-name",
        "boolean",
        "extra",
        "multiple",
        "negative",
        "zero-mask",
        "present",
        "stale",
        "contradiction",
        "missing-advertisement",
        "ambiguous-id",
        "ambiguous-name",
        "boolean-id",
        "unknown-flags",
    ],
)
def test_operation_absence_needs_observed_matching_catalogue(change: str) -> None:
    cap = _capability()
    (entry,) = cap.effective_catalog
    if change in ("observed-zero", "unobserved-zero"):
        entry = replace(entry, flags=0)
    if change == "probe-error":
        entry = replace(entry, has_error=True)
    cap = replace(cap, effective_catalog=() if change == "missing" else (entry,))
    if change == "missing-advertisement":
        cap = replace(cap, advertised_mechanisms=())
    if change.startswith("ambiguous"):
        extra = (
            replace(entry, mechanism_id=8)
            if change == "ambiguous-name"
            else replace(entry, mechanism_name="CKM_OTHER")
        )
        cap = replace(cap, effective_catalog=(entry, extra))
    reason = {
        **REASON,
        **{
            "mismatched-id": {"id": 9},
            "mismatched-name": {"name": "OTHER"},
            "boolean": {"flag": False},
            "boolean-id": {"id": True},
            "extra": {"other": 1},
            "multiple": {"flag": 12},
            "negative": {"flag": -1},
            "zero-mask": {"flag": 0},
            "present": {"flag": 1},
        }.get(change, {}),
    }
    recorded = (
        ()
        if change in ("unobserved-zero", "unknown-flags")
        else ((1, 7 if change == "stale" else entry.flags),)
    )
    audit = VectorAudit(
        assigned=(N,), vector_files=("kat/test_row.py",), capability=cap, observed_flags=recorded
    )
    witness = dict(W, stage="unsupported", reason=reason)
    call = event("call", "failed" if change == "contradiction" else "skipped", witness)
    audit.observe({"$report_type": "SessionStart"})
    audit.observe(event("setup"))
    if change not in ("ok", "observed-zero"):
        with pytest.raises(ValueError):
            audit.observe(call)
        return
    audit.observe(call)
    audit.observe(event("teardown"))
    audit.observe({"$report_type": "SessionFinish", "exitstatus": 0})
    row = audit.finish({N: "skipped"})[N]
    assert row["state"] == "unsupported" and row["reason"] == reason
    assert not row["attempted"] and not row["checked"]


@pytest.mark.parametrize("flags", [0, 3, None, "absent", False, -1, 8])
def test_preflight_observations_survive_transport_without_inventing_zero(
    tmp_path: Path, flags: Any
) -> None:
    cap = _capability()
    (entry,) = cap.effective_catalog
    if flags != 3:
        cap = replace(cap, effective_catalog=(replace(entry, flags=0),))
    info = {} if flags == "absent" else {"flags": flags}
    pre = json.dumps({"status": "ok", "mechanism_info": {"CKM_TEST": info}}).encode()
    plan = vector_plan(tmp_path / "plan", 1, 2, planner_preflight_raw=pre, capability_identity=cap)
    assert load_shard_plan(tmp_path / "plan") == plan
    supported = type(flags) is int and flags in (0, 3)
    assert plan.observed_flags == (((1, flags),) if supported else ())
    raw = reports(plan, 0)
    row = raw[1]
    row["user_properties"][0][1].update(stage="unsupported", reason=REASON)
    row["outcome"] = "skipped"
    votes = dict.fromkeys(plan.admitted, "passed")
    votes[row["nodeid"]] = "skipped"
    worker = _planned_shard(tmp_path, plan, 0, report_rows=raw, outcomes=votes)
    target = tmp_path / "merged"
    result = _merge_cli(["--plan", str(tmp_path / "plan"), str(worker), "-o", str(target)])
    assert result.exit_code == (0 if supported else 2), (result.exception, result.output)
    if supported:
        summary = json.loads((target / "results.json").read_bytes())["shards"]["plan"][
            "vector_coverage"
        ]
        assert summary["states"] == {"checked": 1, "unsupported": 1}
    else:
        assert not target.exists()


@pytest.mark.parametrize("plan_exact", [True, False])
def test_preflight_observability_drift_stops_before_any_dispatch(
    arithmetic: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    plan_exact: bool,
) -> None:
    root = arithmetic["root"]
    tree = arithmetic["tree"]
    exact = plan_exact
    assert (tree / "test_sum.py").read_text(encoding="utf-8") == SOURCE
    assert {q.name for q in tree.glob("*.py")} == {"test_sum.py"}
    assert arithmetic["module"].read_bytes() == b""

    def snapshot(*a: Any, **kw: Any) -> preflight.CapabilityManifest:
        assert a[0] == arithmetic["module"] and a[0].read_bytes() == b""
        m = preflight.CapabilityManifest(
            status="ok",
            module_path=str(a[0]),
            requested_interface=kw["interface"],
            interface_version="3.2",
            slot_index=kw["slot"],
            slot_count=1,
            mechanisms=["SLH_DSA"],
            mechanism_info={"SLH_DSA": {"flags": 0} if exact else {}},
        )
        preflight.save_manifest(kw["output_path"], m)
        return m

    for target in (test_cmd, shard_cmd, preflight):
        monkeypatch.setattr(target, "run_preflight_subprocess", snapshot)

    def no_dispatch(*a: Any, **kw: Any) -> None:
        pytest.fail("worker must refuse before launching any child")

    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", no_dispatch)
    result = make_plan(arithmetic, "--isolation", "file", k=1)
    assert result.exit_code == 0, (result.exception, result.output)
    plan = load_shard_plan(root / "plan", testcases_root=tree)
    assert plan.admitted == IDS == plan.shards[0].nodeids
    assert plan.observed_flags == (((46, 0),) if exact else ())
    exact = not exact
    args = [
        "test",
        "--module",
        str(arithmetic["module"]),
        "--shard-plan",
        str(root / "plan"),
        "--shard-index",
        "0",
        "--shard-attempt-id",
        "first",
        "--shard-resource-id",
        "arithmetic",
        "--isolation",
        "file",
        "--runtime-equivalence-sha256",
        HEX_RUNTIME,
        "--output",
        "json",
        "--output-file",
        str(root / "out/results.json"),
    ]
    result = CLI.invoke(app, args)
    assert result.exit_code == 2, (result.exception, result.output)
    receipt = json.loads((root / "out/shard-receipt.json").read_bytes())
    assert receipt["terminal_reason"] == "capability_drift"
    assert "offers something else than when the plan was made" in " ".join(result.output.split())
    assert not (root / "events.txt").exists()


@pytest.mark.parametrize(
    "reason", ["absent-info", "unmatched", "probe-error", "status", "global-error"]
)
def test_failed_or_unmatched_observations_do_not_corroborate_flags(
    tmp_path: Path, reason: str
) -> None:
    evidence: dict[str, Any] = {"status": "ok", "mechanism_info": {"CKM_TEST": {"flags": 3}}}
    if reason == "absent-info":
        del evidence["mechanism_info"]
    elif reason == "unmatched":
        evidence["mechanism_info"] = {"OTHER": {"flags": 3}}
    elif reason == "probe-error":
        evidence["mechanism_info"]["CKM_TEST"]["error"] = "no observation"
    elif reason == "status":
        evidence["status"] = "error"
    else:
        evidence["error"] = "not observed"
    plan = vector_plan(tmp_path / "plan", 1, 3, planner_preflight_raw=json.dumps(evidence).encode())
    assert load_shard_plan(tmp_path / "plan") == plan and plan.observed_flags == ()


@pytest.mark.parametrize("explicit_first", [True, False])
def test_feedback_does_not_cross_missing_and_observed_zero(
    tmp_path: Path, explicit_first: bool
) -> None:
    from tests.test_vector_costs import attempt, project

    cap = _capability()
    (entry,) = cap.effective_catalog
    cap = replace(cap, effective_catalog=(replace(entry, flags=0),))

    def create(name: str, explicit: bool) -> Any:
        info = {"flags": 0} if explicit else {}
        evidence = {"status": "ok", "mechanism_info": {"CKM_TEST": info}}
        return vector_plan(
            tmp_path / name,
            1,
            3,
            planner_preflight_raw=json.dumps(evidence).encode(),
            capability_identity=cap,
        )

    first, second = create("plan", explicit_first), create("next", not explicit_first)
    assert first.plan_id == second.plan_id and first.transport_id != second.transport_id
    assert first.observed_flags != second.observed_flags
    result = project(tmp_path, attempt(tmp_path, first, 0))
    assert result == {"schema": 1, "status": "ignored", "reason": "incompatible-workload"}
