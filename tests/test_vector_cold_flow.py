"""A prepare-once, relocated, arithmetic-only distributed run; no real module or network.

The CLI plans, runs isolated pytest on one generated source, then consumes
the transported reports. Each worker gets its own absolute root. This is
a lifecycle check, not a simulator of multiple machines or a speed test.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import shard_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.shard_execution import RECEIPT_FILENAME
from pkcs11_check.core.shard_plan import ShardPlan, load_shard_plan
from tests.test_corpus_snapshot import Pins, prepare, request
from tests.test_corpus_snapshot import sources as sources
from tests.test_shard_planner import HEX_RUNTIME, _plan_args
from tests.test_shard_planner import _planner_env as _planner_env
from tests.test_vector_shard_cli import CLI, FILE
from tests.test_vector_shard_cli import arithmetic as arithmetic

# The only generated test. Test discovery performs no fixture work.
COLD_SOURCE = """import json
import os
from pathlib import Path
import pytest

def emit(event):
    with (Path(__file__).parent.parent/"events.txt").open("a",encoding="utf-8") as f:
        print(event,file=f)

@pytest.fixture(scope="module")
def additions():
    base=Path(os.environ["PKCS11_CHECK_DATA_DIR"])/"stub/public/case"
    inputs=json.loads((base/"input.json").read_bytes())
    answer=json.loads((base/"answer.json").read_bytes())
    assert inputs=={"a":2,"b":3} and answer=={"sum":5}
    emit("setup")
    yield inputs["a"],inputs["b"],answer["sum"]
    emit("teardown")

@pytest.mark.independent_vector
@pytest.mark.parametrize("vec_id",["v0","v1","v2","v3","v4","v5","v6"],ids=str)
def test_add(additions,vec_id,p11_vector):
    emit(vec_id)
    if vec_id in ("v1","v4"):
        p11_vector.unsupported_mechanism("CKM_ABSENT",9)
    a,b,want=additions
    offset=int(vec_id[1:])
    p11_vector.begin()
    assert a+offset+b==want+offset
    p11_vector.checked()
"""
EXPECTED = tuple(f"test_sum.py::test_add[v{i}]" for i in range(7))
UNSUPPORTED = {EXPECTED[1], EXPECTED[4]}


def run(args: list[str], code: int = 0) -> str:
    answer = CLI.invoke(app, args)
    assert answer.exit_code == code, (answer.exception, answer.output)
    return answer.output


def make(env: dict[str, Path], dest: Path, k: int) -> ShardPlan:
    args = _plan_args(env, dest, "--isolation", "file")
    args[args.index("--shards") + 1] = str(k)
    run(args)
    plan = load_shard_plan(dest, testcases_root=env["tree"])
    assert plan.vector_files == (FILE,)
    assert plan.admitted == plan.selected == plan.eligible == EXPECTED
    assert len(plan.shards) == k
    assert sorted(n for s in plan.shards for n in s.nodeids) == list(EXPECTED)
    assert all(s.files == (FILE,) and s.nodeids for s in plan.shards)
    shape = json.loads(run(["inspect-plan", str(dest)]))
    assert shape["plan_id"] == plan.plan_id and shape["transport_id"] == plan.transport_id
    assert shape["counts"]["declared_vectors"] == len(EXPECTED)
    assert shape["files"][FILE]["assigned_slots"] == k
    assert shape["predicted_wall_s"] is None and shape["history"]["status"] == "absent"
    return plan


def run_worker(
    env: dict[str, Path],
    plan: ShardPlan,
    i: int,
    attempt: str,
    resource: str,
    local_data: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    drift: bool = False,
) -> Path:
    root = env["root"]
    assert local_data.resolve().is_relative_to(root.resolve())
    home = local_data.parent
    tree = shutil.copytree(env["tree"], home / "relocated-source")
    local = shutil.copytree(root / "plan", home / "relocated-plan")
    module = home / "empty.so"
    module.write_bytes(b"")
    out = home / "report"
    events = home / "events.txt"
    assert not events.exists()
    assert load_shard_plan(local, testcases_root=tree) == plan
    assert [f.relative_to(tree).as_posix() for f in tree.rglob("*.py")] == [FILE]
    assert (tree / FILE).read_text(encoding="utf-8") == COLD_SOURCE
    expected = plan.shards[i].nodeids
    original = test_cmd.run_isolated_pytest_units
    invocations = []

    def guard(units: list[str], *args: Any, **kw: Any) -> int:
        invocations.append(tuple(units))
        assert not drift and module.read_bytes() == b""
        assert test_cmd.get_testcases_root().resolve() == tree.resolve()
        assert test_cmd._TESTCASES_DIR.resolve() == tree.resolve()
        assert (tree / FILE).read_text(encoding="utf-8") == COLD_SOURCE
        assert units == [str(tree / FILE)]
        binding = kw["shard_binding"]
        assert binding.plan == plan and binding.assignment.nodeids == expected
        assert set(expected) <= set(EXPECTED)
        return original(units, *args, **kw)

    with monkeypatch.context() as mp:
        mp.setenv("PKCS11_CHECK_DATA_DIR", str(local_data))
        mp.setattr(test_cmd, "get_testcases_root", lambda: tree)
        mp.setattr(test_cmd, "_TESTCASES_DIR", tree)
        mp.setattr(test_cmd, "run_isolated_pytest_units", guard)
        run(
            [
                "test",
                "--module",
                str(module),
                "--shard-plan",
                str(local),
                "--shard-index",
                str(i),
                "--shard-attempt-id",
                attempt,
                "--shard-resource-id",
                resource,
                "--runtime-equivalence-sha256",
                HEX_RUNTIME,
                "--isolation",
                "file",
                "--output",
                "json",
                "--output-file",
                str(out / "results.json"),
            ],
            2 if drift else 0,
        )
    receipt = json.loads((out / RECEIPT_FILENAME).read_bytes())
    assert (receipt["attempt_id"], receipt["resource_id"]) == (attempt, resource)
    if drift:
        assert receipt["terminal_reason"] == "drift"
        assert not invocations and not events.exists()
        return out
    assert len(invocations) == 1 and receipt["state"] == "completed"
    observed = events.read_text(encoding="utf-8").splitlines()
    assert observed[0] == "setup" and observed[-1] == "teardown"
    assert sorted(observed[1:-1]) == [n.split("[")[1][:-1] for n in expected]
    rows = [json.loads(line) for line in (out / "report.jsonl").read_bytes().splitlines()]
    calls = [r for r in rows if r.get("$report_type") == "TestReport"]
    assert len(calls) == 3 * len(expected)
    for n in expected:
        phases = [r for r in calls if r["nodeid"].rsplit("/", 1)[-1] == n]
        assert [r["when"] for r in phases] == ["setup", "call", "teardown"]
        assert [r["outcome"] for r in phases] == [
            "passed",
            "skipped" if n in UNSUPPORTED else "passed",
            "passed",
        ]
    return out


def test_separate_production_with_different_clock_refuses_before_dispatch(
    arithmetic: dict[str, Path],
    sources: Pins,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = arithmetic
    root = env["root"]
    original = root / "prepare"
    prepare(original)
    snapshot = request(original, "--verify-snapshot")
    exact = snapshot["corpus_receipt_sha256"]
    monkeypatch.setattr(shard_cmd, "_pin_manifest", lambda: sources)
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(original))
    assert env["module"].read_bytes() == b""
    (env["tree"] / FILE).write_text(COLD_SOURCE, encoding="utf-8")
    main = make(env, root / "plan", 3)
    # A separately prepared source can hit the same lookup key but not this
    # run. Exercise the worker's own pre-dispatch drift check independently.
    later = root / "other-run" / "data"
    prepare(later, 1)
    assert request(later, "--verify-snapshot")["cache_key"] == snapshot["cache_key"]
    request(later, "--verify-snapshot", "--expect-receipt", exact, code=1)
    run_worker(env, main, 0, "other-run", "unused-0", later, monkeypatch, drift=True)


def test_prepare_once_transfer_execute_and_reduce(
    arithmetic: dict[str, Path],
    sources: Pins,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = arithmetic
    root = env["root"]
    original = root / "prepare"
    assert request(original, "--verify-snapshot", code=1)["status"] == "miss"
    prepare(original)
    snapshot = request(original, "--verify-snapshot")
    exact = snapshot["corpus_receipt_sha256"]
    monkeypatch.setattr(shard_cmd, "_pin_manifest", lambda: sources)
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(original))
    assert env["module"].read_bytes() == b""
    (env["tree"] / FILE).write_text(COLD_SOURCE, encoding="utf-8")
    main = make(env, root / "plan", 3)
    target = make(env, root / "next", 2)
    assert main.corpus_receipt_sha256 == target.corpus_receipt_sha256 == exact
    assert main.plan_id != target.plan_id and not (root / "events.txt").exists()
    # Exactly one worker observes no applicable cases. Its absence cannot
    # later be excused on the basis of those historical observations.
    assert set(main.shards[1].nodeids) == UNSUPPORTED
    assert not (root / "events.txt").exists()
    tickets = [
        dict(shard_id=i, attempt_id=f"run-{i}", resource_id=f"fixture-{i}", receipt_sha256=None)
        for i in range(3)
    ]
    copies = []
    # No issue or retry selection is inferred from downloads. Freeze the
    # originally issued labels plus the pre-transfer receipt digest.
    for i in (2, 0, 1):
        issued = tickets[i]
        data = shutil.copytree(original, root / f"worker-{i}" / "data")
        request(data, "--verify-snapshot", "--expect-receipt", exact)
        out = run_worker(
            env, main, i, str(issued["attempt_id"]), str(issued["resource_id"]), data, monkeypatch
        )
        issued["receipt_sha256"] = hashlib.sha256((out / RECEIPT_FILENAME).read_bytes()).hexdigest()
        copies.append(shutil.copytree(out, root / "intake" / str(i)))
    index = root / "issued.json"
    index.write_text(
        json.dumps(
            dict(schema=1, plan_id=main.plan_id, transport_id=main.transport_id, shards=tickets)
        ),
        encoding="utf-8",
    )
    for mode, policy, supplied, code in (
        ("applicable", "applicable", copies, 0),
        ("strict", "all", copies, 1),
        ("missing", "applicable", copies[:-1], 1),
    ):
        output = root / mode
        run(
            [
                "merge-shards",
                "--plan",
                str(root / "plan"),
                "--expect-receipts",
                str(index),
                "--project-vector-costs",
                str(root / "next"),
                "--require-vectors",
                policy,
                "-o",
                str(output),
                *map(str, supplied),
            ],
            code,
        )
        merged = json.loads((output / "results.json").read_bytes())
        block = merged["shards"]["plan"]
        missing = [1] if mode == "missing" else []
        assert block["receipt_set"]["not_supplied"] == block["missing_shard_ids"] == missing
        assert block["vector_requirement"]["satisfied"] == (code == 0)
        raw = (output / "vector-coverage.jsonl").read_bytes()
        coverage = block["vector_coverage"]
        assert coverage["sha256"] == hashlib.sha256(raw).hexdigest()
        assert coverage["planned"] == 7
        assert (
            merged["summary"]["passed"]
            == coverage["positive_checks"]
            == coverage["checked"]
            == coverage["attempted"]
            == 5
        )
        assert coverage["states"] == {"checked": 5, "missing" if missing else "unsupported": 2}
        assert coverage["accounting_complete"] == (not missing)
        assert not coverage["fully_checked"]
        assert merged["summary"].get("skipped", 0) == (0 if missing else 2)
        assert merged["summary"]["total"] == (5 if missing else 7)
        rows = [json.loads(line) for line in raw.splitlines()]
        assert sorted(row["nodeid"] for row in rows) == list(EXPECTED)
        for row in rows:
            n = row["nodeid"]
            i = row["shard_id"]
            assert n in main.shards[i].nodeids
            expected = (
                "missing" if i in missing else "unsupported" if n in UNSUPPORTED else "checked"
            )
            assert row["state"] == expected
            if expected == "missing":
                assert row["attempted"] is row["checked"] is None
            else:
                if n in UNSUPPORTED:
                    assert row["reason"] == {
                        "kind": "mechanism-not-advertised",
                        "name": "CKM_ABSENT",
                        "id": 9,
                    }
                assert row["attempt_id"] == tickets[i]["attempt_id"]
                assert row["attempted"] is row["checked"] is (expected == "checked")
        projection = block["vector_cost_projection"]
        if mode == "applicable":
            assert coverage["status"] == "partial_applicability" and coverage["checked"] == 5
            assert (
                projection["status"] == "projected"
                and projection["target_plan_id"] == target.plan_id
            )
            assert projection["predicted_wall_us"] is None
            for j, shard in enumerate(target.shards):
                projected = projection["shards"][j]
                for label in ("checked", "unsupported"):
                    calls = [
                        r["phase_us"][1]
                        for r in rows
                        if r["nodeid"] in shard.nodeids and r["state"] == label
                    ]
                    assert projected[label]["count"] == len(calls)
                    assert projected[label]["known_call_us"] == (sum(calls) or None)
        else:
            assert projection["status"] == "ignored" and projection["reason"] == "unaccepted-source"
        assert merged["summary"]["incomplete"] == bool(missing)
