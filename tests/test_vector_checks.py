"""Positive checks are obligations on exact IDs, not interchangeable totals."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

import pytest

from tests.test_shard_plan import _capability, _selection
from tests.test_shard_plan_merge import _merge_cli, _plan_file, _planned_shard
from tests.test_vector_costs import attempt, tree
from tests.test_vector_merge import reports
from tests.test_vector_shard_cli import _planner_env as _planner_env
from tests.test_vector_shard_cli import arithmetic as arithmetic
from tests.test_vector_shard_plan import FILE, cases, vector_plan

RECORD = "--record-vector-checks"
KEEP = "--preserve-vector-checks"
POLICY = "vector-checks.json"


def _merge(
    root: Path, workers: list[Path], *args: str, code: int = 0, dest: str = "out"
) -> dict[str, Any]:
    out = root / dest
    cli = _merge_cli(
        [
            "--plan",
            str(root / "plan"),
            "--output",
            str(out),
            *args,
            *map(str, workers),
        ]
    )
    assert cli.exit_code == code, (cli.exception, cli.output)
    if code == 2:
        assert "refused" in cli.output
        return {}
    if RECORD in args or KEEP in args:
        assert "vector-checks:" in "".join(cli.output.splitlines())
    return json.loads((out / "results.json").read_bytes())["shards"]["plan"]


def _reference(root: Path, *, absent: tuple[int, ...] = (1, 8)) -> Path:
    plan = vector_plan(root / "plan", 1, 11, extra=2)
    one = attempt(root, plan, 0, unsupported=absent)
    normal = _merge(root, [one], dest="default")
    assert "vector_checks" not in normal
    assert not (root / "default" / POLICY).exists()
    block = _merge(root, [one], RECORD)
    path = root / "out" / POLICY
    ref = json.loads(path.read_bytes())
    checks = block["vector_checks"]
    assert checks["satisfied"] is True and checks["status"] == "recorded"
    assert checks["recorded_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert ref["plan_id"] == plan.plan_id and ref["transport_id"] == plan.transport_id
    assert ref["coverage_sha256"] == normal["vector_coverage"]["sha256"]
    assert ref["schema"] == 1 and ref["admitted"] == 13 and ref["positive"] == 11 - len(absent)
    assert ref["scope_sha256"] == checks["scope_sha256"]
    # Independent encoding, including the two ordinary IDs before the vectors.
    positives = {n for j, n in enumerate(cases(FILE, 11)) if j not in absent}
    bits = sum(1 << i for i, n in enumerate(plan.admitted) if n in positives)
    assert ref["mask"] == bits.to_bytes(2, "little").hex()
    return path


@pytest.mark.parametrize("absent", [(1, 8), (1,), (3, 7), tuple(range(11))])
def test_preserve_positive_set_across_worker_counts(
    tmp_path: Path, absent: tuple[int, ...]
) -> None:
    ref = _reference(tmp_path / "base")
    before = tree(ref.parent)
    plan = vector_plan(tmp_path / "plan", 3, 11, extra=2)
    workers = [attempt(tmp_path, plan, i, unsupported=absent) for i in (2, 0, 1)]
    lost = set(absent) - {1, 8}
    gained = {1, 8} - set(absent)
    block = _merge(tmp_path, workers, KEEP, str(ref), RECORD, "--case-junit", code=int(bool(lost)))
    checks = block["vector_checks"]
    assert checks["satisfied"] is (not lost)
    assert checks["status"] == ("lost" if lost else "preserved")
    assert checks["reference_sha256"] == hashlib.sha256(ref.read_bytes()).hexdigest()
    assert checks["lost"] == len(lost) and checks["gained"] == len(gained)
    assert checks["retained"] == 9 - len(lost)
    assert block["vector_coverage"]["positive_checks"] == 11 - len(absent)
    rows = [
        json.loads(row)
        for row in (tmp_path / "out" / "vector-coverage.jsonl").read_bytes().splitlines()
    ]
    assert len(rows) == 11
    assert {r["nodeid"] for r in rows if r["reference_positive"] and r["state"] != "checked"} == {
        cases(FILE, 11)[i] for i in lost
    }
    assert {
        r["nodeid"] for r in rows if not r["reference_positive"] and r["state"] == "checked"
    } == {cases(FILE, 11)[i] for i in gained}
    assert (tmp_path / "out" / POLICY).exists() is (not lost)
    assert (checks["recorded_sha256"] is None) is bool(lost)
    xml = ET.parse(tmp_path / "out" / "junit.xml").getroot()
    assert int(xml.attrib["errors"]) == int(bool(lost))
    assert tree(ref.parent) == before


@pytest.mark.parametrize(
    "change",
    [
        {"module_sha256": "e" * 64},
        {"runtime_equivalence_sha256": "e" * 64},
        {"corpus_receipt_sha256": "e" * 64},
        {"product_tree_sha256": "e" * 64},
        {"package_version": "9.9.9"},
        {"slot_selector_value": 1},
        {"requested_interface": "3.0"},
        {"capability_identity": replace(_capability(), advertised_mechanisms=("OTHER",))},
        {"selection": replace(_selection(), match="changed")},
        {"n": 10},
        {"extra": 1},
    ],
)
def test_different_context_is_not_a_measurement(tmp_path: Path, change: dict[str, Any]) -> None:
    ref = _reference(tmp_path / "base")
    plan = vector_plan(tmp_path / "plan", 1, **{"n": 11, "extra": 2, **change})
    block = _merge(tmp_path, [attempt(tmp_path, plan, 0)], KEEP, str(ref), RECORD, code=1)
    checks = block["vector_checks"]
    assert checks["satisfied"] is False and checks["status"] == "incompatible"
    assert checks["lost"] is checks["retained"] is checks["gained"] is None
    assert not (tmp_path / "out" / POLICY).exists()
    assert b"reference_positive" not in (tmp_path / "out" / "vector-coverage.jsonl").read_bytes()


@pytest.mark.parametrize("defect", ["empty", "missing", "failed", "xfailed", "worker", "policy"])
def test_no_baseline_from_unaccepted_measurement(tmp_path: Path, defect: str) -> None:
    plan = vector_plan(tmp_path / "plan", 2, 11)
    args = [RECORD]
    if defect == "policy":
        args.extend(["--require-vectors", "all"])
    absent = tuple(range(11)) if defect == "empty" else (2,)
    target = cases(FILE, 11)[0]
    (owner,) = [s.shard_id for s in plan.shards if target in s.nodeids]
    one = attempt(
        tmp_path,
        plan,
        owner,
        unsupported=absent,
        failure=defect == "failed",
        xfail=defect == "xfailed",
    )
    workers = [one]
    if defect == "worker":
        workers.append(_planned_shard(tmp_path, plan, 1 - owner, started_only=True))
    elif defect != "missing":
        workers.append(attempt(tmp_path, plan, 1 - owner, unsupported=absent))
    block = _merge(tmp_path, workers, *args, code=1)
    checks = block["vector_checks"]
    assert checks["satisfied"] is False
    assert checks["status"] == ("no-positive" if defect == "empty" else "unaccepted")
    assert checks["recorded_sha256"] is None
    assert not (tmp_path / "out" / POLICY).exists()


def test_overwriting_a_reference_and_using_a_legacy_plan_are_refused(tmp_path: Path) -> None:
    ref = _reference(tmp_path)
    before = tree(ref.parent)
    _merge(tmp_path, [tmp_path / "shard0"], KEEP, str(ref), code=2)
    assert tree(ref.parent) == before
    other = tmp_path / "plain"
    plan, _ = _plan_file(other)
    workers = [_planned_shard(other, plan, i) for i in range(len(plan.shards))]
    _merge(other, workers, RECORD, code=2)
    assert not (other / "out").exists()
    for opts in [[RECORD], [KEEP, str(ref)]]:
        cli = _merge_cli(["-o", str(other / "legacy"), *opts, *map(str, workers)])
        assert cli.exit_code == 2 and "--plan" in cli.output
        assert not (other / "legacy").exists()


@pytest.mark.parametrize(
    "defect",
    [
        "hash",
        "duplicate",
        "too-large",
        "counter",
        "shape",
        "ordinary",
        "padding",
        "scope",
        "zero",
        "truncated",
    ],
)
def test_invalid_policy_never_replaces_a_published_result(tmp_path: Path, defect: str) -> None:
    reference = _reference(tmp_path / "base")
    ref = json.loads(reference.read_bytes())
    plan = vector_plan(tmp_path / "plan", 1, 11, extra=2)
    workers = [attempt(tmp_path, plan, 0)]
    _merge(tmp_path, workers, RECORD)
    out = tmp_path / "out"
    before = tree(out)
    path = tmp_path / "previous.json"
    seal = ref.pop("sha256")
    if defect == "ordinary":
        ref.update(
            mask=(int.from_bytes(bytes.fromhex(ref["mask"]), "little") | 1)
            .to_bytes(2, "little")
            .hex(),
            positive=10,
        )
    elif defect == "padding":
        ref.update(
            mask=(int.from_bytes(bytes.fromhex(ref["mask"]), "little") | (1 << 15))
            .to_bytes(2, "little")
            .hex(),
            positive=10,
        )
    elif defect == "counter":
        ref.update(positive=True)
    elif defect == "shape":
        ref.update(schema=True)
    elif defect == "zero":
        ref.update(positive=0, mask="0000")
    elif defect == "scope":
        ref.update(scope_sha256="x")
    elif defect == "truncated":
        ref.update(mask=ref["mask"][:2])
    payload = json.dumps(ref, sort_keys=True, separators=(",", ":")).encode()
    assert isinstance(seal, str) and len(seal) == 64
    ref["sha256"] = "0" * 64 if defect == "hash" else hashlib.sha256(payload).hexdigest()
    data = json.dumps(ref).encode()
    if defect == "duplicate":
        data = b'{"schema": 1,' + data[1:]
    elif defect == "too-large":
        data += b" " * (1024 * 1024)
    path.write_bytes(data)
    from pkcs11_check.core.merge import PlannedMergeRefusedError, merge_planned_shard_dirs

    with pytest.raises(PlannedMergeRefusedError, match="vector checks"):
        merge_planned_shard_dirs(workers, out, plan=plan, preserve_vector_checks=path)
    assert tree(out) == before
    _merge(tmp_path, workers, KEEP, str(path), code=2)
    assert tree(out) == before


@pytest.mark.parametrize("defect", ["missing", "started", "failed", "xfailed"])
def test_unaccepted_evidence_does_not_claim_a_measured_loss(tmp_path: Path, defect: str) -> None:
    ref = _reference(tmp_path / "base")
    plan = vector_plan(tmp_path / "plan", 2, 11, extra=2)
    target = cases(FILE, 11)[0]
    (owner,) = [s.shard_id for s in plan.shards if target in s.nodeids]
    workers = [attempt(tmp_path, plan, 1 - owner)]
    if defect == "started":
        workers.append(_planned_shard(tmp_path, plan, owner, started_only=True))
    elif defect != "missing":
        workers.append(
            attempt(tmp_path, plan, owner, failure=defect == "failed", xfail=defect == "xfailed")
        )
    block = _merge(tmp_path, workers, KEEP, str(ref), RECORD, code=1)
    checks = block["vector_checks"]
    assert checks["status"] == "unaccepted"
    assert checks["retained"] is checks["lost"] is checks["gained"] is None
    assert not (tmp_path / "out" / POLICY).exists()
    rows = [
        json.loads(line)
        for line in (tmp_path / "out" / "vector-coverage.jsonl").read_bytes().splitlines()
    ]
    assert sum(row["reference_positive"] for row in rows) == 9
    wanted = {"started": "unfinished", "missing": "missing"}.get(defect, defect)
    assert any(
        row["nodeid"] == target and row["state"] == wanted and row["reference_positive"]
        for row in rows
    )


def test_reference_belongs_to_the_published_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ref = _reference(tmp_path)
    workers = [tmp_path / "shard0"]
    before = tree(ref.parent)
    write = Path.write_bytes

    def fail(path: Path, data: bytes) -> int:
        if path.name == POLICY:
            raise OSError("could not publish checks")
        return write(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_bytes", fail)
        _merge(tmp_path, workers, RECORD, code=2)
        assert tree(ref.parent) == before
    _merge(tmp_path, workers)
    assert not ref.exists()


def test_retention_gate_is_independent_of_existing_thresholds(tmp_path: Path) -> None:
    ref = _reference(tmp_path / "base")
    plan = vector_plan(tmp_path / "plan", 3, 11, extra=2)
    workers = [attempt(tmp_path, plan, i, unsupported=(3, 7)) for i in range(3)]
    vector_plan(tmp_path / "target", 2, 11, extra=2)
    args = ["--require-vectors", "applicable", "--project-vector-costs", str(tmp_path / "target")]
    regular = _merge(tmp_path, workers, *args, dest="regular")
    assert regular["vector_requirement"]["satisfied"] is True
    assert regular["vector_cost_projection"]["status"] == "projected"
    block = _merge(tmp_path, workers, *args, KEEP, str(ref), code=1)
    assert block["vector_requirement"]["satisfied"] is True
    assert block["vector_checks"]["lost"] == block["vector_checks"]["gained"] == 2
    assert block["vector_cost_projection"]["reason"] == "unaccepted-source"
    assert not (tmp_path / "out" / POLICY).exists()


@pytest.mark.parametrize("strict", [False, True])
def test_reference_respects_expected_review(tmp_path: Path, strict: bool) -> None:
    plan = vector_plan(tmp_path / "plan", 1, 3)
    worker = _planned_shard(tmp_path, plan, 0, report_rows=reports(plan, 0), session_exitstatus=0)
    policy = tmp_path / "review.toml"
    policy.write_text(
        f"version = 1\n[[case]]\nnodeid = '{plan.admitted[0]}'\n"
        "note = 'reviewed gap'\nreason = 'not_operational'\noperation = 'Sum'\n",
        encoding="utf-8",
    )
    flags = [RECORD, "--expected-failures", str(policy), "--case-junit"]
    if strict:
        flags.append("--fail-on-now-passing")
    block = _merge(tmp_path, [worker], *flags, code=int(strict))
    out = tmp_path / "out"
    assert block["vector_checks"]["status"] == ("unaccepted" if strict else "recorded")
    assert (out / POLICY).exists() is not strict
    result = json.loads((out / "results.json").read_bytes())
    assert result["expected_failures"]["cases"][0]["decision"] == "now_passing"
    assert result["summary"]["passed"] == 3
    xml = ET.parse(out / "junit.xml").getroot()
    assert int(xml.attrib["errors"]) == int(strict)


def test_completed_comparison_cannot_hide_skipped_cleanup(tmp_path: Path) -> None:
    ref = _reference(tmp_path / "base")
    plan = vector_plan(tmp_path / "plan", 1, 11, extra=2)
    target = cases(FILE, 11)[0]
    raw = reports(plan, 0)
    for row in raw:
        if row["nodeid"] == target and row["when"] == "teardown":
            row["outcome"] = "skipped"
    worker = _planned_shard(tmp_path, plan, 0, report_rows=raw, session_exitstatus=0)
    block = _merge(tmp_path, [worker], RECORD, KEEP, str(ref), "--case-junit", code=1)
    assert block["vector_coverage"]["skipped_teardowns"] == 1
    assert block["vector_coverage"]["checked"] == 11
    assert block["vector_coverage"]["positive_checks"] == 10
    assert block["vector_checks"]["status"] == "unaccepted"
    assert block["vector_checks"]["lost"] is None
    out = tmp_path / "out"
    assert not (out / POLICY).exists()
    xml = ET.parse(out / "junit.xml").getroot()
    assert xml.attrib["errors"] == "2"
    assert xml.find(f"./testcase[@name='{target}']/error[@type='unverified-teardown']") is not None
    assert xml.find("./testcase[@classname='pkcs11-check.plan']/error") is not None


def test_native_cli_detects_a_swap_at_equal_totals(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.test_vector_shard_cli import IDS, SOURCE, run_panel

    root = arithmetic["root"]
    # Keep the declaration identical. Only the simulated response changes.
    source = SOURCE.replace(
        "# Admission",
        "if vec_id in (Path(__file__).parent.parent/'absent.txt')"
        ".read_text(encoding='utf-8').split():\n"
        "        p11_vector.unsupported_mechanism('CKM_ABSENT',9)",
    )
    for k, absent in [(1, ("v0", "v1")), (2, ("v1", "v2"))]:
        (root / "absent.txt").write_text(" ".join(absent), encoding="utf-8")
        with monkeypatch.context() as patch:
            rows = run_panel(
                arithmetic,
                patch,
                k=k,
                source=source,
                overrides=dict.fromkeys(absent, "unsupported"),
                status="partial_applicability",
            )
        assert sum(r["checked"] for r in rows) == 5
        workers = [root / f"attempt-{i}" for i in reversed(range(k))]
        before = (root / "events.txt").read_bytes()
        if k == 1:
            _merge(root, workers, RECORD, dest="first")
            assert (root / "events.txt").read_bytes() == before
            for name in ("plan", "attempt-0", "out", "events.txt"):
                (root / name).rename(root / ("prior-" + name))
        else:
            ref = root / "first" / POLICY
            block = _merge(root, workers, KEEP, str(ref), RECORD, code=1, dest="compare")
            assert (root / "events.txt").read_bytes() == before
            checks = block["vector_checks"]
            assert checks["status"] == "lost"
            assert (checks["retained"], checks["lost"], checks["gained"]) == (4, 1, 1)
            ledger = (root / "compare" / "vector-coverage.jsonl").read_bytes().splitlines()
            assert {
                row["nodeid"]
                for row in map(json.loads, ledger)
                if row["reference_positive"] and not row["checked"]
            } == {IDS[2]}
            assert not (root / "compare" / POLICY).exists()


@pytest.mark.parametrize(
    "outcome", ["preserved", "incompatible", "lost"], ids=["unchanged", "different-module", "swap"]
)
def test_disregarded_timing_history_is_not_vector_scope(tmp_path: Path, outcome: str) -> None:
    from pkcs11_check.core.shard_plan import DurationHistory, load_shard_plan

    ref = _reference(tmp_path / "baseline")
    baseline = load_shard_plan(tmp_path / "baseline" / "plan")
    history = DurationHistory("ignored", "f" * 64, "file history is not a vector cost model")
    options = {"module_sha256": "b" * 64} if outcome == "incompatible" else {}
    plan = vector_plan(tmp_path / "plan", 3, 11, extra=2, duration_history=history, **options)
    assert baseline.duration_history.status == "absent"
    assert plan.duration_history == history
    assert baseline.admitted == plan.admitted and baseline.plan_id != plan.plan_id
    assert (baseline.module_sha256 != plan.module_sha256) is (outcome == "incompatible")
    # Two unsupported cases in every control: aggregate checked totals alone
    # cannot distinguish the incompatible, preserved, or swapped workloads.
    absent = (3, 7) if outcome == "lost" else (1, 8)
    workers = [attempt(tmp_path, plan, i, unsupported=absent) for i in (2, 0, 1)]
    block = _merge(tmp_path, workers, KEEP, str(ref), code=int(outcome != "preserved"))
    assert block["vector_coverage"]["positive_checks"] == 9
    assert block["vector_checks"]["status"] == outcome
    if outcome == "incompatible":
        assert block["vector_checks"]["retained"] is None
    else:
        lost = 2 if outcome == "lost" else 0
        assert block["vector_checks"]["retained"] == 9 - lost
        assert block["vector_checks"]["lost"] == block["vector_checks"]["gained"] == lost
