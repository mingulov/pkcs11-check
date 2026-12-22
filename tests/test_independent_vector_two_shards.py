"""One strict indexed merge of two actual provider-free vector attempts."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
from collections import defaultdict
from dataclasses import replace
from pathlib import Path
from xml.etree import ElementTree

import pytest
from rich.console import Console

from pkcs11_check import provenance
from pkcs11_check.core import file_runner as runner
from pkcs11_check.core._run_guard import run_artifact_guard
from pkcs11_check.core.cleanup_evidence import CLEANUP_EVIDENCE_ENV
from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
from pkcs11_check.core.independent_vector_execution import run_guarded_independent_vector_attempt
from pkcs11_check.core.independent_vector_scope import freeze_independent_vector_batches
from pkcs11_check.core.local_workers import PreparedTarget
from pkcs11_check.core.shard_execution import (
    ALLOWED_NODEIDS_ENV,
    RECEIPT_FILENAME,
    build_started_receipt,
    load_shard_receipt,
    write_shard_receipt,
)
from pkcs11_check.core.vector_partition import vector_id
from pkcs11_check.core.worker_observations import ClientModuleObservation, WorkerResourceObservation
from tests.test_independent_vector_runner import _RecordedTarget, _seal
from tests.test_independent_vector_scope import _Fixture
from tests.test_independent_vector_scope import scenario as scenario
from tests.test_receipt_index import invoke, packet

_TOY_FIXTURE = r"""
import json
import os
from pathlib import Path

import pytest
from pkcs11_check.core import vector_dispatch


def pytest_configure(config):
    assert Path(vector_dispatch.__file__).resolve().parents[2] == Path(os.environ["PYTHONPATH"])
    config.addinivalue_line("markers", "independent_vector: inert arithmetic")


def pytest_collection_modifyitems(config, items):
    scope = Path(os.environ["PKCS11_CHECK_SHARD_ALLOWED_NODEIDS"])
    assert scope == Path.cwd() / "allowed.vectors.json"
    assert len(items) == 8
    selected, siblings = vector_dispatch.select_items(scope, items, final=False)
    items[:] = selected
    config.hook.pytest_deselected(items=siblings)


def pytest_collection_finish(session):
    vector_dispatch.select_items(Path.cwd() / "allowed.vectors.json", session.items, final=True)


def pytest_runtest_setup(item):
    proof = Path(os.environ["SYNTHETIC_ATTESTATION"])
    assert proof == Path.cwd() / "target-attestation.json"
    if not proof.exists():
        proof.write_text(os.environ["SYNTHETIC_ALIAS"], encoding="ascii")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    report = yield
    if report.when == "call" and report.passed:
        report.user_properties.append(("pkcs11_vector", {
            "schema": 1, "id": item.callspec.params["vec_id"],
            "stage": "checked", "reason": None,
        }))
    return report


@pytest.hookimpl(tryfirst=True)
def pytest_sessionfinish(session, exitstatus):
    if int(exitstatus) or not Path("target-attestation.json").is_file():
        return
    cleanup = Path(os.environ["PKCS11_CHECK_CLEANUP_EVIDENCE"])
    assert cleanup == Path.cwd() / "report.jsonl.cleanup.jsonl"
    # Synthetic lifecycle records only; no provider, device or token is opened.
    with cleanup.open("x", encoding="ascii") as stream:
        seq = 0
        for kind in ("session_close", "module_finalize"):
            for phase in ("intent", "outcome"):
                seq += 1
                row = {"schema": 1, "seq": seq, "kind": kind, "phase": phase, "pid": os.getpid()}
                if phase == "outcome":
                    row.update(rv=0, outcome="ok")
                stream.write(json.dumps(row) + "\n")
"""

_TOY_ARITHMETIC = r"""
import os
import time
from pathlib import Path

import pytest


@pytest.mark.independent_vector
@pytest.mark.parametrize("vec_id", [f"n{i}" for i in range(8)])
def test_product(vec_id, record_property):
    n = int(vec_id[1:]) + 3
    answer = sum(range(1, 2 * n, 2))
    assert answer == n * n
    record_property("arithmetic_square", answer)
    shared = Path(os.environ["SYNTHETIC_COORDINATION"])
    alias = os.environ["SYNTHETIC_ALIAS"]
    peers = os.environ["SYNTHETIC_PEERS"].split(",")
    assert alias in peers and len(peers) in (2, 3)
    (shared / alias).touch(exist_ok=True)
    (shared / vec_id).touch(exist_ok=False)
    cutoff = time.monotonic() + 6
    while not all((shared / peer).is_file() for peer in peers):
        assert time.monotonic() < cutoff, "bounded arithmetic rendezvous did not overlap"
        time.sleep(0.01)
"""

_PHASES = ("setup", "call", "teardown")
_FILES = ("report.jsonl", "results.json", "outcomes.jsonl", "diagnostics.jsonl", RECEIPT_FILENAME)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _rows(path: Path):
    return [json.loads(row) for row in path.read_bytes().splitlines() if row.strip()]


def _closed_shard(scenario, shard_id, width, tmp, real_popen, monkeypatch):
    root, plan = scenario.root, scenario.binding.plan
    shard = plan.shards[shard_id]
    (filename,) = shard.files
    source = root / filename
    attempt = tmp / f"attempt-{shard_id}"
    private = attempt / "private"
    parent, shared = private / "parent", private / "coordination"
    for folder in (attempt, private, parent, shared):
        folder.mkdir(mode=0o700)
    artifacts = tuple(attempt / leaf for leaf in _FILES)
    pin = private / "pytest.ini"
    pin.write_bytes(b"[pytest]\n")
    aliases = tuple(f"toy-{shard_id}-{i}" for i in range(width))
    reserved = tuple(ReceiptWorkerBinding(alias, i, None) for i, alias in enumerate(aliases))
    binding = replace(
        scenario.binding,
        shard_index=shard_id,
        attempt_id=f"arith-attempt-{shard_id}",
        resource_id=f"arith-resource-{shard_id}",
        attempt_dir=attempt,
        worker_bindings=reserved,
    )
    collections = {alias: scenario.rows() for alias in aliases}
    batches = freeze_independent_vector_batches(
        binding,
        root=root,
        worker_ids=aliases,
        worker_collections=collections,
        admitted_width=width,
    )
    assert len(batches) == width
    assert tuple(batch.portable_ids for batch in batches) == tuple(
        shard.nodeids[start::width] for start in range(width)
    )
    assert all(batch.source == source and len(batch.parent_display_ids) == 8 for batch in batches)
    actual = tuple(
        replace(worker, raw_slot_id=10 * shard_id + i) for i, worker in enumerate(reserved)
    )
    targets = tuple(
        PreparedTarget(alias, f"toy-preparation-{alias}", f"toy-generation-{shard_id}")
        for alias in aliases
    )
    resources = tuple(
        WorkerResourceObservation(
            row.worker_id,
            binding.attempt_id,
            slot_index=row.slot_index,
            raw_slot_id=row.raw_slot_id,
        )
        for row in actual
    )
    config_path_pin = runner.independent_pytest_args(root, pin)
    safe = tuple(
        a for a in config_path_pin if a not in {"-ppkcs11_check.plugin", "-ppytest_timeout"}
    )
    assert "-ppytest_reportlog.plugin" in safe
    flags = (*safe, "-q", "--tb=short", "--no-header")

    def only_toy_config(arg_root, arg_pin):
        assert (arg_root, arg_pin) == (root, pin) and pin.read_bytes() == b"[pytest]\n"
        return safe

    product_src = Path(__file__).resolve().parents[1] / "src"
    assert Path(runner.__file__).resolve().is_relative_to(product_src)
    common = {
        "PYTHONPATH": str(product_src),
        "PYTHONSAFEPATH": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "SYNTHETIC_COORDINATION": str(shared),
        "SYNTHETIC_PEERS": ",".join(aliases),
    }
    workers = tuple(
        runner.IndependentFileWorker(
            row,
            row.alias,
            {**common, "SYNTHETIC_ALIAS": row.alias},
            flags,
        )
        for row in targets
    )
    child_keys = set(common) | {
        "SYNTHETIC_ALIAS",
        "SYNTHETIC_ATTESTATION",
        "TMPDIR",
        "TEMP",
        "TMP",
        ALLOWED_NODEIDS_ENV,
        CLEANUP_EVIDENCE_ENV,
        runner.RUN_ID_ENV,
        runner.ISOLATION_ENV,
        runner._UNIT_CHILD_ENV,
        "PKCS11_CHECK_FRAMEWORK_VERSION",
    }
    frozen = {
        path: _sha(path)
        for path in (source, root / "conftest.py", pin, *(tmp / "plan").rglob("*"))
        if path.is_file()
    }
    launched = {}
    finished = []
    launch_lock = threading.Lock()

    def verify_inputs() -> None:
        assert all(path.is_file() and _sha(path) == digest for path, digest in frozen.items())
        finished.append(len(launched))

    def only_declared_children(argv, **kwargs):
        cwd, env = kwargs.get("cwd"), kwargs.get("env")
        if (
            not isinstance(cwd, Path)
            or cwd.parent != private
            or not cwd.name.startswith("unit-")
            or cwd.resolve(strict=True) != cwd
            or argv
            != [
                sys.executable,
                "-m",
                "pytest",
                str(source),
                *flags,
                "--report-log",
                str(cwd / "report.jsonl"),
            ]
            or not isinstance(env, dict)
            or set(env) != child_keys
            or any(env[key] != value for key, value in common.items())
            or env["SYNTHETIC_ALIAS"] not in aliases
            or env[ALLOWED_NODEIDS_ENV] != str(cwd / "allowed.vectors.json")
            or env[CLEANUP_EVIDENCE_ENV] != str(cwd / "report.jsonl.cleanup.jsonl")
            or env["SYNTHETIC_ATTESTATION"] != str(cwd / "target-attestation.json")
            or any(env[key] != str(cwd) for key in ("TMPDIR", "TEMP", "TMP"))
            or kwargs.get("start_new_session") is not True
            or kwargs.get("stdout") != subprocess.PIPE
            or kwargs.get("stderr") != subprocess.PIPE
            or set(kwargs) != {"cwd", "env", "start_new_session", "stdout", "stderr"}
        ):
            pytest.fail("Out-of-scope arithmetic subprocess")
        scope = json.loads((cwd / "allowed.vectors.json").read_bytes())
        (batch,) = [row for row in batches if list(row.display_ids) == scope["assigned"]]
        assert scope == {
            "schema": 1,
            "parent": list(batch.parent_display_ids),
            "assigned": list(batch.display_ids),
        }
        alias = env["SYNTHETIC_ALIAS"]
        with launch_lock:
            assert alias not in launched and batch.key not in {v[1].key for v in launched.values()}
            child = real_popen(argv, **kwargs)
            launched[alias] = (child, batch, cwd)
            return child

    try:
        with monkeypatch.context() as scoped, run_artifact_guard(*artifacts):
            scoped.setattr(runner, "independent_pytest_args", only_toy_config)
            scoped.setattr(runner, "_unit_timeout_seconds", lambda *_args, **_kw: 12)
            scoped.setattr(subprocess, "Popen", only_declared_children)
            write_shard_receipt(artifacts[-1], build_started_receipt(binding))
            result = run_guarded_independent_vector_attempt(
                binding,
                batches=batches,
                workers=workers,
                root=root,
                requested=width,
                host_limit=width,
                timeout=12,
                prepare_attestation=_RecordedTarget,
                verify_attestation=_seal,
                bind_environment=lambda env, _alias: dict(env),
                console=Console(quiet=True),
                accounting=runner.IndependentRunAccounting(
                    f"20261222T12150{shard_id}000000Z-p123-a1b2c3d4"
                ),
                worker_bindings=actual,
                resources=resources,
                local_module=ClientModuleObservation(unavailable_reason="not_available"),
                verify_inputs=verify_inputs,
            )
    finally:
        for child, _, _ in launched.values():
            assert child.returncode is not None, "Owned child closure was not observed"
            with pytest.raises(ProcessLookupError):
                os.killpg(child.pid, 0)
    assert finished == [0, width]
    assert set(launched) == set(aliases) and len({p.pid for p, _, _ in launched.values()}) == width
    assert all(child.returncode == 0 for child, _, _ in launched.values())
    assert result.exit_code == 0
    schedule = result.schedule
    assert (schedule.requested, schedule.admitted, schedule.peak, schedule.observed_child_peak) == (
        width,
        width,
        width,
        width,
    )
    assert not (schedule.stopped or schedule.unissued or schedule.quarantined)
    receipt = result.receipt
    assert receipt == load_shard_receipt(artifacts[-1])
    assert receipt.state == "completed" and receipt.cleanup_evidence == "verified"
    assert receipt.outcome_count == 4 and not receipt.unaccounted_nodeids
    assert receipt.artifact_sha256 == dict(
        zip(
            ("report", "results", "outcomes", "diagnostics"),
            map(_sha, artifacts[:4]),
            strict=True,
        )
    )
    assert (attempt / "report.jsonl").read_bytes() == (parent / "report.jsonl").read_bytes()
    assert {
        row["nodeid"]: row["outcome"] for row in _rows(attempt / "outcomes.jsonl")
    } == dict.fromkeys(
        shard.nodeids,
        "passed",
    )
    assert {p.name for p in shared.iterdir()} == set(aliases) | {
        vector_id(node) for node in shard.nodeids
    }
    private_hashes = {}
    by_alias = {}
    for alias, (child, batch, cwd) in launched.items():
        by_alias[alias] = set(batch.portable_ids)
        capture = cwd / "verified" / "report.jsonl"
        verdict = json.loads((cwd / "verdict.json").read_bytes())
        assert verdict["status"] == "verified" and verdict["report_sha256"] == _sha(capture)
        assert capture.read_bytes() == (cwd / "report.jsonl").read_bytes()
        assert json.loads((cwd / "process.json").read_bytes())["observation"]["pid"] == child.pid
        private_hashes[capture] = _sha(capture)
    return attempt, by_alias, {**private_hashes, **{path: _sha(path) for path in artifacts}}


@pytest.mark.skipif(sys.platform != "linux", reason="owned POSIX arithmetic subprocess control")
def test_full_two_external_vector_shards_merge_eight_arithmetic_cases(
    scenario: _Fixture,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, root = scenario.binding.plan, scenario.root
    assert len(plan.shards) == 2
    roster = [set(shard.nodeids) for shard in plan.shards]
    assert list(map(len, roster)) == [4, 4]
    assert roster[0].isdisjoint(roster[1]) and roster[0] | roster[1] == set(plan.admitted)
    (leaf,) = plan.vector_files
    (root / leaf).write_text(_TOY_ARITHMETIC, encoding="ascii")
    (root / "conftest.py").write_text(_TOY_FIXTURE, encoding="ascii")

    popen = subprocess.Popen

    def forbid(*_args, **_kwargs):
        pytest.fail("Subprocess outside the two bounded arithmetic attempts")

    monkeypatch.setattr(subprocess, "Popen", forbid)
    monkeypatch.setattr(provenance, "framework_repo_root", lambda: None)
    a, workers_a, pinned_a = _closed_shard(scenario, 0, 3, tmp_path, popen, monkeypatch)
    b, workers_b, pinned_b = _closed_shard(scenario, 1, 2, tmp_path, popen, monkeypatch)
    assert set(workers_a).isdisjoint(workers_b)
    shards = [load_shard_receipt(path / RECEIPT_FILENAME) for path in (a, b)]
    assert len({row.attempt_id for row in shards}) == len({row.resource_id for row in shards}) == 2

    expected = packet(plan, [a, b])
    merged = invoke(
        tmp_path,
        [b, a],
        index=expected,
        code=0,
        flags=("--case-junit", "--require-vectors", "all"),
    )
    block = merged["shards"]["plan"]
    assert block["receipt_set"]["counts"] == {"planned": 2, "issued": 2, "supplied": 2, "sealed": 2}
    assert block["missing_shard_ids"] == block["unaccounted_nodeids"] == []
    assert [row["shard_id"] for row in block["shards"]] == [0, 1]
    assert all(row["included"] for row in block["shards"])
    for row, owners in zip(block["shards"], (workers_a, workers_b), strict=True):
        assert {unit["worker_id"]: set(unit["nodeids"]) for unit in row["worker_units"]} == owners
        assert all(unit["disposition"] == "verified" for unit in row["worker_units"])
    assert merged["summary"]["passed"] == merged["summary"]["total"] == 8
    assert merged["summary"]["incomplete"] is False
    coverage = block["vector_coverage"]
    assert coverage["positive_checks"] == coverage["checked"] == coverage["planned"] == 8
    assert coverage["accounting_complete"] and coverage["states"] == {"checked": 8}
    case_effects = _rows(tmp_path / "merged/vector-coverage.jsonl")
    assert len(case_effects) == 8 and {r["nodeid"] for r in case_effects} == set(plan.admitted)
    assert all(
        r["nodeid"] in roster[r["shard_id"]] and r["state"] == "checked" for r in case_effects
    )

    report = _rows(tmp_path / "merged/report.jsonl")
    case_rows = [r for r in report if r.get("$report_type") == "TestReport"]
    assert len(case_rows) == 24
    by_node = defaultdict(list)
    for row in case_rows:
        node = row["nodeid"]
        assert row["outcome"] == "passed"
        by_node[node].append(row["when"])
        if row["when"] == "call":
            n = int(vector_id(node)[1:]) + 3
            assert ["arithmetic_square", (2 * n - 1) * n - (n - 1) * n] in row["user_properties"]
    assert dict(by_node) == {node: list(_PHASES) for node in plan.admitted}
    xml = ElementTree.parse(tmp_path / "merged/junit.xml")
    exact_xml = [
        case for case in xml.findall(".//testcase") if case.get("classname") == "pkcs11-check.cases"
    ]
    assert len(exact_xml) == 8 and {case.attrib["name"] for case in exact_xml} == set(plan.admitted)
    assert all(not len(case) for case in exact_xml)
    assert all(_sha(path) == digest for path, digest in (pinned_a | pinned_b).items())
    assert not list(root.rglob("*.pyc"))
