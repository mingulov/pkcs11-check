"""Actual stock worker/terminal/merge over a single fixed provider-free source."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
from rich.console import Console

from pkcs11_check import provenance
from pkcs11_check.core import file_runner as runner
from pkcs11_check.core.independent_receipt_evidence import ReceiptWorkerBinding
from pkcs11_check.core.local_workers import PreparedTarget
from pkcs11_check.core.shard_execution import (
    ALLOWED_NODEIDS_ENV,
    RECEIPT_FILENAME,
    build_started_receipt,
    write_shard_receipt,
)
from pkcs11_check.core.vector_partition import vector_id
from tests.test_independent_vector_runner import _RecordedTarget, _seal
from tests.test_independent_vector_scope import _Fixture, scenario

vector_scenario = scenario

# Source used only by the two actual fixture-free pytest children below.
_VectorFixture = r"""
import json
import os
from pathlib import Path

import pytest
from pkcs11_check.core._counters_durability import register_worker
from pkcs11_check.core.vector_dispatch import select_items


def pytest_configure(config):
    config.addinivalue_line("markers", "independent_vector: inert arithmetic")


def pytest_collection_modifyitems(config, items):
    path = Path(os.environ["PKCS11_CHECK_SHARD_ALLOWED_NODEIDS"])
    selected, siblings = select_items(path, items, final=False)
    items[:] = selected
    config.hook.pytest_deselected(items=siblings)


def pytest_collection_finish(session):
    select_items(Path(os.environ["PKCS11_CHECK_SHARD_ALLOWED_NODEIDS"]), session.items, final=True)


def pytest_runtest_setup(item):
    proof = Path(os.environ["SYNTHETIC_ATTESTATION"])
    assert proof == Path.cwd() / "target-attestation.json"
    if not proof.exists():
        proof.write_text(os.environ["SYNTHETIC_ALIAS"], encoding="ascii")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    report = yield
    if report.when == "call" and report.passed:
        if os.environ["SYNTHETIC_MODE"] != "incomplete" or os.environ["SYNTHETIC_ALIAS"] != "one":
            report.user_properties.append(("pkcs11_vector", {
                "schema": 1, "id": item.callspec.params["vec_id"],
                "stage": "checked", "reason": None,
            }))
    return report


@pytest.hookimpl(tryfirst=True)
def pytest_sessionfinish(session, exitstatus):
    if int(exitstatus) or not Path("target-attestation.json").is_file():
        return
    pid = os.getpid()
    cleanup = Path(os.environ["PKCS11_CHECK_CLEANUP_EVIDENCE"])
    assert cleanup == Path.cwd() / "report.jsonl.cleanup.jsonl"
    with cleanup.open("x", encoding="ascii") as stream:
        seq = 0
        for kind in ("session_close", "module_finalize"):
            for phase in ("intent", "outcome"):
                seq += 1
                row = {"schema": 1, "seq": seq, "kind": kind, "phase": phase, "pid": pid}
                if phase == "outcome":
                    row.update(rv=0, outcome="ok")
                stream.write(json.dumps(row) + "\n")
    # Synthetic accounting events; no function in a module, device or token is called.
    alias = os.environ["SYNTHETIC_ALIAS"]
    uid = ("a" if alias == "one" else "b") * 32
    count = 2 if alias == "one" else 3
    rid = os.environ["PKCS11_CHECK_RUN_ID"]
    unit = os.environ["PKCS11_CHECK_COUNTERS_UNIT"]
    register_worker(Path(os.environ["PKCS11_CHECK_COUNTERS_DIR"]), run_id=rid,
        unit=unit, attempt=0, role="unit", isolation="file", worker_uuid=uid, pid=pid)
    session.config._report_log_plugin._write_json_data({
        "$report_type": "CallCountersReport", "pid": pid, "worker_uuid": uid,
        "isolation": "file", "run_id": rid, "total_calls": count, "probes_lost": 0,
        "by_module": {"": {"calls": count, "buckets": {"test": {"calls": count, "by_fn": {
            "C_GetInfo": {"calls": count, "by_rv": {"0": {"name": "CKR_OK", "count": count}}}
        }}}}},
    })
"""

_VectorArithmetic = r"""
import os
import time
from pathlib import Path

import pytest


@pytest.mark.independent_vector
@pytest.mark.parametrize("vec_id", [f"n{i}" for i in range(8)])
def test_product(vec_id, record_property):
    count = int(vec_id[1:]) + 3
    actual = sum(range(1, count * 2, 2))
    assert actual == count * count
    record_property("arithmetic_square", actual)
    shared = Path(os.environ["SYNTHETIC_COORDINATION"])
    alias = os.environ["SYNTHETIC_ALIAS"]
    (shared / alias).touch(exist_ok=True)
    (shared / vec_id).touch(exist_ok=False)
    expires = time.monotonic() + 6
    while not all((shared / role).is_file() for role in ("one", "two")):
        assert time.monotonic() < expires, "bounded arithmetic rendezvous did not overlap"
        time.sleep(0.01)
"""


@pytest.mark.skipif(os.name != "posix", reason="owned subprocess and private-path control")
@pytest.mark.parametrize("mode", ["complete", "incomplete"])
def test_actual_arithmetic_vector_batches_reach_guarded_terminal_and_merge(
    vector_scenario: _Fixture, mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys
    from xml.etree import ElementTree

    from pkcs11_check.core._run_guard import run_artifact_guard
    from pkcs11_check.core.cleanup_evidence import CLEANUP_EVIDENCE_ENV
    from pkcs11_check.core.independent_vector_execution import (
        run_guarded_independent_vector_attempt,
    )
    from pkcs11_check.core.shard_execution import load_shard_receipt
    from pkcs11_check.core.worker_observations import (
        ClientModuleObservation,
        WorkerResourceObservation,
    )
    from tests.test_receipt_index import invoke, packet

    attempt = tmp_path / "attempt"
    private = attempt / "private"
    parent, counters, shared = private / "parent", private / "counters", private / "coordination"
    for directory in (attempt, private, parent, counters, shared):
        directory.mkdir(mode=0o700)
    pin = private / "pytest.ini"
    pin.write_bytes(b"[pytest]\n")
    root = vector_scenario.root
    leaf = root / vector_scenario.binding.assignment.files[0]
    leaf.write_text(_VectorArithmetic, encoding="ascii")
    (root / "conftest.py").write_text(_VectorFixture, encoding="ascii")
    reserved = (ReceiptWorkerBinding("one", 0, None), ReceiptWorkerBinding("two", 1, None))
    binding = replace(vector_scenario.binding, attempt_dir=attempt, worker_bindings=reserved)
    batches = replace(vector_scenario, binding=binding).freeze()
    actual_targets = (replace(reserved[0], raw_slot_id=0), replace(reserved[1], raw_slot_id=7))
    typed_library = ClientModuleObservation(unavailable_reason="not_available")
    resources = tuple(
        WorkerResourceObservation(
            row.worker_id,
            binding.attempt_id,
            slot_index=row.slot_index,
            raw_slot_id=row.raw_slot_id,
        )
        for row in actual_targets
    )
    targets = tuple(
        PreparedTarget(row.worker_id, f"synthetic-{row.worker_id}", "fixed") for row in reserved
    )
    stock = runner.independent_pytest_args(root, pin)
    safe = tuple(arg for arg in stock if arg not in ("-ppkcs11_check.plugin", "-ppytest_timeout"))

    def no_provider_options(arg_root, arg_pin):
        assert (arg_root, arg_pin) == (root, pin) and arg_pin.read_bytes() == b"[pytest]\n"
        return safe

    monkeypatch.setattr(runner, "independent_pytest_args", no_provider_options)
    monkeypatch.setattr(runner, "_unit_timeout_seconds", lambda *_args, **_kwargs: 12)
    monkeypatch.setattr(provenance, "framework_repo_root", lambda: None)
    args = (*safe, "-q", "--tb=short", "--no-header")
    common = {
        "PYTHONSAFEPATH": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "SYNTHETIC_MODE": mode,
        "SYNTHETIC_COORDINATION": str(shared),
    }
    workers = tuple(
        runner.IndependentFileWorker(
            target, target.alias, {**common, "SYNTHETIC_ALIAS": target.alias}, args
        )
        for target in targets
    )
    launched = {}
    popen = subprocess.Popen
    keys = common.keys() | {
        "SYNTHETIC_ALIAS",
        "SYNTHETIC_ATTESTATION",
        "TMPDIR",
        "TEMP",
        "TMP",
        ALLOWED_NODEIDS_ENV,
        CLEANUP_EVIDENCE_ENV,
        runner.RUN_ID_ENV,
        runner.ISOLATION_ENV,
        runner.COUNTERS_ATTEMPT_ENV,
        runner.COUNTERS_DIR_ENV,
        runner.COUNTERS_ROLE_ENV,
        runner.COUNTERS_UNIT_ENV,
        runner._UNIT_CHILD_ENV,
        "PKCS11_CHECK_FRAMEWORK_VERSION",
    }

    def closed_popen(argv, **kwargs):
        cwd, env = kwargs.get("cwd"), kwargs.get("env")
        if (
            not isinstance(cwd, Path)
            or cwd.parent != private
            or not cwd.name.startswith("unit-")
            or argv
            != [
                sys.executable,
                "-m",
                "pytest",
                str(leaf),
                *args,
                "--report-log",
                str(cwd / "report.jsonl"),
            ]
            or not isinstance(env, dict)
            or set(env) != keys
            or any(env[key] != value for key, value in common.items())
            or env[ALLOWED_NODEIDS_ENV] != str(cwd / "allowed.vectors.json")
            or env[CLEANUP_EVIDENCE_ENV] != str(cwd / "report.jsonl.cleanup.jsonl")
            or env["SYNTHETIC_ATTESTATION"] != str(cwd / "target-attestation.json")
            or Path(env[runner.COUNTERS_DIR_ENV]).parent != counters
            or env["SYNTHETIC_ALIAS"] not in {"one", "two"} - launched.keys()
            or kwargs.get("start_new_session") is not True
        ):
            pytest.fail("Out-of-scope fixture subprocess refused")
        selected = json.loads((cwd / "allowed.vectors.json").read_bytes())["assigned"]
        (batch,) = [b for b in batches if list(b.display_ids) == selected]
        assert env[runner.COUNTERS_UNIT_ENV] == batch.key
        child = popen(argv, **kwargs)
        launched[env["SYNTHETIC_ALIAS"]] = (child, batch)
        return child

    monkeypatch.setattr(subprocess, "Popen", closed_popen)
    bookends = []
    frozen_inputs = {
        path: hashlib.sha256(path.read_bytes()).digest()
        for path in (leaf, root / "conftest.py", pin)
    }

    def verify_inputs():
        assert all(
            hashlib.sha256(path.read_bytes()).digest() == digest
            for path, digest in frozen_inputs.items()
        )
        bookends.append(tuple(sorted(launched)))

    receipt_path = attempt / RECEIPT_FILENAME
    artifacts = tuple(
        attempt / name
        for name in (
            "report.jsonl",
            "results.json",
            "outcomes.jsonl",
            "diagnostics.jsonl",
            RECEIPT_FILENAME,
        )
    )
    with run_artifact_guard(*artifacts):
        write_shard_receipt(receipt_path, build_started_receipt(binding))
        result = run_guarded_independent_vector_attempt(
            binding,
            batches=batches,
            workers=workers,
            root=root,
            requested=2,
            host_limit=2,
            timeout=12,
            prepare_attestation=_RecordedTarget,
            verify_attestation=_seal,
            bind_environment=lambda env, _alias: dict(env),
            console=Console(quiet=True),
            accounting=runner.IndependentRunAccounting(
                "20261222T123400000000Z-p123-a1b2c3d4", counters
            ),
            worker_bindings=actual_targets,
            local_module=typed_library,
            resources=resources,
            verify_inputs=verify_inputs,
        )
    rc, schedule, sealed = result.exit_code, result.schedule, result.receipt
    assert bookends == [(), ("one", "two")]
    assert schedule.observed_child_peak == 2 and schedule.peak == 2
    assert set(launched) == {"one", "two"} and all(
        child.returncode == 0 for child, _ in launched.values()
    )
    assert len({child.pid for child, _ in launched.values()}) == 2
    assert {file.name for file in shared.iterdir()} == {
        "one",
        "two",
        *(vector_id(node) for node in binding.assignment.nodeids),
    }
    assert rc == int(mode == "incomplete")
    assert load_shard_receipt(receipt_path) == sealed
    for proof in private.glob("unit-*/verified/report.jsonl"):
        own = proof.parent.parent
        assert proof.read_bytes() == (own / "report.jsonl").read_bytes()
    assert (attempt / "report.jsonl").read_bytes() == (parent / "report.jsonl").read_bytes()
    assert sealed.state == ("incomplete" if rc else "completed")
    checked = set(binding.assignment.nodeids)
    if rc:
        checked -= set(launched["one"][1].portable_ids)
    assert set(sealed.unaccounted_nodeids) == set(binding.assignment.nodeids) - checked
    summary = json.loads((attempt / "results.json").read_bytes())
    assert summary["call_counters"]["total_calls"] == (3 if rc else 5)
    assert summary["call_counters"]["complete"] is (not rc)
    assert not list(root.rglob("*.pyc"))
    index = packet(binding.plan, [attempt])
    index["shards"].append(dict(shard_id=1, attempt_id=None, resource_id=None, receipt_sha256=None))
    merged = invoke(tmp_path, [attempt], index=index, code=1, flags=("--case-junit",))
    block = merged["shards"]["plan"]
    assert block["missing_shard_ids"] == [1] and block["shards"][0]["included"]
    assert block["vector_coverage"]["positive_checks"] == (0 if rc else len(checked))
    assert merged["summary"]["passed"] == len(checked)
    tests = [
        row
        for row in ElementTree.parse(tmp_path / "merged/junit.xml").findall(".//testcase")
        if row.get("classname") == "pkcs11-check.cases"
    ]
    assert {row.attrib["name"] for row in tests} == set(binding.plan.admitted)
    assert {row.attrib["name"] for row in tests if not len(row)} == (set() if rc else checked)
    calls = [json.loads(row) for row in (attempt / "report.jsonl").read_text().splitlines()]
    assert {row["nodeid"] for row in calls if row.get("$report_type") == "TestReport"} == checked
    for row in calls:
        if row.get("$report_type") == "TestReport" and row.get("when") == "call":
            n = int(vector_id(row["nodeid"])[1:]) + 3
            assert ["arithmetic_square", n * n] in row["user_properties"]
