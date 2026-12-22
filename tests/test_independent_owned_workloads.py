"""Owned scheduler/runner integration over fixed local arithmetic, no provider.

The toy adapter consumes the runner's issued allowlist and supplies synthetic
cleanup/target handbacks. Only pytest case outcomes and owned process intervals
are real here. Nothing in this test qualifies a token, provider, or resource.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

import pytest
from rich.console import Console

from pkcs11_check import provenance
from pkcs11_check.core import file_runner as runner
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core.cleanup_evidence import CLEANUP_EVIDENCE_ENV, cleanup_sidecar_for
from pkcs11_check.core.local_workers import PreparedTarget, WorkerStop
from pkcs11_check.core.shard_execution import ALLOWED_NODEIDS_ENV

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned POSIX child control")
_COUNT = 8
_PHASES = ("setup", "call", "teardown")

_TOY_CONFTEST = r"""
import json
import os
from pathlib import Path


# The parent launches only one declared arithmetic file per process. No
# repository test suite or provider plugin is available to this child.
def pytest_collection_finish(session):
    scope = Path(os.environ["PKCS11_CHECK_SHARD_ALLOWED_NODEIDS"])
    assert scope == Path.cwd() / "allowed.txt"
    expected = scope.read_text(encoding="utf-8").splitlines()
    assert len(expected) == 1 and [item.nodeid for item in session.items] == expected


def pytest_runtest_setup(item):
    path = Path(os.environ["TOY_TICKET"])
    assert path == Path.cwd() / "target-attestation.json"
    with path.open("x", encoding="ascii") as stream:
        stream.write(os.environ["TOY_ALIAS"] + "\n")


def pytest_sessionfinish(session, exitstatus):
    if int(exitstatus) not in (0, 1) or not Path("target-attestation.json").is_file():
        return
    # Synthetic proof of this test adapter's own two markers, not native cleanup.
    leaf = Path(os.environ["PKCS11_CHECK_CLEANUP_EVIDENCE"])
    assert leaf.parent == Path.cwd()
    with leaf.open("x", encoding="ascii") as stream:
        seq = 0
        for kind in ("session_close", "module_finalize"):
            for phase in ("intent", "outcome"):
                seq += 1
                row = {"schema": 1, "kind": kind, "phase": phase, "seq": seq, "pid": os.getpid()}
                if phase == "outcome":
                    row.update(rv=0, outcome="ok")
                stream.write(json.dumps(row) + "\n")
"""
_TOY_BODY = r"""
import os
import time
from pathlib import Path


INDEX = __INDEX__


def test_square(record_property):
    directory = Path(os.environ["TOY_COORDINATION"])
    (directory / f"entered-{INDEX}").touch(exist_ok=False)
    mode = os.environ["TOY_MODE"]
    cutoff = time.monotonic() + 8
    if mode == "finding" and INDEX in (0, 1, 2):
        needed = (0, 1, 2, 3) if INDEX == 0 else (0, 1, 2)
        while not all((directory / f"entered-{i}").is_file() for i in needed):
            assert time.monotonic() < cutoff, "toy rendezvous deadline"
            time.sleep(0.01)
    if mode == "cancel" and INDEX in (1, 2):
        # The parent asks its existing owned waiter to stop. If that did not
        # happen, reach a finite visible failure instead of leaving a process.
        while time.monotonic() < cutoff:
            time.sleep(0.01)
        raise AssertionError("toy cancel was not observed")
    n = INDEX + 3
    answer = sum(range(1, n * 2, 2))
    record_property("arithmetic_square", answer)
    expected = n * n + int(mode == "finding" and INDEX == 4)
    assert answer == expected, "toy scalar mismatch"
"""


@dataclass(frozen=True)
class _ToyTicket:
    path: Path
    alias: str

    def environment(self) -> dict[str, str]:
        return {"TOY_TICKET": str(self.path)}


def _verify_toy_ticket(ticket: _ToyTicket) -> str:
    raw = ticket.path.read_bytes()
    if raw != (ticket.alias + "\n").encode("ascii"):
        raise ValueError("unconfirmed synthetic target")
    return hashlib.sha256(raw).hexdigest()


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_bytes().splitlines() if line.strip()]


def _files_and_units(root: Path, mode: str) -> tuple[runner.IndependentFileUnit, ...]:
    order = (
        ("a", "b", "c", "b", "a", "c", "b", "a")
        if mode == "finding"
        else ("a", "b", "a", "b", "a", "b", "a", "b")
    )
    (root / "conftest.py").write_text(_TOY_CONFTEST, encoding="ascii")
    units = []
    for i, alias in enumerate(order):
        source = root / f"test_toy_{i}.py"
        source.write_text(_TOY_BODY.replace("__INDEX__", str(i)), encoding="ascii")
        case = (f"{source.name}::test_square",)
        units.append(runner.IndependentFileUnit(source, case, case, (alias,)))
    return tuple(units)


def _ordinary_phases(rows: list[dict]) -> list[tuple[str, str, str]]:
    return [
        (row["nodeid"], row["when"], row["outcome"])
        for row in rows
        if row.get("$report_type") == "TestReport"
    ]


@pytest.mark.parametrize("mode", ["finding", "cancel"])
def test_owned_whole_file_workers_preserve_case_and_partial_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    parent_thread = threading.get_ident()
    root, private, coordination, output = (
        tmp_path / name for name in ("arithmetic", "private", "coordination", "output")
    )
    for directory in (root, private, coordination, output):
        directory.mkdir(mode=0o700)
    units = _files_and_units(root, mode)
    assert len(units) == _COUNT
    pinned_ini = private / "pytest.ini"
    pinned_ini.write_bytes(b"[pytest]\n")
    stock_arguments = runner.independent_pytest_args(root, pinned_ini)
    # Nothing beyond stock configuration/path validation changes. Remove both
    # provider fixtures and the unused third-party timeout plugin from this test.
    toy_arguments = tuple(
        arg for arg in stock_arguments if arg not in {"-ppkcs11_check.plugin", "-ppytest_timeout"}
    )

    def reviewed_fixture_arguments(actual_root: Path, actual_ini: Path) -> tuple[str, ...]:
        assert (actual_root, actual_ini) == (root, pinned_ini)
        return toy_arguments

    monkeypatch.setattr(runner, "independent_pytest_args", reviewed_fixture_arguments)
    # Keep the real stock deadline/termination code with a test-sized budget.
    monkeypatch.setattr(runner, "_unit_timeout_seconds", lambda *_args, **_kw: 16)
    monkeypatch.setattr(provenance, "framework_repo_root", lambda: None)
    closedenv = {
        "PYTHONSAFEPATH": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "TOY_MODE": mode,
        "TOY_COORDINATION": str(coordination),
    }
    args = (*toy_arguments, "-q", "--tb=short", "--no-header")
    aliases = ("a", "b", "c") if mode == "finding" else ("a", "b")
    workers = tuple(
        runner.IndependentFileWorker(
            PreparedTarget(alias, f"toy-reservation-{alias}", "toy-generation"),
            alias,
            {**closedenv, "TOY_ALIAS": alias},
            args,
        )
        for alias in aliases
    )
    allowed = {str(unit.source): index for index, unit in enumerate(units)}
    launched = {}
    launch_lock = threading.Lock()
    real_popen = subprocess.Popen
    expected_env = set(closedenv) | {
        ALLOWED_NODEIDS_ENV,
        CLEANUP_EVIDENCE_ENV,
        "TOY_ALIAS",
        "TOY_TICKET",
        "TMPDIR",
        "TEMP",
        "TMP",
        runner.RUN_ID_ENV,
        runner.ISOLATION_ENV,
        runner._UNIT_CHILD_ENV,
        "PKCS11_CHECK_FRAMEWORK_VERSION",
    }

    def audited_popen(argv, **kwargs):
        env, cwd = kwargs.get("env"), kwargs.get("cwd")
        if (
            type(argv) is not list
            or len(argv) < 5
            or argv[:3] != [sys.executable, "-m", "pytest"]
            or argv[3] not in allowed
            or not isinstance(cwd, Path)
            or cwd.parent != private
            or not cwd.name.startswith("unit-")
            or argv[4:] != [*args, "--report-log", str(cwd / "report.jsonl")]
            or not isinstance(env, dict)
            or set(env) != expected_env
            or any(env.get(k) != v for k, v in closedenv.items())
            or env.get(ALLOWED_NODEIDS_ENV) != str(cwd / "allowed.txt")
            or env.get(CLEANUP_EVIDENCE_ENV) != str(cleanup_sidecar_for(cwd / "report.jsonl"))
            or env.get("TOY_TICKET") != str(cwd / "target-attestation.json")
            or kwargs.get("start_new_session") is not True
        ):
            pytest.fail("Out-of-scope fixture subprocess refused")
        index = allowed[argv[3]]
        unit = units[index]
        assert env["TOY_ALIAS"] in unit.compatible
        assert (cwd / "allowed.txt").read_text().splitlines() == list(unit.display_ids)
        with launch_lock:
            assert index not in launched
            child = real_popen(argv, **kwargs)
            launched[index] = (child, cwd)
            return child

    monkeypatch.setattr(subprocess, "Popen", audited_popen)
    staged: list[runner.IndependentUnitDisposition] = []

    def stage(disposition: runner.IndependentUnitDisposition) -> None:
        assert threading.get_ident() == parent_thread
        staged.append(disposition)

    stop = WorkerStop()
    observer_done = threading.Event()
    observed_cancel = threading.Event()

    def request_when_owned() -> None:
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline and not observer_done.is_set():
            if all((coordination / f"entered-{i}").exists() for i in (1, 2)):
                observed_cancel.set()
                break
            observer_done.wait(0.01)
        if not observer_done.is_set():
            stop.request()

    observer = (
        threading.Thread(target=request_when_owned, daemon=True) if mode == "cancel" else None
    )
    if observer is not None:
        observer.start()
    config = IsolatedReportConfig(
        "json", output / "results.json", output / "report.jsonl", junit_path=output / "junit.xml"
    )
    try:
        code, result = runner.run_independent_file_units(
            units,
            workers,
            collection_root=root,
            private_root=private,
            state_file=private / "state.json",
            report_config=config,
            requested=len(aliases),
            host_limit=len(aliases),
            timeout=10,
            prepare_attestation=_ToyTicket,
            verify_attestation=_verify_toy_ticket,
            bind_environment=lambda env, _alias: dict(env),
            console=Console(quiet=True),
            stop=stop,
            retain_disposition=stage,
            accounting=runner.IndependentRunAccounting("20261222T123400000000Z-p123-a1b2c3d4"),
            pinned_ini=pinned_ini,
        )
    finally:
        observer_done.set()
        if observer is not None:
            observer.join(2)
            assert not observer.is_alive()

    expected_runs = set(range(_COUNT)) if mode == "finding" else {0, 1, 2}
    assert set(launched) == expected_runs
    assert {row.assignment.unit_index for row in staged} == expected_runs
    assert len(staged) == len(expected_runs)
    assert (result.requested, result.admitted, result.peak, result.observed_child_peak) == (
        len(aliases),
        len(aliases),
        len(aliases),
        len(aliases),
    )
    by_unit = {row.assignment.unit_index: row for row in staged}
    intervals = {}
    raw_reports = {}
    for i, (child, directory) in launched.items():
        process = json.loads((directory / "process.json").read_bytes())
        verdict = json.loads((directory / "verdict.json").read_bytes())
        issue = json.loads((directory / "issue.json").read_bytes())
        assert issue == {
            "issue": by_unit[i].assignment.issue_order,
            "unit": i,
            "worker": units[i].compatible[0],
        }
        assert process["state"] == "reaped" and process["observation"]["pid"] == child.pid
        assert process["raw_code"] == child.returncode == verdict["raw_code"] == by_unit[i].raw_code
        times = process["owned_child_interval"]
        start, end = times["spawn_return_ns"], times["reap_observed_ns"]
        assert type(start) is int and type(end) is int and 0 < start < end
        intervals[i] = start, end
        raw_reports[i] = _jsonl(directory / "report.jsonl")
        assert {node for node, _, _ in _ordinary_phases(raw_reports[i])} == set(
            units[i].display_ids
        )
    assert len({child.pid for child, _ in launched.values()}) == len(launched)
    assert not list(root.rglob("__pycache__"))
    assert bool(result.stopped) is (mode == "cancel")
    assert code == 1

    canonical = _jsonl(config.jsonl_path)
    payload = json.loads(config.output_path.read_bytes())
    summary = payload["summary"]
    junit = ElementTree.parse(config.junit_path).getroot()
    assert int(junit.attrib["tests"]) == summary["total"]
    assert int(junit.attrib["failures"]) == summary["failed"]
    assert int(junit.attrib["errors"]) == sum(
        summary.get(status, 0) for status in ("error", "crashed", "timeout", "crash_limited")
    )
    assert bool(summary["incomplete"]) is (mode == "cancel")
    assert "owned_child_interval" not in config.jsonl_path.read_text(encoding="utf-8")

    if mode == "finding":
        assert not result.unissued and not result.quarantined
        assert intervals[1][1] <= intervals[3][0] < intervals[0][1]
        stage_order = [row.assignment.unit_index for row in staged]
        assert stage_order.index(1) < stage_order.index(0)
        assert all(row.status == "verified" and row.target_observation_sha256 for row in staged)
        assert {i: row.raw_code for i, row in by_unit.items()} == {
            i: int(i == 4) for i in expected_runs
        }
        credited = units
        assert (summary["passed"], summary["failed"], summary["error"]) == (7, 1, 0)
        failures = [case for case in junit.findall("testcase") if case.find("failure") is not None]
        assert len(failures) == 1 and failures[0].attrib["name"] == "test_square"
        assert failures[0].attrib["classname"].endswith("test_toy_4")
        assert {case.attrib["name"] for case in junit.findall("testcase") if not len(case)} == {
            f"{unit.source.name}::passed#1" for i, unit in enumerate(units) if i != 4
        }
        assert not any(row.get("$report_type") == "HarnessError" for row in canonical)
    else:
        assert observed_cancel.is_set() and result.quarantined == aliases
        assert result.unissued == tuple(str(unit.source) for unit in units[3:])
        assert by_unit[0].status == "verified" and by_unit[0].raw_code == 0
        for i in (1, 2):
            child, directory = launched[i]
            process = json.loads((directory / "process.json").read_bytes())
            assert process["observation"]["cancelled_by_parent"] is True
            assert child.returncode not in (0, 1)
            assert (
                by_unit[i].status == "unconfirmed" and by_unit[i].target_observation_sha256 is None
            )
            assert any(phase == "setup" for _, phase, _ in _ordinary_phases(raw_reports[i]))
        credited = units[:1]
        assert (summary["passed"], summary["failed"]) == (1, 0)
        assert int(junit.attrib["errors"]) > 0
        assert [case.attrib["name"] for case in junit.findall("testcase") if not len(case)] == [
            f"{units[0].source.name}::passed#1"
        ]
        incomplete = [row for row in canonical if row.get("$report_type") == "HarnessError"]
        assert {row["nodeid"] for row in incomplete} == {
            str(units[1].source),
            str(units[2].source),
            "<independent-workers>",
        }
        assert all(row["completion_verified"] is False for row in incomplete)

    assert _ordinary_phases(canonical) == [
        (unit.display_ids[0], phase, "failed" if i == 4 and phase == "call" else "passed")
        for i, unit in enumerate(credited)
        for phase in _PHASES
    ]
    assert [
        row["user_properties"]
        for row in canonical
        if row.get("$report_type") == "TestReport" and row.get("when") == "call"
    ] == [[["arithmetic_square", (i + 3) ** 2]] for i in range(len(credited))]
