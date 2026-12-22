"""Inert ordering and interruption controls for a fixed isolated-unit wave."""

from __future__ import annotations

import sys
from threading import Barrier, Event
from time import sleep

import pytest

from pkcs11_check.core.local_workers import WaveStop, run_wave
from tests.test_shard_planner import _planner_env as _planner_env

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux local-worker executor")


def test_overlapped_children_commit_in_issue_order() -> None:
    barrier = Barrier(2, timeout=2)
    later_finished = Event()
    finishes = []

    def arithmetic(index: int, stop: WaveStop) -> int:
        assert not stop.stopped
        barrier.wait()
        if index == 0:
            assert later_finished.wait(2)
        finishes.append(index)
        if index == 1:
            later_finished.set()
        return (index + 7) ** 2

    outcomes = run_wave((0, 1), arithmetic, WaveStop())
    assert finishes == [1, 0]  # genuine overlap, not sequential substitutes
    assert [o.issue for o in outcomes] == [0, 1]
    assert [o.value for o in outcomes] == [49, 64]
    assert all(o.error is None and o.accepted for o in outcomes)


def test_late_child_value_is_retained_but_not_accepted_after_stop() -> None:
    stop = WaveStop()
    barrier = Barrier(2, timeout=2)

    def arithmetic(index: int, fence: WaveStop) -> int:
        barrier.wait()
        if index == 0:
            sleep(0.10)
            fence.request()
        else:
            assert fence.wait(2)
        return (index + 2) ** 2

    outcomes = run_wave((0, 1), arithmetic, stop)
    assert [o.value for o in outcomes] == [4, 9]  # retained, not passed
    assert [o.accepted for o in outcomes] == [False, False]
    assert all(o.finished >= o.started for o in outcomes)


def test_a_sealed_earlier_result_survives_later_stop() -> None:
    stop = WaveStop()
    barrier = Barrier(2, timeout=2)

    def arithmetic(index: int, fence: WaveStop) -> int:
        barrier.wait()
        if index == 0:
            sleep(0.15)
            fence.request()
        return (index + 2) ** 2

    outcomes = run_wave((0, 1), arithmetic, stop)
    assert [o.value for o in outcomes] == [4, 9]
    assert [o.accepted for o in outcomes] == [False, True]


def test_worker_failure_is_retained_once_without_reissue() -> None:
    expected = ValueError("arithmetic fixture failed")
    observed = []

    def arithmetic(index: int, stop: WaveStop) -> int:
        observed.append(index)
        if index == 1:
            raise expected
        return index + 10

    outcomes = run_wave((0, 1), arithmetic, WaveStop())
    assert sorted(observed) == [0, 1]
    assert outcomes[0].value == 10 and outcomes[0].error is None
    assert outcomes[1].value is None and outcomes[1].error is expected


def test_existing_child_tee_keeps_output_private_and_reaps_after_fence(tmp_path, capfd) -> None:
    import os
    import sys
    from pathlib import Path
    from threading import Thread

    from pkcs11_check.core.file_runner import _run_subprocess_tee

    marker = tmp_path / "toy-running"
    stop = WaveStop()

    def cancel_after_start() -> None:
        for _ in range(150):
            if marker.exists():
                break
            sleep(0.01)
        stop.request()

    trigger = Thread(target=cancel_after_start)
    trigger.start()
    try:
        # Fixed benign Python child, never pytest or a provider.
        program = (
            "from pathlib import Path; import os, sys, time; "
            "print(7 * 7, flush=True); "
            "Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(20)"
        )
        rc, stdout, stderr, observation = _run_subprocess_tee(
            [sys.executable, "-c", program, str(marker)],
            env=os.environ.copy(),
            timeout=10,
            worker_stop=stop,
        )
    finally:
        trigger.join()
    assert marker.is_file()
    assert rc != 0 and observation["local_worker_interrupted"] is True
    assert stdout.strip() == "49" and not stderr
    assert capfd.readouterr().out == ""
    if sys.platform == "linux":
        assert not Path(f"/proc/{marker.read_text()}").exists()


@pytest.mark.parametrize("mode", ["clean", "wrong-case", "missing-cleanup", "missing-finish"])
def test_stock_parent_reduces_overlapped_units_in_original_order(
    tmp_path, monkeypatch, mode
) -> None:
    import json
    from pathlib import Path

    from rich.console import Console

    import pkcs11_check
    from pkcs11_check.core import file_runner
    from pkcs11_check.core.local_workers import PUBLIC_WORKER_UNIT_ENV, Limits

    source = (
        Path(pkcs11_check.__file__).resolve().parent
        / "testcases/characterization/probe_public_digest.py"
    )
    units = [f"{source}::test_sha256_abc_{name}" for name in ("single", "stream_1_2")]
    barrier = Barrier(2, timeout=2)
    last = Event()
    observed = []

    def child(cmd, *, env, timeout, worker_stop=None):
        target = next(arg for arg in cmd if "::test_sha256_abc_" in arg)
        i = units.index(target)
        assert worker_stop is not None
        assert env[PUBLIC_WORKER_UNIT_ENV] == target
        assert str(tmp_path) in env["TMPDIR"]
        barrier.wait()
        if i == 0:
            assert last.wait(2)
        from pkcs11_check.core.cleanup_evidence import CLEANUP_EVIDENCE_ENV
        from pkcs11_check.core.shard_execution import ALLOWED_NODEIDS_ENV

        report = Path(cmd[cmd.index("--report-log") + 1])
        allowed = Path(env[ALLOWED_NODEIDS_ENV]).read_text(encoding="utf-8").strip()
        assert allowed.partition("::")[2] == target.partition("::")[2]
        if i != 1 or mode != "missing-cleanup":
            cleanup = [
                dict(schema=1, pid=111 + i, seq=1, kind="module_finalize", phase="intent"),
                dict(
                    schema=1,
                    pid=111 + i,
                    seq=2,
                    kind="module_finalize",
                    phase="outcome",
                    outcome="ok",
                    rv=0,
                ),
            ]
            Path(env[CLEANUP_EVIDENCE_ENV]).write_text(
                "".join(json.dumps(row) + "\n" for row in cleanup), encoding="utf-8"
            )
        reported = (
            target.partition("::")[0] + "::test_unselected_late_sibling"
            if i == 1 and mode == "wrong-case"
            else allowed
        )
        rows = (
            [{"$report_type": "SessionStart"}]
            + [
                {
                    "$report_type": "TestReport",
                    "nodeid": reported,
                    "when": phase,
                    "outcome": "passed",
                }
                for phase in ("setup", "call", "teardown")
            ]
            + [{"$report_type": "SessionFinish", "exitstatus": 0}]
        )
        rows[-2]["user_properties"] = [
            [
                "pkcs11_process_observations",
                [
                    dict(
                        kind="fixture_cleanup",
                        operation="close_session",
                        fixture="p11_public_raw_session",
                        outcome="ok",
                        rv=0,
                    )
                ],
            ]
        ]
        if i == 1 and mode == "missing-finish":
            assert rows.pop()["$report_type"] == "SessionFinish"
        report.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        observed.append((target, report, env["TMPDIR"]))
        if i == 1:
            last.set()
        return 0, "", "", {"termination": {"kind": "exit"}}

    monkeypatch.setattr(file_runner, "_run_subprocess_tee", child)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    state_path = tmp_path / "state.json"
    results_path = tmp_path / "results.json"
    report_path = tmp_path / "report.jsonl"
    junit_path = tmp_path / "junit.xml"
    config = file_runner.IsolatedReportConfig(
        "json",
        results_path,
        jsonl_path=report_path,
        junit_path=junit_path,
    )
    code = file_runner.run_isolated_pytest_units(
        units,
        [],
        timeout=10,
        state_file=state_path,
        policy_file=None,
        report_config=config,
        resume=False,
        stop_on_failure=False,
        console=Console(quiet=True),
        local_worker_limits=Limits(2, 2, 2, 2),
        local_worker_slot=0,
    )
    assert code == (0 if mode == "clean" else 1)
    assert [t for t, _, _ in observed] == units[::-1]
    assert len({path for _, path, _ in observed}) == 2
    assert len({path for _, _, path in observed}) == 2
    state = file_runner.load_run_state(state_path)
    assert state is not None
    assert [r.target for r in state.results] == units
    assert state.results[0].status == "passed" and state.results[0].completion_verified
    assert state.results[1].completion_verified is (mode == "clean")
    assert [r["target"] for r in state.process_observations] == units
    actual = [
        row["nodeid"].partition("::")[2]
        for line in report_path.read_text(encoding="utf-8").splitlines()
        if (row := json.loads(line)).get("$report_type") == "TestReport"
        and row.get("when") == "call"
        and row.get("outcome") == "passed"
    ]
    n_valid = 2 if mode == "clean" else 1
    assert actual == [n.partition("::")[2] for n in units[:n_valid]]
    summary = json.loads(results_path.read_bytes())["summary"]
    assert summary["passed"] == n_valid
    from xml.etree import ElementTree

    xml_passes = [
        n.get("name", "") for n in ElementTree.parse(junit_path).iter("testcase") if not len(n)
    ]
    assert len(xml_passes) == n_valid
    assert not any("test_unselected_late_sibling" in n for n in xml_passes)
    if mode != "clean":
        assert summary["incomplete"] is True
        assert [p for p in tmp_path.glob("p11-unit-*/local-worker.json")]


def test_stock_collection_guard_rejects_unadmitted_sibling_before_arithmetic(tmp_path) -> None:
    import os
    import subprocess
    import sys

    from pkcs11_check.core.local_workers import exact_pytest_display
    from pkcs11_check.core.shard_execution import ALLOWED_NODEIDS_ENV

    probe = tmp_path / "test_arithmetic.py"
    executed = tmp_path / "body-ran"
    probe.write_text(
        "from pathlib import Path\n"
        "def test_authorized():\n"
        f"    Path({str(executed)!r}).write_text('ordinary positive check')\n"
        "    assert 8 * 8 == 64\n"
        "def test_sibling():\n"
        "    assert 3 * 3 == 9\n",
        encoding="utf-8",
    )
    target = f"{probe}::test_authorized"
    common = [f"--rootdir={tmp_path}", "-c", os.devnull, "-q", "-p", "no:cacheprovider"]
    raw_node = exact_pytest_display([target, *common], target)
    assert raw_node == "test_arithmetic.py::test_authorized"
    scope = tmp_path / "scope.txt"
    scope.write_text(raw_node + "\n", encoding="utf-8")
    env = os.environ.copy()
    env[ALLOWED_NODEIDS_ENV] = str(scope)
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["PYTEST_ADDOPTS"] = "-p pkcs11-check -p pytest_reportlog -p timeout"
    command = [sys.executable, "-m", "pytest"]
    bad = subprocess.run(
        [*command, str(probe), *common],
        env=env,
        capture_output=True,
        timeout=5,
        check=False,
    )
    assert bad.returncode != 0 and b"planned shard allowlist violated" in bad.stderr
    assert not executed.exists()
    good = subprocess.run(
        [*command, target, *common],
        env=env,
        capture_output=True,
        timeout=5,
        check=False,
    )
    assert good.returncode == 0, (good.stdout, good.stderr)
    assert executed.read_text(encoding="utf-8") == "ordinary positive check"


def test_repeated_owned_sigint_drains_one_inert_wave(tmp_path) -> None:
    import os
    import signal
    import subprocess
    import sys

    if sys.platform != "linux":
        pytest.skip("local worker process ownership is Linux-only")
    ready = tmp_path / "ready"
    program = """
import json
import sys
import time
from pathlib import Path
from threading import Barrier
from pkcs11_check.core.local_workers import WaveStop, run_wave
barrier = Barrier(2, timeout=3)
def pure(index, stop):
    barrier.wait()
    if index == 1:
        Path(sys.argv[1]).touch()
    while not stop.stopped:
        stop.wait(.02)
    time.sleep(.10)
    return (5 + index) ** 2
outcomes = run_wave((0, 1), pure, WaveStop())
print(json.dumps([(x.issue, x.value, x.accepted) for x in outcomes]))
"""
    with subprocess.Popen(
        [sys.executable, "-c", program, str(ready)],
        env=os.environ.copy(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as proc:
        try:
            for _ in range(300):
                if ready.exists() or proc.poll() is not None:
                    break
                sleep(0.01)
            assert ready.exists()
            for _ in range(3):
                if proc.poll() is None:
                    proc.send_signal(signal.SIGINT)
                sleep(0.005)
            stdout, stderr = proc.communicate(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    assert proc.returncode == 0, stderr
    assert stdout.strip() == "[[0, 25, false], [1, 36, false]]"


def test_public_cli_keeps_late_worker_errors_but_no_unissued_case(_planner_env, monkeypatch):
    """The real CLI never publishes late arithmetic passes or invents a queued case."""
    import json
    import os
    import signal
    from dataclasses import replace
    from time import monotonic
    from xml.etree import ElementTree

    from pkcs11_check.cli import test_cmd
    from pkcs11_check.cli.app import app
    from pkcs11_check.core import file_runner, local_workers, preflight
    from pkcs11_check.core.metadata_probe import MetadataResult
    from tests._plain_cli_runner import PlainCliRunner
    from tests._profile_provider_audit import PROFILE_PROVIDER_AUDIT
    from tests.test_profile_command import _inert_preflight

    work, root, module = (_planner_env[k] for k in ("root", "tree", "module"))
    module.write_bytes(b"Provider-free arithmetic sentinel, not an executable module.")
    folder = root / "characterization"
    folder.mkdir()
    ready = work / "waiting-in-teardown"
    never = work / "never-ran"
    targets = []
    for case in ("late", "stopped", "unissued"):
        path = folder / f"probe_{case}.py"
        path.write_text(
            f"""
from pathlib import Path
from time import sleep
import pytest

@pytest.fixture(autouse=True)
def hold_only_stopped_application():
    yield
    if {case!r} == "stopped":
        Path({str(ready)!r}).touch()
        sleep(30)

def test_square():
    if {case!r} == "unissued":
        Path({str(never)!r}).touch()
    assert 7 * 7 == 49
""",
            encoding="utf-8",
        )
        targets.append(f"{path}::test_square")

    def inert_census(path, *, output_path, **kwargs):
        manifest = replace(
            _inert_preflight(path, output_path=output_path, **kwargs), selected_slot_id=0
        )
        preflight.save_manifest(output_path, manifest)
        return manifest

    monkeypatch.chdir(work)
    audit = work / "deny-provider"
    audit.mkdir()
    (audit / "sitecustomize.py").write_text(PROFILE_PROVIDER_AUDIT, encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(audit) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    monkeypatch.delenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", raising=False)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    monkeypatch.setattr(test_cmd, "get_testcases_root", lambda: root)
    monkeypatch.setattr(test_cmd, "resolve_disabled_nodeids", lambda **_: (set(), "synthetic"))
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", inert_census)
    monkeypatch.setattr(preflight, "run_preflight_subprocess", inert_census)
    monkeypatch.setattr(
        test_cmd.metadata_probe,
        "run_metadata_child",
        lambda *args, **kwargs: MetadataResult(status="error", reason="inert test"),
    )
    monkeypatch.setattr(test_cmd, "known_cpu_slots", lambda: 3)
    monkeypatch.setattr(local_workers, "_CHARACTERIZATION", folder)
    monkeypatch.setattr(
        local_workers,
        "_AUDITED_PUBLIC_DIGESTS",
        {
            f"probe_{case}.py": frozenset({"test_square"})
            for case in ("late", "stopped", "unissued")
        },
    )
    for key in (
        local_workers.CPU_SLOTS_ENV,
        local_workers.MEMORY_SLOTS_ENV,
        local_workers.SESSION_HEADROOM_ENV,
    ):
        monkeypatch.setenv(key, "3")

    execute = file_runner._execute_local_unit
    scheduled = Barrier(3, timeout=10)
    returns = {}

    def late_handback(issue, stop):
        scheduled.wait()
        if issue.index == 2:
            assert stop.wait(10)
        value = execute(issue, stop)
        returns[issue.index] = value[0]
        if issue.index == 0:
            limit = monotonic() + 10
            while not ready.exists() and monotonic() < limit:
                sleep(0.01)
            assert ready.exists()
            stop.request()  # after real process exit, before its waiter hands the value back
        return value

    monkeypatch.setattr(file_runner, "_execute_local_unit", late_handback)
    out = work / "out"
    result = PlainCliRunner().invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--isolation",
            "file",
            "--workers",
            "3",
            "--state-file",
            str(out / "state.json"),
            "--policy-file",
            str(out / "policy.json"),
            "--output",
            "json",
            "--output-file",
            str(out / "results.json"),
            "--junit-file",
            str(out / "junit.xml"),
            "--",
            *targets,
        ],
    )
    assert result.exit_code == 1, (result.output, result.exception)
    assert ready.exists() and not never.exists()
    assert returns == {0: 0, 1: -signal.SIGKILL}

    private = {}
    for path in out.glob("p11-unit-*/local-worker.json"):
        row = json.loads(path.read_bytes())
        private[row["target"]] = (row, path.parent)
    for target, code in zip(targets[:2], (0, -signal.SIGKILL), strict=True):
        row, directory = private[target]
        assert row["returncode"] == code and not row["accepted"]
        assert row["process"]["termination"]["raw_code"] == code
        assert (directory / "stdout.txt").is_file() and (directory / "stderr.txt").is_file()
        assert any(
            report_row.get("$report_type") == "TestReport" and report_row.get("when") == "call"
            for report in directory.glob("*.jsonl")
            for line in report.read_text(encoding="utf-8").splitlines()
            if isinstance(report_row := json.loads(line), dict)
        )
    row, directory = private[targets[2]]
    assert row["returncode"] is None and row["process"] is None
    assert row["error"] == "LocalWorkerStoppedError"
    assert all(not log.read_bytes() for log in directory.glob("*.jsonl"))

    report_path = out / "report.jsonl"
    assert report_path.is_file(), "issued incomplete outcomes must publish canonical diagnostics"
    report = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    assert not any(row.get("$report_type") == "TestReport" for row in report)
    diagnostics = [row for row in report if row.get("$report_type") == "HarnessError"]
    assert [
        (row["target"], row["returncode"], row["completion_verified"]) for row in diagnostics
    ] == [
        (targets[0], 0, False),
        (targets[1], -signal.SIGKILL, False),
    ]
    assert all(
        row["local_worker_artifact"] == str(private[row["target"]][1]) for row in diagnostics
    )
    state = json.loads((out / "state.json").read_bytes())
    observed = state["process_observations"]
    assert [(row["target"], row["termination"]["raw_code"]) for row in observed] == [
        (targets[0], 0),
        (targets[1], -signal.SIGKILL),
    ]
    assert observed[1]["termination"]["signal_name"] == "SIGKILL"
    assert observed[1]["local_worker_interrupted"] is True
    assert [
        row["observation"]["termination"]
        for row in report
        if row.get("$report_type") == "ProcessReport"
    ] == [row["termination"] for row in observed]
    assert [(row["target"], row["status"]) for row in state["results"]] == [
        (target, "failed") for target in targets[:2]
    ]

    results = json.loads((out / "results.json").read_bytes())
    summary = results["summary"]
    assert (summary["passed"], summary["crashed"], summary["error"], summary["total"]) == (
        0,
        0,
        2,
        2,
    )
    assert summary["incomplete"] is True
    assert [
        (case["nodeid"], case["evidence_type"], case["returncode"], case["completion_verified"])
        for unit in results["units"]
        for case in unit["tests"]
    ] == [(targets[0], "harness", 0, False), (targets[1], "harness", -signal.SIGKILL, False)]
    junit = list(ElementTree.parse(out / "junit.xml").iter("testcase"))
    assert len(junit) == 2 and all(case.find("error") is not None for case in junit)
    assert all("unissued" not in repr(case.attrib) for case in junit)


def test_public_cli_arithmetic_workers_reduce_two_original_receipts(_planner_env, monkeypatch):
    """Exercise local execution, the plan, and strict reduction without a provider."""
    import hashlib
    import json
    import os
    from dataclasses import replace
    from pathlib import Path
    from xml.etree import ElementTree

    from pkcs11_check.cli import shard_cmd, test_cmd
    from pkcs11_check.cli.app import app
    from pkcs11_check.core import local_workers, preflight
    from pkcs11_check.core.metadata_probe import MetadataResult
    from pkcs11_check.core.shard_plan import load_shard_plan
    from tests._plain_cli_runner import PlainCliRunner
    from tests._profile_provider_audit import PROFILE_PROVIDER_AUDIT
    from tests.test_profile_command import _inert_preflight

    work, root, module = (_planner_env[k] for k in ("root", "tree", "module"))
    module.write_bytes(b"Provider-free arithmetic sentinel, not an executable module.")
    folder = root / "characterization"
    folder.mkdir()
    entries = []
    for n, answer in ((7, 49), (8, 64), (9, 81), (10, 100)):
        source = folder / f"probe_square_{n}.py"
        source.write_text(
            f"""
import os
import pytest
from pkcs11_check.core.cleanup_evidence import record_cleanup_intent, record_cleanup_outcome

@pytest.fixture(autouse=True)
def arithmetic_closure(request):
    yield
    if os.environ.get("PKCS11_CHECK_PUBLIC_WORKER_UNIT"):
        request.node.user_properties.append(("pkcs11_process_observations", [
            dict(kind="fixture_cleanup", operation="close_session",
                 fixture="p11_public_raw_session", outcome="ok", rv=0)
        ]))
        record_cleanup_intent("module_finalize")
        record_cleanup_outcome("module_finalize", rv=0)

def test_square(record_property):
    actual = {n} * {n}
    record_property("synthetic_answer", actual)
    assert actual == {answer}
""",
            encoding="utf-8",
        )
        entries.append((source, answer))

    monkeypatch.chdir(work)
    audit = work / "deny-provider"
    audit.mkdir()
    (audit / "sitecustomize.py").write_text(PROFILE_PROVIDER_AUDIT, encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(audit) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    monkeypatch.delenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", raising=False)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    monkeypatch.setattr(local_workers, "_CHARACTERIZATION", folder)
    monkeypatch.setattr(
        local_workers,
        "_AUDITED_PUBLIC_DIGESTS",
        {p.name: frozenset({"test_square"}) for p, _ in entries},
    )
    for name in (
        local_workers.CPU_SLOTS_ENV,
        local_workers.MEMORY_SLOTS_ENV,
        local_workers.SESSION_HEADROOM_ENV,
    ):
        monkeypatch.setenv(name, "2")

    preflights = []

    def inert_census(path, *, output_path, **kwargs):
        preflights.append(path)
        manifest = replace(
            _inert_preflight(path, output_path=output_path, **kwargs), selected_slot_id=0
        )
        preflight.save_manifest(output_path, manifest)
        return manifest

    monkeypatch.setattr(preflight, "run_preflight_subprocess", inert_census)
    for cli in (shard_cmd, test_cmd):
        monkeypatch.setattr(cli, "run_preflight_subprocess", inert_census)
        monkeypatch.setattr(cli, "get_testcases_root", lambda: root)
        monkeypatch.setattr(cli, "resolve_disabled_nodeids", lambda **_: (set(), "synthetic"))
    monkeypatch.setattr(
        test_cmd.metadata_probe,
        "run_metadata_child",
        lambda *args, **kwargs: MetadataResult(status="error", reason="inert test"),
    )
    runner = PlainCliRunner()

    def check_cli(args):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, (result.output, result.exception)
        return result

    targets = [f"{p}::test_square" for p, _ in entries]
    observed = {}
    ordinary = work / "ordinary"
    ordinary.mkdir()
    for width in (1, 2):
        out = ordinary / str(width)
        out.mkdir()
        check_cli(
            [
                "test",
                "--module",
                str(module),
                "--isolation",
                "file",
                "--workers",
                str(width),
                "--state-file",
                str(out / "state.json"),
                "--policy-file",
                str(out / "policy.json"),
                "--output",
                "json",
                "--output-file",
                str(out / "results.json"),
                "--",
                *targets,
            ]
        )
        evidence = json.loads((out / "state.json").read_bytes())["process_observations"]
        timings = [r["local_worker"] for r in evidence if "local_worker" in r]
        assert len(timings) == (0 if width == 1 else len(entries))
        if width == 2:
            assert all(
                max(a["started_monotonic"], b["started_monotonic"])
                < min(a["finished_monotonic"], b["finished_monotonic"])
                for a, b in zip(timings[::2], timings[1::2], strict=True)
            )
        rows = [json.loads(line) for line in (out / "report.jsonl").read_text().splitlines()]
        observed[width] = [
            (
                Path(r["nodeid"].split("::")[0]).name,
                r["when"],
                r["outcome"],
                next((v for k, v in r.get("user_properties", []) if k == "synthetic_answer"), None),
            )
            for r in rows
            if r.get("$report_type") == "TestReport"
        ]
    assert observed[1] == observed[2]
    assert [r[3] for r in observed[2] if r[1] == "call"] == [a for _, a in entries]

    runtime = "b" * 64
    bundle = work / "plan"
    common = ["--module", str(module), "--runtime-equivalence-sha256", runtime]
    selectors = [arg for path, _ in entries for arg in ("--profile-target", str(path))]
    check_cli(
        ["plan-shards", *common, "--shards", "2", "--whole-files", "--out", str(bundle), *selectors]
    )
    plan = load_shard_plan(bundle, testcases_root=root)
    assert [len(shard.nodeids) for shard in plan.shards] == [2, 2]
    attempts = []
    index = []
    for i, shard in enumerate(plan.shards):
        out = work / f"attempt-{i}"
        check_cli(
            [
                "test",
                *common,
                "--shard-plan",
                str(bundle),
                "--shard-index",
                str(i),
                "--shard-attempt-id",
                f"toy-{i}",
                "--shard-resource-id",
                f"fixture-{i}",
                "--isolation",
                "file",
                "--workers",
                "2",
                "--output",
                "json",
                "--output-file",
                str(out / "results.json"),
            ]
        )
        attempts.append(out)
        witnessed = json.loads((out / ".pkcs11-check-isolation-state.json").read_bytes())
        a, b = [
            row["local_worker"]
            for row in witnessed["process_observations"]
            if "local_worker" in row
        ]
        assert [a["index"], b["index"]] == [0, 1]
        assert max(a["started_monotonic"], b["started_monotonic"]) < min(
            a["finished_monotonic"], b["finished_monotonic"]
        )
        raw = (out / "shard-receipt.json").read_bytes()
        receipt = json.loads(raw)
        assert (receipt["state"], receipt["worker_exit_code"], receipt["unaccounted_count"]) == (
            "completed",
            0,
            0,
        )
        assert len(list(out.rglob("shard-receipt.json"))) == 1
        assert not list(out.rglob("plan.json"))
        ledger = {
            json.loads(line)["nodeid"] for line in (out / "outcomes.jsonl").read_text().splitlines()
        }
        assert ledger == set(shard.nodeids)
        index.append(
            dict(
                shard_id=i,
                attempt_id=f"toy-{i}",
                resource_id=f"fixture-{i}",
                receipt_sha256=hashlib.sha256(raw).hexdigest(),
            )
        )
    assert len(preflights) == 5  # two ordinary runs, one plan, two assignments
    expected = work / "expected.json"
    expected.write_text(
        json.dumps(
            dict(schema=1, plan_id=plan.plan_id, transport_id=plan.transport_id, shards=index)
        )
    )
    merged = work / "merged"
    check_cli(
        [
            "merge-shards",
            *(str(a) for a in attempts),
            "--plan",
            str(bundle),
            "--expect-receipts",
            str(expected),
            "--case-junit",
            "--output",
            str(merged),
        ]
    )
    summary = json.loads((merged / "results.json").read_bytes())["summary"]
    assert summary["passed"] == 4 and not summary.get("incomplete", False)
    cases = [n for n in ElementTree.parse(merged / "junit.xml").iter("testcase") if not len(n)]
    assert len(cases) == 4
