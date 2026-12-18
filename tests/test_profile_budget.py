"""Provider-free regression of the profile deadline across native dispatch."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time

import pytest

from pkcs11_check.cli import profile_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import file_runner
from pkcs11_check.raw.api import RawPKCS11
from tests._plain_cli_runner import PlainCliRunner
from tests.test_profile_command import _inert_preflight
from tests.test_provider_profile_report import _cli


def test_profile_deadline_keeps_first_receipt_and_does_not_dispatch_second(tmp_path, monkeypatch):
    folder = tmp_path / "testcases" / "characterization"
    folder.mkdir(parents=True)
    (folder / "probe_example.py").write_text(
        "from pkcs11_check.testcases.characterization._measure import emit\n"
        "def test_first(record_property):\n"
        "    emit(record_property, operation='C_GetInfo', mechanism=None,\n"
        "         parameters={}, ckr=0, behavior='returned', oracle_id=None,\n"
        "         context={'profile':'common', 'fixture':'public_serial_session',\n"
        "                  'call_shape':'single', 'returned_stage':'C_GetInfo',\n"
        "                  'cryptoki_major':2, 'cryptoki_minor':40})\n"
        "def test_second():\n    raise AssertionError('not admitted after budget')\n",
        encoding="utf-8",
    )
    module = tmp_path / "inert"
    module.write_text("Non-ELF placeholder; no native load requested.", encoding="utf-8")
    guard = tmp_path / "audit"
    guard.mkdir()
    (guard / "sitecustomize.py").write_text(
        "import os,sys\n"
        "def reject(event,args):\n"
        "    if event=='ctypes.dlopen' and args and args[0] is not None: os._exit(97)\n"
        "sys.addaudithook(reject)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PYTHONPATH", str(guard) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    monkeypatch.setattr(profile_cmd, "get_testcases_root", lambda: folder.parent)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _inert_preflight)
    monkeypatch.setattr(
        RawPKCS11,
        "from_lib",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("native load")),
    )

    # No flaky real time threshold: clock advances only after actual native
    # pytest child completion, yielding an honest observed partial profile.
    clock = [0.0]
    from pkcs11_check.core import profile_budget

    monkeypatch.setattr(profile_budget, "monotonic", lambda: clock[0])
    children = []
    real_tee = file_runner._run_outer_tee

    def run_one(*args, **kwargs):
        children.append(kwargs["target"])
        result = real_tee(*args, **kwargs)
        clock[0] = 31
        return result

    monkeypatch.setattr(file_runner, "_run_outer_tee", run_one)
    out = tmp_path / "run"
    result = PlainCliRunner().invoke(
        app, ["profile", "--module", str(module), "--budget", "30", "--run-dir", str(out)]
    )
    assert result.exit_code == 1, (result.output, result.exception)
    assert [n.split("::")[-1] for n in children] == ["test_first"]
    assert "budget exhausted" in result.output.lower()
    assert "1 of 2 planned cases have no matching native phase record" in result.output
    assert (out / "case-nodeids.txt").read_text(encoding="utf-8").splitlines() == [
        "testcases/characterization/probe_example.py::test_first",
        "testcases/characterization/probe_example.py::test_second",
    ]
    report = (out / "report.jsonl").read_text(encoding="utf-8")
    assert "::test_first" in report and "::test_second" not in report
    observations = [
        value
        for line in report.splitlines()
        if (row := json.loads(line)).get("$report_type") == "TestReport"
        and row.get("when") == "call"
        for name, value in row.get("user_properties", [])
        if name == "pkcs11_characterization_v2"
    ]
    assert len(observations) == 1
    assert observations[0]["operation"] == "C_GetInfo"
    assert observations[0]["behavior"] == "returned"
    results = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert results["execution_limit"] == {"reason": "profile_budget", "unstarted_units": 1}
    summary = results["summary"]
    assert summary["passed"] == 1 and summary["failed"] == 0
    assert summary["incomplete"] is True

    raw_path = out / "report.jsonl"
    original = raw_path.read_bytes()
    selection = out / "profile-selection.json"
    plan_data = json.loads(selection.read_bytes())
    assert plan_data["report"] == {
        "sha256": hashlib.sha256(original).hexdigest(),
        "bytes": len(original),
    }
    report_run = _cli(
        tmp_path,
        "profile",
        "--report",
        raw_path,
        "--results-json",
        out / "results.json",
        "--selection",
        selection,
        "--json",
    )
    assert report_run.returncode == 0, report_run.stderr
    case_rows = json.loads(report_run.stdout)["selection_coverage"]["rows"]
    assert {row["node"].partition("::")[2]: row["profiles"]["profile"] for row in case_rows} == {
        "test_first": {"state": "measured", "collections": ["passed"]},
        "test_second": {"state": "not-measured", "collections": []},
    }
    assert raw_path.read_bytes() == original


def test_native_supervisor_stops_active_inert_child_at_profile_deadline():
    from pkcs11_check.core.profile_budget import profile_deadline

    started = time.monotonic()
    with profile_deadline(started + 0.3):
        rc, stdout, stderr, evidence = file_runner._run_subprocess_tee(
            [sys.executable, "-c", "import time; time.sleep(20)"], env=os.environ.copy(), timeout=30
        )
    assert rc == 124 and not stdout and not stderr
    assert evidence["termination"]["kind"] == "timeout"
    assert time.monotonic() - started < 10


def test_budget_exhausted_during_plan_never_calls_native(tmp_path, monkeypatch):
    from pkcs11_check.core import profile_budget

    clock = [0.0]
    monkeypatch.setattr(profile_budget, "monotonic", lambda: clock[0])
    original_select = profile_cmd._select

    def exhaust_during_selection(*args, **kwargs):
        result = original_select(*args, **kwargs)
        clock[0] = 2
        return result

    def never_dispatch(*_args):
        raise AssertionError("Native dispatch should not be reached")

    monkeypatch.setattr(profile_cmd, "_select", exhaust_during_selection)
    monkeypatch.setattr(profile_cmd, "_native", never_dispatch)
    out = tmp_path / "run"
    result = PlainCliRunner().invoke(
        app, ["profile", "--module", "not-loaded", "--budget", "1", "--run-dir", str(out)]
    )
    assert result.exit_code == 2, (result.output, result.exception)
    assert "budget exhausted before native dispatch" in result.output
    assert not out.exists()


@pytest.mark.parametrize("isolation", ["file", "test", "auto"])
def test_implicit_breadth_order_reaches_two_families_before_budget_stops_real_workers(
    tmp_path, monkeypatch, isolation
):
    folder = tmp_path / "testcases" / "characterization"
    folder.mkdir(parents=True)
    (folder / "probe_a.py").write_text(
        "import pytest\n"
        "@pytest.mark.parametrize('trial', [1, 2])\n"
        "def test_first_family(trial):\n    assert trial > 0\n"
        "def test_other_recipe():\n    pass\n",
        encoding="utf-8",
    )
    (folder / "probe_z.py").write_text("def test_later_family():\n    pass\n", encoding="utf-8")
    module = tmp_path / "inert"
    module.write_text("Not a provider", encoding="utf-8")
    guard = tmp_path / "audit"
    guard.mkdir()
    (guard / "sitecustomize.py").write_text(
        "import os,sys\n"
        "def reject(event,args):\n"
        "    if event=='ctypes.dlopen' and args and args[0] is not None: os._exit(97)\n"
        "sys.addaudithook(reject)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PYTHONPATH", str(guard) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    monkeypatch.setattr(profile_cmd, "get_testcases_root", lambda: folder.parent)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _inert_preflight)
    monkeypatch.setattr(
        RawPKCS11,
        "from_lib",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("native load")),
    )
    from pkcs11_check.core import profile_budget

    clock = [0.0]
    monkeypatch.setattr(profile_budget, "monotonic", lambda: clock[0])
    real_tee = file_runner._run_outer_tee

    def forward(*args, **kwargs):
        value = real_tee(*args, **kwargs)
        clock[0] += 16
        return value

    monkeypatch.setattr(file_runner, "_run_outer_tee", forward)
    out = tmp_path / "run"
    result = PlainCliRunner().invoke(
        app,
        [
            "profile",
            "--module",
            str(module),
            "--budget",
            "30",
            "--isolation",
            isolation,
            "--run-dir",
            str(out),
        ],
    )
    assert result.exit_code == 1, (result.output, result.exception)
    actual = [
        row["nodeid"].partition("::")[2]
        for line in (out / "report.jsonl").read_text(encoding="utf-8").splitlines()
        if (row := json.loads(line)).get("$report_type") == "TestReport"
        and row.get("when") == "call"
        and row.get("outcome") == "passed"
    ]
    assert actual == ["test_first_family[1]", "test_later_family"]
    planned = (out / "case-nodeids.txt").read_text(encoding="utf-8").splitlines()
    assert [row.partition("::")[2] for row in planned] == [
        "test_first_family[1]",
        "test_later_family",
        "test_other_recipe",
        "test_first_family[2]",
    ]
    assert json.loads((out / "results.json").read_text(encoding="utf-8"))["execution_limit"] == {
        "reason": "profile_budget",
        "unstarted_units": 2,
    }

    runner = PlainCliRunner()
    preview = runner.invoke(app, ["profile", "--list", "--full", "--ignore", planned[2]])
    assert preview.exit_code == 0, (preview.output, preview.exception)
    assert preview.stdout.splitlines() == [planned[0], planned[1], planned[3]]
    explicit = runner.invoke(
        app,
        [
            "profile",
            "--list",
            "--target",
            planned[0].partition("::")[0],
            "--target",
            planned[1].partition("::")[0],
        ],
    )
    assert explicit.exit_code == 0, (explicit.output, explicit.exception)
    assert explicit.stdout.splitlines() == [planned[0], planned[3], planned[2], planned[1]]
