"""Ctrl-C: the calls up to then are in the results, and what is missing is named."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import file_runner
from pkcs11_check.core._durability_io import COUNTERS_DIR_ENV
from pkcs11_check.core.call_counters import RUN_ID_ENV
from tests.test_cli import _ok_preflight
from tests.test_unfinished_run import _run

COUNTS = """
import os
from pkcs11_check.core import call_counters

def call(times):
    with call_counters.counted_bucket("test"):
        for _ in range(times):
            call_counters.record_call("C_Sign")
            call_counters.record_return("C_Sign", 0)

def test_first():
    call(3)

def test_second():
    call(4)
    if os.path.exists(__file__ + ".ends"):
        os._exit(1)
"""


def _counters(folder: Path) -> dict[str, Any]:
    results = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    counters: dict[str, Any] = results["call_counters"]
    return counters


def test_calls_of_the_interrupted_file_are_counted_and_its_process_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(COUNTERS_DIR_ENV, str(tmp_path / "counters"))
    monkeypatch.setenv(RUN_ID_ENV, "run-1")
    units = [tmp_path / "test_0.py", tmp_path / "test_1.py"]
    for unit in units:
        unit.write_text(COUNTS, encoding="utf-8")
    ends = tmp_path / "test_1.py.ends"
    ends.touch()
    real = file_runner._run_outer_tee

    def run(*args: Any, **kwargs: Any) -> Any:
        """The terminal sends the signal to both, so the child is dead when the runner goes on."""
        done = real(*args, **kwargs)
        if ends.exists() and kwargs["target"] == str(units[1]):
            raise KeyboardInterrupt
        return done

    monkeypatch.setattr(file_runner, "_run_outer_tee", run)
    targets = [str(unit) for unit in units]
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, targets)
    counters = _counters(tmp_path)
    assert counters["total_calls"] == 14
    assert counters["complete"] is False
    assert (targets[1], "killed") in [
        (lost["unit"], lost["end_state"]) for lost in counters["lost_processes"]
    ]

    ends.unlink()
    assert _run(tmp_path, targets, resume=True) == 0
    assert _counters(tmp_path)["total_calls"] == 21


def _record(worker: str, calls: int) -> dict[str, Any]:
    function = {"calls": calls, "by_rv": {"0": {"name": "CKR_OK", "count": calls}}}
    return {
        "$report_type": "CallCountersReport",
        "pid": calls,
        "run_id": "run-1",
        "worker_uuid": worker * 32,
        "isolation": "file",
        "probes_lost": 0,
        "total_calls": calls,
        "buckets": {"test": {"calls": calls, "by_fn": {"C_Sign": function}}},
    }


def test_calls_of_the_start_check_are_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def start_check(module: Path, **options: Any) -> Any:
        lines = [{"$report_type": "SessionStart"}, _record("a", 5)]
        options["counters"].evidence_path.write_text(
            "".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8"
        )
        return _ok_preflight(module, **options)

    def interrupted(*_args: Any, report_config: Any, **_options: Any) -> int:
        report_config.jsonl_path.write_text(json.dumps(_record("b", 7)) + "\n", encoding="utf-8")
        counters = {"call_counters": {"total_calls": 7, "complete": True}}
        report_config.output_path.write_text(json.dumps(counters), encoding="utf-8")
        raise KeyboardInterrupt

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", start_check)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", interrupted)
    monkeypatch.setattr(
        test_cmd, "discover_pytest_units", lambda _targets, root, **_options: [str(root / "a.py")]
    )
    module = tmp_path / "module.so"
    module.touch()
    options = {
        "module": module,
        "isolation": "file",
        "output": "json",
        "output-file": tmp_path / "results.json",
        "state-file": tmp_path / "state.json",
    }
    words = [word for name, value in options.items() for word in (f"--{name}", str(value))]
    done = CliRunner().invoke(app, ["test", *words, "--ignore-disabled-tests"])
    assert done.exit_code == 2, done.output
    assert _counters(tmp_path)["total_calls"] == 12
