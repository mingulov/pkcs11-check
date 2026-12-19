"""A crash in a call followed by a crash in the retry's setup stays counted."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from pkcs11_check.cli import shard_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import preflight
from tests.test_shard_planner import HEX_RUNTIME, _plan_args, runner
from tests.test_shard_planner import _planner_env as _planner_env

# Each marker fires once: test_a dies in its call, then the retry segment
# for test_b dies again in fixture setup, and test_c is unaffected.
_BODY = (
    "import os, signal, pathlib, pytest\n"
    "M = pathlib.Path(os.environ['CRASH_DIR'])\n"
    "def once(tag):\n"
    "    p = M / tag\n"
    "    if not p.exists():\n"
    "        p.write_text('x')\n"
    "        os.kill(os.getpid(), signal.SIGSEGV)\n"
    "@pytest.fixture\n"
    "def gate_b():\n"
    "    once('b-setup')\n"
    "def test_a():\n"
    "    once('a-call')\n"
    "def test_b(gate_b):\n"
    "    pass\n"
    "def test_c():\n"
    "    pass\n"
)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGSEGV delivery through os.kill")
@pytest.mark.timeout(240)
def test_second_crash_in_retry_setup_is_counted_and_never_merges_clean(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _planner_env["root"]
    tree = _planner_env["tree"]
    for stub in tree.glob("test_*.py"):
        stub.unlink()
    (tree / "test_pair.py").write_text(_BODY, encoding="utf-8")
    crash = root / "crash"
    crash.mkdir()
    monkeypatch.setenv("CRASH_DIR", str(crash))
    monkeypatch.setattr(preflight, "run_preflight_subprocess", shard_cmd.run_preflight_subprocess)
    monkeypatch.setattr(test_cmd, "get_testcases_root", lambda: tree)
    planned = runner.invoke(
        app, _plan_args(_planner_env, root / "plan", "--shards", "1", "--isolation", "auto")
    )
    assert planned.exit_code == 0, planned.output
    attempt = root / "attempt"
    worker = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(_planner_env["module"]),
            "--shard-plan",
            str(root / "plan"),
            "--shard-index",
            "0",
            "--shard-attempt-id",
            "a",
            "--shard-resource-id",
            "r",
            "--runtime-equivalence-sha256",
            HEX_RUNTIME,
            "--isolation",
            "auto",
            "--output",
            "json",
            "--output-file",
            str(attempt / "results.json"),
        ],
    )
    # Both injected crashes really happened.
    assert sorted(path.name for path in crash.iterdir()) == ["a-call", "b-setup"]
    assert worker.exit_code == 1, worker.output
    receipt = json.loads((attempt / "shard-receipt.json").read_text(encoding="utf-8"))
    assert receipt["state"] == "incomplete"
    assert receipt["worker_exit_code"] == 1
    assert receipt["public_exit_class"] == "finding_or_incomplete"
    assert receipt["unaccounted_count"] == 0
    outcomes = {
        row["nodeid"]: row["outcome"]
        for row in map(
            json.loads, (attempt / "outcomes.jsonl").read_text(encoding="utf-8").splitlines()
        )
    }
    assert outcomes == {
        "test_pair.py::test_a": "crashed",
        "test_pair.py::test_b": "passed",
        "test_pair.py::test_c": "passed",
    }
    diagnostics = [
        json.loads(line)
        for line in (attempt / "diagnostics.jsonl").read_text(encoding="utf-8").splitlines()
        if line
    ]
    assert [(row["kind"], row["outcome"], row["count"]) for row in diagnostics] == [
        ("harness", "crashed", 1)
    ]
    merged = runner.invoke(
        app, ["merge-shards", "--plan", str(root / "plan"), str(attempt), "-o", str(root / "out")]
    )
    assert merged.exit_code == 1, merged.output
    summary = json.loads((root / "out" / "results.json").read_text(encoding="utf-8"))["summary"]
    # Both injected crashes stay counted: the call crash and the retry-setup
    # crash (the latter as the file's single harness diagnostic).
    assert summary["crashed"] == 2
    # Record projection may also count the passing confirmation run of the
    # crashed test, so only require that the logical passes are all present.
    assert summary["passed"] >= sum(1 for state in outcomes.values() if state == "passed")
    assert summary["incomplete"] is True
