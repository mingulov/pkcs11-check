"""A traced cleanup phase is not a second successful testcase."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner


def _get_info_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcomes: tuple[str, ...]
) -> dict[str, Any]:
    module = tmp_path / "offline.so"
    module.touch()
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "2.40", "mechanisms": {}},
    )
    target = "src/pkcs11_check/testcases/test_object_identity.py"
    stream: list[dict[str, Any]] = []
    tests: list[dict[str, Any]] = []
    for i, status in enumerate(outcomes):
        nodeid = f"{target}::test_version[{i}]"
        base = {"$report_type": "TestReport", "nodeid": nodeid}
        trace = [
            [
                "pkcs11_rv_trace",
                [{"i": 0, "fn": "C_GetInfo", "rv": 6 if status == "xfailed" else 0}],
            ]
        ]
        call: dict[str, Any] = {
            **base,
            "when": "call",
            "outcome": "skipped" if status == "xfailed" else status,
            "user_properties": trace if status in {"failed", "xfailed"} else [],
        }
        if status == "xfailed":
            call["wasxfail"] = "metadata unavailable"
        stream.extend(
            [
                {**base, "when": "setup", "outcome": "passed"},
                call,
                {**base, "when": "teardown", "outcome": "passed", "user_properties": trace},
            ]
        )
        if status not in {"passed", "skipped"}:
            tests.append({"nodeid": nodeid, "outcome": status})

    counts = {key: outcomes.count(key) for key in sorted(set(outcomes))}
    hard_failure = bool(counts.get("failed"))
    unit = {
        "target": target,
        "status": "failed" if hard_failure else "passed",
        "returncode": int(hard_failure),
        "duration_s": 0.1,
        "counts": counts,
        "tests": tests,
    }
    payload = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {**counts, "total": len(outcomes), "incomplete": False},
        "units": [unit],
    }
    results = tmp_path / "results.json"
    results.write_text(json.dumps(payload), encoding="utf-8")
    (tmp_path / "report.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in stream), encoding="utf-8"
    )
    result = PlainCliRunner().invoke(
        app, ["compliance-report", "--module", str(module), "--results", str(results)]
    )
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)["functions"]["C_GetInfo"]


def test_precondition_skip_with_a_teardown_trace_is_not_a_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    info = _get_info_result(tmp_path, monkeypatch, ("skipped",))
    assert info["passed"] == 0
    assert info["status"] != "PASS"


@pytest.mark.parametrize("outcome", ["xfailed", "failed"])
def test_mirrored_finding_trace_is_not_a_second_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    info = _get_info_result(tmp_path, monkeypatch, (outcome,))
    assert info[outcome] == 1
    assert info["passed"] == 0
    assert info["tests"] == 1


@pytest.mark.parametrize("n", [1, 2])
def test_real_passes_retain_their_teardown_traces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, n: int
) -> None:
    info = _get_info_result(tmp_path, monkeypatch, ("passed",) * n)
    assert info["status"] == "PASS"
    assert info["passed"] == info["tests"] == n
