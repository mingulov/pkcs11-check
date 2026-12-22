"""Exercise the installed-style saved Profile smoke policy using inert native records."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
from tests.test_provider_profile_report import (
    _SINGLE,
    _STREAM,
    _cli,
    _digest,
    _selection_fixture,
    capture,
    phase,
    session,
)

_INFO = "src/pkcs11_check/testcases/characterization/probe_public_platform.py::test_library_version"
_RO = (
    "src/pkcs11_check/testcases/characterization/probe_public_session.py::test_public_session_info"
)


def _get_info() -> dict[str, Any]:
    return {
        "operation": "C_GetInfo",
        "mechanism": None,
        "parameters": {},
        "ckr": 0,
        "behavior": "returned",
        "oracle": None,
        "context": {
            "profile": "common",
            "fixture": "public_discovery",
            "call_shape": "single",
            "returned_stage": "C_GetInfo",
            "cryptoki_major": 2,
            "cryptoki_minor": 40,
            "library_major": 1,
            "library_minor": 0,
        },
    }


def _session_info(state: int) -> dict[str, Any]:
    return {
        "operation": "C_GetSessionInfo",
        "mechanism": None,
        "parameters": {"requested_serial": True, "requested_rw": False},
        "ckr": 0,
        "behavior": "returned",
        "oracle": {"id": "pkcs11-ro-session-slot-flags-state-v2", "comparison": "match"},
        "context": {
            "profile": "common",
            "fixture": "public_serial_session",
            "call_shape": "single",
            "returned_stage": "C_GetSessionInfo",
            "observed_serial": True,
            "observed_rw": False,
            "slot_consistent": True,
            "session_state": state,
        },
    }


@pytest.mark.parametrize(
    ("suite", "condition"),
    [
        ("softhsm", "good"),
        ("nss", "good"),
        ("softhsm", "mismatch"),
        ("softhsm", "all-skipped"),
        ("softhsm", "wrong-node"),
        ("nss", "wrong-state"),
        ("nss", "wrong-discovery-fixture"),
        ("nss", "wrong-session-fixture"),
        ("nss", "no-plan"),
    ],
)
def test_profile_smoke_requires_own_exact_measured_answer(
    tmp_path: Path, suite: str, condition: str
) -> None:
    if suite == "softhsm":
        cases = {
            _SINGLE: _digest("single", "match"),
            _STREAM if condition != "wrong-node" else _STREAM.replace("digest.py", "other.py"): (
                _digest("multipart", "mismatch" if condition == "mismatch" else "match")
            ),
        }
    else:
        cases = {_INFO: _get_info(), _RO: _session_info(1 if condition == "wrong-state" else 0)}
        if condition == "wrong-discovery-fixture":
            cases[_INFO]["context"]["fixture"] = "public_serial_session"
        if condition == "wrong-session-fixture":
            cases[_RO]["context"]["fixture"] = "public_discovery"
    status = "skipped" if condition == "all-skipped" else "passed"
    rows = [
        row
        for node, fact in cases.items()
        for row in (
            phase("setup", node=node),
            phase("call", status, node=node, facts=[fact] if status == "passed" else []),
            phase("teardown", node=node),
        )
    ]
    raw = capture(tmp_path / "report.jsonl", session(*rows))
    results = tmp_path / "results.json"
    postprocess_jsonl_to_unified(raw, results)
    plan = _selection_fixture(tmp_path / "plan", raw, *cases)
    selection = ("--selection", plan) if condition != "no-plan" else ()
    generated = _cli(
        tmp_path, "profile", "--report", raw, "--results-json", results, "--json", *selection
    )
    assert generated.returncode == 0, generated.stderr
    profile = tmp_path / "profile.json"
    profile.write_text(generated.stdout, encoding="utf-8")
    script = Path(__file__).resolve().parents[1] / "scripts" / "check_profile_smoke.py"
    assessed = subprocess.run(
        [sys.executable, str(script), suite, str(profile)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert assessed.returncode == (0 if condition == "good" else 1), (
        assessed.stdout,
        assessed.stderr,
    )
    if condition != "good":
        assert assessed.stderr.startswith("Profile smoke refused:")
