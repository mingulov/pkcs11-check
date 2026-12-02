"""Resume-harness preamble characterization pins (W 78x2).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared resume-harness preamble helper).
Consumer: the resume-harness preamble shared helper (the resume-harness preamble shared by
the two tests in ``tests/test_file_runner.py``) and the suite.

Characterization record (frozen): occurrences at 4449 and 4908; fp
``29b918d213769b5b``; both IN-PLACE. Each pin drives the real test
(whose own merge asserts also run) and pins the saved resume state,
the runner-call arguments, and the byte-exact canned JSONL the
preamble fake emits (both occurrences share one golden).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import file_runner as file_runner_mod
from pkcs11_check.core.file_runner import FileRunResult, build_state_fingerprint
from tests import test_file_runner as mod

NAMES = [
    "test_run_isolated_pytest_units_resume_json_uses_state_records_without_coverage_report",
    "test_run_isolated_pytest_units_resume_json_merges_existing_report_log",
]


_FAKE_JSONL = (
    '{"$report_type": "SessionStart"}\n'
    '{"$report_type": "TestReport", "nodeid": "test_b.py::test_case", "when": "call",'
    ' "outcome": "passed", "duration": 0.1}\n'
    '{"$report_type": "SelectionReport", "selection_coverage": {"encrypt_roundtrip": {"se'
    'lected_mechanisms": ["CKM_AES_GCM"], "rejected_mechanisms": [],'
    ' "rejected_reason_counts": {}}}}\n'
    '{"$report_type": "CoverageReport", "function_coverage": {"available": 1,'
    ' "called_names": ["C_Encrypt"], "uncalled_names": [],'
    ' "called_counts": {"C_Encrypt": 1}, "bootstrap_counts": {}},'
    ' "mechanism_coverage": {"available": 2, "available_names": ["CKM_AES_CBC",'
    ' "CKM_AES_GCM"], "invoked": 1, "invoked_names": ["CKM_AES_GCM"],'
    ' "invoked_counts": {"CKM_AES_GCM": 1}, "not_invoked": 1,'
    ' "not_invoked_names": ["CKM_AES_CBC"], "invoked_detail": ["encrypt_roundtrip"],'
    ' "invoked_detail_counts": {"encrypt_roundtrip": 1}}}\n'
    '{"$report_type": "SessionFinish", "exitstatus": 0}\n'
)


def _drive(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str) -> dict[str, Any]:
    recorded: dict[str, Any] = {}
    real_save = getattr(mod, "save_run_state")
    real_run = getattr(mod, "run_isolated_pytest_units")

    def _recording_save(path: Path, state: Any, *args: Any, **kwargs: Any) -> Any:
        recorded["state"] = state
        return real_save(path, state, *args, **kwargs)

    def _recording_run(*args: Any, **kwargs: Any) -> Any:
        recorded["run"] = (args, dict(kwargs))
        return real_run(*args, **kwargs)

    monkeypatch.setattr(mod, "save_run_state", _recording_save)
    monkeypatch.setattr(mod, "run_isolated_pytest_units", _recording_run)
    getattr(mod, name)(monkeypatch, tmp_path)
    fake = getattr(file_runner_mod, "_run_subprocess_tee")
    probe = tmp_path / "pin-probe.jsonl"
    recorded["fake_rc"] = fake(["pytest", "--report-log", str(probe), "x"], env=None, timeout=1)
    recorded["fake_jsonl"] = probe.read_text(encoding="utf-8")
    return recorded


@pytest.mark.parametrize("name", NAMES)
def test_m4_r15_harness_args(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str) -> None:
    """Each preamble saves the same resume state and runs the same file-granularity resume."""
    recorded = _drive(monkeypatch, tmp_path, name)
    state = recorded["state"]
    assert state.units == ["test_a.py", "test_b.py"]
    assert state.results == [FileRunResult("test_a.py", "passed", 0, 0.1)]
    assert state.fingerprint == build_state_fingerprint(
        state.units, ["--p11-module", "/tmp/module.so"]
    )
    (args, kwargs) = recorded["run"]
    assert args == (["test_a.py", "test_b.py"], ["--p11-module", "/tmp/module.so"])
    assert kwargs["timeout"] == 12
    assert kwargs["resume"] is True
    assert kwargs["stop_on_failure"] is False
    assert kwargs["granularity"] == "file"
    assert kwargs["policy_file"] is None
    assert kwargs["state_file"] == tmp_path / "state.json"
    report_config = kwargs["report_config"]
    assert report_config.output_format == "json"
    assert report_config.output_path == tmp_path / "results.json"
    assert report_config.jsonl_path == tmp_path / "report.jsonl"


@pytest.mark.parametrize("name", NAMES)
def test_m4_r15_fake_run_emits(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str) -> None:
    """Each preamble fake emits the byte-exact canned JSONL and rc 0."""
    recorded = _drive(monkeypatch, tmp_path, name)
    assert recorded["fake_rc"] == (0, "", "")
    assert recorded["fake_jsonl"] == _FAKE_JSONL
