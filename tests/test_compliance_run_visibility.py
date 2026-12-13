"""Acceptance: report run-level findings even without a per-function trace."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner


def _render(
    root: Path,
    counts: dict[str, int],
    *,
    summary: bool = False,
    coverage: bool = True,
    incomplete: bool = False,
) -> Any:
    module = root / "offline.so"
    module.touch()
    unit = {
        "target": "src/pkcs11_check/testcases/test_digest.py",
        "counts": counts,
        "duration_s": 0.1,
        "status": "failed" if counts.get("failed") else "passed",
        "returncode": int(bool(counts.get("failed"))),
        "incomplete": incomplete,
    }
    payload: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {**counts, "total": sum(counts.values()), "incomplete": incomplete},
        "units": [unit],
    }
    if coverage:
        payload["coverage"] = {
            "function_coverage": {"called_names": ["C_GetInfo"], "called_counts": {"C_GetInfo": 2}}
        }
    path = root / "results.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    mode = "summary" if summary else "json"
    result = PlainCliRunner().invoke(
        app, ["compliance-report", "-m", str(module), "--results", str(path), "--output", mode]
    )
    assert result.exit_code == 0, result.output
    if summary:
        return "\n".join(line for line in result.stdout.splitlines() if "Timestamp:" not in line)
    body = json.loads(result.stdout)
    body.pop("timestamp", None)
    return body


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
    )


@pytest.mark.parametrize("outcome", ["failed", "xfailed"])
def test_run_finding_is_distinguishable_from_a_pass(tmp_path: Path, outcome: str) -> None:
    clean = _render(tmp_path, {"passed": 1})
    issue = _render(tmp_path, {outcome: 1})
    different = clean != issue
    assert different


def test_incomplete_is_distinguishable_with_equal_positive_counts(tmp_path: Path) -> None:
    clean = _render(tmp_path, {"passed": 1})
    partial = _render(tmp_path, {"passed": 1}, incomplete=True)
    different = clean != partial
    assert different


def test_text_keeps_an_expected_failure_alongside_a_failure(tmp_path: Path) -> None:
    mixed = _render(tmp_path, {"failed": 1, "xfailed": 1}, summary=True, coverage=False)
    skipped = _render(tmp_path, {"failed": 1, "skipped": 1}, summary=True, coverage=False)
    different = mixed != skipped
    assert different


def test_no_issue_assigned_from_a_call_count_alone(tmp_path: Path) -> None:
    issue = _render(tmp_path, {"failed": 1, "xfailed": 1})
    info = issue["functions"]["C_GetInfo"]
    assert info["passed"] == info["failed"] == info["xfailed"] == 0


def test_legacy_json_keeps_both_outcomes_separate(tmp_path: Path) -> None:
    report = _render(tmp_path, {"failed": 1, "xfailed": 1}, coverage=False)
    row = report["functions"]["C_Digest"]
    assert row["failed"] == row["xfailed"] == 1


def test_run_summary_projects_only_saved_totals(tmp_path: Path) -> None:
    # The additive run_summary reads the selected summary's own keys;
    # outcomes it does not carry stay absent (unknown), never zero.
    report = _render(tmp_path, {"failed": 1, "xfailed": 1})
    summary = report["run_summary"]
    assert summary["failed"] == 1
    assert summary["xfailed"] == 1
    assert summary["total"] == 2
    assert summary["incomplete"] is False
    assert "passed" not in summary
    assert "error" not in summary
