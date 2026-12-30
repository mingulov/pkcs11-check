"""Positive smoke gates must observe a real passed call and honor the native exit."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from scripts.check_smoke_results import check_smoke

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/check_smoke_results.py"
PASS = {
    "$report_type": "TestReport",
    "nodeid": "test_local.py::test_sum",
    "when": "call",
    "outcome": "passed",
}


def _write(
    tmp_path: Path,
    summary: dict[str, Any] | None = None,
    rows: tuple[dict[str, Any], ...] | None = (PASS,),
) -> Path:
    path = tmp_path / "results.json"
    if summary is not None:
        path.write_text(json.dumps({"summary": summary}), encoding="utf-8")
    if rows is not None:
        (tmp_path / "report.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )
    return path


def _run(path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )


def _summary(**changes: object) -> dict[str, Any]:
    summary: dict[str, Any] = dict.fromkeys(RESULT_OUTCOME_KEYS, 0)
    summary.update(total=1, passed=1, child_crash=0, child_timeout=0, incomplete=False)
    summary.update(changes)
    return summary


@pytest.mark.parametrize(
    "changes",
    [
        {"total": 0, "passed": 0},
        {"passed": 0, "skipped": 1},
        {"passed": 0, "xfailed": 1},
        {"passed": 0, "xpassed": 1},
        {"passed": True},
        {"total": True},
        {"passed": 1.0},
        {"skipped": -1},
        {"total": 2},
        {"incomplete": True},
        {"incomplete": 0},
        {"total": 2, "error": 1},
        {"total": 2, "failed": 1},
        {"total": 2, "crashed": 1},
        {"total": 2, "timeout": 1},
        {"total": 2, "crash_limited": 1},
        {"child_timeout": 1},
    ],
)
def test_bad_smoke_summary(tmp_path: Path, changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        check_smoke(_write(tmp_path, _summary(**changes)))


def test_a_selection_that_shrank_is_refused(tmp_path: Path) -> None:
    results = _write(tmp_path, _summary())
    assert "1 passed" in check_smoke(results, 1)
    with pytest.raises(ValueError, match="requires 2 passed tests, not 1"):
        check_smoke(results, 2)


@pytest.mark.parametrize(
    "rows",
    [
        None,
        (),
        ({**PASS, "when": "setup"},),
        ({**PASS, "when": "teardown"},),
        ({**PASS, "wasxfail": "pending"},),
        ({**PASS, "outcome": "skipped"},),
        ({**PASS, "nodeid": ""},),
        ({**PASS, "$report_type": "CollectReport"},),
    ],
)
def test_no_real_passing_call(tmp_path: Path, rows: tuple[dict[str, Any], ...] | None) -> None:
    with pytest.raises((ValueError, FileNotFoundError)):
        check_smoke(_write(tmp_path, _summary(), rows))


@pytest.mark.parametrize(
    "extra",
    [
        {**PASS, "when": "teardown", "outcome": "failed"},
        {**PASS, "outcome": "skipped", "wasxfail": "known deviation"},
        {**PASS, "outcome": "failed", "nodeid": "test_local.py::test_other"},
        {**PASS, "when": "unknown"},
        {"$report_type": "HarnessError", "error": "could not finish"},
        {"$report_type": "CollectReport", "outcome": "failed"},
        {"$report_type": "TeardownFinalize", "outcome": "error"},
    ],
)
def test_positive_call_cannot_hide_a_contradictory_record(
    tmp_path: Path, extra: dict[str, Any]
) -> None:
    with pytest.raises(ValueError):
        check_smoke(_write(tmp_path, _summary(), (PASS, extra)))


def test_one_passing_owner_cannot_prove_two_passes(tmp_path: Path) -> None:
    rows = (PASS, PASS)
    with pytest.raises(ValueError):
        check_smoke(_write(tmp_path, _summary(total=2, passed=2), rows))
    assert "1 passed" in check_smoke(_write(tmp_path, _summary(), rows))


@pytest.mark.parametrize(("run_of_the_log", "refused"), [("a" * 32, False), ("b" * 32, True)])
def test_the_calls_must_be_of_the_same_run(
    tmp_path: Path, run_of_the_log: str, refused: bool
) -> None:
    provenance = {"$report_type": "ProvenanceReport", "run_ids": [run_of_the_log]}
    path = _write(tmp_path, rows=(provenance, PASS))
    path.write_text(json.dumps({"run_ids": ["a" * 32], "summary": _summary()}), encoding="utf-8")
    if refused:
        with pytest.raises(ValueError, match="different runs"):
            check_smoke(path)
    else:
        check_smoke(path)


def test_clean_retries_and_not_applicable_cases_are_not_errors(tmp_path: Path) -> None:
    # A setup skip can precede a successful retry. Another ID may have an
    # expected deviation, and a static skip need not have a report at all.
    rows = (
        {**PASS, "when": "setup", "outcome": "skipped"},
        PASS,
        {**PASS, "nodeid": "test_local.py::test_other", "outcome": "skipped", "wasxfail": "x"},
        {"$report_type": "TeardownFinalize", "outcome": "ok"},
    )
    summary = _summary(total=3, skipped=1, xfailed=1)
    assert "1 passed, 3 total" in check_smoke(_write(tmp_path, summary, rows))


def test_absent_then_duplicate_summary(tmp_path: Path) -> None:
    missing = _run(_write(tmp_path))
    assert missing.returncode != 0 and "Smoke gate refused" in missing.stderr
    (tmp_path / "results.json").write_text(
        '{"summary":{}, "summary":' + json.dumps(_summary()) + "}", encoding="utf-8"
    )
    duplicate = _run(_write(tmp_path))
    assert duplicate.returncode != 0 and "duplicate JSON field" in duplicate.stderr


def test_smoke_accepts_real_positive_mixed_with_skip(tmp_path: Path) -> None:
    result = _run(
        _write(
            tmp_path,
            _summary(total=2, skipped=1),
            (PASS, {**PASS, "nodeid": "test_local.py::test_optional", "outcome": "skipped"}),
        )
    )
    assert result.returncode == 0, result.stderr
    assert "1 passed, 2 total" in result.stdout


@pytest.mark.parametrize(
    "job", ["smoke-softhsm2", "smoke-nss-arm64", "smoke-windows", "meta-macos"]
)
def test_functional_smoke_policy_is_gating(job: str) -> None:
    import yaml

    source = ROOT / ".github/workflows" / ("macos.yml" if job == "meta-macos" else "ci.yml")
    jobs = yaml.safe_load(source.read_text(encoding="utf-8"))["jobs"]
    steps = [
        s
        for s in jobs[job]["steps"]
        if "test_encrypt or test_sign or test_digest" in s.get("run", "")
    ]
    # The NSS job runs the smoke twice: with the pinned version and the distribution's.
    assert len(steps) == (2 if job == "smoke-nss-arm64" else 1)
    for step in steps:
        _check_smoke_step(jobs, job, step)


def _check_smoke_step(jobs: dict[str, Any], job: str, step: dict[str, Any]) -> None:
    if job == "smoke-nss-arm64":
        nss_steps = jobs[job]["steps"]
        (info,) = [
            s for s in nss_steps if s.get("name") == "Record NSS package metadata (informational)"
        ]
        assert nss_steps.index(info) < nss_steps.index(step)
        assert info.get("continue-on-error") is True
        assert "dpkg-query -W" in info["run"] and "libsoftokn3" in info["run"]
        assert "pkcs11-check test" not in info["run"]
        assert "check_smoke_results.py" not in info["run"]
    assert not jobs[job].get("continue-on-error") and not step.get("continue-on-error")
    # These jobs run the meta suite in two parts; the smoke runs once, with part 1.
    if job in ("smoke-windows", "meta-macos"):
        assert 1 in jobs[job]["strategy"]["matrix"]["part"]
        assert step["if"] == "matrix.part == 1"
    else:
        assert "if" not in step
    run = step["run"]
    marker = '--marker "not security"'
    if job == "smoke-windows":
        markers = (
            "[guid]::NewGuid()",
            "uv run pkcs11-check test",
            marker,
            '--output json --output-file "$smoke"',
            "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }",
            'uv run python scripts/check_smoke_results.py "$smoke" 170',
        )
    else:
        markers = (
            'smoke="$(mktemp -d)/results.json"',
            "uv run pkcs11-check test",
            marker,
            '--output json --output-file "$smoke"',
            "|| exit $?",
            'uv run python scripts/check_smoke_results.py "$smoke" 170',
        )
    cursor = 0
    for part in markers:
        cursor = run.index(part, cursor) + len(part)
    assert not run[cursor:].strip()
