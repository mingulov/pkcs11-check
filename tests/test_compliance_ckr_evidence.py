"""Public compliance-report contract: inventory is not proof of execution."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner


def _report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str) -> dict[str, int]:
    # Only the native module probe is a double. No provider or product tests are run.
    module = tmp_path / "offline.so"
    module.touch()
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {}},
    )
    args = ["compliance-report", "--module", str(module)]
    if outcome != "absent":
        node = (
            "src/pkcs11_check/testcases/ckr/test_ckr_digest.py"
            "::TestDigestInitErrors::test_mechanism_invalid"
        )
        failed = outcome in ("failed", "error")
        payload = {
            "tool": "pkcs11-check",
            "kind": "test-run",
            "summary": {outcome: 1, "total": 1, "incomplete": False},
            "units": [
                {
                    "target": node,
                    "status": "failed" if failed else "passed",
                    "returncode": int(failed),
                    "duration_s": 0.1,
                    "counts": {outcome: 1},
                }
            ],
        }
        results = tmp_path / "results.json"
        results.write_text(json.dumps(payload), encoding="utf-8")
        args += ["--results", str(results)]
    result = PlainCliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)["ckr_coverage"]


def test_catalog_retains_documented_untestable_conditions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _report(tmp_path, monkeypatch, "absent")
    # Conservative public lower bound: the four documented untestable conditions.
    assert report["untestable"] >= 4
    assert report["untested"] + report["untestable"] == report["total_specs"]


@pytest.mark.parametrize("outcome", ["passed", "xfailed", "failed", "error"])
def test_one_digest_case_cannot_cover_its_siblings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    # This selected node has one CKR expectation. Not a general one-row-per-test rule.
    # No exact observation key is present, so zero proven checks is also honest.
    report = _report(tmp_path, monkeypatch, outcome)
    assert 0 <= report["tested"] <= 1


@pytest.mark.parametrize("outcome", ["absent", "skipped"])
def test_no_executed_case_gives_no_credit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    report = _report(tmp_path, monkeypatch, outcome)
    assert report["tested"] == 0
