"""The calls of a process that died are not known: no report says that they did not happen."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core._jsonl_extract import extract_coverage_from_jsonl
from pkcs11_check.core.quality_audit import build_quality_audit
from pkcs11_check.report.health import coverage_funnel
from pkcs11_check.report.render import render_provider
from tests._plain_cli_runner import PIPED, PlainCliRunner

_START = {"$report_type": "SessionStart"}
_FINISH = {"$report_type": "SessionFinish", "exitstatus": 0}
_COVERAGE = {
    "$report_type": "CoverageReport",
    "function_coverage": {"available": 2, "called_names": ["C_Digest"], "called_counts": {}},
    "mechanism_coverage": {
        "available_names": ["CKM_ECDSA", "CKM_SHA256"],
        "invoked_names": ["CKM_SHA256"],
        "accepted_names": ["CKM_SHA256"],
        "not_invoked_names": ["CKM_ECDSA"],
    },
}


def _unit(name: str) -> dict[str, Any]:
    target = f"/x/testcases/{name}"
    return {"$report_type": "IsolatedUnitReport", "target": target, "attempt": 0}


def _cut_off(test: str | None, loaded: bool = True) -> dict[str, Any]:
    return {"$report_type": "ProcessCutOff", "nodeid": test, "module_loaded": loaded}


_DIGEST = [_unit("test_digest.py"), _START, _unit("test_digest.py"), _COVERAGE, _FINISH]
_DEAD = [_unit("test_sign.py"), _START, _unit("test_sign.py"), _cut_off("test_sign.py::test_a")]


def _coverage(path: Path, records: list[dict[str, Any]], **options: Any) -> dict[str, Any]:
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    coverage = extract_coverage_from_jsonl(path, **options)
    assert coverage is not None
    return coverage


@pytest.mark.parametrize(
    "records", [[*_DEAD, *_DIGEST], [*_DIGEST, *_DEAD]], ids=["dead-first", "dead-last"]
)
def test_a_lost_process_makes_the_coverage_incomplete(
    tmp_path: Path, records: list[dict[str, Any]]
) -> None:
    coverage = _coverage(tmp_path / "report.jsonl", records)

    assert coverage["incomplete"] is True
    assert coverage["lost_processes"] == [
        {
            "target": "/x/testcases/test_sign.py",
            "test": "test_sign.py::test_a",
            "processes": 1,
        }
    ]
    quality = build_quality_audit(coverage=coverage)
    (warning,) = [w for w in quality["data_quality_warnings"] if "INCOMPLETE" in w]
    assert "1 test process(es)" in warning and "test_sign.py" in warning
    finding = {f["mechanism"]: f for f in quality["mechanism_findings"]}["CKM_ECDSA"]
    assert finding["status"] == "unknown"
    assert "not_invoked" not in finding["telemetry_states"]
    text = render_provider("module", [], coverage=coverage, quality=quality)
    assert "no test of this run called it" not in text
    assert "advertised, not known whether invoked: 1 test process(es) ended" in text
    assert "lower bounds: 1 test process(es)" in (coverage_funnel(coverage) or "")


@pytest.mark.parametrize(
    "records",
    [
        _DIGEST,
        # A session that ended without a call to the module has no coverage to lose.
        [_START, _FINISH, *_DIGEST],
        [_unit("test_x.py"), _START, _cut_off(None, loaded=False), *_DIGEST],
        # A process that dies while it finalizes has saved its calls before.
        [*_DIGEST[:-1], _cut_off(None)],
    ],
)
def test_nothing_is_lost_when_every_call_is_saved(
    tmp_path: Path, records: list[dict[str, Any]]
) -> None:
    coverage = _coverage(tmp_path / "report.jsonl", records)
    assert "incomplete" not in coverage and "lost_processes" not in coverage
    quality = build_quality_audit(coverage=coverage)
    assert "INCOMPLETE" not in str(quality["data_quality_warnings"])
    finding = {f["mechanism"]: f for f in quality["mechanism_findings"]}["CKM_ECDSA"]
    assert finding["status"] == "not_invoked"
    text = render_provider("module", [], coverage=coverage, quality=quality)
    assert "advertised, but no test of this run called it" in text


def test_a_shard_boundary_ends_a_lost_session(tmp_path: Path) -> None:
    records = [*_DEAD, *_DIGEST[2:]]
    coverage = _coverage(tmp_path / "report.jsonl", records, shard_boundaries=[len(_DEAD)])
    assert [row["test"] for row in coverage["lost_processes"]] == ["test_sign.py::test_a"]


def test_compare_coverage_says_which_side_is_incomplete(tmp_path: Path) -> None:
    whole, cut = tmp_path / "whole.json", tmp_path / "cut.json"
    whole.write_text(json.dumps(_coverage(tmp_path / "a.jsonl", _DIGEST)), encoding="utf-8")
    cut.write_text(
        json.dumps(_coverage(tmp_path / "b.jsonl", [*_DEAD, *_DIGEST])), encoding="utf-8"
    )
    text = PlainCliRunner().invoke(app, ["compare-coverage", str(whole), str(cut)])
    assert text.exit_code == 0
    assert "INCOMPLETE: candidate coverage: 1 test process(es)" in text.output
    result = PIPED.invoke(app, ["compare-coverage", str(whole), str(cut), "--output", "json"])
    assert "test_sign.py" in json.loads(result.stdout)["incomplete"]["candidate"]
    result = PIPED.invoke(app, ["compare-coverage", str(whole), str(whole), "--output", "json"])
    assert "incomplete" not in json.loads(result.stdout)
