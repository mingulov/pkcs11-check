"""Per-operation productivity-measured domain for the hollow-pass oracle.

Regression for the Codex S70 counterexample: a completed Digest session emits a
CoverageReport, then an interrupted Sign session contributes 25 passing C_Sign
claims but NO coverage record (it died before emitting). The old aggregate
ok_counts_measured flag stayed True (the Digest row has ok_counts), so the audit
read Sign's missing telemetry as a measured zero and emitted a false
HOLLOW COVERAGE finding for C_Sign (0/25).

Missing telemetry for an operation must not read as measured zero for THAT
operation: hollow is flagged only for operations whose own coverage domain was
measured. An operation with claims but no coverage record stays silent (like the
missing-domain control); an operation with an explicit measured zero still flags.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pkcs11_check.core.file_runner import extract_coverage_from_jsonl
from pkcs11_check.core.quality_audit import build_quality_audit


def _passed_claim_records(operation: str, count: int) -> list[dict[str, Any]]:
    return [
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": "passed",
            "nodeid": f"test_ops.py::test_{operation.lower()}[{i}]",
            "user_properties": [["pkcs11_claimed_op", operation]],
        }
        for i in range(count)
    ]


def _coverage_row(
    called_counts: dict[str, int],
    ok_counts: dict[str, int] | None,
    uncalled: list[str] | None = None,
) -> dict[str, Any]:
    fc: dict[str, Any] = {
        "available": 10,
        "called_names": sorted(called_counts),
        "called_counts": dict(called_counts),
        "uncalled_names": list(uncalled or []),
    }
    if ok_counts is not None:
        fc["ok_counts"] = dict(ok_counts)
    return {
        "$report_type": "CoverageReport",
        "function_coverage": fc,
        "mechanism_coverage": {},
    }


def _extract_and_audit(rows: list[dict[str, Any]], tmp_path: Path) -> tuple[Any, dict[str, Any]]:
    log = tmp_path / "report.jsonl"
    log.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    coverage = extract_coverage_from_jsonl(log)
    assert coverage is not None
    records = [r for r in rows if r.get("$report_type") == "TestReport"]
    audit = build_quality_audit(coverage=coverage, report_log_records=records)
    return coverage, audit


def test_interrupted_sign_session_stays_silent(tmp_path: Path) -> None:
    """Codex shape: Digest coverage + 25 Sign claims with no Sign coverage record.

    The two sessions are SessionStart-framed, as real multi-session streams
    are: the Digest session's uncalled list describes ITS domain only, so the
    dead Sign session (claims, no coverage record) stays unmeasured. The same
    rows without frames are ONE implicit session and flag instead; that shape
    is pinned by test_unframed_uncalled_listing_with_claims_flags below.
    """
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        _coverage_row(
            {"C_Digest": 25},
            {"C_Digest": 25},
            # A real Digest session lists Sign among its uncalled functions; that
            # says nothing about the dead Sign session, so it must not count as
            # a measured Sign domain.
            uncalled=["C_Sign", "C_Verify"],
        ),
        {"$report_type": "SessionStart"},
        *_passed_claim_records("C_Sign", 25),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)

    # The trap: the aggregate flag is True (the Digest row is fully measured).
    assert coverage["function_coverage"]["ok_counts_measured"] is True
    # Summed counts are preserved.
    assert coverage["function_coverage"]["ok_counts"] == {"C_Digest": 25}
    assert coverage["function_coverage"]["called_counts"] == {"C_Digest": 25}
    # But Sign's own domain was never measured: silence, not a measured zero.
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_unframed_uncalled_listing_with_claims_flags(tmp_path: Path) -> None:
    """Unframed, the same rows are one implicit measured session: its own
    coverage lists C_Sign uncalled while it carries 25 Sign pass claims, which
    is a measured zero for Sign and must flag (Codex R4 F7 finding 5)."""
    rows: list[dict[str, Any]] = [
        _coverage_row(
            {"C_Digest": 25},
            {"C_Digest": 25},
            uncalled=["C_Sign", "C_Verify"],
        ),
        *_passed_claim_records("C_Sign", 25),
    ]
    _, audit = _extract_and_audit(rows, tmp_path)
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["operation"] == "C_Sign"
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 0


def test_completed_sign_session_with_productive_calls_stays_silent(tmp_path: Path) -> None:
    """Control: Sign's own session measured 25 productive calls -> healthy, silent."""
    rows: list[dict[str, Any]] = [
        _coverage_row({"C_Sign": 25}, {"C_Sign": 25}),
        *_passed_claim_records("C_Sign", 25),
    ]
    _, audit = _extract_and_audit(rows, tmp_path)
    assert audit["hollow_coverage"] == []


def test_explicit_measured_zero_sign_still_flags(tmp_path: Path) -> None:
    """Control: Sign attempted 25 times with zero productive -> still a finding."""
    rows: list[dict[str, Any]] = [
        _coverage_row({"C_Sign": 25}, {}),
        *_passed_claim_records("C_Sign", 25),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    assert coverage["function_coverage"]["ok_counts_measured"] is True
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["operation"] == "C_Sign"
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 0
    assert any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_measured_names_cover_only_ok_bearing_rows(tmp_path: Path) -> None:
    """Legacy rows (no ok_counts) contribute counts but no measured domain."""
    rows: list[dict[str, Any]] = [
        _coverage_row({"C_Digest": 5}, {"C_Digest": 5}),
        _coverage_row({"C_Sign": 7}, None),
    ]
    log = tmp_path / "report.jsonl"
    log.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    coverage = extract_coverage_from_jsonl(log)
    assert coverage is not None
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is False
    assert fc["ok_counts_measured_names"] == ["C_Digest"]
    # Summed attempt counts still merge across both rows.
    assert fc["called_counts"] == {"C_Digest": 5, "C_Sign": 7}
