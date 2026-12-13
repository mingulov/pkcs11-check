"""Session-granular measured claims for the hollow-pass oracle.

Regression for Codex R2 finding 6 (F7/S70 follow-up): the per-operation
measured-NAMES domain cannot tell measured from unmeasured CLAIMS when one
operation spans a healthy session and an interrupted session. A healthy Sign
shard with 1 productive call authorized a hollow finding against 25 Sign
claims from an interrupted shard (26 claimed vs 1 productive), while a
completed shard with an explicitly empty productive map and zero attempts
lost its finding (empty measured-names union read as unmeasured).

Required semantics: hollow compares productive_ok only against claims that
were themselves measured. Sessions are SessionStart-delimited segments (an
undelimited stream is one implicit session). A session bearing a coverage
record with a dict ok_counts - even an explicitly empty one - measures its
own claims for operations in its domain (ok/called/uncalled keys, family-aware); an
explicitly empty domain still measures its own claims (a measured zero for
everything observed). A session with no coverage record, or with a
non-dict/null ok_counts, measures none. Present-but-malformed fields fail
closed to silence; absent-field legacy artifacts keep the all-measured
reading. Summed counts are unchanged.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.file_runner import extract_coverage_from_jsonl
from pkcs11_check.core.quality_audit import build_quality_audit

_ABSENT: Any = object()


def _claims(operation: str, count: int, start: int = 0) -> list[dict[str, Any]]:
    return [
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": "passed",
            "nodeid": f"test_ops.py::test_{operation.lower()}[{i}]",
            "user_properties": [["pkcs11_claimed_op", operation]],
        }
        for i in range(start, start + count)
    ]


def _coverage_row(
    ok: Any = _ABSENT,
    called: Any = _ABSENT,
    called_names: Any = _ABSENT,
    uncalled: list[str] | None = None,
) -> dict[str, Any]:
    fc: dict[str, Any] = {"available": 10, "uncalled_names": list(uncalled or [])}
    if called is not _ABSENT:
        fc["called_counts"] = called
    if called_names is not _ABSENT:
        fc["called_names"] = called_names
    elif isinstance(called, dict):
        fc["called_names"] = sorted(called)
    if ok is not _ABSENT:
        fc["ok_counts"] = ok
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


def test_same_operation_healthy_plus_interrupted_stays_silent(tmp_path: Path) -> None:
    """Codex shape (i): 1 measured claim + 25 unmeasured same-op claims -> silent."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 1),
        _coverage_row({"C_Sign": 1}, {"C_Sign": 1}),
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25, start=1),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is True
    # Summed counts are unchanged by the session accounting.
    assert fc["ok_counts"] == {"C_Sign": 1}
    assert fc["called_counts"] == {"C_Sign": 1}
    # Only the healthy session's own claim was measured: below threshold.
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 1}
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_completed_zero_attempt_explicit_empty_flags(tmp_path: Path) -> None:
    """Codex shape (ii): explicit empty map + zero attempts measures its claims."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row({}, {}, [], uncalled=["C_Sign"]),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is True
    # The trap: the measured-names union is empty, yet the session measured.
    assert fc["ok_counts_measured_names"] == []
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["operation"] == "C_Sign"
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 0
    assert any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_undelimited_explicit_empty_flags(tmp_path: Path) -> None:
    """Shape (ii) without bookends: the implicit session still measures."""
    rows: list[dict[str, Any]] = [
        _coverage_row({}, {}, []),
        *_claims("C_Sign", 25),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 0


@pytest.mark.parametrize("bad_ok", [None, ["C_Sign"], "C_Sign", 5])
def test_raw_ok_counts_malformed_stays_silent(tmp_path: Path, bad_ok: Any) -> None:
    """Codex shape (iii-a): present-but-malformed ok_counts fails closed."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row(bad_ok, {"C_Sign": 25}, ["C_Sign"]),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is False
    assert fc["ok_counts_measured_names"] == []
    assert fc["ok_counts_measured_claims"] == {}
    # Attempt telemetry still merges; only the productivity reading is refused.
    assert fc["ok_counts"] == {}
    assert fc["called_counts"] == {"C_Sign": 25}
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


@pytest.mark.parametrize("bad_names", [None, "C_Sign", ["C_Sign", 7], {"C_Sign": 1}, [None]])
def test_aggregate_measured_names_malformed_stays_silent(bad_names: Any) -> None:
    """Codex shape (iii-b): present-but-malformed names fail closed, not legacy."""
    records = _claims("C_Sign", 25)
    coverage = {"function_coverage": {"ok_counts": {}, "ok_counts_measured_names": bad_names}}
    audit = build_quality_audit(coverage=coverage, report_log_records=records)
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_legacy_absent_fields_keep_all_measured_reading() -> None:
    """Prior control: absent names/counts keys keep the legacy all-measured reading."""
    records = _claims("C_Sign", 25)
    coverage = {"function_coverage": {"ok_counts": {}}}
    audit = build_quality_audit(coverage=coverage, report_log_records=records)
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 0


def test_interrupted_session_stays_silent_two_sessions(tmp_path: Path) -> None:
    """Prior control, faithful shape: Digest session + interrupted Sign session."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        _coverage_row({"C_Digest": 25}, {"C_Digest": 25}, uncalled=["C_Sign"]),
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is True
    assert fc["ok_counts_measured_names"] == ["C_Digest"]
    assert fc["ok_counts_measured_claims"] == {}
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_productive_session_stays_silent(tmp_path: Path) -> None:
    """Prior control: measured claims with matching productive calls stay silent."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row({"C_Sign": 25}, {"C_Sign": 25}),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 25}
    assert audit["hollow_coverage"] == []


def test_explicit_zero_with_attempts_flags(tmp_path: Path) -> None:
    """Prior control: 25 attempts, zero productive -> still a finding."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row({}, {"C_Sign": 25}),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured_names"] == ["C_Sign"]
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 0


def test_unmeasured_claims_neither_count_nor_dilute(tmp_path: Path) -> None:
    """A finding earned by measured claims alone reports measured counts only."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row({"C_Sign": 1}, {"C_Sign": 25}),
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25, start=25),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 1
    assert hollow[0]["ratio"] == pytest.approx(1 / 25)


def test_multipart_family_measures_claims(tmp_path: Path) -> None:
    """A C_Sign claim is measured by a session productive in C_SignUpdate."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row({"C_SignUpdate": 1}, {"C_SignUpdate": 25}),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 1


@pytest.mark.parametrize(
    "bad_counts", [None, [], {"C_Sign": None}, {"C_Sign": -1}, {"C_Sign": True}, {5: 1}]
)
def test_measured_claims_malformed_stays_silent(bad_counts: Any) -> None:
    """Present-but-malformed measured-claim accounting fails closed to silence."""
    records = _claims("C_Sign", 25)
    coverage = {
        "function_coverage": {
            "ok_counts": {},
            # In-domain names so only the claims validation can keep this silent.
            "ok_counts_measured_names": ["C_Sign"],
            "ok_counts_measured_claims": bad_counts,
        }
    }
    audit = build_quality_audit(coverage=coverage, report_log_records=records)
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


@pytest.mark.parametrize("bad_ok", [None, [], "C_Sign"])
def test_aggregate_ok_counts_malformed_stays_silent(bad_ok: Any) -> None:
    """Present-but-malformed aggregate ok_counts fails closed (never crashes)."""
    records = _claims("C_Sign", 25)
    coverage = {"function_coverage": {"ok_counts": bad_ok, "ok_counts_measured_names": []}}
    audit = build_quality_audit(coverage=coverage, report_log_records=records)
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_uncalled_listed_operation_counts_as_measured_zero(tmp_path: Path) -> None:
    """R4 finding 5 (Codex shape): uncalled-listed + unrelated productive call flags.

    A completed session with 25 C_Sign claims, C_Sign explicitly listed as
    uncalled, and one productive C_GetInfo call measured a Sign zero: the
    uncalled listing is an explicit zero-activity signal for that operation in
    a measured session, regardless of unrelated productive calls elsewhere.
    """
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row({"C_GetInfo": 1}, {"C_GetInfo": 1}, ["C_GetInfo"], uncalled=["C_Sign"]),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is True
    # The trap, as observed by Codex: the aggregate domain holds only GetInfo...
    assert fc["ok_counts_measured_names"] == ["C_GetInfo"]
    # ...yet the session explicitly measured a Sign zero via its uncalled list.
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["operation"] == "C_Sign"
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 0
    assert any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_explicit_zero_counter_equivalence_pin(tmp_path: Path) -> None:
    """R4 finding 5: an explicit zero C_Sign counter flags identically (equivalence)."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row({"C_GetInfo": 1, "C_Sign": 0}, {"C_GetInfo": 1}),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is True
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["operation"] == "C_Sign"
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 0
    assert any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_no_signal_operation_stays_silent(tmp_path: Path) -> None:
    """R4 finding 5 control: absence of any measurement signal stays unmeasured."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row({"C_GetInfo": 1}, {"C_GetInfo": 1}, ["C_GetInfo"], uncalled=["C_Encrypt"]),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is True
    assert fc["ok_counts_measured_claims"] == {}
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_absent_ok_counts_key_stays_silent(tmp_path: Path) -> None:
    """Legacy control: a coverage row without ok_counts measures nothing at all."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row(called={"C_Sign": 25}, uncalled=["C_Sign"]),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is False
    assert fc["ok_counts_measured_claims"] == {}
    # Attempt telemetry still merges; only the productivity reading is refused.
    assert fc["called_counts"] == {"C_Sign": 25}
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_malformed_uncalled_names_ignored_not_fatal(tmp_path: Path) -> None:
    """Present-but-malformed uncalled_names adds no signal, keeps the row measuring."""
    fc: dict[str, Any] = {
        "available": 10,
        "called_names": ["C_Sign"],
        "called_counts": {"C_Sign": 25},
        "ok_counts": {"C_Sign": 1},
        "uncalled_names": "C_Sign",  # malformed: not a list, contributes nothing
    }
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        {"$report_type": "CoverageReport", "function_coverage": fc, "mechanism_coverage": {}},
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 1


def test_zero_measured_claims_key_present_and_silent(tmp_path: Path) -> None:
    """A measured session with no claims emits {} (never falls back to totals)."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        _coverage_row({"C_Sign": 0}, {"C_Sign": 5}),
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured_names"] == ["C_Sign"]
    assert "ok_counts_measured_claims" in fc
    assert fc["ok_counts_measured_claims"] == {}
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])
