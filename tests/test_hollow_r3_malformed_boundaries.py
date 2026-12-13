"""R3 findings 4+5 (F7): malformed shards/boundaries must fail closed.

Regression for the Codex R3 counterexamples against the hollow-pass oracle's
session accounting:

- Finding 4a: a malformed shard (``ok_counts: null``) must contribute nothing
  and must NOT poison other shards' measured accounting: the aggregate
  ``ok_counts_measured`` flag it flips must not suppress a finding the
  session accounting (``ok_counts_measured_claims``) still earns.
- Finding 4b: a COMPLETED session with an explicitly empty productive map
  (``ok_counts: {}``) measured a global productive zero: absence of the
  claimed op from that session's productive/called sets IS the measured zero,
  even when the session's domain holds unrelated bootstrap entries
  (``C_GetInfo``). Only a session with non-empty productivity keeps the
  per-family domain gate (the S70 interrupted-session control stays silent).
- Finding 5a: a malformed/unparseable session boundary (present-but-non-string
  ``$report_type``, or an invalid JSONL line where the boundary stood) must
  FAIL CLOSED: claims after it open a new session segment that is unmeasured
  until a coverage record in that same segment measures them. Claims are never
  attributed across a broken boundary to the previous session.
- Finding 5b: a present-but-not-bool aggregate flag (``ok_counts_measured:
  null``) must fail closed like any other present-malformed field; only a
  truly ABSENT flag (with absent names/claims keys) keeps the legacy
  all-measured reading.

Controls pinned alongside: intact markers stay silent, a coverage record in
the post-break segment re-arms measurement, summed counts are byte-identical.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.file_runner import extract_coverage_from_jsonl
from pkcs11_check.core.merge import _promote_rv_traces_to_outcome_reports
from pkcs11_check.core.quality_audit import build_quality_audit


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
    ok: Any,
    called: dict[str, int] | None = None,
    called_names: list[str] | None = None,
    bootstrap: dict[str, int] | None = None,
) -> dict[str, Any]:
    fc: dict[str, Any] = {"available": 10, "uncalled_names": []}
    if called is not None:
        fc["called_counts"] = dict(called)
    if called_names is not None:
        fc["called_names"] = list(called_names)
    elif called:
        fc["called_names"] = sorted(called)
    fc["ok_counts"] = ok
    if bootstrap is not None:
        fc["bootstrap_counts"] = dict(bootstrap)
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


def test_malformed_shard_does_not_suppress_measured_finding(tmp_path: Path) -> None:
    """Finding 4a (Codex shape): ok_counts:null shard poisons the flag only."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row({"C_Sign": 1}, {"C_Sign": 25}),
        {"$report_type": "SessionStart"},
        _coverage_row(None, {"C_Sign": 3}),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    # The malformed row still flips the aggregate flag (R2 pin, unchanged)...
    assert fc["ok_counts_measured"] is False
    # ...but the session accounting survives it, and stays authoritative.
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 25}
    # Attempt telemetry still merges; productivity takes nothing from the row.
    assert fc["ok_counts"] == {"C_Sign": 1}
    assert fc["called_counts"] == {"C_Sign": 28}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["operation"] == "C_Sign"
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 1
    assert any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_malformed_shard_claims_contribute_nothing(tmp_path: Path) -> None:
    """Finding 4a, stronger: claims inside the malformed segment stay unmeasured."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _coverage_row({"C_Sign": 1}, {"C_Sign": 25}),
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25, start=25),
        _coverage_row(None, {"C_Sign": 25}),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is False
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 1


@pytest.mark.parametrize("bootstrap_spelling", ["names-only", "counts"])
def test_completed_bootstrap_only_session_flags_measured_zero(
    tmp_path: Path, bootstrap_spelling: str
) -> None:
    """Finding 4b (Codex shape): explicit empty ok map is a global measured zero."""
    if bootstrap_spelling == "names-only":
        row = _coverage_row({}, {}, ["C_GetInfo"], {"C_GetInfo": 2})
    else:
        row = _coverage_row({}, {"C_GetInfo": 2}, None, {"C_GetInfo": 2})
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        row,
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured"] is True
    # The trap, as observed by Codex: the domain holds only bootstrap noise.
    assert fc["ok_counts_measured_names"] == ["C_GetInfo"]
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["operation"] == "C_Sign"
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 0
    assert any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_broken_boundary_null_report_type_fails_closed(tmp_path: Path) -> None:
    """Finding 5a: a null $report_type boundary never inherits prior coverage."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 1),
        _coverage_row({"C_Sign": 1}, {"C_Sign": 1}),
        {"$report_type": None},
        *_claims("C_Sign", 25, start=1),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    # The trap, as observed by Codex: 26 inherited claims and a false hollow.
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 1}
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_broken_boundary_invalid_line_fails_closed(tmp_path: Path) -> None:
    """Finding 5a: an unparseable boundary line never inherits prior coverage."""
    log = tmp_path / "report.jsonl"
    lines = [
        json.dumps({"$report_type": "SessionStart"}),
        json.dumps(_claims("C_Sign", 1)[0]),
        json.dumps(_coverage_row({"C_Sign": 1}, {"C_Sign": 1})),
        "{corrupted boundary",
        *(json.dumps(r) for r in _claims("C_Sign", 25, start=1)),
    ]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    coverage = extract_coverage_from_jsonl(log)
    assert coverage is not None
    records = [json.loads(line) for line in lines[1:2]] + [json.loads(line) for line in lines[4:]]
    records = [r for r in records if r.get("$report_type") == "TestReport"]
    audit = build_quality_audit(coverage=coverage, report_log_records=records)
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 1}
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_intact_boundary_control_stays_silent(tmp_path: Path) -> None:
    """Finding 5a control: intact markers keep the interrupted shard silent."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 1),
        _coverage_row({"C_Sign": 1}, {"C_Sign": 1}),
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25, start=1),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 1}
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_post_break_coverage_rearms_measurement(tmp_path: Path) -> None:
    """Finding 5a, second half: the new segment measures once IT has coverage."""
    rows: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 1),
        _coverage_row({"C_Sign": 1}, {"C_Sign": 1}),
        {"$report_type": None},
        *_claims("C_Sign", 25, start=1),
        _coverage_row({}, {}, []),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 26}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["claimed_passes"] == 26
    assert hollow[0]["productive_ok"] == 1


@pytest.mark.parametrize("bad_flag", [None, 0, 1, "true", [], {}])
def test_present_malformed_measured_flag_fails_closed(bad_flag: Any) -> None:
    """Finding 5b (Codex shape): ok_counts_measured:null is not a legacy omission."""
    records = _claims("C_Sign", 25)
    coverage = {"function_coverage": {"ok_counts": {}, "ok_counts_measured": bad_flag}}
    audit = build_quality_audit(coverage=coverage, report_log_records=records)
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_present_malformed_measured_flag_fails_closed_with_claims() -> None:
    """Finding 5b with session accounting present: the malformed flag still wins."""
    records = _claims("C_Sign", 25)
    coverage = {
        "function_coverage": {
            "ok_counts": {},
            "ok_counts_measured": None,
            "ok_counts_measured_names": ["C_Sign"],
            "ok_counts_measured_claims": {"C_Sign": 25},
        }
    }
    audit = build_quality_audit(coverage=coverage, report_log_records=records)
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def _extract_with_boundaries(
    shards: list[list[dict[str, Any]]], tmp_path: Path
) -> tuple[Any, dict[str, Any]]:
    """Concatenate shard record lists like the merge does, then extract with file bounds."""
    rows = [rec for shard in shards for rec in shard]
    log = tmp_path / "report.jsonl"
    log.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    boundaries = set()
    total = 0
    for shard in shards[:-1]:
        total += len(shard)
        if total > 0:
            boundaries.add(total)
    coverage = extract_coverage_from_jsonl(log, shard_boundaries=boundaries)
    assert coverage is not None
    records = [r for r in rows if r.get("$report_type") == "TestReport"]
    audit = build_quality_audit(coverage=coverage, report_log_records=records)
    return coverage, audit


def test_file_boundary_breaks_measurement_inheritance(tmp_path: Path) -> None:
    """R4 finding 4 (Codex shape): a file boundary breaks inheritance like a session one.

    A healthy shard ending in SessionFinish concatenated with an interrupted
    shard whose first retained record is a test claim: without the boundary
    the 25 trailing claims inherit the first shard's telemetry (26 measured
    claims and a false hollow row). Claims before any SessionStart of their
    own file are unmeasured.
    """
    healthy = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 1),
        _coverage_row({"C_Sign": 1}, {"C_Sign": 1}),
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    interrupted = _claims("C_Sign", 25, start=1)  # no SessionStart retained
    coverage, audit = _extract_with_boundaries([healthy, interrupted], tmp_path)
    fc = coverage["function_coverage"]
    # Summed telemetry is unchanged by the boundary accounting.
    assert fc["ok_counts"] == {"C_Sign": 1}
    assert fc["called_counts"] == {"C_Sign": 1}
    # Only the healthy shard's own claim was measured: below threshold.
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 1}
    assert audit["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def test_second_file_session_rearms_measurement(tmp_path: Path) -> None:
    """R4 finding 4: a file boundary suppresses nothing its own file measures."""
    healthy = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 1),
        _coverage_row({"C_Sign": 1}, {"C_Sign": 1}),
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    measured = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25, start=1),
        _coverage_row({}, {}, []),
    ]
    coverage, audit = _extract_with_boundaries([healthy, measured], tmp_path)
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 26}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["claimed_passes"] == 26
    assert hollow[0]["productive_ok"] == 1


def test_standalone_unframed_stream_keeps_current_semantics(tmp_path: Path) -> None:
    """R4 finding 4 control: an unframed single-file stream still measures wholly."""
    rows: list[dict[str, Any]] = [
        *_claims("C_Sign", 25),
        _coverage_row({}, {}, []),
    ]
    coverage, audit = _extract_and_audit(rows, tmp_path)
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 25}
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 0


# --------------------------------------------------------------------------- #
# R5 finding 1, promotion seam: a rewrite must report where it dropped a
# boundary-significant line, so the caller can split there out-of-band.
# --------------------------------------------------------------------------- #

_PROMOTE_TRACE = [{"fn": "C_Sign", "rv": 6}]


def _promotable_pair() -> list[dict[str, Any]]:
    return [
        {
            "$report_type": "TestReport",
            "nodeid": "test_ops.py::test_promoted",
            "when": "call",
            "outcome": "failed",
            "user_properties": [],
        },
        {
            "$report_type": "TestReport",
            "nodeid": "test_ops.py::test_promoted",
            "when": "teardown",
            "outcome": "passed",
            "user_properties": [["pkcs11_rv_trace", _PROMOTE_TRACE]],
        },
    ]


def _promote_line(record: dict[str, Any]) -> bytes:
    return (json.dumps(record) + "\n").encode("utf-8")


def test_promotion_wellformed_output_byte_identical(tmp_path: Path) -> None:
    """R5 control: well-formed promotion output stays byte-identical to today."""
    records: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        *_promotable_pair(),
        *_claims("C_Sign", 1),
    ]
    expected_records: list[dict[str, Any]] = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": "test_ops.py::test_promoted",
            "when": "call",
            "outcome": "failed",
            "user_properties": [["pkcs11_rv_trace", _PROMOTE_TRACE]],
        },
        {
            "$report_type": "TestReport",
            "nodeid": "test_ops.py::test_promoted",
            "when": "teardown",
            "outcome": "passed",
            "user_properties": [["pkcs11_rv_trace", _PROMOTE_TRACE]],
        },
        *_claims("C_Sign", 1),
    ]
    path = tmp_path / "report.jsonl"
    path.write_bytes(b"".join(_promote_line(r) for r in records))

    _promote_rv_traces_to_outcome_reports(path)

    assert path.read_bytes() == b"".join(_promote_line(r) for r in expected_records)


@pytest.mark.parametrize(
    "damaged",
    [
        b'{"$report_type": "SessionStart"\n',
        b"\xff\xfe damaged bytes\n",
        b"[1, 2]\n",
        "\u00a0\n".encode("utf-8"),
    ],
    ids=["truncated", "undecodable", "non-dict", "nbsp-only"],
)
def test_promotion_reports_break_offset_for_dropped_damaged_line(
    tmp_path: Path, damaged: bytes
) -> None:
    """R5 finding 1 seam: dropped boundary-significant lines report their index.

    The damaged line stands where index 3 (the next yielded record) begins;
    returning that offset lets the extractor split exactly where the shared
    iterator's on_invalid hook would have split had the line survived.
    """
    raw_lines = [
        _promote_line({"$report_type": "SessionStart"}),
        _promote_line(_claims("C_Sign", 1)[0]),
        _promote_line(_coverage_row({"C_Sign": 1}, {"C_Sign": 1})),
        damaged,
        _promote_line(_claims("C_Sign", 1, start=1)[0]),
        *(_promote_line(r) for r in _promotable_pair()),
    ]
    path = tmp_path / "report.jsonl"
    path.write_bytes(b"".join(raw_lines))

    breaks = _promote_rv_traces_to_outcome_reports(path)

    assert breaks == frozenset({3})
    records = [json.loads(line) for line in path.read_bytes().decode("utf-8").splitlines()]
    failed = next(r for r in records if r.get("when") == "call" and r.get("outcome") == "failed")
    assert ["pkcs11_rv_trace", _PROMOTE_TRACE] in failed["user_properties"]


def test_promotion_blank_lines_are_not_boundary_breaks(tmp_path: Path) -> None:
    """R5 control: blank lines never split downstream, so they report no break."""
    raw_lines = [
        _promote_line({"$report_type": "SessionStart"}),
        _promote_line(_claims("C_Sign", 1)[0]),
        b"\n",
        b"   \n",
        _promote_line(_claims("C_Sign", 1, start=1)[0]),
        *(_promote_line(r) for r in _promotable_pair()),
    ]
    path = tmp_path / "report.jsonl"
    path.write_bytes(b"".join(raw_lines))

    breaks = _promote_rv_traces_to_outcome_reports(path)

    assert breaks == frozenset()
    records = [json.loads(line) for line in path.read_bytes().decode("utf-8").splitlines()]
    assert len(records) == 5
