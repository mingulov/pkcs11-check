"""Characterization tests for merge._promote_rv_traces_to_outcome_reports.

T4: this host-side merge step load-all'd the whole report.jsonl. These tests pin
its exact behaviour so the streaming rewrite stays byte-identical:
- old-style artifacts (failed report without its own trace, trace only on the
  teardown record) get the trace promoted onto the failed report;
- current-style artifacts (failed report already carries its trace) are left
  byte-for-byte unchanged (no rewrite).
"""

from __future__ import annotations

import json
from pathlib import Path

from pkcs11_check.core.merge import _promote_rv_traces_to_outcome_reports

_TRACE = [{"fn": "C_Encrypt", "rv": 6}]


def _write(tmp_path: Path, records: list[dict]) -> Path:
    p = tmp_path / "report.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return p


def test_promotes_teardown_trace_onto_failed_report(tmp_path: Path) -> None:
    p = _write(
        tmp_path,
        [
            {
                "$report_type": "TestReport",
                "nodeid": "t::a",
                "when": "call",
                "outcome": "failed",
                "user_properties": [],
            },
            {
                "$report_type": "TestReport",
                "nodeid": "t::a",
                "when": "teardown",
                "outcome": "passed",
                "user_properties": [["pkcs11_rv_trace", _TRACE]],
            },
        ],
    )
    _promote_rv_traces_to_outcome_reports(p)
    recs = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    failed = next(r for r in recs if r["when"] == "call")
    assert ["pkcs11_rv_trace", _TRACE] in failed["user_properties"]


def test_no_rewrite_when_failed_report_already_has_trace(tmp_path: Path) -> None:
    p = _write(
        tmp_path,
        [
            {
                "$report_type": "TestReport",
                "nodeid": "t::b",
                "when": "call",
                "outcome": "failed",
                "user_properties": [["pkcs11_rv_trace", _TRACE]],
            },
        ],
    )
    before = p.read_bytes()
    _promote_rv_traces_to_outcome_reports(p)
    assert p.read_bytes() == before  # unchanged -> not rewritten
    # The single-pass rewrite writes a temp then discards it when nothing
    # changed -- it must not leave the .tmp behind.
    assert not p.with_suffix(p.suffix + ".tmp").exists()


def test_passing_reports_are_not_touched(tmp_path: Path) -> None:
    p = _write(
        tmp_path,
        [
            {
                "$report_type": "TestReport",
                "nodeid": "t::c",
                "when": "call",
                "outcome": "passed",
                "user_properties": [["pkcs11_rv_trace", _TRACE]],
            },
        ],
    )
    before = p.read_bytes()
    _promote_rv_traces_to_outcome_reports(p)
    assert p.read_bytes() == before


def test_rewrite_keeps_lf_exact_bytes(tmp_path: Path) -> None:
    """A promotion rewrite must not smudge LF to CRLF on Windows checkouts.

    Passes either way on POSIX (no CR is ever emitted there); it pins the
    LF-exact writer so a Windows regression turns red in CI.
    """
    p = _write(
        tmp_path,
        [
            {
                "$report_type": "TestReport",
                "nodeid": "t::d",
                "when": "call",
                "outcome": "failed",
                "user_properties": [],
            },
            {
                "$report_type": "TestReport",
                "nodeid": "t::d",
                "when": "teardown",
                "outcome": "passed",
                "user_properties": [["pkcs11_rv_trace", _TRACE]],
            },
        ],
    )
    _promote_rv_traces_to_outcome_reports(p)
    assert b"\r" not in p.read_bytes()


def _teardown(nodeid: str, trace_value: object) -> dict:
    return {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": "teardown",
        "outcome": "passed",
        "user_properties": [["pkcs11_rv_trace", trace_value]],
    }


def _failed(nodeid: str) -> dict:
    return {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": "call",
        "outcome": "failed",
        "user_properties": [],
    }


def test_promotion_survives_non_list_trace_values(tmp_path: Path) -> None:
    """F3: int/str/dict trace values count as zero — never raise, never win
    by character or key count over a real one-entry trace."""
    p = _write(
        tmp_path,
        [
            _failed("t::a"),
            _teardown("t::a", 5),
            _teardown("t::a", "abcd"),
            _teardown("t::a", {"k": 1}),
            _teardown("t::a", _TRACE),
        ],
    )
    _promote_rv_traces_to_outcome_reports(p)
    recs = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    failed = next(r for r in recs if r["when"] == "call")
    assert ["pkcs11_rv_trace", _TRACE] in failed["user_properties"]


def test_promotion_non_list_only_leaves_failed_report_untouched(tmp_path: Path) -> None:
    p = _write(tmp_path, [_failed("t::a"), _teardown("t::a", 5)])
    _promote_rv_traces_to_outcome_reports(p)
    recs = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    failed = next(r for r in recs if r["when"] == "call")
    assert failed["user_properties"] == []


_SHORT = [{"fn": "C_Digest", "rv": 0}]
_LONG = [{"fn": "C_Encrypt", "rv": 6}, {"fn": "C_Decrypt", "rv": 6}]


def _attempt_marker(attempt: int) -> dict:
    return {
        "$report_type": "IsolatedUnitReport",
        "target": "t.py",
        "attempt": attempt,
    }


def _promoted_trace(records: list[dict]) -> object:
    recs = [r for r in records if r.get("when") == "call"]
    failed = recs[0]
    for name, value in failed["user_properties"]:
        if name == "pkcs11_rv_trace":
            return value
    return None


def test_promotion_does_not_cross_attempt_boundary(tmp_path: Path) -> None:
    """Attempt 1's longer trace must not be credited to attempt 0's failure."""
    p = _write(
        tmp_path,
        [
            _attempt_marker(0),
            _failed("t::a"),
            _teardown("t::a", _SHORT),
            _attempt_marker(1),
            _teardown("t::a", _LONG),
        ],
    )
    _promote_rv_traces_to_outcome_reports(p)
    recs = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert _promoted_trace(recs) == _SHORT


def test_promotion_does_not_cross_session_boundary(tmp_path: Path) -> None:
    p = _write(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _failed("t::a"),
            _teardown("t::a", _SHORT),
            {"$report_type": "SessionStart"},
            _teardown("t::a", _LONG),
        ],
    )
    _promote_rv_traces_to_outcome_reports(p)
    recs = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert _promoted_trace(recs) == _SHORT


def test_promotion_respects_shard_boundaries(tmp_path: Path) -> None:
    p = _write(
        tmp_path,
        [
            _failed("t::a"),
            _teardown("t::a", _SHORT),
            _teardown("t::a", _LONG),
        ],
    )
    _promote_rv_traces_to_outcome_reports(p, shard_boundaries=frozenset({2}))
    recs = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert _promoted_trace(recs) == _SHORT


def test_repeated_marker_after_shard_boundary_opens_fresh_scope(tmp_path: Path) -> None:
    """Shard A ends under marker attempt 0; shard B repeats attempt 0
    after an unframed failure. The repeated marker must split (the
    boundary forgot the retained identity), so B's teardown trace is
    not credited to B's pre-marker failure -- exactly as shard B
    processed standalone would behave."""
    p = _write(
        tmp_path,
        [
            _attempt_marker(0),  # shard A (yielded 0)
            _failed("t::a"),  # shard B, unframed (yielded 1)
            _attempt_marker(0),  # repeated marker (yielded 2)
            _teardown("t::a", _LONG),  # yielded 3
        ],
    )
    _promote_rv_traces_to_outcome_reports(p, shard_boundaries=frozenset({1}))
    recs = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert _promoted_trace(recs) is None
