"""Lock shared phase semantics without erasing reader-specific admission rules."""

from __future__ import annotations

import json
from itertools import product
from pathlib import Path
from typing import Any

from pkcs11_check import compliance_report as compliance
from pkcs11_check.core import _report_records as records
from pkcs11_check.core import merge, report_log, test_selection

# High-to-low oracle; never derive this from the implementation under test.
_ORDER = ("timeout", "crashed", "error", "failed", "xpassed", "xfailed", "passed", "skipped")
# Unmapped raw, wasxfail, call vote, fixture vote.
_TABLE = (
    ("passed", None, "passed", None),
    ("passed", "", "xpassed", "xpassed"),
    ("failed", None, "failed", "error"),
    ("failed", "strict", "failed", "error"),
    ("skipped", None, "skipped", "skipped"),
    ("skipped", "", "xfailed", "xfailed"),
    ("crashed", None, "crashed", "crashed"),
    ("timeout", None, "timeout", "timeout"),
    ("error", None, "error", "error"),
)


def test_agreement_on_ordered_phase_pairs(tmp_path: Path) -> None:
    """Different reductions: one winner vs every distinct candidate vs traced functions."""
    cases = list(product(("setup", "call", "teardown"), _TABLE))
    rows: list[dict[str, Any]] = []
    winners: dict[str, str] = {}
    all_votes: dict[str, set[str]] = {}
    by_fn: dict[str, str] = {}
    for i, pair in enumerate(product(cases, repeat=2)):
        key = f"case.py::test_pair[{i}]"
        fn = f"C_Arith_{i}"
        votes = set()
        for phase, (raw, xfail, call, other) in pair:
            row = dict(
                nodeid=key,
                when=phase,
                outcome=raw,
                user_properties=[["pkcs11_rv_trace", [{"fn": fn}]]],
            )
            row["$report_type"] = "TestReport"
            if xfail is not None:
                row["wasxfail"] = xfail
            rows.append(row)
            vote = call if phase == "call" else other
            if vote is not None:
                votes.add(vote)
        if votes:
            all_votes[key] = votes
            by_fn[fn] = winners[key] = min(votes, key=_ORDER.index)
    assert len(rows) == 2 * 27**2
    detail = records._build_detail_from_report_records(rows)
    assert detail is not None and detail["_logical_test_outcomes"] == winners
    assert sum(detail["counts"].values()) == len(winners)
    assert test_selection._collect_report_evidence(rows)[0] == all_votes
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    counts = compliance._counts_from_report_jsonl(path)
    assert counts is not None and counts.keys() == by_fn.keys()
    for fn, vote in by_fn.items():
        assert counts[fn]["tests"] == counts[fn][vote] == 1


def test_missing_and_malformed_phase_admission_stays_local() -> None:
    missing = {"$report_type": "TestReport", "nodeid": "x.py::test_a", "outcome": "passed"}
    malformed = {**missing, "when": [], "outcome": "failed"}
    rows = [missing, malformed]
    assert records._build_detail_from_report_records(rows) is None
    assert test_selection._collect_report_evidence(rows)[0] == {}
    assert compliance._phase_effective_outcome(missing, "passed") == "passed"
    assert compliance._phase_effective_outcome(malformed, "failed") == "error"
    assert compliance._phase_effective_outcome(malformed, "passed") is None


def test_priority_and_ties_include_legacy_unknown() -> None:
    for vote, current in product((*_ORDER, "future"), (*_ORDER, "future", None)):
        a = vote if vote in _ORDER else "skipped"
        b = current if current in _ORDER else "skipped"
        expected = current is None or _ORDER.index(a) < _ORDER.index(b)
        for compare in (
            records._outcome_is_higher,
            merge._outcome_is_higher,
            compliance._trace_outcome_is_higher,
        ):
            assert compare(vote, current) == expected
    assert (
        records._outcome_is_higher
        is merge._outcome_is_higher
        is compliance._trace_outcome_is_higher
    )
    assert records._outcome_is_higher is report_log.outcome_is_higher


def test_attempt_scope_parser_does_not_invent_zero_or_coerce_bool() -> None:
    for target, attempt in product(
        ("job", "", None, 0, []), (0, -1, 2, True, False, None, "2", {}, [])
    ):
        row = {"target": target, "attempt": attempt}
        expected = (
            target if isinstance(target, str) else "",
            attempt if type(attempt) is int else None,
        )
        assert records._marker_attempt_scope(row) == merge._promotion_attempt_scope(row) == expected
    assert records._marker_attempt_scope({}) == ("", None)
    assert (
        records._marker_attempt_scope
        is merge._promotion_attempt_scope
        is report_log.marker_attempt_scope
    )


def test_vote_only_after_admission() -> None:
    for when, (_, _, call, fixture) in product(
        ("call", "setup", "teardown", "", None, [], {}), _TABLE
    ):
        assert report_log.logical_test_vote(when, call) == (call if when == "call" else fixture)
    assert report_log.logical_test_vote("call", "future") == "future"
    assert report_log.logical_test_vote("setup", "future") == "error"
