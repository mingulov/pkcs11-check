"""S180: read the third field of a skip triple, not its punctuation."""

from __future__ import annotations

from typing import Any

from pkcs11_check.core._report_records import _build_detail_from_report_records
from pkcs11_check.core.quality_audit import build_quality_audit


def _triple(message: str) -> list[Any]:
    return ["tests_a.py", 12, f"Skipped: {message}"]


def test_writer_skip_reason_keeps_trailing_parenthesis() -> None:
    records = [
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": "tests_a.py::test_skip",
            "outcome": "skipped",
            "longrepr": _triple("Ed25519 not supported (cached)"),
        }
    ]
    detail = _build_detail_from_report_records(records)
    assert detail is not None
    assert detail["skip_reasons"] == {"Ed25519 not supported (cached)": 1}


def test_quality_buckets_do_not_split_on_bracket() -> None:
    message = "Optional data not available [custom]"
    results: dict[str, Any] = {
        "summary": {"skipped": 1, "total": 1},
        "units": [
            {
                "target": "tests_a.py",
                "status": "skipped",
                "tests": [
                    {
                        "nodeid": "tests_a.py::test_skip",
                        "outcome": "skipped",
                        "when": "call",
                        "longrepr": f"Skipped: {message}",
                    }
                ],
            }
        ],
    }
    raw = [
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": "tests_a.py::test_skip",
            "outcome": "skipped",
            "longrepr": _triple(message),
        }
    ]
    audit = build_quality_audit(results=results, report_log_records=raw)
    buckets = audit["framework_skip_candidates"]
    assert len(buckets) == 1
    assert buckets[0]["reason"] == message
    assert buckets[0]["count"] == 1


def test_quality_tuple_triple_parenthesis_intact() -> None:
    message = "Ed25519 not supported (cached)"
    raw = [
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": "tests_a.py::test_skip",
            "outcome": "skipped",
            "longrepr": ("tests_a.py", 12, f"Skipped: {message}"),
        }
    ]
    audit = build_quality_audit(results=None, report_log_records=raw)
    buckets = audit["framework_skip_candidates"]
    assert len(buckets) == 1
    assert buckets[0]["reason"] == message


def test_quality_typed_literal_skip_text_intact() -> None:
    # Tier-2 R1 F8: the triple's own brackets, inner "Skipped:" text, and
    # closing paren are literal message content -- the legacy tuple
    # salvage must not eat them on either the record or aggregate path.
    message = "[check] Skipped: provider disabled (cached)"
    raw = [
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": "tests_a.py::test_skip",
            "outcome": "skipped",
            "longrepr": ["tests_a.py", 12, f"Skipped: {message}"],
        }
    ]
    detail = _build_detail_from_report_records(raw)
    assert detail is not None
    assert detail["skip_reasons"] == {message: 1}
    results: dict[str, Any] = {
        "summary": {"skipped": 1, "total": 1},
        "units": [
            {
                "target": "/abs/root/tests_a.py",
                "status": "skipped",
                "tests": detail["tests"],
                "skip_reasons": dict(detail["skip_reasons"]),
                "_logical_skip_reasons": dict(detail["_logical_skip_reasons"]),
            }
        ],
    }
    audit = build_quality_audit(results=results, report_log_records=raw)
    buckets = audit["framework_skip_candidates"]
    assert len(buckets) == 1
    assert buckets[0]["reason"] == message
    assert buckets[0]["count"] == 1


def test_quality_untyped_tuple_string_still_salvaged() -> None:
    # The paren/bracket branch stays for genuinely untyped longreprs:
    # a stringified tuple still yields its inner reason.
    raw = [
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": "tests_a.py::test_skip",
            "outcome": "skipped",
            "longrepr": "('tests_a.py', 12, 'Skipped: legacy reason')",
        }
    ]
    audit = build_quality_audit(results=None, report_log_records=raw)
    buckets = audit["framework_skip_candidates"]
    assert len(buckets) == 1
    assert buckets[0]["reason"] == "legacy reason"


def test_quality_double_prefix_yields_one_literal_bucket() -> None:
    # S180 check 6: a caller-supplied reason beginning with the literal
    # "Skipped:" must agree in one bucket that keeps the literal prefix,
    # not split into a stripped aggregate plus a literal record bucket.
    raw = [
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": "tests_a.py::test_skip",
            "outcome": "skipped",
            "longrepr": ["tests_a.py", 12, "Skipped: Skipped: optional"],
        }
    ]
    detail = _build_detail_from_report_records(raw)
    assert detail is not None
    results: dict[str, Any] = {
        "summary": {"skipped": 1, "total": 1},
        "units": [
            {
                "target": "tests_a.py",
                "status": "skipped",
                "tests": detail["tests"],
                "skip_reasons": dict(detail["skip_reasons"]),
            }
        ],
    }
    audit = build_quality_audit(results=results, report_log_records=raw)
    buckets = audit["framework_skip_candidates"]
    assert len(buckets) == 1
    assert buckets[0]["reason"] == "Skipped: optional"
    assert buckets[0]["count"] == 1
