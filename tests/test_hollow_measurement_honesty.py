"""Wide-verify lane X3: measurement honesty + numeric/unhashable hardening.

Covers Codex wide findings 9-11 and 17b (receipts /tmp/codex-w0312-wide.md):

X3-9  an input coverage row whose ok_counts_measured is PRESENT but not True
      (false, null, junk) refuses measurement: its ok_counts are not admitted
      in either direction (create nor erase a finding). Absent flag keeps
      legacy derivation. Applies per session segment; called/count sums keep
      today's behavior.
X3-10 a positive claim needs a non-blank str nodeid AND an operation str equal
      to its own strip() and non-empty; anything else is not a claim.
X3-11 unrepresentable numerics fail closed per field, never abort, never yield
      inf; bounded huge-but-finite values keep working.
X3-17b non-str property names are skipped by the shared report_log helpers and
      a non-str $report_type reads as an unknown record type, never hashed.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.file_runner import (
    extract_coverage_from_jsonl,
    extract_quality_report_records_from_jsonl,
)
from pkcs11_check.core.hollow_coverage import assess_hollow_coverage
from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.core.quality_audit import _coerce_int, build_quality_audit
from pkcs11_check.core.report_log import (
    first_claimed_op,
    user_property,
    user_property_names,
    user_property_values,
)

HUGE_INT = 10**401  # float() raises OverflowError
BIG_FINITE_INT = 10**100  # float() is finite


_DEFAULT_NODEID: Any = object()


def _claims(
    value: Any, count: int, start: int = 0, nodeid: Any = _DEFAULT_NODEID
) -> list[dict[str, Any]]:
    rows = []
    for i in range(start, start + count):
        rows.append(
            {
                "$report_type": "TestReport",
                "when": "call",
                "outcome": "passed",
                "nodeid": f"test_ops.py::test_x[{i}]" if nodeid is _DEFAULT_NODEID else nodeid,
                "user_properties": [["pkcs11_claimed_op", value]],
            }
        )
    return rows


def _covrow(
    ok: Any = None,
    *,
    called: Any = None,
    flag: Any = "ABSENT",
    fc_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    fc: dict[str, Any] = {
        "available": 10,
        "called_names": sorted((called or {}).keys()) if isinstance(called, dict) else [],
        "called_counts": called if called is not None else {},
        "ok_counts": {"C_Sign": 1} if ok is None else ok,
        "uncalled_names": [],
    }
    if flag != "ABSENT":
        fc["ok_counts_measured"] = flag
    if fc_extra:
        fc.update(fc_extra)
    return {"$report_type": "CoverageReport", "function_coverage": fc}


def _write(tmp_path: Path, rows: list[dict[str, Any]]) -> Path:
    path = tmp_path / "report.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _extract(tmp_path: Path, rows: list[dict[str, Any]]) -> dict[str, Any]:
    coverage = extract_coverage_from_jsonl(_write(tmp_path, rows))
    assert coverage is not None
    return coverage


def _fc(coverage: dict[str, Any]) -> dict[str, Any]:
    return coverage["function_coverage"]


def _write_shard(directory: Path, rows: list[dict[str, Any]]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "results.json").write_text(
        json.dumps({"summary": {"total": len(rows)}, "tests": []}) + "\n",
        encoding="utf-8",
    )
    (directory / "report.jsonl").write_bytes(
        b"".join((json.dumps(row) + "\n").encode() for row in rows)
    )


# --- X3-9: explicit measurement flag honored ----------------------------------


@pytest.mark.parametrize("flag", [False, None, 0, 1, "yes", [], {}])
def test_flagged_unmeasured_empty_productivity_creates_no_finding(
    tmp_path: Path, flag: Any
) -> None:
    rows = [{"$report_type": "SessionStart"}, *_claims("C_Sign", 25), _covrow(ok={}, flag=flag)]
    coverage = _extract(tmp_path, rows)
    assert _fc(coverage)["ok_counts"] == {}
    assert _fc(coverage)["ok_counts_measured"] is False
    assert _fc(coverage)["ok_counts_measured_claims"] == {}
    audit = build_quality_audit(coverage=coverage, report_log_records=rows)
    assert audit["hollow_coverage"] == []


def test_flag_true_keeps_legacy_derivation(tmp_path: Path) -> None:
    rows = [{"$report_type": "SessionStart"}, *_claims("C_Sign", 25), _covrow(ok={}, flag=True)]
    coverage = _extract(tmp_path, rows)
    assert _fc(coverage)["ok_counts_measured_claims"] == {"C_Sign": 25}


def test_absent_flag_keeps_legacy_derivation(tmp_path: Path) -> None:
    rows = [{"$report_type": "SessionStart"}, *_claims("C_Sign", 25), _covrow(ok={})]
    coverage = _extract(tmp_path, rows)
    assert _fc(coverage)["ok_counts_measured_claims"] == {"C_Sign": 25}


def test_flagged_productive_row_cannot_erase_earned_finding(tmp_path: Path) -> None:
    rows = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _covrow(ok={}),
        {"$report_type": "SessionStart"},
        _covrow(ok={"C_Sign": 30}, called={"C_Sign": 30}, flag=False),
    ]
    coverage = _extract(tmp_path, rows)
    assert _fc(coverage)["ok_counts"] == {}
    assert _fc(coverage)["ok_counts_measured_claims"] == {"C_Sign": 25}
    audit = build_quality_audit(coverage=coverage, report_log_records=rows)
    assert [f["operation"] for f in audit["hollow_coverage"]] == ["C_Sign"]


def test_flagged_row_called_sums_keep_todays_behavior(tmp_path: Path) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(ok={"C_Sign": 5}, called={"C_Sign": 7}, flag=False),
        ],
    )
    assert _fc(coverage)["called_counts"] == {"C_Sign": 7}
    assert _fc(coverage)["ok_counts"] == {}


def test_flag_applies_per_session_segment(tmp_path: Path) -> None:
    rows = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 1),
        _covrow(ok={"C_Sign": 1}, called={"C_Sign": 1}),
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25, start=1),
        _covrow(ok={}, flag=None),
    ]
    coverage = _extract(tmp_path, rows)
    assert _fc(coverage)["ok_counts_measured_claims"] == {"C_Sign": 1}


# --- X3-10: malformed claims --------------------------------------------------


@pytest.mark.parametrize("nodeid", [None, "", " ", "   ", 5, ["x"], {"n": 1}])
def test_blank_or_non_string_nodeid_is_no_claim_extractor(tmp_path: Path, nodeid: Any) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            *_claims("C_Sign", 25, nodeid=nodeid),
            _covrow(ok={}),
        ],
    )
    assert _fc(coverage)["ok_counts_measured_claims"] == {}


@pytest.mark.parametrize("nodeid", [None, "", " ", 5])
def test_blank_or_non_string_nodeid_is_no_claim_legacy_audit(nodeid: Any) -> None:
    audit = build_quality_audit(
        coverage={"function_coverage": {"ok_counts": {}}},
        report_log_records=_claims("C_Sign", 25, nodeid=nodeid),
    )
    assert audit["hollow_coverage"] == []


@pytest.mark.parametrize("op", [" ", "  ", " C_Sign", "C_Sign ", "\t", "C_Sign\n"])
def test_blank_or_padded_operation_is_no_claim(tmp_path: Path, op: Any) -> None:
    coverage = _extract(
        tmp_path,
        [{"$report_type": "SessionStart"}, *_claims(op, 25), _covrow(ok={})],
    )
    assert _fc(coverage)["ok_counts_measured_claims"] == {}
    audit = build_quality_audit(
        coverage={"function_coverage": {"ok_counts": {}}},
        report_log_records=_claims(op, 25),
    )
    assert audit["hollow_coverage"] == []


def test_first_claimed_op_validates_nodeid_and_operation() -> None:
    good = {
        "nodeid": "t.py::test_a",
        "user_properties": [["pkcs11_claimed_op", "C_Sign"]],
    }
    assert first_claimed_op(good) == "C_Sign"
    assert first_claimed_op({**good, "nodeid": " "}) is None
    assert first_claimed_op({k: v for k, v in good.items() if k != "nodeid"}) is None
    padded = {
        "nodeid": "t.py::test_a",
        "user_properties": [["pkcs11_claimed_op", " C_Sign"]],
    }
    assert first_claimed_op(padded) is None


# --- X3-11: numeric finiteness ------------------------------------------------


def test_health_huge_ints_read_absent(tmp_path: Path) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(
                fc_extra={"module_session_health": {"checks": HUGE_INT, "duration_s": HUGE_INT}}
            ),
        ],
    )
    got = _fc(coverage)["module_session_health"]
    assert got["checks"] == 0
    assert got["duration_s"] == 0.0


# --- Y1-2: duration aggregation is order-independent (wide2 finding 2) ----


@pytest.mark.parametrize(
    "terms",
    [
        [1e308, 1e308, -1e308],
        [1e308, -1e308, 1e308],
        [-1e308, 1e308, 1e308],
        [1e308, 1e308, -1e308, -1e308, 1e308],
    ],
)
def test_health_duration_sum_is_order_independent(tmp_path: Path, terms: list[float]) -> None:
    # The exact total of every ordering below is representable, so the
    # aggregation must yield it regardless of term order (a running sum
    # that skips a term on transient overflow discards it in the
    # [1e308, 1e308, -1e308] order only).
    rows = [{"$report_type": "SessionStart"}] + [
        _covrow(fc_extra={"module_session_health": {"duration_s": term}}) for term in terms
    ]
    coverage = _extract(tmp_path, rows)
    duration = _fc(coverage)["module_session_health"]["duration_s"]
    assert duration == 1e308


def test_health_duration_true_overflow_reads_absent(tmp_path: Path) -> None:
    # The true total (2e308) itself overflows float: the duration reads
    # as malformed/absent (0.0), never inf and never an exception.
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(fc_extra={"module_session_health": {"duration_s": 1e308}}),
            _covrow(fc_extra={"module_session_health": {"duration_s": 1e308}}),
        ],
    )
    duration = _fc(coverage)["module_session_health"]["duration_s"]
    assert duration == 0.0
    assert math.isfinite(duration)


def test_health_duration_sum_stays_finite(tmp_path: Path) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(fc_extra={"module_session_health": {"duration_s": 1e308}}),
            _covrow(fc_extra={"module_session_health": {"duration_s": 1e308}}),
        ],
    )
    duration = _fc(coverage)["module_session_health"]["duration_s"]
    assert math.isfinite(duration)
    # Controller adjudication (wide2): a true total that overflows float is
    # malformed/absent (0.0), never a partial first-term sum - the only
    # order-independent rule. Exact totals stay exact in any order (see
    # test_health_duration_sum_is_order_independent above).
    assert duration == 0.0


@pytest.mark.parametrize("bad", [float("inf"), float("-inf"), float("nan")])
def test_health_non_finite_duration_terms_skipped(tmp_path: Path, bad: float) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(fc_extra={"module_session_health": {"checks": 2, "duration_s": bad}}),
        ],
    )
    got = _fc(coverage)["module_session_health"]
    assert got["checks"] == 2
    assert got["duration_s"] == 0.0


def test_health_negative_checks_skipped(tmp_path: Path) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(fc_extra={"module_session_health": {"checks": -3, "duration_s": 1.5}}),
        ],
    )
    got = _fc(coverage)["module_session_health"]
    assert got["checks"] == 0
    assert got["duration_s"] == 1.5


def test_health_huge_but_finite_values_work(tmp_path: Path) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(
                fc_extra={"module_session_health": {"checks": BIG_FINITE_INT, "duration_s": 1e308}}
            ),
        ],
    )
    got = _fc(coverage)["module_session_health"]
    assert got["checks"] == BIG_FINITE_INT
    assert got["duration_s"] == 1e308


def test_assess_hollow_unrepresentable_magnitudes_silent() -> None:
    assert assess_hollow_coverage({"C_Sign": 25}, {"C_Sign": HUGE_INT}) == []
    assert assess_hollow_coverage({"C_Sign": HUGE_INT}, {}) == []
    assert assess_hollow_coverage({"C_Sign": HUGE_INT}, {"C_Sign": HUGE_INT}) == []


def test_assess_hollow_negative_productive_silent() -> None:
    assert assess_hollow_coverage({"C_Sign": 25}, {"C_Sign": -1}) == []


def test_assess_hollow_huge_but_finite_healthy() -> None:
    assert assess_hollow_coverage({"C_Sign": 25}, {"C_Sign": BIG_FINITE_INT}) == []


@pytest.mark.parametrize(
    "value,expected",
    [
        (float("inf"), 7),
        (float("-inf"), 7),
        (float("nan"), 7),
        (True, 7),
        (-5, 7),
        (HUGE_INT, 7),
        ("5", 7),
        (None, 7),
        (BIG_FINITE_INT, BIG_FINITE_INT),
        (2.9, 2),
        (3, 3),
    ],
)
def test_coerce_int_guard(value: Any, expected: int) -> None:
    assert _coerce_int(value, default=7) == expected


def test_direct_audit_infinite_summary_passed_is_zero() -> None:
    audit = build_quality_audit(results={"summary": {"passed": float("inf")}})
    assert audit["summary"]["passed"] == 0


# --- X3-17b: unhashable names/types -------------------------------------------


@pytest.mark.parametrize("bad_name", [[], {}, ["pkcs11_rv_trace"]])
def test_merge_promotion_skips_non_string_property_names(tmp_path: Path, bad_name: Any) -> None:
    shard = tmp_path / "shard-a"
    _write_shard(
        shard,
        [
            {
                "$report_type": "TestReport",
                "nodeid": "test_x.py::test_a",
                "when": "teardown",
                "outcome": "passed",
                "user_properties": [
                    [bad_name, 0],
                    ["pkcs11_rv_trace", [{"fn": "C_Initialize", "rv": 0}]],
                ],
                "longrepr": "",
            },
            {
                "$report_type": "TestReport",
                "nodeid": "test_x.py::test_a",
                "when": "call",
                "outcome": "failed",
                "user_properties": [[bad_name, 1]],
                "longrepr": "failed",
            },
        ],
    )
    merged = merge_shard_dirs([shard], tmp_path / "merged")
    assert merged is not None


@pytest.mark.parametrize("bad_type", [[], {}, ["TestReport"]])
def test_quality_projection_skips_non_string_report_type(tmp_path: Path, bad_type: Any) -> None:
    valid = {
        "$report_type": "TestReport",
        "nodeid": "t.py::test_a",
        "when": "call",
        "outcome": "passed",
        "user_properties": [["pkcs11_claimed_op", "C_Sign"]],
    }
    recs = extract_quality_report_records_from_jsonl(
        _write(tmp_path, [{"$report_type": bad_type}, valid])
    )
    assert len(recs) == 1
    assert recs[0]["nodeid"] == "t.py::test_a"


def test_shared_property_helpers_skip_non_string_names() -> None:
    record: dict[str, Any] = {"user_properties": [[[], "v0"], [{"k": 1}, "v1"], ["k", "v2"]]}
    assert user_property(record, "k") == "v2"
    assert user_property_values(record, "k") == ["v2"]
    assert user_property_names(record) == {"k"}
    claim_record: dict[str, Any] = {
        "nodeid": "t.py::test_a",
        "user_properties": [[[], "C_Digest"], ["pkcs11_claimed_op", "C_Sign"]],
    }
    assert first_claimed_op(claim_record) == "C_Sign"


def test_unit_records_reader_skips_non_string_report_type(tmp_path):
    """Controller completion (X3 review): unhashable $report_type never aborts."""
    import json as _json

    from pkcs11_check.core._report_records import (
        _extract_unit_report_records_from_jsonl,
    )

    records = [
        {"$report_type": [], "nodeid": "a.py::test_junk"},
        {
            "$report_type": "TestReport",
            "nodeid": "a.py::test_one",
            "when": "call",
            "outcome": "passed",
        },
        {"$report_type": {}, "nodeid": "b.py::test_junk"},
        {
            "$report_type": "TestReport",
            "nodeid": "b.py::test_two",
            "when": "call",
            "outcome": "failed",
        },
    ]
    path = tmp_path / "report.jsonl"
    path.write_text("".join(_json.dumps(record) + "\n" for record in records), encoding="utf-8")
    by_unit = _extract_unit_report_records_from_jsonl(path, candidate_targets={"a.py", "b.py"})
    nodeids = {target: [str(r.get("nodeid")) for r in rows] for target, rows in by_unit.items()}
    assert "a.py::test_one" in nodeids.get("a.py", [])
    assert "b.py::test_two" in nodeids.get("b.py", [])
