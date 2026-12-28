"""S170: one skipped case must not count twice across results + raw log."""

from __future__ import annotations

import json
from typing import Any

from pkcs11_check.core._report_records import _build_detail_from_report_records
from pkcs11_check.core._report_writers import _build_isolated_json_payload
from pkcs11_check.core._run_units import FileRunResult, FileRunState
from pkcs11_check.core.quality_audit import build_quality_audit

_REASON = "Skipped: AES_CCM not supported by module"


def _results(abs_root: str) -> dict[str, Any]:
    return {
        "summary": {"passed": 0, "skipped": 1, "total": 1},
        "units": [
            {
                "target": f"{abs_root}/tests_a.py",
                "status": "skipped",
                "tests": [
                    {
                        "nodeid": "tests_a.py::test_skip",
                        "outcome": "skipped",
                        "when": "call",
                        "longrepr": _REASON,
                    }
                ],
            }
        ],
    }


def _raw(nodeid: str) -> list[dict[str, Any]]:
    return [
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": nodeid,
            "outcome": "skipped",
            "longrepr": _REASON,
        }
    ]


def _bucket(audit: dict[str, Any]) -> dict[str, Any]:
    buckets = audit["framework_skip_candidates"]
    assert len(buckets) == 1
    return buckets[0]


def test_absolute_target_and_raw_log_count_once() -> None:
    audit = build_quality_audit(
        results=_results("/abs/root"),
        report_log_records=_raw("tests_a.py::test_skip"),
    )
    bucket = _bucket(audit)
    assert bucket["count"] == 1
    assert bucket["nodeids"] == ["tests_a.py::test_skip"]


def test_distinct_raw_skip_still_counts() -> None:
    audit = build_quality_audit(
        results=_results("/abs/root"),
        report_log_records=_raw("tests_b.py::test_other"),
    )
    bucket = _bucket(audit)
    assert bucket["count"] == 2


def _aggregate_results(
    target: str, reason: str, nodeids: list[str], *, with_map: bool = True
) -> dict[str, Any]:
    """Writer-faithful ran shape: skips live in the aggregate, never in rows."""
    unit: dict[str, Any] = {
        "target": target,
        "status": "skipped",
        "tests": [],
        "skip_reasons": {reason: len(nodeids)},
    }
    if with_map:
        unit["_logical_skip_reasons"] = {nodeid: reason for nodeid in nodeids}
    return {"summary": {"passed": 0, "skipped": len(nodeids)}, "units": [unit]}


def _raw_many(*nodeids: str) -> list[dict[str, Any]]:
    return [
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": nodeid,
            "outcome": "skipped",
            "longrepr": _REASON,
        }
        for nodeid in nodeids
    ]


_AGG = "AES_CCM not supported by module"


def test_writer_aggregate_and_raw_log_count_once() -> None:
    """Tier-2 R1 F2: the shape the writer actually emits must not double."""
    audit = build_quality_audit(
        results=_aggregate_results("/abs/root/tests_a.py", _AGG, ["tests_a.py::test_skip"]),
        report_log_records=_raw("tests_a.py::test_skip"),
    )
    bucket = _bucket(audit)
    assert bucket["count"] == 1
    assert bucket["nodeids"] == ["tests_a.py::test_skip"]


def test_partial_overlap_mismatched_counts_union() -> None:
    """Aggregate {a,b} + raw {b,c} across spellings counts {a,b,c}."""
    audit = build_quality_audit(
        results=_aggregate_results(
            "/abs/root/tests_a.py", _AGG, ["tests_a.py::test_a", "tests_a.py::test_b"]
        ),
        report_log_records=_raw_many("tests_a.py::test_b", "tests_a.py::test_c"),
    )
    bucket = _bucket(audit)
    assert bucket["count"] == 3
    assert bucket["nodeids"] == ["tests_a.py::test_a", "tests_a.py::test_b", "tests_a.py::test_c"]


def test_partial_overlap_matched_counts_union() -> None:
    """One raw row does not prove the whole aggregate accounted for."""
    audit = build_quality_audit(
        results=_aggregate_results(
            "tests_a.py", _AGG, ["tests_a.py::test_a", "tests_a.py::test_b"]
        ),
        report_log_records=_raw_many("tests_a.py::test_b"),
    )
    bucket = _bucket(audit)
    assert bucket["count"] == 2
    assert bucket["nodeids"] == ["tests_a.py::test_a", "tests_a.py::test_b"]


def test_static_skip_shape_keeps_its_count() -> None:
    """A static file-skip ({reason: count}, no nodeids) stands unattributed."""
    results = {
        "summary": {"skipped": 2},
        "units": [
            {
                "target": "tests_a.py",
                "status": "skipped",
                "tests": [],
                "skip_reasons": {_AGG: 2},
                "_logical_skip_reasons": {_AGG: 2},
                "file_skip": True,
            }
        ],
    }
    audit = build_quality_audit(results=results, report_log_records=[])
    bucket = _bucket(audit)
    assert bucket["count"] == 2
    assert bucket["nodeids"] == []


def test_legacy_aggregate_without_map_keeps_count_add() -> None:
    """No identity to join on: the unattributed count is kept, never dropped."""
    audit = build_quality_audit(
        results=_aggregate_results(
            "/abs/root/tests_a.py", _AGG, ["tests_a.py::test_skip"], with_map=False
        ),
        report_log_records=_raw("tests_a.py::test_skip"),
    )
    bucket = _bucket(audit)
    assert bucket["count"] == 2


def test_published_round_trip_preserves_identity() -> None:
    """Tier-2 R2: the map survives reducer -> writer -> JSON -> audit."""
    raw = _raw_many("tests_a.py::test_skip")
    raw[0]["longrepr"] = ["tests_a.py", 12, _REASON]
    detail = _build_detail_from_report_records(raw)
    assert detail is not None
    target = "tests_a.py"
    state = FileRunState(
        units=[target],
        fingerprint="r2-identity",
        results=[FileRunResult(target, "skipped", 0, 0.1)],
    )
    published = json.loads(
        json.dumps(_build_isolated_json_payload(state, per_unit_details={target: detail}))
    )
    (unit,) = published["units"]
    assert unit["_logical_skip_reasons"] == {"tests_a.py::test_skip": _AGG}
    audit = build_quality_audit(results=published, report_log_records=raw)
    assert _bucket(audit)["count"] == 1


def test_unattributed_remainder_survives_coverage() -> None:
    """Tier-2 R2: count 2 with one covered ID still reports 2, not 1."""
    results = {
        "summary": {"skipped": 2},
        "units": [
            {
                "target": "tests_a.py",
                "status": "skipped",
                "tests": [],
                "skip_reasons": {_AGG: 2},
                "_logical_skip_reasons": {"tests_a.py::test_a": _AGG},
            }
        ],
    }
    audit = build_quality_audit(results=results, report_log_records=_raw_many("tests_a.py::test_a"))
    bucket = _bucket(audit)
    assert bucket["count"] == 2
    assert bucket["nodeids"] == ["tests_a.py::test_a"]


def test_explicit_plus_aggregate_only_holdout_counts_three() -> None:
    """Claim holdout: one explicit left skip + two aggregate-only = 3, not 1."""
    left = _results("/abs/root")
    left["units"][0]["target"] = "left.py"
    left["units"][0]["tests"] = [
        {
            "nodeid": "left.py::test_skip",
            "outcome": "skipped",
            "when": "call",
            "longrepr": _REASON,
        }
    ]
    right = _aggregate_results("/abs/root/right.py", _AGG, ["right.py::a", "right.py::b"])
    results = {"summary": {"skipped": 3}, "units": [*left["units"], *right["units"]]}
    audit = build_quality_audit(results=results, report_log_records=[])
    bucket = _bucket(audit)
    assert bucket["count"] == 3


def test_whole_path_in_the_results_and_relative_path_in_the_log_count_once() -> None:
    """A run names the skipped tests of its results by their whole path."""
    root = "/abs/root"
    skipped = [f"{root}/test_a.py::t[x/y::z]", f"{root}/sub/test_a.py::t[x/y::z]"]
    audit = build_quality_audit(
        results=_aggregate_results(f"{root}/test_a.py", _AGG, skipped),
        report_log_records=_raw_many("test_a.py::t[x/y::z]", "sub/test_a.py::t[x/y::z]"),
    )
    bucket = _bucket(audit)
    assert bucket["count"] == 2
    assert bucket["nodeids"] == ["sub/test_a.py::t[x/y::z]", "test_a.py::t[x/y::z]"]


def test_a_path_that_only_ends_alike_is_another_test() -> None:
    audit = build_quality_audit(
        results=_aggregate_results("/abs/my_test_a.py", _AGG, ["/abs/my_test_a.py::t"]),
        report_log_records=_raw_many("test_a.py::t", "other/my_test_a.py::t"),
    )
    assert _bucket(audit)["count"] == 3
