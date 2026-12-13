"""Wide-sweep malformed-input hardening for the hollow-pass oracle (W3-F1..F8).

Doctrine: malformed evidence fails CLOSED (unmeasured/silent), never raises,
never creates or dilutes a finding; one damaged record must not abort a whole
extraction/merge. Well-formed streams produce byte-identical outputs.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.file_runner import extract_coverage_from_jsonl
from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.core.quality_audit import build_quality_audit
from pkcs11_check.core.report_log import (
    user_property,
    user_property_names,
    user_property_values,
)


def _claims(value: Any, count: int, start: int = 0) -> list[dict[str, Any]]:
    return [
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": "passed",
            "nodeid": f"test_ops.py::test_x[{i}]",
            "user_properties": [["pkcs11_claimed_op", value]],
        }
        for i in range(start, start + count)
    ]


def _covrow(
    ok: Any = None,
    *,
    called: Any = None,
    mc: Any = "ABSENT",
    fc_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    fc: dict[str, Any] = {
        "available": 10,
        "called_names": sorted((called or {}).keys()) if isinstance(called, dict) else [],
        "called_counts": called if called is not None else {},
        "ok_counts": {"C_Sign": 1} if ok is None else ok,
        "uncalled_names": [],
    }
    if fc_extra:
        fc.update(fc_extra)
    row: dict[str, Any] = {"$report_type": "CoverageReport", "function_coverage": fc}
    if mc != "ABSENT":
        row["mechanism_coverage"] = mc
    return row


def _write(tmp_path: Path, rows: list[dict[str, Any]], name: str = "report.jsonl") -> Path:
    path = tmp_path / name
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _extract(tmp_path: Path, rows: list[dict[str, Any]]) -> dict[str, Any]:
    coverage = extract_coverage_from_jsonl(_write(tmp_path, rows))
    assert coverage is not None
    return coverage


def _fc(coverage: dict[str, Any]) -> dict[str, Any]:
    return coverage["function_coverage"]


def _mc(coverage: dict[str, Any]) -> dict[str, Any]:
    return coverage["mechanism_coverage"]


# --- W3-F1: mechanism_coverage hardening ------------------------------------


@pytest.mark.parametrize("mc", [None, [], 5, "CKM_X", True])
def test_f1_non_mapping_mechanism_coverage_reads_absent(tmp_path: Path, mc: Any) -> None:
    coverage = _extract(
        tmp_path,
        [{"$report_type": "SessionStart"}, *_claims("C_Sign", 1), _covrow(mc=mc)],
    )
    assert _mc(coverage)["available_names"] == []
    assert _mc(coverage)["invoked_names"] == []
    assert _mc(coverage)["invoked_counts"] == {}


@pytest.mark.parametrize("bad_names", ["CKM_X", 5, None, True, {"CKM_X": 1}])
def test_f1_bare_string_or_scalar_names_never_become_chars(tmp_path: Path, bad_names: Any) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(mc={"available_names": bad_names, "invoked_names": bad_names}),
        ],
    )
    assert _mc(coverage)["available_names"] == []
    assert _mc(coverage)["invoked_names"] == []
    assert _mc(coverage)["advertised_names"] == []


def test_f1_non_str_name_item_makes_whole_field_absent(tmp_path: Path) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(mc={"available_names": [1, "CKM_X"], "invoked_names": ["CKM_Y", None]}),
        ],
    )
    assert _mc(coverage)["available_names"] == []
    assert _mc(coverage)["invoked_names"] == []


def test_f1_advertised_and_attempted_fallbacks_use_validated_names(tmp_path: Path) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(mc={"available_names": ["CKM_A"], "invoked_names": ["CKM_B"]}),
        ],
    )
    assert _mc(coverage)["advertised_names"] == ["CKM_A"]
    assert _mc(coverage)["attempted_names"] == ["CKM_B"]


@pytest.mark.parametrize(
    "bad_counts",
    [
        {"CKM_X": "bad"},
        {"CKM_X": -3},
        {"CKM_X": 1.5},
        {"CKM_X": True},
        {"CKM_A": 2, "CKM_B": "bad"},
        [("CKM_X", 3)],
        "bad",
        None,
    ],
)
def test_f1_malformed_invoked_counts_drop_whole_map(tmp_path: Path, bad_counts: Any) -> None:
    # Whole-map precedent (mirrors the fc ok_counts rule): any malformed entry
    # drops the map, never keeps it verbatim.
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(mc={"invoked_counts": bad_counts, "invoked_detail_counts": bad_counts}),
        ],
    )
    assert _mc(coverage)["invoked_counts"] == {}
    assert _mc(coverage)["invoked_detail_counts"] == {}


def test_f1_wellformed_mechanism_coverage_unchanged(tmp_path: Path) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(
                mc={
                    "available_names": ["CKM_A", "CKM_B"],
                    "invoked_names": ["CKM_A"],
                    "invoked_counts": {"CKM_A": 3},
                    "invoked_detail_counts": {"d": 0},
                }
            ),
        ],
    )
    assert _mc(coverage)["available_names"] == ["CKM_A", "CKM_B"]
    assert _mc(coverage)["invoked_names"] == ["CKM_A"]
    assert _mc(coverage)["not_invoked_names"] == ["CKM_B"]
    assert _mc(coverage)["invoked_counts"] == {"CKM_A": 3}
    assert _mc(coverage)["invoked_detail_counts"] == {"d": 0}


def _write_shard(directory: Path, rows: list[dict[str, Any]], passed: int) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "results.json").write_text(
        json.dumps(
            {"tool": "pkcs11-check", "kind": "test-run", "summary": {"passed": passed}, "units": []}
        )
        + "\n",
        encoding="utf-8",
    )
    (directory / "report.jsonl").write_bytes(
        b"".join((json.dumps(row) + "\n").encode() for row in rows)
    )


def test_f1_one_bad_shard_does_not_abort_merge(tmp_path: Path) -> None:
    shard0 = tmp_path / "s0"
    shard1 = tmp_path / "s1"
    _write_shard(
        shard0,
        [
            {"$report_type": "SessionStart"},
            *_claims("C_Sign", 25),
            _covrow(mc=None),
        ],
        25,
    )
    _write_shard(shard1, _claims("C_Sign", 1), 1)
    out = tmp_path / "out"
    merge_shard_dirs([shard0, shard1], out)
    coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["mechanism_coverage"]["available_names"] == []


# --- W3-F2: non-iterable user_properties ------------------------------------


@pytest.mark.parametrize("bad_props", [5, True, 1.5, "raw-string"])
def test_f2_non_list_user_properties_extracts_without_claims(
    tmp_path: Path, bad_props: Any
) -> None:
    bad = {
        "$report_type": "TestReport",
        "when": "call",
        "outcome": "passed",
        "nodeid": "test_ops.py::test_bad",
        "user_properties": bad_props,
    }
    coverage = _extract(tmp_path, [{"$report_type": "SessionStart"}, bad, _covrow()])
    assert _fc(coverage)["ok_counts_measured_claims"] == {}


def test_f2_non_list_user_properties_audit_silent() -> None:
    bad = {
        "$report_type": "TestReport",
        "when": "call",
        "outcome": "passed",
        "nodeid": "test_ops.py::test_bad",
        "user_properties": 5,
    }
    audit = build_quality_audit(
        coverage={"function_coverage": {"ok_counts": {}}},
        report_log_records=[bad] * 25,
    )
    assert audit["hollow_coverage"] == []


@pytest.mark.parametrize("bad_props", [5, True])
def test_f2_report_log_readers_never_raise(bad_props: Any) -> None:
    record: dict[str, Any] = {"user_properties": bad_props}
    assert user_property(record, "pkcs11_claimed_op") is None
    assert user_property_values(record, "pkcs11_claimed_op") == []
    assert user_property_names(record) == set()


def test_f2_malformed_entries_skipped_not_fatal(tmp_path: Path) -> None:
    record = {
        "$report_type": "TestReport",
        "when": "call",
        "outcome": "passed",
        "nodeid": "test_ops.py::test_junk",
        "user_properties": [["pkcs11_claimed_op"], "junk", 5, ["x", "y", "z"], None],
    }
    coverage = _extract(tmp_path, [{"$report_type": "SessionStart"}, record, _covrow()])
    assert _fc(coverage)["ok_counts_measured_claims"] == {}


# --- W3-F3: module_session_health numerics -----------------------------------


@pytest.mark.parametrize(
    "health,checks,duration",
    [
        ({"checks": "x", "duration_s": 0.1}, 0, 0.1),
        ({"checks": 1, "duration_s": "x"}, 1, 0.0),
        ({"checks": [], "duration_s": 0}, 0, 0.0),
        ({"checks": True, "duration_s": True}, 0, 0.0),
        ({"checks": "5", "duration_s": "1.5"}, 0, 0.0),
        ({"checks": None, "duration_s": None}, 0, 0.0),
        ({"checks": 3, "duration_s": 1.5}, 3, 1.5),
        ({"checks": 2.9, "duration_s": 2}, 2, 2.0),
    ],
)
def test_f3_health_accepts_only_real_numerics(
    tmp_path: Path, health: Any, checks: int, duration: float
) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            _covrow(fc_extra={"module_session_health": health}),
        ],
    )
    got = _fc(coverage)["module_session_health"]
    assert got["checks"] == checks
    assert got["duration_s"] == duration


# --- W3-F4: non-string claimed_op invents no phantom operation -------------


@pytest.mark.parametrize("bad_op", [5, ["C_Sign"], {"op": "C_Sign"}, True, 1.5])
def test_f4_non_string_op_is_no_claim_in_extractor(tmp_path: Path, bad_op: Any) -> None:
    coverage = _extract(
        tmp_path,
        [{"$report_type": "SessionStart"}, *_claims(bad_op, 25), _covrow(ok={})],
    )
    assert _fc(coverage)["ok_counts_measured_claims"] == {}


@pytest.mark.parametrize("bad_op", [5, ["C_Sign"], {"op": "C_Sign"}])
def test_f4_non_string_op_is_no_claim_in_legacy_audit(bad_op: Any) -> None:
    audit = build_quality_audit(
        coverage={"function_coverage": {"ok_counts": {}}},
        report_log_records=_claims(bad_op, 25),
    )
    assert audit["hollow_coverage"] == []


# --- W3-F7: negative called/bootstrap counts ---------------------------------


def test_f7_negative_called_and_bootstrap_counts_dropped(tmp_path: Path) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            *_claims("C_Sign", 25),
            _covrow(
                ok={"C_GetInfo": 1},
                called={"C_Sign": -5, "C_Digest": 3, "C_Verify": 1.5, "C_Encrypt": True},
                fc_extra={
                    "bootstrap_counts": {"C_GetInfo": -2, "C_Initialize": 4},
                    "called_names": [],
                },
            ),
        ],
    )
    assert _fc(coverage)["called_counts"] == {"C_Digest": 3}
    assert _fc(coverage)["bootstrap_counts"] == {"C_Initialize": 4}
    # The dropped negative no longer makes C_Sign domain-bearing.
    assert _fc(coverage)["ok_counts_measured_claims"] == {}


# --- W3-F8: build_quality_audit(coverage=[]) ---------------------------------


def test_f8_non_mapping_coverage_and_results_read_empty() -> None:
    audit = build_quality_audit(coverage=[], report_log_records=_claims("C_Sign", 25))
    assert audit["hollow_coverage"] == []
    audit = build_quality_audit(results=[], coverage=[])
    assert audit["hollow_coverage"] == []
    audit = build_quality_audit(coverage="bad", report_log_records=_claims("C_Sign", 25))
    assert audit["hollow_coverage"] == []


# --- W3-F6: duplicate claimed_op properties count once per record ------------


def _dup_claims(first: Any, second: Any, count: int) -> list[dict[str, Any]]:
    return [
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": "passed",
            "nodeid": f"test_ops.py::test_dup[{i}]",
            "user_properties": [
                ["pkcs11_claimed_op", first],
                ["pkcs11_claimed_op", second],
            ],
        }
        for i in range(count)
    ]


def test_f6_extractor_counts_first_duplicate_once(tmp_path: Path) -> None:
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            *_dup_claims("C_Sign", "C_Sign", 13),
            _covrow(ok={"C_Sign": 1}, called={"C_Sign": 13}),
        ],
    )
    assert _fc(coverage)["ok_counts_measured_claims"] == {"C_Sign": 13}


def test_f6_legacy_audit_counts_first_duplicate_once() -> None:
    audit = build_quality_audit(
        coverage={"function_coverage": {"ok_counts": {"C_Sign": 1}}},
        report_log_records=_dup_claims("C_Sign", "C_Sign", 25),
    )
    findings = audit["hollow_coverage"]
    assert len(findings) == 1
    assert findings[0]["operation"] == "C_Sign"
    assert findings[0]["claimed_passes"] == 25


def test_f6_legacy_audit_duplicate_distinct_ops_first_only() -> None:
    audit = build_quality_audit(
        coverage={"function_coverage": {"ok_counts": {}}},
        report_log_records=_dup_claims("C_Sign", "C_Digest", 25),
    )
    assert [f["operation"] for f in audit["hollow_coverage"]] == ["C_Sign"]


def test_f6_invalid_first_duplicate_then_valid_counts_valid(tmp_path: Path) -> None:
    # Scan rule (extractor precedent): pairs without a non-empty str value are
    # skipped; the first valid claimed_op pair is the record's one claim.
    coverage = _extract(
        tmp_path,
        [
            {"$report_type": "SessionStart"},
            *_dup_claims(5, "C_Sign", 25),
            _covrow(ok={}),
        ],
    )
    assert _fc(coverage)["ok_counts_measured_claims"] == {"C_Sign": 25}
    audit = build_quality_audit(
        coverage={"function_coverage": {"ok_counts": {}}},
        report_log_records=_dup_claims(5, "C_Sign", 25),
    )
    assert [f["operation"] for f in audit["hollow_coverage"]] == ["C_Sign"]


# --- W3-F5: SessionFinish segments a standalone stream -----------------------


def test_f5_post_finish_claims_unmeasured(tmp_path: Path) -> None:
    rows = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 1),
        _covrow(ok={"C_Sign": 1}, called={"C_Sign": 1}),
        {"$report_type": "SessionFinish", "exitstatus": 0},
        *_claims("C_Sign", 25, start=1),
    ]
    coverage = _extract(tmp_path, rows)
    assert _fc(coverage)["ok_counts_measured_claims"] == {"C_Sign": 1}


def test_f5_finish_then_start_unchanged(tmp_path: Path) -> None:
    rows = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 1),
        _covrow(ok={"C_Sign": 1}, called={"C_Sign": 1}),
        {"$report_type": "SessionFinish", "exitstatus": 0},
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25, start=1),
        _covrow(ok={}),
    ]
    coverage = _extract(tmp_path, rows)
    assert _fc(coverage)["ok_counts_measured_claims"] == {"C_Sign": 26}


def test_f5_post_finish_coverage_rearms(tmp_path: Path) -> None:
    rows = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 1),
        _covrow(ok={"C_Sign": 1}, called={"C_Sign": 1}),
        {"$report_type": "SessionFinish", "exitstatus": 0},
        *_claims("C_Sign", 25, start=1),
        _covrow(ok={}),
    ]
    coverage = _extract(tmp_path, rows)
    assert _fc(coverage)["ok_counts_measured_claims"] == {"C_Sign": 26}


def test_f5_stream_without_finish_unchanged(tmp_path: Path) -> None:
    rows = [
        {"$report_type": "SessionStart"},
        *_claims("C_Sign", 25),
        _covrow(ok={}),
    ]
    coverage = _extract(tmp_path, rows)
    assert _fc(coverage)["ok_counts_measured_claims"] == {"C_Sign": 25}


def test_f5_merged_stream_unchanged(tmp_path: Path) -> None:
    shard0 = tmp_path / "s0"
    shard1 = tmp_path / "s1"
    _write_shard(
        shard0,
        [
            {"$report_type": "SessionStart"},
            *_claims("C_Sign", 1),
            _covrow(ok={"C_Sign": 1}, called={"C_Sign": 1}),
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
        1,
    )
    _write_shard(shard1, _claims("C_Sign", 25, start=1), 25)
    out = tmp_path / "out"
    merge_shard_dirs([shard0, shard1], out)
    coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 1}


def test_merge_shard_dirs_non_iterable_user_properties_survives(tmp_path):
    """Controller follow-up: promotion reads props via the shared guard."""
    import json as _json

    from pkcs11_check.core.merge import merge_shard_dirs

    shard = tmp_path / "shard-a"
    shard.mkdir()
    record = {
        "$report_type": "TestReport",
        "nodeid": "test_x.py::test_a",
        "when": "call",
        "outcome": "failed",
        "user_properties": 5,
        "longrepr": "failed",
    }
    (shard / "report.jsonl").write_text(_json.dumps(record) + "\n", encoding="utf-8")
    (shard / "results.json").write_text(
        _json.dumps({"summary": {"total": 1, "failed": 1}, "tests": []}) + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "merged"
    merged = merge_shard_dirs([shard], out)
    assert merged is not None
