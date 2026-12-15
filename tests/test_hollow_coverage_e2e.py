"""End-to-end guard for the hollow-pass oracle through the REAL pipeline.

The three HIGH bugs this locks all hid behind unit tests that hand-build report records and a
coverage dict, bypassing the real plumbing. This test runs an actual pytest session (report-log
JSONL), then feeds the real records + the real coverage-merge output into build_quality_audit:

- HIGH-1: pkcs11_claimed_op must land on the passing test's ``when=="call"`` record (an earlier
  version attached it in teardown, so it landed on the teardown record the collector never reads
  -> the oracle's denominator was always empty).
- HIGH-3: a passing negative/rejection vector (expect_success=False) must NOT carry a claim.
- HIGH-2: extract_coverage_from_jsonl must carry ok_counts, so productive_ok is non-empty.

If any of the three regresses, the oracle silently stops working; this test fails instead.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import pkcs11_check.core.merge as merge_mod
from pkcs11_check.core.merge import merge_shard_dirs

pytest_plugins = ["pytester"]

# A file under a "testcases" dir so the plugin's _is_testcase_item() gate matches.
_INNER_TEST = """
from pkcs11_check.classification import set_mechanism

import pytest


@pytest.mark.parametrize("i", range(25))
def test_positive_vector(i):
    # A positive vector: a pass here claims a productive C_Verify (expect_success=True).
    set_mechanism("CKM_ECDSA", operation="C_Verify", expect_success=True)
    assert True


def test_negative_vector_rejected():
    # A negative vector: passes by correct rejection, no productive CKR_OK -> no claim.
    set_mechanism("CKM_ECDSA", operation="C_Verify", expect_success=False)
    assert True
"""


def test_hollow_oracle_end_to_end(pytester: pytest.Pytester) -> None:
    # The auto-loaded pkcs11-check plugin skips every testcases/ test when no --module is set,
    # so disable it and drive the REAL _attach_claimed_op_to_report from a local makereport hook
    # (the same function the plugin calls in production, in the same phase). This exercises the
    # real emission -> report-log -> call-record path without needing a live PKCS#11 module.
    pytester.makeconftest(
        """
        import pytest
        from pkcs11_check.plugin import _attach_claimed_op_to_report

        @pytest.hookimpl(hookwrapper=True)
        def pytest_runtest_makereport(item, call):
            outcome = yield
            _attach_claimed_op_to_report(item, outcome.get_result())
        """
    )
    tc = pytester.mkpydir("testcases")
    (tc / "test_wyche.py").write_text(_INNER_TEST, encoding="utf-8")

    result = pytester.runpytest_subprocess(
        "-p", "no:pkcs11-check", "--report-log=report.jsonl", "-q", "testcases/"
    )
    result.assert_outcomes(passed=26)

    log = pytester.path / "report.jsonl"
    records = [
        json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    passed_calls = [
        r
        for r in records
        if r.get("$report_type", "TestReport") == "TestReport"
        and r.get("when") == "call"
        and r.get("outcome") == "passed"
    ]
    assert len(passed_calls) == 26

    def _claimed(rec: dict) -> str | None:
        for name, value in rec.get("user_properties", []) or []:
            if name == "pkcs11_claimed_op":
                return str(value)
        return None

    with_claim = [r for r in passed_calls if _claimed(r) is not None]
    without_claim = [r for r in passed_calls if _claimed(r) is None]

    # HIGH-1: the 25 positive-vector passes carry the claim on their CALL records.
    assert len(with_claim) == 25, f"expected 25 claimed-op call records, got {len(with_claim)}"
    assert all(_claimed(r) == "C_Verify" for r in with_claim)
    # HIGH-3: the single negative-vector pass carries no claim.
    assert len(without_claim) == 1

    # HIGH-2 + full chain: a real coverage JSONL round-tripped through the real merge keeps
    # ok_counts, and build_quality_audit computes the hollow finding from the real records.
    # The coverage row shares its session with the real call records: since F7 the
    # oracle compares productive_ok only against claims their own session measured,
    # so coverage extracted from a claimless stream must stay silent.
    from pkcs11_check.core.file_runner import extract_coverage_from_jsonl
    from pkcs11_check.core.quality_audit import build_quality_audit

    cov_path = pytester.path / "coverage.jsonl"
    cov_rows = [
        {"$report_type": "SessionStart"},
        *passed_calls,
        {
            "$report_type": "CoverageReport",
            "function_coverage": {
                "available": 5,
                "called_names": ["C_Verify"],
                "called_counts": {"C_Verify": 25},
                "ok_counts": {"C_Verify": 1},  # only 1 productive across 25 claims
                "uncalled_names": [],
            },
            "mechanism_coverage": {},
        },
    ]
    cov_path.write_text(
        "".join(json.dumps(row) + "\n" for row in cov_rows),
        encoding="utf-8",
    )
    coverage = extract_coverage_from_jsonl(cov_path)
    assert coverage is not None
    assert coverage["function_coverage"]["ok_counts"] == {"C_Verify": 1}

    audit = build_quality_audit(coverage=coverage, report_log_records=records)
    hollow = audit["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["operation"] == "C_Verify"
    assert hollow[0]["claimed_passes"] == 25
    assert hollow[0]["productive_ok"] == 1
    assert any("HOLLOW COVERAGE" in w for w in audit["data_quality_warnings"])


def _e2e_claims(operation: str, count: int, start: int = 0) -> list[dict[str, Any]]:
    return [
        {
            "$report_type": "TestReport",
            "nodeid": f"test_ops.py::test_{operation.lower()}[{i}]",
            "when": "call",
            "outcome": "passed",
            "duration": 0.1,
            "user_properties": [["pkcs11_claimed_op", operation]],
        }
        for i in range(start, start + count)
    ]


def _e2e_coverage(ok: dict[str, int], called: dict[str, int]) -> dict[str, Any]:
    return {
        "$report_type": "CoverageReport",
        "function_coverage": {
            "available": 10,
            "called_names": sorted(called),
            "called_counts": dict(called),
            "ok_counts": dict(ok),
            "uncalled_names": [],
        },
        "mechanism_coverage": {},
    }


def _write_e2e_shard(d: Path, records: list[dict[str, Any]], passed: int) -> None:
    d.mkdir(parents=True, exist_ok=True)
    (d / "results.json").write_text(
        json.dumps(
            {"tool": "pkcs11-check", "kind": "test-run", "summary": {"passed": passed}, "units": []}
        )
        + "\n",
        encoding="utf-8",
    )
    (d / "report.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in records), encoding="utf-8"
    )


def test_merge_file_boundary_breaks_hollow_inheritance(tmp_path: Path) -> None:
    """R4 finding 4 through the real merge: an interrupted shard inherits nothing.

    Shard 0 is healthy (SessionStart, 1 C_Sign claim, coverage, SessionFinish);
    shard 1 is interrupted (its first retained record is a test claim, no
    SessionStart, no coverage). The merge knows the file boundary: the 25
    trailing claims must not inherit shard 0's telemetry. Without the boundary
    this reads measured_claims={'C_Sign': 26} plus a false hollow row.
    """
    shard0 = [
        {"$report_type": "SessionStart"},
        *_e2e_claims("C_Sign", 1),
        _e2e_coverage({"C_Sign": 1}, {"C_Sign": 1}),
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    shard1 = _e2e_claims("C_Sign", 25, start=1)
    s0, s1 = tmp_path / "s0", tmp_path / "s1"
    _write_e2e_shard(s0, shard0, 1)
    _write_e2e_shard(s1, shard1, 25)
    out = tmp_path / "merged"
    merge_shard_dirs([s0, s1], out)

    # The merged stream stays a pure concatenation: the boundary travels
    # out-of-band, never as inserted marker lines.
    merged_lines = (out / "report.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(merged_lines) == len(shard0) + len(shard1)

    coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    fc = coverage["function_coverage"]
    assert fc["ok_counts"] == {"C_Sign": 1}
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 1}
    quality = json.loads((out / "quality.json").read_text(encoding="utf-8"))
    assert quality["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in quality["data_quality_warnings"])


def test_merge_second_shard_session_rearms_measurement(tmp_path: Path) -> None:
    """R4 finding 4 through the real merge: a measuring second shard still flags."""
    shard0 = [
        {"$report_type": "SessionStart"},
        *_e2e_claims("C_Sign", 1),
        _e2e_coverage({"C_Sign": 1}, {"C_Sign": 1}),
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    shard1 = [
        {"$report_type": "SessionStart"},
        *_e2e_claims("C_Sign", 25, start=1),
        _e2e_coverage({}, {}),
    ]
    s0, s1 = tmp_path / "s0", tmp_path / "s1"
    _write_e2e_shard(s0, shard0, 1)
    _write_e2e_shard(s1, shard1, 25)
    out = tmp_path / "merged"
    merge_shard_dirs([s0, s1], out)

    coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    fc = coverage["function_coverage"]
    assert fc["ok_counts_measured_claims"] == {"C_Sign": 26}
    quality = json.loads((out / "quality.json").read_text(encoding="utf-8"))
    hollow = quality["hollow_coverage"]
    assert len(hollow) == 1
    assert hollow[0]["operation"] == "C_Sign"
    assert hollow[0]["claimed_passes"] == 26
    assert hollow[0]["productive_ok"] == 1
    assert any("HOLLOW COVERAGE" in w for w in quality["data_quality_warnings"])


_E2E_TRACE = [{"fn": "C_Sign", "rv": 6}]


def _e2e_promotable_pair() -> list[dict[str, Any]]:
    """Failed call + teardown carrying the trace promotion copies onto it."""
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
            "user_properties": [["pkcs11_rv_trace", _E2E_TRACE]],
        },
    ]


def _write_e2e_shard_raw(d: Path, raw_lines: list[bytes], passed: int) -> None:
    d.mkdir(parents=True, exist_ok=True)
    (d / "results.json").write_text(
        json.dumps(
            {"tool": "pkcs11-check", "kind": "test-run", "summary": {"passed": passed}, "units": []}
        )
        + "\n",
        encoding="utf-8",
    )
    (d / "report.jsonl").write_bytes(b"".join(raw_lines))


def _e2e_line(record: dict[str, Any]) -> bytes:
    return (json.dumps(record) + "\n").encode("utf-8")


def test_merge_promotion_keeps_damaged_boundary_split(tmp_path: Path) -> None:
    """R5 finding 1 through the real merge: promotion must not erase the split.

    Shard 0 holds one measured C_Sign claim, a DAMAGED SessionStart line, then
    25 further claims; shard 1 carries a promotable trace pair, so the merge
    rewrites the concatenated stream. The rewrite drops the damaged line: the
    split must survive out-of-band, or the 25 claims inherit the earlier
    measurement (measured_claims={'C_Sign': 26} plus a false hollow row).
    """
    damaged = b'{"$report_type": "SessionStart"\n'
    shard0_raw = [
        _e2e_line({"$report_type": "SessionStart"}),
        _e2e_line(_e2e_claims("C_Sign", 1)[0]),
        _e2e_line(_e2e_coverage({"C_Sign": 1}, {"C_Sign": 1})),
        damaged,
        *(_e2e_line(r) for r in _e2e_claims("C_Sign", 25, start=1)),
    ]
    s0, s1 = tmp_path / "s0", tmp_path / "s1"
    _write_e2e_shard_raw(s0, shard0_raw, 26)
    _write_e2e_shard(s1, _e2e_promotable_pair(), 1)
    out = tmp_path / "merged"
    merge_shard_dirs([s0, s1], out)

    merged_bytes = (out / "report.jsonl").read_bytes()
    # Promotion really rewrote the stream (the trace landed on the failed call).
    merged_records = [json.loads(line) for line in merged_bytes.decode("utf-8").splitlines()]
    failed = next(
        r
        for r in merged_records
        if r.get("nodeid") == "test_ops.py::test_promoted" and r.get("when") == "call"
    )
    assert ["pkcs11_rv_trace", _E2E_TRACE] in failed["user_properties"]
    assert damaged not in merged_bytes

    coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 1}
    quality = json.loads((out / "quality.json").read_text(encoding="utf-8"))
    assert quality["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in quality["data_quality_warnings"])


def test_merge_boundary_counts_copied_content_not_live_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R5 finding 2 through the real merge: boundaries come from the copy pass.

    The first shard file grows after concatenation (simulated at the
    promotion seam, which runs between the copy and the coverage read). The
    boundary must stay at the copied position (4), not move to the live
    file's new record count (29), or shard 1's claims inherit again.
    """
    shard0 = [
        {"$report_type": "SessionStart"},
        *_e2e_claims("C_Sign", 1),
        _e2e_coverage({"C_Sign": 1}, {"C_Sign": 1}),
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    shard1 = _e2e_claims("C_Sign", 25, start=1)
    s0, s1 = tmp_path / "s0", tmp_path / "s1"
    _write_e2e_shard(s0, shard0, 1)
    _write_e2e_shard(s1, shard1, 25)

    grown = b"".join(_e2e_line(r) for r in _e2e_claims("C_Sign", 25, start=100))
    original_promote = merge_mod._promote_rv_traces_to_outcome_reports

    def _grow_first_shard(jsonl_path: Path, *, shard_boundaries: Any = frozenset()) -> Any:
        result = original_promote(jsonl_path, shard_boundaries=shard_boundaries)
        with (s0 / "report.jsonl").open("ab") as fh:
            fh.write(grown)
        return result

    monkeypatch.setattr(merge_mod, "_promote_rv_traces_to_outcome_reports", _grow_first_shard)

    out = tmp_path / "merged"
    merge_shard_dirs([s0, s1], out)

    coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 1}
    quality = json.loads((out / "quality.json").read_text(encoding="utf-8"))
    assert quality["hollow_coverage"] == []
    assert not any("HOLLOW COVERAGE" in w for w in quality["data_quality_warnings"])


def test_merge_empty_shard_contributes_no_boundary(tmp_path: Path) -> None:
    """R5 stable-input control: an empty first shard changes nothing."""
    shard1 = [
        {"$report_type": "SessionStart"},
        *_e2e_claims("C_Sign", 25),
        _e2e_coverage({}, {}),
    ]
    s0, s1 = tmp_path / "s0", tmp_path / "s1"
    _write_e2e_shard_raw(s0, [], 0)
    _write_e2e_shard(s1, shard1, 25)
    out = tmp_path / "merged"
    merge_shard_dirs([s0, s1], out)

    assert (out / "report.jsonl").read_bytes() == (s1 / "report.jsonl").read_bytes()
    coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 25}
    quality = json.loads((out / "quality.json").read_text(encoding="utf-8"))
    assert len(quality["hollow_coverage"]) == 1


def test_merge_garbage_without_promotion_stays_byte_identical(tmp_path: Path) -> None:
    """R5 stable-input control: no promotion, no rewrite, garbage split intact."""
    raw = [
        _e2e_line({"$report_type": "SessionStart"}),
        _e2e_line(_e2e_claims("C_Sign", 1)[0]),
        _e2e_line(_e2e_coverage({"C_Sign": 1}, {"C_Sign": 1})),
        b"{garbage line\n",
        *(_e2e_line(r) for r in _e2e_claims("C_Sign", 25, start=1)),
    ]
    s0 = tmp_path / "s0"
    _write_e2e_shard_raw(s0, raw, 26)
    out = tmp_path / "merged"
    merge_shard_dirs([s0], out)

    assert (out / "report.jsonl").read_bytes() == b"".join(raw)
    coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 1}
    quality = json.loads((out / "quality.json").read_text(encoding="utf-8"))
    assert quality["hollow_coverage"] == []


def test_merge_no_trailing_newline_guard_keeps_boundary(tmp_path: Path) -> None:
    """R5 stable-input control: the between-files newline guard keeps counts aligned."""
    shard0_lines = [
        _e2e_line({"$report_type": "SessionStart"}),
        _e2e_line(_e2e_claims("C_Sign", 1)[0]),
        _e2e_line(_e2e_coverage({"C_Sign": 1}, {"C_Sign": 1})),
        _e2e_line({"$report_type": "SessionFinish", "exitstatus": 0}),
    ]
    shard0_bytes = b"".join(shard0_lines).rstrip(b"\n")
    shard1_bytes = b"".join(_e2e_line(r) for r in _e2e_claims("C_Sign", 25, start=1))
    s0, s1 = tmp_path / "s0", tmp_path / "s1"
    _write_e2e_shard_raw(s0, [shard0_bytes], 1)
    _write_e2e_shard_raw(s1, [shard1_bytes], 25)
    out = tmp_path / "merged"
    merge_shard_dirs([s0, s1], out)

    assert (out / "report.jsonl").read_bytes() == shard0_bytes + b"\n" + shard1_bytes
    coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["function_coverage"]["ok_counts_measured_claims"] == {"C_Sign": 1}
    quality = json.loads((out / "quality.json").read_text(encoding="utf-8"))
    assert quality["hollow_coverage"] == []
