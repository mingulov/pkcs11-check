"""Tests for pkcs11_check.report.health - header health/coverage summary lines."""

from __future__ import annotations

from typing import Any

from pkcs11_check.report.health import (
    coverage_funnel,
    fail_severity_counts,
    health_lines,
    incomplete_banner,
    outcome_counts,
)


def _g(reason: str, outcome: str, severity: str, count: int) -> dict[str, Any]:
    return {"reason": reason, "outcome": outcome, "severity": severity, "count": count}


GROUPS = [
    _g("accepted_invalid", "fail", "CRITICAL", 2),
    _g("self_contradiction", "fail", "HIGH", 3),
    _g("crash", "fail", "HIGH", 7),
    _g("not_operational", "xfail", "INFO", 50),
    _g("unclassified", "fail", "HIGH", 11),
]


def test_fail_severity_counts_includes_unclassified_but_excludes_crash() -> None:
    assert fail_severity_counts(GROUPS) == {"CRITICAL": 2, "HIGH": 14, "MEDIUM": 0, "LOW": 0}


def test_outcome_counts_partitions_findings() -> None:
    assert outcome_counts(GROUPS) == {
        "fail": 16,
        "crash": 7,
        "xfail": 50,
        "unclassified": 11,
        "harness_error": 0,
    }


def test_harness_error_is_never_counted_against_the_provider() -> None:
    """A pkcs11-check defect must not inflate any provider count (GH #9/#11)."""
    groups = [*GROUPS, _g("harness_error", "fail", "HIGH", 4)]

    counts = outcome_counts(groups)
    assert counts["harness_error"] == 4
    assert counts["fail"] == 16, "harness error leaked into the provider fail count"
    assert counts["crash"] == 7

    severities = fail_severity_counts(groups)
    assert severities["HIGH"] == 14, "harness error leaked into the scored severities"


def test_health_first_line_content() -> None:
    lines = health_lines({"passed": 100, "total": 200}, None, GROUPS)
    assert len(lines) == 2
    assert lines[0] == "passed 100/200 (50%)"
    line = lines[1]
    assert line.startswith("records, also in brackets below (a test can have several): fail")
    assert "fail 16 (CRITICAL 2" in line
    assert "HIGH 14)" in line
    assert "crash 7" in line
    assert "deviations 50" in line
    assert "unclassified 11 (no reason code)" in line


def test_health_counts_tests_as_the_results_do() -> None:
    """The records of the groups are other numbers and never stand for tests."""
    summary = {"passed": 100, "failed": 5, "skipped": 70, "xfailed": 9, "xpassed": 0}
    summary |= {"error": 0, "crashed": 2, "timeout": 1, "crash_limited": 13, "total": 200}
    tests, records = health_lines({**summary, "child_crash": 3, "child_timeout": 0}, None, GROUPS)
    assert tests == (
        "passed 100/200 (50%) · failed 5 · crashed 2 · timeout 1 · deviations 9 · skipped 70"
        " · not run after crashes 13 · crashed child processes of tests 3"
    )
    assert "fail 16" in records


def test_health_shows_zero_failures_only_if_the_results_say_so() -> None:
    assert "failed" not in health_lines({"passed": 1, "total": 2}, None, GROUPS)[0]
    summary = {"passed": 2, "failed": 0, "crashed": 0, "xfailed": 0, "skipped": 0, "total": 2}
    line = health_lines(summary, None, [])[0]
    assert line == "passed 2/2 (100%) · failed 0 · crashed 0 · deviations 0 · skipped 0"


def test_health_omits_unclassified_when_zero() -> None:
    groups = [_g("accepted_invalid", "fail", "CRITICAL", 1)]
    line = health_lines({"passed": 1, "total": 2}, None, groups)[1]
    assert "unclassified" not in line


def test_health_includes_error_when_nonzero() -> None:
    line = health_lines({"passed": 1, "total": 2, "error": 4}, None, [])[0]
    assert "error 4" in line


def test_health_includes_harness_error_when_nonzero() -> None:
    """F-035: the computed harness subtotal is visible in the header, and the
    header states it is not part of the provider fail total."""
    groups = [*GROUPS, _g("harness_error", "fail", "HIGH", 4)]
    line = health_lines({"passed": 100, "total": 200}, None, groups)[1]
    assert "errors of pkcs11-check 4 (not of the module)" in line
    assert "fail 16 (CRITICAL 2" in line


def test_health_omits_harness_error_when_zero() -> None:
    line = health_lines({"passed": 100, "total": 200}, None, GROUPS)[1]
    assert "harness" not in line


def test_health_zero_total_does_not_divide_by_zero() -> None:
    line = health_lines({"passed": 0, "total": 0}, None, [])[0]
    assert line.startswith("passed 0/0 (0%)")


def test_health_says_that_the_totals_are_unknown_without_results() -> None:
    tests, records = health_lines({}, None, GROUPS)
    assert tests == "passed unknown (give --results-json)"
    assert "crash 7 or more" in records
    # A gap that was found in the report log adds a summary without totals.
    assert health_lines({"incomplete": True}, None, [])[0].startswith("passed unknown")


def test_coverage_funnel_says_that_one_mechanism_has_two_names() -> None:
    names = ["CKM_AES_ECB", "CKM_ECDSA_KEY_PAIR_GEN", "CKM_EC_KEY_PAIR_GEN", "0x80000001"]
    funnel = coverage_funnel(
        {"mechanism_coverage": {"advertised_names": names, "invoked_names": names[:1]}}
    )
    assert funnel == "mechanisms advertised 4 names for 3 mechanisms -> invoked 1"


def test_coverage_funnel_mechanism_and_function() -> None:
    cov = {
        "mechanism_coverage": {
            "advertised_names": ["A", "B", "C"],
            "invoked": 5,
            "accepted_names": ["A", "B"],
            "rejected_cleanly_names": ["C"],
        },
        "function_coverage": {"called": 60, "available": 68},
    }
    funnel = coverage_funnel(cov)
    assert funnel is not None
    assert "advertised 3" in funnel
    assert "invoked 5" in funnel
    assert "accepted 2" in funnel
    assert "rejected 1" in funnel
    assert "functions 60/68" in funnel


def test_coverage_funnel_invoked_clamped_to_advertised() -> None:
    # invoked_names may include mechanisms the harness probed that the module never
    # advertised (e.g. CKM_HASH_ML_DSA_* on the real softhsm2 round); the funnel is
    # "of advertised" so invoked must not exceed advertised (it read 88 > 84). The
    # undeclared-probed extras are surfaced separately, not folded in.
    cov = {
        "mechanism_coverage": {
            "advertised_names": ["A", "B", "C"],
            "invoked_names": ["A", "B", "X", "Y"],  # 2 advertised + 2 not advertised
            "accepted_names": ["A"],
            "rejected_cleanly_names": ["B"],
        }
    }
    funnel = coverage_funnel(cov)
    assert funnel is not None
    assert "advertised 3 -> invoked 2" in funnel, funnel  # 2, not 4 - monotonic
    assert "+2 invoked not advertised" in funnel, funnel


def test_coverage_funnel_none_when_absent() -> None:
    assert coverage_funnel(None) is None
    assert coverage_funnel({}) is None


def test_health_lines_appends_funnel() -> None:
    cov = {
        "mechanism_coverage": {
            "advertised_names": ["A"],
            "invoked": 1,
            "accepted_names": ["A"],
            "rejected_cleanly_names": [],
        }
    }
    lines = health_lines({"passed": 1, "total": 2}, cov, [])
    assert len(lines) == 3
    assert "advertised 1" in lines[2]


def test_incomplete_banner_none_when_complete() -> None:
    assert incomplete_banner({"incomplete": False}, []) is None


def test_incomplete_banner_names_abandoned_unit() -> None:
    summary = {"incomplete": True, "crash_limited": 62, "timeout": 2}
    units = [
        {
            "target": "/app/src/pkcs11_check/testcases/wycheproof/test_wycheproof_hkdf.py",
            "status": "timeout",
            "duration_s": 1017.3,
            "counts": {"crash_limited": 62, "timeout": 2},
        },
        {"target": "x/test_ok.py", "status": "passed", "counts": {}},
    ]
    banner = incomplete_banner(summary, units)
    assert banner is not None
    assert "INCOMPLETE" in banner
    assert "test_wycheproof_hkdf.py" in banner
    assert "62" in banner
    assert "1017s" in banner


def test_incomplete_banner_describes_watchdog_unit_timeout_without_test_timeout() -> None:
    summary = {"incomplete": True, "crash_limited": 0, "timeout": 0}
    units = [
        {
            "target": "test_wycheproof_ecdsa.py",
            "status": "timeout",
            "duration_s": 5400.1,
            "counts": {},
        }
    ]

    banner = incomplete_banner(summary, units)

    assert banner is not None
    assert "1 unit timed out" in banner
    assert "crash limit" not in banner


def test_incomplete_banner_keeps_status_only_timeout_beside_test_timeouts() -> None:
    summary = {"incomplete": True, "crash_limited": 0, "timeout": 2}
    units = [
        {
            "target": "test_with_attributed_timeout.py",
            "status": "timeout",
            "duration_s": 180.0,
            "counts": {"timeout": 2},
        },
        {
            "target": "test_watchdog_only.py",
            "status": "timeout",
            "duration_s": 5400.1,
            "counts": {"timeout": 0},
        },
    ]

    banner = incomplete_banner(summary, units)

    assert banner is not None
    assert "2 timed out" in banner
    assert "1 unit timed out" in banner
