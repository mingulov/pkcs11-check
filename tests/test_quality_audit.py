"""Tests for the quality audit analysis core."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.quality_audit import (
    build_quality_audit,
    classify_skip_reason,
    compare_mechanism_coverage_states,
)
from tests._plain_cli_runner import PlainCliRunner


def test_classify_skip_reason_falls_back_to_unknown() -> None:
    assert classify_skip_reason("something unexpected happened") == "unknown"


def test_classify_skip_reason_is_conservative_for_ambiguous_import_decode_failures() -> None:
    assert (
        classify_skip_reason("Cannot import Ed25519 public key: Unexpected CK_RV 0x00000030")
        == "unknown"
    )
    assert classify_skip_reason("Cannot decode asn XDH vector: ValueError") == "unknown"


def test_classify_skip_reason_treats_cts_variant_selection_as_framework_constraint() -> None:
    assert (
        classify_skip_reason(
            "CKM_AES_CTS variant detection failed; test_cts_detect reports the provider finding"
        )
        == "framework_constraint"
    )


def test_classify_skip_reason_treats_cts_reporter_sibling_skip_as_framework_constraint() -> None:
    assert (
        classify_skip_reason("CKM_AES_CTS detection reporter is retained by the selected CTS item")
        == "framework_constraint"
    )
    assert (
        classify_skip_reason("Module implements CS1, skipping CS3 vectors")
        == "framework_constraint"
    )


def test_build_quality_audit_results_only_degrades_gracefully() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {
            "passed": 1,
            "failed": 1,
            "skipped": 2,
            "xfailed": 0,
            "xpassed": 0,
            "error": 0,
            "total": 4,
        },
        "units": [
            {
                "target": "src/pkcs11_check/testcases/test_demo.py",
                "status": "failed",
                "counts": {
                    "passed": 1,
                    "failed": 1,
                    "skipped": 2,
                    "xfailed": 0,
                    "xpassed": 0,
                    "error": 0,
                },
                "tests": [
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_flaky",
                        "outcome": "skipped",
                        "longrepr": "Skipped: CKM_AES_CBC not supported",
                    },
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_flaky",
                        "outcome": "passed",
                    },
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_never_passed",
                        "outcome": "skipped",
                        "longrepr": "Skipped: No --p11-module specified",
                    },
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_fails",
                        "outcome": "failed",
                        "longrepr": "AssertionError: boom",
                    },
                ],
                "skip_reasons": {
                    "CKM_AES_CBC not supported": 1,
                    "No --p11-module specified": 1,
                },
            }
        ],
    }

    report = build_quality_audit(results=results)

    assert report["schema_version"] == "1"
    assert report["summary"]["passed"] == 1
    assert report["summary"]["failed"] == 1
    assert report["summary"]["skipped"] == 2
    assert report["never_passed_nodeids"] == [
        "src/pkcs11_check/testcases/test_demo.py::test_fails",
        "src/pkcs11_check/testcases/test_demo.py::test_never_passed",
    ]
    assert any(
        finding["category"] == "missing_capability"
        and finding["reason"] == "CKM_AES_CBC not supported"
        for finding in report["framework_skip_candidates"]
    )
    assert any(
        finding["category"] == "framework_constraint"
        and finding["reason"] == "No --p11-module specified"
        for finding in report["framework_skip_candidates"]
    )
    assert any("coverage" in warning.lower() for warning in report["data_quality_warnings"])


def test_build_quality_audit_uses_coverage_for_mechanism_findings() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 0, "failed": 0, "skipped": 0, "xfailed": 0, "xpassed": 0, "error": 0},
        "units": [],
    }
    coverage = {
        "function_coverage": {
            "available": 1,
            "called": 1,
            "called_names": ["C_Encrypt"],
            "called_counts": {"C_Encrypt": 1},
            "bootstrap_counts": {},
            "uncalled_names": [],
        },
        "mechanism_coverage": {
            "available": 2,
            "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
            "invoked": 1,
            "invoked_names": ["CKM_AES_CBC"],
            "invoked_counts": {"CKM_AES_CBC": 1},
            "not_invoked": 1,
            "not_invoked_names": ["CKM_AES_GCM"],
            "invoked_detail": ["encrypt_roundtrip"],
            "invoked_detail_counts": {"encrypt_roundtrip": 1},
        },
    }

    report = build_quality_audit(results=results, coverage=coverage)

    assert any(
        finding["mechanism"] == "CKM_AES_GCM" and finding["status"] == "not_invoked"
        for finding in report["mechanism_findings"]
    )
    assert report["selection_findings"] == []
    assert "selection telemetry not provided" in report["data_quality_warnings"]


def test_mechanism_findings_dedup_bare_and_prefixed_names() -> None:
    """Real SelectionReports emit BARE mechanism names (AES_CBC) while coverage emits
    CKM_-prefixed (CKM_AES_CBC). Without normalization the same mechanism splits into
    two findings: a phantom 'selected_but_not_invoked' twin of an accepted mechanism,
    which is why mechanism_findings looked untrustworthy. One merged record per mech."""
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 0, "failed": 0, "skipped": 0, "xfailed": 0, "xpassed": 0, "error": 0},
        "units": [],
    }
    coverage = {
        "mechanism_coverage": {
            "available": 1,
            "available_names": ["CKM_AES_CBC"],
            "invoked": 1,
            "invoked_names": ["CKM_AES_CBC"],
            "invoked_counts": {"CKM_AES_CBC": 1},
            "accepted_names": ["CKM_AES_CBC"],
            "not_invoked": 0,
            "not_invoked_names": [],
        },
    }
    selection_record = {
        "$report_type": "SelectionReport",
        "selection_coverage": {
            "encrypt_roundtrip": {
                "selected_mechanisms": ["AES_CBC"],  # BARE, as real reports emit
                "rejected_mechanisms": [],
                "rejected_reason_counts": {},
            }
        },
    }

    report = build_quality_audit(
        results=results, coverage=coverage, report_log_records=[selection_record]
    )
    names = [f["mechanism"] for f in report["mechanism_findings"]]
    assert names.count("CKM_AES_CBC") == 1, names
    assert "AES_CBC" not in names, f"phantom bare twin not merged: {names}"
    rec = next(f for f in report["mechanism_findings"] if f["mechanism"] == "CKM_AES_CBC")
    assert rec["accepted"] and rec["selected"], rec  # telemetry from both sources merged
    assert rec["status"] == "accepted", rec["status"]  # not the phantom selected_but_not_invoked


def test_build_quality_audit_reports_mechanism_coverage_states() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 0, "failed": 0, "skipped": 0, "xfailed": 0, "xpassed": 0, "error": 0},
        "units": [],
    }
    coverage = {
        "mechanism_coverage": {
            "available": 7,
            "available_names": [
                "CKM_AES_CBC",
                "CKM_AES_GCM",
                "CKM_AES_XTS",
                "CKM_EDDSA",
                "CKM_HKDF_DERIVE",
                "CKM_ML_DSA",
                "CKM_SHA256_HMAC",
            ],
            "advertised_names": [
                "CKM_AES_CBC",
                "CKM_AES_GCM",
                "CKM_AES_XTS",
                "CKM_EDDSA",
                "CKM_HKDF_DERIVE",
                "CKM_ML_DSA",
                "CKM_SHA256_HMAC",
            ],
            "selected_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
            "selection_rejected_names": ["CKM_AES_XTS"],
            "attempted_names": ["CKM_AES_CBC", "CKM_AES_GCM", "CKM_SHA256_HMAC"],
            "invoked": 3,
            "invoked_names": ["CKM_AES_CBC", "CKM_AES_GCM", "CKM_SHA256_HMAC"],
            "invoked_counts": {"CKM_AES_CBC": 1, "CKM_AES_GCM": 1, "CKM_SHA256_HMAC": 1},
            "not_invoked": 4,
            "not_invoked_names": ["CKM_AES_XTS", "CKM_EDDSA", "CKM_HKDF_DERIVE", "CKM_ML_DSA"],
            "accepted_names": ["CKM_AES_CBC"],
            "rejected_cleanly_names": ["CKM_AES_GCM"],
            "skipped_by_capability_names": ["CKM_EDDSA"],
            "crashed_names": ["CKM_HKDF_DERIVE"],
            "timeout_names": ["CKM_ML_DSA"],
        },
    }

    report = build_quality_audit(results=results, coverage=coverage)

    findings = {finding["mechanism"]: finding for finding in report["mechanism_findings"]}
    assert findings["CKM_AES_CBC"]["status"] == "accepted"
    assert findings["CKM_AES_CBC"]["telemetry_states"] == [
        "advertised",
        "selected",
        "attempted",
        "invoked",
        "accepted",
    ]
    assert findings["CKM_AES_GCM"]["status"] == "rejected_cleanly"
    assert "rejected_cleanly" in findings["CKM_AES_GCM"]["telemetry_states"]
    assert findings["CKM_AES_XTS"]["status"] == "selection_rejected"
    assert findings["CKM_EDDSA"]["status"] == "skipped_by_capability"
    assert findings["CKM_HKDF_DERIVE"]["status"] == "crashed"
    assert findings["CKM_ML_DSA"]["status"] == "timeout"
    assert findings["CKM_SHA256_HMAC"]["status"] == "attempted"


def test_compare_mechanism_coverage_states_reports_losses() -> None:
    baseline = {
        "mechanism_coverage": {
            "advertised_names": ["CKM_AES_CBC", "CKM_AES_GCM", "CKM_SHA256_HMAC"],
            "accepted_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
            "attempted_names": ["CKM_AES_CBC", "CKM_AES_GCM", "CKM_SHA256_HMAC"],
            "rejected_cleanly_names": ["CKM_AES_XTS"],
            "skipped_by_capability_names": ["CKM_EDDSA"],
        },
    }
    candidate = {
        "mechanism_coverage": {
            "advertised_names": ["CKM_AES_CBC", "CKM_SHA256_HMAC"],
            "accepted_names": ["CKM_AES_CBC"],
            "attempted_names": ["CKM_AES_CBC", "CKM_SHA256_HMAC"],
            "rejected_cleanly_names": [],
            "skipped_by_capability_names": ["CKM_EDDSA"],
        },
    }

    comparison = compare_mechanism_coverage_states(baseline, candidate)

    assert comparison["has_loss"] is True
    assert comparison["lost_by_state"] == {
        "advertised": ["CKM_AES_GCM"],
        "accepted": ["CKM_AES_GCM"],
        "attempted": ["CKM_AES_GCM"],
        "rejected_cleanly": ["CKM_AES_XTS"],
    }
    assert comparison["states_compared"] == [
        "advertised",
        "accepted",
        "attempted",
        "rejected_cleanly",
        "skipped_by_capability",
    ]


@pytest.mark.parametrize("side", ["baseline", "candidate"])
@pytest.mark.parametrize(
    "damaged",
    [
        {"mechanism_coverage": {"invoked_names": "CKM_AES_CBC"}},
        {"mechanism_coverage": {"invoked_names": None}},
        {"mechanism_coverage": {"invoked_names": [1]}},
        {"mechanism_coverage": ["CKM_AES_CBC"]},
    ],
)
def test_compare_coverage_refuses_a_state_that_is_no_list_of_names(
    tmp_path: Path, side: str, damaged: dict[str, Any]
) -> None:
    good = {"mechanism_coverage": {"invoked_names": []}}
    paths = []
    for name in ("baseline", "candidate"):
        path = tmp_path / f"{name}.json"
        path.write_text(
            json.dumps({"coverage": damaged if name == side else good}), encoding="utf-8"
        )
        paths.append(str(path))

    result = PlainCliRunner().invoke(app, ["compare-coverage", *paths, "--fail-on-loss"])

    assert result.exit_code == 2, result.output
    assert "cannot compare" in result.output


def test_compare_mechanism_coverage_states_skips_missing_baseline_states() -> None:
    baseline = {"mechanism_coverage": {"invoked_names": ["CKM_AES_CBC"]}}
    candidate = {"mechanism_coverage": {}}

    comparison = compare_mechanism_coverage_states(baseline, candidate)

    assert comparison["has_loss"] is True
    assert comparison["lost_by_state"] == {"invoked": ["CKM_AES_CBC"]}
    assert "accepted" not in comparison["states_compared"]


def test_build_quality_audit_selection_report_enables_selected_but_not_invoked() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 0, "failed": 0, "skipped": 0, "xfailed": 0, "xpassed": 0, "error": 0},
        "units": [],
    }
    coverage = {
        "mechanism_coverage": {
            "available": 2,
            "available_names": ["CKM_AES_CBC", "CKM_AES_GCM"],
            "invoked": 1,
            "invoked_names": ["CKM_AES_CBC"],
            "invoked_counts": {"CKM_AES_CBC": 1},
            "not_invoked": 1,
            "not_invoked_names": ["CKM_AES_GCM"],
            "invoked_detail": ["encrypt_roundtrip"],
            "invoked_detail_counts": {"encrypt_roundtrip": 1},
        },
    }
    selection_record = {
        "$report_type": "SelectionReport",
        "selection_coverage": {
            "encrypt_roundtrip": {
                "selected_mechanisms": ["CKM_AES_CBC", "CKM_AES_GCM"],
                "rejected_mechanisms": ["CKM_AES_XTS"],
                "rejected_reason_counts": {"unsupported_multi_part": 2},
            }
        },
    }

    report = build_quality_audit(
        results=results,
        coverage=coverage,
        report_log_records=[selection_record],
    )

    assert report["selection_findings"]
    finding = report["selection_findings"][0]
    assert finding["scenario"] == "encrypt_roundtrip"
    assert finding["selected_but_not_invoked"] == ["CKM_AES_GCM"]
    assert finding["rejected_reason_categories"] == {"framework_constraint": 2}


def test_build_quality_audit_merges_selection_reports_by_scenario() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 0, "failed": 0, "skipped": 0, "xfailed": 0, "xpassed": 0, "error": 0},
        "units": [],
    }
    coverage = {
        "mechanism_coverage": {
            "available": 4,
            "available_names": [
                "CKM_AES_CBC",
                "CKM_AES_GCM",
                "CKM_AES_CMAC",
                "CKM_AES_XTS",
            ],
            "invoked": 1,
            "invoked_names": ["CKM_AES_CBC"],
            "invoked_counts": {"CKM_AES_CBC": 1},
            "not_invoked": 3,
            "not_invoked_names": ["CKM_AES_CMAC", "CKM_AES_GCM", "CKM_AES_XTS"],
            "invoked_detail": ["encrypt_roundtrip"],
            "invoked_detail_counts": {"encrypt_roundtrip": 1},
        },
    }
    report_records = [
        {
            "$report_type": "SelectionReport",
            "selection_coverage": {
                "encrypt_roundtrip": {
                    "selected_mechanisms": ["CKM_AES_CBC"],
                    "rejected_mechanisms": ["CKM_AES_XTS"],
                    "rejected_reason_counts": {"unsupported_multi_part": 1},
                }
            },
        },
        {
            "$report_type": "SelectionReport",
            "selection_coverage": {
                "encrypt_roundtrip": {
                    "selected_mechanisms": ["CKM_AES_GCM"],
                    "rejected_mechanisms": ["CKM_AES_CMAC", "CKM_AES_XTS"],
                    "rejected_reason_counts": {
                        "unsupported_multi_part": 2,
                        "not_implemented": 1,
                    },
                }
            },
        },
    ]

    report = build_quality_audit(
        results=results,
        coverage=coverage,
        report_log_records=report_records,
    )

    assert report["summary"]["selection_scenarios"] == 1
    assert len(report["selection_findings"]) == 1

    finding = report["selection_findings"][0]
    assert finding["scenario"] == "encrypt_roundtrip"
    assert finding["selected_mechanisms"] == ["CKM_AES_CBC", "CKM_AES_GCM"]
    assert finding["rejected_mechanisms"] == ["CKM_AES_CMAC", "CKM_AES_XTS"]
    assert finding["selected_but_not_invoked"] == ["CKM_AES_GCM"]
    assert finding["rejected_reason_counts"] == {
        "not_implemented": 1,
        "unsupported_multi_part": 3,
    }
    assert finding["rejected_reason_categories"] == {
        "framework_constraint": 3,
        "not_implemented": 1,
    }
    mechanism_findings = {finding["mechanism"]: finding for finding in report["mechanism_findings"]}
    expected_mechanism_findings = {
        "CKM_AES_CBC": {
            "mechanism": "CKM_AES_CBC",
            "status": "invoked",
            "selected_in_scenarios": ["encrypt_roundtrip"],
            "available": True,
            "invoked": True,
        },
        "CKM_AES_CMAC": {
            "mechanism": "CKM_AES_CMAC",
            "status": "not_invoked",
            "selected_in_scenarios": [],
            "available": True,
            "invoked": False,
        },
        "CKM_AES_GCM": {
            "mechanism": "CKM_AES_GCM",
            "status": "selected_but_not_invoked",
            "selected_in_scenarios": ["encrypt_roundtrip"],
            "available": True,
            "invoked": False,
        },
        "CKM_AES_XTS": {
            "mechanism": "CKM_AES_XTS",
            "status": "not_invoked",
            "selected_in_scenarios": [],
            "available": True,
            "invoked": False,
        },
    }
    for mechanism, expected in expected_mechanism_findings.items():
        assert {key: mechanism_findings[mechanism][key] for key in expected} == expected


def test_build_quality_audit_classifies_input_constraint_rejections() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 0, "failed": 0, "skipped": 0, "xfailed": 0, "xpassed": 0, "error": 0},
        "units": [],
    }
    coverage = {
        "mechanism_coverage": {
            "available": 1,
            "available_names": ["CKM_AES_KEY_WRAP"],
            "invoked": 0,
            "invoked_names": [],
            "invoked_counts": {},
            "not_invoked": 1,
            "not_invoked_names": ["CKM_AES_KEY_WRAP"],
            "invoked_detail": ["encrypt_roundtrip"],
            "invoked_detail_counts": {"encrypt_roundtrip": 1},
        },
    }
    selection_record = {
        "$report_type": "SelectionReport",
        "selection_coverage": {
            "encrypt_roundtrip": {
                "selected_mechanisms": [],
                "rejected_mechanisms": ["CKM_AES_KEY_WRAP"],
                "rejected_reason_counts": {"unsupported_input_constraint": 1},
            }
        },
    }

    report = build_quality_audit(
        results=results,
        coverage=coverage,
        report_log_records=[selection_record],
    )

    assert report["selection_findings"][0]["rejected_reason_categories"] == {
        "framework_constraint": 1
    }


def test_build_quality_audit_includes_teardown_only_failure() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 0, "failed": 0, "skipped": 0, "xfailed": 0, "xpassed": 0, "error": 0},
        "units": [],
    }
    report_records = [
        {
            "$report_type": "TestReport",
            "nodeid": "src/pkcs11_check/testcases/test_cleanup.py::test_teardown",
            "when": "teardown",
            "outcome": "failed",
            "longrepr": "AssertionError: teardown failed",
        }
    ]

    report = build_quality_audit(results=results, report_log_records=report_records)

    assert report["never_passed_nodeids"] == [
        "src/pkcs11_check/testcases/test_cleanup.py::test_teardown",
    ]


def test_build_quality_audit_dedupes_skip_evidence_across_artifacts() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 0, "failed": 0, "skipped": 1, "xfailed": 0, "xpassed": 0, "error": 0},
        "units": [
            {
                "target": "src/pkcs11_check/testcases/test_demo.py",
                "status": "passed",
                "counts": {
                    "passed": 0,
                    "failed": 0,
                    "skipped": 1,
                    "xfailed": 0,
                    "xpassed": 0,
                    "error": 0,
                },
                "tests": [
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_skip",
                        "outcome": "skipped",
                        "longrepr": "Skipped: CKM_AES_CBC not supported",
                    }
                ],
                "skip_reasons": {
                    "CKM_AES_CBC not supported": 1,
                },
            }
        ],
    }
    report_records = [
        {
            "$report_type": "TestReport",
            "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_skip",
            "when": "call",
            "outcome": "skipped",
            "longrepr": "Skipped: CKM_AES_CBC not supported",
        }
    ]

    report = build_quality_audit(results=results, report_log_records=report_records)

    candidates = [
        finding
        for finding in report["framework_skip_candidates"]
        if finding["reason"] == "CKM_AES_CBC not supported"
    ]
    assert len(candidates) == 1
    assert candidates[0]["count"] == 1
    assert candidates[0]["category"] == "missing_capability"


def test_build_quality_audit_keeps_distinct_aggregated_skip_reasons_for_same_unit() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 0, "failed": 0, "skipped": 2, "xfailed": 0, "xpassed": 0, "error": 0},
        "units": [
            {
                "target": "src/pkcs11_check/testcases/test_demo.py",
                "status": "passed",
                "counts": {
                    "passed": 0,
                    "failed": 0,
                    "skipped": 2,
                    "xfailed": 0,
                    "xpassed": 0,
                    "error": 0,
                },
                "tests": [
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_skip",
                        "outcome": "skipped",
                        "longrepr": "Skipped: CKM_AES_CBC not supported",
                    }
                ],
                "skip_reasons": {
                    "CKM_AES_CBC not supported": 1,
                    "No mechanism catalog": 1,
                },
            }
        ],
    }

    report = build_quality_audit(results=results)

    by_reason = {finding["reason"]: finding for finding in report["framework_skip_candidates"]}
    assert by_reason["CKM_AES_CBC not supported"]["count"] == 1
    assert by_reason["No mechanism catalog"]["count"] == 1
    assert by_reason["No mechanism catalog"]["category"] == "framework_constraint"


def test_build_quality_audit_counts_multi_phase_failure_once_in_summary() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 0, "failed": 0, "skipped": 0, "xfailed": 0, "xpassed": 0, "error": 1},
        "units": [],
    }
    report_records = [
        {
            "$report_type": "TestReport",
            "nodeid": "src/pkcs11_check/testcases/test_cleanup.py::test_teardown",
            "when": "call",
            "outcome": "failed",
            "longrepr": "AssertionError: call failed",
        },
        {
            "$report_type": "TestReport",
            "nodeid": "src/pkcs11_check/testcases/test_cleanup.py::test_teardown",
            "when": "teardown",
            "outcome": "failed",
            "longrepr": "AssertionError: teardown failed",
        },
    ]

    report = build_quality_audit(results=results, report_log_records=report_records)

    assert report["summary"]["test_records"] == 1
    assert report["never_passed_nodeids"] == [
        "src/pkcs11_check/testcases/test_cleanup.py::test_teardown",
    ]


def test_build_quality_audit_never_passed_nodeids_are_conservative() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"passed": 1, "failed": 1, "skipped": 1, "xfailed": 0, "xpassed": 0, "error": 0},
        "units": [
            {
                "target": "src/pkcs11_check/testcases/test_demo.py",
                "status": "passed",
                "counts": {
                    "passed": 1,
                    "failed": 1,
                    "skipped": 1,
                    "xfailed": 0,
                    "xpassed": 0,
                    "error": 0,
                },
                "tests": [
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_flaky",
                        "outcome": "skipped",
                        "longrepr": "Skipped: CKM_AES_CBC not supported",
                    },
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_flaky",
                        "outcome": "passed",
                    },
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_failed",
                        "outcome": "failed",
                        "longrepr": "AssertionError: boom",
                    },
                ],
            }
        ],
    }

    report = build_quality_audit(results=results)

    assert report["never_passed_nodeids"] == [
        "src/pkcs11_check/testcases/test_demo.py::test_failed",
    ]


def test_build_quality_audit_understands_crashed_and_timeout_outcomes() -> None:
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "xfailed": 0,
            "xpassed": 0,
            "error": 0,
            "crashed": 1,
            "timeout": 1,
            "total": 2,
        },
        "units": [
            {
                "target": "src/pkcs11_check/testcases/test_demo.py",
                "status": "failed",
                "counts": {
                    "passed": 0,
                    "failed": 0,
                    "skipped": 0,
                    "xfailed": 0,
                    "xpassed": 0,
                    "error": 0,
                    "crashed": 1,
                    "timeout": 1,
                },
                "tests": [
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_crash",
                        "outcome": "crashed",
                        "longrepr": "segmentation fault",
                    },
                    {
                        "nodeid": "src/pkcs11_check/testcases/test_demo.py::test_timeout",
                        "outcome": "timeout",
                        "longrepr": "timed out after 120s",
                    },
                ],
            }
        ],
    }

    report = build_quality_audit(results=results)

    assert report["summary"]["crashed"] == 1
    assert report["summary"]["timeout"] == 1
    assert report["summary"]["error"] == 0
    assert report["summary"]["total"] == 2
    assert report["never_passed_nodeids"] == [
        "src/pkcs11_check/testcases/test_demo.py::test_crash",
        "src/pkcs11_check/testcases/test_demo.py::test_timeout",
    ]


@pytest.mark.parametrize(
    "reason",
    [
        "RSA_PKCS: mechanism params are not required",
        "AES_CBC: registered mechanism -- tested elsewhere",
        "AES_CBC needs a mechanism parameter, so the message call was not tried",
        "PBE: the key follows from the mechanism parameter, it is not random",
        "SHAKE_128: XOF mechanism requires C_DigestXof* (v3.1), not tested here",
        "Curve P-192 not in test map",
        "No EC params for curve secp160r1",
        "No EC params mapping for curve secp160r1",
        "No hash mechanism mapping for SHA-3",
    ],
)
def test_a_choice_of_the_tests_is_not_a_missing_capability(reason: str) -> None:
    assert classify_skip_reason(reason) == "framework_constraint"


@pytest.mark.parametrize(
    "reason",
    [
        "Mechanism CKM_X not supported by module",
        "Mechanism CKM_POLY1305 lacks required capability CKF_VERIFY",
        "No AES wrap mechanism available",
        "ML-KEM: no mlkem mechanism advertised",
    ],
)
def test_a_missing_mechanism_stays_a_missing_capability(reason: str) -> None:
    assert classify_skip_reason(reason) == "missing_capability"


@pytest.mark.parametrize(
    ("reason", "category"),
    [
        ("ML_DSA: CKF_ENCRYPT not advertised", "missing_capability"),
        ("none of AES_ECB, AES_CBC, AES_CBC_PAD is advertised", "missing_capability"),
        ("none of the mechanisms of the module fits this test", "missing_capability"),
        (
            "the token does not take CKD_SHA1_KDF with CKM_ECDH1_DERIVE: "
            "CKR_MECHANISM_PARAM_INVALID",
            "missing_capability",
        ),
        ("Module does not implement C_CreateObject", "missing_capability"),
        ("C_GetInterfaceList not in function list", "missing_capability"),
        ("module did not negotiate v3.2", "missing_capability"),
        ("the token lists no AES_KEY_GEN, AES_ECB or AES_CBC", "missing_capability"),
        ("the token is write-protected, says its token info", "missing_capability"),
        ("AES_CBC: wraps and unwraps, see test_mech_wrap.py", "framework_constraint"),
        (
            "KEA_KEY_PAIR_GEN: requires external domain parameters (GOSTR/KEA)",
            "framework_constraint",
        ),
        (
            "ML_DSA_KEY_PAIR_GEN: no generator of secret keys in the registry",
            "framework_constraint",
        ),
        (
            "no user PIN is configured, and the token requires a login (CKF_LOGIN_REQUIRED) "
            "(C_EncryptInit: CKR_USER_NOT_LOGGED_IN)",
            "framework_constraint",
        ),
        ("No KAT vectors for this mechanism", "test_data_missing"),
        (
            "DSA: derive param construction not yet implemented in this generic test",
            "not_implemented",
        ),
        (
            "AES_CBC_PAD: CKF_DIGEST unknown, C_GetMechanismInfo could not confirm it",
            "unknown",
        ),
        ("Cannot open additional session required by this test: CKR_SESSION_COUNT", "unknown"),
    ],
)
def test_the_usual_reasons_have_a_category(reason: str, category: str) -> None:
    assert classify_skip_reason(reason) == category
