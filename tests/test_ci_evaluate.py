"""CI policy against saved native-shaped report bundles."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.ci_evaluate import evaluate


def _report(
    root: Path,
    name: str,
    outcomes: dict[str, str] | None = None,
    *,
    variant: str = "default",
    checker: str = "0.5.1",
    journal: bool = True,
    incomplete: bool = False,
) -> Path:
    directory = root / name
    directory.mkdir()
    outcomes = {"one": "passed"} if outcomes is None else outcomes
    counts = dict(Counter(outcomes.values()))
    nodeid = lambda case: f"testcases/test_a.py::test_{case}"  # noqa: E731
    data: dict[str, Any] = {
        "contract_version": "1",
        "tool": "pkcs11-check",
        "kind": "test-run",
        "run_ids": [name],
        "units": [
            {
                "target": "testcases/test_a.py",
                "counts": counts,
                "status": "failed" if "failed" in counts else "passed",
                "tests": [
                    {"nodeid": nodeid(case), "outcome": outcome}
                    for case, outcome in outcomes.items()
                    if outcome != "passed"
                ],
            }
        ]
        if outcomes
        else [],
        "summary": {"total": len(outcomes), "incomplete": incomplete, **counts},
        "variant_id": variant,
        "provenance": {"framework": {"version": checker}, "test_data": []},
    }
    (directory / "results.json").write_text(json.dumps(data), encoding="utf-8")
    if journal:
        records = [
            {"$report_type": "ProvenanceReport", "run_ids": [name]},
            {"$report_type": "SessionStart"},
        ]
        for case, outcome in outcomes.items():
            records.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": nodeid(case),
                    "when": "call",
                    "outcome": outcome if outcome not in {"crashed", "timeout"} else "failed",
                }
            )
        records.append({"$report_type": "SessionFinish", "exitstatus": int("failed" in counts)})
        (directory / "report.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in records), encoding="utf-8"
        )
    return directory


def test_clean_single_and_confirmed_pass_to_fail(tmp_path: Path) -> None:
    before = _report(tmp_path, "before")
    after = _report(tmp_path, "after", {"one": "failed"})
    assert evaluate([before])["result"] == "pass"
    result = evaluate([after], baseline=before)
    assert result["result"] == "fail"
    assert result["regressions"] == 1
    assert result["comparison"]["regressions"] == ["testcases/test_a.py::test_one"]


def test_new_failure_is_not_regression_under_auto(tmp_path: Path) -> None:
    before = _report(tmp_path, "before")
    after = _report(tmp_path, "after", {"one": "passed", "two": "failed"})
    result = evaluate([after], baseline=before, require_baseline=True)
    assert result["result"] == "pass"
    assert result["regressions"] == 0
    assert result["comparison"]["new_failures"] == ["testcases/test_a.py::test_two"]
    assert evaluate([after], baseline=before, fail_on_findings="true")["result"] == "fail"


def test_missing_pass_is_a_coverage_gap_and_strict_baseline_fails(tmp_path: Path) -> None:
    before = _report(tmp_path, "before", {"one": "passed", "two": "passed"})
    after = _report(tmp_path, "after")
    result = evaluate([after], baseline=before)
    assert result["result"] == "pass"
    assert result["comparison"]["lost_coverage"] == ["testcases/test_a.py::test_two"]
    assert evaluate([after], baseline=before, require_baseline=True)["result"] == "fail"


def test_absent_journal_prevents_directional_claim_and_strict_pass(tmp_path: Path) -> None:
    before = _report(tmp_path, "before", journal=False)
    after = _report(tmp_path, "after", {"one": "failed"})
    result = evaluate([after], baseline=before)
    assert result["result"] == "pass"
    assert result["regressions"] is None
    assert evaluate([after], baseline=before, require_baseline=True)["result"] == "fail"


def test_methodology_mismatch_has_no_regression_claim(tmp_path: Path) -> None:
    before = _report(tmp_path, "before", checker="0.5.0")
    after = _report(tmp_path, "after", {"one": "failed"})
    result = evaluate([after], baseline=before)
    assert result["comparison"]["status"] == "refused"
    assert result["result"] == "pass"
    assert evaluate([after], baseline=before, require_baseline=True)["result"] == "fail"


@pytest.mark.parametrize("outcome", ["crashed", "timeout"])
def test_crash_and_timeout_are_failures_with_findings_disabled(
    tmp_path: Path, outcome: str
) -> None:
    after = _report(tmp_path, "after", {"one": outcome})
    assert evaluate([after], fail_on_findings="false")["result"] == "fail"


def test_display_only_comparison_and_peer_order(tmp_path: Path) -> None:
    a = _report(tmp_path, "a", {"one": "passed"}, variant="a")
    b = _report(tmp_path, "b", {"one": "failed"}, variant="b")
    since = _report(tmp_path, "since", variant="b")
    assert evaluate([b], since=since)["result"] == "pass"
    assert evaluate([b], since=since)["since_comparison"]["regressions"]
    one = evaluate([a, b], expected=["a", "b"])
    two = evaluate([b, a], expected=["a", "b"])
    assert one["comparison"] == two["comparison"]
    assert one["comparison"]["common_cases"] == 1
    assert one["comparison"]["differences"] == 1
    assert one["result"] == "pass"


def test_peer_comparison_needs_journals_of_every_report(tmp_path: Path) -> None:
    a = _report(tmp_path, "a", variant="a")
    b = _report(tmp_path, "b", variant="b", journal=False)
    result = evaluate([a, b], expected=["a", "b"])
    assert result["incomplete"] is True
    assert result["comparison"]["common_cases"] is None
    assert result["result"] == "fail"


def test_peer_skip_reasons_and_incompatible_observations(tmp_path: Path) -> None:
    a = _report(tmp_path, "a", {"one": "skipped"}, variant="a")
    b = _report(tmp_path, "b", {"one": "skipped"}, variant="b")
    for path, why in ((a, "Mechanism absent"), (b, "PIN unavailable")):
        log = path / "report.jsonl"
        rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        rows[-2]["longrepr"] = ["fixture", 1, why]
        log.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    result = evaluate([b, a])
    assert result["comparison"]["differences"] == 1
    assert result["comparison"]["details"][0]["outcomes"] == [
        "skipped (Mechanism absent)",
        "skipped (PIN unavailable)",
    ]


def test_matrix_missing_duplicate_or_failed_job_never_passes(tmp_path: Path) -> None:
    a = _report(tmp_path, "a", variant="a")
    b = _report(tmp_path, "b", variant="b", incomplete=True)
    c = _report(tmp_path, "c", variant="a")
    for paths, expected, jobs in (
        ([a], ["a", "b"], "success"),
        ([a, b], None, None),
        ([a, c], None, None),
        ([a], ["a"], "failure"),
        ([a], ["a", "a"], "success"),
    ):
        result = evaluate(paths, expected=expected, jobs_result=jobs, fail_on_findings="false")
        assert result["result"] == "fail"
        assert result["incomplete"] is True


def test_empty_and_bad_policy_fail(tmp_path: Path) -> None:
    a = _report(tmp_path, "a", {})
    b = _report(tmp_path, "b")
    policy = tmp_path / "policy.toml"
    policy.write_text("version=99", encoding="utf-8")
    assert evaluate([a])["result"] == "fail"
    assert evaluate([b], known_failures=policy)["result"] == "fail"


def test_parameter_separator_is_part_of_case_identity(tmp_path: Path) -> None:
    before = _report(tmp_path, "before", {r"one[a\b]": "passed"})
    after = _report(tmp_path, "after", {"one[a/b]": "failed"})
    outcome = evaluate([after], baseline=before)
    assert outcome["result"] == "pass"
    assert outcome["comparison"]["lost_coverage"] == [r"testcases/test_a.py::test_one[a\b]"]


def test_results_and_journal_must_agree_on_final_case_outcome(tmp_path: Path) -> None:
    before = _report(tmp_path, "before", {"one": "failed"})
    after = _report(tmp_path, "after", {"one": "failed"})
    journal = before / "report.jsonl"
    content = journal.read_text(encoding="utf-8").replace(
        '"outcome": "failed"', '"outcome": "passed"'
    )
    journal.write_text(content, encoding="utf-8")
    outcome = evaluate([after], baseline=before, require_baseline=True)
    assert outcome["result"] == "fail"
    assert outcome["incomplete"] is True
    assert outcome["comparison"]["status"] == "invalid"


def test_reviewed_signature_is_visible_and_only_that_failure_is_excused(tmp_path: Path) -> None:
    from pkcs11_check import classification

    before = _report(tmp_path, "before")
    after = _report(tmp_path, "after", {"one": "failed"})
    journal = after / "report.jsonl"
    header, start, call, finish = (json.loads(line) for line in journal.read_text().splitlines())
    classification.clear()
    try:
        classification.record_as("self_contradiction", operation="Sum")
        call["user_properties"] = [
            ["pkcs11_classification", classification.serialize(classification.get_records())]
        ]
    finally:
        classification.clear()
    setup = {**call, "when": "setup", "outcome": "passed", "user_properties": []}
    teardown = {**setup, "when": "teardown"}
    journal.write_text(
        "".join(json.dumps(row) + "\n" for row in (header, start, setup, call, teardown, finish))
    )
    policy = tmp_path / "policy.toml"
    policy.write_text(
        'version = 1\n[[case]]\nnodeid = "testcases/test_a.py::test_one"\n'
        'note = "Reviewed test failure"\nreason = "self_contradiction"\noperation = "Sum"\n'
    )
    accepted = evaluate([after], baseline=before, known_failures=policy)
    assert accepted["result"] == "pass"
    assert accepted["regressions"] == 0
    assert accepted["findings"][0]["accepted"] is True
    policy.write_text(policy.read_text().replace('operation = "Sum"', 'operation = "Other"'))
    rejected = evaluate([after], known_failures=policy)
    assert rejected["result"] == "fail"
    assert rejected["findings"][0]["accepted"] is False
    still_failing = _report(tmp_path, "already-failing", {"one": "failed"})
    compared = evaluate([after], baseline=still_failing, known_failures=policy)
    assert compared["result"] == "fail"
    assert compared["known_failures"][0]["decision"] == "changed"
    policy.write_text(policy.read_text().replace("test_one", "test_other"))
    compared = evaluate([after], baseline=still_failing, known_failures=policy)
    assert compared["result"] == "pass"
    assert compared["comparison"]["still_failing"] == ["testcases/test_a.py::test_one"]


def test_120_equivalent_failures_are_reported_as_one_group(tmp_path: Path) -> None:
    report = _report(tmp_path, "many", {f"case[{i}]": "failed" for i in range(120)})
    journal = report / "report.jsonl"
    records = [json.loads(line) for line in journal.read_text().splitlines()]
    for row in records:
        if row.get("$report_type") == "TestReport":
            row["user_properties"] = [
                [
                    "pkcs11_classification",
                    [
                        {
                            "outcome": "fail",
                            "reason": "self_contradiction",
                            "severity": "HIGH",
                            "operation": "C_EncryptInit",
                            "mechanism": "CKM_AES_CBC",
                            "summary": "Refused",
                        }
                    ],
                ]
            ]
    journal.write_text("".join(json.dumps(row) + "\n" for row in records))
    findings = evaluate([report])["findings"]
    assert len(findings) == 1
    assert findings[0]["count"] == len(findings[0]["test_ids"]) == 120


def test_bound_static_skip_without_pytest_session_is_a_complete_run(tmp_path: Path) -> None:
    report = _report(tmp_path, "skip", {"one": "skipped"}, journal=False)
    results = report / "results.json"
    payload = json.loads(results.read_text())
    unit = payload["units"][0]
    unit.pop("tests")
    unit.update(file_skip=True, skip_reasons={"Capability absent": 1})
    results.write_text(json.dumps(payload))
    journal = report / "report.jsonl"
    journal.write_text(
        "\n".join(
            json.dumps(row)
            for row in (
                {
                    "$report_type": "IsolatedUnitReport",
                    "attempt": 0,
                    "target": unit["target"],
                    "reason": "Capability absent",
                    "skipped": 1,
                },
                {"$report_type": "ProvenanceReport", "run_ids": ["skip"]},
            )
        )
        + "\n"
    )
    outcome = evaluate([report], current_metadata={"variant_id": "skip"})
    assert outcome["result"] == "pass"
    assert outcome["incomplete"] is False
    assert outcome["counts"]["skipped"] == 1
    assert not outcome["findings"]


@pytest.mark.parametrize("problem", ["extra-test", "bad-exit", "no-session"])
def test_unaccounted_journal_results_never_pass(tmp_path: Path, problem: str) -> None:
    report = _report(tmp_path, "candidate")
    journal = report / "report.jsonl"
    rows = [json.loads(line) for line in journal.read_text().splitlines()]
    if problem == "extra-test":
        rows.insert(
            -1, {**rows[-2], "nodeid": "testcases/other.py::test_hidden", "outcome": "failed"}
        )
    elif problem == "bad-exit":
        rows[-1]["exitstatus"] = 2
    else:
        rows = rows[:1]
    journal.write_text("".join(json.dumps(row) + "\n" for row in rows))
    result = evaluate([report])
    assert result["result"] == "fail"
    assert result["incomplete"] is True


def test_contradictory_summary_cannot_hide_a_failure(tmp_path: Path) -> None:
    report = _report(tmp_path, "candidate", {"one": "failed"})
    results = report / "results.json"
    payload = json.loads(results.read_text())
    payload["summary"].update(passed=1, failed=0)
    results.write_text(json.dumps(payload))
    outcome = evaluate([report], fail_on_findings="true")
    assert outcome["result"] == "fail"
    assert outcome["incomplete"] is True
    assert any("counts disagree" in reason for reason in outcome["reasons"])
