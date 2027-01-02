"""The table of docs/ci.md, row by row: what blocks under each --fail-on-findings."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from pkcs11_check.report.ci_request import FindingsPolicy
from pkcs11_check.report.ci_verdict import (
    BuildsEvidence,
    Evidence,
    Side,
    decide,
    decide_builds,
)

COMPARED = Side("main@31ab40c")
NOT_COMPARED = Side("v2.7.0", "its report is missing")
CLEAN = Evidence(ran=10)
POLICIES: tuple[FindingsPolicy, ...] = ("auto", "true", "false")

# The situation, what it adds to a clean run, the results under auto, true and false, and what
# the heading says under auto.
ROWS: list[tuple[str, dict[str, Any], tuple[str, str, str], str]] = [
    ("nothing found", {}, ("pass", "pass", "pass"), "CI PASS"),
    (
        "nothing found, and what was tested",
        {"scope": "full suite: 10 passed", "baseline": COMPARED},
        ("pass", "pass", "pass"),
        "CI PASS · no regression against main@31ab40c · full suite: 10 passed",
    ),
    (
        "nothing worse than before",
        {"baseline": COMPARED},
        ("pass", "pass", "pass"),
        "CI PASS · no regression against main@31ab40c",
    ),
    (
        "passed before, and not now",
        {"baseline": COMPARED, "regressions": 1},
        ("fail", "fail", "pass"),
        "CI FAIL · 1 regression against main@31ab40c",
    ),
    (
        "a new test fails",
        {"baseline": COMPARED, "new_failures": 2},
        ("review", "fail", "pass"),
        "CI PASS · REVIEW · 2 new failures",
    ),
    (
        "an old failure",
        {"baseline": COMPARED, "old_failures": 3},
        ("review", "fail", "pass"),
        "CI PASS · REVIEW · 3 failures, all in main@31ab40c too",
    ),
    (
        "a failure, and nothing to compare with",
        {"old_failures": 1},
        ("review", "fail", "pass"),
        "CI PASS · REVIEW · 1 failure",
    ),
    (
        "a failure that the list of known failures does not have",
        {"old_failures": 1, "has_list": True},
        ("fail", "fail", "pass"),
        "CI FAIL · 1 failure not in the list of known failures",
    ),
    (
        "the same, but it failed in the baseline too",
        {"baseline": COMPARED, "old_failures": 1, "has_list": True},
        ("review", "fail", "pass"),
        "CI PASS · REVIEW · 1 failure, in main@31ab40c too",
    ),
    (
        "a new failure that the list does not have",
        {"baseline": COMPARED, "new_failures": 1, "has_list": True},
        ("fail", "fail", "pass"),
        "CI FAIL · 1 new failure not in the list of known failures",
    ),
    (
        "deviations, and nothing to compare with",
        {"old_deviations": 12413, "causes": {"old-deviation": 124}},
        ("review", "review", "pass"),
        "CI PASS · REVIEW · 12,413 deviations (124 causes)",
    ),
    (
        "new deviations beside old ones",
        {"baseline": COMPARED, "new_deviations": 1, "old_deviations": 2},
        ("review", "review", "pass"),
        "CI PASS · REVIEW · 1 new deviation · 2 deviations, all in main@31ab40c too",
    ),
    (
        "a deviation that the list of known failures does not have",
        {"old_deviations": 1, "has_list": True},
        ("review", "review", "pass"),
        "CI PASS · REVIEW · 1 deviation not in the list of known failures",
    ),
    ("a crash", {"crashed": 1}, ("fail", "fail", "fail"), "CI FAIL · 1 test crashed"),
    ("no answer in time", {"timeout": 2}, ("fail",) * 3, "CI FAIL · 2 tests without an answer"),
    ("an error around a test", {"errors": 6}, ("fail",) * 3, "CI FAIL · 6 errors around tests"),
    (
        "a crash that a test saw in its helper process",
        {"helpers": 1},
        ("fail", "fail", "fail"),
        "CI FAIL · 1 crash in a helper process",
    ),
    (
        "a lost token",
        {"missing": ("worker w2: another token is in its place, 3 files not confirmed",)},
        ("fail", "fail", "fail"),
        "CI FAIL · INCOMPLETE · worker w2: another token is in its place, 3 files not confirmed",
    ),
    (
        "nothing selected, or the set-up failed",
        {"error": "module not found"},
        ("error", "error", "error"),
        "SETUP ERROR · module not found",
    ),
    (
        "a mechanism is gone",
        {"baseline": COMPARED, "gone": ("CKM_ECDSA",)},
        ("fail", "fail", "pass"),
        "CI FAIL · 1 mechanism is gone: ECDSA",
    ),
    (
        "tests are gone",
        {"baseline": COMPARED, "limits": ("4 of its tests are gone",)},
        ("review", "review", "pass"),
        "CI PASS · REVIEW · compared in part with main@31ab40c: 4 of its tests are gone",
    ),
    (
        "the comparison has gaps",
        {"baseline": COMPARED, "limits": ("main: it stopped before its end", "no log")},
        ("review", "review", "pass"),
        "CI PASS · REVIEW · compared in part with main@31ab40c: main: it stopped before its end, "
        "and 1 more reason",
    ),
    (
        "a condition is unknown that has no effect on the result",
        {"baseline": COMPARED, "unsure": ("nobody knows whether these are the same: build",)},
        ("pass", "pass", "pass"),
        "CI PASS · no regression against main@31ab40c",
    ),
    (
        "only the numbers of a saved report are left, and it had failed",
        {"no_log": "report.jsonl is missing", "own": "CI FAIL · 1 regression"},
        ("pass", "pass", "pass"),
        "CI PASS",
    ),
    (
        "a crash in the profile",
        {"profile_crashes": 1},
        ("fail",) * 3,
        "CI FAIL · 1 crash in the profile",
    ),
    (
        "the profile was asked for and cut off",
        {"missing": ("profile: 12 measurements without a result",)},
        ("fail", "fail", "fail"),
        "CI FAIL · INCOMPLETE · profile: 12 measurements without a result",
    ),
    (
        "a measurement of the profile ended with an unexpected code",
        {"measurements": 2},
        ("pass", "pass", "pass"),
        "CI PASS",
    ),
    (
        "the baseline is not usable",
        {"baseline": NOT_COMPARED},
        ("review", "review", "review"),
        "CI PASS · REVIEW · NOT COMPARED with v2.7.0: its report is missing",
    ),
    (
        "since is not usable",
        {"since": NOT_COMPARED},
        ("pass", "pass", "pass"),
        "CI PASS",
    ),
    (
        "a known failure fails in another way",
        {"changed": 1, "has_list": True},
        ("fail", "fail", "pass"),
        "CI FAIL · 1 known failure is not as listed",
    ),
    (
        "every test was skipped",
        {"ran": 0},
        ("review", "review", "review"),
        "CI PASS · REVIEW · nothing was tested, every test was skipped",
    ),
    (
        "the list of known failures cannot be applied",
        {"list_problem": "report.jsonl has damaged lines"},
        ("fail", "fail", "pass"),
        "CI FAIL · the list of known failures was not applied: report.jsonl has damaged lines",
    ),
]


@pytest.mark.parametrize("row", ROWS, ids=[row[0] for row in ROWS])
def test_each_row_of_the_table(row: tuple[str, dict[str, Any], tuple[str, ...], str]) -> None:
    _, more, expected, heading = row
    for policy, result in zip(POLICIES, expected, strict=True):
        verdict = decide(replace(CLEAN, **more), policy)
        assert (verdict.result, verdict.review) == (
            ("pass", True) if result == "review" else (result, verdict.review)
        ), policy
        if result == "pass" and policy != "false":
            assert not verdict.review, policy
    assert decide(replace(CLEAN, **more), "auto").headline == heading


def test_only_a_missing_result_is_incomplete() -> None:
    assert decide(replace(CLEAN, missing=("a worker",)), "false").incomplete
    for more in ({"crashed": 1}, {"regressions": 1}, {"baseline": NOT_COMPARED}):
        assert not decide(replace(CLEAN, **more), "auto", require_baseline=True).incomplete


@pytest.mark.parametrize("policy", POLICIES)
def test_a_required_baseline_that_is_not_usable_fails(policy: FindingsPolicy) -> None:
    given = replace(CLEAN, baseline=NOT_COMPARED)
    assert decide(given, policy, require_baseline=True).result == "fail"
    assert decide(replace(CLEAN, baseline=COMPARED), policy, require_baseline=True).result == "pass"


def test_a_required_baseline_that_nobody_named_fails() -> None:
    verdict = decide(CLEAN, "auto", require_baseline=True)
    assert verdict.headline == "CI FAIL · NOT COMPARED: no baseline was given"


def test_the_heading_has_the_number_of_deviations_whatever_else_there_is() -> None:
    given = replace(
        CLEAN,
        baseline=COMPARED,
        crashed=1,
        regressions=2,
        new_failures=3,
        old_failures=4,
        new_deviations=5,
        old_deviations=6,
    )
    heading = decide(given, "auto").headline
    assert "5 new deviations · 6 deviations, all in main" in heading
    assert "1 test crashed" in heading and heading.endswith(" · and 1 more")


def test_what_does_not_block_stays_in_the_heading() -> None:
    given = replace(CLEAN, baseline=COMPARED, regressions=80)
    heading = decide(given, "false").headline
    assert heading == "CI PASS · REVIEW · 80 regressions against main@31ab40c (not blocking)"


def test_the_worst_comes_first_and_the_rest_is_listed() -> None:
    given = replace(
        CLEAN,
        baseline=COMPARED,
        missing=("3 test unit(s) without a final result", "report.jsonl has damaged lines"),
        crashed=1,
        regressions=2,
        new_failures=1,
        old_failures=5,
        limits=("7 of its tests are gone",),
    )
    verdict = decide(given, "auto")
    assert verdict.headline == (
        "CI FAIL · INCOMPLETE · 1 test crashed · 2 regressions against main@31ab40c"
        " · 1 new failure · and 2 more"
    )
    assert [point.kind for point in verdict.points] == [
        "incomplete",
        "incomplete",
        "crash",
        "regression",
        "new-failure",
        "compared-partly",
        "old-failure",
    ]
    assert [point.level for point in verdict.points] == ["fail"] * 4 + ["review"] * 3


@pytest.mark.parametrize("policy", POLICIES)
@pytest.mark.parametrize("gap", [{"unsure": ("the build",)}, {"limits": ("no log",)}])
def test_a_required_baseline_has_to_cover_everything(
    policy: FindingsPolicy, gap: dict[str, Any]
) -> None:
    given = replace(CLEAN, baseline=COMPARED, **gap)
    assert decide(given, policy).result == "pass"
    verdict = decide(given, policy, require_baseline=True)
    assert [(one.kind, one.level) for one in verdict.points] == [("baseline-required", "fail")]


def test_a_setup_error_says_nothing_else() -> None:
    verdict = decide(replace(CLEAN, error="wrong PIN", baseline=NOT_COMPARED, ran=0), "auto")
    assert verdict.headline == "SETUP ERROR · wrong PIN"
    assert verdict.incomplete


# Several builds side by side.

_BUILDS = BuildsEvidence(wanted=2, complete=2)
_BUILD_ROWS: list[tuple[dict[str, Any], tuple[str, str, str], str]] = [
    ({}, ("pass",) * 3, "CI PASS · 2 of 2 builds complete · no test failures"),
    (
        {"accepted": True},
        ("pass",) * 3,
        "CI PASS · 2 of 2 builds complete · only known failures",
    ),
    (
        {"gaps": ("no report of b",), "complete": 1},
        ("fail",) * 3,
        "CI FAIL · INCOMPLETE · 1 of 2 builds complete · no report of b",
    ),
    (
        {"jobs": "the jobs of the builds ended with failure"},
        ("fail",) * 3,
        "CI FAIL · INCOMPLETE · 2 of 2 builds complete · the jobs of the builds ended with failure",
    ),
    (
        {"incomplete": ("b: its token is gone",), "failed": ("b",), "complete": 1},
        ("fail",) * 3,
        "CI FAIL · INCOMPLETE · 1 of 2 builds complete · 1 build failed: b",
    ),
    (
        {"failed": ("a", "b")},
        ("fail",) * 3,
        "CI FAIL · 2 of 2 builds complete · 2 builds failed: a, b",
    ),
    (
        {"failed": ("a",), "own": ("a: when its report was made, the result was: CI FAIL",)},
        ("fail",) * 3,
        "CI FAIL · 2 of 2 builds complete · 1 build failed: a",
    ),
    (
        {"failures": 3, "failing": 1},
        ("review",) * 3,
        "CI PASS · REVIEW · 2 of 2 builds complete · 3 failures in 1 build",
    ),
    (
        {"deviations": 7, "deviating": 2},
        ("review",) * 3,
        "CI PASS · REVIEW · 2 of 2 builds complete · no test failures · 7 deviations in 2 builds",
    ),
    (
        {"different": 1, "measurements": 2},
        ("review",) * 3,
        "CI PASS · REVIEW · 2 of 2 builds complete · no test failures · 1 different result · "
        "2 different measurements",
    ),
    (
        {"not_compared": "other tests"},
        ("review",) * 3,
        "CI PASS · REVIEW · 2 of 2 builds complete · no test failures · NOT COMPARED: other tests",
    ),
    (
        {"not_compared": "other tests", "must_compare": True},
        ("fail",) * 3,
        "CI FAIL · 2 of 2 builds complete · no test failures · NOT COMPARED: other tests",
    ),
    (
        {"conditions": ("another access: pin (a), pinless (b)",)},
        ("pass",) * 3,
        "CI PASS · 2 of 2 builds complete · no test failures",
    ),
]


@pytest.mark.parametrize("row", _BUILD_ROWS, ids=lambda row: row[2])
def test_what_is_found_in_several_builds(
    row: tuple[dict[str, Any], tuple[str, ...], str],
) -> None:
    more, wanted, headline = row
    found = [decide_builds(replace(_BUILDS, **more), policy) for policy in POLICIES]
    assert found[0].headline == headline
    assert ["review" if one.review else one.result for one in found] == [*wanted]
    assert all(
        one.incomplete == bool(more.keys() & {"gaps", "jobs", "incomplete"}) for one in found
    )
