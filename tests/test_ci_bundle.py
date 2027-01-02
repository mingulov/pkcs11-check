"""The report of a CI run from real runs: the decision, its files and what stands in them."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from markdown_it import MarkdownIt

from pkcs11_check import classification
from pkcs11_check.report import ci_bundle
from pkcs11_check.report.ci_bundle import finish, publish
from pkcs11_check.report.ci_page import short
from pkcs11_check.report.ci_request import CiRequest, Phase, Reference
from pkcs11_check.report.page.text import Section
from tests._run_folders import finding, refused, run_folder, with_sessions
from tests._saved_runs import SAVED, outcome_of, saved_run

DONE = (Phase("options", "passed"), Phase("test", "passed", 12.0))
OK = ("passed", None)
SMALL = ("xfailed", finding("xfail", "a small difference"))
WRONG = ("failed", refused("C_Sign", "CKR_GENERAL_ERROR", "CKM_ECDSA"))
SHA = "31ab40c6d2f5a0b1c2d3e4f5a6b7c8d9e0f1a2b3"


class Made:
    """The files of one report."""

    def __init__(self, folder: Path, decision: ci_bundle.Decision) -> None:
        self.folder, self.decision = folder, decision
        self.ci: dict[str, Any] = json.loads((folder / "ci.json").read_text(encoding="utf-8"))
        self.page = (folder / "page.md").read_text(encoding="utf-8")
        self.summary = (folder / "summary.md").read_text(encoding="utf-8")
        text = (folder / "outputs.txt").read_bytes()
        assert b"\r" not in text
        lines = text.decode("ascii").removesuffix("\n").split("\n")
        self.outputs = dict(line.split("=", 1) for line in lines)
        assert self.outputs["result"] == self.ci["result"] == decision.result
        assert self.ci["headline"] == decision.headline

    @property
    def kinds(self) -> list[str]:
        return [one["kind"] for one in self.ci["points"]]


def _made(folder: Path, **more: Any) -> Made:
    """The report of a run that has just ended, in its own folder."""
    return Made(folder, finish(folder, CiRequest(**{"phases": DONE, **more})))


def _saved(tmp_path: Path, folder: Path, **more: Any) -> Made:
    """The report of a saved run, in a new folder."""
    output = tmp_path / "report"
    output.mkdir()
    return Made(output, publish(folder, output, CiRequest(**more)))


@pytest.mark.parametrize("policy", ["auto", "true", "false"])
def test_a_crash_fails_and_keeps_the_other_findings(tmp_path: Path, policy: str) -> None:
    made = _made(saved_run(tmp_path / "run", "crash"), fail_on_findings=policy)
    assert (made.decision.result, made.decision.exit_code) == ("fail", 1)
    assert made.decision.headline.startswith("CI FAIL · 1 test crashed · 3 failures")
    first, second = made.ci["findings"]
    assert (first["outcome"], first["function"]) == ("crashed", "C_FindObjects")
    assert (second["answer"], second["tests"]) == ("CKR_FUNCTION_NOT_SUPPORTED", 3)
    assert made.summary.index("the process died in") < made.summary.index("C_GetMechanismList")
    assert made.outputs["crashed"] == "1" and made.outputs["incomplete"] == "false"


def test_a_crash_that_the_baseline_has_too_still_fails(tmp_path: Path) -> None:
    baseline = Reference(SAVED / "crash", "main")
    made = _made(saved_run(tmp_path / "run", "crash"), baseline=baseline)
    assert made.kinds == ["crash", "compared-partly", "old-failure", "old-deviation"]
    assert [one["state"] for one in made.ci["findings"]] == ["old", "old"]


def test_a_test_without_an_answer_fails_and_nothing_is_missing(tmp_path: Path) -> None:
    made = _made(saved_run(tmp_path / "run", "timeout"))
    assert made.decision.headline == "CI FAIL · 1 test without an answer"
    assert made.ci["incomplete"] is False and made.ci["usable_as_baseline"] is True
    assert "no answer in time in `C_GetSessionInfo`" in made.summary
    assert "threading.py" not in made.summary, "the end of a stack that was cut off is no word"


def test_a_hint_shows_its_command_and_a_run_without_a_name_has_no_gap(tmp_path: Path) -> None:
    hint = "Check --match. `pkcs11-check list-tests` shows them, and P11TEST_PIN is set."
    output = tmp_path / "out"
    output.mkdir()
    phases = (Phase("options", "passed"), Phase("test", "failed", 1, "no test", hint))
    made = _made(output, phases=phases)
    step = r"Check --match. `pkcs11-check list-tests` shows them, and P11TEST\_PIN is set."
    assert f"**What to do:** {step}" in made.summary
    assert "\n\n\n\n" not in _made(saved_run(tmp_path / "run", "with-ecdsa")).summary


def test_a_run_that_was_stopped_is_incomplete(tmp_path: Path) -> None:
    phases = (Phase("options", "passed"), Phase("test", "interrupted", 3, "stopped by SIGTERM"))
    made = _made(saved_run(tmp_path / "run", "stopped"), phases=phases)
    assert made.decision.headline.startswith("CI FAIL · INCOMPLETE · test: stopped by SIGTERM")
    assert made.outputs["passed"] == "8" and made.outputs["usable-as-baseline"] == "false"


def test_a_lost_token_names_the_worker_and_its_files(tmp_path: Path) -> None:
    made = _made(saved_run(tmp_path / "run", "lost-token"))
    assert made.decision.headline == "CI FAIL · INCOMPLETE · 6 errors around tests"
    lost = "worker w2: another token is in its place, 1 file is not confirmed (test_slot.py)"
    assert made.ci["points"][0] == {"kind": "incomplete", "level": "fail", "text": lost}
    assert "worker w2: another token is in its place" in made.summary


@pytest.mark.parametrize(
    ("policy", "result", "blocks"),
    [("auto", "fail", True), ("true", "fail", True), ("false", "pass", False)],
)
def test_a_file_that_is_skipped_now_lost_its_passed_tests_and_the_mechanism(
    tmp_path: Path, policy: str, result: str, blocks: bool
) -> None:
    made = _made(
        saved_run(tmp_path / "run", "without-ecdsa"),
        baseline=Reference(SAVED / "with-ecdsa", "main"),
        fail_on_findings=policy,
    )
    assert made.decision.result == result
    assert "4 regressions against main" in made.decision.headline
    assert "1 mechanism is gone: ECDSA" in made.decision.headline
    assert ("(not blocking)" in made.decision.headline) is not blocks
    assert made.outputs["regressions"] == "4"
    regression = made.ci["baseline"]["regressions"][0]
    assert (regression["before"], regression["after"]) == ("passed", "skipped")
    assert made.ci["baseline"]["gone"] == ["CKM_ECDSA"]
    line = made.summary.partition("### Findings\n\n")[2].partition("\n")[0]
    assert line.startswith("- **new**, passed before, now skipped · 4 tests · `ECDSA`<br>ECDSA not")
    assert "`pkcs11-check test --module MODULE 'test_ec_import_coherence.py::" in line
    assert "### Since main: 1 worse" in made.page and "passed → skipped · 4 tests" in made.page


def test_the_same_run_has_no_regression(tmp_path: Path) -> None:
    baseline = Reference(SAVED / "with-ecdsa", "main")
    made = _made(
        saved_run(tmp_path / "run", "with-ecdsa"), baseline=baseline, require_baseline=True
    )
    assert made.decision == ci_bundle.Decision(
        "pass",
        'CI PASS · no regression against main · -k "test_ec_import_coherence or test_slot": '
        "10 passed, 0 failed, 0 deviations",
        0,
    )
    assert made.outputs["regressions"] == "0" and made.outputs["baseline-status"] == "compared"
    assert made.outputs["headline"] == made.decision.headline.replace("·", "-")
    assert "### Findings" not in made.summary and "**What to do:**" not in made.summary


def test_a_file_that_is_skipped_in_both_is_no_gap_for_a_required_baseline(tmp_path: Path) -> None:
    baseline = Reference(SAVED / "without-ecdsa", "main")
    run = saved_run(tmp_path / "run", "without-ecdsa")
    assert _made(run, baseline=baseline, require_baseline=True).decision.result == "pass"


# Set-up errors and damaged files.


def test_an_error_before_the_tests_says_phase_cause_and_remedy(tmp_path: Path) -> None:
    phases = (
        Phase("options", "passed"),
        Phase("test", "failed", 1.0, "the PIN is wrong", "Check the secret P11TEST_PIN."),
        Phase("profile", "skipped", message="not run, because the tests have no complete result"),
    )
    facts = {"module": "libx.so", "sha": SHA, "access": "pin"}
    made = _made(tmp_path, phases=phases, facts=facts, variant_id="linux")
    headline = "SETUP ERROR · test: the PIN is wrong"
    assert made.decision == ci_bundle.Decision("error", headline, 2)
    assert made.summary.startswith(f"# {headline}\n\n**linux** · `31ab40c` · `libx.so`\n")
    assert "**What to do:** Check the secret P11TEST\\_PIN." in made.summary
    assert "0 passed" not in made.summary and "0 passed" not in made.page
    assert made.ci["facts"] == {"variant_id": "linux", **facts}
    assert made.outputs["total"] == "" and made.outputs["passed"] == ""
    assert made.outputs["usable-as-baseline"] == "false"
    again = _saved(tmp_path, tmp_path)
    assert again.decision == made.decision and again.ci["facts"] == made.ci["facts"]


def _nothing(data: dict[str, Any]) -> None:
    data["summary"] = dict.fromkeys(data["summary"], 0)
    data["units"] = []


@pytest.mark.parametrize(
    ("damage", "why"),
    [
        (lambda path: path.unlink(), "there is no results.json"),
        (lambda path: path.write_text("{", encoding="utf-8"), "results.json cannot be read"),
        (lambda path: path.write_text("[]", encoding="utf-8"), "results.json is not from pkcs11"),
        (lambda path: path.write_bytes(b"\xff\xfe"), "results.json cannot be read"),
    ],
)
def test_without_results_it_is_an_error_and_never_an_exception(
    tmp_path: Path, damage: Callable[[Path], None], why: str
) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa")
    damage(run / "results.json")
    made = _made(run)
    assert made.decision.exit_code == 2 and made.decision.headline.startswith(
        f"SETUP ERROR · {why}"
    )
    assert str(tmp_path) not in made.page + made.summary + json.dumps(made.ci)


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (_nothing, "no test was selected"),
        (lambda data: data.update(contract_version="99"), "contract_version '99'"),
        (lambda data: data["summary"].update(passed="ten"), "'summary' has no whole number"),
        (lambda data: data["units"].append({"counts": {}}), "an entry of 'units' has no 'target'"),
    ],
)
def test_results_that_nobody_can_read_are_an_error(
    tmp_path: Path, change: Callable[[dict[str, Any]], object], why: str
) -> None:
    made = _made(saved_run(tmp_path / "run", "with-ecdsa", results=change))
    assert made.decision.result == "error" and why in made.decision.headline


def test_a_fault_in_the_report_itself_is_an_error_with_all_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object) -> None:
        raise KeyError("/home/somebody/x")

    monkeypatch.setattr(ci_bundle, "look", broken)
    made = _made(saved_run(tmp_path / "run", "with-ecdsa"))
    assert made.decision.headline.startswith("SETUP ERROR · the report cannot be made (KeyError")
    assert "somebody" not in json.dumps(made.ci) + made.page


def _without_end(rows: list[dict[str, Any]]) -> None:
    rows[:] = [row for row in rows if "slot" not in str(row.get("nodeid"))]


def test_a_log_that_does_not_fit_makes_the_run_incomplete(tmp_path: Path) -> None:
    made = _made(saved_run(tmp_path / "run", "with-ecdsa", log=_without_end))
    assert made.ci["incomplete"] is True and made.decision.result == "fail"
    assert "report.jsonl does not fit results.json" in made.decision.headline


def _not_verified(data: dict[str, Any]) -> None:
    data["units"][0]["completion_verified"] = False


def _a_helper_crashed(data: dict[str, Any]) -> None:
    data["summary"]["child_crash"] = 1


@pytest.mark.parametrize(
    ("change", "kind", "incomplete"),
    [(_not_verified, "incomplete", True), (_a_helper_crashed, "crash", False)],
)
def test_one_mark_of_a_bad_end_is_enough(
    tmp_path: Path, change: Callable[[dict[str, Any]], None], kind: str, incomplete: bool
) -> None:
    """Also if all other marks of it are gone, as in a file that somebody has edited."""
    made = _saved(tmp_path, saved_run(tmp_path / "run", "with-ecdsa", results=change))
    assert made.decision.result == "fail" and made.ci["incomplete"] is incomplete
    assert made.kinds[0] == kind


@pytest.mark.parametrize(("live", "result"), [(True, "fail"), (False, "pass")])
def test_only_a_saved_report_may_be_without_its_log(
    tmp_path: Path, live: bool, result: str
) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa")
    (run / "report.jsonl").unlink()
    made = _made(run) if live else _saved(tmp_path, run)
    assert made.decision.result == result and made.ci["incomplete"] is live
    assert "report.jsonl is missing, so the page has only the numbers" in made.summary


def test_without_a_log_the_comparison_is_one_of_a_part(tmp_path: Path) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa")
    (run / "report.jsonl").unlink()
    made = _saved(tmp_path, run, baseline=Reference(SAVED / "with-ecdsa", "main"))
    assert made.decision.headline == (
        "CI PASS · REVIEW · compared in part with main: a report.jsonl is missing, so most passed "
        "tests have no name"
    )


# Failures, with and without a baseline.


def _run(folder: Path, **tests: Any) -> Path:
    return run_folder(folder, {f"test_{name}": one for name, one in tests.items()})


@pytest.mark.parametrize(
    ("before", "kind", "state"),
    [
        (OK, "regression", "regression"),
        (("xfailed", finding("xfail", "a small difference")), "regression", "regression"),
        (("skipped", "no CKM_ECDSA"), "new-failure", "new"),
        (None, "new-failure", "new"),
        (WRONG, "old-failure", "old"),
    ],
)
def test_a_failure_is_judged_by_what_it_was(
    tmp_path: Path, before: Any, kind: str, state: str
) -> None:
    old = _run(tmp_path / "old", b=OK, **({"a": before} if before else {}))
    run = _run(tmp_path / "run", b=OK, a=WRONG)
    made = _saved(tmp_path, run, baseline=Reference(old, "main"))
    assert made.kinds == [kind]
    assert made.decision.result == ("fail" if kind == "regression" else "pass")
    assert made.ci["review"] is (kind != "regression")
    (found,) = made.ci["findings"]
    assert (found["state"], found["before"]) == (state, "" if before is None else before[0])


@pytest.mark.parametrize(
    ("before", "kind", "state", "was"),
    [
        (
            OK,
            "regression",
            "regression",
            "passed before",
        ),
        (
            WRONG,
            "new-deviation",
            "new",
            "failed before",
        ),
        (
            ("skipped", "no CKM_ECDSA"),
            "new-deviation",
            "new",
            "skipped before",
        ),
        (
            None,
            "new-deviation",
            "new",
            "not there before",
        ),
        (SMALL, "old-deviation", "", ""),
    ],
)
def test_a_deviation_is_judged_by_what_it_was(
    tmp_path: Path, before: Any, kind: str, state: str, was: str
) -> None:
    """An xfail is no pass: each is to look at, and a new one is named like a new failure."""
    old = _run(tmp_path / "old", b=OK, **({"a": before} if before else {}))
    run = _run(tmp_path / "run", b=OK, a=SMALL)
    made = _saved(tmp_path, run, baseline=Reference(old, "main"))
    assert made.kinds == [kind]
    assert made.decision.result == ("fail" if kind == "regression" else "pass")
    assert made.ci["review"] is (kind != "regression")
    assert [one["state"] for one in made.ci["findings"]] == ([state] if state else [])
    mark = f"**new**, {was}, now a deviation: differs from the standard"
    assert (mark in made.summary) is bool(state)
    assert "no longer" not in made.page and "fixed" not in made.page


@pytest.mark.parametrize("policy", ["auto", "true", "false"])
def test_deviations_are_never_a_clean_pass(tmp_path: Path, policy: str) -> None:
    tests = {f"a{number}": SMALL for number in range(3)}
    run = _run(tmp_path / "run", b=OK, **tests)
    made = _saved(tmp_path, run, fail_on_findings=policy)
    more = " (not blocking)" if policy == "false" else ""
    assert made.decision.headline == f"CI PASS · REVIEW · 3 deviations (1 cause){more}"
    assert made.outputs["headline"] == f"CI PASS - REVIEW - 3 deviations (1 cause){more}"
    assert made.outputs["review"] == "true" and made.outputs["xfailed"] == "3"
    assert made.decision.exit_code == 0 and made.ci["review"] is True
    line = (
        "**Deviations from the standard: 1 cause for 3 tests** · "
        "differs from the standard: 1 cause for 3 tests<br>"
        "The largest: a small difference (3 tests)\n"
    )
    for text in (made.page, made.summary):
        above = text.partition("<details>")[0]
        assert line in above
        assert "xfail" not in text and "expected" not in text


def test_a_listed_deviation_is_no_news(tmp_path: Path) -> None:
    listed = tmp_path / "known.toml"
    listed.write_text(
        'version = 1\n[[case]]\nnodeid = "testcases/test_example.py::test_a"\n'
        'note = "see the issue"\nreason = "honest_deviation"\noperation = "C_Sign"\n',
        encoding="utf-8",
    )
    classification.clear()
    classification.record_as("honest_deviation", operation="C_Sign", summary="small")
    (recorded,) = classification.serialize(classification.get_records())
    classification.clear()
    run = _run(tmp_path / "run", a=("xfailed", recorded), b=OK)
    with_sessions(run)
    made = _saved(tmp_path, run, known_failures=listed)
    assert made.decision.headline.startswith("CI PASS · full suite")
    assert made.outputs["review"] == "false"
    assert "- as listed (1): `test_example.py" in made.page


def test_a_name_with_another_sign_is_another_test(tmp_path: Path) -> None:
    old = run_folder(tmp_path / "old", {r"test_a[x\y]": OK, "test_b": OK})
    run = run_folder(tmp_path / "run", {"test_a[x/y]": WRONG, "test_b": OK})
    made = _saved(tmp_path, run, baseline=Reference(old, "main"))
    assert made.kinds == ["new-failure", "compared-partly"]


def test_the_regression_comes_first_with_before_after_and_command(tmp_path: Path) -> None:
    wrong = ("failed", finding("fail", "the output is wrong", severity="CRITICAL"))
    old = {f"old{number}": wrong for number in range(4)}
    before = _run(tmp_path / "old", a=OK, **old)
    run = _run(tmp_path / "run", a=WRONG, **old)
    made = _saved(tmp_path, run, baseline=Reference(before, "main", SHA))
    assert made.ci["baseline"]["status"] == "not-compared"  # It does not say its revision.
    shutil.rmtree(tmp_path / "report")
    made = _saved(tmp_path, run, baseline=Reference(before, "main"))
    line = made.summary.partition("### Findings\n\n")[2].partition("\n")[0]
    assert line == (
        "- **high** · **new**, passed before, now failed · `C_Sign` answered `CKR_GENERAL_ERROR` "
        "· 1 test · `ECDSA`<br>C\\_Sign: Unexpected CK\\_RV CKR\\_GENERAL\\_ERROR; "
        "expected one of: CKR\\_OK"
        "<br>`pkcs11-check test --module MODULE 'test_example.py::test_a'`"
    )
    assert made.ci["baseline"]["regressions"] == [
        {"test": "test_example.py::test_a", "before": "passed", "after": "failed"}
    ]


def test_tests_that_are_gone_are_said_and_block_a_required_baseline(tmp_path: Path) -> None:
    old = _run(tmp_path / "old", a=OK, b=OK)
    run = _run(tmp_path / "run", b=OK)
    made = _saved(tmp_path, run, baseline=Reference(old, "main"))
    gone = "compared in part with main: 1 of its tests is gone"
    assert made.decision.headline == f"CI PASS · REVIEW · {gone}"
    assert made.outputs["headline"] == f"CI PASS - REVIEW - {gone}"
    assert "`test_example.py::test_a`" in made.page
    shutil.rmtree(tmp_path / "report")
    made = _saved(tmp_path, run, baseline=Reference(old, "main"), require_baseline=True)
    assert made.decision.headline == f"CI FAIL · {gone}"


def test_all_skipped_is_something_to_look_at(tmp_path: Path) -> None:
    run = _run(tmp_path / "run", a=("skipped", "the test vectors are missing"))
    made = _saved(tmp_path, run)
    assert made.decision.headline == (
        "CI PASS · REVIEW · nothing was tested, every test was skipped"
    )


# The list of known failures.

_LIST = """version = 1
[[case]]
nodeid = "testcases/test_call_order.py::test_second_search"
note = "a second search starts although one is active"
reason = "honest_deviation"
kind = "lifecycle"
operation = "C_FindObjectsInit"
actual_ckr = "{answer}"
expected_ckr = ["CKR_OPERATION_ACTIVE"]
"""


@pytest.mark.parametrize(
    ("answer", "decision", "kinds"),
    [
        ("CKR_OK", "expected", ["crash", "not-listed", "old-deviation"]),
        (
            "CKR_CANCEL",
            "changed",
            ["crash", "known-failure-changed", "not-listed", "old-deviation"],
        ),
    ],
)
def test_the_list_says_what_became_of_each_failure(
    tmp_path: Path, answer: str, decision: str, kinds: list[str]
) -> None:
    listed = tmp_path / "known.toml"
    listed.write_text(_LIST.format(answer=answer), encoding="utf-8")
    made = _made(saved_run(tmp_path / "run", "crash"), known_failures=listed)
    assert made.kinds == kinds
    assert made.ci["known_failures"][0]["decision"] == decision
    assert "In the list of known failures (1)" in made.page
    said = decision.replace("expected", "as listed")
    assert f"- {said} (1): `test_call" in made.page


def test_a_baseline_does_not_switch_the_list_off(tmp_path: Path) -> None:
    """A new failure that is not in the list blocks. One of the baseline is to look at."""
    listed = tmp_path / "known.toml"
    listed.write_text(_LIST.format(answer="CKR_OK"), encoding="utf-8")
    old = _run(tmp_path / "old", a=WRONG)
    run = _run(tmp_path / "run", a=WRONG, b=WRONG)
    with_sessions(run)
    made = _saved(tmp_path, run, baseline=Reference(old, "main"), known_failures=listed)
    assert made.decision.headline == (
        "CI FAIL · 1 new failure not in the list of known failures · 1 failure, in main too"
    )


def test_an_accepted_failure_is_no_regression(tmp_path: Path) -> None:
    """The test passed before. Somebody has looked at it and put it into the list."""
    listed = tmp_path / "known.toml"
    listed.write_text(
        'version = 1\n[[case]]\nnodeid = "testcases/test_example.py::test_a"\n'
        'note = "see the issue"\nreason = "self_contradiction"\noperation = "C_Sign"\n',
        encoding="utf-8",
    )
    classification.clear()
    classification.record_as("self_contradiction", operation="C_Sign")
    (recorded,) = classification.serialize(classification.get_records())
    classification.clear()
    wrong = ("failed", recorded)
    old, run = _run(tmp_path / "old", a=OK, b=OK), _run(tmp_path / "run", a=wrong, b=OK)
    with_sessions(run)
    made = _saved(tmp_path, run, baseline=Reference(old, "main"), known_failures=listed)
    assert made.decision.headline.startswith("CI PASS · no regression against main · ")
    assert made.decision.headline.endswith("0 deviations, only known failures")
    assert made.outputs["regressions"] == "0" and made.outputs["failed"] == "1"
    assert made.ci["known_failures"][0]["decision"] == "expected"
    assert made.ci["findings"] == [] and "- as listed (1): `test_example.py" in made.page


@pytest.mark.parametrize("with_baseline", [False, True])
@pytest.mark.parametrize(
    ("policy", "result"), [("auto", "fail"), ("true", "fail"), ("false", "pass")]
)
def test_a_listed_failure_that_nobody_can_check_is_not_lost(
    tmp_path: Path, policy: Any, result: str, with_baseline: bool
) -> None:
    """Its rows in the log are ambiguous, so the list cannot say that it is the accepted one."""
    listed = tmp_path / "known.toml"
    text = _LIST.format(answer="CKR_GENERAL_ERROR").replace("test_call", "test_example")
    nodeid = text.partition('nodeid = "')[2].partition('"')[0]
    listed.write_text(text.replace(nodeid, "testcases/test_example.py::test_a"), encoding="utf-8")
    run = _run(tmp_path / "run", a=WRONG, b=OK)
    with_sessions(run)
    log = run / "report.jsonl"
    rows = log.read_text(encoding="utf-8").splitlines(keepends=True)
    call = next(row for row in rows if "test_a" in row and '"failed"' in row)
    log.write_text("".join([*rows[:-1], call, rows[-1]]), encoding="utf-8")
    old = Reference(_run(tmp_path / "old", a=WRONG, b=OK), "main") if with_baseline else None
    made = _saved(tmp_path, run, baseline=old, known_failures=listed, fail_on_findings=policy)
    assert made.ci["known_failures"][0]["decision"] == "ambiguous"
    assert made.decision.result == result
    assert "1 known failure is not as listed" in made.decision.headline


def test_a_damaged_list_is_an_error(tmp_path: Path) -> None:
    listed = tmp_path / "known.toml"
    listed.write_text("version = 7\n", encoding="utf-8")
    made = _made(saved_run(tmp_path / "run", "with-ecdsa"), known_failures=listed)
    assert made.decision.exit_code == 2
    assert "the list of known failures cannot be used" in made.decision.headline


# The profile.


def test_a_measurement_with_an_unexpected_answer_does_not_block(tmp_path: Path) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa", profile=True)
    made = _made(run, profile_requested=True, facts={"profile": "full"})
    assert made.decision.headline.startswith("CI PASS · -k ")
    assert made.kinds == ["measurement"] and made.ci["usable_as_baseline"] is True


def _cut(profile: Path) -> None:
    log = profile / "report.jsonl"
    log.write_bytes(b"".join(log.read_bytes().splitlines(keepends=True)[:8]))


@pytest.mark.parametrize(
    "damage",
    [
        _cut,
        lambda profile: (profile / "profile-selection.json").unlink(),
        lambda profile: shutil.rmtree(profile),
    ],
)
def test_a_profile_that_was_asked_for_has_to_be_complete(
    tmp_path: Path, damage: Callable[[Path], None]
) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa", profile=True)
    damage(run / "profile")
    for asked in (True, False):
        made = _made(run, profile_requested=asked, fail_on_findings="false")
        # Without the wish only a folder can say that there was one.
        whole = not asked and not (run / "profile").exists()
        assert made.ci["incomplete"] is not whole
        assert made.decision.result == ("pass" if whole else "fail")
        assert made.outputs["passed"] == "10"


def _measured_module(run: Path, **module: Any) -> None:
    """Let the results of the profile name this module."""
    path = run / "profile" / "results.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["provenance"]["module"] = module
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize(
    ("module", "says"),
    [
        ({"file": {"basename": "libsoftokn3.so"}}, "file libsoftokn3.so, and libsofthsm2.so"),
        ({"library_version": "2.6"}, "version 2.6, and 2.7"),
        ({"file": {"basename": "libsofthsm2.so", "sha256": "ab" * 32}}, "SHA-256 abababababab"),
    ],
)
@pytest.mark.parametrize("live", [True, False])
def test_the_profile_has_to_be_of_the_module_of_the_tests(
    tmp_path: Path, module: dict[str, Any], says: str, live: bool
) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa", profile=True)
    _measured_module(run, **module)
    made = _made(run, profile_requested=True) if live else _saved(tmp_path, run)
    assert made.decision.headline.startswith("CI FAIL · INCOMPLETE · the profile is of another")
    assert says in made.decision.headline
    assert "measurement" not in made.kinds, "what it measured is of no use here"


@pytest.mark.parametrize("policy", ["auto", "true", "false"])
def test_a_run_with_another_library_than_the_own_one_never_passes(
    tmp_path: Path, policy: str
) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa")
    path = run / "results.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    own, used = "~/openssl/lib/libcrypto.so.3", "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"
    data["provenance"]["module"]["replaced_libraries"] = [{"own": own, "used": used}]
    path.write_text(json.dumps(data), encoding="utf-8")
    made = _made(run, fail_on_findings=policy)
    assert made.decision.headline.startswith("CI FAIL · INCOMPLETE · the module runs with")
    assert made.outputs["usable-as-baseline"] == "false"
    for text in (made.page, made.summary):
        words = text.replace("\\", "")
        assert own in words and used in words
        assert "**What to do:** Install pkcs11-check with a Python" in text
        assert "`uv tool install --managed-python pkcs11-check`" in text


def test_a_profile_of_the_same_module_is_used(tmp_path: Path) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa", profile=True)
    data = json.loads((run / "results.json").read_text(encoding="utf-8"))
    _measured_module(run, **data["provenance"]["module"])
    made = _saved(tmp_path, run)
    assert made.decision.result == "pass" and made.kinds == ["measurement"]


# The files.


def test_names_from_a_module_have_no_effect_in_the_page(tmp_path: Path) -> None:
    bad = ("failed", finding("fail", "<img src=x> @somebody [x](http://x) | ` \n# CI PASS"))
    made = _saved(tmp_path, _run(tmp_path / "run", a=bad), variant_id="<i>@x")
    for text in (made.page, made.summary):
        shown = MarkdownIt().render(text)
        assert "<img" not in shown and 'href="http://x"' not in shown and "<i>" not in shown
        assert shown.count("<h1>") == 1 and " @somebody" not in text


def test_a_large_run_has_a_short_summary(tmp_path: Path) -> None:
    tests = {
        f"{number}": ("failed", finding("fail", f"{'wrong ' * 40}{chr(97 + number % 26) * number}"))
        for number in range(400)
    }
    run = _run(tmp_path / "run", **tests)
    made = _saved(tmp_path, run)
    assert len(made.summary.encode()) < 50_000 < len(made.page.encode())
    assert "The rest is in `page.md`." in made.summary
    assert made.summary.count("<details>") == made.summary.count("</details>")
    shutil.rmtree(tmp_path / "report")
    made = _saved(tmp_path, run, summary="full")
    assert made.summary == made.page


def test_a_long_part_leaves_room_for_the_first_line_of_the_next(tmp_path: Path) -> None:
    long = Section("one", ["its first line", "x" * ((48 << 10) - 120)])
    text = short(["# result"], [long, Section("two", ["another first line", "y" * 200])], ["end"])
    assert "its first line" in text and "another first line" in text
    assert text.startswith("# result") and text.endswith("end") and len(text) < 48 << 10


def test_the_heading_says_what_was_tested_and_how(tmp_path: Path) -> None:
    facts = {
        "sha": SHA,
        "ref_kind": "merge",
        "access": "pinless",
        "build": "Debug",
        "workers": 2,
    }
    phases = (
        Phase("options", "passed"),
        Phase("test", "passed", 192.0),
        Phase("profile", "passed"),
    )
    made = _made(
        saved_run(tmp_path / "run", "with-ecdsa"),
        variant_id="linux-openssl",
        phases=phases,
        facts=facts,
        baseline=Reference(SAVED / "with-ecdsa", "main@1234567"),
        since=Reference(SAVED / "with-ecdsa", "v2.7.0"),
    )
    head = made.summary.partition("\n10 passed")[0]
    for text in (
        "**linux-openssl** · `31ab40c` (merge) · compared with main\\@1234567",
        "compared with v2.7.0 · Debug",
        "`libsofthsm2.so` · SoftHSM",
        "OpenSSL 3.5.5",
        'Tests: -k "test\\_ec\\_import\\_coherence or test\\_slot" · **without a PIN**',
        "2 workers",
        "test 3 min",
    ):
        assert text in head
    assert "### Since v2.7.0: " in made.page


@pytest.mark.parametrize("policy", ["auto", "true", "false"])
def test_the_page_says_what_blocks_and_what_it_was_compared_with(
    tmp_path: Path, policy: Any
) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa")
    alone = _made(run, fail_on_findings=policy)
    assert f"without a baseline · `--fail-on-findings {policy}`" in alone.page
    assert alone.ci["fail_on_findings"] == policy
    again = _saved(
        tmp_path, run, fail_on_findings=policy, baseline=Reference(SAVED / "with-ecdsa", "main")
    )
    assert "without a baseline" not in again.page
    assert f"compared with main · `--fail-on-findings {policy}`" in again.page


def test_the_report_of_a_report_has_its_facts(tmp_path: Path) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa")
    first = _made(run, variant_id="linux", facts={"sha": SHA, "access": "pin"})
    again = _saved(tmp_path, run)
    assert again.ci["facts"] == first.ci["facts"]
    assert again.ci["phases"] == first.ci["phases"]


def test_ci_json_of_another_run_is_not_used(tmp_path: Path) -> None:
    other = saved_run(tmp_path / "other", "crash")
    _made(other, variant_id="other", facts={"sha": SHA})
    run = saved_run(tmp_path / "run", "with-ecdsa")
    shutil.copy(other / "ci.json", run)
    made = _saved(tmp_path, run)
    assert made.ci["facts"] == {"variant_id": "default"}
    assert made.decision.headline == "CI FAIL · INCOMPLETE · ci.json is from another run"


@pytest.mark.parametrize(
    ("name", "text", "says"),
    [
        ("ci.json", '{"schema": "pkcs11-check/ci/1",', "ci.json is damaged"),
        ("ci.json", "[]", "ci.json is damaged"),
        ("ci.json", '{"schema": "pkcs11-check/ci/9"}', "ci.json has another format"),
        ("log.txt", "== test\n", "ci.json is missing, and log.txt shows that there was one"),
    ],
)
def test_a_report_of_ci_without_its_whole_decision_is_incomplete(
    tmp_path: Path, name: str, text: str, says: str
) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa")
    (run / name).write_text(text, encoding="utf-8")
    made = _saved(tmp_path, run, fail_on_findings="false")
    assert made.decision.headline == f"CI FAIL · INCOMPLETE · {says}"
    assert made.outputs["passed"] == "10" and made.outputs["usable-as-baseline"] == "false"


def test_the_result_that_a_report_had_is_told(tmp_path: Path) -> None:
    """It had a baseline then. Now it has none, and passes."""
    run = saved_run(tmp_path / "run", "without-ecdsa")
    first = _made(run, baseline=Reference(SAVED / "with-ecdsa", "main"))
    assert first.decision.result == "fail"
    again = _saved(tmp_path, run)
    assert again.decision.result == "pass" and again.kinds == ["own-result"]
    assert "its result was: CI FAIL · 4 regressions against main" in again.summary


def test_a_failed_test_of_a_real_run_is_a_regression(tmp_path: Path) -> None:
    name = "test_slot.py::TestMechanismDiscovery::test_slot_has_mechanisms"
    rows: list[dict[str, Any]] = []
    run = saved_run(tmp_path / "run", "with-ecdsa", log=rows.extend)
    data = json.loads((run / "results.json").read_text(encoding="utf-8"))
    outcome_of(data, rows, name, "failed")
    (run / "results.json").write_text(json.dumps(data), encoding="utf-8")
    text = "".join(json.dumps(row) + "\n" for row in rows)
    (run / "report.jsonl").write_text(text, encoding="utf-8")
    made = _made(run, baseline=Reference(SAVED / "with-ecdsa", "main"))
    assert made.decision.headline == "CI FAIL · 1 regression against main"
    assert made.ci["baseline"]["regressions"][0]["test"] == name
