"""What one run and its older reports say for the decision. The page uses the same facts."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from pkcs11_check.core.compare_results import normalize_target
from pkcs11_check.core.expected_failures import load_policy, review_report
from pkcs11_check.core.run_metrics import child_subprocess_findings
from pkcs11_check.report.ci_compare import (
    NO_NAME,
    Older,
    Report,
    compare,
    gaps_of,
    not_compared,
    open_report,
    saved_phases,
    unfinished,
)
from pkcs11_check.report.ci_files import saved_notes
from pkcs11_check.report.ci_request import CiRequest, Phase
from pkcs11_check.report.ci_verdict import Evidence, Side, Verdict, decide
from pkcs11_check.report.page.causes import causes
from pkcs11_check.report.page.compose import numbers
from pkcs11_check.report.page.facts import selection_text
from pkcs11_check.report.page.problems import RAN, Problem, problems_of
from pkcs11_check.report.page.run import (
    NO_LOG,
    Run,
    as_dict,
    as_list,
    read_numbers,
    with_skipped_files,
)
from pkcs11_check.report.page.text import one_line, without_folders

_OUTCOMES = ("passed", "failed", "xfailed", "xpassed", "error", "crashed", "timeout")


@dataclass(frozen=True)
class Seen:
    """Everything about one run that the files of the report are made from."""

    facts: Mapping[str, Any]
    phases: tuple[Phase, ...]
    verdict: Verdict
    #: None if there is no usable result.
    run: Run | None = None
    evidence: Evidence = Evidence()
    problems: Sequence[Problem] = ()
    #: Each test that got worse -> what it was before.
    regressions: Mapping[str, str] | None = None
    #: The tests that were regressions when a saved report was made.
    got_worse: frozenset[str] = frozenset()
    known: Sequence[Mapping[str, Any]] = ()
    baseline: Older | None = None
    since: Older | None = None


def look(folder: Path, request: CiRequest) -> Seen:
    """Read the run in ``folder``, compare it, and decide."""
    try:
        report, problem = open_report(folder), ""
    except ValueError as exc:
        # A run that could not begin has no results, but ci.json can say why.
        report, problem = None, str(exc)
    notes = report.notes if report else saved_notes(folder, {})[0]
    phases = request.phases if request.phases is not None else saved_phases(notes)
    given = {key: value for key, value in request.facts.items() if value is not None}
    facts = {"variant_id": NO_NAME, **as_dict(notes.get("facts")), **given}
    if request.variant_id != NO_NAME:
        facts["variant_id"] = request.variant_id
    if report and not problem and not _has_result(report.run):
        problem = "no test was selected"
    try:
        known, unusable = _review(report.run if report else None, request.known_failures)
    except (OSError, ValueError) as exc:
        problem = f"the list of known failures cannot be used: {exc}"
    if report is None or problem:
        return _unusable(facts, phases, next(iter(unfinished(phases)), problem), request)
    return _judge(replace(report, facts=facts), phases, request, known, unusable)


def glance(folder: Path, request: CiRequest) -> Seen:
    """The same in an instant, for a run that is not at its end or may not get the time for it."""
    phases = request.phases or ()
    if not unfinished(phases):
        phases += (Phase("report", "interrupted", message="it was not finished"),)
    try:
        run = read_numbers(folder)
    except ValueError:
        run = None
    baseline, since = (
        not_compared(one, one.missing or "the run ended before") if one else None
        for one in (request.baseline, request.since)
    )
    crashed, timeout, errors = (
        run.number(key) if run else 0 for key in ("crashed", "timeout", "error")
    )
    evidence = Evidence(
        missing=tuple(unfinished(phases)),
        ran=1,  # Or nobody knows it yet.
        crashed=crashed,
        timeout=timeout,
        errors=errors,
        baseline=Side(baseline.name, baseline.reason) if baseline else None,
        since=Side(since.name, since.reason) if since else None,
    )
    return Seen(
        {"variant_id": request.variant_id, **request.facts},
        phases,
        decide(evidence, request.fail_on_findings, require_baseline=request.require_baseline),
        run,
        evidence,
        baseline=baseline,
        since=since,
    )


def unreadable(exc: Exception, request: CiRequest) -> Seen:
    """A run whose files are damaged in a way that nobody has foreseen."""
    why = f"the report cannot be made ({type(exc).__name__}: {without_folders(exc)})"
    facts = {"variant_id": request.variant_id, **request.facts}
    return _unusable(facts, request.phases or (), why, request)


def _unusable(
    facts: Mapping[str, Any], phases: tuple[Phase, ...], why: str, request: CiRequest
) -> Seen:
    evidence = Evidence(error=why)
    return Seen(facts, phases, decide(evidence, request.fail_on_findings), evidence=evidence)


def _units(run: Run, status: str) -> int:
    return sum(as_dict(unit).get("status") == status for unit in run.results["units"])


def _has_result(run: Run) -> bool:
    died = _units(run, "crashed") + _units(run, "timeout")
    return run.number("skipped", *_OUTCOMES) + died > 0


def _review(run: Run | None, path: Path | None) -> tuple[list[dict[str, Any]], str]:
    """What became of each listed failure, and why nobody can say it, if so."""
    if path is None:
        return [], ""
    policy = load_policy(path)
    if run is None:
        return [], ""
    log = run.folder / "report.jsonl"
    if not log.is_file():
        return [], "report.jsonl is missing"
    review = review_report(policy, log, run.results["summary"])
    if review["status"] != "reviewed":
        return [], "report.jsonl is damaged or has no end"
    return list(review["cases"]), ""


def _scope(run: Run) -> str:
    numbers_of = numbers(run).replace(" · ", ", ")
    known = ", only known failures" if run.number("failed") else ""
    return f"{one_line(selection_text(run))}: {numbers_of}{known}"


def _own_result(notes: Mapping[str, Any]) -> str:
    """The heading that a saved report got, if it had a whole decision and did not pass."""
    result = notes.get("result")
    if result not in ("fail", "error") or notes.get("finished") is False:
        return ""
    return one_line(notes.get("headline") or result)


def _got_worse(notes: Mapping[str, Any]) -> frozenset[str]:
    rows = as_list(as_dict(notes.get("baseline")).get("regressions"))
    return frozenset(str(as_dict(one).get("test")) for one in rows)


def _causes(run: Run, named: Mapping[str, list[str]]) -> dict[str, int]:
    """How many causes the tests of each kind have."""
    return {
        kind: len(causes([run.cases[name] for name in names], {"failed", "xfailed"}))
        for kind, names in named.items()
    }


def _judge(
    report: Report,
    phases: tuple[Phase, ...],
    request: CiRequest,
    known: list[dict[str, Any]],
    unusable: str,
) -> Seen:
    run = report.run
    # A folder with a profile says that somebody wanted one, also if nothing else does.
    profile = (
        request.profile_requested
        or report.facts.get("profile") == "full"
        or (run.folder / "profile").is_dir()
    )
    baseline = compare(report, request.baseline) if request.baseline else None
    since = compare(report, request.since, only_shown=True) if request.since else None
    decided = {normalize_target(one["nodeid"]): one["decision"] for one in known}
    accepted = {name for name, decision in decided.items() if decision == "expected"}
    compared = baseline is not None and not baseline.reason
    worse = baseline.worse if baseline and compared else None
    if worse and baseline and baseline.report:
        run = with_skipped_files(run, baseline.report.run.cases)

    def counts(name: str) -> bool:
        return name not in accepted and name.partition("::")[0] not in run.unconfirmed

    regressions = {
        name: before
        for name, before in (worse.earlier if worse else {}).items()
        if before in RAN and counts(name)
    }
    failed = [case.name for case in run.cases.values() if case.outcome == "failed"]
    nameless = max(0, run.number("failed") - len(failed))
    # A listed test that failed and was not accepted, also if nobody can say how it failed.
    changed = {name for name in failed if name in decided and name not in accepted}
    changed |= {name for name, decision in decided.items() if decision == "changed"}
    other = [name for name in failed if counts(name) and name not in {*regressions, *changed}]
    helpers = child_subprocess_findings(run.results["units"])
    unnamed_helpers = max(0, run.number("child_crash", "child_timeout") - len(helpers))
    # These are crashes already, and no failures besides.
    watched = {normalize_target(name) for name, _ in helpers}
    unnamed_watchers = min(nameless, unnamed_helpers)
    watchers = sum(name in watched for name in other) + unnamed_watchers
    other = [name for name in other if name not in watched]
    new = [name for name in other if worse and worse.earlier.get(name) in ("", "skipped")]
    xfailed = [case.name for case in run.cases.values() if case.outcome == "xfailed"]
    unnamed_deviations = max(0, run.number("xfailed") - len(xfailed))
    deviations = [name for name in xfailed if counts(name)]
    deviations = [name for name in deviations if name not in {*regressions, *changed}]
    deviates = worse.deviates if worse else frozenset()
    new_deviations = [name for name in deviations if name in deviates]
    named = {
        "new-failure": new,
        "old-failure": [name for name in other if name not in new],
        "new-deviation": new_deviations,
        "old-deviation": [name for name in deviations if name not in deviates],
    }
    ending = run.ending if profile else None
    gaps = gaps_of(report, phases, profile=profile)
    # A saved report can be only the numbers. A run that has just ended has to have its log.
    saved = request.phases is None
    evidence = Evidence(
        scope=_scope(run),
        missing=tuple(gap for gap in gaps if not saved or gap != NO_LOG),
        no_log=NO_LOG if saved and NO_LOG in gaps else "",
        own=_own_result(report.notes) if saved else "",
        ran=run.number(*_OUTCOMES) + _units(run, "crashed") + _units(run, "timeout"),
        crashed=max(run.number("crashed"), _units(run, "crashed")),
        timeout=max(run.number("timeout"), _units(run, "timeout")),
        errors=run.number("error"),
        helpers=sum(normalize_target(name) not in accepted for name, _ in helpers)
        + unnamed_helpers,
        watchers=watchers,
        profile_crashes=ending.crashed + ending.timeout if ending else 0,
        regressions=len(regressions) + (worse.unnamed if worse else 0),
        gone=worse.gone if worse else (),
        new_failures=len(new),
        old_failures=len(other) - len(new) + nameless - unnamed_watchers,
        new_deviations=len(new_deviations),
        old_deviations=len(deviations) - len(new_deviations) + unnamed_deviations,
        causes=_causes(run, named) if not nameless + unnamed_deviations else {},
        limits=baseline.limits if baseline else (),
        unsure=baseline.unsure if baseline else (),
        has_list=request.known_failures is not None and not unusable,
        list_problem=unusable,
        changed=len(changed),
        measurements=ending.failed if ending else 0,
        baseline=Side(baseline.name, baseline.reason) if baseline else None,
        since=Side(since.name, since.reason) if since else None,
    )
    lost = (worse.lost | worse.deviates) - accepted if worse else frozenset()
    return Seen(
        report.facts,
        phases,
        decide(evidence, request.fail_on_findings, require_baseline=request.require_baseline),
        run,
        evidence,
        problems_of(run, worse.earlier if worse else None, lost=lost, known=accepted),
        regressions if worse else None,
        _got_worse(report.notes) if saved else frozenset(),
        known,
        baseline,
        since,
    )
