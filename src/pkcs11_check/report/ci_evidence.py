"""What one run and its older reports say for the decision. The page uses the same facts."""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, get_args

from pkcs11_check.core.compare_results import normalize_target
from pkcs11_check.core.expected_failures import load_policy, review_report
from pkcs11_check.core.run_metrics import child_subprocess_findings
from pkcs11_check.report.ci_compare import NO_NAME, Older, Report, compare, open_report
from pkcs11_check.report.ci_files import saved_notes
from pkcs11_check.report.ci_request import CiRequest, Phase, PhaseStatus
from pkcs11_check.report.ci_verdict import Evidence, Side, Verdict, decide
from pkcs11_check.report.page.compose import profile_gaps, tests_gaps
from pkcs11_check.report.page.problems import RAN, Problem, problems_of
from pkcs11_check.report.page.run import NO_LOG, Run, as_dict, as_list, with_skipped_files
from pkcs11_check.report.page.text import without_folders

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
    notes = report.notes if report else saved_notes(folder, {})
    phases = request.phases if request.phases is not None else tuple(_saved_phases(notes))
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
        why = next((_words(one) for one in phases if one.status in ("failed", "interrupted")), "")
        return _unusable(facts, phases, why or problem, request)
    return _judge(Report(report.run, facts), phases, request, known, unusable)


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


def _words(phase: Phase) -> str:
    return f"{phase.name}: {phase.message or phase.status}"


def _saved_phases(notes: Mapping[str, Any]) -> Iterator[Phase]:
    for one in map(as_dict, as_list(notes.get("phases"))):
        if one.get("status") in get_args(PhaseStatus):
            words = (str(one.get(key) or "") for key in ("message", "hint"))
            seconds = one.get("seconds")
            time = float(seconds) if isinstance(seconds, (int, float)) else 0.0
            yield Phase(str(one.get("name")), one["status"], time, *words)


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


def _missing(run: Run, phases: Sequence[Phase], request: CiRequest, *, profile: bool) -> list[str]:
    """Each part of the run that has no result."""
    found = [_words(one) for one in phases if one.status in ("failed", "interrupted")]
    # A saved report can be only the numbers. A run that has just ended has to have its log.
    live = request.phases is not None
    found += [gap for gap in tests_gaps(run) if live or gap != NO_LOG]
    if profile:
        found += [
            _words(one) for one in phases if one.name == "profile" and one.status == "skipped"
        ]
        found += profile_gaps(run)
        if run.ending is None and not any("profile: " in one for one in found):
            found.append("profile: it left no results")
    return found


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
    new = [name for name in other if worse and worse.earlier.get(name) in ("", "skipped")]
    helpers = child_subprocess_findings(run.results["units"])
    unnamed_helpers = max(0, run.number("child_crash", "child_timeout") - len(helpers))
    ending = run.ending if profile else None
    evidence = Evidence(
        missing=tuple(_missing(run, phases, request, profile=profile)),
        ran=run.number(*_OUTCOMES) + _units(run, "crashed") + _units(run, "timeout"),
        crashed=max(run.number("crashed"), _units(run, "crashed")),
        timeout=max(run.number("timeout"), _units(run, "timeout")),
        errors=run.number("error"),
        helpers=sum(normalize_target(name) not in accepted for name, _ in helpers)
        + unnamed_helpers,
        profile_crashes=ending.crashed + ending.timeout if ending else 0,
        regressions=len(regressions) + (worse.unnamed if worse else 0),
        gone=worse.gone if worse else (),
        new_failures=len(new),
        old_failures=len(other) - len(new) + nameless,
        vanished=worse.vanished_tests if worse else 0,
        limits=baseline.limits if baseline and compared else (),
        has_list=request.known_failures is not None and not unusable,
        list_problem=unusable,
        changed=len(changed),
        measurements=ending.failed if ending else 0,
        baseline=Side(baseline.name, baseline.reason) if baseline else None,
        since=Side(since.name, since.reason) if since else None,
    )
    lost = worse.lost - accepted if worse else frozenset()
    return Seen(
        report.facts,
        phases,
        decide(evidence, request.fail_on_findings, require_baseline=request.require_baseline),
        run,
        evidence,
        problems_of(run, worse.earlier if worse else None, lost=lost, known=accepted),
        regressions if worse else None,
        known,
        baseline,
        since,
    )
