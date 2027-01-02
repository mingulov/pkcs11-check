"""The report of a CI run: ``ci.json``, ``outputs.txt``, ``summary.md`` and ``page.md``."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.provenance import known_run_ids
from pkcs11_check.report.ci_compare import Older
from pkcs11_check.report.ci_evidence import Seen, glance, look, unreadable
from pkcs11_check.report.ci_files import SCHEMA, write_files
from pkcs11_check.report.ci_page import notice_text, page_text, summary_text
from pkcs11_check.report.ci_request import CiRequest
from pkcs11_check.report.ci_verdict import EXIT_CODES, Result, Verdict
from pkcs11_check.report.page.changes import around_of
from pkcs11_check.report.page.facts import module_of
from pkcs11_check.report.page.problems import Problem
from pkcs11_check.report.page.text import without_folders

COUNTS = ("passed", "failed", "crashed", "timeout", "skipped", "xfailed", "error", "total")
#: How many names of tests a list in ``ci.json`` has at most. ``report.jsonl`` has them all.
_NAMES = 1000
_EXAMPLES = 5


@dataclass(frozen=True)
class Decision:
    result: Result
    headline: str
    exit_code: int


def provisional(output: Path, request: CiRequest) -> None:
    """A decision that is true until :func:`finish` writes its own: a run can be killed before.

    GitHub gives a cancelled run 10 seconds, and the whole report of a large one can take longer.
    """
    try:
        seen = glance(output, request)
        page = notice_text(seen)
    except Exception as exc:  # noqa: BLE001  # It must never stop the run itself.
        seen = unreadable(exc, request)
        page = notice_text(seen)
    _write(output, seen, page, page, finished=False)


def finish(output: Path, request: CiRequest) -> Decision:
    """Decide about the run in ``output``, and write its report beside it."""
    return publish(output, output, request)


def publish(folder: Path, output: Path, request: CiRequest) -> Decision:
    """The same for a saved run in ``folder``. Damaged files are a result, not an exception."""
    try:
        return _report(output, look(folder, request), request)
    except Exception as exc:  # noqa: BLE001  # A run without any decision would be worse.
        return _report(output, unreadable(exc, request), request)


def _report(output: Path, seen: Seen, request: CiRequest) -> Decision:
    return _write(output, seen, page_text(seen), summary_text(seen, request.summary))


def _write(output: Path, seen: Seen, page: str, summary: str, *, finished: bool = True) -> Decision:
    # Before the tests are done, nobody knows the ID of the run.
    ids = known_run_ids(seen.run.results.get("run_ids")) if seen.run else []
    verdict = seen.verdict
    baseline, since = _older(seen.baseline), _older(seen.since)
    usable = seen.run is not None and not verdict.incomplete
    regressions = seen.evidence.regressions if seen.evidence.compared else None
    return write_report(
        output,
        verdict,
        {key: seen.run.number(key) for key in COUNTS} if seen.run else {},
        page=page,
        summary=summary,
        finished=finished,
        receipt={
            "regressions": regressions,
            "phases": [asdict(one) for one in seen.phases],
            "facts": dict(seen.facts),
            "baseline": {**baseline, **_differences(seen)},
            "since": since,
            "findings": [finding_record(one) for one in seen.problems],
            "known_failures": [dict(one) for one in seen.known],
            "usable_as_baseline": usable,
            "run_ids": ids if seen.run or finished else None,
        },
        outputs={
            "regressions": regressions,
            "baseline-status": baseline["status"],
            "since-status": since["status"],
            "usable-as-baseline": usable,
        },
    )


def write_report(
    output: Path,
    verdict: Verdict,
    counts: Mapping[str, int],
    *,
    page: str,
    summary: str,
    receipt: Mapping[str, Any],
    outputs: Mapping[str, object],
    finished: bool = True,
) -> Decision:
    """Write the files. What each decision has comes first, then ``receipt`` and ``outputs``."""
    code = EXIT_CODES[verdict.result]
    head = {
        "schema": SCHEMA,
        "result": verdict.result,
        "exit_code": code,
        "incomplete": verdict.incomplete,
        "finished": finished,
        "review": verdict.review,
        "headline": verdict.headline,
        "fail_on_findings": verdict.policy,
        "points": [asdict(one) for one in verdict.points],
        "counts": dict(counts),
    }
    lines = {
        "result": verdict.result,
        "incomplete": verdict.incomplete,
        "finished": finished,
        "review": verdict.review,
        **{key: counts.get(key) for key in COUNTS},
        **outputs,
        "headline": verdict.headline,
    }
    write_files(output, page=page, summary=summary, outputs=lines, receipt={**head, **receipt})
    return Decision(verdict.result, verdict.headline, code)


def _older(older: Older | None) -> dict[str, Any]:
    if older is None:
        return {"status": "none"}
    return {
        "status": "not-compared" if older.reason else "compared",
        "name": older.name,
        "sha": older.sha,
        "reason": older.reason,
        "limits": [*older.limits, *older.unsure],
    }


def _differences(seen: Seen) -> Mapping[str, Any]:
    """What is different from the baseline, by name."""
    older, run = seen.baseline, seen.run
    if run is None or older is None or older.report is None or seen.regressions is None:
        return {}
    before, worse = older.report.run, older.worse
    regressions = [
        {"test": name, "before": was, "after": run.cases[name].outcome}
        for name, was in seen.regressions.items()
        if name in run.cases
    ]
    return {
        "changed": around_of(run, before, module_of(run), module_of(before)),
        "regressions": regressions[:_NAMES],
        "vanished": list(worse.vanished[:_NAMES]),
        "gone": list(worse.gone),
    }


def finding_record(one: Problem) -> dict[str, Any]:
    cause = one.cause
    return {
        "outcome": cause.outcome,
        "state": one.state,
        "before": one.before,
        "severity": cause.severity,
        "function": cause.function,
        "answer": cause.answer,
        "mechanisms": list(cause.mechanisms),
        "text": without_folders(cause.text),
        "tests": len(cause.tests),
        "examples": [case.name for case in cause.tests[:_EXAMPLES]],
    }
