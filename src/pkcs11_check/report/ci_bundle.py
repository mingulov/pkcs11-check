"""The report of a CI run: ``ci.json``, ``outputs.txt``, ``summary.md`` and ``page.md``."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.provenance import known_run_ids
from pkcs11_check.report.ci_compare import Older
from pkcs11_check.report.ci_evidence import Seen, look
from pkcs11_check.report.ci_files import SCHEMA, write_files
from pkcs11_check.report.ci_page import page_text, summary_text
from pkcs11_check.report.ci_request import CiRequest
from pkcs11_check.report.ci_verdict import EXIT_CODES, Evidence, Result, decide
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


def finish(output: Path, request: CiRequest) -> Decision:
    """Decide about the run in ``output``, and write its report beside it."""
    return publish(output, output, request)


def publish(folder: Path, output: Path, request: CiRequest) -> Decision:
    """The same for a saved run in ``folder``. Damaged files are a result, not an exception."""
    try:
        return _write(output, look(folder, request), request)
    except Exception as exc:  # noqa: BLE001  # A run without any decision would be worse.
        why = f"the report cannot be made ({type(exc).__name__}: {without_folders(exc)})"
        verdict = decide(Evidence(error=why), request.fail_on_findings)
        facts = {"variant_id": request.variant_id, **request.facts}
        return _write(output, Seen(facts, request.phases or (), verdict), request)


def _write(output: Path, seen: Seen, request: CiRequest) -> Decision:
    verdict = seen.verdict
    counts = {key: seen.run.number(key) for key in COUNTS} if seen.run else {}
    baseline, since = _older(seen.baseline), _older(seen.since)
    compared = seen.evidence.compared
    receipt = {
        "schema": SCHEMA,
        "result": verdict.result,
        "exit_code": EXIT_CODES[verdict.result],
        "incomplete": verdict.incomplete,
        "review": verdict.review,
        "headline": verdict.headline,
        "points": [asdict(one) for one in verdict.points],
        "counts": counts,
        "regressions": seen.evidence.regressions if compared else None,
        "phases": [asdict(one) for one in seen.phases],
        "facts": dict(seen.facts),
        "baseline": {**baseline, **_differences(seen)},
        "since": since,
        "findings": [finding_record(one) for one in seen.problems],
        "known_failures": [dict(one) for one in seen.known],
        "usable_as_baseline": seen.run is not None and not verdict.incomplete,
        "run_ids": known_run_ids(seen.run.results.get("run_ids")) if seen.run else [],
    }
    outputs = {
        "result": verdict.result,
        "incomplete": verdict.incomplete,
        "regressions": receipt["regressions"],
        **{key: counts.get(key) for key in COUNTS},
        "baseline-status": baseline["status"],
        "since-status": since["status"],
        "usable-as-baseline": receipt["usable_as_baseline"],
        "headline": verdict.headline,
    }
    page, summary = page_text(seen), summary_text(seen, request.summary)
    write_files(output, page=page, summary=summary, outputs=outputs, receipt=receipt)
    return Decision(verdict.result, verdict.headline, EXIT_CODES[verdict.result])


def _older(older: Older | None) -> dict[str, Any]:
    if older is None:
        return {"status": "none"}
    return {
        "status": "not-compared" if older.reason else "compared",
        "name": older.name,
        "sha": older.sha,
        "reason": older.reason,
        "limits": list(older.limits),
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
