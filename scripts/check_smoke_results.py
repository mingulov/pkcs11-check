"""CI-only positive smoke gate. Run after a successful isolated test command.

Usage: python scripts/check_smoke_results.py RESULTS_JSON [MINIMUM]

MINIMUM is the least number of passed tests. It is well below what the job passes today, so that
a selection which shrinks does not stay green.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from pkcs11_check.core._report_records import extract_run_ids_from_jsonl
from pkcs11_check.core.report_log import (
    lifecycle_failed,
    logical_test_vote,
    map_report_record_outcome,
    outcome_is_higher,
)
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from pkcs11_check.provenance import same_runs


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate JSON field")
    return obj


def _passing_owners(path: Path) -> int:
    """Require a winning passed call, not an earlier call later superseded."""
    winners: dict[str, str] = {}
    with path.open("rb") as stream:
        for line in stream:
            row = json.loads(line, object_pairs_hook=_unique)
            if not isinstance(row, dict):
                raise ValueError("malformed smoke report")
            if row.get("$report_type") != "TestReport":
                if lifecycle_failed(row):
                    raise ValueError(f"smoke reports a {row['$report_type']} failure")
                continue
            node = row.get("nodeid")
            phase = row.get("when")
            if (
                not isinstance(node, str)
                or not node.strip()
                or phase not in ("setup", "call", "teardown")
                or row.get("outcome") not in ("passed", "failed", "skipped")
            ):
                raise ValueError("invalid smoke TestReport")
            vote = logical_test_vote(phase, map_report_record_outcome(row))
            if vote in ("error", "failed", "crashed"):
                raise ValueError(f"smoke reports {vote} in {phase}")
            if vote is not None and outcome_is_higher(vote, winners.get(node)):
                winners[node] = vote
    return sum(result == "passed" for result in winners.values())


def check_smoke(path: Path, minimum: int = 1) -> str:
    """Require a complete result and a real passing call, not just a fixture pass."""
    doc = json.loads(path.read_bytes(), object_pairs_hook=_unique)
    summary = doc.get("summary") if isinstance(doc, dict) else None
    if not isinstance(summary, dict) or summary.get("incomplete") is not False:
        raise ValueError("missing or incomplete smoke summary")
    for key in (*RESULT_OUTCOME_KEYS, "total", "child_crash", "child_timeout"):
        if type(summary.get(key)) is not int or summary[key] < 0:
            raise ValueError(f"invalid or missing smoke counter: {key}")
    if sum(summary[k] for k in RESULT_OUTCOME_KEYS) != summary["total"]:
        raise ValueError("inconsistent smoke total")
    for key in (
        "failed",
        "error",
        "crashed",
        "timeout",
        "crash_limited",
        "child_crash",
        "child_timeout",
    ):
        if summary[key]:
            raise ValueError(f"smoke reports {key}={summary[key]}")
    if summary["passed"] < max(minimum, 1):
        raise ValueError(f"smoke requires {max(minimum, 1)} passed tests, not {summary['passed']}")

    report = path.with_name("report.jsonl")
    if same_runs(doc, extract_run_ids_from_jsonl(report)) is False:
        raise ValueError("results.json and report.jsonl are from different runs")
    # Static skips need no call; every claimed pass needs its own winner.
    passed = _passing_owners(report)
    if summary["passed"] > passed:
        raise ValueError("smoke summary exceeds the distinct winning passing calls")
    return (
        f"smoke: {summary['passed']} passed, {summary['total']} total, "
        f"{passed} distinct passing calls"
    )


if __name__ == "__main__":
    try:
        print(check_smoke(Path(sys.argv[1]), *map(int, sys.argv[2:3])))
    except (IndexError, OSError, ValueError, RecursionError) as exc:
        sys.exit(f"Smoke gate refused: {exc}")
