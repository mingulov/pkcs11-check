"""CI-only positive smoke gate. Run after a successful isolated test command."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate JSON field")
    return obj


def check_smoke(path: Path) -> str:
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
    if not summary["passed"]:
        raise ValueError("smoke requires at least one passing test")

    passed = set()
    with path.with_name("report.jsonl").open("rb") as stream:
        for line in stream:
            row = json.loads(line, object_pairs_hook=_unique)
            if not isinstance(row, dict):
                raise ValueError("malformed smoke report")
            node = row.get("nodeid")
            if (
                row.get("$report_type") == "TestReport"
                and row.get("when") == "call"
                and row.get("outcome") == "passed"
                and row.get("wasxfail") is None
                and isinstance(node, str)
                and node.strip()
            ):
                passed.add(node)
    if not passed:
        raise ValueError("no passing test call in the smoke report")
    return (
        f"smoke: {summary['passed']} passed, {summary['total']} total, "
        f"{len(passed)} distinct passing calls"
    )


if __name__ == "__main__":
    try:
        print(check_smoke(Path(sys.argv[1])))
    except (IndexError, OSError, ValueError, RecursionError) as exc:
        sys.exit(f"Smoke gate refused: {exc}")
