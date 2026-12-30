"""CI-only gate for a run against a module with known findings.

The run exits nonzero while a known finding exists, so the exit code cannot gate
it. This gate reads the --expected-failures review of that run instead.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS

_NEVER = ("error", "crashed", "timeout", "crash_limited", "child_crash", "child_timeout")


def check_gate(
    path: Path,
    *,
    exit_code: int,
    min_total: int,
    min_passed: int,
) -> str:
    """Return the known findings as text, or raise for anything new or missing."""
    if exit_code not in (0, 1):
        raise ValueError(f"the test run exited with {exit_code}")
    doc = json.loads(path.read_bytes())
    summary = doc["summary"]
    if summary.get("incomplete") is not False:
        raise ValueError("the run is incomplete")
    if sum(summary[key] for key in RESULT_OUTCOME_KEYS) != summary["total"]:
        raise ValueError("inconsistent total")
    for key in _NEVER:
        if summary[key] != 0:
            raise ValueError(f"the run reports {key}={summary[key]}")
    if summary["total"] < min_total or summary["passed"] < min_passed:
        raise ValueError(
            f"too few tests: total={summary['total']} (at least {min_total}), "
            f"passed={summary['passed']} (at least {min_passed})"
        )
    if (exit_code != 0) != (summary["failed"] != 0):
        raise ValueError(f"failed={summary['failed']}, run exit code {exit_code}")
    review = doc.get("expected_failures")
    if review is None:
        # A job without a list of known findings: nothing may fail.
        if summary["failed"] != 0:
            raise ValueError(f"failed={summary['failed']}, run exit code {exit_code}")
        review = {"status": "reviewed", "cases": [], "remaining": {"failed": 0}}
    if not review or review["status"] != "reviewed":
        raise ValueError("no verified --expected-failures review")
    lines = [f"known finding, {c['decision']}: {c['nodeid']}" for c in review["cases"]]
    unseen = [c["nodeid"] for c in review["cases"] if c["decision"] == "not_observed"]
    if unseen:
        lines.append(f"in the list, but not run or renamed: {', '.join(unseen)}")
        raise ValueError("\n".join(lines))
    new = review["remaining"]["failed"]
    if new != 0:
        lines.append(f"{new} failed test(s) are not in the list of known findings")
        raise ValueError("\n".join(lines))
    lines.append(
        f"total={summary['total']} passed={summary['passed']} failed={summary['failed']} "
        f"xfailed={summary['xfailed']} skipped={summary['skipped']}"
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    for name in ("--exit-code", "--min-total", "--min-passed"):
        parser.add_argument(name, type=int, required=True)
    args = parser.parse_args()
    try:
        print(
            check_gate(
                args.results,
                exit_code=args.exit_code,
                min_total=args.min_total,
                min_passed=args.min_passed,
            )
        )
    except (OSError, KeyError, TypeError, ValueError) as exc:
        sys.exit(f"Gate refused: {exc}")


if __name__ == "__main__":
    main()
