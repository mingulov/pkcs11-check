"""CI-only gate for a run against a module with known findings.

The run exits nonzero while a known finding exists, so the exit code cannot gate
it. This gate reads the --expected-failures review of that run instead.

The review cannot list a failure that no test classified. --unclassified names
those, one "nodeid CKR_NAME" per line, matched against report.jsonl beside the
results: the same test refused with the same code.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pkcs11_check.core.nodeids import testcases_tail
from pkcs11_check.core.report_log import user_property_values
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS

_NEVER = ("error", "crashed", "timeout", "crash_limited", "child_crash", "child_timeout")


def _unclassified(listing: Path, report: Path) -> tuple[int, list[str]]:
    """How many listed tests failed as listed, and a line about each of them."""
    wanted: dict[str, str] = {}
    for line in listing.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            node, code = line.rsplit(" ", 1)
            wanted[node] = code
    seen: set[str] = set()
    with report.open("rb") as stream:
        for line_bytes in stream:
            row = json.loads(line_bytes)
            if row.get("$report_type") != "TestReport" or row["when"] != "call":
                continue
            node = testcases_tail(row["nodeid"])
            if node not in wanted or row["outcome"] != "failed":
                continue
            for records in user_property_values(row, "pkcs11_classification"):
                if (
                    len(records) == 1
                    and records[0]["reason"] == "unclassified"
                    and f"Unexpected CK_RV {wanted[node]};" in records[0]["summary"]
                ):
                    seen.add(node)
    lines = [
        f"known unclassified finding, {'expected' if n in seen else 'not failing'}: {n}"
        for n in wanted
    ]
    return len(seen), lines


def check_gate(
    path: Path,
    *,
    exit_code: int,
    min_total: int,
    min_passed: int,
    unclassified: Path | None = None,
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
    review = doc.get("expected_failures")
    if not review or review["status"] != "reviewed":
        raise ValueError("no verified --expected-failures review")
    lines = [f"known finding, {c['decision']}: {c['nodeid']}" for c in review["cases"]]
    new = review["remaining"]["failed"]
    if unclassified is not None:
        known, more = _unclassified(unclassified, path.with_name("report.jsonl"))
        new -= known
        lines += more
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
    parser.add_argument("--unclassified", type=Path)
    args = parser.parse_args()
    try:
        print(
            check_gate(
                args.results,
                exit_code=args.exit_code,
                min_total=args.min_total,
                min_passed=args.min_passed,
                unclassified=args.unclassified,
            )
        )
    except (OSError, KeyError, TypeError, ValueError) as exc:
        sys.exit(f"Gate refused: {exc}")


if __name__ == "__main__":
    main()
