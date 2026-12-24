"""Case-level JUnit for the strict planned merger.

Successes and skips can be counts-only in results.json. Project the
already verified owner ledgers, not ordinal names inferred from totals.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

from pkcs11_check.core._report_writers import (
    _append_junit_outcome,
    _junit_sanitize_xml_text,
    _junit_unique_identity,
)
from pkcs11_check.core.request_history import corrected_outcome
from pkcs11_check.core.run_metrics import MERGE_FAILURE_OUTCOMES
from pkcs11_check.core.shard_plan import ShardPlan


class CaseReport:
    """Optional projection; retain one verdict per ID and sparse vector notes."""

    def __init__(self) -> None:
        self.outcomes: dict[str, str] = {}
        self.details: dict[str, str] = {}
        self._unproven: dict[str, str] = {}

    def accept(self, ledger: Mapping[str, str], *, completed: bool) -> None:
        # An incomplete worker can contribute a finding, never clean credit.
        for nodeid, outcome in ledger.items():
            if completed or outcome in MERGE_FAILURE_OUTCOMES:
                self.outcomes[nodeid] = outcome
            else:
                self._unproven[nodeid] = outcome

    def correct(self, corrected: Mapping[str, Collection[str]]) -> None:
        """Take over the failures that only the comparison of the shards has shown."""
        for nodeid, phases in corrected.items():
            before = self.outcomes.get(nodeid, self._unproven.get(nodeid))
            after = corrected_outcome(before, phases)
            if after is not None and after != before:
                self.outcomes[nodeid] = after

    def observe_vector(self, nodeid: str, row: Mapping[str, Any]) -> None:
        """Consume the very same audited rows as vector-coverage.jsonl."""
        if row["state"] in ("unsupported", "unavailable"):
            self.details[nodeid] = row["state"] + ": " + json.dumps(row["reason"], sort_keys=True)
        if row["phase_outcomes"][2] in ("skipped", "xfailed") and self.outcomes.get(nodeid) in (
            "passed",
            "xpassed",
        ):
            self.outcomes[nodeid] = "unverified-teardown"

    def write(
        self,
        path: Path,
        plan: ShardPlan,
        summary: Mapping[str, Any],
        block: Mapping[str, Any],
        *,
        review_error: str | None = None,
    ) -> None:
        """One ID per admitted case, plus at most one explicit plan error.

        The aggregate can include unowned diagnostics or reject a policy
        even when every case is individually green. Never assign those
        signals to arbitrary tests, or count missing evidence as a pass.
        """
        present = {d["shard_id"] for d in block["shards"]}
        for shard in plan.shards:
            fallback = "unfinished" if shard.shard_id in present else "missing"
            for nodeid in shard.nodeids:
                self.outcomes.setdefault(nodeid, fallback)
        outcomes = Counter(self.outcomes.values())
        if outcomes.total() != len(plan.admitted):
            raise ValueError("case report differs from the admitted roster")
        problems: list[str] = []
        if review_error:
            problems.append(review_error)
        if summary.get("incomplete"):
            problems.append("incomplete merge")
        if any(d.get("worker_exit_code") in (2, 3) for d in block["shards"]):
            problems.append("worker diagnostic")
        if block.get("vector_requirement", {}).get("satisfied") is False:
            problems.append("vector requirement not satisfied")
        if block.get("vector_checks", {}).get("satisfied") is False:
            problems.append("positive vector checks not confirmed")
        for status in MERGE_FAILURE_OUTCOMES:
            if count := max(0, summary.get(status, 0) - outcomes[status]):
                problems.append(f"additional {status}: {count}")
        if problems:
            outcomes["plan-error"] += 1

        # Determine the header once per distinct status with the same
        # classifier as the sidecar. Stream individual elements without
        # building a second full tree or rewriting the output.
        buckets: Counter[str] = Counter()
        for outcome, count in outcomes.items():
            bucket = _append_junit_outcome(ET.Element("testcase"), outcome, "")
            buckets[bucket] += count
        seen: set[tuple[str, str]] = set()
        with path.open("xb") as stream:
            header = (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                f'<testsuite name="pkcs11-check" tests="{buckets.total()}" '
                f'failures="{buckets["failure"]}" errors="{buckets["error"]}" '
                f'skipped="{buckets["skipped"]}">\n'
            )
            stream.write(header.encode("ascii"))

            def emit(group: str, name: str, outcome: str, detail: str) -> None:
                group, clean = _junit_unique_identity(
                    seen, group, _junit_sanitize_xml_text(name), name
                )
                case = ET.Element("testcase", {"classname": group, "name": clean})
                _append_junit_outcome(case, outcome, detail)
                stream.write(ET.tostring(case, encoding="utf-8") + b"\n")

            for nodeid in plan.admitted:
                outcome = self.outcomes[nodeid]
                emit("pkcs11-check.cases", nodeid, outcome, self.details.get(nodeid, ""))
            if problems:
                emit("pkcs11-check.plan", "merge", "plan-error", "; ".join(problems))
            stream.write(b"</testsuite>\n")
