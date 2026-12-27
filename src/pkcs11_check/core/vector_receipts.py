"""Versioned vector coverage for a verified native planned bundle.

Consumes the existing receipt-bound artifacts, not directory listings,
worker-provided totals or a separate unbound CSV. A terminal owner and
a fully checked vector are deliberately different predicates.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pkcs11_check.core.request_history import corrected_outcome
from pkcs11_check.core.run_metrics import MERGE_FAILURE_OUTCOMES
from pkcs11_check.core.shard_execution import ShardReceiptV2
from pkcs11_check.core.shard_plan import ShardPlan, _strict_parse_json
from pkcs11_check.core.vector_coverage import _PHASES, VectorAudit
from pkcs11_check.core.vector_partition import vector_id

if TYPE_CHECKING:
    from pkcs11_check.core.vector_checks import VectorChecks

COVERAGE_FILE = "vector-coverage.jsonl"
_ELIGIBLE = ("checked", "partial_applicability", "no_applicable")
_INCOMPLETE = ("skipped", "unavailable", "unfinished", "missing")


def accepted_vector_measurement(source: ShardPlan, block: dict[str, Any], summary: Any) -> bool:
    """Admit clean terminal measurements, not partial salvage or unmet gates."""
    coverage = block.get("vector_coverage")
    return (
        isinstance(coverage, dict)
        and coverage["schema"] == 1
        and block.get("vector_requirement", {}).get("satisfied", True) is True
        and block.get("vector_checks", {}).get("satisfied", True) is True
        and coverage["accounting_complete"] is True
        and coverage["status"] in _ELIGIBLE
        and isinstance(summary, dict)
        and summary.get("incomplete") is False
        and summary.get("total") == len(source.admitted)
        and summary.get("passed", 0) + summary.get("skipped", 0) == len(source.admitted)
        and not block["missing_shard_ids"]
        and not block["nonterminal_shard_ids"]
        and not block["excluded_shard_ids"]
        and not block["unaccounted_nodeids"]
        and len(block["shards"]) == len(source.shards)
        and all(
            d["shard_id"] == i
            and d["included"]
            and d["state"] == "completed"
            and d["worker_exit_code"] == 0
            and d["public_exit_class"] == "clean"
            and not d["unaccounted_count"]
            for i, d in enumerate(block["shards"])
        )
    )


def _encode(obj: dict[str, Any]) -> bytes:
    return (
        json.dumps(
            obj, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode("utf-8")
        + b"\n"
    )


def _records(path: Path, expected: str | None) -> Iterator[dict[str, Any]]:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for i, line in enumerate(stream, 1):
            digest.update(line)
            if not line.endswith(b"\n"):
                raise ValueError(f"{path.name}:{i} torn vector evidence")
            row = _strict_parse_json(line, f"{path.name}:{i}")
            if not isinstance(row, dict):
                raise ValueError(f"{path.name}:{i} expected an object")
            yield row
    if digest.hexdigest() != expected:
        raise ValueError(f"{path.name}: vector evidence changed during merge")


def _audit(plan: ShardPlan, path: Path, receipt: ShardReceiptV2) -> dict[str, dict[str, Any]]:
    assignment = plan.shards[receipt.shard_id]
    audit = VectorAudit(
        assigned=assignment.nodeids,
        vector_files=plan.vector_files,
        capability=plan.capability_identity,
        observed_flags=plan.observed_flags,
    )
    ledger = {
        row["nodeid"]: row["outcome"]
        for row in _records(path / "outcomes.jsonl", receipt.artifact_sha256["outcomes"])
    }
    for event in _records(path / "report.jsonl", receipt.artifact_sha256["report"]):
        audit.observe(event)
    return audit.finish(ledger)


def _unknown(nodeid: str, missing: bool) -> dict[str, Any]:
    return {
        "id": vector_id(nodeid),
        "state": "missing" if missing else "unfinished",
        "verdict": None,
        "attempted": None,
        "checked": None,
        "reason": None,
        "phase_outcomes": [None, None, None],
        "phase_us": [None, None, None],
    }


def _corrected(row: dict[str, Any], phases: Mapping[str, str]) -> dict[str, Any]:
    """The row of a test with the new outcomes of ``phases``, seen with the other shards."""
    outcome = corrected_outcome(row["verdict"], phases)
    if outcome == row["verdict"]:
        return row
    seen = zip(_PHASES, row["phase_outcomes"], strict=True)
    after = [phases.get(name, each) for name, each in seen]
    return row | {"state": outcome, "verdict": outcome, "phase_outcomes": after}


def _status(counts: Counter[str], planned: int) -> str:
    if any(counts[s] for s in _INCOMPLETE):
        return "incomplete"
    if any(counts[s] for s in MERGE_FAILURE_OUTCOMES):
        return "findings"
    if counts["xfailed"] or counts["xpassed"]:
        return "expected_deviations"
    if counts["unsupported"] == planned:
        return "no_applicable"
    if counts["unsupported"]:
        return "partial_applicability"
    if counts["checked"] != planned:
        raise ValueError("unrecognized vector states")
    return "checked"


def write_vector_coverage(
    staging: Path,
    plan: ShardPlan,
    by_shard: dict[int, tuple[Path, ShardReceiptV2]],
    dispositions: list[dict[str, Any]],
    *,
    checks: VectorChecks | None = None,
    observe: Callable[[str, dict[str, Any]], None] | None = None,
    corrected: Mapping[str, Mapping[str, str]] | None = None,
) -> dict[str, Any]:
    """Bind the accepted attempt and enumerate even absent vector owners.

    Do not promote incomplete-worker evidence into accepted observations.
    A raw prefix remains available for diagnostics, with no clean credit.

    ``corrected`` names the tests that another shard sheds light on, and the new outcomes of
    their phases.
    """
    digest = hashlib.sha256()
    counts: Counter[str] = Counter()
    attempted = checked = positive_checks = skipped_teardowns = 0
    positive_files: set[str] = set()
    declared = set(plan.vector_files)
    disposition_by_id = {d["shard_id"]: d for d in dispositions}
    with (staging / COVERAGE_FILE).open("wb") as stream:
        for assignment in plan.shards:
            index = assignment.shard_id
            missing = index not in by_shard
            attempt = None
            audited = None
            if not missing:
                path, receipt = by_shard[index]
                disposition = disposition_by_id[index]
                attempt = receipt.attempt_id
                if receipt.state == "completed" and not declared.isdisjoint(assignment.files):
                    if not disposition["included"]:
                        raise ValueError("completed vector worker excluded from merge")
                    audited = _audit(plan, path, receipt)
                elif disposition["included"] and receipt.every_test_has_a_result:
                    # A crash after the last test, for example. It may have cut off the report.
                    with suppress(ValueError):
                        audited = _audit(plan, path, receipt)
            for nodeid in assignment.nodeids:
                if nodeid.partition("::")[0] not in declared:
                    continue
                row = _unknown(nodeid, missing) if audited is None else audited[nodeid]
                if corrected and nodeid in corrected:
                    row = _corrected(row, corrected[nodeid])
                if observe is not None:
                    observe(nodeid, row)
                counts[row["state"]] += 1
                attempted += int(row["attempted"] is True)
                checked += int(row["checked"] is True)
                # A non-call skip loses the ordinary precedence vote to
                # a passing call. A completed comparison is not proof of
                # completed teardown, even under an expected deviation.
                skipped_teardowns += int(row["phase_outcomes"][2] in ("skipped", "xfailed"))
                positive = row["state"] == "checked" and row["phase_outcomes"] == ["passed"] * 3
                if checks is not None:
                    checks.observe(nodeid, row, positive=positive)
                if positive:
                    positive_checks += 1
                    positive_files.add(nodeid.partition("::")[0])
                data = _encode(dict(row, nodeid=nodeid, shard_id=index, attempt_id=attempt))
                digest.update(data)
                stream.write(data)
    planned = sum(1 for n in plan.admitted if n.partition("::")[0] in declared)
    if not planned or counts.total() != planned:
        raise ValueError("vector coverage denominator mismatch")
    status = _status(counts, planned)
    if skipped_teardowns:
        status = "incomplete"
    return {
        "schema": 1,
        "path": COVERAGE_FILE,
        "sha256": digest.hexdigest(),
        "plan_id": plan.plan_id,
        "transport_id": plan.transport_id,
        "module_sha256": plan.module_sha256,
        "runtime_equivalence_sha256": plan.runtime_equivalence_sha256,
        "corpus_receipt_sha256": plan.corpus_receipt_sha256,
        "product_tree_sha256": plan.product_tree_sha256,
        "planned": planned,
        "attempted": attempted,
        "checked": checked,
        "positive_checks": positive_checks,
        "skipped_teardowns": skipped_teardowns,
        "without_checks": sorted(declared - positive_files),
        "states": dict(sorted(counts.items())),
        "status": status,
        "accounting_complete": status != "incomplete",
        "fully_checked": status == "checked",
    }


def vector_requirement(coverage: dict[str, Any], policy: str) -> dict[str, Any]:
    """An operator's acceptance rule, never a rewrite of the measured outcomes."""
    without = coverage["without_checks"]
    ok = coverage["fully_checked"] or (
        policy == "applicable" and coverage["status"] == "partial_applicability" and not without
    )
    return {"schema": 1, "policy": policy, "satisfied": ok, "without_checks": without}
