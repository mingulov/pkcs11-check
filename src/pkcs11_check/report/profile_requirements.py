"""The requirements view of the offline Profile reporter."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator, Mapping
from typing import Any

from pkcs11_check.core.characterization.requirements import check_requirements
from pkcs11_check.raw.rv import ckr_name

RESULT_SCHEMA = "pkcs11-check/profile-requirements-result/1"
_SHOWN_DIFFERENT_INPUTS = 3
_STATES = {
    "satisfied": "satisfied",
    "mismatch": "observed mismatch",
    "refused": "observed refusal",
    "conflicting": "conflicting observations",
    "insufficient": "insufficient evidence",
}
_REASONS = {
    "attempt-failed": "the attempt failed before it recorded a result",
    "attempt-incomplete": "the attempt has no complete record",
    "check-method-not-accepted": "a match was checked with a method that is not accepted",
    "check-method-unknown": "a match does not say how it was checked",
    "different-input": "the operation was recorded with another input or context",
    "ended-early": "the process ended during the case",
    "no-matching-attempt": "no attempt with this input is in the report",
    "no-observation": "the case passed but recorded no result",
    "not-compared": "the output was not compared",
    "not-selected": "the case was not selected in this run",
    "partial-attempt": "the attempt was not completed",
    "report-unavailable": "the report cannot be read",
    "selected-no-attempt": "the case was selected, but no attempt is in the report",
    "setup-skipped": "the setup of the case was skipped",
    "skipped": "the case was skipped",
    "unbound-merge": "a merged report does not show whether the attempt was completed",
}


def requirements_document(
    requirements: list[dict[str, Any]],
    sha256: str,
    views: Mapping[str, dict[str, Any] | None],
    plans: Mapping[str, frozenset[str]],
    input_errors: list[dict[str, str]],
) -> dict[str, Any]:
    """Build the complete, deterministic result; the source reports stay as they are."""
    rows = check_requirements(requirements, views, plans)
    source_fields = (
        "sha256",
        "bytes",
        "phase_binding",
        "session_complete",
        "malformed_records",
        "invalid_observations",
    )
    return {
        "schema": RESULT_SCHEMA,
        "requirements_sha256": sha256,
        "runs": {
            label: None
            if view is None
            else {
                **{key: view["source"][key] for key in source_fields},
                "selection": "bound" if label in plans else "unknown",
                "states": dict(sorted(Counter(r["runs"][label]["state"] for r in rows).items())),
            }
            for label, view in views.items()
        },
        "requirements": rows,
        "input_errors": input_errors,
    }


def _evidence_line(item: dict[str, Any]) -> str:
    where = "no line" if item["line"] is None else f"line {item['line']}"
    facts = [item["result"].replace("-", " ")]
    if item["check_method"] is not None:
        facts.append(f"checked by {item['check_method'].replace('_', ' ')}")
    if item["ckr"] is not None:
        facts.append(ckr_name(item["ckr"]))
    if item["stage"] is not None:
        facts.append(f"stage {item['stage']}")
    if "not_attempted_reason" in item:
        facts.append(item["not_attempted_reason"].replace("_", " "))
    facts.append(f"collection {item['collection']}")
    return f"{json.dumps(item['node'], ensure_ascii=True)} ({where}): {', '.join(facts)}"


def requirements_lines(document: dict[str, Any]) -> Iterator[str]:
    yield "Requirements against saved Profile reports"
    yield "Missing evidence does not mean unsupported. Runs are judged one by one."
    for label, run in document["runs"].items():
        if run is None:
            yield f"{label}: report unavailable"
            continue
        states = ", ".join(f"{_STATES[state]} {n}" for state, n in run["states"].items())
        yield f"{label}: {states}"
        if excluded := run["malformed_records"] + run["invalid_observations"]:
            yield f"  {excluded} record(s) or value(s) could not be used; evidence may be missing."
    for row in document["requirements"]:
        yield f"\n{row['id']}: {row['operation']} {row['mechanism']}, {row['oracle']}"
        inputs = {"parameters": row["parameters"], "context": row["context"]}
        yield f"  input {json.dumps(inputs, sort_keys=True, ensure_ascii=True)}"
        yield f"  accepted checks: {', '.join(row['check_methods'])}"
        for label, cell in row["runs"].items():
            yield f"  {label}: {_STATES[cell['state']]}"
            for reason in cell["reasons"]:
                yield f"    {_REASONS[reason]}"
            for item in cell["evidence"]:
                yield f"    {_evidence_line(item)}"
            for near in cell["different_input"][:_SHOWN_DIFFERENT_INPUTS]:
                changes = "; ".join(
                    f"{key} required {json.dumps(value['required'])}, "
                    f"recorded {json.dumps(value['recorded'])}"
                    for key, value in near["differences"].items()
                )
                node = json.dumps(near["node"], ensure_ascii=True)
                yield f"    {node} (line {near['line']}): {changes}"
            if (more := len(cell["different_input"]) - _SHOWN_DIFFERENT_INPUTS) > 0:
                yield f"    {more} more input(s) of this operation in --json"
            if cell["suggested_target"] is not None:
                yield f"    case that measures this: --target {cell['suggested_target']}"
