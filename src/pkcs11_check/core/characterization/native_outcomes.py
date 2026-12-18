"""Interpret dedicated observations in the digest-bound native pytest stream."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pkcs11_check.core._report_records import _process_observations_from_user_properties
from pkcs11_check.core.characterization.codec import decode, read_file, require
from pkcs11_check.core.evidence import LedgerRow
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.report_log import user_property_values

PROPERTY = "pkcs11_characterization_v1"
REFUSALS: dict[str, Literal["unsupported", "rejected"]] = {
    "CKR_FUNCTION_NOT_SUPPORTED": "unsupported",
    "CKR_MECHANISM_INVALID": "rejected",
    "CKR_MECHANISM_PARAM_INVALID": "rejected",
}
Collection = Literal["passed", "failed", "skipped"]
Feature = Literal[
    "demonstrated", "unsupported", "rejected", "mismatch", "inconclusive", "not_measured"
]


@dataclass(frozen=True)
class Observation:
    collection: Collection = "failed"
    feature: Feature = "inconclusive"
    ckr: str | None = None
    detail: str | None = None


@dataclass
class RawFacts:
    claims: list[Any]
    cleanup: list[dict[str, Any]]
    teardown_claims: list[Any]


def read_observations(
    report: Path, expected_digest: str, expected_bytes: int, selected: set[str]
) -> tuple[dict[str, RawFacts], bool]:
    raw = read_file(report, 16 * 1024**2)
    require(
        len(raw) == expected_bytes and hashlib.sha256(raw).hexdigest() == expected_digest,
        "Raw characterization report does not match the native ledger.",
    )
    facts: dict[str, RawFacts] = defaultdict(lambda: RawFacts([], [], []))
    finalized = []
    for line in raw.split(b"\n"):
        if not line.strip():
            continue
        row = decode(line)
        if row.get("$report_type") == "TeardownFinalize":
            finalized.append(
                row.get("outcome") == "ok" and type(row.get("rv")) is int and row["rv"] == 0
            )
        if row.get("$report_type") != "TestReport":
            continue
        node = row.get("nodeid")
        if not isinstance(node, str) or (node := normalize_nodeid(node)) not in selected:
            continue
        phase = row.get("when")
        current = facts[node]
        if phase == "call":
            current.claims.extend(user_property_values(row, PROPERTY))
        elif phase == "teardown":
            current.teardown_claims.extend(user_property_values(row, PROPERTY))
        for event in _process_observations_from_user_properties(row.get("user_properties")):
            if event.get("kind") == "fixture_cleanup":
                current.cleanup.append({**event, "observed_phase": phase})
    return dict(facts), bool(finalized) and all(finalized)


def _known_close(event: dict[str, Any], node: str) -> bool:
    owner = event.get("parent_nodeid")
    return (
        isinstance(owner, str)
        and normalize_nodeid(owner) == node
        and event.get("observed_phase") == event.get("phase") == "teardown"
        and event.get("orphaned", False) is False
        and event.get("fixture") == "p11_public_raw_session"
        and event.get("operation") == "close_session"
        and event.get("outcome") == "ok"
        and type(event.get("rv")) is int
        and event["rv"] == 0
    )


def assess_observation(
    node: str, rows: list[LedgerRow], fact: RawFacts | None, *, held: bool, finalized: bool
) -> Observation:
    if held:
        return Observation(detail="Native evidence is held.")
    if fact is None or not rows or len({r.shard_id for r in rows}) != 1:
        return Observation(detail="The exact measurement record is missing or ambiguous.")
    phases = {r.phase: r.outcome.value for r in rows}
    if len(phases) != len(rows) or any(r.attempt != 1 or r.attempts_total != 1 for r in rows):
        return Observation(detail="Repeated or conflicting phase records.")
    if fact.teardown_claims and fact.teardown_claims != fact.claims:
        return Observation(detail="Call and teardown carry inconsistent measurement properties.")
    closed = len(fact.cleanup) == 1 and _known_close(fact.cleanup[0], node)
    if fact.cleanup and not closed:
        return Observation(detail="Session close failed or could not be attributed to this case.")
    if not fact.claims:
        if phases == {"setup": "skipped", "teardown": "passed"} or (
            phases == {"setup": "passed", "call": "skipped", "teardown": "passed"} and closed
        ):
            return Observation("skipped", "not_measured")
        return Observation(detail="No completed measurement was recorded.")
    if phases != {"setup": "passed", "call": "passed", "teardown": "passed"}:
        return Observation(detail="Native phases do not establish an unwrapped completed call.")
    if not closed or not finalized:
        return Observation(detail="Session close or module finalization was not confirmed.")
    if len(fact.claims) != 1 or not isinstance(witness := fact.claims[0], dict):
        return Observation(detail="Duplicate or malformed measurement property.")
    result = witness.get("result")
    if result in ("demonstrated", "mismatch") and set(witness) == {"result"}:
        return Observation("passed", result)
    ckr = witness.get("ckr")
    if set(witness) == {"result", "ckr"} and isinstance(ckr, str) and ckr in REFUSALS:
        if result == REFUSALS[ckr]:
            return Observation("passed", REFUSALS[ckr], ckr)
    return Observation(detail="Unrecognized or inconsistent measurement value.")
