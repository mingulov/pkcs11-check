"""Small whole-tree census over readback-attribution findings.

Counts findings and effective states by status plus stable digests, without
pinning any single site's shape. Site-level regression now lives in the
fake-driven behavior tests; this census only notices that *something* in the
tree's attribution picture changed, so a reviewer looks.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from tests._readback_attribution_inventory import (
    STATUS_EXPLICIT_MECHANISM_GROUPING,
    STATUS_EXPLICIT_MECHANISM_READBACK,
    STATUS_NON_READBACK,
    STATUS_SAFE_MECHANISM_FREE_READBACK,
    STATUS_UNRESOLVED,
    STATUS_UNSAFE_INHERITED_READBACK,
    EmitterFinding,
    scan_tree,
)

_STATUS_VOCABULARY: tuple[str, ...] = (
    STATUS_EXPLICIT_MECHANISM_GROUPING,
    STATUS_EXPLICIT_MECHANISM_READBACK,
    STATUS_NON_READBACK,
    STATUS_SAFE_MECHANISM_FREE_READBACK,
    STATUS_UNRESOLVED,
    STATUS_UNSAFE_INHERITED_READBACK,
)

_CENSUS_EMITTERS: frozenset[str] = frozenset(
    {"classify", "record_as", "fail_as", "xfail_as", "assert_correct"}
)


@dataclass(frozen=True, slots=True)
class CensusDigest:
    """Pinned, machine-readable totals for a current-tree census."""

    total: int
    candidate_total: int
    file_total: int
    statuses: tuple[tuple[str, int], ...]
    state_statuses: tuple[tuple[str, int], ...]
    mixed_unsafe_states: int
    digest: str
    candidate_digest: str
    direct_emitter_census: tuple[tuple[str, int], ...]


def _canonical_finding(finding: EmitterFinding) -> dict[str, object]:
    return {
        "path": finding.path,
        "line": finding.line,
        "column": finding.column,
        "function": finding.function,
        "emitter": finding.emitter,
        "uncertain": finding.uncertain,
        "expression": finding.expression,
        "forwarded_parameters": list(finding.forwarded_parameters),
        "states": [
            {
                "operation": state.operation,
                "mechanism": state.mechanism,
                "inherit_mechanism": state.inherit_mechanism,
                "status": state.status,
                "caller": {
                    "path": state.caller.path,
                    "line": state.caller.line,
                    "column": state.caller.column,
                    "function": state.caller.function,
                },
            }
            for state in finding.states
        ],
    }


def _coordinate_free_finding(finding: EmitterFinding) -> dict[str, object]:
    """Return the canonical finding with every line/column zeroed for move diffing."""
    canonical = _canonical_finding(finding)
    canonical["line"] = 0
    canonical["column"] = 0
    states = canonical["states"]
    if isinstance(states, list):
        for state in states:
            if not isinstance(state, dict):
                continue
            caller = state.get("caller")
            if isinstance(caller, dict):
                caller["line"] = 0
                caller["column"] = 0
    return canonical


def census_digest(findings: Iterable[EmitterFinding]) -> str:
    """Return a stable SHA-256 over the complete canonical finding inventory.

    Identity is coordinate-free: findings hash by (path, function, emitter,
    expression, states) with lines/columns zeroed, and entries sort by
    serialized payload rather than source order. Inserting, deleting, or
    reordering unrelated code therefore leaves the digest untouched; only
    added/removed findings and status/content changes drift it.
    """
    payload = sorted(
        json.dumps(
            _coordinate_free_finding(finding),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        for finding in findings
    )
    return hashlib.sha256("\n".join(payload).encode()).hexdigest()


def direct_emitter_census(
    findings: Iterable[EmitterFinding],
) -> tuple[tuple[str, int], ...]:
    """Count source-level recognized emitters independently of state classification."""
    counts = Counter(finding.emitter for finding in findings if finding.emitter in _CENSUS_EMITTERS)
    return tuple(sorted(counts.items()))


def census_tree(root: Path) -> CensusDigest:
    """Return pinned totals/digests without asserting that the tree is clean."""
    all_findings = scan_tree(root)
    candidates = tuple(finding for finding in all_findings if finding.is_readback)
    finding_counts = Counter(finding.status for finding in all_findings)
    state_counts = Counter(state.status for finding in all_findings for state in finding.states)
    mixed_unsafe_states = sum(
        1
        for finding in all_findings
        if finding.status == STATUS_UNRESOLVED
        for state in finding.states
        if state.status == STATUS_UNSAFE_INHERITED_READBACK
    )
    return CensusDigest(
        total=len(all_findings),
        candidate_total=len(candidates),
        file_total=len({finding.path for finding in candidates}),
        statuses=tuple(
            sorted((status, finding_counts.get(status, 0)) for status in _STATUS_VOCABULARY)
        ),
        state_statuses=tuple(
            sorted((status, state_counts.get(status, 0)) for status in _STATUS_VOCABULARY)
        ),
        mixed_unsafe_states=mixed_unsafe_states,
        digest=census_digest(all_findings),
        candidate_digest=census_digest(candidates),
        direct_emitter_census=direct_emitter_census(all_findings),
    )
