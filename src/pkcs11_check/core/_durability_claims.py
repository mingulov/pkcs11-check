"""Durability claims leaf: which probe evidence the records in a report log claim.

Imports only ``counters_schema``, ``report_log`` and the other leaves; never the facade.
Private module: external importers use ``_counters_durability`` (the facade).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from pkcs11_check.core._durability_io import (
    _committed_from_jsonl_lines,
    _first_accepted_sessions,
    _iter_valid_test_entries,
)
from pkcs11_check.core._durability_staging import _receipt_keys
from pkcs11_check.core.counters_schema import TEST_ENTRY_PROPERTY, is_session_record
from pkcs11_check.core.report_log import can_contain, is_test_report_line


def _session_claimed_receipts_from_jsonl_lines(
    lines: Iterable[bytes],
) -> dict[str, set[tuple[str, int]]]:
    """Derive session-attributed folded-probe claims from JSONL lines (#88R43-B-LB-2).

    The session arm of :func:`_claimed_receipts_from_jsonl_lines`
    alone (same shared first-accepted selection, #88R40-3): only the
    record extraction folds may claim, and only when it also passes
    the strict gate. Claim-source attribution for the committed
    session-claim gate: a session-claimed suppression answers to the
    authoritative session's own volumes, while an entry-claimed-only
    suppression keeps its legacy story (the version verdict on
    non-committed routes). Never raises.
    """
    snap = list(lines)
    claims: dict[str, set[tuple[str, int]]] = {}
    for (_run, session_uuid), (record, _scope) in _first_accepted_sessions(snap).items():
        if not is_session_record(record):
            continue
        keys = _receipt_keys(record.get("receipts"))
        if keys:
            claims.setdefault(session_uuid, set()).update(keys)
    return claims


def _claim_for_entry(
    claims: dict[str, set[tuple[str, int]]], uuid: str, entry: dict[str, Any]
) -> None:
    # Entry receipts and entry consumed proofs both claim
    # before orphan adoption: a teardown entry that survives
    # a failed journal publish still suppresses the retained
    # orphan (codex RC4-R3). Suppression-only: claims never
    # earn extractor rows.
    keys = _receipt_keys(entry.get("receipts")) | _receipt_keys(entry.get("consumed_probes"))
    if keys:
        claims.setdefault(uuid, set()).update(keys)


def _claimed_receipts_from_jsonl_lines(
    lines: Iterable[bytes],
) -> dict[str, set[tuple[str, int]]]:
    """Derive folded-probe claims from already-read JSONL lines (#88R26-1).

    Claims ride C4-valid sessions and valid per-test entries (first-match
    ``user_property``, mirroring the committed-sets gate); uuid-less
    records claim nothing (unattributable). The orphan collector unions
    these with the producer's durable file receipts: either holder proves
    the probe evidence durable, so the orphan suppresses instead of
    folding twice. Claims stay global across runs deliberately (receipt
    identities are unique per probe child; per-round scoping would break
    cross-round dedup the resume track relies on) -- see the review
    report for the full tradeoff.

    Callers that need sessions and claims from the same file read once
    and derive both, so a fault between two reads can never split
    authority from claims. The session arm reads the shared
    first-accepted selection (#88R40-3): only the record extraction
    folds may claim, and only when it also passes the strict gate;
    the entry arm is unchanged.
    """
    snap = list(lines)
    claims = _session_claimed_receipts_from_jsonl_lines(snap)
    for uuid, _nodeid, entry in _iter_valid_test_entries(snap):
        _claim_for_entry(claims, uuid, entry)
    return claims


def _committed_and_claims(
    lines: Iterable[bytes],
) -> tuple[
    list[bytes],
    tuple[set[tuple[str, str]], set[tuple[str, str]], set[tuple[str, str]]],
    dict[str, set[tuple[str, int]]],
    dict[str, set[tuple[str, int]]],
]:
    """Read the log of a process once for all that the collector needs.

    Returns the lines without the test reports, and the results of
    :func:`_committed_from_jsonl_lines`, :func:`_claimed_receipts_from_jsonl_lines` and
    :func:`_session_claimed_receipts_from_jsonl_lines`. Nearly all lines of a large log are test
    reports, and these readers need only the entries of the tests from them.
    """
    of_tests: list[bytes] = []
    others: list[bytes] = []
    for line in lines:
        if not is_test_report_line(line):
            others.append(line)
        elif can_contain(line, TEST_ENTRY_PROPERTY):
            of_tests.append(line)
    sessions, entries, lenient_sessions = _committed_from_jsonl_lines(others)
    session_claims = _session_claimed_receipts_from_jsonl_lines(others)
    claims = {uuid: set(keys) for uuid, keys in session_claims.items()}
    for uuid, nodeid, entry in _iter_valid_test_entries(of_tests + others):
        entries.add((uuid, nodeid))
        _claim_for_entry(claims, uuid, entry)
    return others, (sessions, entries, lenient_sessions), claims, session_claims
