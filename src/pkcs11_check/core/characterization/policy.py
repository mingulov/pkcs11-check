"""Display a native optional expected-failures review without applying its policy."""

from __future__ import annotations

from collections import Counter

from pkcs11_check.core.characterization.codec import HEX, Document, count, keep
from pkcs11_check.core.characterization.occurrences import MAX_CASES

DECISIONS = frozenset(
    {"expected", "now_passing", "not_observed", "changed", "skipped", "ambiguous", "unverified"}
)
BUCKETS = ("failed", "xfailed")


def inspect(block: object, source: Document) -> Document:
    summary = source["summary"]
    raw = {k: summary.get(k) for k in BUCKETS}
    view: Document = {
        "source_sha256": source["sha256"],
        "reported_status": "unrecognized",
        "policy_sha256": None,
        "claimed_stream_sha256": None,
        "raw_counts": raw,
        "reported_remaining": None,
        "decision_counts": {},
        "counts_reconcile": None,
        "policy_replayed": False,
    }
    if not isinstance(block, dict) or type(block.get("schema")) is not int or block["schema"] != 1:
        return view
    if block.get("status") not in ("reviewed", "unverified"):
        return view
    status = block["status"]
    view.update(
        reported_status=status,
        policy_sha256=keep(block.get("policy_sha256"), HEX),
        claimed_stream_sha256=keep(block.get("report_sha256"), HEX),
    )
    rows = block.get("cases")
    # Keep no case IDs, notes, parameters, classifications or free-form strings.
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_CASES:
        return view
    counts: Counter[str] = Counter()
    expected: Counter[str] = Counter()
    consistent = True
    for row in rows:
        if not isinstance(row, dict):
            return view
        decision = row.get("decision")
        if not isinstance(decision, str) or decision not in DECISIONS:
            return view
        counts[decision] += 1
        if status == "unverified":
            consistent &= decision == "unverified"
        else:
            consistent &= decision != "unverified"
        if decision == "expected":
            observed = row.get("observed")
            if observed in BUCKETS:
                expected[observed] += 1
            else:
                consistent = False
    view["decision_counts"] = dict(sorted(counts.items()))
    left = block.get("remaining")
    if status == "unverified":
        # No reduced counts may be used, even if a damaged document included some.
        if left is not None or not consistent:
            view["counts_reconcile"] = False
        return view
    if (
        not isinstance(left, dict)
        or set(left) != set(BUCKETS)
        or not all(count(left[k]) for k in BUCKETS)
    ):
        view["counts_reconcile"] = False
        return view
    view["reported_remaining"] = {k: left[k] for k in BUCKETS}
    if all(count(raw[k]) for k in BUCKETS):
        view["counts_reconcile"] = (
            consistent
            and summary.get("incomplete") is False
            and all(left[k] == raw[k] - expected[k] for k in BUCKETS)
        )
    return view


def attach(review: Document, streams: Document | None) -> Document:
    claim = review["claimed_stream_sha256"]
    owners = set()
    seen = False
    for item in streams["inputs"] if streams is not None else ():
        if claim and item.get("sha256") == claim:
            seen = True
            owners.update(item["matching_ledgers"])
    state = (
        "no_usable_claim"
        if not claim
        else "not_checked"
        if streams is None
        else "same_supplied_bytes"
        if owners
        else "stream_seen_without_matching_ledger"
        if seen
        else "claimed_stream_not_supplied"
    )
    return {**review, "stream_link": {"state": state, "ledger_claims": sorted(owners)}}
