"""Check a saved profile against the original artifact bytes. Never refresh or run them."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from pathlib import Path

from pkcs11_check.core.characterization import functions, occurrences, policy, profile, streams
from pkcs11_check.core.characterization.codec import (
    Document,
    ProfileError,
    decode,
    read_file,
    require,
)


def _check(stored: Document, observed: Document, kind: str) -> tuple[str, list[str]]:
    different = sorted(
        k for k in stored.keys() | observed.keys() if stored.get(k) != observed.get(k)
    )
    if not different:
        return "exact", []
    # Earlier prototypes retained only dotted numeric framework versions. This
    # is consistent with that reduction, not proof of which projector was used.
    value = observed.get("framework_version")
    if (
        kind == "report"
        and different == ["framework_version"]
        and stored["framework_version"] is None
        and isinstance(value, str)
        and not profile.VERSION.fullmatch(value)
    ):
        return "consistent_with_earlier_version_projection", different
    return "projection_mismatch", different


_IDENTITIES = ("framework_sha", "corpus_hash", "disabled_hash", "planned_collection_hash")


def _ledger_scope(contexts: dict[str, Document], expected: int) -> Document:
    fields = {}
    for field in _IDENTITIES:
        groups: dict[str, list[str]] = defaultdict(list)
        unknown = []
        for token, header in contexts.items():
            value = header[field]
            if value is None:
                unknown.append(token)
            else:
                groups[value].append(token)
        sets = sorted(sorted(v) for v in groups.values())
        if len(sets) > 1:
            state = "different"
        elif not sets:
            state = "unknown"
        elif len(contexts) == 1:
            state = "one_report"
        elif unknown:
            state = "partially_reported"
        else:
            state = "same_reported_value"
        fields[field] = {"state": state, "equal_value_groups": sets, "unknown": sorted(unknown)}
    counts = [v["planned_count"] for v in contexts.values()]
    return {
        "verified_ledgers": len(contexts),
        "expected_ledgers": expected,
        "fields": fields,
        "planned_count": {
            "positive_values": sorted({v for v in counts if v > 0}),
            "zero_or_unspecified": sum(v == 0 for v in counts),
            "invalid_negative": sum(v < 0 for v in counts),
        },
        "meaning": "Groups contain ledger digests whose headers report the same usable "
        "identifier. Missing or noncanonical identifiers are unknown. This does not "
        "authenticate a revision or device, bind case semantics, or establish coverage.",
    }


def _source(
    path: Path, kind: str, layers: Document
) -> tuple[Document, Document | None, Document | None]:
    if kind == "report":
        raw = read_file(path, profile.MAX_BYTES)
        doc = decode(raw)
        projected = profile.project(doc, hashlib.sha256(raw).hexdigest())
        review = (
            policy.inspect(doc["expected_failures"], projected)
            if "expected_failures" in doc
            else None
        )
        layer = functions.extract(doc) if projected["sha256"] in layers else None
        return projected, review, layer
    row, header = occurrences.read_with_header(path)
    occurrences.validate(row)
    data = header.to_record()
    context: Document = {"planned_count": header.planned_count}
    for key in _IDENTITIES:
        text = data[key]
        pattern = r"[a-f0-9]{40}|[a-f0-9]{64}" if key == "framework_sha" else r"[a-f0-9]{64}"
        context[key] = text if re.fullmatch(pattern, text) and text.strip("0") else None
    return row, context, None


def verify(
    snapshot: Path,
    reports: list[Path],
    ledgers: list[Path],
    expect: str | None,
    raw_streams: list[Path] | None = None,
) -> Document:
    """Stream supplied originals one at a time. Never take filenames from the snapshot."""
    require(
        0 < len(reports) + len(ledgers) <= profile.MAX_SOURCES,
        "Specify 1 to 4,096 report or ledger inputs to verify.",
    )
    require(not raw_streams or ledgers, "Use --verify-stream with at least one --verify-ledger.")
    saved = profile.checked(decode(read_file(snapshot, profile.MAX_BYTES)))
    require(expect is None or saved["digest"] == expect, "Expected profile digest does not match.")
    expected = {
        (kind, r["sha256"]): r
        for kind, rows in (("report", saved["sources"]), ("ledger", saved.get("ledgers", [])))
        for r in rows
    }
    recognized: set[tuple[str, str]] = set()
    exact: set[tuple[str, str]] = set()
    contexts: dict[str, Document] = {}
    reviews: dict[str, Document] = {}
    inputs = []
    for kind, paths in (("report", reports), ("ledger", ledgers)):
        for i, path in enumerate(paths, 1):
            item: Document = {"kind": kind, "index": i}
            try:
                observed, header, layer = _source(path, kind, saved.get("function_evidence", {}))
            except ProfileError:
                item["comparison"] = "unreadable"
            else:
                token = kind, observed["sha256"]
                item["sha256"] = observed["sha256"]
                if token not in expected:
                    item["comparison"] = "not_in_profile"
                else:
                    recognized.add(token)
                    outcome, fields = _check(expected[token], observed, kind)
                    if (
                        layer is not None
                        and layer != saved["function_evidence"][observed["sha256"]]
                    ):
                        fields = sorted([*fields, "function_evidence"])
                        outcome = "projection_mismatch"
                    item["comparison"] = outcome
                    if fields:
                        item["different_fields"] = fields
                    if outcome == "exact":
                        exact.add(token)
                        if header is not None:
                            (contexts if kind == "ledger" else reviews)[observed["sha256"]] = header
            inputs.append(item)
    matched = len(exact) == len(expected)
    result: Document = {
        "schema": "pkcs11-check/characterization-verification/1",
        "profile_digest": saved["digest"],
        "expected_count": len(expected),
        "exact_count": len(exact),
        "all_expected_matched": matched,
        "all_verified": matched and all(item["comparison"] == "exact" for item in inputs),
        "unmatched_expected": [
            {"kind": k, "sha256": v} for k, v in sorted(expected.keys() - recognized)
        ],
        "inputs": inputs,
        "verified_ledger_context": _ledger_scope(contexts, len(saved.get("ledgers", []))),
        "meaning": "Verification compares supplied artifact bytes and their retained projection. "
        "An internally consistent digest is not a signature. A match does not authenticate "
        "a provider or make an incomplete or failed observation eligible.",
    }
    if raw_streams:
        raw = streams.compare(
            raw_streams, {token: expected[("ledger", token)] for token in contexts}
        )
        result["raw_streams"] = raw
        result["all_verified"] = result["all_verified"] and raw["all_declared_bytes_matched"]
    if reviews:
        result["policy_reviews"] = [
            policy.attach(reviews[k], result.get("raw_streams")) for k in sorted(reviews)
        ]
    return result


def summary(audit: Document) -> list[str]:
    lines = [
        f"Original artifacts reproduced {audit['exact_count']} of {audit['expected_count']} "
        "stored projections exactly. No provider contacted; profile not modified."
    ]
    trouble = [r for r in audit["inputs"] if r["comparison"] != "exact"]
    for r in trouble[:8]:
        fields = ", ".join(r.get("different_fields", []))
        note = r["comparison"] + (": " + fields if fields else "")
        lines.append(f"  {r['kind']} #{r['index']}: {note}")
    if len(trouble) > 8:
        lines.append(f"{len(trouble) - 8} more input issue(s); see --output json.")
    if audit["unmatched_expected"]:
        lines.append(
            f"{len(audit['unmatched_expected'])} expected artifact(s) not matched "
            "by an admitted input."
        )
    scope = audit["verified_ledger_context"]
    if scope["expected_ledgers"]:
        lines.append(
            f"Reported contexts: {scope['verified_ledgers']} of "
            f"{scope['expected_ledgers']} ledger(s) reproduced exactly."
        )
        for field, row in scope["fields"].items():
            lines.append(f"  {field}: {row['state']}; {len(row['unknown'])} unknown.")
    if "raw_streams" in audit:
        raw = audit["raw_streams"]
        lines.append(
            f"Matched {raw['distinct_matched_streams']} distinct raw stream(s); "
            f"{len(raw['unmatched_ledgers'])} verified ledger(s) lack matching bytes."
        )
        lines.append(raw["meaning"])
    if audit.get("policy_reviews"):
        lines.append("Known-failure policy reviews (raw outcomes unchanged; policy not replayed):")
        for row in audit["policy_reviews"][:8]:
            lines.append(
                f"  {row['source_sha256'][:12]}: {row['reported_status']}; "
                f"raw {row['raw_counts']}; policy remaining {row['reported_remaining']}; "
                f"arithmetic checked: {row['counts_reconcile']}."
            )
    lines.append(audit["meaning"])
    return lines
