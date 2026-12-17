"""Compare every recorded case ID, without pooling phases into a triplet.

Flags are existential over *individual ledger layouts*. Several flags may
coexist. Neither missing IDs nor an unobserved positive are failure labels.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict

from pkcs11_check.core.characterization import occurrences
from pkcs11_check.core.characterization.codec import Document

TRIPLET, OTHER, FAILED = 1, 2, 4
HELD_SHIFT = 3
FLAGS = [
    "eligible_triplet",
    "eligible_other_layout",
    "eligible_failed_phase",
    "held_triplet",
    "held_other_layout",
    "held_failed_phase",
]
PREVIEW = 8


def _index(items: list[Document], rows: list[Document]) -> dict[str, int]:
    index: dict[str, int] = {}
    for item, observed in zip(items, rows, strict=True):
        assert item["sha256"] == observed["sha256"]
        shift = HELD_SHIFT if observed["holds"] else 0
        flags = []
        for layout in item["layouts"]:
            mark = TRIPLET if occurrences.one_triplet(layout) else OTHER
            if any(row[-1] == "failed" for row in layout):
                mark |= FAILED
            flags.append(mark << shift)
        for key, layout_id in item["cases"].items():
            index[key] = index.get(key, 0) | flags[layout_id]
    return index


def _names(mask: int) -> list[str]:
    return [label for i, label in enumerate(FLAGS) if mask & (1 << i)]


def compare(
    before: list[Document],
    after: list[Document],
    prior_rows: list[Document],
    current_rows: list[Document],
) -> Document:
    """One row per distinct case digest in either profile, not per execution."""
    if not before or not after:
        return {
            "state": "not_comparable",
            "previous_ledgers": len(before),
            "current_ledgers": len(after),
            "meaning": "At least one profile has no case ledgers. Missing input is not a run.",
        }
    a, b = _index(before, prior_rows), _index(after, current_rows)
    groups: dict[tuple[int, int], list[str]] = defaultdict(list)
    for k in a:
        groups[a[k], b.get(k, 0)].append(k)
    for k in b:
        if k not in a:
            groups[0, b[k]].append(k)
    total = retained = gained = both_failure = 0
    lost = {"absent": 0, "held_only": 0, "eligible_without_triplet": 0}
    changes = []
    for (old, new), ids in sorted(groups.items()):
        n = len(ids)
        total += n
        if new & TRIPLET:
            if old & TRIPLET:
                retained += n
            else:
                gained += n
            if new & FAILED:
                both_failure += n
        elif old & TRIPLET:
            reason = "eligible_without_triplet" if new & OTHER else "held_only" if new else "absent"
            lost[reason] += n
        ids.sort()
        h = hashlib.sha256()
        for k in ids:
            h.update(bytes.fromhex(k))
        changes.append(
            {
                "previous": _names(old),
                "current": _names(new),
                "count": n,
                "examples": ids[:PREVIEW],
                "members_sha256": h.hexdigest(),
            }
        )
    return {
        "state": "compared",
        "unit": "distinct recorded case SHA-256",
        "case_ids": total,
        "previous_witnessed": retained + sum(lost.values()),
        "current_witnessed": retained + gained,
        "retained": retained,
        "gained": gained,
        "lost": lost,
        "current_witnessed_with_eligible_failure": both_failure,
        "transitions": changes,
        "meaning": "A witness is one recorded passed triplet on one eligible ledger. "
        "Other ledgers can contain a literal failed phase for the same case ID. "
        "Unchanged flags can hide changes in retries or other outcome labels. "
        "Matching IDs do not identify a device, version, parameter value or independent trial.",
    }
