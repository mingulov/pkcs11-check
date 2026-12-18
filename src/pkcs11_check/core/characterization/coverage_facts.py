"""Shared native mechanism-list projection; presence is not a joint call observation."""

import re

from pkcs11_check.core.characterization.codec import Document, keep, mapping, require

MAX_NAMES = 8192
NAME = re.compile(r"CKM_[A-Z0-9_]{1,90}")
FIELDS = (
    "advertised",
    "available",
    "selected",
    "selection_rejected",
    "attempted",
    "invoked",
    "not_invoked",
    "accepted",
    "rejected_cleanly",
    "skipped_by_capability",
    "crashed",
    "timeout",
)


def project_mechanism_lists(doc: Document) -> tuple[dict[str, list[str]], dict[str, int]]:
    """Accept the native coverage block itself (embedded or standalone)."""
    coverage = mapping(doc.get("mechanism_coverage", {}))
    signals: dict[str, list[str]] = {}
    omitted: dict[str, int] = {}
    for field in FIELDS:
        key = field + "_names"
        if key not in coverage:
            continue
        labels = coverage[key]
        require(isinstance(labels, list) and len(labels) <= MAX_NAMES)
        require(all(isinstance(name, str) for name in labels) and len(set(labels)) == len(labels))
        omitted[field] = 0
        for symbol in labels:
            if keep(symbol, NAME):
                signals.setdefault(symbol, []).append(field)
            else:
                omitted[field] += 1
    return signals, omitted


def membership(
    signals: dict[str, list[str]], omitted: dict[str, int], symbol: str, field: str
) -> str:
    if field not in omitted:
        return "not reported"
    return "listed" if field in signals.get(symbol, ()) else "not listed"
