"""Literal label changes between two evidence sets, never an improvement score."""

from __future__ import annotations

from pkcs11_check.core.characterization import interactions
from pkcs11_check.core.characterization.codec import Document
from pkcs11_check.core.characterization.profile import FIELDS

IDENTITY = (
    "module_sha256",
    "library_version",
    "api_version",
    "interface",
    "framework_version",
    "framework_dirty",
    "isolation",
)


class _Side:
    """Positive marks are existential. Absence needs every list on this side."""

    def __init__(self, rows: list[Document], focus: frozenset[str] | None) -> None:
        self.rows = [r for r in rows if not r["holds"]]
        self.complete = set(FIELDS) if self.rows else set()
        self.marks: dict[str, set[str]] = {f: set() for f in FIELDS}
        self.overlap: set[str] = set()
        self.held: dict[str, set[str]] = {f: set() for f in FIELDS}
        for row in rows:
            if row["holds"]:
                for name, labels in row["signals"].items():
                    if focus is not None and name not in focus:
                        continue
                    for label in labels:
                        self.held[label].add(name)
                continue
            self.complete.intersection_update(k for k in row["measured"] if not row["omitted"][k])
            for name, labels in row["signals"].items():
                if focus is not None and name not in focus:
                    continue
                for label in labels:
                    self.marks[label].add(name)
                if "accepted" in labels and "rejected_cleanly" in labels:
                    self.overlap.add(name)


def context(before: list[Document], now: list[Document]) -> Document:
    """Compare reported fields on two sets of eligible summaries only."""
    facts: Document = {
        "different": [],
        "unknown": [],
        "same_label": [],
        "varied": [],
        "continuity_confirmed": False,
    }
    for key in IDENTITY:
        a = {r[key] for r in before}
        b = {r[key] for r in now}
        if not a or not b or None in a or None in b:
            label = "unknown"
        elif len(a) > 1 or len(b) > 1:
            label = "varied"
        else:
            label = "same_label" if a == b else "different"
        facts[label].append(key)
    return facts


def compare(
    previous: list[Document], current: list[Document], *, focus: frozenset[str] | None = None
) -> Document:
    before, now = _Side(previous, focus), _Side(current, focus)
    fields: Document = {}
    for key in FIELDS:
        plus = sorted(now.marks[key] - before.marks[key])
        minus = sorted(before.marks[key] - now.marks[key])
        fields[key] = {
            "added": plus if key in before.complete else [],
            "removed": minus if key in now.complete else [],
            "previously_unknown": [] if key in before.complete else plus,
            "now_unknown": [] if key in now.complete else minus,
            "previous_held_only": sorted(before.held[key] - before.marks[key]),
            "current_held_only": sorted(now.held[key] - now.marks[key]),
            "all_previous_lists_reported": key in before.complete,
            "all_current_lists_reported": key in now.complete,
        }
    accepted = set(fields["accepted"]["added"])
    lost = set(fields["rejected_cleanly"]["removed"])
    return {
        "previous_eligible": len(before.rows),
        "current_eligible": len(now.rows),
        "context": context(before.rows, now.rows),
        "fields": fields,
        "co_observations": interactions.find(
            before.rows,
            now.rows,
            before.marks["accepted"] & now.marks["accepted"],
            previous_complete="accepted" in before.complete,
            current_complete="accepted" in now.complete,
        ),
        "removed_rejections": {
            "acceptance_added": sorted(lost & accepted),
            "acceptance_retained": sorted(lost & before.marks["accepted"] & now.marks["accepted"]),
            "no_longer_marked_invoked": sorted(lost.intersection(fields["invoked"]["removed"])),
            "now_marked_not_invoked": sorted(lost & now.marks["not_invoked"]),
        },
        "added_acceptances": {
            "rejected_same_summary": sorted(accepted & now.overlap),
            "rejected_other_summary_only": sorted(
                (accepted & now.marks["rejected_cleanly"]) - now.overlap
            ),
            "also_newly_advertised": sorted(accepted.intersection(fields["advertised"]["added"])),
        },
        "meaning": "Labels over eligible summaries. Categories may overlap. "
        "An absent label is not an explicit refusal or proof of non-invocation.",
    }
