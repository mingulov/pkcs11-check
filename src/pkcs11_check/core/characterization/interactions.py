"""Find changes hidden by identical lists of individual acceptance labels."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator

from pkcs11_check.core.characterization.codec import Document
from pkcs11_check.core.characterization.profile import MAX_NAMES


def _bits(mask: int) -> Iterator[int]:
    while mask:
        low = mask & -mask
        yield low.bit_length() - 1
        mask ^= low


def _membership(rows: list[Document], names: set[str]) -> dict[str, int]:
    owners = dict.fromkeys(names, 0)
    for i, source in enumerate(rows):
        for name, labels in source["signals"].items():
            if name in owners and "accepted" in labels:
                owners[name] |= 1 << i
    return owners


class _Side:
    """Summaries that contain a class and classes seen together with it."""

    def __init__(self, rows: list[Document], owners: list[int]) -> None:
        self.rows = rows
        self.owners = owners
        members = [0] * len(rows)
        for i, sources in enumerate(owners):
            for source in _bits(sources):
                members[source] |= 1 << i
        self.neighbors = []
        for sources in owners:
            joint = 0
            for source in _bits(sources):
                joint |= members[source]
            self.neighbors.append(joint)

    def witness(self, i: int, j: int | None = None) -> str:
        sources = self.owners[i]
        if j is not None:
            sources &= self.owners[j]
        return str(self.rows[next(_bits(sources))]["sha256"])


def _changes(classes: list[list[str]], separate: _Side, joint: _Side) -> Document:
    # Each changed edge between classes stands for their Cartesian product.
    # Bit-slice the class sizes to count its weight without visiting all edges.
    widths = [len(c) for c in classes]
    weights = [
        sum(1 << j for j, size in enumerate(widths) if (size >> k) & 1)
        for k in range(max(widths, default=0).bit_length())
    ]
    total = 0
    links = []
    examples: list[Document] = []
    for i, terms in enumerate(classes):
        # Only the strict upper triangle: a pair inside one class is
        # necessarily present on both sides.
        lower = (1 << (i + 1)) - 1
        delta = joint.neighbors[i] & ~(separate.neighbors[i] | lower)
        links.append(hex(delta))
        if not delta:
            continue
        total += len(terms) * sum((delta & w).bit_count() << k for k, w in enumerate(weights))
        for j in _bits(delta):
            if len(examples) >= 6:
                break
            examples.append(
                {
                    "class_indices": [i, j],
                    "names": [terms[0], classes[j][0]],
                    "represents_pairs": len(terms) * len(classes[j]),
                    "joint_source": joint.witness(i, j),
                    "separate_sources": [separate.witness(i), separate.witness(j)],
                }
            )
    return {"pairs": total, "class_rows": links, "examples": examples}


def find(
    previous: list[Document],
    current: list[Document],
    common: set[str],
    *,
    previous_complete: bool,
    current_complete: bool,
) -> Document:
    """Compare eligible rows on literal names witnessed on both sides.

    Positive marks need one witness. A missing pair is reported only if
    every eligible acceptance list on that side was read without omissions.
    """
    base: Document = {
        "common_names": len(common),
        "meaning": "Recorded together in one eligible summary, not used together. "
        "Only literal accepted names seen individually on both sides.",
    }
    if not previous or not current or len(common) > MAX_NAMES:
        reason = "no_eligible_summaries" if not previous or not current else "too_many_common_names"
        return {**base, "gained": {"reason": reason}, "lost": {"reason": reason}}
    old = _membership(previous, common)
    new = _membership(current, common)
    by_sources: dict[tuple[int, int], list[str]] = defaultdict(list)
    for name in sorted(common):
        by_sources[old[name], new[name]].append(name)
    classes = list(by_sources.values())
    a = _Side(previous, [x for x, _ in by_sources])
    b = _Side(current, [y for _, y in by_sources])
    return {
        **base,
        "classes": classes,
        "gained": _changes(classes, a, b)
        if previous_complete
        else {"reason": "incomplete_previous_lists"},
        "lost": _changes(classes, b, a)
        if current_complete
        else {"reason": "incomplete_current_lists"},
    }
