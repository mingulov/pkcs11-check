"""Compare explicitly labeled evidence tracks without pooling dates or sources.

A track is a user-declared ordering, not a checker receipt or proof that
two files describe the same installation. Unknown sources remain pending.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

from pkcs11_check.core.characterization import recovery, transitions
from pkcs11_check.core.characterization.codec import (
    HEX,
    Document,
    decode,
    digest,
    keep,
    mapping,
    read_file,
    require,
)
from pkcs11_check.core.characterization.grouping import CoveredSets, Grouping, solve_families
from pkcs11_check.core.characterization.profile import MAX_SOURCES

SCHEMA = "pkcs11-check/timeline/1"
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}")
MAX_TRACKS = 512
MAX_CELLS = 4096
MAX_PREVIEW = 16


@dataclass(frozen=True)
class Timeline:
    steps: tuple[str, ...]
    tracks: dict[str, dict[str, tuple[str, ...]]]
    assigned: frozenset[str]


def read_timeline(path: Path) -> Timeline:
    doc = decode(read_file(path, 2 * 1024 * 1024))
    require(
        set(doc) == {"schema", "steps", "tracks"} and doc["schema"] == SCHEMA,
        "Expected a pkcs11-check timeline v1 document.",
    )
    order = doc["steps"]
    require(isinstance(order, list) and 1 <= len(order) <= MAX_CELLS)
    require(
        all(keep(key, LABEL) for key in order) and len(set(order)) == len(order),
        "Use distinct ordered step labels.",
    )
    items = mapping(doc["tracks"])
    require(
        1 <= len(items) <= MAX_TRACKS and len(items) * len(order) <= MAX_CELLS,
        "Use at most 512 tracks and 4,096 track/step cells.",
    )
    seen: set[str] = set()
    tracks: dict[str, dict[str, tuple[str, ...]]] = {}
    for track in sorted(items):
        require(LABEL.fullmatch(track), "Invalid track label.")
        values = mapping(items[track])
        require(values.keys() <= set(order), "Unknown step label.")
        tracks[track] = {}
        for step in order:
            cell = values.get(step, [])
            require(isinstance(cell, list) and len(cell) <= MAX_SOURCES)
            require(all(keep(k, HEX) for k in cell), "Use full lowercase source SHA-256 values.")
            require(
                len(set(cell)) == len(cell) and not seen.intersection(cell),
                "A source can be assigned at most once in a timeline.",
            )
            seen.update(cell)
            require(len(seen) <= MAX_SOURCES, "Use at most 4,096 source references.")
            tracks[track][step] = tuple(sorted(cell))
    return Timeline(tuple(order), tracks, frozenset(seen))


def _boundary(out: Document, field: str, space: CoveredSets, selection: int) -> None:
    # Compact but exact even when the answer has hundreds of minimal gaps.
    values = space.members(selection)
    out[field] = values[:MAX_PREVIEW]
    if len(values) > MAX_PREVIEW:
        out[field + "_exact"] = {"count": len(values), "hex": format(selection, "x")}


def _step(
    ids: tuple[str, ...], records: dict[str, Document], space: CoveredSets
) -> tuple[Document, int]:
    pending = [key for key in ids if key not in records]
    held = [key for key in ids if key in records and records[key]["holds"]]
    eligible = [key for key in ids if key in records and not records[key]["holds"]]
    joint = [key for key in eligible if len(records[key]["met"]) == len(space.names)]
    if joint:
        state = "mixed" if len(joint) != len(eligible) else "witnessed"
    elif eligible:
        state = "no_joint_witness"
    elif pending:
        state = "pending"
    else:
        state = "held_only" if held else "unmapped"
    joint_ids = set(joint)
    family = space.support(records[key]["met"] for key in eligible)
    return {
        "state": state,
        "pending": pending,
        "held": held,
        "witnesses": joint,
        "eligible": eligible,
        "other_eligible": [key for key in eligible if key not in joint_ids],
    }, family


def _track(
    steps: tuple[str, ...],
    cells: dict[str, tuple[str, ...]],
    records: dict[str, Document],
    space: CoveredSets,
    contexts: dict[str, Document] | None,
) -> tuple[Document, int]:
    observations: dict[str, Document] = {}
    families: dict[str, int] = {}
    stable = space.down[space.full]
    for step in steps:
        observations[step], families[step] = _step(cells[step], records, space)
        stable &= families[step]
    changes = []
    for a, b in pairwise(steps):
        comparable = all(
            observations[n]["eligible"] and not observations[n]["pending"] for n in (a, b)
        )
        context = None
        if comparable and contexts is not None:
            context = transitions.context(
                [contexts[k] for k in observations[a]["eligible"]],
                [contexts[k] for k in observations[b]["eligible"]],
            )
        change: Document = {"from": a, "to": b, "comparable": comparable, "context": context}
        _boundary(change, "lost", space, families[a] & space.gaps(families[b]) if comparable else 0)
        _boundary(
            change, "gained", space, families[b] & space.gaps(families[a]) if comparable else 0
        )
        changes.append(change)
    result: Document = {"steps": observations, "changes": changes}
    _boundary(result, "minimal_gaps", space, space.gaps(stable))
    return result, stable


def _grouping(grouping: Grouping, stable: dict[str, int], space: CoveredSets) -> Document:
    raw = solve_families(stable, grouping)
    options = []
    for alternative in raw["minimal_moves"]:
        entry = {k: alternative[k] for k in ("move", "first", "second")}
        for side in ("first", "second"):
            test = 1 << space.mask(alternative[side])
            entry[side + "_tracks"] = [k for k, v in stable.items() if v & test]
        options.append(entry)
    return {
        "feasible": raw["feasible"],
        "essential_tracks": raw["essential_sources"],
        "forced_apart": raw["forced_apart"],
        "minimal_moves": options,
    }


def evaluate(
    scope: Timeline,
    names: tuple[str, ...],
    evidence: list[Document],
    grouping: Grouping | None,
    *,
    contexts: dict[str, Document] | None = None,
) -> Document:
    space = CoveredSets(names)
    records = {row["sha256"]: row for row in evidence}
    details: dict[str, Document] = {}
    stable: dict[str, int] = {}
    for track, cells in scope.tracks.items():
        details[track], stable[track] = _track(scope.steps, cells, records, space, contexts)
    by_step = {
        s: [t for t, row in details.items() if row["steps"][s]["witnesses"]] for s in scope.steps
    }
    view: Document = {
        "scope_digest": digest({"schema": SCHEMA, "tracks": scope.tracks, "steps": scope.steps}),
        "identity_confirmed": False,
        "step_order": list(scope.steps),
        "role_order": list(space.names),
        "tracks": details,
        "recovery": (
            recovery.plan(details)
            if contexts is not None
            else {
                "state": "not_evaluated",
                "reason": "A later ledger can expose a raw-stream conflict and hold "
                "a previously eligible observation.",
            }
        ),
        "by_step": by_step,
        "every_step_witnessed": all(by_step.values()),
        "continuous_tracks": [k for k, v in stable.items() if v & (1 << space.full)],
        "unassigned_sources": sorted(records.keys() - scope.assigned),
        "pending_sources": sorted(scope.assigned - records.keys()),
        "meaning": "User-defined tracks. A continuous witness means one eligible source "
        "for all requested items per step, on the same label. Neither deployment "
        "identity nor agreement among all sources is established.",
    }
    if grouping is not None:
        view["grouping"] = _grouping(grouping, stable, space)
    return view
