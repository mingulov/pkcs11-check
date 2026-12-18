"""Identify which *existing, declared* missing summaries could settle a timeline.

This is an information question, not a prediction: each unknown file can be
a witness or not. A digest belongs to at most one cell (validated by the
timeline reader). Adding a valid summary never changes another summary's
eligibility. Neither property holds in general for arbitrary imported data.
"""

from __future__ import annotations

from pkcs11_check.core.characterization.codec import Document


def plan(tracks: dict[str, Document]) -> Document:
    """Certificate sizes for an OR of tracks, AND of steps, OR of files."""
    pending: set[str] = set()
    live: dict[str, dict[str, list[str]]] = {}
    closed: dict[str, list[str]] = {}
    witnessed: list[str] = []
    for track, details in tracks.items():
        gaps: dict[str, list[str]] = {}
        for step, cell in details["steps"].items():
            pending.update(cell["pending"])
            if not cell["witnesses"]:
                gaps[step] = cell["pending"]
        if not gaps:
            witnessed.append(track)
        elif blocked := [s for s, ids in gaps.items() if not ids]:
            closed[track] = blocked
        else:
            live[track] = gaps

    state = "witnessed" if witnessed else "open" if live else "closed_gap"
    # A witnessed track settles existence regardless of the other files.
    if witnessed:
        live.clear()
    relevant = {key for cells in live.values() for group in cells.values() for key in group}
    win = min((len(v) for v in live.values()), default=None)
    # To rule out all live tracks, exhaust one entire still-open cell
    # per track. Cells have disjoint digests, so these lower bounds add.
    cheapest: dict[str, list[str]] = {}
    total = 0
    for track, cells in live.items():
        least = min(map(len, cells.values()))
        cheapest[track] = [s for s, group in cells.items() if len(group) == least]
        total += least
    return {
        "question": "Can the whole, unsplit requirement have a same-track witness at every step?",
        "state": state,
        "min_reads_for_witness": 0 if witnessed else win,
        "min_reads_to_rule_out": None if witnessed else total,
        "witnessed_tracks": witnessed,
        "closed_gaps": closed,
        "shortest_witness_tracks": [k for k, v in live.items() if len(v) == win],
        "need_one_witness_at_each_step": {k: list(v) for k, v in live.items()},
        "exhaust_one_step_per_track": cheapest,
        "pivotal_pending": sorted(relevant),
        "other_pending": sorted(pending - relevant),
        "meaning": "Conditional file counts for one question and this fixed inventory. "
        "A read means an arrived, validated observation; unavailable is not a negative answer. "
        "No outcome, identity, test need, or compatibility is predicted.",
    }
