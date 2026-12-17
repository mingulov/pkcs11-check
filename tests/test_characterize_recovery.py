"""Exhaustive small archive-completion games; no provider, tokens, or network."""

from __future__ import annotations

import itertools
from typing import Any


def cell(known: bool, *pending: str) -> dict[str, Any]:
    return {"witnesses": ["observed"] if known else [], "pending": list(pending)}


def test_recovery_compares_best_positive_and_negative_reads() -> None:
    from pkcs11_check.core.characterization.recovery import plan

    tracks = {
        "A": {"steps": {"v1": cell(False, "a", "b"), "v2": cell(False, "c")}},
        "B": {"steps": {"v1": cell(True, "unneeded"), "v2": cell(False, "d", "e")}},
        "C": {"steps": {"v1": cell(False), "v2": cell(False, "irrelevant")}},
    }
    value = plan(tracks)
    assert value["state"] == "open"
    assert value["min_reads_for_witness"] == 1
    assert value["min_reads_to_rule_out"] == 3
    assert value["shortest_witness_tracks"] == ["B"]
    assert value["exhaust_one_step_per_track"] == {"A": ["v2"], "B": ["v2"]}
    assert value["closed_gaps"] == {"C": ["v1"]}
    assert value["pivotal_pending"] == ["a", "b", "c", "d", "e"]
    assert value["other_pending"] == ["irrelevant", "unneeded"]


def test_exact_bounds_match_independent_truth_tables() -> None:
    from pkcs11_check.core.characterization.recovery import plan

    # Eight distinct items form disjoint cells of unequal sizes. Enumerate
    # every completion of the unknowns and every certificate (not the planner).
    cells = ((("a", "b"), ("c",)), (("d",), ("e", "f")), (("g",), ("h",)))
    names = tuple("abcdefgh")
    for inputs in itertools.product((0, 1, 2), repeat=4):
        observed = {n: v for n, v in zip("acdg", inputs, strict=True) if v != 2}
        unknown = set(names) - observed.keys()

        def eval_all(ones: set[str]) -> bool:
            return any(all(any(n in ones for n in group) for group in track) for track in cells)

        tracks = {
            str(i): {
                "steps": {
                    str(j): cell(
                        any(observed.get(n) == 1 for n in group),
                        *(n for n in group if n in unknown),
                    )
                    for j, group in enumerate(track)
                }
            }
            for i, track in enumerate(cells)
        }
        baseline = {n for n, v in observed.items() if v}
        ordered = tuple(sorted(unknown))
        results = {
            mask: eval_all(baseline | {n for i, n in enumerate(ordered) if mask >> i & 1})
            for mask in range(1 << len(ordered))
        }
        full = (1 << len(ordered)) - 1
        pivotal = {
            n
            for i, n in enumerate(ordered)
            if any(v != results[m ^ (1 << i)] for m, v in results.items())
        }
        # For this monotone question, all remaining options set to false/true
        # are the least/greatest completion of a positive/negative certificate.
        pos = min((m.bit_count() for m, v in results.items() if v), default=None)
        neg = min(((full ^ m).bit_count() for m, v in results.items() if not v), default=None)
        got = plan(tracks)
        assert set(got["pivotal_pending"]) == pivotal
        assert got["min_reads_for_witness"] == pos
        assert got["min_reads_to_rule_out"] == neg
        assert got["state"] == ("witnessed" if pos == 0 else "closed_gap" if neg == 0 else "open")
