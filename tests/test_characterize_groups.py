"""Independent checks for application grouping. This is a label problem only."""

from __future__ import annotations

import itertools
from collections.abc import Iterable
from typing import Any

from pkcs11_check.core.characterization.application import _losses
from pkcs11_check.core.characterization.grouping import Grouping, solve
from pkcs11_check.core.characterization.question import missing_sets


def subsets(names: Iterable[str]) -> list[frozenset[str]]:
    values = sorted(names)
    return [
        frozenset(c)
        for size in range(len(values) + 1)
        for c in itertools.combinations(values, size)
    ]


def reference(inputs: dict[str, frozenset[str]], question: Grouping) -> dict[str, Any]:
    first = frozenset(question.first)
    second = frozenset(question.second)
    names = first | second
    alone = {k for k, v in inputs.items() if names <= v}
    options = {}
    pairs = set(itertools.combinations(sorted(first), 2)) | set(
        itertools.combinations(sorted(second), 2)
    )
    dependencies: set[str] = set(inputs)
    for move in subsets(question.may_move):
        x = first ^ move
        y = names - x
        if not x or not y:
            continue
        left = {k for k, v in inputs.items() if x <= v}
        right = {k for k, v in inputs.items() if y <= v}
        if not left or not right:
            continue
        options[move] = {
            "move": sorted(move),
            "first": sorted(x),
            "second": sorted(y),
            "first_sources": len(left),
            "second_sources": len(right),
        }
        for a, b in itertools.product(left, right):
            dependencies.intersection_update({a, b})
        pairs = {p for p in pairs if not (set(p) <= x or set(p) <= y)}
    minimal = [
        options[m]
        for m in sorted(options, key=lambda m: (len(m), sorted(m)))
        if not any(other < m for other in options)
    ]
    return {
        "feasible": len(options),
        "minimal_moves": minimal,
        "essential_sources": sorted(dependencies) if options else [],
        "forced_apart": [list(p) for p in sorted(pairs)] if options else [],
        "single_sources": sorted(alone),
    }


def test_every_three_role_scope_agrees_with_direct_assignments() -> None:
    names = "abc"
    for permitted in subsets(names):
        q = Grouping(("a", "b"), ("c",), tuple(sorted(permitted)))
        for left, right, other in itertools.product(subsets(names), repeat=3):
            records = {"A": left, "B": right, "C": other}
            assert solve(records, q) == reference(records, q)


def test_realistic_separation_only_the_old_jobs_must_split() -> None:
    q = Grouping(("legacy", "modern", "shared"), ("new",), ("legacy", "modern", "shared"))
    records = {
        "one": frozenset({"legacy", "shared", "new"}),
        "two": frozenset({"modern", "shared", "new"}),
    }
    answer = solve(records, q)
    assert answer == reference(records, q)
    assert answer["feasible"] == 4
    assert [row["move"] for row in answer["minimal_moves"]] == [["legacy"], ["modern"]]
    assert answer["forced_apart"] == [["legacy", "modern"]]
    assert answer["essential_sources"] == ["one", "two"]
    # Repeated signatures can have different owners. They are still not independent trials.
    records["three"] = records["one"]
    assert solve(records, q)["essential_sources"] == ["two"]


def test_nonminimal_option_may_be_the_only_way_to_keep_a_witness() -> None:
    # First grouping already works, so no change is inclusion-minimal except the empty set.
    # Dropping Z still leaves {a}/{b,c}. Assess dependencies over every grouping.
    q = Grouping(("a", "b"), ("c",), ("b",))
    sources = {"X": frozenset({"a"}), "Y": frozenset({"b", "c"}), "Z": frozenset({"a", "b"})}
    answer = solve(sources, q)
    assert answer == reference(sources, q)
    assert answer["minimal_moves"][0]["move"] == []
    assert answer["essential_sources"] == ["Y"]


def test_bounded_lattice_keeps_all_inclusion_minimal_changes() -> None:
    names = tuple("abcdefghijkl")
    q = Grouping(names[:11], names[11:], names[:11])
    # All six-role signatures. A one-source group can have at most six roles.
    sources = {str(i): frozenset(c) for i, c in enumerate(itertools.combinations(names, 6))}
    answer = solve(sources, q)
    assert len(answer["minimal_moves"]) == 462
    assert answer["feasible"] == 462
    assert all(len(entry["move"]) == 5 for entry in answer["minimal_moves"])
    assert not answer["essential_sources"] and not answer["forced_apart"]


def test_all_three_requirement_migration_boundaries() -> None:
    names = tuple("abc")
    groups = subsets(names)[1:]
    # Explicit downward closure for each family; include a held all-pass row.
    views = []
    for selections in range(1 << len(groups)):
        rows = [g for i, g in enumerate(groups) if selections & (1 << i)]
        support = {g for g in groups if any(g <= r for r in rows)}
        evidence = [{"met": sorted(r), "holds": []} for r in rows]
        evidence.append({"met": list(names), "holds": ["incomplete"]})
        views.append(
            (
                support,
                {"evidence": evidence, "minimal_gaps": missing_sets(names, [set(r) for r in rows])},
            )
        )
    for (before, old), (after, new) in itertools.product(views, repeat=2):
        disappeared = before - after
        expected = {g for g in disappeared if not any(other < g for other in disappeared)}
        assert {frozenset(g) for g in _losses(old, new)} == expected
