"""Direct set enumeration checks an exact, compressed comparison."""

from __future__ import annotations

import itertools
from typing import Any

from pkcs11_check.core.characterization.interactions import find


def summaries(groups: tuple[tuple[str, ...], ...]) -> list[dict[str, Any]]:
    return [
        {"sha256": str(index), "signals": {n: ["accepted"] for n in group}}
        for index, group in enumerate(groups)
    ]


def expand(result: dict[str, Any], direction: str) -> set[tuple[str, ...]]:
    family = result["classes"]
    change = result[direction]
    pairs = set()
    assert len(change["class_rows"]) == len(family)
    for i, packed in enumerate(change["class_rows"]):
        row = int(packed, 16)
        assert not row & ((1 << (i + 1)) - 1)
        assert row < 1 << len(family)
        for j in range(i + 1, len(family)):
            if (row >> j) & 1:
                pairs.update(tuple(sorted(p)) for p in itertools.product(family[i], family[j]))
    assert len(pairs) == change["pairs"]
    return pairs


def test_all_two_by_two_three_name_portfolios() -> None:
    universe = "abc"
    terms = [p for k in range(4) for p in itertools.combinations(universe, k)]
    portfolios = list(itertools.product(terms, repeat=2))
    for before, after in itertools.product(portfolios, repeat=2):
        common = set.union(*map(set, before)) & set.union(*map(set, after))
        report = find(
            summaries(before),
            summaries(after),
            common,
            previous_complete=True,
            current_complete=True,
        )
        assert sorted(itertools.chain(*report["classes"])) == sorted(common)
        pairs = set(itertools.combinations(sorted(common), 2))
        old = {p for p in pairs if any(set(p) <= set(s) for s in before)}
        new = {p for p in pairs if any(set(p) <= set(s) for s in after)}
        assert expand(report, "gained") == new - old
        assert expand(report, "lost") == old - new
        for direction, joint, separate in (("gained", after, before), ("lost", before, after)):
            for sample in report[direction]["examples"]:
                assert set(sample["names"]) <= set(joint[int(sample["joint_source"])])
                for name, owner in zip(sample["names"], sample["separate_sources"], strict=True):
                    assert name in separate[int(owner)]
                    assert not set(sample["names"]) <= set(separate[int(owner)])


def test_quadratic_change_needs_only_one_block_and_one_proof() -> None:
    terms = tuple(f"CKM_EXAMPLE_{i:04d}" for i in range(8192))
    before = summaries((terms[:4000], terms[4000:]))
    after = summaries((terms,))
    r = find(before, after, set(terms), previous_complete=True, current_complete=True)
    assert r["gained"]["class_rows"] == ["0x2", "0x0"]
    assert r["gained"]["pairs"] == 4000 * 4192
    assert len(r["gained"]["examples"]) == 1
    assert r["gained"]["examples"][0]["represents_pairs"] == 4000 * 4192


def test_oversize_comparison_does_not_report_a_fake_zero() -> None:
    names = tuple(f"CKM_ENTRY_{i}" for i in range(8193))
    rows = summaries((names[:-1], names[-1:]))
    r = find(rows, rows, set(names), previous_complete=True, current_complete=True)
    for direction in ("gained", "lost"):
        assert r[direction]["reason"] == "too_many_common_names" and "pairs" not in r[direction]


def test_examples_are_bounded_but_the_adjacency_is_complete() -> None:
    terms = tuple("abcdefghijk")
    before = summaries(tuple((t,) for t in terms))
    new = summaries((terms,))
    r = find(before, new, set(terms), previous_complete=True, current_complete=True)
    assert expand(r, "gained") == set(itertools.combinations(terms, 2))
    assert 0 < len(r["gained"]["examples"]) < 55
    assert not r["lost"]["examples"]
