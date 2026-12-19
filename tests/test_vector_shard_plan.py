"""No provider, no vectors on disk: exact vector-plan transport tests."""

from __future__ import annotations

import hashlib
import itertools
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import shard_plan as sp
from tests.test_shard_plan import _build, _reseal_plan_and_transport, _reseal_transport

FILE = "kat/test_vectors.py"
CHAIN = "kat/test_chain.py"


def cases(name: str, n: int) -> tuple[str, ...]:
    return tuple(f"{name}::test_value[set{j // 30}-tc{j:04d}]" for j in range(n))


def vector_plan(root: Path, k: int, n: int = 60, extra: int = 0, **options: Any) -> sp.ShardPlan:
    members = cases(FILE, n)
    other = cases(CHAIN, extra)
    groups = ((FILE, tuple(reversed(members))),)
    if other:
        groups += ((CHAIN, other),)
    kw: dict[str, Any] = dict(
        eligible=members + other,
        selected=members + other,
        admitted=members + other,
        exclusions={},
        affinity_groups=groups,
        num_shards=k,
        vector_files=(FILE,),
    )
    kw.update(options)
    return _build(root, **kw)


@pytest.mark.parametrize("k", [1, 2, 4, 6, 8, 12, 16, 31])
def test_one_file_exact_union_and_typed_cost(tmp_path: Path, k: int) -> None:
    bundle = tmp_path / "vectors"
    first = vector_plan(bundle, k, 127)
    loaded = sp.load_shard_plan(bundle)
    assert first == loaded
    assert loaded.vector_files == (FILE,)
    assert len(loaded.shards) == k
    assert [s.files for s in loaded.shards] == [(FILE,)] * k
    observed = [n for shard in loaded.shards for n in shard.nodeids]
    assert sorted(observed) == sorted(cases(FILE, 127))
    assert (
        max(len(s.nodeids) for s in loaded.shards) - min(len(s.nodeids) for s in loaded.shards) <= 1
    )
    assert all(s.estimated_cost == len(s.nodeids) for s in loaded.shards)
    for name in ("plan.json", "transport.json"):
        assert json.loads((bundle / name).read_bytes())["schema"] == 2
    policy = json.loads((bundle / "plan.json").read_bytes())["assignment"]["partition"]
    assert policy == dict(algorithm="spread-vectors-v1", cost="case-count", files=[FILE])
    second = vector_plan(tmp_path / "again", k, 127, affinity_groups=((FILE, cases(FILE, 127)),))
    assert first == second


def test_chain_stays_atomic_and_prefix_classes_are_spread(tmp_path: Path) -> None:
    loaded = vector_plan(tmp_path / "vectors", 6, 180, extra=100)
    for group in range(6):
        assert [
            sum(i.startswith(FILE + "::") and f"[set{group}-" in i for i in s.nodeids)
            for s in loaded.shards
        ] == [5] * 6
    owners = [s for s in loaded.shards if CHAIN in s.files]
    assert len(owners) == 1
    assert set(cases(CHAIN, 100)).issubset(owners[0].nodeids)


_FEEDBACK = tuple(f"{CHAIN}::test_{step}" for step in ("seed", "mix", "absorb", "extract", "check"))

_WIRE_CHAIN = tuple(sorted(_FEEDBACK))


def _chain_plan(root: Path, k: int) -> sp.ShardPlan:
    # The chain is declared out of lexicographic order; the plan's wire form
    # stores each shard roster sorted, so every worker count must carry the
    # same complete sorted chain in one place.
    roster = cases(FILE, 180) + _FEEDBACK
    return vector_plan(
        root,
        k,
        180,
        eligible=roster,
        selected=roster,
        admitted=roster,
        affinity_groups=((FILE, cases(FILE, 180)), (CHAIN, _FEEDBACK)),
    )


@pytest.mark.parametrize("k", [1, 2, 6])
def test_worker_count_keeps_ownership_disjoint_union_exact_and_chain_roster_atomic_and_sorted(
    tmp_path: Path, k: int
) -> None:
    roster = cases(FILE, 180) + _FEEDBACK
    first = _chain_plan(tmp_path / "first", k)
    # Identical inputs place identically, including after a reload.
    assert first == _chain_plan(tmp_path / "second", k)
    assert first == sp.load_shard_plan(tmp_path / "first")
    placed = [node for shard in first.shards for node in shard.nodeids]
    assert len(placed) == len(set(placed))
    assert sorted(placed) == sorted(roster)
    owners = [shard for shard in first.shards if CHAIN in shard.files]
    assert len(owners) == 1
    assert tuple(n for n in owners[0].nodeids if n.startswith(CHAIN + "::")) == _WIRE_CHAIN
    assert all(
        sum(n.startswith(FILE + "::") for n in shard.nodeids) >= 180 // k - 1
        for shard in first.shards
    )


def test_chain_wire_roster_is_atomic_sorted_and_independent_of_worker_count(tmp_path: Path) -> None:
    chains = {
        k: tuple(
            n
            for shard in _chain_plan(tmp_path / f"k{k}", k).shards
            for n in shard.nodeids
            if n.startswith(CHAIN + "::")
        )
        for k in (1, 2, 6)
    }
    assert set(chains.values()) == {_WIRE_CHAIN}


@pytest.mark.parametrize(
    "options",
    [
        {"vector_files": ("missing.py",)},
        {"vector_files": (FILE, FILE)},
        {"vector_files": (FILE, CHAIN)},
        {"vector_files": (None,)},
        {"estimated_costs": {FILE: 660.0}},
        {
            "duration_history": sp.DurationHistory(
                status="accepted", receipt_sha256="b" * 64, ignored_reason=None
            )
        },
    ],
)
def test_invalid_or_incompatible_policy_writes_nothing(
    tmp_path: Path, options: dict[str, Any]
) -> None:
    with pytest.raises(sp.ShardPlanError):
        vector_plan(tmp_path / "vectors", 2, **options)
    assert not (tmp_path / "vectors").exists()


@pytest.mark.parametrize(
    "value", ["test_value", "test_value[]", "test_value[a\\b]", "test_value[1]\nX"]
)
def test_vector_id_requires_a_stable_explicit_parameter(tmp_path: Path, value: str) -> None:
    names = (f"{FILE}::{value}",)
    with pytest.raises(sp.ShardPlanError):
        vector_plan(
            tmp_path / "vectors",
            1,
            eligible=names,
            selected=names,
            admitted=names,
            affinity_groups=((FILE, names),),
        )


@pytest.mark.parametrize("k", [0, True, 5])
def test_cannot_synthesize_an_empty_worker(tmp_path: Path, k: int) -> None:
    with pytest.raises(sp.ShardPlanError):
        vector_plan(tmp_path / "vectors", k, 3, extra=40)


def test_legacy_affinity_still_refuses_same_file(tmp_path: Path) -> None:
    with pytest.raises(sp.ShardPlanError):
        vector_plan(tmp_path / "whole", 2, vector_files=())
    plan = vector_plan(tmp_path / "one", 1, vector_files=())
    assert plan.vector_files == ()
    assert json.loads((tmp_path / "one" / "plan.json").read_bytes())["schema"] == 1


@pytest.mark.parametrize(
    "change",
    [
        {"algorithm": "other"},
        {"cost": "seconds"},
        {"files": []},
        {"files": [FILE, FILE]},
        {"files": [CHAIN]},
    ],
)
def test_reader_rejects_resealed_policy_drift(tmp_path: Path, change: dict[str, Any]) -> None:
    root = tmp_path / "vectors"
    vector_plan(root, 4, extra=4)
    _reseal_plan_and_transport(root, lambda x: x["assignment"]["partition"].update(change))
    with pytest.raises(sp.ShardPlanError):
        sp.load_shard_plan(root)


def test_resealed_exchange_preserves_union_but_is_not_the_algorithm(tmp_path: Path) -> None:
    root = tmp_path / "vectors"
    vector_plan(root, 2)
    refs = []
    for i in range(2):
        src = root / f"shards/{i:04d}.json"
        item = json.loads(src.read_bytes())
        refs.append((src, item))
    left, right = refs[0][1]["nodeids"], refs[1][1]["nodeids"]
    left[0], right[0] = right[0], left[0]

    def mutate(plan: dict[str, Any]) -> None:
        for i, (src, item) in enumerate(refs):
            item["nodeids"].sort()
            item["node_digest"] = sp._node_digest(tuple(item["nodeids"]))
            blob = sp._canonical_bytes(item)
            src.write_bytes(blob)
            _reseal_transport(root, src.relative_to(root).as_posix())
            plan["assignment"]["shards"][i].update(
                node_digest=item["node_digest"], sha256=hashlib.sha256(blob).hexdigest()
            )

    _reseal_plan_and_transport(root, mutate)
    with pytest.raises(sp.ShardPlanError, match="partition"):
        sp.load_shard_plan(root)


@pytest.mark.parametrize("k", [1, 2, 4, 6, 8, 12, 16])
def test_unrelated_declarations_do_not_collapse_a_case_family(tmp_path: Path, k: int) -> None:
    # A new large source can be cheap or unsupported. The 12-case file
    # should retain the same per-family ceiling, not be packed as one unit.
    small = "kat/test_small.py"
    base = {small: cases(small, 12), FILE: cases(FILE, 48)}
    more = {f"kat/test_extra_{i}.py": cases(f"kat/test_extra_{i}.py", 72) for i in range(3)}
    policies = []
    for index, files in enumerate((base, {**base, **more})):
        groups = {**files, CHAIN: cases(CHAIN, 17)}
        roster = tuple(itertools.chain.from_iterable(groups.values()))
        path = tmp_path / str(index)
        plan = _build(
            path,
            eligible=roster,
            selected=roster,
            admitted=roster,
            exclusions={},
            affinity_groups=tuple(reversed(list(groups.items()))),
            num_shards=k,
            vector_files=tuple(sorted(files)),
        )
        assert plan == sp.load_shard_plan(path)
        owners = {node: s.shard_id for s in plan.shards for node in s.nodeids}
        assert sorted(owners) == sorted(roster)
        assert sum(len(s.nodeids) for s in plan.shards) == len(roster)
        assert len({owners[node] for node in groups[CHAIN]}) == 1
        for items in files.values():
            order = [owners[node] for node in sorted(items)]
            # Every length-K window uses distinct slots. For n<K check
            # the entire admitted file, not just complete K-blocks.
            width = min(k, len(order))
            for j in range(len(order) - width + 1):
                assert len(set(order[j : j + width])) == width
        policies.append(plan.vector_algorithm)
    assert policies == ["wide-stripe-v1"] * 2


def test_compact_legacy_replay_keeps_the_serialized_policy(tmp_path: Path) -> None:
    groups = (CHAIN, FILE)
    classic = vector_plan(
        tmp_path / "classic",
        4,
        12,
        extra=48,
        vector_files=groups,
        vector_algorithm="spread-vectors-v1",
    )
    cold = vector_plan(tmp_path / "cold", 4, 12, extra=48, vector_files=groups)
    assert sp.load_shard_plan(tmp_path / "classic") == classic
    assert cold.admitted == classic.admitted
    assert [s.files.count(FILE) for s in classic.shards] == [1, 0, 0, 0]
    assert all(FILE in s.files and CHAIN in s.files for s in cold.shards)
    assert cold.plan_id != classic.plan_id and cold.transport_id != classic.transport_id
    _reseal_plan_and_transport(
        tmp_path / "classic",
        lambda obj: obj["assignment"]["partition"].update(algorithm="wide-stripe-v1"),
    )
    with pytest.raises(sp.ShardPlanError, match="deterministic vector"):
        sp.load_shard_plan(tmp_path / "classic")


@pytest.mark.parametrize("algorithm", [None, "spread-vectors-v1", "wide-stripe-v1"])
def test_small_group_exhaustion_preserves_all_atomic_files(algorithm: str | None) -> None:
    from pkcs11_check.core.vector_partition import partition_cases

    names = (FILE, CHAIN, "kat/test_third.py")
    for a, b, c in itertools.product(range(1, 6), repeat=3):
        groups = {f: cases(f, n) for f, n in zip(names, (a, b, c), strict=True)}
        for workers in range(1, a + c + 2):
            shards = partition_cases(groups, (names[2], FILE), workers, algorithm=algorithm)
            assert len(shards) == workers and all(shards)
            assert sorted(itertools.chain.from_iterable(shards)) == sorted(
                itertools.chain.from_iterable(groups.values())
            )
            assert sum(bool(set(nodes) & set(groups[CHAIN])) for nodes in shards) == 1
