"""Pure local batch authority for one declared synthetic arithmetic source."""

from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core import shard_plan
from pkcs11_check.core.preflight import CapabilityIdentityV1
from pkcs11_check.core.shard_execution import ShardBinding
from pkcs11_check.core.vector_dispatch import INVALID_VECTOR, select_items, write_scope
from pkcs11_check.core.vector_partition import VECTOR_MARK, vector_id
from pkcs11_check.core.worker_observations import ClientModuleObservation

_FILE = "arithmetic/test_products.py"
_CANDIDATES = tuple(f"{_FILE}::test_product[n{i}]" for i in range(8))
_WORKERS = ("one", "two")


@dataclass(frozen=True)
class _Fixture:
    binding: ShardBinding
    root: Path

    @property
    def scope(self) -> tuple[tuple[str, ...], ...]:
        assigned = self.binding.plan.shards[self.binding.shard_index].nodeids
        return assigned[::2], assigned[1::2]

    def rows(self) -> tuple[tuple[str, str, str, tuple[str, ...]], ...]:
        return tuple(
            (
                node,
                node,
                f"{(self.root / _FILE).as_posix()}::{node.partition('::')[2]}",
                (VECTOR_MARK,),
            )
            for node in _CANDIDATES
        )

    def freeze(self, **overrides: Any):
        from pkcs11_check.core.independent_vector_scope import freeze_independent_vector_batches

        args = {
            "binding": self.binding,
            "root": self.root,
            "worker_ids": _WORKERS,
            "worker_collections": dict.fromkeys(_WORKERS, self.rows()),
            "batches": self.scope,
        }
        return freeze_independent_vector_batches(**(args | overrides))


@pytest.fixture
def scenario(tmp_path: Path) -> _Fixture:
    root = tmp_path.resolve() / "suite"
    file = root / _FILE
    file.parent.mkdir(parents=True)
    file.write_text(
        "import pytest\n"
        "@pytest.mark.independent_vector\n"
        "@pytest.mark.parametrize('vec_id,left,right,expected', [\n"
        "    pytest.param(f'n{i}', i, i+1, i*(i+1), id=f'n{i}') for i in range(8)\n"
        "])\n"
        "def test_product(vec_id, left, right, expected):\n"
        "    assert left * right == expected\n",
        encoding="utf-8",
    )
    bundle = tmp_path / "verified-plan"
    plan = shard_plan.build_shard_plan(
        bundle,
        eligible=_CANDIDATES,
        selected=_CANDIDATES,
        admitted=_CANDIDATES,
        exclusions={},
        affinity_groups=((_FILE, _CANDIDATES),),
        num_shards=2,
        selection=shard_plan.SelectionIdentity(
            None, None, None, False, False, None, "file", "a" * 64, False, False
        ),
        capability_identity=CapabilityIdentityV1(),
        corpus_receipt_sha256="b" * 64,
        product_tree_sha256="c" * 64,
        package_version="0.0",
        module_sha256=None,
        runtime_equivalence_sha256=None,
        requested_interface="auto",
        slot_selector_value=None,
        duration_history=shard_plan.DurationHistory("absent", None, None),
        planner_preflight_raw=b'{"status":"ok"}',
        vector_files=(_FILE,),
        schema=shard_plan.INDEPENDENT_SCHEMA,
        target_policy=shard_plan.TargetPolicy(),
        planner_module_observation=ClientModuleObservation(unavailable_reason="not_available"),
    )
    verified = shard_plan.load_shard_plan(bundle, testcases_root=root)
    assert plan == verified
    return _Fixture(ShardBinding(verified, 0, "attempt", "resource"), root)


@dataclass(frozen=True)
class _ArithmeticItem:
    nodeid: str

    @property
    def callspec(self):
        label = vector_id(self.nodeid)
        return SimpleNamespace(params={"vec_id": label}, id=label)

    def iter_markers(self):
        return (SimpleNamespace(name=VECTOR_MARK),)


def test_two_batches_same_source_project_exact_stock_child_scope(
    scenario: _Fixture, tmp_path: Path
) -> None:
    first, second = scenario.freeze()
    assert first.source == second.source == scenario.root / _FILE
    assert first.key != second.key
    assert all(str(first.source) not in batch.key for batch in (first, second))
    assert tuple(batch.portable_ids for batch in (first, second)) == scenario.scope
    assert first.parent_portable_ids == second.parent_portable_ids == _CANDIDATES
    assert len({*first.portable_ids, *second.portable_ids}) == 4
    for i, batch in enumerate((first, second)):
        scope = tmp_path / f"child-{i}.vectors.json"
        write_scope(scope, batch.parent_display_ids, batch.display_ids)
        items = [_ArithmeticItem(node) for node in _CANDIDATES]
        kept, dropped = select_items(scope, items, final=False)
        assert tuple(item.nodeid for item in kept) == batch.display_ids
        assert set(item.nodeid for item in dropped) == set(_CANDIDATES) - set(batch.display_ids)
        assert select_items(scope, kept, final=True) == (kept, [])


def test_keys_follow_the_exact_batch_not_local_path_worker_or_ordinal(scenario: _Fixture) -> None:
    original = scenario.freeze()
    relocated = replace(
        scenario,
        root=scenario.root.parent / "another-physical-root",
        binding=replace(scenario.binding, attempt_id="fresh", resource_id="different"),
    )
    keys = [batch.key for batch in original]
    assert [batch.key for batch in relocated.freeze(batches=tuple(reversed(scenario.scope)))] == (
        keys[::-1]
    )
    assert [
        batch.key
        for batch in scenario.freeze(
            worker_ids=("fresh-a", "fresh-b"),
            worker_collections=dict.fromkeys(("fresh-a", "fresh-b"), scenario.rows()),
            batches=tuple(tuple(reversed(ids)) for ids in scenario.scope),
        )
    ] == keys
    first, second = scenario.scope
    crossed = scenario.freeze(batches=((first[0], second[0]), (first[1], second[1])))
    assert set(keys).isdisjoint(batch.key for batch in crossed)


@pytest.mark.parametrize(
    "problem", ("overlap", "duplicate", "omission", "empty", "external-sibling")
)
def test_local_partition_cannot_widen_duplicate_or_drop_external_assignment(
    scenario: _Fixture, problem: str
) -> None:
    first, second = scenario.scope
    replacement = {
        "overlap": (first, (*second, first[0])),
        "duplicate": ((*first, first[0]), second),
        "omission": (first,),
        "empty": (first, second, ()),
        "external-sibling": (first, (scenario.binding.plan.shards[1].nodeids[0], *second[1:])),
    }[problem]
    with pytest.raises(ValueError, match="batch|assignment"):
        scenario.freeze(batches=replacement)


@pytest.mark.parametrize("problem", ("missing-worker", "unbooked-worker", "worker-alias"))
def test_every_expected_worker_must_confirm(scenario: _Fixture, problem: str) -> None:
    workers = _WORKERS if problem != "worker-alias" else ("one", "ONE")
    supplied = {
        "missing-worker": {"one": scenario.rows()},
        "unbooked-worker": dict.fromkeys(("one", "two", "three"), scenario.rows()),
        "worker-alias": dict.fromkeys(workers, scenario.rows()),
    }[problem]
    with pytest.raises(ValueError, match="worker"):
        scenario.freeze(worker_ids=workers, worker_collections=supplied)


@pytest.mark.parametrize(
    "change",
    (
        "missing-parent",
        "duplicate-parent",
        "extra-parent",
        "changed-order",
        "marker-drift",
        "partial-declaration",
        "protected",
        "invalid-callspec",
        "display-source",
        "physical-source",
        "parameter-tail",
    ),
)
def test_fresh_collection_cannot_substitute_parent_or_weaken_declaration(
    scenario: _Fixture, change: str
) -> None:
    rows = scenario.rows()
    portable, display, canonical, marks = rows[-1]
    edited = {
        "missing-parent": rows[:-1],
        "duplicate-parent": (*rows, rows[0]),
        "extra-parent": (
            *rows,
            tuple(n.replace("[n7]", "[n8]") for n in (portable, display, canonical)) + (marks,),
        ),
        "changed-order": rows[::-1],
        "marker-drift": (*rows[:-1], (portable, display, canonical, (*marks, "unrelated"))),
        "partial-declaration": (*rows[:-1], (portable, display, canonical, ())),
        "protected": (*rows[:-1], (portable, display, canonical, (*marks, "thread_safe"))),
        "invalid-callspec": (*rows[:-1], (portable, display, canonical, (*marks, INVALID_VECTOR))),
        "display-source": (
            *rows[:-1],
            (portable, display.replace("arithmetic/", "other/"), canonical, marks),
        ),
        "physical-source": (
            *rows[:-1],
            (portable, display, canonical.replace("/suite/", "/another/"), marks),
        ),
        "parameter-tail": (
            *rows[:-1],
            (portable, display.replace("[n7]", "[n8]"), canonical, marks),
        ),
    }[change]
    with pytest.raises(ValueError, match="collection|declaration"):
        scenario.freeze(worker_collections={"one": rows, "two": edited})


def test_legacy_or_forged_external_shard_is_not_local_authority(scenario: _Fixture) -> None:
    plan = scenario.binding.plan
    shard = plan.shards[0]
    for changed in (
        replace(plan, schema=shard_plan.VECTOR_SCHEMA),
        replace(plan, vector_files=()),
        replace(plan, shards=(replace(shard, node_digest="a" * 64), plan.shards[1])),
    ):
        with pytest.raises(ValueError, match="assignment|plan"):
            scenario.freeze(binding=replace(scenario.binding, plan=changed))
