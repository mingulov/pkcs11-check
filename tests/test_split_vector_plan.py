"""Files that only permit splitting: whole streams per shard, and a plan that proves it.

No provider and no vectors on disk. ``STREAMED`` depends on earlier cases of the
same stream, as the ECDSA vectors do per curve. ``PER_FILE`` keeps each source
whole, as the DSA vectors do.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import shard_plan as sp
from pkcs11_check.core.plan_shape import inspect_plan
from pkcs11_check.core.vector_checks import VectorChecks
from pkcs11_check.core.vector_partition import partition_cases
from pkcs11_check.core.vector_workload import vector_workload
from tests.test_shard_plan import _build, _reseal_plan_and_transport, _reseal_transport

STREAMED = "kat/test_curves.py"
PER_FILE = "kat/test_per_file.py"
AUDITED = "kat/test_audited.py"
ORDINARY = "kat/test_whole.py"

WHOLE_IDENTITY = (
    "2f007574bd606a0700ad63e4d1150df0c8cf8710e6a0afd6adc40805dc945545",
    "0cb3e64adbe09eb1e39c75a181ad673ef12f664dc1f963875797913eef1a67dc",
)
AUDITED_IDENTITY = (
    "f0e60efbb7cf4cb94322a69a9a08b11d927c052e43e4df1233449642bac37ede",
    "2bc0c4e5ab1c6b972713a81f67e1cdaf7d7800ef2c1eee58f4ad61db739774d9",
)

#: Source file -> stream, deliberately not in size, name or stream order.
CURVES = {
    "p256-sha512.json": "p256",
    "k1-sha256.json": "k1",
    "p256-sha256.json": "p256",
    "b512.json": "b512",
    "k1-sha512.json": "k1",
    "p521.json": "p521",
}
SIZES = {
    "p256-sha512.json": 9,
    "k1-sha256.json": 5,
    "p256-sha256.json": 11,
    "b512.json": 7,
    "k1-sha512.json": 1,
    "p521.json": 2,
}


def streamed(sizes: dict[str, int] = SIZES) -> tuple[str, ...]:
    return tuple(
        f"{STREAMED}::test_verify[{source}:tc{i}-valid]"
        for source, n in sizes.items()
        for i in range(1, n + 1)
    )


def numbered(name: str, n: int) -> tuple[str, ...]:
    return tuple(f"{name}::test_value[v{i:04d}]" for i in range(n))


def per_file(n: int) -> tuple[str, ...]:
    """``n`` cases from up to three interleaved source files."""
    return tuple(f"{PER_FILE}::test_value[f{i % 3}.json:tc{i}]" for i in range(n))


def source_of(node: str) -> str:
    return node.partition("[")[2].partition(":")[0]


def own_streams(nodes: tuple[str, ...]) -> dict[str, str]:
    """Each source file is a stream of its own."""
    return {source: source for source in map(source_of, nodes)}


def stream_of(node: str) -> str:
    return CURVES[source_of(node)]


def split_plan(
    root: Path,
    k: int,
    *,
    files: int = 0,
    audited: int = 0,
    ordinary: int = 0,
    curves: dict[str, str] = CURVES,
    **options: Any,
) -> sp.ShardPlan:
    groups: dict[str, tuple[str, ...]] = {STREAMED: streamed()}
    split: dict[str, dict[str, str]] = {STREAMED: curves}
    if files:
        groups[PER_FILE] = per_file(files)
        split[PER_FILE] = own_streams(groups[PER_FILE])
    if audited:
        groups[AUDITED] = numbered(AUDITED, audited)
    if ordinary:
        groups[ORDINARY] = numbered(ORDINARY, ordinary)
    roster = tuple(itertools.chain.from_iterable(groups.values()))
    kw: dict[str, Any] = dict(
        eligible=roster,
        selected=roster,
        admitted=roster,
        exclusions={},
        affinity_groups=tuple(groups.items()),
        num_shards=k,
        vector_files=(AUDITED,) if audited else (),
        split_files=split,
    )
    kw.update(options)
    return _build(root, **kw)


@pytest.mark.parametrize("extra", [{}, {"files": 13}, {"files": 2, "audited": 8, "ordinary": 21}])
def test_every_shard_count_keeps_streams_whole_and_each_case_once(extra: dict[str, int]) -> None:
    groups: dict[str, tuple[str, ...]] = {STREAMED: streamed()}
    split: dict[str, dict[str, str]] = {STREAMED: CURVES}
    if extra:
        groups[PER_FILE] = per_file(extra["files"])
        split[PER_FILE] = own_streams(groups[PER_FILE])
    if "audited" in extra:
        groups[AUDITED] = numbered(AUDITED, extra["audited"])
        groups[ORDINARY] = numbered(ORDINARY, extra["ordinary"])
    declared = (AUDITED,) if "audited" in extra else ()
    streams = len(set(CURVES.values()))
    most = streams + min(extra.get("files", 0), 3) + extra.get("audited", 0) + ("ordinary" in extra)
    whole = sorted(itertools.chain.from_iterable(groups.values()))
    for k in range(1, most + 1):
        shards = partition_cases(groups, declared, k, split_files=split)
        assert len(shards) == k and all(shards)
        assert sorted(itertools.chain.from_iterable(shards)) == whole
        assert all(list(nodes) == sorted(nodes) for nodes in shards)
        owner = {node: i for i, nodes in enumerate(shards) for node in nodes}
        for name in set(CURVES.values()):
            assert len({owner[n] for n in groups[STREAMED] if stream_of(n) == name}) == 1
        for source in split.get(PER_FILE, {}):
            assert len({owner[n] for n in groups[PER_FILE] if source_of(n) == source}) == 1
        if ORDINARY in groups:
            assert len({owner[n] for n in groups[ORDINARY]}) == 1
    with pytest.raises(ValueError, match="exceeds nonempty work units"):
        partition_cases(groups, declared, most + 1, split_files=split)


def test_largest_stream_goes_first_to_the_least_occupied_shard() -> None:
    groups = {STREAMED: streamed(), ORDINARY: numbered(ORDINARY, 6)}
    shards = partition_cases(groups, (), 3, split_files={STREAMED: CURVES})
    # Shard 0 starts with the 6 whole-file cases. Streams: p256=20, b512=7, k1=6, p521=2.
    assert [sorted({stream_of(n) for n in s if n.startswith(STREAMED)}) for s in shards] == [
        ["k1"],
        ["p256"],
        ["b512", "p521"],
    ]


def test_layout_does_not_depend_on_input_order() -> None:
    first = partition_cases(
        {STREAMED: streamed(), PER_FILE: per_file(7)},
        (),
        3,
        split_files={STREAMED: CURVES, PER_FILE: own_streams(per_file(7))},
    )
    second = partition_cases(
        {PER_FILE: per_file(7)[::-1], STREAMED: streamed()[::-1]},
        (),
        3,
        split_files={
            PER_FILE: own_streams(per_file(7)[::-1]),
            STREAMED: dict(reversed(list(CURVES.items()))),
        },
    )
    assert first == second


@pytest.mark.parametrize(
    "change",
    [
        lambda m: {k: v for k, v in m.items() if k != "b512.json"},
        lambda m: {**m, "unused.json": "p521"},
        lambda m: {**m, "b512.json": ""},
        lambda m: {**m, "b512.json": 512},
        lambda m: {},
    ],
    ids=["source-missing", "source-unused", "empty-stream", "wrong-type", "empty-map"],
)
def test_partition_refuses_a_map_that_does_not_name_every_source_once(
    change: Callable[[dict[str, str]], dict[str, Any]],
) -> None:
    with pytest.raises(ValueError, match="stream"):
        partition_cases({STREAMED: streamed()}, (), 2, split_files={STREAMED: change(CURVES)})


def test_partition_refuses_a_streamed_case_without_a_source() -> None:
    groups = {STREAMED: (*streamed(), f"{STREAMED}::test_verify[plain]")}
    with pytest.raises(ValueError, match="source"):
        partition_cases(groups, (), 2, split_files={STREAMED: CURVES})


@pytest.mark.parametrize("k", [1, 2, 3, 4])
def test_plan_round_trip_records_the_compact_map(tmp_path: Path, k: int) -> None:
    bundle = tmp_path / "plan"
    plan = split_plan(bundle, k, files=9)
    assert plan == sp.load_shard_plan(bundle)
    assert plan.vector_files == () and plan.vector_algorithm is None
    assert plan.stream_maps == {PER_FILE: own_streams(per_file(9)), STREAMED: CURVES}
    for name in ("plan.json", "transport.json"):
        assert json.loads((bundle / name).read_bytes())["schema"] == 3
    recorded = json.loads((bundle / "plan.json").read_bytes())["assignment"]
    assert recorded["partition"] is None
    assert recorded["split"] == {
        "algorithm": "whole-streams-v1",
        "cost": "case-count",
        "files": {PER_FILE: own_streams(per_file(9)), STREAMED: CURVES},
    }
    assert all(s.estimated_cost == len(s.nodeids) for s in plan.shards)


def test_audited_and_split_files_share_one_plan(tmp_path: Path) -> None:
    plan = split_plan(tmp_path / "plan", 4, files=9, audited=6, ordinary=3)
    assert plan == sp.load_shard_plan(tmp_path / "plan")
    assert plan.vector_files == (AUDITED,)
    assert plan.vector_algorithm == "spread-vectors-v1"
    recorded = json.loads((tmp_path / "plan" / "plan.json").read_bytes())["assignment"]
    assert recorded["partition"] == {
        "algorithm": "spread-vectors-v1",
        "cost": "case-count",
        "files": [AUDITED],
    }


def _move(root: Path, pick: Callable[[str], bool], source: int, target: int) -> None:
    """Move the picked cases to another shard and reseal every digest consistently."""
    paths = {i: root / f"shards/{i:04d}.json" for i in (source, target)}
    items = {i: json.loads(path.read_bytes()) for i, path in paths.items()}
    moved = [n for n in items[source]["nodeids"] if pick(n)]
    assert moved and len(moved) < len(items[source]["nodeids"])
    items[source]["nodeids"] = [n for n in items[source]["nodeids"] if n not in moved]
    items[target]["nodeids"] = sorted(items[target]["nodeids"] + moved)

    def mutate(plan: dict[str, Any]) -> None:
        for i, item in items.items():
            item["files"] = sorted({n.partition("::")[0] for n in item["nodeids"]})
            item["node_digest"] = sp._node_digest(tuple(item["nodeids"]))
            item["estimated_cost"] = float(len(item["nodeids"]))
            blob = sp._canonical_bytes(item)
            paths[i].write_bytes(blob)
            _reseal_transport(root, paths[i].relative_to(root).as_posix())
            plan["assignment"]["shards"][i].update(
                node_count=len(item["nodeids"]),
                node_digest=item["node_digest"],
                estimated_cost=item["estimated_cost"],
                sha256=hashlib.sha256(blob).hexdigest(),
            )

    _reseal_plan_and_transport(root, mutate)


@pytest.mark.parametrize(
    "pick",
    [lambda n: stream_of(n) == "p521", lambda n: n.endswith("[p521.json:tc1-valid]")],
    ids=["whole-stream", "one-case-of-a-stream"],
)
def test_reader_refuses_a_resealed_move(tmp_path: Path, pick: Callable[[str], bool]) -> None:
    root = tmp_path / "plan"
    plan = split_plan(root, 3)
    owner = {stream_of(n): s.shard_id for s in plan.shards for n in s.nodeids}
    assert owner == {"p256": 0, "b512": 1, "k1": 2, "p521": 2}
    _move(root, pick, 2, 1)
    with pytest.raises(sp.ShardPlanError, match="deterministic vector partition"):
        sp.load_shard_plan(root)


def _policy(change: Callable[[dict[str, Any]], None]) -> Callable[[dict[str, Any]], None]:
    return lambda plan: change(plan["assignment"])


@pytest.mark.parametrize(
    "change",
    [
        lambda a: a["split"].update(algorithm="other"),
        lambda a: a["split"].update(cost="seconds"),
        lambda a: a["split"].update(files={}),
        lambda a: a["split"].update(files=[STREAMED]),
        lambda a: a["split"].update(extra=1),
        lambda a: a.pop("split"),
        lambda a: a.pop("partition"),
        lambda a: a["split"]["files"].pop(PER_FILE),
        lambda a: a["split"]["files"].update({"kat/absent.py": {"a.json": "a"}}),
        lambda a: a["split"]["files"].update({PER_FILE: {"v0001": "one"}}),
        lambda a: a["split"]["files"].update({PER_FILE: []}),
        lambda a: a["split"]["files"].update({STREAMED: None}),
        lambda a: a["split"]["files"].update({STREAMED: {}}),
        lambda a: a["split"]["files"][STREAMED].pop("p521.json"),
        lambda a: a["split"]["files"][STREAMED].update({"unused.json": "p521"}),
        lambda a: a["split"]["files"][STREAMED].update({"p521.json": 521}),
        lambda a: a["split"]["files"][STREAMED].update({"k1-sha512.json": "p256"}),
        lambda a: a.update(
            partition={"algorithm": "spread-vectors-v1", "cost": "case-count", "files": [PER_FILE]}
        ),
        lambda a: a.update(partition={"algorithm": None, "cost": "case-count", "files": []}),
    ],
)
def test_reader_refuses_resealed_split_policy_drift(
    tmp_path: Path, change: Callable[[dict[str, Any]], None]
) -> None:
    root = tmp_path / "plan"
    split_plan(root, 3, files=9)
    _reseal_plan_and_transport(root, _policy(change))
    with pytest.raises(sp.ShardPlanError):
        sp.load_shard_plan(root)


@pytest.mark.parametrize(
    "options",
    [
        {"split_files": {STREAMED: CURVES, "missing.py": {"a.json": "a"}}},
        {"split_files": {STREAMED: {**CURVES, "unused.json": "p521"}}},
        {"vector_files": (STREAMED,)},
        {"vector_algorithm": "wide-stripe-v1"},
        {"estimated_costs": {STREAMED: 46.0}},
        {
            "duration_history": sp.DurationHistory(
                status="accepted", receipt_sha256="b" * 64, ignored_reason=None
            )
        },
        {"num_shards": 5},
    ],
)
def test_builder_refuses_what_its_reader_would(tmp_path: Path, options: dict[str, Any]) -> None:
    with pytest.raises(sp.ShardPlanError):
        split_plan(tmp_path / "plan", **{"k": 2, **options})
    assert not (tmp_path / "plan").exists()


@pytest.mark.parametrize("schema", [1, 2])
def test_a_split_plan_cannot_pose_as_an_older_schema(tmp_path: Path, schema: int) -> None:
    root = tmp_path / "plan"
    split_plan(root, 2)
    transport = json.loads((root / "transport.json").read_bytes())
    (root / "transport.json").write_bytes(sp._canonical_bytes({**transport, "schema": schema}))
    _reseal_plan_and_transport(root, lambda plan: plan.update(schema=schema))
    with pytest.raises(sp.ShardPlanError, match="unknown fields"):
        sp.load_shard_plan(root)


def test_plans_without_split_files_keep_their_bytes(tmp_path: Path) -> None:
    """Identities recorded before the split form existed, one per older schema."""
    roster = numbered(AUDITED, 12) + numbered(ORDINARY, 5)
    groups = ((AUDITED, numbered(AUDITED, 12)), (ORDINARY, numbered(ORDINARY, 5)))
    options: dict[str, Any] = dict(
        eligible=roster,
        selected=roster,
        admitted=roster,
        exclusions={},
        affinity_groups=groups,
        num_shards=2,
    )
    whole = _build(tmp_path / "whole", **options)
    audited = _build(tmp_path / "audited", vector_files=(AUDITED,), **options)
    assert (whole.plan_id, whole.transport_id) == WHOLE_IDENTITY
    assert (audited.plan_id, audited.transport_id) == AUDITED_IDENTITY
    for plan in (whole, audited):
        assert plan.split_files == () and "split_files" not in vector_workload(plan)


def test_split_files_belong_to_the_workload_identity(tmp_path: Path) -> None:
    one = split_plan(tmp_path / "one", 1, audited=4)
    three = split_plan(tmp_path / "three", 3, audited=4)
    other = split_plan(
        tmp_path / "other", 1, audited=4, curves={**CURVES, "k1-sha512.json": "k1-twist"}
    )
    assert vector_workload(one) == vector_workload(three)
    assert vector_workload(one) != vector_workload(other)


def test_inspection_reports_a_split_file_without_calling_it_audited(tmp_path: Path) -> None:
    plan = split_plan(tmp_path / "plan", 3, files=9, ordinary=4)
    report = inspect_plan(plan, review_above=20)
    assert report["basis"] == "admitted-node-count"
    assert report["vector_algorithm"] is None
    assert report["counts"]["declared_vectors"] == 0
    assert all(job["vector_nodes"] == 0 for job in report["jobs"])
    assert {n: f["disposition"] for n, f in report["files"].items()} == {
        STREAMED: "split-vectors",
        PER_FILE: "split-vectors",
        ORDINARY: "unknown",
    }
    # The largest stream has 20 cases, but one shard may hold several streams.
    assert report["files"][STREAMED]["assigned_slots"] == 3
    assert report["files"][PER_FILE]["assigned_slots"] == 2


@pytest.mark.parametrize(
    "entry",
    [
        {"atomic": {STREAMED: "Cases depend on prior state."}},
        {"independent_cases": {f"{STREAMED}::test_verify[p521.json:tc1-valid]": 10}},
    ],
)
def test_a_review_cannot_contradict_a_split_file(tmp_path: Path, entry: dict[str, Any]) -> None:
    plan = split_plan(tmp_path / "plan", 2)
    with pytest.raises(ValueError, match="conflict"):
        inspect_plan(plan, review={"schema": 1, "plan_id": plan.plan_id, **entry})


def test_vector_evidence_consumers_ignore_split_files(tmp_path: Path) -> None:
    only_split = split_plan(tmp_path / "split", 2)
    with pytest.raises(ValueError, match="require a vector plan"):
        VectorChecks(only_split, preserve=None, record=True)
    mixed = split_plan(tmp_path / "mixed", 2, audited=4)
    checks = VectorChecks(mixed, preserve=None, record=True)
    assert checks.observed == 0


def test_reader_refuses_a_split_plan_that_claims_file_durations(tmp_path: Path) -> None:
    root = tmp_path / "plan"
    split_plan(root, 3)
    path = root / "plan.json"
    recorded = json.loads(path.read_bytes())["history"]
    assert recorded["status"] == "absent"

    def accept(plan: dict[str, Any]) -> None:
        plan["history"].update(status="accepted", receipt_sha256="b" * 64)

    _reseal_plan_and_transport(root, accept)
    with pytest.raises(sp.ShardPlanError, match="file durations cannot be used"):
        sp.load_shard_plan(root)
