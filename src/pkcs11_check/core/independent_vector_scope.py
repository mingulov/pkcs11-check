"""Pure local batch authority within one verified external vector assignment."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from itertools import groupby
from pathlib import Path
from typing import TYPE_CHECKING

from pkcs11_check.core.shard_plan import INDEPENDENT_SCHEMA, _node_digest
from pkcs11_check.core.test_selection import compute_batch_id, compute_collection_sha256
from pkcs11_check.core.vector_dispatch import vector_declarations
from pkcs11_check.core.vector_partition import ALGORITHM, partition_cases

if TYPE_CHECKING:
    from pkcs11_check.core.shard_execution import ShardBinding

# The output of collect_portable_shard_items after authoritative collection.
type CollectionForm = tuple[str, str, str, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class IndependentVectorBatch:
    """One local logical unit; siblings can have the same physical source."""

    key: str
    source: Path = field(repr=False)
    portable_ids: tuple[str, ...]
    display_ids: tuple[str, ...]
    parent_portable_ids: tuple[str, ...]
    parent_display_ids: tuple[str, ...]


def _vector_batch_key(
    binding: ShardBinding,
    head: str,
    members: tuple[str, ...],
    *,
    parent_count: int,
    parent_sha256: str,
) -> str:
    identity = compute_batch_id(
        source=head,
        source_collection_count=parent_count,
        source_collection_sha256=parent_sha256,
        nodeids=members,
    )
    plan = binding.plan
    namespace = f"vector-batch-v1:{plan.plan_id}:{plan.transport_id}:{binding.shard_index}:"
    return "vector-batch-" + hashlib.sha256((namespace + identity).encode("ascii")).hexdigest()


def _confirmed_collection(
    root: Path,
    parents: frozenset[str],
    files: frozenset[str],
    rows: Sequence[CollectionForm],
) -> tuple[CollectionForm, ...]:
    """Cross-check the source and preserve the plugin's exact observed case order."""
    seen: set[str] = set()
    result = []
    for portable, display, canonical, markers in rows:
        head, sep, tail = portable.partition("::")
        if (
            portable not in parents
            or portable in seen
            or head not in files
            or not sep
            or not tail
            # This lane pins pytest's root to the portable testcase root.
            or display != portable
            or canonical != f"{(root / head).as_posix()}::{tail}"
        ):
            raise ValueError("Worker collection did not bind each case to its admitted source")
        seen.add(portable)
        result.append((portable, display, canonical, tuple(sorted(markers))))
    if seen != parents:
        raise ValueError("Worker collection did not confirm the entire parent roster")
    try:
        declared = vector_declarations(result)
    except ValueError:
        raise ValueError("Worker collection did not confirm the vector declaration") from None
    if declared != files:
        raise ValueError("Worker collection did not confirm the vector declaration")
    return tuple(result)


def freeze_independent_vector_batches(
    binding: ShardBinding,
    *,
    root: Path,
    worker_ids: tuple[str, ...],
    worker_collections: Mapping[str, Sequence[CollectionForm]],
    batches: Sequence[tuple[str, ...]] | None = None,
    admitted_width: int | None = None,
) -> tuple[IndependentVectorBatch, ...]:
    """Partition an external v3 assignment without launching or assigning any work.

    The caller owns a verified plan binding, the canonical collection root (also
    pytest's pinned root), and freshly completed stock collections for exactly
    the booked worker aliases. This function checks their recorded full parent
    scopes and declarations. It cannot prove freshness, resource identity,
    fixture cleanup, or any result. Only file isolation and fully declared
    vector sources without exclusions are admitted here. Supply explicit batch
    membership or an already admitted width for stock cold placement within
    this assignment. Its abstract slots do not reserve actual workers.
    """
    plan = binding.plan
    assignment = plan.shards[binding.shard_index]
    files = frozenset(assignment.files)
    assigned = frozenset(assignment.nodeids)
    if (
        plan.schema != INDEPENDENT_SCHEMA
        or plan.target_policy is None
        or plan.selection.isolation != "file"
        or not root.is_absolute()
        or ".." in root.parts
        or assignment.shard_id != binding.shard_index
        or not assigned
        or len(assigned) != len(assignment.nodeids)
        or len(files) != len(assignment.files)
        or files != {node.partition("::")[0] for node in assigned}
        or not files <= set(plan.vector_files)
        or any(node.partition("::")[0] in files for node, _ in plan.exclusions)
        or _node_digest(assignment.nodeids) != assignment.node_digest
    ):
        raise ValueError("Expected a verified v3 file-isolated vector plan assignment")
    parents = frozenset(node for node in plan.admitted if node.partition("::")[0] in files)
    if not assigned <= parents:
        raise ValueError("External vector assignment escaped its admitted parent roster")

    if (
        not worker_ids
        or any(not worker or worker != worker.strip() for worker in worker_ids)
        or len({worker.casefold() for worker in worker_ids}) != len(worker_ids)
        or set(worker_ids) != worker_collections.keys()
        or (
            binding.worker_bindings
            and set(worker_ids) != {worker.worker_id for worker in binding.worker_bindings}
        )
    ):
        raise ValueError("Expected fresh collections for exactly the booked workers")
    if (batches is None) == (admitted_width is None):
        raise ValueError("Supply exactly one local vector batch placement")
    if admitted_width is not None and (
        type(admitted_width) is not int or not 1 <= admitted_width <= len(worker_ids)
    ):
        raise ValueError("Local vector admitted width must fit the booked workers")
    common = _confirmed_collection(root, parents, files, worker_collections[worker_ids[0]])
    for worker in worker_ids[1:]:
        if _confirmed_collection(root, parents, files, worker_collections[worker]) != common:
            raise ValueError("Worker collection order or declaration changed across workers")

    if batches is None:
        assert admitted_width is not None
        groups: dict[str, list[str]] = {head: [] for head in files}
        for node in assignment.nodeids:
            groups[node.partition("::")[0]].append(node)
        slots = partition_cases(
            groups, tuple(sorted(files)), min(admitted_width, len(assigned)), algorithm=ALGORITHM
        )
        batches = tuple(
            tuple(same_source)
            for slot in slots
            for _, same_source in groupby(slot, key=lambda node: node.partition("::")[0])
        )

    parent_portable: dict[str, list[str]] = {head: [] for head in files}
    parent_display: dict[str, list[str]] = {head: [] for head in files}
    ordering: dict[str, int] = {}
    displays: dict[str, str] = {}
    for portable, display, _, _ in common:
        head = portable.partition("::")[0]
        ordering[portable] = len(parent_portable[head])
        displays[portable] = display
        parent_portable[head].append(portable)
        parent_display[head].append(display)
    parent_ids = {head: tuple(nodes) for head, nodes in parent_portable.items()}
    parent_displays = {head: tuple(nodes) for head, nodes in parent_display.items()}

    parent_hashes = {head: compute_collection_sha256(nodes) for head, nodes in parent_ids.items()}
    booked: set[str] = set()
    frozen = []
    for batch in batches:
        members = set(batch)
        heads = {node.partition("::")[0] for node in members}
        if (
            not members
            or len(members) != len(batch)
            or len(heads) != 1
            or not members <= assigned
            or not booked.isdisjoint(members)
        ):
            raise ValueError("A local vector batch must be disjoint and within the assignment")
        (head,) = heads
        portable_ids = tuple(sorted(members, key=ordering.__getitem__))
        key = _vector_batch_key(
            binding,
            head,
            portable_ids,
            parent_count=len(parent_ids[head]),
            parent_sha256=parent_hashes[head],
        )
        frozen.append(
            IndependentVectorBatch(
                key,
                root / head,
                portable_ids,
                tuple(displays[node] for node in portable_ids),
                parent_ids[head],
                parent_displays[head],
            )
        )
        booked.update(members)
    if booked != assigned:
        raise ValueError("Local vector batches did not cover the exact external assignment")
    return tuple(frozen)
