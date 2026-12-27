"""Guard a planned vector dispatch before selecting a disjoint subset."""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.vector_partition import (
    SPLIT_MARK,
    VECTOR_MARK,
    vector_id,
    vector_source,
)

SUFFIX = ".vectors.json"
INVALID_VECTOR = "_invalid_independent_vector_id"
SPLIT_SUFFIX = ".split.json"
INVALID_SPLIT = "_invalid_split_vector"
#: Collected with every split-only case, followed by the name of its stream.
SPLIT_STREAM = "_split_vector_stream:"
_PROTECTED = frozenset(
    {
        "allocation_amplifying",
        "destructive",
        "stateful",
        "subprocess",
        "subprocess_per_test",
        "thread_safe",
        "timing",
        "operation_state",
        "fault",
        "stress",
    }
)


def valid_vector_item(item: Any, nodeid: str) -> bool:
    """Do not accept empty parameter sets, pytest-suffixed duplicates or aliases."""
    spec = getattr(item, "callspec", None)
    raw = getattr(spec, "params", {}).get("vec_id")
    try:
        label = vector_id(nodeid)
    except ValueError:
        return False
    return type(raw) is str and raw == label and getattr(spec, "id", None) == label


def vector_declarations(forms: Sequence[tuple[str, str, str, tuple[str, ...]]]) -> set[str]:
    """An entire file must opt in and keep every protected contract atomic."""
    declared = set()
    ordinary = set()
    for nodeid, _, _, markers in forms:
        file = nodeid.partition("::")[0]
        if VECTOR_MARK not in markers:
            ordinary.add(file)
            continue
        vector_id(nodeid)
        if INVALID_VECTOR in markers or not _PROTECTED.isdisjoint(markers):
            raise ValueError(f"invalid or protected independent vector: {nodeid!r}")
        declared.add(file)
    if declared & ordinary:
        raise ValueError("partial independent vector file declaration")
    return declared


def split_token(item: Any, nodeid: str) -> str:
    """What one split-only case must stay together with, as collected metadata.

    ``split_vectors(stream="key")`` reads that key of the ``vec`` parameter.
    An absent, empty or non-string value is invalid, never a stream of its own.
    """
    marks = list(item.iter_markers(SPLIT_MARK))
    if len(marks) != 1 or marks[0].args or not valid_vector_item(item, nodeid):
        return INVALID_SPLIT
    key = marks[0].kwargs.get("stream")
    vec = item.callspec.params.get("vec")
    if set(marks[0].kwargs) != {"stream"} or type(key) is not str or not isinstance(vec, Mapping):
        return INVALID_SPLIT
    stream = vec.get(key)
    return SPLIT_STREAM + stream if type(stream) is str and stream else INVALID_SPLIT


def split_declarations(
    forms: Sequence[tuple[str, str, str, tuple[str, ...]]],
) -> dict[str, dict[str, str]]:
    """Files that only permit splitting: case source to stream.

    The same admission as an independent vector file: the entire file opts
    in, IDs are exact and protected contracts stay atomic. One source with
    two streams could not be recorded compactly, so it is refused.
    """
    declared: dict[str, dict[str, str]] = {}
    ordinary = set()
    for nodeid, _, _, markers in forms:
        file = nodeid.partition("::")[0]
        if SPLIT_MARK not in markers:
            ordinary.add(file)
            continue
        vector_id(nodeid)
        tokens = [m for m in markers if m.startswith(SPLIT_STREAM)]
        if (
            len(tokens) != 1
            or not {INVALID_SPLIT, VECTOR_MARK}.isdisjoint(markers)
            or not _PROTECTED.isdisjoint(markers)
        ):
            raise ValueError(f"invalid or protected split vector: {nodeid!r}")
        stream = tokens[0].removeprefix(SPLIT_STREAM)
        if not stream:
            raise ValueError(f"invalid or protected split vector: {nodeid!r}")
        streams = declared.setdefault(file, {})
        if streams.setdefault(vector_source(nodeid), stream) != stream:
            raise ValueError(f"vector source belongs to two streams: {nodeid!r}")
    if not ordinary.isdisjoint(declared):
        raise ValueError("partial split vector file declaration")
    return declared


def write_split_scope(
    path: Path,
    parent: tuple[str, ...],
    assigned: tuple[str, ...],
    streams: Mapping[str, str],
) -> None:
    """One whole-file launch: the admitted file, this shard's part and the planned streams."""
    path.write_text(
        json.dumps(
            {"schema": 1, "parent": parent, "assigned": assigned, "streams": streams},
            sort_keys=True,
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )


def guard_split_items(
    path: Path,
    items: Sequence[Any],
    *,
    final: bool,
    deselected: Collection[str] = (),
) -> None:
    """Refuse a launch whose file, streams or selection differ from the plan.

    Before any filter, every admitted case must be there with its planned
    stream. Afterwards exactly this shard's cases remain, without those the
    runner took out itself because an earlier attempt already ran them.
    """
    data = json.loads(path.read_bytes())
    if (
        not isinstance(data, dict)
        or set(data) != {"schema", "parent", "assigned", "streams"}
        or type(data["schema"]) is not int
        or data["schema"] != 1
    ):
        raise ValueError("unexpected split dispatch schema")
    parent = _scope_ids(data["parent"])
    assigned = _scope_ids(data["assigned"])
    if not assigned <= parent:
        raise ValueError("split assignment outside admitted scope")
    nodes = [normalize_nodeid(item.nodeid) for item in items]
    if final:
        if len(set(nodes)) != len(nodes) or set(nodes) != assigned.difference(deselected):
            raise ValueError("split selection changed during dispatch")
        return
    forms = [
        (node, "", "", (*(m.name for m in item.iter_markers()), split_token(item, node)))
        for item, node in zip(items, nodes, strict=True)
    ]
    split_declarations(forms)
    admitted = [form for form in forms if form[0] in parent]
    streams = split_declarations(admitted)
    if len(admitted) != len(parent) or list(streams.values()) != [data["streams"]]:
        raise ValueError("admitted split scope changed during dispatch")


def write_scope(path: Path, parent: tuple[str, ...], assigned: tuple[str, ...]) -> None:
    """Parent is the admitted file scope. Assigned is the exact current child."""
    path.write_text(
        json.dumps(
            {"schema": 1, "parent": parent, "assigned": assigned},
            sort_keys=True,
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )


def _scope_ids(value: Any) -> set[str]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise ValueError("empty or malformed vector scope")
    result = {normalize_nodeid(v) for v in value}
    if len(result) != len(value):
        raise ValueError("duplicate vector scope")
    return result


def select_items(
    path: Path, items: Sequence[Any], *, final: bool, deselected: Collection[str] = ()
) -> tuple[list[Any], list[Any]]:
    """Prove the full admitted scope before narrowing, and the exact result after.

    ``deselected`` are the cases that the runner took out itself, because an earlier attempt
    already ran them.
    """
    data = json.loads(path.read_bytes())
    if (
        not isinstance(data, dict)
        or set(data) != {"schema", "parent", "assigned"}
        or type(data["schema"]) is not int
        or data["schema"] != 1
    ):
        raise ValueError("unexpected vector dispatch schema")
    parent = _scope_ids(data["parent"])
    assigned = _scope_ids(data["assigned"])
    if not assigned <= parent:
        raise ValueError("vector assignment outside admitted scope")
    keep: list[Any] = []
    drop: list[Any] = []
    seen: set[str] = set()
    for item in items:
        nodeid = normalize_nodeid(item.nodeid)
        marks = {m.name for m in item.iter_markers()}
        if (
            nodeid in seen
            or VECTOR_MARK not in marks
            or not _PROTECTED.isdisjoint(marks)
            or not valid_vector_item(item, nodeid)
        ):
            raise ValueError(f"duplicate or invalid independent vector: {nodeid!r}")
        seen.add(nodeid)
        (keep if nodeid in assigned else drop).append(item)
    if seen != (assigned if final else parent).difference(deselected):
        raise ValueError("admitted vector scope changed during dispatch")
    return keep, drop
