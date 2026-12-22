"""Guard a planned vector dispatch before selecting a disjoint subset."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.vector_partition import VECTOR_MARK, vector_id

SUFFIX = ".vectors.json"
INVALID_VECTOR = "_invalid_independent_vector_id"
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


def format_scope(parent: tuple[str, ...], assigned: tuple[str, ...]) -> str:
    """Encode the admitted parent and the exact current child scope."""
    return json.dumps(
        {"schema": 1, "parent": parent, "assigned": assigned},
        sort_keys=True,
        separators=(",", ":"),
    )


def write_scope(path: Path, parent: tuple[str, ...], assigned: tuple[str, ...]) -> None:
    """Parent is the admitted file scope. Assigned is the exact current child."""
    path.write_text(format_scope(parent, assigned), encoding="utf-8")


def _scope_ids(value: Any) -> set[str]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise ValueError("empty or malformed vector scope")
    result = {normalize_nodeid(v) for v in value}
    if len(result) != len(value):
        raise ValueError("duplicate vector scope")
    return result


def select_items(path: Path, items: Sequence[Any], *, final: bool) -> tuple[list[Any], list[Any]]:
    """Prove the full admitted scope before narrowing, and the exact result after."""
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
    if seen != (assigned if final else parent):
        raise ValueError("admitted vector scope changed during dispatch")
    return keep, drop
