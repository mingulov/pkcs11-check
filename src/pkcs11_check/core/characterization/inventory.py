"""Strict, provider-free decoding of one selected-slot inventory at a time."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from pkcs11_check.core.characterization.codec import HEX, canonical
from pkcs11_check.core.nodeids import testcases_tail
from pkcs11_check.raw.metadata_std import FUNCTION_INDICES, FUNCTION_SIGNATURES
from pkcs11_check.raw.types_std import (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_FUNCTION_REJECTED,
    CKR_MECHANISM_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
)

INVENTORY_PROPERTY = "pkcs11_profile_inventory_v1"
CHECKPOINT = "ProfileInventory"
_NODE = "characterization/probe_inventory.py::test_selected_slot_inventory"
_FIELDS = {"flags", "min_key_size", "max_key_size"}
_HEADER = {
    "slot_index",
    "requested_interface",
    "interface",
    "module_file",
    "user_authenticated",
    "functions",
    "mechanism_ids",
    "list_ckr",
    "list_state",
    "metadata",
}
_MAX_IDS = 100_000


def inventory_node(node: str) -> bool:
    return testcases_tail(node).removeprefix("testcases/") == _NODE


def _unsigned(value: object) -> bool:
    return type(value) is int and 0 <= value < 2**64


def failure_kind(rv: int, *, info: bool) -> str:
    """Only explicit refusals or a rejected listed mechanism are negative measurements."""
    if rv in (CKR_FUNCTION_NOT_SUPPORTED, CKR_FUNCTION_REJECTED, CKR_OPERATION_NOT_VALIDATED):
        return "refused"
    if info and rv == CKR_MECHANISM_INVALID:
        return "rejected"
    return "error"


def _valid_metadata(row: Any, expected: int) -> bool:
    if not isinstance(row, dict) or not _unsigned(row.get("id")) or row["id"] != expected:
        return False
    values = row.get("ckrs")
    if (
        not isinstance(values, list)
        or len(values) not in (1, 2)
        or not all(_unsigned(v) for v in values)
        or (len(values) == 2 and values[0] != 0)
    ):
        return False
    keys = {"id", "status", "ckrs"}
    if values[-1] != 0:
        return bool(set(row) == keys and row["status"] == failure_kind(values[-1], info=True))
    if values != [0, 0] or not keys <= row.keys() <= keys | _FIELDS:
        return False
    available = _FIELDS.intersection(row)
    status = "returned" if available == _FIELDS else "unproven"
    return bool(row["status"] == status and all(_unsigned(row[k]) for k in available))


def _valid_functions(data: object) -> bool:
    if not isinstance(data, dict) or set(data) != {"selected", "null", "available"}:
        return False
    for names in data.values():
        if (
            not isinstance(names, list)
            or len(names) > len(FUNCTION_SIGNATURES)
            or not all(isinstance(n, str) and n in FUNCTION_SIGNATURES for n in names)
            or names != sorted(set(names))
        ):
            return False
    selected, missing = set(data["selected"]), set(data["null"])
    # A directly exported symbol may be callable even if its table slot is NULL.
    return (
        selected <= FUNCTION_INDICES.keys()
        and missing <= selected
        and selected - missing <= set(data["available"])
    )


def _valid_header(value: dict[str, Any]) -> bool:
    if not _HEADER <= value.keys() <= _HEADER | {"function_table_source"}:
        return False
    if not _unsigned(value["slot_index"]):
        return False
    if "function_table_source" in value and value["function_table_source"] not in (
        "C_GetInterface",
        "C_GetFunctionList",
    ):
        return False
    if (
        value["requested_interface"] not in ("auto", "2.40", "3.0", "3.1", "3.2")
        or not isinstance(value["interface"], str)
        or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}", value["interface"])
        or type(value["user_authenticated"]) is not bool
        or not _valid_functions(value["functions"])
    ):
        return False
    module = value["module_file"]
    if module is not None and not (
        isinstance(module, dict)
        and set(module) == {"sha256", "size_bytes"}
        and isinstance(module["sha256"], str)
        and HEX.fullmatch(module["sha256"])
        and _unsigned(module["size_bytes"])
    ):
        return False
    ids, rv, state = value["mechanism_ids"], value["list_ckr"], value["list_state"]
    if not _unsigned(rv):
        return False
    if ids is None:
        return bool(state == (failure_kind(rv, info=False) if rv else "unproven"))
    return (
        rv == 0
        and state == "stable"
        and isinstance(ids, list)
        and len(ids) <= _MAX_IDS
        and all(_unsigned(i) for i in ids)
        and sorted(ids) == ids
    )


def valid_inventory(value: object) -> bool:
    """A complete snapshot has one metadata result per distinct advertised ID."""
    if not isinstance(value, dict) or not _valid_header(value):
        return False
    ids = list(dict.fromkeys(value["mechanism_ids"] or []))
    rows = value["metadata"]
    return (
        isinstance(rows, list)
        and len(rows) == len(ids)
        and all(_valid_metadata(row, i) for row, i in zip(rows, ids, strict=True))
    )


def inventory_failed(snapshot: dict[str, Any]) -> bool:
    return snapshot["list_state"] == "error" or any(
        item["status"] == "error" for item in snapshot["metadata"]
    )


@dataclass
class InventoryTrace:
    """Keep the strictly ordered prefix only in its original native setup scope."""

    setup: set[bytes] = field(default_factory=set)
    snapshots: list[dict[str, Any]] = field(default_factory=list)
    _prefix: dict[str, Any] | None = None
    _ids: list[int] = field(default_factory=list)
    _line: int = 0
    _pending: dict[str, int] | None = None

    def checkpoint(self, row: dict[str, Any], line: int) -> bool:
        if set(row) != {"$report_type", "nodeid", INVENTORY_PROPERTY}:
            return False
        value = row[INVENTORY_PROPERTY]
        if self._prefix is None:
            if not isinstance(value, dict) or not _valid_header(value) or value["metadata"] != []:
                return False
            self._prefix = value
            self._ids = list(dict.fromkeys(value["mechanism_ids"] or []))
            self._line = line
            return True
        rows = self._prefix["metadata"]
        index = len(rows)
        if index >= len(self._ids):
            return False
        if self._pending is None:
            if (
                not isinstance(value, dict)
                or set(value) != {"id", "index"}
                or not _unsigned(value["id"])
                or not _unsigned(value["index"])
                or value["id"] != self._ids[index]
                or value["index"] != index
            ):
                return False
            self._pending = value
            return True
        if not _valid_metadata(value, self._ids[index]):
            return False
        self._pending = None
        rows.append(value)
        return True

    def record(self, value: dict[str, Any], line: int, *, bound: bool) -> None:
        self.snapshots.append(
            {
                "line": line,
                "binding": "recorded-segment" if bound else "call-only",
                "snapshot": value,
            }
        )

    def retained(self) -> list[dict[str, Any]]:
        # A completed call normally repeats the flushed checkpoint rows. If the
        # two disagree, keep both literal sets of evidence without filling gaps.
        if self._prefix is None or any(s["snapshot"] == self._prefix for s in self.snapshots):
            return self.snapshots
        return [
            {
                "line": self._line,
                "binding": "checkpoint",
                "snapshot": self._prefix,
                "pending": self._pending,
            },
            *self.snapshots,
        ]

    def echoed(self, value: object) -> bool:
        return canonical(value) in self.setup
