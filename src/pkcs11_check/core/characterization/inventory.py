"""Strict, provider-free decoding of one selected-slot inventory at a time."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from pkcs11_check.core.characterization.codec import HEX, canonical
from pkcs11_check.core.characterization.fields import stable_fields, valid_fields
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
    if "evidence" in row:
        evidence = row["evidence"]
        if (
            not valid_fields(evidence)
            or evidence["operation"] != "C_GetMechanismInfo"
            or values != [sample["ckr"] for sample in evidence["samples"]]
        ):
            return False
        if not values[-1]:
            if values != [0, 0]:
                return False
            confirmed = stable_fields(evidence)
            status = "returned" if confirmed.keys() == _FIELDS else "unproven"
        else:
            confirmed = {}
            status = failure_kind(values[-1], info=True)
        return bool(
            row.keys() == keys | confirmed.keys() | {"evidence"}
            and row["status"] == status
            and all(_unsigned(row[k]) and row[k] == v for k, v in confirmed.items())
        )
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


def _list_valid(value: Any, terminal: int) -> bool:
    if not isinstance(value, dict) or set(value) != {
        "status",
        "ckrs",
        "announced_count",
        "returned_counts",
        "samples",
    }:
        return False
    status, ckrs, announced, counts, samples = (
        value["status"],
        value["ckrs"],
        value["announced_count"],
        value["returned_counts"],
        value["samples"],
    )
    if (
        not isinstance(ckrs, list)
        or not 1 <= len(ckrs) <= 3
        or not all(_unsigned(rv) for rv in ckrs)
        or any(ckrs[:-1])
        or ckrs[-1] != terminal
        or not isinstance(counts, list)
        or not all(_unsigned(c) for c in counts)
        or not isinstance(samples, list)
        or len(samples) > len(counts)
        or any(
            not isinstance(sample, list)
            or len(sample) != min(count, 64)
            or any(v is not None and not _unsigned(v) for v in sample)
            for sample, count in zip(samples, counts)
        )
    ):
        return False
    if status in ("count_refused", "unconfirmed_count"):
        return bool(
            len(ckrs) == 1
            and not counts
            and not samples
            and announced is None
            and bool(terminal) == (status == "count_refused")
        )
    if not _unsigned(announced) or announced > _MAX_IDS:
        return False
    n = len(ckrs) - 1
    if status == "fill_refused":
        return bool(terminal and n in (1, 2) and len(counts) == len(samples) == n - 1)
    if terminal or len(counts) != n:
        return False
    if status == "invalid_fill":
        return n in (1, 2) and len(samples) == n - 1
    if status == "returned":
        return bool(
            n == 2
            and counts == [announced, announced]
            and len(samples) == 2
            and all(None not in sample for sample in samples)
        )
    return status == "partial" and n == len(samples) == 2


def _list_delivered(evidence: dict[str, Any]) -> bool:
    """Two equal reads, as in ``MechanismListEvidence``; both may be shorter than announced."""
    if evidence["status"] == "returned":
        return True
    counts, samples = evidence["returned_counts"], evidence["samples"]
    return bool(
        evidence["status"] == "partial"
        and counts[0] == counts[1] != 0
        and all(None not in sample for sample in samples)
        and (counts[0] > len(samples[0]) or Counter(samples[0]) == Counter(samples[1]))
    )


def _interface_valid(value: Any) -> bool:
    if not isinstance(value, dict) or set(value) != {
        "status",
        "ckrs",
        "announced",
        "returned",
        "entries",
    }:
        return False
    status, ckrs, announced, returned, entries = (
        value["status"],
        value["ckrs"],
        value["announced"],
        value["returned"],
        value["entries"],
    )
    if (
        not isinstance(ckrs, list)
        or len(ckrs) > 3
        or not all(_unsigned(rv) for rv in ckrs)
        or not isinstance(entries, list)
        or len(entries) > 4096
        or (announced is not None and (not _unsigned(announced) or announced > 4096))
        or (returned is not None and (not _unsigned(returned) or returned > 4096))
    ):
        return False
    for row in entries:
        if not isinstance(row, dict) or set(row) != {"kind", "version", "flags"}:
            return False
        version, flags = row["version"], row["flags"]
        if (
            row["kind"] not in ("standard", "vendor", "other")
            or not isinstance(version, list)
            or len(version) != 2
            or not all(_unsigned(v) and v <= 255 for v in version)
            or (flags is not None and not _unsigned(flags))
        ):
            return False
    if status == "not_available":
        return not ckrs and announced is returned is None and not entries
    if status == "count_refused":
        return len(ckrs) == 1 and ckrs[0] != 0 and announced is returned is None and not entries
    if status == "fill_refused":
        return (
            len(ckrs) in (2, 3)
            and not any(ckrs[:-1])
            and ckrs[-1] != 0
            and bool(announced)
            and returned is None
            and not entries
        )
    if status == "unconfirmed_count":
        return (
            returned is None
            and not entries
            and (
                (ckrs == [0] and announced is None)
                or (ckrs in ([0, 0], [0, 0, 0]) and bool(announced))
            )
        )
    if status == "returned" and announced == returned == 0:
        return ckrs == [0] and not entries
    if status not in ("returned", "partial") or ckrs not in ([0, 0], [0, 0, 0]):
        return False
    if returned is None or announced is None or len(entries) > returned or returned > announced:
        return False
    return bool((len(entries) == returned == announced) == (status == "returned"))


def _wider_slots_valid(value: Any, present_count: Any) -> bool:
    if not isinstance(value, dict) or set(value) != {
        "scope",
        "slot_count",
        "slot_ckr",
        "positions",
    }:
        return False
    count, rv, positions = value["slot_count"], value["slot_ckr"], value["positions"]
    if (
        value["scope"] != "all"
        or not isinstance(positions, list)
        or (rv is not None and not _unsigned(rv))
    ):
        return False
    if count is None:
        return not positions and rv != 0
    if not _unsigned(count) or count > _MAX_IDS or rv != 0 or len(positions) != min(64, count):
        return False
    seen: set[int] = set()
    for row in positions:
        if (
            not isinstance(row, dict)
            or set(row) != {"position_verified", "present_token_index", "token_present"}
            or type(row["position_verified"]) is not bool
        ):
            return False
        index = row["present_token_index"]
        presence = row["token_present"]
        if not row["position_verified"] and (index is not None or presence is not None):
            return False
        if index is not None:
            if (
                not _unsigned(index)
                or not _unsigned(present_count)
                or index >= present_count
                or index in seen
                or presence is not True
            ):
                return False
            seen.add(index)
        elif presence is not None and presence is not False:
            return False
    return True


def _valid_header(value: dict[str, Any]) -> bool:
    if (
        not _HEADER
        <= value.keys()
        <= _HEADER
        | {
            "function_table_source",
            "discovery",
            "list_evidence",
            "interface_discovery",
            "all_slots",
        }
    ):
        return False
    if "all_slots" in value and not _wider_slots_valid(
        value["all_slots"],
        value["discovery"].get("slot_count") if isinstance(value.get("discovery"), dict) else None,
    ):
        return False
    if "interface_discovery" in value and not _interface_valid(value["interface_discovery"]):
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
    if "discovery" in value:
        discovery = value["discovery"]
        required = {
            "scope",
            "slot_count",
            "slot_ckr",
            "selected_position_verified",
            "word_bits",
            "pointer_bits",
        }
        if not isinstance(discovery, dict) or not required <= discovery.keys() <= required | {
            "positions_verified",
        }:
            return False
        slot_count, slot_ckr = discovery["slot_count"], discovery["slot_ckr"]
        selected = discovery["selected_position_verified"]
        if (
            discovery["scope"] != "present_token"
            or discovery["word_bits"] not in (32, 64)
            or discovery["pointer_bits"] not in (32, 64)
            or type(selected) is not bool
            or (slot_count is not None and (not _unsigned(slot_count) or slot_count > _MAX_IDS))
            or (slot_ckr is not None and not _unsigned(slot_ckr))
            or (slot_count is not None and slot_ckr != 0)
            or (selected and (slot_count is None or value["slot_index"] >= slot_count))
        ):
            return False
        if "positions_verified" in discovery:
            positions = discovery["positions_verified"]
            if (
                not isinstance(positions, list)
                or len(positions) != min(64, slot_count or 0)
                or any(type(p) is not bool for p in positions)
                or (
                    selected
                    and value["slot_index"] < len(positions)
                    and not positions[value["slot_index"]]
                )
            ):
                return False
        if not selected:
            return bool(
                rv is None
                and state == "not_attempted"
                and ids is None
                and "list_evidence" not in value
            )
    if not _unsigned(rv):
        return False
    if "list_evidence" in value and (
        not _list_valid(value["list_evidence"], rv)
        or (state == "stable" and not _list_delivered(value["list_evidence"]))
    ):
        return False
    if ids is None:
        return bool(state == (failure_kind(rv, info=False) if rv else "unproven"))
    if not (
        rv == 0
        and state == "stable"
        and isinstance(ids, list)
        and len(ids) <= _MAX_IDS
        and all(_unsigned(i) for i in ids)
        and sorted(ids) == ids
    ):
        return False
    if "list_evidence" not in value:
        return True
    # Each retained prefix may be ordered differently. Up to 64 elements
    # the samples are complete, so equal counts also enforce exact equality.
    evidence = value["list_evidence"]
    advertised = Counter(ids)
    return bool(
        evidence["returned_counts"] == [len(ids)] * 2
        and all(Counter(sample) <= advertised for sample in evidence["samples"])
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
    status = snapshot.get("list_evidence", {}).get("status")
    slot_ckr = snapshot.get("discovery", {}).get("slot_ckr")
    return (
        snapshot["list_state"] == "error"
        or (slot_ckr not in (None, 0) and failure_kind(slot_ckr, info=False) == "error")
        or status in ("unconfirmed_count", "invalid_fill")
        or any(item["status"] == "error" for item in snapshot["metadata"])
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
        if self._pending is None and index == len(self._ids) and isinstance(value, dict):
            if set(value) in ({"interface_discovery"}, {"all_slots"}):
                key = next(iter(value))
                if key not in self._prefix and _valid_header({**self._prefix, **value}):
                    self._prefix.update(value)
                    return True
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
        if self._prefix is None or any(
            s["snapshot"] == self._prefix
            or {k: v for k, v in s["snapshot"].items() if k != "interface_discovery"}
            == self._prefix
            for s in self.snapshots
        ):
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
