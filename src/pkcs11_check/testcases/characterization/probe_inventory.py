"""Observe the full numeric mechanism list, metadata and selected function table."""

from collections.abc import Sequence
from ctypes import c_void_p, sizeof
from typing import Any

import pytest

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.inventory import (
    INVENTORY_PROPERTY,
    failure_kind,
)
from pkcs11_check.core.characterization.profile_selection import wider_slot_inventory_requested
from pkcs11_check.core.loader import P11Module
from pkcs11_check.provenance import module_file_identity
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import resolve_slot_id, slot_positions
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CK_ULONG, CKR_OK
from pkcs11_check.testcases.characterization._inventory import (
    InventoryTarget,
    invalid_inventory,
    proven_ids,
    read_inventory_evidence,
    read_metadata,
)
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
    inventory_checkpoint,
)

_SAMPLE_POSITIONS = 64


def _all_slots(raw: RawPKCS11, present: Sequence[int | None] | None) -> dict[str, Any]:
    """Alias positions only; never use the wider inventory to pick a target."""
    result: dict[str, Any] = {"scope": "all", "slot_count": None, "slot_ckr": None, "positions": []}
    try:
        all_positions = slot_positions(raw, token_present=False)
    except CkrAssertionError as exc:
        result["slot_ckr"] = int(exc.rv)
    except ValueError:
        pass
    else:
        result.update(slot_count=len(all_positions), slot_ckr=int(CKR_OK))
        present_by_id = {value: i for i, value in enumerate(present or ()) if value is not None}
        full_present = present is not None and None not in present
        for slot_id in all_positions[:_SAMPLE_POSITIONS]:
            position = present_by_id.get(slot_id) if slot_id is not None else None
            result["positions"].append(
                {
                    "position_verified": slot_id is not None,
                    "present_token_index": position,
                    "token_present": (
                        True
                        if position is not None
                        else False
                        if slot_id is not None and full_present
                        else None
                    ),
                }
            )
    return result


def test_selected_slot_inventory(
    p11_module: P11Module,
    p11_config: P11TestConfig,
    request: pytest.FixtureRequest,
    record_property: RecordProperty,
) -> None:
    """Preserve list membership even when metadata later fails or is interrupted."""
    raw = p11_module.raw
    identity = module_file_identity(p11_config.module)
    module = None if identity is None else {k: identity[k] for k in ("size_bytes", "sha256")}
    rv: int | None = None
    ids: list[int] | None = None
    slot_count: int | None = None
    verified = False
    slot_id: int | None = None
    slot_ckr: int | None = None
    positions: Sequence[int | None] | None = None
    try:
        positions = slot_positions(raw)
        slot_count = len(positions)
        slot_ckr = int(CKR_OK)
        selected = resolve_slot_id(positions, p11_config.slot)
        assert selected is not None
        p11_module.check_selected_slot(p11_config.slot, selected)
        slot_id = selected
        verified = True
    except CkrAssertionError as exc:
        slot_ckr = int(exc.rv)
    except (ValueError, IndexError):
        pass
    state = "not_attempted"
    target = InventoryTarget(raw, slot_id) if slot_id is not None else None
    list_evidence = None
    if target is not None:
        list_evidence = read_inventory_evidence(target)
        ids = proven_ids(list_evidence)
        rv = list_evidence.ckrs[-1]
        state = failure_kind(rv, info=False) if rv else "stable" if ids is not None else "unproven"
    snapshot: dict[str, Any] = {
        "slot_index": p11_config.slot,
        "requested_interface": p11_config.interface,
        "interface": raw.interface_version,
        "user_authenticated": False,
        "discovery": {
            "scope": "present_token",
            "slot_count": slot_count,
            "slot_ckr": slot_ckr,
            "selected_position_verified": verified,
            "word_bits": sizeof(CK_ULONG) * 8,
            "pointer_bits": sizeof(c_void_p) * 8,
            "positions_verified": [n is not None for n in (positions or ())[:_SAMPLE_POSITIONS]],
        },
        "module_file": module,
        "functions": {
            "selected": sorted(raw.selected_function_list_names()),
            "null": sorted(raw.missing_function_list_names()),
            "available": sorted(raw.available_function_names()),
        },
        "list_ckr": rv,
        "list_state": state,
        "mechanism_ids": ids,
        "metadata": [],
    }
    if list_evidence is not None:
        snapshot["list_evidence"] = {
            "status": list_evidence.status,
            "ckrs": list(list_evidence.ckrs),
            "announced_count": (
                list_evidence.announced_count
                if list_evidence.status != "unconfirmed_count"
                else None
            ),
            "returned_counts": list(list_evidence.returned_counts),
            "samples": [list(sample[:64]) for sample in list_evidence.samples],
        }
    if (source := getattr(raw, "function_table_source", None)) is not None:
        snapshot["function_table_source"] = source

    inventory_checkpoint(request, {**snapshot, "metadata": []})
    first_error = None
    for index, mechanism in enumerate(dict.fromkeys(ids or [])):
        inventory_checkpoint(request, {"id": mechanism, "index": index})
        assert target is not None
        result = read_metadata(target, mechanism)
        inventory_checkpoint(request, result)
        snapshot["metadata"].append(result)
        if result["status"] == "error" and first_error is None:
            first_error = (mechanism, result["ckrs"][-1])
    # Run after the flushed mechanism prefix. A fault during optional
    # enumeration cannot erase completed selected-slot measurements.
    interfaces = p11_module.inspect_interfaces()
    snapshot["interface_discovery"] = {
        "status": interfaces.status,
        "ckrs": list(interfaces.ckrs),
        "announced": interfaces.announced,
        "returned": interfaces.returned,
        "entries": [
            {
                "kind": "standard"
                if name == "PKCS 11"
                else "vendor"
                if name.startswith("Vendor ")
                else "other",
                "version": [major, minor],
                "flags": flags,
            }
            for (name, major, minor), flags in zip(
                interfaces.entries, interfaces.flags, strict=True
            )
        ],
    }
    inventory_checkpoint(request, {"interface_discovery": snapshot["interface_discovery"]})
    if wider_slot_inventory_requested():
        snapshot["all_slots"] = _all_slots(raw, positions)
        inventory_checkpoint(request, {"all_slots": snapshot["all_slots"]})
    record_property(INVENTORY_PROPERTY, snapshot)
    if rv is None:
        return
    if state == "error":
        fail_measurement(record_property, "C_GetMechanismList", rv)
    if list_evidence is not None:
        invalid_inventory(list_evidence)
    context: PublicFields = {
        "profile": "common",
        "fixture": "public_discovery",
        "call_shape": "inventory",
        "returned_stage": "C_GetMechanismList",
    }
    if ids is not None:
        context["mechanism_count"] = len(ids)
    emit(
        record_property,
        operation="C_GetMechanismList",
        mechanism=None,
        parameters={},
        context=context,
        ckr=rv,
        behavior="refused" if rv else "returned",
        oracle_id=None,
    )
    if first_error is not None:
        fail_measurement(record_property, "C_GetMechanismInfo", first_error[1], first_error[0])
