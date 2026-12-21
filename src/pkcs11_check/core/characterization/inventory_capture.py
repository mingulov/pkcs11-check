"""Session-free bounded inventory capture shared by preflight and pytest workers."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from ctypes import c_void_p, sizeof
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pkcs11_check.core.characterization.inventory import failure_kind
from pkcs11_check.core.characterization.profile_selection import wider_slot_inventory_requested
from pkcs11_check.core.loader import P11Module
from pkcs11_check.provenance import module_file_identity
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import resolve_slot_id, slot_positions
from pkcs11_check.raw.mechanism_evidence import MechanismListEvidence, observe_mechanism_list
from pkcs11_check.raw.mechanism_info_evidence import observe_mechanism_info
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import CK_ULONG, CKR_OK

if TYPE_CHECKING:
    from pkcs11_check.fixtures import RawSession

# Unassigned standard IDs retained as exclusions under the original Profile
# admission contract, even though the current reader no longer uses them as fill.
_UNWRITTEN_A = 0x7FFFFFF1
_UNWRITTEN_B = 0x7FFFFFF2


@dataclass(frozen=True)
class InventoryTarget:
    """A verified slot for read-only collection, deliberately without a session handle."""

    raw: RawPKCS11
    slot_id: int


def read_inventory_evidence(session: RawSession | InventoryTarget) -> MechanismListEvidence:
    """Bind the bounded shared reader to exactly the selected slot."""
    slot_id = getattr(session, "slot_id", None)
    if type(slot_id) is not int:
        raise AssertionError("mechanism inventory needs the selected slot identity")
    return observe_mechanism_list(session.raw, slot_id)


def proven_ids(evidence: MechanismListEvidence) -> list[int] | None:
    if evidence.status != "returned":
        return None
    ids = sorted(value for value in evidence.entries if value is not None)
    if _UNWRITTEN_A in ids or _UNWRITTEN_B in ids:
        return None
    return ids


def invalid_inventory(evidence: MechanismListEvidence) -> None:
    if evidence.status == "unconfirmed_count":
        raise AssertionError("mechanism inventory announced an implausible or unwritten count")
    if evidence.status == "invalid_fill":
        if (
            evidence.announced_count is not None
            and evidence.returned_counts[-1] > evidence.announced_count
        ):
            raise AssertionError("mechanism inventory returned more than the announced count")
        raise AssertionError("mechanism inventory write outside the declared capacity")


def read_inventory(session: RawSession | InventoryTarget) -> list[int] | None:
    """Prove complete membership or preserve the strict caller's exact error."""
    evidence = read_inventory_evidence(session)
    expect_rv(evidence.ckrs[-1], CKR_OK, operation="C_GetMechanismList")
    invalid_inventory(evidence)
    return proven_ids(evidence)


def read_metadata(session: RawSession | InventoryTarget, mechanism: int) -> dict[str, Any]:
    """Share exact per-call evidence between inventory and dedicated mechanism probes."""
    observed = observe_mechanism_info(session.raw, session.slot_id, mechanism)
    ckrs = list(observed.ckrs)
    evidence = {
        "operation": "C_GetMechanismInfo",
        "word_bits": sizeof(CK_ULONG) * 8,
        "samples": [
            {"ckr": rv, "fields": fields} for rv, fields in zip(ckrs, observed.samples, strict=True)
        ],
    }
    row: dict[str, Any] = {"id": mechanism, "ckrs": ckrs, "evidence": evidence}
    if ckrs[-1]:
        return {**row, "status": failure_kind(ckrs[-1], info=True)}
    confirmed = observed.fields
    row["status"] = "returned" if len(confirmed) == 3 else "unproven"
    return {**row, **confirmed}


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


def capture_inventory(
    p11_module: P11Module,
    module_path: Path,
    interface: str,
    slot: int,
    checkpoint: Callable[[dict[str, Any]], None],
    *,
    read_positions: Callable[[], list[int | None]] | None = None,
) -> tuple[dict[str, Any], MechanismListEvidence | None, tuple[int, int] | None]:
    """Collect facts only; caller decides how to present errors and test outcomes."""
    raw = p11_module.raw
    identity = module_file_identity(module_path)
    module = None if identity is None else {k: identity[k] for k in ("size_bytes", "sha256")}
    rv: int | None = None
    ids: list[int] | None = None
    slot_count: int | None = None
    verified = False
    slot_id: int | None = None
    slot_ckr: int | None = None
    positions: Sequence[int | None] | None = None
    try:
        positions = slot_positions(raw) if read_positions is None else read_positions()
        slot_count = len(positions)
        slot_ckr = int(CKR_OK)
        selected = resolve_slot_id(positions, slot)
        assert selected is not None
        p11_module.check_selected_slot(slot, selected)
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
        "slot_index": slot,
        "requested_interface": interface,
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

    checkpoint({**snapshot, "metadata": []})
    first_error = None
    for index, mechanism in enumerate(dict.fromkeys(ids or [])):
        checkpoint({"id": mechanism, "index": index})
        assert target is not None
        result = read_metadata(target, mechanism)
        checkpoint(result)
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
    checkpoint({"interface_discovery": snapshot["interface_discovery"]})
    if wider_slot_inventory_requested():
        snapshot["all_slots"] = _all_slots(raw, positions)
        checkpoint({"all_slots": snapshot["all_slots"]})
    return snapshot, list_evidence, first_error
