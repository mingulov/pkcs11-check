"""The selected slot's public membership, metadata and prerequisite checks."""

from ctypes import sizeof
from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check.core.characterization.inventory import failure_kind
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.mechanism_evidence import MechanismListEvidence, observe_mechanism_list
from pkcs11_check.raw.mechanism_info_evidence import observe_mechanism_info
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKM,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._measure import (
    RecordProperty,
    not_attempted,
    record_error,
)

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


def require_advertisement(
    session: RawSession,
    record_property: RecordProperty,
    operation: str,
    primary: CKM,
    shape: str,
    mechanism: CKM,
) -> None:
    """Confirm absence with two filled lists before attributing a missing capability."""
    name = str(mechanism)
    if session.has_mechanism(name):
        return
    ids = getattr(session, "_mechanism_ids", None)
    if isinstance(ids, frozenset) and int(mechanism) in ids:
        return
    if type(getattr(session, "slot_id", None)) is not int or not hasattr(
        session.raw, "C_GetMechanismList"
    ):
        pytest.skip("Mechanism inventory unavailable. Operation not attempted.")
    try:
        proven = read_inventory(session)
    except CkrAssertionError as exc:
        record_error(record_property, "C_GetMechanismList", "C_GetMechanismList", None, int(exc.rv))
        raise
    if proven is None:
        pytest.skip("Mechanism inventory unproven. Operation not attempted.")
    if int(mechanism) not in proven:
        reason = (
            "mechanism_not_advertised" if mechanism == primary else "prerequisite_not_advertised"
        )
        not_attempted(record_property, operation, primary, shape, reason, name)
