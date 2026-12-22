"""Observe the full numeric mechanism list, metadata and selected function table."""

import pytest

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.inventory import INVENTORY_PROPERTY
from pkcs11_check.core.characterization.inventory_capture import (
    capture_inventory,
    invalid_inventory,
)
from pkcs11_check.core.loader import P11Module
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
    inventory_checkpoint,
)


def test_selected_slot_inventory(
    p11_module: P11Module,
    p11_config: P11TestConfig,
    request: pytest.FixtureRequest,
    record_property: RecordProperty,
) -> None:
    """Preserve list membership even when metadata later fails or is interrupted."""
    snapshot, list_evidence, first_error = capture_inventory(
        p11_module,
        p11_config.module,
        p11_config.interface,
        p11_config.slot,
        lambda row: inventory_checkpoint(request, row),
    )
    rv, ids, state = snapshot["list_ckr"], snapshot["mechanism_ids"], snapshot["list_state"]
    record_property(INVENTORY_PROPERTY, snapshot)
    if rv is None:
        slot_ckr = snapshot["discovery"]["slot_ckr"]
        if slot_ckr and slot_ckr not in EXPLICIT_REFUSALS:
            fail_measurement(record_property, "C_GetSlotList", slot_ckr)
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
