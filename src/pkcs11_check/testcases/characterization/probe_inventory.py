"""Observe the full numeric mechanism list, metadata and selected function table."""

from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.inventory import (
    INVENTORY_PROPERTY,
    failure_kind,
)
from pkcs11_check.core.characterization.profile_auth import profile_user_authenticated
from pkcs11_check.fixtures import RawSession
from pkcs11_check.provenance import module_file_identity
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import CK_MECHANISM_INFO, CK_ULONG, CKR_OK
from pkcs11_check.testcases.characterization._digest import read_inventory
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    RecordProperty,
    emit,
    inventory_checkpoint,
)


def _metadata(session: RawSession, mechanism: int) -> dict[str, Any]:
    """Only report fields stable across two differently initialized outputs."""
    reads = []
    ckrs: list[int] = []
    row: dict[str, Any] = {"id": mechanism, "ckrs": ckrs}
    for fill in (0, CK_ULONG(-1).value):
        info = CK_MECHANISM_INFO(fill, fill, fill)
        rv = int(session.raw.C_GetMechanismInfo(session.slot_id, mechanism, byref(info)))
        ckrs.append(rv)
        if rv != CKR_OK:
            return {**row, "status": failure_kind(rv, info=True)}
        reads.append(
            {
                "min_key_size": int(info.ulMinKeySize),
                "max_key_size": int(info.ulMaxKeySize),
                "flags": int(info.flags),
            }
        )
    first, second = reads
    row.update({name: value for name, value in first.items() if value == second[name]})
    row["status"] = "returned" if first == second else "unproven"
    return row


def test_selected_slot_inventory(
    p11_public_raw_session: RawSession,
    p11_config: P11TestConfig,
    request: pytest.FixtureRequest,
    record_property: RecordProperty,
) -> None:
    """Preserve list membership even when metadata later fails or is interrupted."""
    session = p11_public_raw_session
    raw = session.raw
    identity = module_file_identity(p11_config.module)
    module = None if identity is None else {k: identity[k] for k in ("size_bytes", "sha256")}
    rv = int(CKR_OK)
    try:
        ids = read_inventory(session)
        state = "stable" if ids is not None else "unproven"
    except CkrAssertionError as exc:
        ids = None
        rv = int(exc.rv)
        state = failure_kind(rv, info=False)
    snapshot: dict[str, Any] = {
        "slot_index": p11_config.slot,
        "requested_interface": p11_config.interface,
        "interface": raw.interface_version,
        "user_authenticated": profile_user_authenticated(),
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

    inventory_checkpoint(request, {**snapshot, "metadata": []})
    first_error = None
    for index, mechanism in enumerate(dict.fromkeys(ids or [])):
        inventory_checkpoint(request, {"id": mechanism, "index": index})
        result = _metadata(session, mechanism)
        inventory_checkpoint(request, result)
        snapshot["metadata"].append(result)
        if result["status"] == "error" and first_error is None:
            first_error = result["ckrs"][-1]
    record_property(INVENTORY_PROPERTY, snapshot)
    if state == "error":
        expect_rv(rv, CKR_OK, operation="C_GetMechanismList")
    context: PublicFields = {
        "profile": "common",
        "fixture": "public_serial_session",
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
        expect_rv(first_error, CKR_OK, operation="C_GetMechanismInfo")
