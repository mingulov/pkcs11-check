"""Read selected advertised digest metadata; these fields are not operation evidence."""

import pytest

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.fields import (
    DIGEST_METADATA_MECHANISMS,
    FIELD_PROPERTY,
    stable_fields,
)
from pkcs11_check.core.loader import P11Module
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._field_reads import selected_slot
from pkcs11_check.testcases.characterization._inventory import (
    InventoryTarget,
    read_inventory,
    read_metadata,
)
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    Behavior,
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
    not_attempted,
    record_error,
)


@pytest.mark.parametrize(
    "mechanism", DIGEST_METADATA_MECHANISMS, ids=[str(m) for m in DIGEST_METADATA_MECHANISMS]
)
def test_advertised_digest_metadata(
    p11_module: P11Module,
    p11_config: P11TestConfig,
    record_property: RecordProperty,
    mechanism: CKM,
) -> None:
    """Get exact unconverted numeric flags/range fields without opening a session."""
    operation = "C_GetMechanismInfo"
    slot = selected_slot(p11_module, p11_config, record_property, operation, mechanism)
    s = InventoryTarget(p11_module.raw, slot)
    available = s.raw.available_function_names()
    if "C_GetMechanismList" not in available:
        not_attempted(
            record_property,
            operation,
            mechanism,
            "single",
            "function_entry_point_unavailable",
            "C_GetMechanismList",
        )
    try:
        ids = read_inventory(s)
    except CkrAssertionError as exc:
        if exc.rv != CKR_FUNCTION_NOT_SUPPORTED:
            record_error(
                record_property, "C_GetMechanismList", "C_GetMechanismList", None, int(exc.rv)
            )
            raise
        ids = None
    if ids is None:
        not_attempted(
            record_property, operation, mechanism, "single", "mechanism_inventory_unproven"
        )
    if int(mechanism) not in ids:
        not_attempted(
            record_property,
            operation,
            mechanism,
            "single",
            "mechanism_not_advertised",
            str(mechanism),
        )
    if operation not in available:
        not_attempted(
            record_property,
            operation,
            mechanism,
            "single",
            "function_entry_point_unavailable",
            operation,
        )
    context: PublicFields = {
        "profile": "common",
        "fixture": "public_discovery",
        "call_shape": "single",
        "returned_stage": operation,
        "advertised": True,
    }
    row = read_metadata(s, mechanism)
    evidence = row["evidence"]
    record_property(FIELD_PROPERTY, evidence)
    first, *confirmation = row["ckrs"]
    if first != CKR_OK:
        if first in EXPLICIT_REFUSALS:
            behavior: Behavior = "refused"
        elif first == CKR_MECHANISM_INVALID:
            behavior = "rejected"
        else:
            fail_measurement(record_property, operation, first, mechanism)
    else:
        behavior = "returned"
        if confirmation and confirmation[0]:
            context["metadata_confirmation_ckr"] = confirmation[0]
        for name, value in stable_fields(evidence).items():
            if type(value) is int:
                context[name] = value
    emit(
        record_property,
        operation=operation,
        mechanism=mechanism,
        parameters={},
        context=context,
        ckr=first,
        behavior=behavior,
        oracle_id=None,
    )
    if confirmation and row["status"] == "error":
        fail_measurement(record_property, operation, confirmation[0], mechanism)
