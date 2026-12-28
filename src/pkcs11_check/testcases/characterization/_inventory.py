"""Binding for public inventory prerequisites used by the pytest suites."""

import pytest

from pkcs11_check.core.characterization.inventory_capture import (
    _UNWRITTEN_A as _UNWRITTEN_A,
)
from pkcs11_check.core.characterization.inventory_capture import (
    _UNWRITTEN_B as _UNWRITTEN_B,
)
from pkcs11_check.core.characterization.inventory_capture import (
    InventoryTarget as InventoryTarget,
)
from pkcs11_check.core.characterization.inventory_capture import (
    read_inventory as read_inventory,
)
from pkcs11_check.core.characterization.inventory_capture import (
    read_metadata as read_metadata,
)
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKM, CKR_FUNCTION_NOT_SUPPORTED
from pkcs11_check.testcases.characterization._measure import (
    RecordProperty,
    not_attempted,
    record_error,
)


def is_listed(session: RawSession, mechanism: CKM, record_property: RecordProperty) -> bool | None:
    """Whether the mechanism is in the list of the module; None if there is no usable list.

    Without a list neither absence nor presence is known. Then the attempt gives the answer.
    """
    try:
        proven = read_inventory(session)
    except CkrAssertionError as exc:
        if int(exc.rv) == CKR_FUNCTION_NOT_SUPPORTED:
            return None
        record_error(record_property, "C_GetMechanismList", "C_GetMechanismList", None, int(exc.rv))
        raise
    return None if proven is None else int(mechanism) in proven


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
    if is_listed(session, mechanism, record_property) is False:
        reason = (
            "mechanism_not_advertised" if mechanism == primary else "prerequisite_not_advertised"
        )
        not_attempted(record_property, operation, primary, shape, reason, name)
