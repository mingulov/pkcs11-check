"""Attach selected-slot results to an ordinary Profile probe."""

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.loader import P11Module
from pkcs11_check.raw.bootstrap import resolve_slot_id, slot_positions
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKM
from pkcs11_check.testcases.characterization._measure import (
    RecordProperty,
    not_attempted,
    record_error,
)


def selected_slot(
    p11_module: P11Module,
    p11_config: P11TestConfig,
    record_property: RecordProperty,
    operation: str,
    mechanism: CKM | None = None,
) -> int:
    try:
        position = resolve_slot_id(slot_positions(p11_module.raw), p11_config.slot)
        assert position is not None
        p11_module.check_selected_slot(p11_config.slot, position)
    except CkrAssertionError as exc:
        record_error(record_property, "C_GetSlotList", "C_GetSlotList", None, int(exc.rv))
        raise
    except (ValueError, IndexError):
        not_attempted(record_property, operation, mechanism, "single", "slot_selection_unproven")
    return position
