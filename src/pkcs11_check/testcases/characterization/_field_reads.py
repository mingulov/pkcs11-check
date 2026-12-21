"""Project bounded native field evidence into allowlisted Profile values."""

import sys
from collections.abc import Callable
from ctypes import Structure, sizeof
from typing import Any

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.fields import FIELDS, Field, Value
from pkcs11_check.core.loader import P11Module
from pkcs11_check.raw.bootstrap import resolve_slot_id, slot_positions
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.struct_evidence import observe_structure
from pkcs11_check.raw.types_std import CK_ULONG, CKF_CLOCK_ON_TOKEN, CKM
from pkcs11_check.testcases.characterization._measure import (
    RecordProperty,
    not_attempted,
    record_error,
)


def _clock_format(raw: bytes) -> str:
    # Field is exactly 16 ASCII digits, the final two reserved zero.
    return "valid_format" if raw.isdigit() and raw[-2:] == b"00" else "invalid_format"


def read_fields(
    operation: str,
    struct: type[Structure],
    invoke: Callable[[Any], int],
) -> dict[str, Any]:
    """Collect at most two read-only samples; omit identifying fields before decoding."""
    specs = {
        spec.member: (name, spec)
        for name, spec in FIELDS[operation].items()
        if spec.kind != "omitted"
    }
    raw = observe_structure(struct, invoke, specs)
    samples = []
    for rv, sample in zip(raw.ckrs, raw.samples, strict=True):
        fields = {specs[name][0]: _decode(value, specs[name][1]) for name, value in sample.items()}
        if operation == "C_GetTokenInfo":
            flags = fields.get("token_flags")
            if not isinstance(flags, int):
                fields.pop("clock_format", None)
            elif not flags & CKF_CLOCK_ON_TOKEN:
                fields["clock_format"] = "clock_not_advertised"
        samples.append({"ckr": rv, "fields": fields})
    return {"operation": operation, "word_bits": sizeof(CK_ULONG) * 8, "samples": samples}


def _decode(raw: bytes, spec: Field) -> Value:
    if spec.kind == "version":
        return list(raw)
    if spec.kind == "clock":
        return _clock_format(raw)
    return int.from_bytes(raw, sys.byteorder)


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
