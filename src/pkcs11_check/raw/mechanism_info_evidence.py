"""Read CK_MECHANISM_INFO without treating unwritten values as real zeroes."""

import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .struct_evidence import observe_structure
from .types_std import CK_MECHANISM_INFO

if TYPE_CHECKING:
    from .api import RawPKCS11

_MEMBERS = {"ulMinKeySize": "min_key_size", "ulMaxKeySize": "max_key_size", "flags": "flags"}


@dataclass(frozen=True)
class MechanismInfoEvidence:
    ckrs: tuple[int, ...]
    samples: tuple[dict[str, int], ...]
    fields: dict[str, int]
    #: Flags the module set itself. Complete also for a module that only ORs its flags into
    #: the caller's structure, because the second call starts with every unset bit at 0.
    set_flags: int = 0


def observe_mechanism_info(raw: "RawPKCS11", slot_id: int, mechanism: int) -> MechanismInfoEvidence:
    """Retain the precise CKRs/samples; only stable fields enter the normal view."""
    result = observe_structure(
        CK_MECHANISM_INFO,
        lambda pointer: raw.C_GetMechanismInfo(slot_id, mechanism, pointer),
        _MEMBERS,
    )
    samples = tuple(
        {_MEMBERS[member]: int.from_bytes(value, sys.byteorder) for member, value in sample.items()}
        for sample in result.samples
    )
    first, *later = samples
    fields = {
        key: value
        for key, value in first.items()
        if later and key in later[0] and later[0][key] == value
    }
    set_flags = int.from_bytes(result.set_bits["flags"], sys.byteorder)
    return MechanismInfoEvidence(result.ckrs, samples, fields, set_flags)
