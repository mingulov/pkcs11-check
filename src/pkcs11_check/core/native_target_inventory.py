# ruff: noqa: N802
"""Private, read-only projection of confirmed bytes used for target matching."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from ctypes import Structure
from dataclasses import dataclass, field
from typing import Any, Protocol

from pkcs11_check.raw.struct_evidence import observe_structure
from pkcs11_check.raw.types_std import CK_SLOT_INFO, CK_TOKEN_INFO


class NativeMetadataApi(Protocol):
    def C_GetTokenInfo(self, slot_id: int, output: Any, /) -> int: ...
    def C_GetSlotInfo(self, slot_id: int, output: Any, /) -> int: ...


_TOKEN = {
    "label": "token",
    "serialNumber": "serial",
    "manufacturerID": "manufacturer",
    "model": "model",
}
_SLOT = {"slotDescription": "slot-description", "manufacturerID": "slot-manufacturer"}


@dataclass(frozen=True, slots=True)
class NativeTargetEvidence:
    fields: tuple[tuple[str, str], ...] = field(repr=False)
    token_ckrs: tuple[int, ...]
    slot_ckrs: tuple[int, ...]


def _confirmed(
    layout: type[Structure], invoke: Callable[[Any], int], members: Mapping[str, str]
) -> tuple[dict[str, str], tuple[int, ...]]:
    observed = observe_structure(layout, invoke, members)
    fields: dict[str, str] = {}
    if observed.ckrs == (0, 0) and len(observed.samples) == 2:
        first, second = observed.samples
        for member, attribute in members.items():
            raw = first.get(member)
            if raw is None or raw != second.get(member):
                continue
            try:
                value = raw.rstrip(b" ").decode("utf-8")
            except UnicodeDecodeError:
                continue
            if "\0" not in value:
                fields[attribute] = value
    return fields, observed.ckrs


def observe_target_metadata(
    raw: NativeMetadataApi, raw_id: int, *, include_slot: bool = True
) -> NativeTargetEvidence:
    token, token_rvs = _confirmed(
        CK_TOKEN_INFO, lambda out: raw.C_GetTokenInfo(raw_id, out), _TOKEN
    )
    extra, slot_rvs = {}, ()
    if include_slot:
        extra, slot_rvs = _confirmed(
            CK_SLOT_INFO, lambda out: raw.C_GetSlotInfo(raw_id, out), _SLOT
        )
    return NativeTargetEvidence(tuple(sorted({**token, **extra}.items())), token_rvs, slot_rvs)
