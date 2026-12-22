# ruff: noqa: N802
"""Private, read-only projection of confirmed bytes used for target matching."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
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
    token_firmware: tuple[int, int] | None = None


def _confirmed_members(
    layout: type[Structure], invoke: Callable[[Any], int], members: Iterable[str]
) -> tuple[dict[str, bytes], tuple[int, ...]]:
    observed = observe_structure(layout, invoke, members)
    if observed.ckrs != (0, 0) or len(observed.samples) != 2:
        return {}, observed.ckrs
    first, second = observed.samples
    return {key: value for key, value in first.items() if value == second.get(key)}, observed.ckrs


def _text_fields(raw: Mapping[str, bytes], names: Mapping[str, str]) -> dict[str, str]:
    fields = {}
    for member, attribute in names.items():
        if member not in raw:
            continue
        try:
            value = raw[member].rstrip(b" ").decode("utf-8")
        except UnicodeDecodeError:
            continue
        if "\0" not in value:
            fields[attribute] = value
    return fields


def observe_target_metadata(
    raw: NativeMetadataApi,
    raw_id: int,
    *,
    include_slot: bool = True,
    include_firmware: bool = False,
) -> NativeTargetEvidence:
    members = (*_TOKEN, "firmwareVersion") if include_firmware else tuple(_TOKEN)
    token, token_rvs = _confirmed_members(
        CK_TOKEN_INFO, lambda out: raw.C_GetTokenInfo(raw_id, out), members
    )
    extra: dict[str, bytes] = {}
    slot_rvs: tuple[int, ...] = ()
    if include_slot:
        extra, slot_rvs = _confirmed_members(
            CK_SLOT_INFO, lambda out: raw.C_GetSlotInfo(raw_id, out), _SLOT
        )
    fields = {**_text_fields(token, _TOKEN), **_text_fields(extra, _SLOT)}
    version = token.get("firmwareVersion", b"")
    firmware = (version[0], version[1]) if len(version) == 2 else None
    return NativeTargetEvidence(tuple(sorted(fields.items())), token_rvs, slot_rvs, firmware)
