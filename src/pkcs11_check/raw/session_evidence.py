"""Distinguish returned CK_SESSION_INFO fields from ctypes initialization."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from typing import Final

from .api import RawPKCS11
from .rv import expect_rv
from .types_std import CK_SESSION_INFO, CK_ULONG, CK_UNAVAILABLE_INFORMATION, CKR_OK

_MEMBERS: Final = {
    "slot_id": "slotID",
    "state": "state",
    "flags": "flags",
    "device_error": "ulDeviceError",
}


@dataclass(frozen=True)
class SessionEvidence:
    fields: dict[str, int | None]
    samples: tuple[dict[str, int | None], ...]
    ckrs: tuple[int, ...]


def read_session_samples(
    raw: RawPKCS11, sh: int, *, required: tuple[str, ...] = tuple(_MEMBERS)
) -> SessionEvidence:
    """Read once, confirming an ambiguous scalar with at most one more read.

    If any byte still equals its prefill the sample alone cannot prove the
    whole value. Equal values across complementary prefills distinguish a real
    collision from an unwritten byte. Never splice fields from changing reads
    to prove an authorization context, or expose a prefilled value as evidence.
    """
    ckrs: list[int] = []
    values: list[dict[str, int]] = []
    samples: list[dict[str, int | None]] = []
    width = ctypes.sizeof(CK_ULONG)
    mask = int(CK_UNAVAILABLE_INFORMATION)
    for attempt in range(2):
        info = CK_SESSION_INFO()
        initial = {
            name: mask ^ values[0][name] if attempt else int.from_bytes(b"\xa5" * width)
            for name in _MEMBERS
        }
        for name, member in _MEMBERS.items():
            setattr(info, member, initial[name])
        rv = int(raw.C_GetSessionInfo(sh, ctypes.byref(info)))
        ckrs.append(rv)
        if rv != CKR_OK:
            if not samples:
                expect_rv(rv, CKR_OK, operation="C_GetSessionInfo")
            break
        value = {name: int(getattr(info, member)) for name, member in _MEMBERS.items()}
        sample: dict[str, int | None] = {
            name: n
            if all(
                x != y
                for x, y in zip(n.to_bytes(width), initial[name].to_bytes(width), strict=True)
            )
            else None
            for name, n in value.items()
        }
        values.append(value)
        samples.append(sample)
        if all(sample[name] is not None for name in required):
            break
    fields = samples[0].copy()
    if len(values) == 2:
        fields = {name: n if n == values[1][name] else None for name, n in values[0].items()}
    return SessionEvidence(fields, tuple(samples), tuple(ckrs))


def read_session_fields(raw: RawPKCS11, sh: int) -> dict[str, int | None]:
    return read_session_samples(raw, sh).fields
