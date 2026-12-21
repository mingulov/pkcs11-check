"""Bounded, read-only observation of the token RNG capability bit."""

from __future__ import annotations

from ctypes import byref
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .types_std import CK_TOKEN_INFO, CKF_RNG, CKR_OK

if TYPE_CHECKING:
    from .api import RawPKCS11


@dataclass(frozen=True, slots=True)
class RngFlagObservation:
    """An observed bit (or None) and the CKRs of the reads actually made."""

    advertised: bool | None
    return_codes: tuple[int, ...]


def observe_rng_flag(raw: RawPKCS11, slot_id: int) -> RngFlagObservation:
    """Distinguish a written CKF_RNG bit from a successful no-write reply.

    A bit different from the one supplied is evidence from that call. Only
    try the opposite initializer if the first call succeeds without proving
    the bit. Do not interpret matching prefills as stable provider values.
    """
    return_codes: list[int] = []
    for initial in (0, CKF_RNG):
        info = CK_TOKEN_INFO()
        info.flags = initial
        rv = int(raw.C_GetTokenInfo(slot_id, byref(info)))
        return_codes.append(rv)
        if rv != CKR_OK:
            break
        value = info.flags & CKF_RNG
        if value != initial:
            return RngFlagObservation(bool(value), tuple(return_codes))
    return RngFlagObservation(None, tuple(return_codes))
