"""A wrapping mechanism for tests that need keys wrapped and do not test the mechanism.

The counterpart of `_block_cipher` for C_WrapKey. A test keeps its usual mechanism on
the tokens where it always ran, and asks here only for the other ones, because the
choice reads C_GetMechanismInfo. Tests of a wrapping mechanism itself must name it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check.compliance import ComplianceLevel, get_notes, note
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes
from pkcs11_check.raw.types_std import (
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_KWP,
)


@dataclass(frozen=True)
class WrapMechanism:
    """One wrapping mechanism with the parameter it needs."""

    name: str
    mechanism: int
    iv: bytes = b""

    def mech_param(self) -> PackedMechanism | None:
        """The mechanism with its parameter for a recipe, or None when it takes none."""
        return mech_bytes(self.mechanism, self.iv) if self.iv else None


AES_KEY_WRAP = WrapMechanism("AES_KEY_WRAP", int(CKM_AES_KEY_WRAP))
AES_KEY_WRAP_KWP = WrapMechanism("AES_KEY_WRAP_KWP", int(CKM_AES_KEY_WRAP_KWP))
AES_CBC_WRAP = WrapMechanism("AES_CBC", int(CKM_AES_CBC), bytes(16))
AES_CBC_PAD_WRAP = WrapMechanism("AES_CBC_PAD", int(CKM_AES_CBC_PAD), bytes(16))


def wrap_mechanism_or_skip(
    rs: Any, choices: tuple[WrapMechanism, ...], *, instead_of: str, flags: tuple[int, ...]
) -> WrapMechanism:
    """The first of *choices* that the token offers with every one of *flags*.

    A choice other than *instead_of*, the mechanism the test uses elsewhere, is noted.
    """
    chosen = next(
        (
            choice
            for choice in choices
            if rs.has_mechanism(choice.name)
            and all(rs.has_mechanism_flag(choice.name, int(flag)) for flag in flags)
        ),
        None,
    )
    if chosen is None:
        names = ", ".join(choice.name for choice in choices)
        pytest.skip(f"no wrapping mechanism for this test: none of {names} offers what it needs")
    if chosen.name != instead_of:
        text = f"This test wrapped with {chosen.name} instead of {instead_of}"
        if all(n.description != text for n in get_notes()):
            note(text, ComplianceLevel.STANDARD)
    return chosen
