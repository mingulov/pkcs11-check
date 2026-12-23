"""An AES mode for tests that need any working cipher and do not test the mode.

A token without AES-ECB is a valid token, and use after destroy, copies, repeated
operations or buffer guards can be checked with another mode. AES-ECB stays the
first choice, so that a token which has it sees the same calls as before.

Every mode here takes whole blocks and returns as many bytes as it is given.
Tests of a mode itself, or of a list of allowed mechanisms, must name their mode.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pytest

from pkcs11_check.compliance import ComplianceLevel, get_notes, note
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_simple
from pkcs11_check.raw.recipes import decrypt_single, encrypt_single
from pkcs11_check.raw.types_std import CKF_DECRYPT, CKF_ENCRYPT, CKM_AES_CBC, CKM_AES_ECB

if TYPE_CHECKING:
    from pkcs11_check.testcases._probes.session import ProbeContext


@dataclass(frozen=True)
class BlockCipher:
    """One AES mode with the parameter it needs."""

    name: str
    mechanism: int
    iv: bytes = b""

    def packed(self) -> PackedMechanism:
        """The mechanism with its parameter, for a raw call."""
        if self.iv:
            return mech_bytes(self.mechanism, self.iv)
        return mech_simple(self.mechanism)

    def encrypt(self, rs: Any, key: int, data: bytes, *, session: int | None = None) -> bytes:
        """Encrypt whole blocks in one operation."""
        sh = rs.sh if session is None else session
        param = self.packed() if self.iv else None
        return encrypt_single(rs.raw, sh, key, self.mechanism, data, mech_param=param)

    def decrypt(self, rs: Any, key: int, data: bytes, *, session: int | None = None) -> bytes:
        """Decrypt whole blocks in one operation."""
        sh = rs.sh if session is None else session
        param = self.packed() if self.iv else None
        return decrypt_single(rs.raw, sh, key, self.mechanism, data, mech_param=param)


AES_ECB = BlockCipher("AES_ECB", int(CKM_AES_ECB))
_MODES = (AES_ECB, BlockCipher("AES_CBC", int(CKM_AES_CBC), bytes(16)))


def _first_offered(offered: Callable[[BlockCipher], bool]) -> BlockCipher | None:
    return next((mode for mode in _MODES if offered(mode)), None)


def block_cipher_or_skip(rs: Any) -> BlockCipher:
    """The AES mode to use, or a skip that names every mode the token does not offer."""
    mode = _first_offered(lambda mode: bool(rs.has_mechanism(mode.name)))
    if mode is None:
        pytest.skip(f"no AES mode for this test: {', '.join(m.name for m in _MODES)} not supported")
    if mode is not AES_ECB:
        text = f"The token does not offer AES_ECB: this test used {mode.name} instead"
        if all(n.description != text for n in get_notes()):
            note(text, ComplianceLevel.STANDARD)
    return mode


def probe_block_cipher(ctx: ProbeContext) -> BlockCipher:
    """The same choice in a probe process, whose parent called `block_cipher_or_skip`."""
    from pkcs11_check.testcases._probes.session import mechanism_advertised

    return _first_offered(lambda mode: mechanism_advertised(ctx, mode.mechanism)) or AES_ECB


def requires_encrypt_and_decrypt(rs: Any, mode: BlockCipher) -> None:
    """Skip unless the token says that the chosen mode encrypts and decrypts."""
    from pkcs11_check.testcases.conftest import skip_unless_mechanism_flag

    skip_unless_mechanism_flag(rs, mode.mechanism, int(CKF_ENCRYPT))
    skip_unless_mechanism_flag(rs, mode.mechanism, int(CKF_DECRYPT))
