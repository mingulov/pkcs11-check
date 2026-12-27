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


#: Printed by a probe that had to look at the mechanism list itself.
CHOICE_PREFIX = "BLOCK_CIPHER:"

# The usual choice for this module. `run_probe` hands it to the probes, so that not every
# one of them has to ask a module, which may be a remote one, for its mechanism list. It
# depends on the module only: a choice for special flags is not kept, or a verdict could
# depend on the tests that ran before.
_known: BlockCipher | None = None


def known_choice() -> str | None:
    """The name of the usual choice, if one was made in this process."""
    return None if _known is None else _known.name


def reset_block_cipher_choice() -> None:
    """Test hook: forget the choice."""
    global _known
    _known = None


def _note(mode: BlockCipher) -> None:
    """Note once per test that ``mode`` is not the usual one."""
    if mode is not AES_ECB:
        text = f"The token does not offer AES_ECB for this test: it used {mode.name} instead"
        if all(n.description != text for n in get_notes()):
            note(text, ComplianceLevel.STANDARD)


def take_choice_of_probe(stdout: str) -> str:
    """Remember and note what a probe used. Returns its output without that line."""
    global _known
    lines = stdout.splitlines(keepends=True)
    for line in lines:
        name = line.strip().removeprefix(CHOICE_PREFIX)
        mode = next((mode for mode in _MODES if mode.name == name), None)
        if line.startswith(CHOICE_PREFIX) and mode is not None:
            _known = mode
            _note(mode)
    return "".join(line for line in lines if not line.startswith(CHOICE_PREFIX))


def _usual(
    listed: Callable[[BlockCipher], bool], can: Callable[[BlockCipher, int], bool]
) -> BlockCipher | None:
    """The first listed mode that can encrypt and decrypt, or can encrypt, or is listed.

    The last one may still work: some modules forget to set the flags.
    """
    modes = [mode for mode in _MODES if listed(mode)]
    if len(modes) < 2:
        return modes[0] if modes else None  # nothing to choose, so the flags are not asked
    encrypt, decrypt = int(CKF_ENCRYPT), int(CKF_DECRYPT)
    for flags in ((encrypt, decrypt), (encrypt,)):
        for mode in modes:
            if all(can(mode, flag) for flag in flags):
                return mode
    return modes[0]


def usual_block_cipher(rs: Any) -> BlockCipher | None:
    """As `block_cipher_or_skip`, but None for a test that also says something without one."""
    try:
        return block_cipher_or_skip(rs)
    except pytest.skip.Exception:
        return None


def block_cipher_or_skip(rs: Any, *flags: int) -> BlockCipher:
    """The AES mode to use, or a skip that names every mode the token does not offer.

    With ``flags``, such as CKF_DECRYPT, the token must say that the mode can do that.
    """
    global _known

    def listed(mode: BlockCipher) -> bool:
        return bool(rs.has_mechanism(mode.name))

    def can(mode: BlockCipher, flag: int) -> bool:
        return bool(rs.has_mechanism_flag(mode.name, flag))

    if flags:
        able = (mode for mode in _MODES if listed(mode) and all(can(mode, int(f)) for f in flags))
        mode = next(able, None)
    else:
        mode = _known = _usual(listed, can)
    if mode is None:
        pytest.skip(f"no AES mode for this test: {', '.join(m.name for m in _MODES)} not supported")
    _note(mode)
    return mode


def probe_block_cipher(ctx: ProbeContext) -> BlockCipher:
    """The choice of the parent process, or if it made none, the same choice made here.

    It may ask the module for its mechanism list: call it before a hostile call is announced.
    """
    from pkcs11_check.testcases._probes.session import mechanism_advertised, mechanism_can

    name = getattr(ctx, "block_cipher", None)
    told = next((mode for mode in _MODES if mode.name == name), None)
    mode = told or _usual(
        lambda mode: mechanism_advertised(ctx, mode.mechanism),
        lambda mode, flag: mechanism_can(ctx, mode.mechanism, flag),
    )
    mode = mode or AES_ECB
    if told is not AES_ECB:  # the test has to say which mode it used
        print(f"{CHOICE_PREFIX}{mode.name}", flush=True)
    return mode
