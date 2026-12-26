"""Plaintext that the module wrote into the output buffer of a decryption that it refused.

The caller must not see the plaintext of an AEAD message before the tag is right (NIST SP 800-38D
section 7.2 and SP 800-38C section 6.2). PKCS#11 v3.2 says of the AEAD mechanisms only that "no
data should be returned until C_Decrypt or C_DecryptFinal", and not what the buffer has after a
refusal. The buffer is memory of the caller, who has the key and was told that the message is
wrong: nothing crosses a security boundary. So this is a note, never a failure.

It makes no call of its own: the recipes keep the buffer of a refused C_Decrypt.
"""

from __future__ import annotations

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.recipes import output_left_by

#: So many equal bytes at the same place are no accident.
_ENOUGH = 8


def has_plaintext(buffer: bytes, plaintext: bytes) -> bool:
    """Whether ``buffer``, zero before the call, has a part of ``plaintext`` at its place."""
    for start in range(min(len(buffer), len(plaintext)) - _ENOUGH + 1):
        part = plaintext[start : start + _ENOUGH]
        if any(part) and buffer[start : start + _ENOUGH] == part:
            return True
    return False


def note_unverified_plaintext(
    left: BaseException | bytes | None, plaintext: bytes, *, mechanism: str, function: str
) -> None:
    """Note that a refused message left its plaintext in the buffer, or in that of a refusal."""
    buffer = left if isinstance(left, bytes) else output_left_by(left)
    if has_plaintext(buffer, plaintext):
        note(
            f"{mechanism}: {function} refused a changed message but left its plaintext in the "
            "output buffer. The caller must not use it",
            ComplianceLevel.NOT_RECOMMENDED,
            reference="NIST SP 800-38D section 7.2, NIST SP 800-38C section 6.2",
            test_id="note_unverified_plaintext",
        )
