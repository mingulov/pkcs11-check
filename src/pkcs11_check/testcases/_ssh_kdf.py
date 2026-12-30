"""The keys of an SSH connection (RFC 4253, section 7.2) in software, and two ways to ask for them.

The draft of PKCS #11 3.3 has a proposal for CKM_SSH_KDF, without a number yet. Kryoptic has had
an own mechanism for it before. So the user says which one the module has, by its name:
``--vendor-mechanism SSH_KDF=0x...`` or ``--vendor-mechanism SSHKDF_DERIVE=0x...``.
"""

from __future__ import annotations

import ctypes
import hashlib
from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check.raw.extensions import lookup_mechanism_id
from pkcs11_check.raw.pack import PackedMechanism, _mech_struct, _pack_bytes
from pkcs11_check.raw.pack_mechanisms import mech_ssh_kdf
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_MECHANISM_TYPE,
    CK_ULONG,
    CKM,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA_1,
    _CKStructure,
)
from pkcs11_check.testcases.conftest import skip_unless_mechanism

#: Each hash by the name that ACVP gives it.
HASHES: dict[str, tuple[int, str]] = {
    "SHA-1": (CKM_SHA_1, "sha1"),
    "SHA2-224": (CKM_SHA224, "sha224"),
    "SHA2-256": (CKM_SHA256, "sha256"),
    "SHA2-384": (CKM_SHA384, "sha384"),
    "SHA2-512": (CKM_SHA512, "sha512"),
}
#: What a derived value is for, by the letter of RFC 4253, and its name in the files of ACVP.
PURPOSES = {
    "A": "initialIvClient",
    "B": "initialIvServer",
    "C": "encryptionKeyClient",
    "D": "encryptionKeyServer",
    "E": "integrityKeyClient",
    "F": "integrityKeyServer",
}
IVS, CIPHER_KEYS, MAC_KEYS = "AB", "CD", "EF"


def mpint(value: bytes) -> bytes:
    """RFC 4251, section 5: as few bytes as possible, and a 0 in front if the first bit is 1."""
    number = value.lstrip(b"\0")
    if number and number[0] & 0x80:
        number = b"\0" + number
    return len(number).to_bytes(4, "big") + number


def ssh_kdf(
    hash_name: str,
    secret: bytes,
    exchange_hash: bytes,
    letter: str,
    session: bytes,
    length: int,
    *,
    encode: bool = True,
) -> bytes:
    """The first ``length`` bytes for the purpose ``letter``. ``secret`` is a plain number.

    Without ``encode`` it is hashed as it is, as if the caller had made an mpint of it.
    """
    start = (mpint(secret) if encode else secret) + exchange_hash
    output = hashlib.new(hash_name, start + letter.encode() + session).digest()
    while len(output) < length:
        output += hashlib.new(hash_name, start + output).digest()
    return output[:length]


class _OlderParams(_CKStructure):
    """KR_SSHKDF_PARAMS of Kryoptic: the purpose is a letter in one byte."""

    _fields_ = [
        ("prfHashMechanism", CK_MECHANISM_TYPE),
        ("derivedKeyType", CK_BYTE),
        ("pExchangeHash", ctypes.c_void_p),
        ("ulExchangeHashLen", CK_ULONG),
        ("pSessionId", ctypes.c_void_p),
        ("ulSessionIdLen", CK_ULONG),
    ]


@dataclass(frozen=True)
class Form:
    """How the module wants the request."""

    mechanism: CKM
    #: As in the draft. Else the older form: the application has made an mpint of the secret
    #: before, and an initial value is always a data object.
    is_draft: bool

    def secret(self, value: bytes) -> bytes:
        """The value of the base key."""
        return value if self.is_draft else mpint(value)

    def ask(
        self, hash_mechanism: int, purpose: str | int, exchange_hash: bytes, session: bytes
    ) -> PackedMechanism:
        """The mechanism with its parameter; a number for ``purpose`` is sent as it is."""
        if self.is_draft:
            return mech_ssh_kdf(
                self.mechanism,
                hash_mechanism=hash_mechanism,
                derived_key_type=purpose if isinstance(purpose, int) else ord(purpose) - 0x40,
                exchange_hash=exchange_hash,
                session_id=session,
            )
        keep: list[Any] = []
        params = _OlderParams()
        params.prfHashMechanism = hash_mechanism
        params.derivedKeyType = purpose if isinstance(purpose, int) else ord(purpose)
        params.pExchangeHash, params.ulExchangeHashLen = _pack_bytes(exchange_hash, keep)
        params.pSessionId, params.ulSessionIdLen = _pack_bytes(session, keep)
        return _mech_struct(self.mechanism, params, "KR_SSHKDF_PARAMS", keep)


def form_or_skip(rs: Any) -> Form:
    """The form that the user has named, or a skip."""
    for name in ("SSH_KDF", "SSHKDF_DERIVE"):
        if (number := lookup_mechanism_id(name)) is not None:
            skip_unless_mechanism(rs, name)
            return Form(CKM(number, f"CKM_{name}"), is_draft=name == "SSH_KDF")
    pytest.skip(
        "CKM_SSH_KDF: no code point known to pkcs11-check "
        "(pass --vendor-mechanism SSH_KDF=0x... for a vendor mechanism)"
    )
