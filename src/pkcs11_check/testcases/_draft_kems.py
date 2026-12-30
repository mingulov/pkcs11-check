"""The KEMs of the draft of PKCS #11 3.3: each parameter set, and the same KEM in software."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from pkcs11_check.raw.draft33 import (
    CKK_COMP_KEM,
    CKK_FRODOKEM,
    CKM_COMP_KEM,
    CKM_COMP_KEM_KEY_PAIR_GEN,
    CKM_FRODOKEM,
    CKM_FRODOKEM_KEY_PAIR_GEN,
)
from pkcs11_check.raw.types_std import CKK, CKM
from pkcs11_check.testcases._composite_keys import COMPOSITE_KEMS, CompositeKem
from pkcs11_check.testcases._frodokem import PARAMETER_SETS, FrodoKem


@dataclass(frozen=True)
class HostKey:
    """A key pair of the software, as the values of the attributes."""

    public: bytes
    private: bytes
    #: CKA_SEED, for a key type that has it.
    seed: bytes | None = None


@dataclass(frozen=True)
class DraftKem:
    """One parameter set with what a module needs for it."""

    number: int
    name: str
    key_type: CKK
    key_pair_mechanism: CKM
    mechanism: CKM
    #: Where the rules of the algorithm are.
    source: str
    software: FrodoKem | CompositeKem

    @property
    def secret_size(self) -> int:
        return self.software.secret_size

    @property
    def public_size(self) -> int:
        return self.software.public_size

    @property
    def ciphertext_size(self) -> int:
        return self.software.ciphertext_size

    def new_key(self) -> HostKey:
        if isinstance(self.software, CompositeKem):
            return HostKey(*self.software.key_pair())
        seed = secrets.token_bytes(self.software.key_seed_size)
        return HostKey(*self.software.key_pair(seed), seed)

    def seal(self, public: bytes) -> tuple[bytes, bytes]:
        """A ciphertext for ``public``, and its secret."""
        if isinstance(self.software, CompositeKem):
            return self.software.encapsulate(public)
        random = secrets.token_bytes(self.software.random_size)
        return self.software.encapsulate(public, random)

    def open(self, private: bytes, ciphertext: bytes) -> bytes:
        """The secret of a ciphertext, or ValueError if the algorithm has to refuse it."""
        return self.software.decapsulate(private, ciphertext)


FRODO_KEMS = tuple(
    DraftKem(
        *(number, name.removeprefix("CKP_"), CKK_FRODOKEM),
        *(CKM_FRODOKEM_KEY_PAIR_GEN, CKM_FRODOKEM),
        "ISO/IEC 18033-2:2006/Amd 2:2026",
        software,
    )
    for number, (name, software) in PARAMETER_SETS.items()
)
COMPOSITE_KEM_SETS = tuple(
    DraftKem(
        *(number, name, CKK_COMP_KEM, CKM_COMP_KEM_KEY_PAIR_GEN, CKM_COMP_KEM),
        "draft-ietf-lamps-pq-composite-kem-12",
        software,
    )
    for number, (name, software) in COMPOSITE_KEMS.items()
)
DRAFT_KEMS = (*FRODO_KEMS, *COMPOSITE_KEM_SETS)
