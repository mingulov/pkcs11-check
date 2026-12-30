"""The composite signatures of the draft of PKCS #11 3.3, and the same scheme in software."""

from __future__ import annotations

from dataclasses import dataclass, field

from pkcs11_check.raw.draft33 import (
    CKK_COMP_SIG,
    CKM_COMP_SIG,
    CKM_COMP_SIG_KEY_PAIR_GEN,
)
from pkcs11_check.raw.types_std import CKA_SIGN, CKA_VERIFY
from pkcs11_check.testcases._composite_keys import COMPOSITE_SIGNATURES, CompositeSignature
from pkcs11_check.testcases._draft_keys import DraftSet, HostKey


@dataclass(frozen=True)
class DraftSignature(DraftSet):
    """One parameter set of a composite signature: ML-DSA together with RSA or a curve."""

    software: CompositeSignature = field(compare=False)
    public_use = CKA_VERIFY
    private_use = CKA_SIGN

    @property
    def public_size(self) -> int | None:
        return self.software.public_size

    def check_public(self, value: bytes) -> None:
        self.software.check_public(value)

    def new_key(self) -> HostKey:
        return HostKey(*self.software.key_pair())


DRAFT_SIGNATURES = tuple(
    DraftSignature(
        *(number, name, CKK_COMP_SIG, CKM_COMP_SIG_KEY_PAIR_GEN, CKM_COMP_SIG),
        "draft-ietf-lamps-pq-composite-sigs-14",
        software,
    )
    for number, (name, software) in COMPOSITE_SIGNATURES.items()
)
