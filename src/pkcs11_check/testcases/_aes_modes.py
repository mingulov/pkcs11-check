"""The AES modes of the tests that make the same call in several ways, with their parameters."""

from __future__ import annotations

from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_ctr, mech_gcm, mech_simple
from pkcs11_check.raw.types_std import (
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_CTR,
    CKM_AES_ECB,
    CKM_AES_GCM,
)

_IV = bytes(range(1, 17))

AES_MODES: dict[str, PackedMechanism] = {
    "AES_ECB": mech_simple(CKM_AES_ECB),
    "AES_CBC": mech_bytes(CKM_AES_CBC, _IV),
    "AES_CBC_PAD": mech_bytes(CKM_AES_CBC_PAD, _IV),
    "AES_CTR": mech_ctr(CKM_AES_CTR, 128, _IV),
    "AES_GCM": mech_gcm(CKM_AES_GCM, _IV[:12]),
}
#: GCM is left out: a module may keep the text until it has the tag.
AES_MODES_IN_PARTS = ("AES_ECB", "AES_CBC", "AES_CBC_PAD", "AES_CTR")
#: They take nothing but whole blocks.
AES_WHOLE_BLOCKS = ("AES_ECB", "AES_CBC")
