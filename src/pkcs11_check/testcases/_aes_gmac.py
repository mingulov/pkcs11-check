"""The parameter of CKM_AES_GMAC, which depends on the version of the module's interface.

From 3.0 on it is a CK_GCM_PARAMS, with the length of the tag. In 2.40 "its single mechanism
parameter is a 12 byte initialization vector (IV)", and the tag "is 16 bytes long" (2.12.2).
"""

from __future__ import annotations

import pytest

from pkcs11_check.raw.pack import PackedMechanism, mech_bytes
from pkcs11_check.raw.pack_mechanisms import mech_gcm
from pkcs11_check.raw.types_std import CKM_AES_GMAC

_IV_LENGTH_OF_2_40 = 12


def gmac_mechanism(interface_version: str, iv: bytes, *, tag_bits: int) -> PackedMechanism:
    """The mechanism for ``iv``; a vector that 2.40 cannot express is skipped."""
    if interface_version != "2.40":
        return mech_gcm(CKM_AES_GMAC, iv, aad=None, tag_bits=tag_bits)
    if len(iv) != _IV_LENGTH_OF_2_40:
        pytest.skip(
            f"CKM_AES_GMAC of PKCS#11 2.40 has an IV of {_IV_LENGTH_OF_2_40} bytes, "
            f"and the vector has one of {len(iv)}"
        )
    return mech_bytes(CKM_AES_GMAC, iv)


def gmac_tag(interface_version: str, signature: bytes, length: int) -> bytes:
    """The tag of ``length`` bytes: 2.40 always gives 16, and a shorter tag is their start."""
    if interface_version == "2.40" and len(signature) == 16:
        return signature[:length]
    return signature
