"""The parameter of CKM_ML_DSA_EXTERNAL_MU_GEN, from the draft of PKCS#11 3.3."""

from __future__ import annotations

import ctypes
from typing import Any

from pkcs11_check.raw.pack import PackedMechanism, _mech_struct, _pack_bytes
from pkcs11_check.raw.types_std import CK_BYTE_PTR, CK_MU_GEN_PARAMS, CKM_ML_DSA_EXTERNAL_MU_GEN


def mech_mu_gen(*, key: int = 0, hash_of_key: bytes = b"", context: bytes = b"") -> PackedMechanism:
    """CK_MU_GEN_PARAMS: the key, or else the hash tr of the public key; and the context."""
    keepalive: list[Any] = []
    params = CK_MU_GEN_PARAMS()
    params.hKey = key
    if hash_of_key:
        pointer, params.ulTRLen = _pack_bytes(hash_of_key, keepalive)
        params.pTR = ctypes.cast(pointer, CK_BYTE_PTR)
    if context:
        pointer, params.ulctxLen = _pack_bytes(context, keepalive)
        params.pctx = ctypes.cast(pointer, CK_BYTE_PTR)
    return _mech_struct(CKM_ML_DSA_EXTERNAL_MU_GEN, params, "mech_mu_gen", keepalive)
