"""The calls of C_WrapKeyAuthenticated and C_UnwrapKeyAuthenticated with AES-GCM and AES-CCM."""

from __future__ import annotations

import ctypes
import itertools
from collections.abc import Mapping
from typing import Any, NamedTuple

from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import (
    mech_ccm_message_generated_nonce,
    mech_gcm_message_generated_iv,
)
from pkcs11_check.raw.recipes import unwrap_key_authenticated, wrap_key_authenticated
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_TOKEN,
    CKF_UNWRAP,
    CKF_WRAP,
    CKG,
    CKG_GENERATE,
    CKG_NO_GENERATE,
    CKK_AES,
    CKM_AES_GCM,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._generated_iv import IV_LEN, TAG_LEN, AeadCase

WRAP = "C_WrapKeyAuthenticated"
UNWRAP = "C_UnwrapKeyAuthenticated"
FLAGS = {WRAP: CKF_WRAP, UNWRAP: CKF_UNWRAP}
#: What a module answers if it does not take this IV, generator or number of fixed bits.
OTHER_PARAMETERS = (CKR_ARGUMENTS_BAD, CKR_MECHANISM_PARAM_INVALID)


#: The wrapped bytes say neither the class nor the type of the key, so the caller names both.
AES_KEY: dict[int, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_AES,
    CKA_TOKEN: False,
}

_iv_numbers = itertools.count(1)


class Sealed(NamedTuple):
    """A wrapped key with what is needed to open it."""

    iv: bytes
    wrapped: bytes
    tag: bytes


def new_iv() -> bytes:
    """Never twice, because the wrapping key can be the same one."""
    return next(_iv_numbers).to_bytes(IV_LEN, "big")


def message_params(
    case: AeadCase, iv: bytes, *, tag: bytes = b"", generator: CKG = CKG_NO_GENERATE, fixed: int = 0
) -> PackedMechanism:
    """The message parameters with ``iv`` and ``tag`` in the buffers that the module may write."""
    if case.mechanism == CKM_AES_GCM:
        packed = mech_gcm_message_generated_iv(
            case.mechanism,
            iv_len=len(iv),
            iv_fixed_bits=fixed,
            iv_generator=generator,
            tag_bits=TAG_LEN * 8,
        )
    else:
        packed = mech_ccm_message_generated_nonce(
            case.mechanism,
            data_len=0,  # as section 6.13.5 asks for with these two functions
            nonce_len=len(iv),
            nonce_fixed_bits=fixed,
            nonce_generator=generator,
            mac_len=TAG_LEN,
        )
    for name, data in ((case.iv_buffer, iv), (case.tag_buffer, tag)):
        storage, size = packed.buffer_storage(name)
        ctypes.memmove(storage, data, min(size, len(data)))
    return packed


def wrap(
    rs: Any,
    case: AeadCase,
    wrapping: int,
    key: int,
    aad: bytes = b"",
    *,
    iv: bytes | None = None,
    generator: CKG = CKG_NO_GENERATE,
    fixed: int = 0,
) -> Sealed:
    params = message_params(case, iv or new_iv(), generator=generator, fixed=fixed)
    wrapped = wrap_key_authenticated(
        rs.raw, rs.sh, wrapping, key, case.mechanism, aad=aad, mech_param=params
    )
    return Sealed(
        params.buffer_bytes(case.iv_buffer), wrapped, params.buffer_bytes(case.tag_buffer)
    )


def wrap_with_any_iv(rs: Any, case: AeadCase, wrapping: int, key: int, aad: bytes = b"") -> Sealed:
    """Wrap with an IV of the caller, or with a generated one if the module wants that."""
    try:
        return wrap(rs, case, wrapping, key, aad)
    except CkrAssertionError as exc:
        if exc.rv not in OTHER_PARAMETERS:
            raise
        return wrap(rs, case, wrapping, key, aad, generator=CKG_GENERATE)


def unwrap(
    rs: Any, case: AeadCase, wrapping: int, sealed: Sealed, aad: bytes, attrs: Mapping[int, Any]
) -> int:
    return unwrap_key_authenticated(
        rs.raw,
        rs.sh,
        wrapping,
        sealed.wrapped,
        case.mechanism,
        attrs={**AES_KEY, **attrs},
        aad=aad,
        mech_param=message_params(case, sealed.iv, tag=sealed.tag),
    )
