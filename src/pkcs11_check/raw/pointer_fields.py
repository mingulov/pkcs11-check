"""Which fields of a structure point to memory of the application, and how much there is.

The call layer gives a module copies of templates and mechanism parameters, and a copy has to
point to copies. A wrong pointer or length would send wrong data to the module. So nothing is
guessed here from the bytes of a structure: a field counts only if its type is a pointer and the
length of what it points to has a place in the same structure. `LEFT_OUT` has all others. Of these
`other_pointers` tells only where they are: two pointers of a call can lead to the same memory.
"""

from __future__ import annotations

import ctypes
from ctypes import sizeof
from functools import cache
from typing import Any, NamedTuple

from . import types_std as ck

_POINTERS = (ctypes._Pointer, ctypes.c_void_p, ctypes.c_char_p)
_BYTES, _BITS = 8, 1
#: The size of a pointer, and of a CK_ULONG.
POINTER, ULONG = sizeof(ctypes.c_void_p), sizeof(ck.CK_ULONG)


class PointerField(NamedTuple):
    """A pointer in a structure."""

    name: str
    #: Where it is in the structure.
    offset: int
    #: Where the numbers are that say how much is there, and for how many bits each 1 stands. If
    #: there are two, the larger one counts.
    lengths: tuple[tuple[int, int], ...]
    #: Or it is always so many bytes, -1 if nobody knows.
    size: int = 0


def _items(kind: Any) -> int:
    return sizeof(kind) * 8


_CBC_DATA = {"pData": {"length": _BYTES}}
#: "Do no use ulIvBits to specify the length of the initialization vector, but ulIvLen instead."
#: Some modules may do it, so a test that gives different numbers is taken at the larger one.
_GCM = {"pIv": {"ulIvLen": _BYTES, "ulIvBits": _BITS}}
#: "ulNonceLen is the length of the nonce in bits."
_POLY1305 = {"pNonce": {"ulNonceLen": _BITS}}
_SECOND_KEY = {"pPublicData2": {"ulPublicDataLen2": _BYTES}}
_ITEMS_OF_KDF = {
    "pDataParams": {"ulNumberOfDataParams": _items(ck.CK_PRF_DATA_PARAM)},
    "pAdditionalDerivedKeys": {"ulAdditionalDerivedKeys": _items(ck.CK_DERIVED_KEY)},
}
_ITEMS_OF_OTP = {"pParams": {"ulCount": _items(ck.CK_OTP_PARAM)}}

#: Where the length is, if it is not in ``ulNameLen`` for the pointer ``pName``.
_LENGTHS: dict[Any, dict[str, dict[str, int]]] = {
    ck.CK_AES_CBC_ENCRYPT_DATA_PARAMS: _CBC_DATA,
    ck.CK_ARIA_CBC_ENCRYPT_DATA_PARAMS: _CBC_DATA,
    ck.CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS: _CBC_DATA,
    ck.CK_DES_CBC_ENCRYPT_DATA_PARAMS: _CBC_DATA,
    ck.CK_SEED_CBC_ENCRYPT_DATA_PARAMS: _CBC_DATA,
    ck.CK_AES_GCM_PARAMS: _GCM,
    ck.CK_GCM_PARAMS: _GCM,
    ck.CK_GCM_MESSAGE_PARAMS: {"pTag": {"ulTagBits": _BITS}},
    ck.CK_CHACHA20_PARAMS: {
        "pBlockCounter": {"blockCounterBits": _BITS},
        "pNonce": {"ulNonceBits": _BITS},
    },
    ck.CK_SALSA20_CHACHA20_POLY1305_PARAMS: _POLY1305,
    ck.CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS: _POLY1305,
    ck.CK_SALSA20_PARAMS: {"pNonce": {"ulNonceBits": _BITS}},
    ck.CK_DERIVED_KEY: {"pTemplate": {"ulAttributeCount": _items(ck.CK_ATTRIBUTE)}},
    ck.CK_ECDH2_DERIVE_PARAMS: _SECOND_KEY,
    ck.CK_ECMQV_DERIVE_PARAMS: _SECOND_KEY,
    ck.CK_X9_42_DH2_DERIVE_PARAMS: _SECOND_KEY,
    ck.CK_X9_42_MQV_DERIVE_PARAMS: _SECOND_KEY,
    ck.CK_KEA_DERIVE_PARAMS: {
        "RandomA": {"ulRandomLen": _BYTES},
        "RandomB": {"ulRandomLen": _BYTES},
        "PublicData": {"ulPublicDataLen": _BYTES},
    },
    ck.CK_KEY_DERIVATION_STRING_DATA: {"pData": {"ulLen": _BYTES}},
    ck.CK_OTP_PARAMS: _ITEMS_OF_OTP,
    ck.CK_OTP_SIGNATURE_INFO: _ITEMS_OF_OTP,
    ck.CK_SP800_108_KDF_PARAMS: _ITEMS_OF_KDF,
    ck.CK_SP800_108_FEEDBACK_KDF_PARAMS: _ITEMS_OF_KDF,
    ck.CK_TLS_KDF_PARAMS: {
        "pLabel": {"ulLabelLength": _BYTES},
        "pContextData": {"ulContextDataLength": _BYTES},
    },
}
_FIXED = {(ck.CK_RSA_AES_KEY_WRAP_PARAMS, "pOAEPParams"): sizeof(ck.CK_RSA_PKCS_OAEP_PARAMS)}

_OUTPUT = "an output"
_NO_LENGTH = "the structure does not say how much is there"
_RELAYX = ("pOldRandomA", "pNewRandomA")
_WRAP_PRIVATE = ("pRandomA", "pPrimeP", "pBaseG", "pSubprimeQ")
#: The pointers that a copy of the structure keeps as they are, and why.
LEFT_OUT: dict[tuple[str, str], str] = {
    ("CK_ASYNC_DATA", "pValue"): _OUTPUT,
    ("CK_DERIVED_KEY", "phKey"): _OUTPUT,
    ("CK_INTERFACE", "pInterfaceName"): _OUTPUT,
    ("CK_INTERFACE", "pFunctionList"): _OUTPUT,
    ("CK_PBE_PARAMS", "pInitVector"): _OUTPUT,
    ("CK_SSL3_KEY_MAT_OUT", "pIVClient"): _OUTPUT,
    ("CK_SSL3_KEY_MAT_OUT", "pIVServer"): _OUTPUT,
    ("CK_SSL3_KEY_MAT_PARAMS", "pReturnedKeyMaterial"): _OUTPUT,
    ("CK_SSL3_MASTER_KEY_DERIVE_PARAMS", "pVersion"): _OUTPUT,
    ("CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS", "pVersion"): _OUTPUT,
    ("CK_TLS12_KEY_MAT_PARAMS", "pReturnedKeyMaterial"): _OUTPUT,
    ("CK_TLS12_MASTER_KEY_DERIVE_PARAMS", "pVersion"): _OUTPUT,
    ("CK_TLS_PRF_PARAMS", "pOutput"): _OUTPUT,
    ("CK_TLS_PRF_PARAMS", "pulOutputLen"): _OUTPUT,
    ("CK_WTLS_KEY_MAT_OUT", "pIV"): _OUTPUT,
    ("CK_WTLS_KEY_MAT_PARAMS", "pReturnedKeyMaterial"): _OUTPUT,
    ("CK_WTLS_MASTER_KEY_DERIVE_PARAMS", "pVersion"): _OUTPUT,
    ("CK_WTLS_PRF_PARAMS", "pOutput"): _OUTPUT,
    ("CK_WTLS_PRF_PARAMS", "pulOutputLen"): _OUTPUT,
    ("CK_C_INITIALIZE_ARGS", "pReserved"): _NO_LENGTH,
    ("CK_CMS_SIG_PARAMS", "pSigningMechanism"): _NO_LENGTH,
    ("CK_CMS_SIG_PARAMS", "pDigestMechanism"): _NO_LENGTH,
    ("CK_CMS_SIG_PARAMS", "pContentType"): _NO_LENGTH,
    ("CK_KIP_PARAMS", "pMechanism"): _NO_LENGTH,
    ("CK_PKCS5_PBKD2_PARAMS", "pPassword"): "its length is behind a pointer too",
    ("CK_PKCS5_PBKD2_PARAMS", "ulPasswordLen"): _NO_LENGTH,
    ("CK_SALSA20_PARAMS", "pBlockCounter"): _NO_LENGTH,
    ("CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS", "pTag"): _NO_LENGTH,
    **{("CK_SKIPJACK_RELAYX_PARAMS", name): _NO_LENGTH for name in _RELAYX},
    **{("CK_SKIPJACK_PRIVATE_WRAP_PARAMS", name): _NO_LENGTH for name in _WRAP_PRIVATE},
    ("CK_X2RATCHET_INITIALIZE_PARAMS", "sk"): _NO_LENGTH,
    ("CK_X2RATCHET_RESPOND_PARAMS", "sk"): _NO_LENGTH,
    ("CK_X3DH_INITIATE_PARAMS", "pPrekey_signature"): _NO_LENGTH,
    ("CK_X3DH_INITIATE_PARAMS", "pOnetime_key"): _NO_LENGTH,
    ("CK_X3DH_RESPOND_PARAMS", "pIdentity_id"): _NO_LENGTH,
    ("CK_X3DH_RESPOND_PARAMS", "pPrekey_id"): _NO_LENGTH,
    ("CK_X3DH_RESPOND_PARAMS", "pOnetime_id"): _NO_LENGTH,
    ("CK_X3DH_RESPOND_PARAMS", "pInitiator_ephemeral"): _NO_LENGTH,
}
#: How much there is of them, where the standard says it.
_SIZES: dict[tuple[str, str], int] = {
    ("CK_DERIVED_KEY", "phKey"): sizeof(ck.CK_OBJECT_HANDLE),
    ("CK_PBE_PARAMS", "pInitVector"): 8,
    ("CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS", "pTag"): 16,
    ("CK_SSL3_KEY_MAT_PARAMS", "pReturnedKeyMaterial"): sizeof(ck.CK_SSL3_KEY_MAT_OUT),
    ("CK_SSL3_MASTER_KEY_DERIVE_PARAMS", "pVersion"): sizeof(ck.CK_VERSION),
    ("CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS", "pVersion"): sizeof(ck.CK_VERSION),
    ("CK_TLS12_KEY_MAT_PARAMS", "pReturnedKeyMaterial"): sizeof(ck.CK_SSL3_KEY_MAT_OUT),
    ("CK_TLS12_MASTER_KEY_DERIVE_PARAMS", "pVersion"): sizeof(ck.CK_VERSION),
    ("CK_TLS_PRF_PARAMS", "pulOutputLen"): ULONG,
    ("CK_WTLS_KEY_MAT_PARAMS", "pReturnedKeyMaterial"): sizeof(ck.CK_WTLS_KEY_MAT_OUT),
    ("CK_WTLS_MASTER_KEY_DERIVE_PARAMS", "pVersion"): 1,  # "a CK_BYTE"
    ("CK_WTLS_PRF_PARAMS", "pulOutputLen"): ULONG,
}


def _is_a(kind: Any, what: Any) -> bool:
    return isinstance(kind, type) and issubclass(kind, what)


def pointer_fields(kind: Any) -> tuple[PointerField, ...]:
    """The pointers in a structure of this type that a copy has to change."""
    return _pointers(kind)[0]


def other_pointers(kind: Any) -> tuple[PointerField, ...]:
    """Those of `LEFT_OUT` in a structure of this type."""
    return _pointers(kind)[1]


@cache
def _pointers(kind: Any) -> tuple[tuple[PointerField, ...], tuple[PointerField, ...]]:
    if not _is_a(kind, ctypes.Structure):
        return (), ()
    types = {field[0]: field[1] for field in getattr(kind, "_fields_", ())}
    found: list[PointerField] = []
    others: list[PointerField] = []
    for name, target in types.items():
        offset = getattr(kind, name).offset
        if _is_a(target, ctypes.Structure):
            for pointers, inner in zip((found, others), _pointers(target), strict=True):
                pointers += [
                    each._replace(
                        offset=offset + each.offset,
                        lengths=tuple((offset + place, bits) for place, bits in each.lengths),
                    )
                    for each in inner
                ]
            continue
        if not _is_a(target, _POINTERS):
            continue
        if (key := (kind.__name__, name)) in LEFT_OUT:
            others.append(PointerField(name, offset, (), _SIZES.get(key, -1)))
            continue
        if (kind, name) in _FIXED:
            found.append(PointerField(name, offset, (), _FIXED[kind, name]))
            continue
        given = _LENGTHS.get(kind, {}).get(name, {f"ul{name[1:]}Len": _BYTES})
        if all(types.get(length) is ck.CK_ULONG for length in given):
            lengths = tuple((getattr(kind, each).offset, bits) for each, bits in given.items())
            found.append(PointerField(name, offset, lengths))
    return tuple(found), tuple(others)


__all__ = ["LEFT_OUT", "POINTER", "ULONG", "PointerField", "other_pointers", "pointer_fields"]
