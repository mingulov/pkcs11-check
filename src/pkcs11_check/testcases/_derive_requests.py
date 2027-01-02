"""Parts of a request for C_DeriveKey that several files send."""

from __future__ import annotations

import ctypes
from collections.abc import Mapping
from typing import Any, NamedTuple

from pkcs11_check.raw.pack import (
    LengthArg,
    PackedMechanism,
    PointerArg,
    template,
    template_ptr_count,
)
from pkcs11_check.raw.recipes import pack_attrs
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import (
    CK_ARIA_CBC_ENCRYPT_DATA_PARAMS,
    CK_BYTE,
    CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS,
    CK_DES_CBC_ENCRYPT_DATA_PARAMS,
    CK_MECHANISM,
    CK_SEED_CBC_ENCRYPT_DATA_PARAMS,
    CKK_ARIA,
    CKK_CAMELLIA,
    CKK_DES,
    CKK_DES3,
    CKK_SEED,
    CKM,
    CKM_ARIA_CBC_ENCRYPT_DATA,
    CKM_ARIA_ECB_ENCRYPT_DATA,
    CKM_ARIA_KEY_GEN,
    CKM_CAMELLIA_CBC_ENCRYPT_DATA,
    CKM_CAMELLIA_ECB_ENCRYPT_DATA,
    CKM_CAMELLIA_KEY_GEN,
    CKM_DES3_CBC_ENCRYPT_DATA,
    CKM_DES3_KEY_GEN,
    CKM_DES_CBC_ENCRYPT_DATA,
    CKM_DES_KEY_GEN,
    CKM_SEED_CBC_ENCRYPT_DATA,
    CKM_SEED_ECB_ENCRYPT_DATA,
    CKM_SEED_KEY_GEN,
    CKR_OK,
)


class CipherEncryptDataDeriveCase(NamedTuple):
    keygen_name: str
    keygen_mech: CKM
    key_type: int
    mode: str
    block_size: int
    cbc_params_cls: type[Any] | None = None
    key_size_bits: int | None = 128


CIPHER_ENCRYPT_DATA_DERIVE_CASES: dict[int, CipherEncryptDataDeriveCase] = {
    int(CKM_DES_CBC_ENCRYPT_DATA): CipherEncryptDataDeriveCase(
        keygen_name="DES_KEY_GEN",
        keygen_mech=CKM_DES_KEY_GEN,
        key_type=CKK_DES,
        mode="cbc",
        block_size=8,
        cbc_params_cls=CK_DES_CBC_ENCRYPT_DATA_PARAMS,
        key_size_bits=None,
    ),
    int(CKM_DES3_CBC_ENCRYPT_DATA): CipherEncryptDataDeriveCase(
        keygen_name="DES3_KEY_GEN",
        keygen_mech=CKM_DES3_KEY_GEN,
        key_type=CKK_DES3,
        mode="cbc",
        block_size=8,
        # PKCS#11 aliases the DES3 CBC-encrypt-data parameter type to the
        # same eight-byte CK_DES_CBC_ENCRYPT_DATA_PARAMS layout.
        cbc_params_cls=CK_DES_CBC_ENCRYPT_DATA_PARAMS,
        key_size_bits=None,
    ),
    int(CKM_CAMELLIA_ECB_ENCRYPT_DATA): CipherEncryptDataDeriveCase(
        keygen_name="CAMELLIA_KEY_GEN",
        keygen_mech=CKM_CAMELLIA_KEY_GEN,
        key_type=CKK_CAMELLIA,
        mode="ecb",
        block_size=16,
    ),
    int(CKM_CAMELLIA_CBC_ENCRYPT_DATA): CipherEncryptDataDeriveCase(
        keygen_name="CAMELLIA_KEY_GEN",
        keygen_mech=CKM_CAMELLIA_KEY_GEN,
        key_type=CKK_CAMELLIA,
        mode="cbc",
        block_size=16,
        cbc_params_cls=CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS,
    ),
    int(CKM_ARIA_ECB_ENCRYPT_DATA): CipherEncryptDataDeriveCase(
        keygen_name="ARIA_KEY_GEN",
        keygen_mech=CKM_ARIA_KEY_GEN,
        key_type=CKK_ARIA,
        mode="ecb",
        block_size=16,
    ),
    int(CKM_ARIA_CBC_ENCRYPT_DATA): CipherEncryptDataDeriveCase(
        keygen_name="ARIA_KEY_GEN",
        keygen_mech=CKM_ARIA_KEY_GEN,
        key_type=CKK_ARIA,
        mode="cbc",
        block_size=16,
        cbc_params_cls=CK_ARIA_CBC_ENCRYPT_DATA_PARAMS,
    ),
    int(CKM_SEED_ECB_ENCRYPT_DATA): CipherEncryptDataDeriveCase(
        keygen_name="SEED_KEY_GEN",
        keygen_mech=CKM_SEED_KEY_GEN,
        key_type=CKK_SEED,
        mode="ecb",
        block_size=16,
        key_size_bits=None,
    ),
    int(CKM_SEED_CBC_ENCRYPT_DATA): CipherEncryptDataDeriveCase(
        keygen_name="SEED_KEY_GEN",
        keygen_mech=CKM_SEED_KEY_GEN,
        key_type=CKK_SEED,
        mode="cbc",
        block_size=16,
        cbc_params_cls=CK_SEED_CBC_ENCRYPT_DATA_PARAMS,
        key_size_bits=None,
    ),
}


def mech_block_cbc_encrypt_data(
    mechanism_type: CKM | int,
    params_cls: type[Any],
    *,
    iv: bytes,
    data: bytes,
) -> PackedMechanism:
    """Pack a CK_*_CBC_ENCRYPT_DATA_PARAMS value for the cipher's block size."""
    params = params_cls()
    block_size = len(params.iv)
    if len(iv) != block_size:
        raise ValueError(f"CBC encrypt-data IV must be exactly {block_size} bytes")
    if len(data) == 0 or len(data) % block_size != 0:
        raise ValueError(f"CBC encrypt-data input must be a non-empty {block_size}-byte multiple")
    for index, value in enumerate(iv):
        params.iv[index] = CK_BYTE(value)
    data_buf = (ctypes.c_ubyte * len(data))(*data)
    params.pData = ctypes.cast(data_buf, ctypes.c_void_p)
    params.length = len(data)

    pointer_arg = PointerArg.to_storage(params, origin="mech_block_cbc_encrypt_data")
    length_arg = LengthArg.native(ctypes.sizeof(params))
    result = PackedMechanism(
        CK_MECHANISM(mechanism_type, pointer_arg.pointer, length_arg.value),
        storage=params,
        pointer_arg=pointer_arg,
        length_arg=length_arg,
        params=params,
    )
    result._keepalive.append(data_buf)
    return result


def derive_key_material_to_params(
    rs: Any,
    base_key: int,
    attrs: Mapping[Any, Any],
    mech: Any,
) -> None:
    """C_DeriveKey for key material of SSL, TLS and WTLS: its handles are in the parameter."""
    packed = pack_attrs(attrs)
    tmpl = template(*packed)
    rv = rs.raw.C_DeriveKey(
        rs.sh,
        mech.byref(),
        base_key,
        *template_ptr_count(tmpl),
        None,
    )
    expect_rv(rv, CKR_OK)
