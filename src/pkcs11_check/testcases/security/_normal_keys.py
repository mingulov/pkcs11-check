"""Generation of a normal key, as evidence after a module refused a bad request for one."""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.recipes import gen_aes_key, gen_rsa_keypair, get_mechanism_info
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_TOKEN,
    CKM_AES_KEY_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKR_OK,
)
from pkcs11_check.testcases._well_formed import require_mechanism
from pkcs11_check.testcases.conftest import destroy_returned_handles

RSA_SIZES = (2048, 3072, 4096, 1024)
AES_SIZES = (256, 128, 192)


def normal_size(rs: Any, keygen: int, sizes: tuple[int, ...]) -> int:
    """The first of ``sizes`` that ``keygen`` offers, or ``sizes[0]`` if its range does not tell.

    Some modules give the range in bits and some in bytes.
    """
    try:
        info = get_mechanism_info(rs.raw, rs.slot_id, keygen)
    except CkrAssertionError:  # audit-ok: only chooses a size; the key generation is judged
        return sizes[0]
    for unit in (1, 8):
        for size in sizes:
            if info["min_key_size"] * unit <= size <= info["max_key_size"] * unit:
                return size
    return sizes[0]


def require_rsa_generation(rs: Any, rv: int) -> None:
    """After an RSA key pair of a bad size was refused with ``rv``: a normal size must work."""

    def send() -> int:
        try:
            pub, priv = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                normal_size(rs, CKM_RSA_PKCS_KEY_PAIR_GEN, RSA_SIZES),
                public_attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
                private_attrs={CKA_DECRYPT: True, CKA_TOKEN: False},
            )
        except CkrAssertionError as exc:
            return exc.rv
        destroy_returned_handles(rs, pub, priv)
        return int(CKR_OK)

    require_mechanism(rs, rv, "C_GenerateKeyPair", CKM_RSA_PKCS_KEY_PAIR_GEN, send)


def require_aes_generation(rs: Any, rv: int) -> None:
    """After a bad request for an AES key was refused with ``rv``: a normal one must work."""

    def send() -> int:
        size = normal_size(rs, CKM_AES_KEY_GEN, AES_SIZES)
        try:
            key = gen_aes_key(rs.raw, rs.sh, size, attrs={CKA_ENCRYPT: True, CKA_TOKEN: False})
        except CkrAssertionError as exc:
            return exc.rv
        destroy_returned_handles(rs, key)
        return int(CKR_OK)

    require_mechanism(rs, rv, "C_GenerateKey", CKM_AES_KEY_GEN, send)
