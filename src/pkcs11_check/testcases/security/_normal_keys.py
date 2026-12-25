"""Generation of a normal key, as evidence after a module refused a bad request for one."""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.recipes import gen_aes_key, gen_rsa_keypair
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_TOKEN,
    CKM_AES_KEY_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKR_OK,
)
from pkcs11_check.testcases._usable_sizes import AES, RSA, normal_size
from pkcs11_check.testcases._well_formed import require_mechanism
from pkcs11_check.testcases.conftest import destroy_returned_handles


def require_rsa_generation(rs: Any, rv: int) -> None:
    """After an RSA key pair of a bad size was refused with ``rv``: a normal size must work."""

    def send() -> int:
        try:
            pub, priv = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                normal_size(rs, RSA),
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
        size = normal_size(rs, AES)
        try:
            key = gen_aes_key(rs.raw, rs.sh, size, attrs={CKA_ENCRYPT: True, CKA_TOKEN: False})
        except CkrAssertionError as exc:
            return exc.rv
        destroy_returned_handles(rs, key)
        return int(CKR_OK)

    require_mechanism(rs, rv, "C_GenerateKey", CKM_AES_KEY_GEN, send)
