"""RSA-OAEP for tests that do not care about the hash function.

The usual one is SHA-1, the default of OAEP. A policy may refuse it, and then these tests use
SHA-256, as `_usable_sizes` does for the size of a key.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, NamedTuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from pkcs11_check.raw.pack import PackedMechanism, mech_oaep
from pkcs11_check.raw.recipes import decrypt_single, encrypt_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKG_MGF1_SHA1,
    CKG_MGF1_SHA256,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA256,
    CKM_SHA_1,
)
from pkcs11_check.testcases._genuine_data import record_replaced
from pkcs11_check.testcases._usable_sizes import OAEP, RSA, key_size, with_usable_size


class Oaep(NamedTuple):
    """The same parameters for the module and for the host."""

    packed: PackedMechanism
    padding: padding.OAEP


def oaep_with(hash_mechanism: int) -> Oaep:
    """OAEP with SHA-256 or SHA-1 in both places."""
    sha256 = hash_mechanism == CKM_SHA256
    # SHA-1 is the default of OAEP, and the collisions of SHA-1 do not matter there.
    host: hashes.HashAlgorithm = hashes.SHA256() if sha256 else hashes.SHA1()  # nosec B303
    return Oaep(
        mech_oaep(
            CKM_RSA_PKCS_OAEP,
            hash_mech=CKM_SHA256 if sha256 else CKM_SHA_1,
            mgf=CKG_MGF1_SHA256 if sha256 else CKG_MGF1_SHA1,
        ),
        padding.OAEP(mgf=padding.MGF1(algorithm=host), algorithm=host, label=None),
    )


def with_usable_oaep[Made](
    use: Callable[[Oaep], Made], *, asked: object, confirm: bool = True
) -> tuple[Oaep, Made]:
    """What ``use`` gives with SHA-1, or with SHA-256 if the token refuses SHA-1.

    ``confirm`` is False if ``use`` only starts an operation.
    """
    chosen, made = with_usable_size(
        OAEP, CKM_SHA_1, lambda each: use(oaep_with(each)), asked=asked, confirm=confirm
    )
    return oaep_with(chosen), made


def oaep_encrypt(rs: Any, public_key: int, data: bytes) -> tuple[Oaep, bytes]:
    """The parameters that the token takes, and ``data`` encrypted with them."""
    return with_usable_oaep(
        lambda oaep: encrypt_single(
            rs.raw, rs.sh, public_key, CKM_RSA_PKCS_OAEP, data, mech_param=oaep.packed
        ),
        asked=("encryption", len(data), key_size(RSA, public_key)),
    )


def oaep_for(rs: Any, public_key: int) -> Oaep:
    """The parameters for a test that sends ciphertexts which are not meant to open.

    A refusal of the hash function would answer each of them, so one encryption asks first.
    """
    try:
        return oaep_encrypt(rs, public_key, b"\x00")[0]
    except CkrAssertionError as refused:  # only chooses the hash; the test judges what follows
        record_replaced(rs, refused, "an encryption to choose the hash of OAEP", "SHA-1")
        return oaep_with(CKM_SHA_1)


def with_usable_param[Made](
    mechanism: int,
    param: PackedMechanism | None,
    use: Callable[[PackedMechanism | None], Made],
    *,
    asked: object,
) -> tuple[PackedMechanism | None, Made]:
    """``use`` with ``param``, or for CKM_RSA_PKCS_OAEP with the hash that the token takes."""
    if mechanism != CKM_RSA_PKCS_OAEP:
        return param, use(param)
    oaep, made = with_usable_oaep(lambda each: use(each.packed), asked=asked)
    return oaep.packed, made


def oaep_decrypt(rs: Any, private_key: int, ciphertext: bytes, oaep: Oaep) -> bytes:
    """What the token decrypts with the parameters that `oaep_encrypt` found."""
    return decrypt_single(
        rs.raw, rs.sh, private_key, CKM_RSA_PKCS_OAEP, ciphertext, mech_param=oaep.packed
    )
