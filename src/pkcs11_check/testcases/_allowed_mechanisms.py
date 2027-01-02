"""Whether a module refused a mechanism because of CKA_ALLOWED_MECHANISMS of the key."""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.recipes import destroy_quietly, encrypt_single, gen_aes_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKA_ENCRYPT, CKR_MECHANISM_INVALID
from pkcs11_check.testcases._block_cipher import BlockCipher
from pkcs11_check.testcases._copy_mutability import POLICY_SHAPED_REFUSE_RVS


def refused_by_the_list(rs: Any, rv: int | None, cipher: BlockCipher) -> bool:
    """Whether ``rv`` of an encryption shows that the key does not allow ``cipher``.

    The standard has "a list of mechanisms allowed to be used with this key" (v3.2, table 26),
    and names no code for another one. CKR_MECHANISM_INVALID says that "an invalid mechanism was
    specified to the cryptographic operation" (5.1.6), which can also be a mechanism that the
    token has for no key. So it counts only if a key without a list can do the same.
    """
    if rv != CKR_MECHANISM_INVALID:
        return rv in POLICY_SHAPED_REFUSE_RVS
    key = 0
    try:
        key = gen_aes_key(rs.raw, rs.sh, 128, attrs={CKA_ENCRYPT: True})
        encrypt_single(
            rs.raw,
            rs.sh,
            key,
            cipher.mechanism,
            bytes(16),
            mech_param=cipher.packed() if cipher.iv else None,
        )
    except CkrAssertionError:
        return False
    finally:
        if key:
            destroy_quietly(rs.raw, rs.sh, key)
    return True
