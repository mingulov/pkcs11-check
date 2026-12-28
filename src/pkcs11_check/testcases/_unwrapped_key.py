"""An AES key from C_UnwrapKey, for tests about such a key and not about the wrapping."""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.recipes import destroy_quietly, unwrap_key, wrap_key
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_WRAP,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_AES,
    CKO_SECRET_KEY,
)
from pkcs11_check.testcases._genuine_data import valid_key_inside
from pkcs11_check.testcases._usable_sizes import gen_aes_key, sized_like
from pkcs11_check.testcases._wrap_choice import (
    AES_CBC_PAD_WRAP,
    AES_KEY_WRAP,
    AES_KEY_WRAP_KWP,
    wrap_mechanism_or_skip,
)
from pkcs11_check.testcases.conftest import require_operational_aes_keygen


def unwrapped_aes_key(rs: Any, attrs: dict[int, Any]) -> int:
    """Wrap a new AES key and unwrap it with ``attrs``. The handle carries the size: `aes_len`."""
    way = wrap_mechanism_or_skip(
        rs,
        (AES_KEY_WRAP, AES_KEY_WRAP_KWP, AES_CBC_PAD_WRAP),
        instead_of=AES_KEY_WRAP.name,
        flags=(int(CKF_WRAP), int(CKF_UNWRAP)),
    )
    require_operational_aes_keygen(rs)
    made: list[int] = []
    try:
        made.append(gen_aes_key(rs.raw, rs.sh, 256, attrs={CKA_WRAP: True, CKA_UNWRAP: True}))
        exportable = {CKA_EXTRACTABLE: True, CKA_TOKEN: False}
        made.append(gen_aes_key(rs.raw, rs.sh, 256, attrs=exportable))
        blob = wrap_key(rs.raw, rs.sh, made[0], made[1], way.mechanism, mech_param=way.mech_param())
        wanted = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES, **attrs}
        with valid_key_inside(f"CKM_{way.name}: AES key that the module wrapped"):
            key = unwrap_key(
                rs.raw,
                rs.sh,
                made[0],
                blob,
                way.mechanism,
                attrs=wanted,
                mech_param=way.mech_param(),
            )
        return sized_like(made[1], key)
    finally:
        for helper in made:
            destroy_quietly(rs.raw, rs.sh, helper)
