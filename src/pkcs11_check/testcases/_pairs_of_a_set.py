"""One key pair with a given parameter set, to see whether the token has the set."""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw import types_std
from pkcs11_check.raw.draft33 import CKM_COMP_SIG_KEY_PAIR_GEN
from pkcs11_check.raw.pack import attr_ulong
from pkcs11_check.raw.recipes import destroy_quietly, gen_keypair
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECAPSULATE,
    CKA_ENCAPSULATE,
    CKA_PARAMETER_SET,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKM,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_SLH_DSA_KEY_PAIR_GEN,
)


def _named(prefix: str) -> dict[int, str]:
    names = [name for name in dir(types_std) if name.startswith(prefix)]
    return {int(getattr(types_std, name)): name for name in names}


#: The mechanisms of the standard that make keys of a parameter set: the sets with their names.
SETS: dict[CKM, dict[int, str]] = {
    CKM_ML_DSA_KEY_PAIR_GEN: _named("CKP_ML_DSA_"),
    CKM_ML_KEM_KEY_PAIR_GEN: _named("CKP_ML_KEM_"),
    CKM_SLH_DSA_KEY_PAIR_GEN: _named("CKP_SLH_DSA_"),
}
_OF_SIGNATURES = (CKM_ML_DSA_KEY_PAIR_GEN, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_COMP_SIG_KEY_PAIR_GEN)


def refusal_of_a_set(rs: Any, mechanism: int, number: int) -> CkrAssertionError | None:
    """The error if the token does not make a key pair of this set."""
    signs = mechanism in _OF_SIGNATURES
    public, private = (CKA_VERIFY, CKA_SIGN) if signs else (CKA_ENCAPSULATE, CKA_DECAPSULATE)
    try:
        pair = gen_keypair(
            *(rs.raw, rs.sh, mechanism),
            pub_base=[attr_ulong(CKA_PARAMETER_SET, number)],
            priv_base=[],
            public_attrs={CKA_TOKEN: False, public: True},
            private_attrs={CKA_TOKEN: False, private: True},
            pub_skip={CKA_PARAMETER_SET},
        )
    except CkrAssertionError as exc:
        return exc
    for handle in pair:
        destroy_quietly(rs.raw, rs.sh, handle)
    return None
