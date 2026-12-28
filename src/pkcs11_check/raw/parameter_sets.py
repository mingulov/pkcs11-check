"""What the parameter set of a post-quantum key fixes."""

from __future__ import annotations

from .types_std import (
    CKK_ML_DSA,
    CKK_ML_KEM,
    CKK_SLH_DSA,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKP_ML_KEM_512,
    CKP_ML_KEM_768,
    CKP_ML_KEM_1024,
    CKP_SLH_DSA_SHA2_128F,
    CKP_SLH_DSA_SHA2_128S,
    CKP_SLH_DSA_SHA2_192F,
    CKP_SLH_DSA_SHA2_192S,
    CKP_SLH_DSA_SHA2_256F,
    CKP_SLH_DSA_SHA2_256S,
    CKP_SLH_DSA_SHAKE_128F,
    CKP_SLH_DSA_SHAKE_128S,
    CKP_SLH_DSA_SHAKE_192F,
    CKP_SLH_DSA_SHAKE_192S,
    CKP_SLH_DSA_SHAKE_256F,
    CKP_SLH_DSA_SHAKE_256S,
)

#: Bytes of the public key by key type and parameter set (FIPS 203 table 3, FIPS 204 table 2 and
#: FIPS 205 table 2). C_GetMechanismInfo counts these keys so, the private ones as well.
PUBLIC_KEY_BYTES: dict[tuple[int, int], int] = {
    (int(key_type), int(parameter_set)): length
    for key_type, sets in (
        (CKK_ML_KEM, {CKP_ML_KEM_512: 800, CKP_ML_KEM_768: 1184, CKP_ML_KEM_1024: 1568}),
        (CKK_ML_DSA, {CKP_ML_DSA_44: 1312, CKP_ML_DSA_65: 1952, CKP_ML_DSA_87: 2592}),
        (
            CKK_SLH_DSA,
            {
                CKP_SLH_DSA_SHA2_128S: 32,
                CKP_SLH_DSA_SHAKE_128S: 32,
                CKP_SLH_DSA_SHA2_128F: 32,
                CKP_SLH_DSA_SHAKE_128F: 32,
                CKP_SLH_DSA_SHA2_192S: 48,
                CKP_SLH_DSA_SHAKE_192S: 48,
                CKP_SLH_DSA_SHA2_192F: 48,
                CKP_SLH_DSA_SHAKE_192F: 48,
                CKP_SLH_DSA_SHA2_256S: 64,
                CKP_SLH_DSA_SHAKE_256S: 64,
                CKP_SLH_DSA_SHA2_256F: 64,
                CKP_SLH_DSA_SHAKE_256F: 64,
            },
        ),
    )
    for parameter_set, length in sets.items()
}
#: The key types that have such a table.
SIZED_BY_THE_PUBLIC_KEY = frozenset(key_type for key_type, _ in PUBLIC_KEY_BYTES)
