"""For which mechanisms the two key sizes of C_GetMechanismInfo mean something.

PKCS#11 v3.2 section 3.5: "For some mechanisms, the ulMinKeySize and ulMaxKeySize fields have
meaningless values." No relation between the two is required then. They are still outputs to be
written.
"""

from __future__ import annotations

from pkcs11_check.raw.types_std import (
    CKF_DIGEST,
    CKM_DES3_CMAC,
    CKM_DES3_CMAC_GENERAL,
    CKM_GOST28147,
    CKM_GOST28147_ECB,
    CKM_GOST28147_KEY_GEN,
    CKM_GOST28147_KEY_WRAP,
    CKM_GOST28147_MAC,
    CKM_GOSTR3410,
    CKM_GOSTR3410_KEY_PAIR_GEN,
    CKM_GOSTR3410_KEY_WRAP,
    CKM_GOSTR3410_WITH_GOSTR3411,
    CKM_GOSTR3411,
    CKM_GOSTR3411_HMAC,
    CKM_HSS,
    CKM_HSS_KEY_PAIR_GEN,
    CKM_VENDOR_DEFINED,
    CKM_XMSS,
    CKM_XMSS_KEY_PAIR_GEN,
    CKM_XMSSMT,
    CKM_XMSSMT_KEY_PAIR_GEN,
)
from pkcs11_check.testcases.mechanism_registry import get_config

# The text of each of these mechanisms says that it does not use the two fields.
_KEY_SIZES_UNUSED = frozenset(
    int(mech)
    for mech in (
        CKM_DES3_CMAC,
        CKM_DES3_CMAC_GENERAL,
        CKM_GOST28147_KEY_GEN,
        CKM_GOST28147_ECB,
        CKM_GOST28147,
        CKM_GOST28147_MAC,
        CKM_GOST28147_KEY_WRAP,
        CKM_GOSTR3410_KEY_PAIR_GEN,
        CKM_GOSTR3410,
        CKM_GOSTR3410_WITH_GOSTR3411,
        CKM_GOSTR3410_KEY_WRAP,
        CKM_GOSTR3411,
        CKM_GOSTR3411_HMAC,
        CKM_HSS_KEY_PAIR_GEN,
        CKM_HSS,
        CKM_XMSS_KEY_PAIR_GEN,
        CKM_XMSSMT_KEY_PAIR_GEN,
        CKM_XMSS,
        CKM_XMSSMT,
    )
)


def uses_key_sizes(mechanism: int, max_key_size: int) -> bool:
    """Whether the two sizes mean anything.

    A digest has no key. A vendor mechanism with maximum 0 has no sizes.
    """
    if mechanism >= CKM_VENDOR_DEFINED:
        return max_key_size != 0
    config = get_config(mechanism)
    if config is not None and config.key_type is None and config.expected_flags == CKF_DIGEST:
        return False
    return mechanism not in _KEY_SIZES_UNUSED


def sizes_contradict(mechanism: int, low: int, high: int) -> bool:
    """Whether the smallest key size is above the largest one, and that is a fault.

    "For some mechanisms, the ulMinKeySize and ulMaxKeySize fields have meaningless values"
    (PKCS#11 v3.2, CK_MECHANISM_INFO). For a vendor mechanism only the vendor knows, so
    `test_vendor_extensions` tells such sizes without a verdict.
    """
    return low > high and mechanism < CKM_VENDOR_DEFINED and uses_key_sizes(mechanism, high)
