"""A key of another type, and a key without the permission, for the mechanisms of a key pair.

The registry tests for a wrong key type and for a missing permission make a secret key. Here is
the same for RSA, EC, DSA, DH and the post-quantum mechanisms, for every function that takes one
half of a pair.

The operation goes to its end, because a module may look at the key only there. What counts is
the effect: a signature with the wrong key is a failure, and a late refusal is an expected one.
A refusal shows something only if the module takes the right key, which is asked once for each
function and mechanism.
"""

from __future__ import annotations

import contextlib
import functools
import inspect
from collections.abc import Callable, Mapping
from ctypes import byref, c_ubyte
from typing import Any, NamedTuple

import pytest

from pkcs11_check.classification import raise_for_record
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import (
    PackedMechanism,
    _mech_struct,
    _pack_bytes,
    attr_bytes,
    mech_bytes,
    mech_simple,
)
from pkcs11_check.raw.pack_mechanisms import mech_ecdh, mech_ecdh_aes_kw, mech_rsa_aes_key_wrap
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    told_attribute,
    unwrap_key,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CK_X9_42_DH1_DERIVE_PARAMS,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKD_NULL,
    CKD_SHA256_KDF,
    CKK_AES,
    CKK_EC,
    CKK_GENERIC_SECRET,
    CKM_DH_PKCS_DERIVE,
    CKM_EC_EDWARDS_KEY_PAIR_GEN,
    CKM_ECDH_AES_KEY_WRAP,
    CKM_ECDH_COF_AES_KEY_WRAP,
    CKM_ECDH_X_AES_KEY_WRAP,
    CKM_PUB_KEY_FROM_PRIV_KEY,
    CKM_RSA_AES_KEY_WRAP,
    CKM_X9_42_DH_DERIVE,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases._dh_fixture import GROUP14_BOB_PUBLIC
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._key_pairs import KeyUse, gen_nist_keypair
from pkcs11_check.testcases._mechanism_requirements import FLAG_OF_FUNCTION
from pkcs11_check.testcases._message_operation import end_message, start_message
from pkcs11_check.testcases._well_formed import (
    EC_PUBLIC_KEY,
    judge_valid_start,
    require_mechanism,
)
from pkcs11_check.testcases._wrap_call import wrap_key_rv
from pkcs11_check.testcases._x942_positive_fixture import X942_APPENDIX_A3_BOB
from pkcs11_check.testcases.conftest import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    classify_policy_enforcement,
    gen_aes_key_or_xfail,
    has_function,
    negative_rv_record,
    skip_without_function,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    gen_keypair_for_mech,
    make_mech_param_or_skip,
)


class _Use(NamedTuple):
    """The pair that a function needs, and which half of it: 0 is the public key."""

    needs: KeyUse
    half: int
    wrong_type: int = int(CKR_KEY_TYPE_INCONSISTENT)
    #: The function that does the work after this one, and the one that ends a message operation.
    then: str = ""
    final: str = ""

    @property
    def permission(self) -> int:
        return int(self.needs.value[self.half][0])


_USES = {
    "C_SignInit": _Use(KeyUse.SIGN, 1, then="C_Sign"),
    "C_VerifyInit": _Use(KeyUse.SIGN, 0, then="C_Verify"),
    "C_SignRecoverInit": _Use(KeyUse.RECOVER, 1, then="C_SignRecover"),
    "C_VerifyRecoverInit": _Use(KeyUse.RECOVER, 0, then="C_VerifyRecover"),
    "C_EncryptInit": _Use(KeyUse.DECRYPT, 0, then="C_Encrypt"),
    "C_DecryptInit": _Use(KeyUse.DECRYPT, 1, then="C_Decrypt"),
    "C_MessageSignInit": _Use(
        KeyUse.SIGN, 1, then="C_SignMessage", final="C_MessageSignFinal"
    ),
    "C_MessageVerifyInit": _Use(
        KeyUse.SIGN, 0, then="C_VerifyMessage", final="C_MessageVerifyFinal"
    ),
    "C_MessageEncryptInit": _Use(
        KeyUse.DECRYPT, 0, then="C_EncryptMessage", final="C_MessageEncryptFinal"
    ),
    "C_MessageDecryptInit": _Use(
        KeyUse.DECRYPT, 1, then="C_DecryptMessage", final="C_MessageDecryptFinal"
    ),
    "C_WrapKey": _Use(KeyUse.WRAP, 0, int(CKR_WRAPPING_KEY_TYPE_INCONSISTENT)),
    "C_UnwrapKey": _Use(KeyUse.WRAP, 1, int(CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT)),
    "C_DeriveKey": _Use(KeyUse.DERIVE, 1),
}
#: What makes the input of these functions, with the other half of the pair.
_MADE_BY = {
    "C_VerifyInit": "C_SignInit",
    "C_MessageVerifyInit": "C_SignInit",
    "C_VerifyRecoverInit": "C_SignRecoverInit",
    "C_DecryptInit": "C_EncryptInit",
    "C_MessageDecryptInit": "C_EncryptInit",
}

_SECRET_STYLES = frozenset({"symmetric", "fixed_length", "generic"})
#: Enough for every signature: one of SLH-DSA has up to 49856 bytes.
_ROOM = 50_000
_WRAPPED_KEY = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES, CKA_TOKEN: False}

DERIVED_SECRET: dict[int, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_GENERIC_SECRET,
    CKA_VALUE_LEN: 16,
    CKA_DERIVE: True,
    CKA_TOKEN: False,
    CKA_EXTRACTABLE: True,
    CKA_SENSITIVE: False,
}
_DERIVED_PUBLIC = {CKA_CLASS: CKO_PUBLIC_KEY, CKA_KEY_TYPE: CKK_EC, CKA_TOKEN: False}


def claim_false_or_xfail(rs: Any, key: int, flag: int, label: str) -> None:
    """Go on if the module says that the permission is false, or does not tell it."""
    value = attr_or_record(
        {flag: told_attribute(rs.raw, rs.sh, key, flag)},
        flag,
        inherit_mechanism=False,
        label=label,
        reason="honest_deviation",
        kind="metadata",
    )
    if value is not MISSING_ATTRIBUTE and value is not False:
        classify_policy_enforcement(claimed=False, violated=False, label=label)
