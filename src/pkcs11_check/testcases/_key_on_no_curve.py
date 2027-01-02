"""One use of an EC public key that a module took although its curve does not exist."""

from __future__ import annotations

from typing import Any

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import to_ubyte_buf
from pkcs11_check.raw.rv import ckr_name, is_undefined_ckr
from pkcs11_check.raw.types_std import CKM_ECDSA, CKR_OK
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases.conftest import ec_public_key_binding_defect

ECDSA_DIGEST = bytes(range(1, 33))


def verify_ecdsa(rs: Any, key: int, signature: bytes) -> tuple[int, int]:
    """Return (C_VerifyInit rv, C_Verify rv); C_Verify is CKR_OK only if it ran and passed."""
    mech = mech_simple(CKM_ECDSA)
    init = int(rs.raw.C_VerifyInit(rs.sh, mech.byref(), key))
    if init != CKR_OK:
        return init, init
    data, sig = to_ubyte_buf(ECDSA_DIGEST), to_ubyte_buf(signature)
    return init, int(rs.raw.C_Verify(rs.sh, data, len(ECDSA_DIGEST), sig, len(signature)))


def use_key_on_no_curve(rs: Any, key: int, params: bytes, *, label: str) -> str:
    """Verify a made-up signature with *key* and tell what happened.

    A module that names another curve than the *params* of the template has bound the key to it:
    that is a failure. A module that stores the key without a look at the curve has no group for
    it, and may crash in its first C_VerifyInit. That is found only by using the key. A refusal,
    with a code of the vendor too, ends in the text: that the module took the key is still to be
    judged.
    """
    if defect := ec_public_key_binding_defect(rs, key, params):
        fail_as(
            "self_contradiction",
            kind="crypto",
            label=f"{label}: the module took the key, and {defect}",
            operation="C_CreateObject",
        )
    if not rs.has_mechanism("ECDSA"):
        return "not used: no CKM_ECDSA"
    init, verified = verify_ecdsa(rs, key, bytes([1]) * 64)
    function = "C_VerifyInit" if init != CKR_OK else "C_Verify"
    if verified == CKR_OK:
        fail_as(
            "accepted_invalid",
            kind="crypto",
            label=f"{label}: the imported key verified a made-up signature",
            operation=function,
            mechanism="CKM_ECDSA",
            actual=verified,
        )
    if is_undefined_ckr(verified):
        classify_rv_validity_or_none(verified, label=f"{label}: first use", operation=function)
    return f"{function} then gave {ckr_name(verified)}"
