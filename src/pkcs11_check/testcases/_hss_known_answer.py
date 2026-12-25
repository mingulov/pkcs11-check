"""Judge HSS signatures: published ones, and those that the module makes.

The key of a published signature is imported, so a module that cannot generate one is asked too.
Its CKA_VALUE is the whole key: the numbers of levels and types are inside, and a template must
not give them again (PKCS #11 v3.2, HSS public key objects).
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.classification import fail_as, set_mechanism
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import create_object, destroy_quietly, verify_single
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VERIFY,
    CKF_VERIFY,
    CKK_HSS,
    CKM_HSS,
    CKO_PUBLIC_KEY,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
)
from pkcs11_check.testcases import _verify_signature_operation as verify_signature
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._hss_verify import hss_signature_is_valid
from pkcs11_check.testcases._local_verify import read_value_if_given
from pkcs11_check.testcases._signature_policy import (
    SIGNATURE_REJECT_RVS,
    judge_refused_genuine,
    require_rejected,
    signature_rejected_or_xfail,
)
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
    skip_without_function,
)

#: The functions that check a whole message. CKM_HSS takes no parts with C_VerifyInit.
VERIFY_FUNCTIONS = ("C_Verify", "C_VerifySignature")


def check_hss_signature(
    rs: Any,
    function: str,
    *,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    genuine: bool,
    label: str,
    source: str,
    vector_id: str,
) -> None:
    """Import ``public_key`` and judge what ``function`` says about ``signature``."""
    skip_unless_mechanism(rs, "HSS")
    skip_unless_mechanism_flag(rs, CKM_HSS, int(CKF_VERIFY))
    if function == "C_VerifySignature":
        available = rs.raw.available_function_names()
        for name in (verify_signature.START, function):
            if name not in available:
                skip_without_function(rs, name)
    set_mechanism("HSS", operation=function, expect_success=genuine)
    key = create_object(
        rs.raw,
        rs.sh,
        {
            CKA_CLASS: CKO_PUBLIC_KEY,
            CKA_KEY_TYPE: CKK_HSS,
            CKA_TOKEN: False,
            CKA_VERIFY: True,
            CKA_VALUE: public_key,
        },
    )
    try:
        if function == "C_Verify":
            try:
                verified = verify_single(rs.raw, rs.sh, key, CKM_HSS, message, signature)
            except AssertionError as exc:
                if genuine:
                    judge_refused_genuine(exc, label, source=source, vector_id=vector_id)
                verified = signature_rejected_or_xfail(exc, label)
        else:
            verified = _verify_signature_first(
                rs, key, message, signature, genuine=genuine, label=label, vector_id=vector_id
            )
        if genuine:
            require_verified(
                verified,
                mechanism=CKM_HSS,
                label=label,
                operation=function,
                made_by=source,
                source=source,
                vector_id=vector_id,
            )
        else:
            require_rejected(
                verified,
                what=f"the wrong signature {label}",
                mechanism="CKM_HSS",
                operation=function,
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _verify_signature_first(
    rs: Any,
    key: int,
    message: bytes,
    signature: bytes,
    *,
    genuine: bool,
    label: str,
    vector_id: str,
) -> bool:
    """C_VerifySignatureInit and C_VerifySignature. Every refusal but the two verdicts is judged."""
    step = verify_signature.START
    rv = verify_signature.start(rs.raw, rs.sh, mech_simple(CKM_HSS), key, signature)
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        skip_without_function(rs, step)
    if rv == CKR_OK:
        step = "C_VerifySignature"
        rv = verify_signature.verify(rs.raw, rs.sh, message)
    if rv == CKR_OK:
        return True
    if not genuine:
        classify_negative_rv(
            rv,
            SIGNATURE_REJECT_RVS,
            label=f"CKM_HSS: the wrong signature {label}",
            kind="crypto",
            operation=step,
            mechanism="CKM_HSS",
        )
        return False
    if rv in SIGNATURE_REJECT_RVS:
        return False
    try:
        raise CkrAssertionError(f"{step} returned {ckr_name(rv)}", int(rv), step)
    except CkrAssertionError as exc:
        judge_refused_genuine(exc, label, vector_id=vector_id)


def require_hss_signature(rs: Any, public_key: int, message: bytes, signature: bytes) -> None:
    """Fail unless the host verifies what C_Sign made. C_Verify may share a fault with it."""
    value = read_value_if_given(rs, public_key, label="HSS public key")
    if value is None or hss_signature_is_valid(value, message, signature):
        return
    fail_as(
        "wrong_result",
        kind="crypto",
        label="CKM_HSS: signature checked by the host",
        operation="C_Sign",
        mechanism="CKM_HSS",
        expected="a signature that the public key verifies (RFC 8554)",
        actual=f"{len(signature)} bytes",
        summary="CKM_HSS: the output of C_Sign is no signature of the message by the CKA_VALUE "
        "of the public key",
    )
