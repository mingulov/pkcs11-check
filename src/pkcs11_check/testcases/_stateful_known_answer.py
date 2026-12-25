"""Judge signatures of HSS, XMSS and XMSS^MT: published ones, and those that the module makes.

The key of a published signature is imported, so a module that cannot generate one is asked too.
CKA_VALUE is the whole public key. The numbers of levels and types of an HSS key are inside, and
a template must not give them again; the parameter set of the other two is an attribute as well
(PKCS #11 v3.2, HSS public key objects, XMSS public key objects).
"""

from __future__ import annotations

from contextlib import nullcontext
from typing import Any, NamedTuple

from pkcs11_check.classification import fail_as, set_mechanism
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import create_object, destroy_quietly, verify_single
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VERIFY,
    CKF_VERIFY,
    CKK_HSS,
    CKK_XMSS,
    CKK_XMSSMT,
    CKM_HSS,
    CKM_XMSS,
    CKM_XMSSMT,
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
    vendor_code_xfails,
)
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
    skip_without_function,
)

#: The functions that check a whole message. After C_VerifyInit these schemes take no parts.
VERIFY_FUNCTIONS = ("C_Verify", "C_VerifySignature")


class Scheme(NamedTuple):
    name: str
    mechanism: int
    key_type: int

    @property
    def mechanism_name(self) -> str:
        return f"CKM_{self.name}"


HSS = Scheme("HSS", int(CKM_HSS), int(CKK_HSS))
SCHEMES = {
    scheme.name: scheme
    for scheme in (
        HSS,
        Scheme("XMSS", int(CKM_XMSS), int(CKK_XMSS)),
        Scheme("XMSSMT", int(CKM_XMSSMT), int(CKK_XMSSMT)),
    )
}


def check_published_signature(
    rs: Any,
    function: str,
    *,
    scheme: Scheme,
    parameter_set: int | None = None,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    genuine: bool,
    label: str,
    source: str,
    vector_id: str,
) -> None:
    """Import ``public_key`` and judge what ``function`` says about ``signature``."""
    skip_unless_mechanism(rs, scheme.name)
    skip_unless_mechanism_flag(rs, scheme.mechanism, int(CKF_VERIFY))
    if function == "C_VerifySignature":
        available = rs.raw.available_function_names()
        for name in (verify_signature.START, function):
            if name not in available:
                skip_without_function(rs, name)
    set_mechanism(scheme.name, operation=function, expect_success=genuine)
    key = create_object(
        rs.raw,
        rs.sh,
        {
            CKA_CLASS: CKO_PUBLIC_KEY,
            CKA_KEY_TYPE: scheme.key_type,
            CKA_TOKEN: False,
            CKA_VERIFY: True,
            CKA_VALUE: public_key,
            **({} if parameter_set is None else {CKA_PARAMETER_SET: parameter_set}),
        },
    )
    try:
        if function == "C_Verify":
            try:
                verified = verify_single(rs.raw, rs.sh, key, scheme.mechanism, message, signature)
            except AssertionError as exc:
                if genuine:
                    judge_refused_genuine(exc, label, source=source, vector_id=vector_id)
                verified = signature_rejected_or_xfail(exc, label)
        else:
            with nullcontext() if genuine else vendor_code_xfails(label, mechanism=scheme.name):
                verified = _verify_signature_first(
                    rs,
                    scheme,
                    key,
                    message,
                    signature,
                    genuine=genuine,
                    label=label,
                    vector_id=vector_id,
                )
        if genuine:
            require_verified(
                verified,
                mechanism=scheme.mechanism,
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
                mechanism=scheme.mechanism_name,
                operation=function,
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _verify_signature_first(
    rs: Any,
    scheme: Scheme,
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
    rv = verify_signature.start(rs.raw, rs.sh, mech_simple(scheme.mechanism), key, signature)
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
            label=f"{scheme.mechanism_name}: the wrong signature {label}",
            kind="crypto",
            operation=step,
            mechanism=scheme.mechanism_name,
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
