"""Judge one step of a signature operation whose key, data and signature are genuine."""

from __future__ import annotations

from typing import Any

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases._capability_claims import claim_refusal_passes

#: A module that takes data only as a whole may give up the operation here and say that there is
#: none. That is a refusal like others, as for C_SignUpdate.
_MAY_NOT_TAKE_PARTS = frozenset(
    {"C_VerifySignatureUpdate", "C_SignMessageBegin", "C_VerifyMessageBegin"}
)


def step_accepted(rs: Any, rv: int, function: str, mechanism: int, what: str) -> bool:
    """Whether ``function`` answered CKR_OK. Every other answer is judged here.

    The refusal of a start goes to the common rule, see `_unjudged_refusal`. After a start the
    module has an active operation, so it contradicts itself if it knows of none. A genuine
    signature that is called invalid is a wrong result. False is the refusal that the standard
    allows for a validation policy: the test has to return.
    """
    if rv == CKR_OK:
        return True
    name = ckm_name(int(mechanism))
    label = f"{name}: {what}"
    if rv == CKR_SIGNATURE_INVALID:
        # Also from C_VerifySignatureInit and Update, which cannot know that yet.
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation=function,
            mechanism=name,
            expected=CKR_OK,
            actual=rv,
            summary=f"{label}: {function} called it invalid",
        )
    if rv == CKR_OPERATION_NOT_INITIALIZED and function not in _MAY_NOT_TAKE_PARTS:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=label,
            operation=function,
            mechanism=name,
            expected=CKR_OK,
            actual=rv,
            summary=f"{label}: {function} returned {ckr_name(rv)}, but the operation was started "
            "and nothing ended it",
        )
    try:
        expect_rv(rv, CKR_OK, operation=function, context=label)
    except CkrAssertionError as exc:
        if function.endswith("Init"):
            raise
        claim_refusal_passes(exc, rs, probe_key=label, operation=function)
    return False
