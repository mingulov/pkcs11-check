"""Skip a test when the module does not offer the mechanism it is about.

The decision reads only what the module states: its mechanism list and the flags of
C_GetMechanismInfo. How a refused call is judged belongs to the classification helpers.
The marker ``needs_mechanism`` is something else: the plugin reads it before the setup.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check.raw.api import mechanism_flag_name
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_DECAPSULATE,
    CKF_DECRYPT,
    CKF_DERIVE,
    CKF_DIGEST,
    CKF_ENCAPSULATE,
    CKF_ENCRYPT,
    CKF_GENERATE,
    CKF_GENERATE_KEY_PAIR,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKF_SIGN,
    CKF_SIGN_RECOVER,
    CKF_UNWRAP,
    CKF_VERIFY,
    CKF_VERIFY_RECOVER,
    CKF_WRAP,
)
from pkcs11_check.testcases._side_question import note_fault
from pkcs11_check.testcases.mechanism_catalog import MechEntry

#: The flag of C_GetMechanismInfo by which a token offers a mechanism for each function. The
#: standard names none for C_DigestXofInit, so nothing is known about that one.
FLAG_OF_FUNCTION: dict[str, int] = {
    "C_EncryptInit": int(CKF_ENCRYPT),
    "C_DecryptInit": int(CKF_DECRYPT),
    "C_DigestInit": int(CKF_DIGEST),
    "C_SignInit": int(CKF_SIGN),
    "C_SignRecoverInit": int(CKF_SIGN_RECOVER),
    "C_VerifyInit": int(CKF_VERIFY),
    "C_VerifySignatureInit": int(CKF_VERIFY),
    "C_VerifyRecoverInit": int(CKF_VERIFY_RECOVER),
    "C_GenerateKey": int(CKF_GENERATE),
    "C_GenerateKeyPair": int(CKF_GENERATE_KEY_PAIR),
    "C_WrapKey": int(CKF_WRAP),
    "C_WrapKeyAuthenticated": int(CKF_WRAP),
    "C_UnwrapKey": int(CKF_UNWRAP),
    "C_UnwrapKeyAuthenticated": int(CKF_UNWRAP),
    "C_DeriveKey": int(CKF_DERIVE),
    "C_EncapsulateKey": int(CKF_ENCAPSULATE),
    "C_DecapsulateKey": int(CKF_DECAPSULATE),
    "C_MessageEncryptInit": int(CKF_MESSAGE_ENCRYPT),
    "C_MessageDecryptInit": int(CKF_MESSAGE_DECRYPT),
    "C_MessageSignInit": int(CKF_MESSAGE_SIGN),
    "C_MessageVerifyInit": int(CKF_MESSAGE_VERIFY),
    # Of the draft of PKCS#11 3.3: start and operation in one call.
    "C_EncryptAtomic": int(CKF_ENCRYPT),
    "C_DecryptAtomic": int(CKF_DECRYPT),
    "C_DigestAtomic": int(CKF_DIGEST),
    "C_SignAtomic": int(CKF_SIGN),
    "C_SignRecoverAtomic": int(CKF_SIGN_RECOVER),
    "C_VerifyAtomic": int(CKF_VERIFY),
}


def flag_is_set(rs: Any, mechanism: int, flag: int) -> bool | None:
    """Whether the token of ``rs`` sets ``flag`` for ``mechanism``; None if it does not say.

    Without C_GetMechanismInfo, or with an error from it, nothing is known. A fault of the
    module is recorded.
    """
    try:
        return bool(rs.has_mechanism_flag(int(mechanism), int(flag)))
    except (AttributeError, CkrAssertionError, NotImplementedError) as exc:
        note_fault(getattr(exc, "rv", None), "C_GetMechanismInfo", "for the flags of a mechanism")
        return None


def needs_mechanism(name: str) -> Callable[[Any], Any]:
    """Decorator that skips the test if the mechanism is not supported."""

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            rs = kwargs.get("p11_raw_session")
            if rs is not None and not rs.has_mechanism(name):
                pytest.skip(f"{name} not supported")
            return func(*args, **kwargs)

        return wrapper

    return decorator


def skip_unless_mechanism(rs: Any, name: str) -> None:
    if not rs.has_mechanism(name):
        pytest.skip(f"{name} not supported")


def skip_unless_mechanism_flag(
    rs: Any,
    mechanism: str | int,
    flag: int,
    *,
    on_missing_flag: Callable[[str, int, int], None] | None = None,
) -> None:
    """Skip the test unless *mechanism* advertises *flag* in C_GetMechanismInfo.

    A missing operation flag is the module declaring it does not expose that
    operation for that mechanism -- a genuine capability absence, the one
    sanctioned skip category. The metadata deviation itself is recorded once by
    test_mech_flags.py::test_expected_flags_present.
    """
    if rs.has_mechanism_flag(mechanism, flag):
        return
    from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

    name = (
        MECHANISM_NAMES.get(int(mechanism), str(mechanism))
        if isinstance(mechanism, int)
        else mechanism
    )
    if on_missing_flag is not None and isinstance(mechanism, int):
        on_missing_flag(name, int(mechanism), flag)
    pytest.skip(f"Mechanism {name} lacks required capability {mechanism_flag_name(flag)}")


def skip_otp(entry: MechEntry) -> None:
    """C_Sign gives a structure with the one-time password in it, and data is not signed."""
    recipe = entry.config.param_recipe if entry.config is not None else None
    if recipe is not None and recipe.style == "otp":
        pytest.skip(f"{entry.mech_name}: one-time passwords have their own tests (test_otp.py)")
