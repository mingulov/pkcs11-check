"""Child side: logins with the configured PINs around a call that got a NULL argument.

A module can count such a call as a wrong try, and only a good login resets its counter. The
answers also show whether the call changed a PIN. The parent judges them
(``_changed_pin.check_pins_after``). The PINs come in the environment only, as every PIN.
"""

from __future__ import annotations

import ctypes
import os

from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import (
    CK_TOKEN_INFO,
    CKF_PROTECTED_AUTHENTICATION_PATH,
    CKF_SO_PIN_COUNT_LOW,
    CKF_SO_PIN_FINAL_TRY,
    CKF_SO_PIN_LOCKED,
    CKF_USER_PIN_COUNT_LOW,
    CKF_USER_PIN_FINAL_TRY,
    CKF_USER_PIN_LOCKED,
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_PIN_EXPIRED,
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_LOCKED,
    CKR_PIN_TOO_WEAK,
    CKR_SESSION_READ_ONLY,
    CKR_TOKEN_NOT_INITIALIZED,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_PIN_NOT_INITIALIZED,
    CKR_USER_TYPE_INVALID,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases._probes.session import ProbeContext

_FEW_OF_THE_USER = CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY | CKF_USER_PIN_LOCKED
_FEW_OF_THE_OFFICER = CKF_SO_PIN_COUNT_LOW | CKF_SO_PIN_FINAL_TRY | CKF_SO_PIN_LOCKED

OWN_PIN_ENV = "_P11CHECK_OWN_PIN"
OWN_SO_PIN_ENV = "_P11CHECK_OWN_SO_PIN"

#: Answers to a login that say something about the PIN, not about the module.
PIN_REFUSED = (
    CKR_PIN_EXPIRED,
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_LOCKED,
    CKR_USER_PIN_NOT_INITIALIZED,
)

#: A token may refuse a PIN that it had before, or one that its rules do not allow.
PIN_POLICY = (
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_TOO_WEAK,
)
#: With one of these answers to C_SetPIN or C_InitPIN the PIN is the one before.
PIN_NOT_CHANGED = (
    *PIN_POLICY,
    CKR_PIN_INCORRECT,
    CKR_PIN_LOCKED,
    CKR_SESSION_READ_ONLY,
    CKR_TOKEN_NOT_INITIALIZED,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_NOT_LOGGED_IN,
)


def configured_pin(env: str = OWN_PIN_ENV) -> bytes | None:
    pin = os.environ.get(env)
    return pin.encode() if pin else None


def has_pin_reader(ctx: ProbeContext) -> bool:
    """Whether the token takes PINs at its own reader: it would ask somebody for each one."""
    info = CK_TOKEN_INFO()
    return ctx.raw.C_GetTokenInfo(ctx.slot_id, ctypes.byref(info)) == CKR_OK and bool(
        info.flags & CKF_PROTECTED_AUTHENTICATION_PATH
    )


def has_tries(ctx: ProbeContext, *, officer: bool) -> bool:
    """Whether the user, or the security officer, has all tries left for the PIN.

    Asked before a call that a module can count as a wrong try. If not, or if the token does not
    say it, the parent gets the answer of C_GetTokenInfo, and the probe must end here.
    """
    info = CK_TOKEN_INFO()
    rv = int(ctx.raw.C_GetTokenInfo(ctx.slot_id, ctypes.byref(info)))
    if rv == CKR_OK and not info.flags & (_FEW_OF_THE_OFFICER if officer else _FEW_OF_THE_USER):
        return True
    print(f"flags_rv={rv}")
    print("logins_done=1", flush=True)
    return False


def _login(ctx: ProbeContext, role: int, pin: bytes) -> int:
    return int(ctx.raw.C_Login(ctx.sh, role, (ctypes.c_ubyte * len(pin))(*pin), len(pin)))


def log_in_officer(ctx: ProbeContext) -> int | None:
    """Log in with the configured SO PIN, for a call that needs it, and return the answer.

    None at a token that takes PINs at its own reader. The parent is told why there is no login:
    that, a refused PIN, which must not be sent again, or a token without a security officer.
    Another refusal is raised, and the common rule judges it.
    """
    pin = configured_pin(OWN_SO_PIN_ENV)
    assert pin is not None, "the parent needs a configured SO PIN"
    if has_pin_reader(ctx):
        print("pin_reader=1", flush=True)
        return None
    rv = _login(ctx, CKU_SO, pin)
    if rv in PIN_REFUSED or rv == CKR_USER_TYPE_INVALID:
        print(f"officer_login={rv}", flush=True)
    else:
        expect_rv(rv, CKR_OK)
    return rv


def give_user_pin_back(ctx: ProbeContext, *, officer: bool) -> bool:
    """Set the configured user PIN again after a call that took it away.

    ``officer``: the security officer is logged in. The logins after this show if it worked.
    False if the officer cannot log in: that ends the probe.
    """
    pin, so_pin = configured_pin(), configured_pin(OWN_SO_PIN_ENV)
    if pin is None or so_pin is None:
        return True
    if not officer and (rv := _login(ctx, CKU_SO, so_pin)) != CKR_OK:
        print(f"so_login_after={rv}")
        print("logins_done=1", flush=True)
        return False
    ctx.raw.C_InitPIN(ctx.sh, (ctypes.c_ubyte * len(pin))(*pin), len(pin))
    return True


def good_logins(ctx: ProbeContext, *, user: bool = True, officer: bool = True) -> None:
    """Log in with each PIN that the parent gave, and print what the module answers.

    Without ``user`` or ``officer`` that one does not log in.
    """
    if has_pin_reader(ctx):
        print("logins_done=1", flush=True)
        return
    for name, role, env, wanted in (
        ("so_login_after", CKU_SO, OWN_SO_PIN_ENV, officer),
        ("user_login_after", CKU_USER, OWN_PIN_ENV, user),
    ):
        pin = configured_pin(env)
        if pin and wanted:
            ctx.raw.C_Logout(ctx.sh)
            print(f"{name}={_login(ctx, role, pin)}", flush=True)
    ctx.raw.C_Logout(ctx.sh)
    print("logins_done=1", flush=True)


__all__ = [
    "OWN_PIN_ENV",
    "OWN_SO_PIN_ENV",
    "PIN_NOT_CHANGED",
    "PIN_POLICY",
    "PIN_REFUSED",
    "configured_pin",
    "give_user_pin_back",
    "good_logins",
    "has_pin_reader",
    "has_tries",
    "log_in_officer",
]
