"""Child side: logins with the configured PINs after a call that got a NULL PIN.

A module can count such a call as a wrong try, and only a good login resets its counter. The
answers also show whether the call changed a PIN. The parent judges them
(``_changed_pin.check_pins_after``). The PINs come in the environment only, as every PIN.
"""

from __future__ import annotations

import ctypes
import os

from pkcs11_check.raw.types_std import (
    CK_TOKEN_INFO,
    CKF_PROTECTED_AUTHENTICATION_PATH,
    CKR_OK,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases._probes.session import ProbeContext

OWN_PIN_ENV = "_P11CHECK_OWN_PIN"
OWN_SO_PIN_ENV = "_P11CHECK_OWN_SO_PIN"


def configured_pin() -> bytes | None:
    pin = os.environ.get(OWN_PIN_ENV)
    return pin.encode() if pin else None


def good_logins(ctx: ProbeContext, *, user: bool = True) -> None:
    """Log in with each PIN that the parent gave, and print what the module answers.

    Without ``user`` only the security officer logs in.
    """
    info = CK_TOKEN_INFO()
    if (
        ctx.raw.C_GetTokenInfo(ctx.slot_id, ctypes.byref(info)) == CKR_OK
        and info.flags & CKF_PROTECTED_AUTHENTICATION_PATH
    ):
        print("logins_done=1", flush=True)  # it would ask for the PIN at its reader
        return
    for name, role, env in (
        ("so_login_after", CKU_SO, OWN_SO_PIN_ENV),
        ("user_login_after", CKU_USER, OWN_PIN_ENV),
    ):
        pin = os.environ.get(env, "").encode()
        if pin and (user or role == CKU_SO):
            ctx.raw.C_Logout(ctx.sh)
            rv = ctx.raw.C_Login(ctx.sh, role, (ctypes.c_ubyte * len(pin))(*pin), len(pin))
            print(f"{name}={int(rv)}", flush=True)
    ctx.raw.C_Logout(ctx.sh)
    print("logins_done=1", flush=True)


__all__ = ["OWN_PIN_ENV", "OWN_SO_PIN_ENV", "configured_pin", "good_logins"]
