"""Probe: NULL pointer + non-zero length crash probes for PKCS#11 data operations.

Ports the f-string child-script bodies from security/test_ffi_null_pointer.py into
dispatchable probe functions.  Output protocol lines are byte-identical to the
originals so the parent classifiers require no changes.

All probes run at Level.LOGIN.  Parent passes ``pin=None`` for no-login probes
(login_null_pin, init_pin_null, set_pin_*, init_token_*) so no auto-login occurs before the
explicit C_Login / token-management call. The logins of ``_good_logins`` follow that call.

Dispatch on ``params.extra["which"]``:

NULL data in multi-part Update operations:
  ``"update_encrypt"``   -- C_EncryptInit + C_EncryptUpdate(data=NULL, len=32)
  ``"update_decrypt"``   -- C_DecryptInit + C_DecryptUpdate(data=NULL, len=32)
  ``"update_sign"``      -- C_SignInit + C_SignUpdate(data=NULL, len=32)
  ``"update_verify"``    -- C_VerifyInit + C_VerifyUpdate(data=NULL, len=32)
  ``"update_digest"``    -- C_DigestInit + C_DigestUpdate(data=NULL, len=32)

NULL output buffer in Final operations:
  ``"final_encrypt"``    -- C_EncryptInit + C_EncryptUpdate + C_EncryptFinal(out=NULL)
  ``"final_decrypt"``    -- C_DecryptInit + C_DecryptUpdate + C_DecryptFinal(out=NULL)
  ``"final_sign"``       -- C_SignInit + C_SignUpdate + C_SignFinal(out=NULL)
  ``"final_digest"``     -- C_DigestInit + C_DigestUpdate + C_DigestFinal(out=NULL)

NULL buffer in random operations:
  ``"seed_random"``      -- C_SeedRandom(data=NULL, len=32)
  ``"generate_random"``  -- C_GenerateRandom(buf=NULL, len=32)

NULL PIN / state / wrapped-key:
  ``"login_null_pin"``           -- C_Login(CKU_USER, pin=NULL, len=8); parent passes pin=None
  ``"init_pin_null"``            -- C_InitPIN(pin=NULL, len=8) as SO; parent passes pin=None
  ``"set_pin_null_old_pin"``     -- C_SetPIN(old=NULL, old_len=8, new=configured PIN)
  ``"set_pin_null_new_pin"``     -- C_SetPIN(old=configured PIN, new=NULL, new_len=8)
  ``"set_operation_state_null"`` -- C_SetOperationState(state=NULL, len=32)
  ``"unwrap_key_null_data"``     -- C_UnwrapKey(wrapped=NULL, wrapped_len=32)

HMAC-General NULL mechanism parameter:
  ``"hmac_general_null_param"``  -- C_SignInit(CKM_SHA256_HMAC_GENERAL, pParam=NULL, len=8)

NULL data in one-shot operations:
  ``"oneshot_encrypt"``  -- C_EncryptInit + C_Encrypt(data=NULL, len=32)
  ``"oneshot_decrypt"``  -- C_DecryptInit + C_Decrypt(data=NULL, len=32)
  ``"oneshot_sign"``     -- C_SignInit + C_Sign(data=NULL, len=32)
  ``"oneshot_verify"``   -- C_VerifyInit + C_Verify(data=NULL, len=32)
  ``"oneshot_digest"``   -- C_DigestInit + C_Digest(data=NULL, len=32)

v3.0 Message API NULL plaintext/ciphertext:
  ``"encrypt_message_null_plaintext"``  -- C_EncryptMessage(plaintext=NULL, len=32)
  ``"decrypt_message_null_ciphertext"`` -- C_DecryptMessage(ciphertext=NULL, len=32)

v3.2 KEM NULL ciphertext:
  ``"decapsulate_key_null_ciphertext"`` -- C_DecapsulateKey(ct=NULL, ct_len=1088)

NULL PIN / label in C_InitToken:
  ``"init_token_null_pin"``   -- C_InitToken(pin=NULL, pin_len=8, label=valid)
  ``"init_token_null_label"`` -- C_InitToken(pin=the SO PIN, label=NULL)
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from typing import Any

from pkcs11_check.raw.bootstrap import open_session
from pkcs11_check.raw.pack import mech_simple, template_from_dict
from pkcs11_check.raw.recipes import destroy_quietly, import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_GCM_MESSAGE_PARAMS,
    CK_MECHANISM,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CK_UTF8CHAR_PTR,
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VERIFY,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKG_GENERATE,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_AES_CBC,
    CKM_AES_GCM,
    CKM_ML_KEM,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA256_HMAC_GENERAL,
    CKO_SECRET_KEY,
    CKR_OK,
    CKR_USER_TYPE_INVALID,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases._block_cipher import probe_block_cipher
from pkcs11_check.testcases._generated_key import probe_secret_key_or_generate
from pkcs11_check.testcases._probe_key import SECRET_KEY, probe_ml_kem_keys
from pkcs11_check.testcases._probes._good_logins import (
    OWN_SO_PIN_ENV,
    PIN_REFUSED,
    configured_pin,
    give_user_pin_back,
    good_logins,
    has_pin_reader,
    has_tries,
    log_in_officer,
)
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main, replace_session
from pkcs11_check.testcases._usable_sizes import gen_aes_key, ml_kem_ciphertext_len


def tell_pin_path(ctx: ProbeContext, rv: int) -> None:
    """After a PIN call accepted a NULL PIN: tell the parent if the token asks for PINs itself.

    With a protected authentication path a NULL PIN is the documented request.
    """
    if rv == CKR_OK and ctx.slot_id is not None:
        print(f"protected_path={int(has_pin_reader(ctx))}")


# ---------------------------------------------------------------------------
# NULL data pointer in multi-part Update operations
# ---------------------------------------------------------------------------


def _run_update_encrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_EncryptInit + C_EncryptUpdate(data=NULL, len=32) via AES-CBC."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    key = gen_aes_key(raw, sh, 256)
    try:
        iv = (ctypes.c_ubyte * 16)(*range(16))
        mech = CK_MECHANISM()
        mech.mechanism = CKM_AES_CBC
        mech.pParameter = ctypes.cast(ctypes.pointer(iv), ctypes.c_void_p)
        mech.ulParameterLen = 16
        rv = raw.C_EncryptInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            out_len = CK_ULONG(256)
            out_buf = (ctypes.c_ubyte * 256)()
            rv2 = raw.C_EncryptUpdate(sh, None, 32, out_buf, ctypes.byref(out_len))
            print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_update_decrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_DecryptInit + C_DecryptUpdate(data=NULL, len=32) via AES-CBC."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    key = gen_aes_key(raw, sh, 256)
    try:
        iv = (ctypes.c_ubyte * 16)(*range(16))
        mech = CK_MECHANISM()
        mech.mechanism = CKM_AES_CBC
        mech.pParameter = ctypes.cast(ctypes.pointer(iv), ctypes.c_void_p)
        mech.ulParameterLen = 16
        rv = raw.C_DecryptInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            out_len = CK_ULONG(256)
            out_buf = (ctypes.c_ubyte * 256)()
            rv2 = raw.C_DecryptUpdate(sh, None, 32, out_buf, ctypes.byref(out_len))
            print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_update_sign(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_SignInit + C_SignUpdate(data=NULL, len=32) via SHA256-HMAC."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    attrs = {CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False}
    key = probe_secret_key_or_generate(
        raw,
        sh,
        lambda: import_secret_key(raw, sh, CKK_GENERIC_SECRET, b"\x00" * 32, attrs=attrs),
        key_type=CKK_GENERIC_SECRET,
        size=32,
        attrs=attrs,
    )
    try:
        mech = CK_MECHANISM()
        mech.mechanism = CKM_SHA256_HMAC
        mech.pParameter = None
        mech.ulParameterLen = 0
        rv = raw.C_SignInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            rv2 = raw.C_SignUpdate(sh, None, 32)
            print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_update_verify(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_VerifyInit + C_VerifyUpdate(data=NULL, len=32) via SHA256-HMAC."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    attrs = {CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False}
    key = probe_secret_key_or_generate(
        raw,
        sh,
        lambda: import_secret_key(raw, sh, CKK_GENERIC_SECRET, b"\x00" * 32, attrs=attrs),
        key_type=CKK_GENERIC_SECRET,
        size=32,
        attrs=attrs,
    )
    try:
        mech = CK_MECHANISM()
        mech.mechanism = CKM_SHA256_HMAC
        mech.pParameter = None
        mech.ulParameterLen = 0
        rv = raw.C_VerifyInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            rv2 = raw.C_VerifyUpdate(sh, None, 32)
            print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_update_digest(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_DigestInit + C_DigestUpdate(data=NULL, len=32) via SHA-256."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    mech = CK_MECHANISM()
    mech.mechanism = CKM_SHA256
    mech.pParameter = None
    mech.ulParameterLen = 0
    rv = raw.C_DigestInit(sh, ctypes.byref(mech))
    print(f"init_rv={int(rv)}")
    if rv == CKR_OK:
        rv2 = raw.C_DigestUpdate(sh, None, 32)
        print(f"rv={int(rv2)}")
    else:
        print(f"rv={int(rv)}")


# ---------------------------------------------------------------------------
# NULL output buffer in Final operations
# ---------------------------------------------------------------------------


def _run_final_encrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_EncryptInit + C_EncryptUpdate + C_EncryptFinal(out=NULL) via AES-CBC."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    key = gen_aes_key(raw, sh, 256)
    try:
        iv = (ctypes.c_ubyte * 16)(*range(16))
        mech = CK_MECHANISM()
        mech.mechanism = CKM_AES_CBC
        mech.pParameter = ctypes.cast(ctypes.pointer(iv), ctypes.c_void_p)
        mech.ulParameterLen = 16
        rv = raw.C_EncryptInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            data = (ctypes.c_ubyte * 16)(*range(16))
            upd_len = CK_ULONG(256)
            upd_buf = (ctypes.c_ubyte * 256)()
            rv2 = raw.C_EncryptUpdate(sh, data, 16, upd_buf, ctypes.byref(upd_len))
            print(f"update_rv={int(rv2)}")
            if rv2 == CKR_OK:
                fin_len = CK_ULONG(32)
                rv3 = raw.C_EncryptFinal(sh, None, ctypes.byref(fin_len))
                print(f"rv={int(rv3)}")
            else:
                print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_final_decrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_DecryptInit + C_DecryptUpdate + C_DecryptFinal(out=NULL) via AES-CBC."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    key = gen_aes_key(raw, sh, 256)
    try:
        iv = (ctypes.c_ubyte * 16)(*range(16))
        mech = CK_MECHANISM()
        mech.mechanism = CKM_AES_CBC
        mech.pParameter = ctypes.cast(ctypes.pointer(iv), ctypes.c_void_p)
        mech.ulParameterLen = 16
        rv = raw.C_DecryptInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            data = (ctypes.c_ubyte * 16)(*range(16))
            upd_len = CK_ULONG(256)
            upd_buf = (ctypes.c_ubyte * 256)()
            rv2 = raw.C_DecryptUpdate(sh, data, 16, upd_buf, ctypes.byref(upd_len))
            print(f"update_rv={int(rv2)}")
            if rv2 == CKR_OK:
                fin_len = CK_ULONG(32)
                rv3 = raw.C_DecryptFinal(sh, None, ctypes.byref(fin_len))
                print(f"rv={int(rv3)}")
            else:
                print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_final_sign(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_SignInit + C_SignUpdate + C_SignFinal(out=NULL) via SHA256-HMAC."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    attrs = {CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False}
    key = probe_secret_key_or_generate(
        raw,
        sh,
        lambda: import_secret_key(raw, sh, CKK_GENERIC_SECRET, b"\x00" * 32, attrs=attrs),
        key_type=CKK_GENERIC_SECRET,
        size=32,
        attrs=attrs,
    )
    try:
        mech = CK_MECHANISM()
        mech.mechanism = CKM_SHA256_HMAC
        mech.pParameter = None
        mech.ulParameterLen = 0
        rv = raw.C_SignInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            data = (ctypes.c_ubyte * 16)(*range(16))
            rv2 = raw.C_SignUpdate(sh, data, 16)
            print(f"update_rv={int(rv2)}")
            if rv2 == CKR_OK:
                sig_len = CK_ULONG(512)
                rv3 = raw.C_SignFinal(sh, None, ctypes.byref(sig_len))
                print(f"rv={int(rv3)}")
            else:
                print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_final_digest(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_DigestInit + C_DigestUpdate + C_DigestFinal(out=NULL) via SHA-256."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    mech = CK_MECHANISM()
    mech.mechanism = CKM_SHA256
    mech.pParameter = None
    mech.ulParameterLen = 0
    rv = raw.C_DigestInit(sh, ctypes.byref(mech))
    print(f"init_rv={int(rv)}")
    if rv == CKR_OK:
        data = (ctypes.c_ubyte * 16)(*range(16))
        rv2 = raw.C_DigestUpdate(sh, data, 16)
        print(f"update_rv={int(rv2)}")
        if rv2 == CKR_OK:
            dig_len = CK_ULONG(64)
            rv3 = raw.C_DigestFinal(sh, None, ctypes.byref(dig_len))
            print(f"rv={int(rv3)}")
        else:
            print(f"rv={int(rv2)}")
    else:
        print(f"rv={int(rv)}")


# ---------------------------------------------------------------------------
# NULL buffer in random operations
# ---------------------------------------------------------------------------


def _run_seed_random(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_SeedRandom(data=NULL, len=32)."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    rv = raw.C_SeedRandom(sh, None, 32)
    print(f"rv={int(rv)}")


def _run_generate_random(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_GenerateRandom(buf=NULL, len=32)."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    rv = raw.C_GenerateRandom(sh, None, 32)
    print(f"rv={int(rv)}")


# ---------------------------------------------------------------------------
# NULL PIN / state / wrapped-key
# ---------------------------------------------------------------------------


def _run_login_null_pin(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_Login(sh, CKU_USER, NULL, 8) -- NULL pin pointer with non-zero length."""
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    if not has_tries(ctx, officer=False):
        return
    rv = ctx.raw.C_Login(ctx.sh, CKU_USER, None, 8)
    print(f"rv={int(rv)}", flush=True)
    tell_pin_path(ctx, rv)
    good_logins(ctx)


def _end_changed(ctx: ProbeContext, rv: int, *, officer: bool) -> None:
    """End a probe whose call can take the user PIN away: set it again if so, then log in."""
    if rv == CKR_OK and not has_pin_reader(ctx) and not give_user_pin_back(ctx, officer=officer):
        return
    good_logins(ctx, user=rv == CKR_OK)


def _run_init_pin_null(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_Login(SO, NULL, 0), then C_InitPIN(pin=NULL, len=8) as the security officer.

    Parent passes ``pin=None`` so no auto-login occurs before this call. The login without a
    PIN must be refused. The right one follows: without a login C_InitPIN need not look at
    the PIN.
    """
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    if not has_tries(ctx, officer=True):
        return
    sh = ctx.sh
    rv_login = raw.C_Login(sh, CKU_SO, None, 0)
    print(f"so_login_rv={int(rv_login)}")
    tell_pin_path(ctx, rv_login)
    officer = rv_login if rv_login == CKR_OK else log_in_officer(ctx)
    # Also without the login: a module that takes the NULL even then has two faults.
    rv = raw.C_InitPIN(sh, None, 8)
    print(f"rv={int(rv)}", flush=True)
    tell_pin_path(ctx, rv)
    if officer in PIN_REFUSED:
        good_logins(ctx, user=rv == CKR_OK, officer=False)
    else:
        _end_changed(ctx, rv, officer=officer == CKR_OK)


def _run_set_pin_null_old_pin(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_SetPIN(old=NULL, old_len=8, new=valid).

    Parent passes ``pin=None`` so no auto-login occurs before this call. The new PIN is the
    one that the token has: a module that accepts the call then changes nothing.
    """
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    if not has_tries(ctx, officer=False):
        return
    sh = ctx.sh
    pin = configured_pin() or b"1234"
    pin_buf = (ctypes.c_ubyte * len(pin))(*pin)
    rv = raw.C_SetPIN(
        sh,
        None,
        8,
        ctypes.cast(ctypes.pointer(pin_buf), CK_UTF8CHAR_PTR),
        len(pin),
    )
    print(f"rv={int(rv)}", flush=True)
    tell_pin_path(ctx, rv)
    good_logins(ctx)


def _run_set_pin_null_new_pin(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_SetPIN(old=valid, new=NULL, new_len=8).

    Parent passes ``pin=None`` so no auto-login occurs before this call. The old PIN is the
    configured one: with another one this would be a wrong try, and the module need not look
    at the new PIN.
    """
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    if not has_tries(ctx, officer=False):
        return
    sh = ctx.sh
    pin = configured_pin()
    assert pin is not None, "the parent needs a configured PIN"
    pin_buf = (ctypes.c_ubyte * len(pin))(*pin)
    rv = raw.C_SetPIN(
        sh,
        ctypes.cast(ctypes.pointer(pin_buf), CK_UTF8CHAR_PTR),
        len(pin),
        None,
        8,
    )
    print(f"rv={int(rv)}", flush=True)
    tell_pin_path(ctx, rv)
    good_logins(ctx)


def _run_set_operation_state_null(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_SetOperationState(state=NULL, len=32)."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    rv = raw.C_SetOperationState(sh, None, 32, 0, 0)
    print(f"rv={int(rv)}")


def _run_unwrap_key_null_data(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_UnwrapKey(wrapped=NULL, wrapped_len=32) with AES-ECB wrapping key."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    wrap_key = gen_aes_key(raw, sh, 256, attrs={CKA_UNWRAP: True})
    try:
        mech = probe_block_cipher(ctx).packed()
        # Complete: a module may look at the template before the data.
        secret = template_from_dict(
            {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES, CKA_TOKEN: False}
        )
        out_key = CK_OBJECT_HANDLE(0)
        rv = raw.C_UnwrapKey(
            sh,
            mech.byref(),
            wrap_key,
            None,
            32,
            secret.ptr,
            secret.count,
            ctypes.byref(out_key),
        )
        print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, wrap_key)


# ---------------------------------------------------------------------------
# HMAC-General NULL mechanism parameter
# ---------------------------------------------------------------------------


def _run_hmac_general_null_param(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_SignInit(CKM_SHA256_HMAC_GENERAL, pParameter=NULL, ulParameterLen=8)."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    attrs = {CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False}
    key = probe_secret_key_or_generate(
        raw,
        sh,
        lambda: import_secret_key(raw, sh, CKK_GENERIC_SECRET, b"\x00" * 32, attrs=attrs),
        key_type=CKK_GENERIC_SECRET,
        size=32,
        attrs=attrs,
    )
    try:
        mech = CK_MECHANISM()
        mech.mechanism = CKM_SHA256_HMAC_GENERAL
        mech.pParameter = None
        mech.ulParameterLen = 8  # sizeof(CK_ULONG) on 64-bit
        rv = raw.C_SignInit(sh, ctypes.byref(mech), key)
        print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


# ---------------------------------------------------------------------------
# NULL data pointer in one-shot operations
# ---------------------------------------------------------------------------


def _run_oneshot_encrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_EncryptInit + C_Encrypt(data=NULL, len=32) via AES-ECB."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    key = gen_aes_key(raw, sh, 256)
    try:
        mech = probe_block_cipher(ctx).packed()
        rv = raw.C_EncryptInit(sh, mech.byref(), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            out_len = CK_ULONG(256)
            out_buf = (ctypes.c_ubyte * 256)()
            rv2 = raw.C_Encrypt(sh, None, 32, out_buf, ctypes.byref(out_len))
            print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_oneshot_decrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_DecryptInit + C_Decrypt(data=NULL, len=32) via AES-ECB."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    key = gen_aes_key(raw, sh, 256)
    try:
        mech = probe_block_cipher(ctx).packed()
        rv = raw.C_DecryptInit(sh, mech.byref(), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            out_len = CK_ULONG(256)
            out_buf = (ctypes.c_ubyte * 256)()
            rv2 = raw.C_Decrypt(sh, None, 32, out_buf, ctypes.byref(out_len))
            print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_oneshot_sign(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_SignInit + C_Sign(data=NULL, len=32) via SHA256-HMAC."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    attrs = {CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False}
    key = probe_secret_key_or_generate(
        raw,
        sh,
        lambda: import_secret_key(raw, sh, CKK_GENERIC_SECRET, b"\x00" * 32, attrs=attrs),
        key_type=CKK_GENERIC_SECRET,
        size=32,
        attrs=attrs,
    )
    try:
        mech = CK_MECHANISM()
        mech.mechanism = CKM_SHA256_HMAC
        mech.pParameter = None
        mech.ulParameterLen = 0
        rv = raw.C_SignInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            sig_len = CK_ULONG(512)
            sig_buf = (ctypes.c_ubyte * 512)()
            rv2 = raw.C_Sign(sh, None, 32, sig_buf, ctypes.byref(sig_len))
            print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_oneshot_verify(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_VerifyInit + C_Verify(data=NULL, len=32) via SHA256-HMAC."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    attrs = {CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False}
    key = probe_secret_key_or_generate(
        raw,
        sh,
        lambda: import_secret_key(raw, sh, CKK_GENERIC_SECRET, b"\x00" * 32, attrs=attrs),
        key_type=CKK_GENERIC_SECRET,
        size=32,
        attrs=attrs,
    )
    try:
        mech = CK_MECHANISM()
        mech.mechanism = CKM_SHA256_HMAC
        mech.pParameter = None
        mech.ulParameterLen = 0
        rv = raw.C_VerifyInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            fake_sig = (ctypes.c_ubyte * 32)(*([0xAA] * 32))
            rv2 = raw.C_Verify(sh, None, 32, fake_sig, 32)
            print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_oneshot_digest(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_DigestInit + C_Digest(data=NULL, len=32) via SHA-256."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    mech = CK_MECHANISM()
    mech.mechanism = CKM_SHA256
    mech.pParameter = None
    mech.ulParameterLen = 0
    rv = raw.C_DigestInit(sh, ctypes.byref(mech))
    print(f"init_rv={int(rv)}")
    if rv == CKR_OK:
        dig_len = CK_ULONG(64)
        digest_buf = (ctypes.c_ubyte * 64)()
        rv2 = raw.C_Digest(sh, None, 32, digest_buf, ctypes.byref(dig_len))
        print(f"rv={int(rv2)}")
    else:
        print(f"rv={int(rv)}")


# ---------------------------------------------------------------------------
# v3.0 Message API NULL plaintext / ciphertext
# ---------------------------------------------------------------------------


def _run_encrypt_message_null_plaintext(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_MessageEncryptInit + C_EncryptMessage(plaintext=NULL, len=32) via AES-GCM.

    Prints ``not_supported`` and returns if C_MessageEncryptInit is absent.
    """
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    if "C_MessageEncryptInit" not in raw.available_function_names():
        print("not_supported")
        return
    key = gen_aes_key(raw, sh, 256)
    try:
        mech = CK_MECHANISM()
        mech.mechanism = CKM_AES_GCM
        mech.pParameter = None
        mech.ulParameterLen = 0
        rv = raw.C_MessageEncryptInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            iv_buf = (ctypes.c_ubyte * 12)()
            tag_buf = (ctypes.c_ubyte * 16)()
            params = CK_GCM_MESSAGE_PARAMS()
            params.pIv = ctypes.cast(ctypes.pointer(iv_buf), ctypes.c_void_p)
            params.ulIvLen = 12
            params.ulIvFixedBits = 0
            params.ivGenerator = CKG_GENERATE
            params.pTag = ctypes.cast(ctypes.pointer(tag_buf), ctypes.c_void_p)
            params.ulTagBits = 128
            out_len = CK_ULONG(256)
            out_buf = (ctypes.c_ubyte * 256)()
            rv2 = raw.C_EncryptMessage(
                sh,
                ctypes.cast(ctypes.pointer(params), ctypes.c_void_p),
                ctypes.sizeof(params),
                None,
                0,
                None,
                32,
                out_buf,
                ctypes.byref(out_len),
            )
            print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


def _run_decrypt_message_null_ciphertext(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_MessageDecryptInit + C_DecryptMessage(ciphertext=NULL, len=32) via AES-GCM.

    Prints ``not_supported`` and returns if C_MessageDecryptInit is absent.
    """
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    if "C_MessageDecryptInit" not in raw.available_function_names():
        print("not_supported")
        return
    key = gen_aes_key(raw, sh, 256)
    try:
        mech = CK_MECHANISM()
        mech.mechanism = CKM_AES_GCM
        mech.pParameter = None
        mech.ulParameterLen = 0
        rv = raw.C_MessageDecryptInit(sh, ctypes.byref(mech), key)
        print(f"init_rv={int(rv)}")
        if rv == CKR_OK:
            iv_buf = (ctypes.c_ubyte * 12)(*range(12))
            tag_buf = (ctypes.c_ubyte * 16)()
            params = CK_GCM_MESSAGE_PARAMS()
            params.pIv = ctypes.cast(ctypes.pointer(iv_buf), ctypes.c_void_p)
            params.ulIvLen = 12
            params.ulIvFixedBits = 0
            params.ivGenerator = CKG_GENERATE
            params.pTag = ctypes.cast(ctypes.pointer(tag_buf), ctypes.c_void_p)
            params.ulTagBits = 128
            out_len = CK_ULONG(256)
            out_buf = (ctypes.c_ubyte * 256)()
            rv2 = raw.C_DecryptMessage(
                sh,
                ctypes.cast(ctypes.pointer(params), ctypes.c_void_p),
                ctypes.sizeof(params),
                None,
                0,
                None,
                32,
                out_buf,
                ctypes.byref(out_len),
            )
            print(f"rv={int(rv2)}")
        else:
            print(f"rv={int(rv)}")
    finally:
        destroy_quietly(raw, sh, key)


# ---------------------------------------------------------------------------
# v3.2 KEM NULL ciphertext
# ---------------------------------------------------------------------------


def _run_decapsulate_key_null_ciphertext(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_DecapsulateKey(ct=NULL) with an ML-KEM key, its mechanism and the right length.

    Prints ``not_supported`` and returns if C_DecapsulateKey is absent.
    """
    raw = ctx.raw
    if "C_DecapsulateKey" not in raw.available_function_names():
        print("not_supported")
        return
    if (keys := probe_ml_kem_keys(ctx)) is None:
        return
    mech = mech_simple(CKM_ML_KEM)
    secret = template_from_dict(SECRET_KEY)
    new = CK_OBJECT_HANDLE(0)
    rv = raw.C_DecapsulateKey(
        ctx.sh,
        mech.byref(),
        keys[1],
        secret.ptr,
        secret.count,
        None,
        ml_kem_ciphertext_len(keys[1]),
        ctypes.byref(new),
    )
    print(f"rv={int(rv)}")


# ---------------------------------------------------------------------------
# NULL PIN / label in C_InitToken
# ---------------------------------------------------------------------------


def _init_token(ctx: ProbeContext, pin: bytes | None, label: bytes | None) -> None:
    """C_InitToken without a session of this process: with one it need not look any further.

    A NULL ``pin`` has the length 8.
    """
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    assert ctx.slot_id is not None, "probe requires slot_id"
    expect_rv(raw.C_CloseSession(ctx.sh), CKR_OK)
    replace_session(ctx, None)
    pin_buf = None if pin is None else (ctypes.c_ubyte * len(pin))(*pin)
    label_buf = None if label is None else (ctypes.c_ubyte * 32)(*label.ljust(32))
    rv = raw.C_InitToken(
        ctx.slot_id,
        None if pin_buf is None else ctypes.cast(pin_buf, CK_UTF8CHAR_PTR),
        8 if pin is None else len(pin),
        None if label_buf is None else ctypes.cast(label_buf, CK_UTF8CHAR_PTR),
    )
    print(f"rv={int(rv)}", flush=True)
    if pin is None:
        tell_pin_path(ctx, rv)
    try:
        replace_session(ctx, open_session(raw, ctx.slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION))
    except CkrAssertionError as exc:  # the answer above is what the parent judges
        print(f"so_login_after={int(exc.rv)}")
        print("logins_done=1", flush=True)
        return
    _end_changed(ctx, rv, officer=False)


def _run_init_token_null_pin(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_InitToken(pin=NULL, pin_len=8, label=valid)."""
    if not has_tries(ctx, officer=True):
        return
    _init_token(ctx, None, b"test_label")


def _run_init_token_null_label(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_InitToken(pin=the SO PIN, label=NULL).

    A login shows first that the PIN is the right one: with another one the module need not
    look at the label, and the call would be a wrong try. A token without a security officer
    counts no tries of that one.
    """
    if not has_tries(ctx, officer=True):
        return
    if log_in_officer(ctx) in (CKR_OK, CKR_USER_TYPE_INVALID):
        _init_token(ctx, configured_pin(OWN_SO_PIN_ENV), None)
    else:
        print("logins_done=1", flush=True)


def _run_good_logins(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """Only the logins, after a probe that did not get to them."""
    good_logins(ctx)


# ---------------------------------------------------------------------------
# Dispatch table and entry point
# ---------------------------------------------------------------------------


_DISPATCH: dict[str, Callable[[ProbeContext, dict[str, Any]], None]] = {
    "good_logins": _run_good_logins,
    "login_null_pin": _run_login_null_pin,
    "update_encrypt": _run_update_encrypt,
    "update_decrypt": _run_update_decrypt,
    "update_sign": _run_update_sign,
    "update_verify": _run_update_verify,
    "update_digest": _run_update_digest,
    "final_encrypt": _run_final_encrypt,
    "final_decrypt": _run_final_decrypt,
    "final_sign": _run_final_sign,
    "final_digest": _run_final_digest,
    "seed_random": _run_seed_random,
    "generate_random": _run_generate_random,
    "init_pin_null": _run_init_pin_null,
    "set_pin_null_old_pin": _run_set_pin_null_old_pin,
    "set_pin_null_new_pin": _run_set_pin_null_new_pin,
    "set_operation_state_null": _run_set_operation_state_null,
    "unwrap_key_null_data": _run_unwrap_key_null_data,
    "hmac_general_null_param": _run_hmac_general_null_param,
    "oneshot_encrypt": _run_oneshot_encrypt,
    "oneshot_decrypt": _run_oneshot_decrypt,
    "oneshot_sign": _run_oneshot_sign,
    "oneshot_verify": _run_oneshot_verify,
    "oneshot_digest": _run_oneshot_digest,
    "encrypt_message_null_plaintext": _run_encrypt_message_null_plaintext,
    "decrypt_message_null_ciphertext": _run_decrypt_message_null_ciphertext,
    "decapsulate_key_null_ciphertext": _run_decapsulate_key_null_ciphertext,
    "init_token_null_pin": _run_init_token_null_pin,
    "init_token_null_label": _run_init_token_null_label,
}


def _main(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    which: str = extra["which"]
    assert ctx.sh is not None, f"probe requires a session (Level.LOGIN), got which={which!r}"
    handler = _DISPATCH.get(which)
    if handler is None:
        raise ValueError(f"unknown which={which!r}")
    handler(ctx, extra)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOGIN)
