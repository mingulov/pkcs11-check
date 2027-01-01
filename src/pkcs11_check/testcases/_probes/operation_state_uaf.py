"""Probe: operation-state use-after-free (C_DestroyObject mid-operation, crash safety).

Ports the f-string child-script bodies from security/test_operation_state_uaf.py
(Batch A: Sign / AES-Encrypt / AES-Decrypt / Digest / Verify) into dispatchable
probe functions.  Each probe creates a key, starts an operation, destroys the key
while the operation is active, then completes the operation on possibly-freed
state.  A conformant module either refuses the destroy, returns a clean error, or
(snapshot-based) completes normally -- the one hard requirement is no crash.

Output protocol lines: ``DESTROY_RV:0x...``, ``SIGN_RV:0x...``, ``ENCRYPT_RV:0x...``,
``SETUP_XFAIL:...`` etc.; ``EXPECTED:<hex>`` is the right output (with
``EXPECTED_FROM:live key`` if the module itself gave it), ``SIGN_OUT:<hex>``,
``ENCRYPT_CT:<hex>`` and ``DECRYPT_OUT:<hex>`` the output after the destroy, and
``EC_POINT:<hex>`` the public key of an ECDSA signature (empty: not readable), and
``EC_CURVE:<name>`` its curve.

All probes run at Level.LOGIN; the parent forwards the PIN via
``run_probe(pin=pin_from_config(...))`` -> ``_P11CHECK_PIN`` (Invariant I3).

Dispatch on ``params.extra["probe"]``:
  ``"sign"``        -- CKM_SHA256_HMAC key destroyed between C_SignInit and C_Sign.
  ``"aes_encrypt"`` -- AES key destroyed between C_EncryptInit and C_Encrypt, with a
                       live-key ciphertext oracle.  Extra key: ``ckm`` (one of
                       ``"CKM_AES_ECB"`` / ``"CKM_AES_CBC"`` / ``"CKM_AES_CTR"`` /
                       ``"CKM_AES_GCM"``).
  ``"aes_decrypt"`` -- AES key destroyed between C_DecryptInit and C_Decrypt.  Extra
                       key: ``ckm`` (as above).
  ``"digest"``      -- C_DigestInit(CKM_SHA256) then C_DigestKey on a destroyed handle.
  ``"verify"``      -- CKM_SHA256_HMAC key destroyed between C_VerifyInit and C_Verify.
  ``"derive"``      -- EC base private key destroyed before C_DeriveKey(CKM_ECDH1_DERIVE).
  ``"cross_session"`` -- token HMAC key sign-inited in session A, destroyed from session B,
                       then C_Sign completed in session A (CWE-416 across sessions).
  ``"ecdsa_sign"``  -- EC private key destroyed between C_SignInit(CKM_ECDSA) and C_Sign.
  ``"rsa_decrypt"`` -- RSA private key destroyed between C_DecryptInit(CKM_RSA_PKCS) and
                       C_Decrypt of a ciphertext made here with the public key.
  ``"closed_session"`` -- AES session key of session A, read and used from session B after
                       C_CloseSession(A) destroyed it; the same calls work before the close.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import sys
from collections.abc import Callable, Iterator
from typing import Any

from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.raw.pack_mechanisms import mech_ecdh
from pkcs11_check.raw.recipes import OutputLengthOverrunError, RSAUsage, output_bytes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_AES_CTR_PARAMS,
    CK_AES_GCM_PARAMS,
    CK_ATTRIBUTE,
    CK_MECHANISM,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_EC_POINT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VERIFY,
    CKD_NULL,
    CKK_GENERIC_SECRET,
    CKM_AES_CBC,
    CKM_AES_CTR,
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKM_ECDH1_DERIVE,
    CKM_ECDSA,
    CKM_RSA_PKCS,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._block_cipher import probe_block_cipher
from pkcs11_check.testcases._ec_export import (
    InvalidProviderECPointError,
    ProviderECPointEncodingError,
    nist_curve,
    parse_provider_ec_point,
)
from pkcs11_check.testcases._further_session import open_in_probe
from pkcs11_check.testcases._generated_key import probe_generated_instead
from pkcs11_check.testcases._key_pairs import gen_nist_keypair, gen_rsa_keypair
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._probes._emit import emit_setup_xfail
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main
from pkcs11_check.testcases._usable_sizes import EC, gen_aes_key, key_size, rsa_len
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
)
from pkcs11_check.testcases.security.conftest import child_setup_reject_known

# Mechanism-name -> CKM value.  The name (not the numeric value) is what the
# original ``SETUP_XFAIL:C_<op>Init(<name>) failed`` line printed, so the parent
# carries the name and the probe maps it back to the mechanism constant.
_AES_CKM_BY_NAME: dict[str, int] = {
    "CKM_AES_ECB": CKM_AES_ECB,
    "CKM_AES_CBC": CKM_AES_CBC,
    "CKM_AES_CTR": CKM_AES_CTR,
    "CKM_AES_GCM": CKM_AES_GCM,
}


def _setup_aes_mech(mech: CK_MECHANISM, ckm_val: int, keepalive: list[Any]) -> None:
    """Populate *mech* for the given AES mechanism.

    Parameter buffers are appended to *keepalive* so the caller keeps them alive
    for the duration of the C_*Init call (a cast to ``c_void_p`` drops ctypes'
    own reference to the backing object).
    """
    if ckm_val == CKM_AES_ECB:
        mech.mechanism = CKM_AES_ECB
        mech.pParameter = None
        mech.ulParameterLen = 0
    elif ckm_val == CKM_AES_CBC:
        iv = (ctypes.c_ubyte * 16)(*range(16))
        mech.mechanism = CKM_AES_CBC
        mech.pParameter = ctypes.cast(iv, ctypes.c_void_p)
        mech.ulParameterLen = 16
        keepalive.append(iv)
    elif ckm_val == CKM_AES_CTR:
        ctr_params = CK_AES_CTR_PARAMS()
        ctr_params.ulCounterBits = 32
        for i in range(16):
            ctr_params.cb[i] = i
        mech.mechanism = CKM_AES_CTR
        mech.pParameter = ctypes.cast(ctypes.byref(ctr_params), ctypes.c_void_p)
        mech.ulParameterLen = ctypes.sizeof(ctr_params)
        keepalive.append(ctr_params)
    else:  # CKM_AES_GCM
        gcm_iv = (ctypes.c_ubyte * 12)(*range(12))
        gcm_params = CK_AES_GCM_PARAMS()
        gcm_params.pIv = ctypes.cast(gcm_iv, ctypes.c_void_p)
        gcm_params.ulIvLen = 12
        gcm_params.ulIvBits = 96
        gcm_params.pAAD = None
        gcm_params.ulAADLen = 0
        gcm_params.ulTagBits = 128
        mech.mechanism = CKM_AES_GCM
        mech.pParameter = ctypes.cast(ctypes.byref(gcm_params), ctypes.c_void_p)
        mech.ulParameterLen = ctypes.sizeof(gcm_params)
        keepalive.append(gcm_iv)
        keepalive.append(gcm_params)


def _live_output(raw: Any, sh: int, op: str, mech: CK_MECHANISM, key: int, data: Any) -> None:
    """Print as ``EXPECTED:<hex>`` what C_Sign, C_Encrypt or C_Decrypt gives with the live key."""
    if getattr(raw, f"C_{op}Init")(sh, ctypes.byref(mech), key) != CKR_OK:
        return
    call = getattr(raw, f"C_{op}")
    length = CK_ULONG(0)
    if call(sh, data, len(data), None, ctypes.byref(length)) != CKR_OK or not length.value:
        return
    buffer = (ctypes.c_ubyte * length.value)()
    if call(sh, data, len(data), buffer, ctypes.byref(length)) == CKR_OK:
        print("EXPECTED:" + output_bytes(f"C_{op}", buffer, length.value).hex())
        print("EXPECTED_FROM:live key")


def _expect_hmac(raw: Any, sh: int, mech: CK_MECHANISM, key: int, value: Any, data: Any) -> None:
    """Print the right HMAC: computed here for the key value, else made with the live key."""
    if value is None:
        _live_output(raw, sh, "Sign", mech, key, data)
    else:
        print("EXPECTED:" + hmac.new(bytes(value), bytes(data), hashlib.sha256).hexdigest())


def _read_public(raw: Any, sh: int, key: int, *attributes: int) -> list[bytes] | None:
    """The public attributes of a key in one call, or None if the token does not give them."""
    buffers = [(ctypes.c_ubyte * 1024)() for _ in attributes]
    tmpl = (CK_ATTRIBUTE * len(attributes))()
    for entry, attribute, buffer in zip(tmpl, attributes, buffers, strict=True):
        entry.type = attribute
        entry.pValue = ctypes.cast(buffer, ctypes.c_void_p)
        entry.ulValueLen = len(buffer)
    if raw.C_GetAttributeValue(sh, key, tmpl, len(attributes)) != CKR_OK:
        return None
    if not all(0 < entry.ulValueLen <= 1024 for entry in tmpl):
        return None
    return [
        output_bytes("C_GetAttributeValue", b, e.ulValueLen)
        for b, e in zip(buffers, tmpl, strict=True)
    ]


def _run_sign(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """CKM_SHA256_HMAC key destroyed between C_SignInit and C_Sign."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    cleanup = ctx.cleanup

    # --- create a 32-byte generic-secret key with CKA_SIGN ---
    key_bytes = (ctypes.c_ubyte * 32)(*range(32))
    cls_val = CK_ULONG(CKO_SECRET_KEY)
    key_type_val = CK_ULONG(CKK_GENERIC_SECRET)
    token_false = ctypes.c_ubyte(0)
    sign_true = ctypes.c_ubyte(1)

    tmpl = (CK_ATTRIBUTE * 5)()
    tmpl[0].type = CKA_CLASS
    tmpl[0].pValue = ctypes.cast(ctypes.pointer(cls_val), ctypes.c_void_p)
    tmpl[0].ulValueLen = ctypes.sizeof(cls_val)
    tmpl[1].type = CKA_KEY_TYPE
    tmpl[1].pValue = ctypes.cast(ctypes.pointer(key_type_val), ctypes.c_void_p)
    tmpl[1].ulValueLen = ctypes.sizeof(key_type_val)
    tmpl[2].type = CKA_TOKEN
    tmpl[2].pValue = ctypes.cast(ctypes.pointer(token_false), ctypes.c_void_p)
    tmpl[2].ulValueLen = 1
    tmpl[3].type = CKA_VALUE
    tmpl[3].pValue = ctypes.cast(key_bytes, ctypes.c_void_p)
    tmpl[3].ulValueLen = 32
    tmpl[4].type = CKA_SIGN
    tmpl[4].pValue = ctypes.cast(ctypes.pointer(sign_true), ctypes.c_void_p)
    tmpl[4].ulValueLen = 1

    key = CK_OBJECT_HANDLE(0)
    value: Any = key_bytes
    rv = raw.C_CreateObject(
        sh,
        ctypes.cast(tmpl, ctypes.POINTER(CK_ATTRIBUTE)),
        5,
        ctypes.byref(key),
    )
    if rv != CKR_OK:
        value = None
        generated = probe_generated_instead(
            rv,
            raw,
            sh,
            key_type=CKK_GENERIC_SECRET,
            size=32,
            attrs={CKA_TOKEN: False, CKA_SIGN: True},
        )
        if generated is None:
            emit_setup_xfail("C_CreateObject", rv, "HMAC key import rejected")
            cleanup()
            raise SystemExit(0)
        key = CK_OBJECT_HANDLE(generated)

    # --- C_SignInit ---
    mech = CK_MECHANISM()
    mech.mechanism = CKM_SHA256_HMAC
    mech.pParameter = None
    mech.ulParameterLen = 0
    data = (ctypes.c_ubyte * 16)(*range(16))
    _expect_hmac(raw, sh, mech, key.value, value, data)
    rv = raw.C_SignInit(sh, ctypes.byref(mech), key.value)
    if rv != CKR_OK:
        emit_setup_xfail("C_SignInit", rv, "C_SignInit(CKM_SHA256_HMAC) failed")
        raw.C_DestroyObject(sh, key.value)
        cleanup()
        raise SystemExit(0)

    # --- C_DestroyObject while sign operation is active ---
    destroy_rv = raw.C_DestroyObject(sh, key.value)
    print(f"DESTROY_RV:0x{destroy_rv:08x}")

    # --- C_Sign on possibly-freed state ---
    sig_len = CK_ULONG(0)
    sign_rv = raw.C_Sign(sh, data, 16, None, ctypes.byref(sig_len))
    print(f"SIGN_RV:0x{sign_rv:08x}")
    if sign_rv == CKR_OK:
        sig_buf = (ctypes.c_ubyte * sig_len.value)()
        sign_rv2 = raw.C_Sign(sh, data, 16, sig_buf, ctypes.byref(sig_len))
        print(f"SIGN_RV2:0x{sign_rv2:08x}")
        if sign_rv2 == CKR_OK:
            print("SIGN_OUT:" + output_bytes("C_Sign", sig_buf, sig_len.value).hex())

    cleanup()


def _aes_uaf(ctx: ProbeContext, extra: dict[str, Any], op: str) -> None:
    """AES key destroyed mid-operation; ``op`` is ``"Encrypt"`` or ``"Decrypt"``.

    The output of the live key is printed first as ``EXPECTED:<hex>``, the output after
    the destroy as ``ENCRYPT_CT:<hex>`` or ``DECRYPT_OUT:<hex>``, so that the parent can
    compare them. The input of the GCM decryption is a wrong tag: it has no right output.
    """
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    cleanup = ctx.cleanup

    op_upper = op.upper()
    ckm_name = extra["ckm"]
    ckm_val = _AES_CKM_BY_NAME[ckm_name]

    try:
        aes_key = gen_aes_key(
            raw,
            sh,
            128,
            attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False},
        )
    except AssertionError as exc:
        if child_setup_reject_known(
            exc, AES_KEYGEN_RUNTIME_REJECT_RVS, "AES key generation rejected"
        ):
            cleanup()
            raise SystemExit(0) from None
        raise

    keepalive: list[Any] = []

    data = (ctypes.c_ubyte * 16)(*range(16))
    wrong_tag = op == "Decrypt" and ckm_val == CKM_AES_GCM
    if not wrong_tag:
        mech_ref = CK_MECHANISM()
        _setup_aes_mech(mech_ref, ckm_val, keepalive)
        _live_output(raw, sh, op, mech_ref, aes_key, data)

    c_op_init = getattr(raw, f"C_{op}Init")
    c_op = getattr(raw, f"C_{op}")

    mech = CK_MECHANISM()
    _setup_aes_mech(mech, ckm_val, keepalive)
    rv = c_op_init(sh, ctypes.byref(mech), aes_key)
    if rv != CKR_OK:
        emit_setup_xfail(f"C_{op}Init", rv, f"C_{op}Init({ckm_name}) failed")
        raw.C_DestroyObject(sh, aes_key)
        cleanup()
        raise SystemExit(0)
    destroy_rv = raw.C_DestroyObject(sh, aes_key)
    print(f"DESTROY_RV:0x{destroy_rv:08x}")
    out_len = CK_ULONG(0)
    op_rv = c_op(sh, data, 16, None, ctypes.byref(out_len))
    print(f"{op_upper}_RV:0x{op_rv:08x}")
    # Without a plaintext the answer to the length query is 0, and the tag is still to check.
    if op_rv == CKR_OK and (out_len.value > 0 or wrong_tag):
        # Room for a tag too: another test judges the answer to the question for the length.
        out_len.value = max(out_len.value, 32)
        out_buf = (ctypes.c_ubyte * out_len.value)()
        op_rv2 = c_op(sh, data, 16, out_buf, ctypes.byref(out_len))
        print(f"{op_upper}_RV2:0x{op_rv2:08x}")
        if op_rv2 == CKR_OK:
            prefix = "ENCRYPT_CT:" if op == "Encrypt" else "DECRYPT_OUT:"
            print(prefix + output_bytes(f"C_{op}", out_buf, out_len.value).hex())

    cleanup()


def _run_aes_encrypt(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    """AES key destroyed between C_EncryptInit and C_Encrypt."""
    _aes_uaf(ctx, extra, "Encrypt")


def _run_aes_decrypt(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    """AES key destroyed between C_DecryptInit and C_Decrypt."""
    _aes_uaf(ctx, extra, "Decrypt")


def _run_digest(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_DigestInit(CKM_SHA256) then C_DigestKey on a destroyed key handle."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    cleanup = ctx.cleanup

    # --- create a 32-byte generic-secret key ---
    key_bytes = (ctypes.c_ubyte * 32)(*range(32))
    cls_val = CK_ULONG(CKO_SECRET_KEY)
    key_type_val = CK_ULONG(CKK_GENERIC_SECRET)
    token_false = ctypes.c_ubyte(0)

    tmpl = (CK_ATTRIBUTE * 4)()
    tmpl[0].type = CKA_CLASS
    tmpl[0].pValue = ctypes.cast(ctypes.pointer(cls_val), ctypes.c_void_p)
    tmpl[0].ulValueLen = ctypes.sizeof(cls_val)
    tmpl[1].type = CKA_KEY_TYPE
    tmpl[1].pValue = ctypes.cast(ctypes.pointer(key_type_val), ctypes.c_void_p)
    tmpl[1].ulValueLen = ctypes.sizeof(key_type_val)
    tmpl[2].type = CKA_TOKEN
    tmpl[2].pValue = ctypes.cast(ctypes.pointer(token_false), ctypes.c_void_p)
    tmpl[2].ulValueLen = 1
    tmpl[3].type = CKA_VALUE
    tmpl[3].pValue = ctypes.cast(key_bytes, ctypes.c_void_p)
    tmpl[3].ulValueLen = 32

    key = CK_OBJECT_HANDLE(0)
    rv = raw.C_CreateObject(
        sh,
        ctypes.cast(tmpl, ctypes.POINTER(CK_ATTRIBUTE)),
        4,
        ctypes.byref(key),
    )
    if rv != CKR_OK:
        generated = probe_generated_instead(
            rv,
            raw,
            sh,
            key_type=CKK_GENERIC_SECRET,
            size=32,
            attrs={CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True},
        )
        if generated is None:
            emit_setup_xfail("C_CreateObject", rv, "key import rejected")
            cleanup()
            raise SystemExit(0)
        key = CK_OBJECT_HANDLE(generated)

    if "C_DigestKey" not in raw.available_function_names():
        print("SETUP_XFAIL:C_DigestKey is not exposed by this interface")
        raw.C_DestroyObject(sh, key.value)
        cleanup()
        raise SystemExit(0)

    # --- C_DigestInit ---
    mech = CK_MECHANISM()
    mech.mechanism = CKM_SHA256
    mech.pParameter = None
    mech.ulParameterLen = 0
    rv = raw.C_DigestInit(sh, ctypes.byref(mech))
    if rv != CKR_OK:
        emit_setup_xfail("C_DigestInit", rv, "C_DigestInit(CKM_SHA256) failed")
        raw.C_DestroyObject(sh, key.value)
        cleanup()
        raise SystemExit(0)

    # --- C_DestroyObject before C_DigestKey ---
    destroy_rv = raw.C_DestroyObject(sh, key.value)
    print(f"DESTROY_RV:0x{destroy_rv:08x}")

    # --- C_DigestKey on possibly-freed handle ---
    digest_key_rv = raw.C_DigestKey(sh, key.value)
    print(f"DIGEST_KEY_RV:0x{digest_key_rv:08x}")

    cleanup()


def _run_verify(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """CKM_SHA256_HMAC key destroyed between C_VerifyInit and C_Verify."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    cleanup = ctx.cleanup

    # --- import a 32-byte generic-secret key with CKA_VERIFY ---
    key_bytes = (ctypes.c_ubyte * 32)(*range(32))
    cls_val = CK_ULONG(CKO_SECRET_KEY)
    key_type_val = CK_ULONG(CKK_GENERIC_SECRET)
    token_false = ctypes.c_ubyte(0)
    verify_true = ctypes.c_ubyte(1)

    tmpl = (CK_ATTRIBUTE * 5)()
    tmpl[0].type = CKA_CLASS
    tmpl[0].pValue = ctypes.cast(ctypes.pointer(cls_val), ctypes.c_void_p)
    tmpl[0].ulValueLen = ctypes.sizeof(cls_val)
    tmpl[1].type = CKA_KEY_TYPE
    tmpl[1].pValue = ctypes.cast(ctypes.pointer(key_type_val), ctypes.c_void_p)
    tmpl[1].ulValueLen = ctypes.sizeof(key_type_val)
    tmpl[2].type = CKA_TOKEN
    tmpl[2].pValue = ctypes.cast(ctypes.pointer(token_false), ctypes.c_void_p)
    tmpl[2].ulValueLen = 1
    tmpl[3].type = CKA_VALUE
    tmpl[3].pValue = ctypes.cast(key_bytes, ctypes.c_void_p)
    tmpl[3].ulValueLen = 32
    tmpl[4].type = CKA_VERIFY
    tmpl[4].pValue = ctypes.cast(ctypes.pointer(verify_true), ctypes.c_void_p)
    tmpl[4].ulValueLen = 1

    key = CK_OBJECT_HANDLE(0)
    data = (ctypes.c_ubyte * 16)(*range(16))
    signature = hmac.new(bytes(key_bytes), bytes(data), hashlib.sha256).digest()
    rv = raw.C_CreateObject(
        sh,
        ctypes.cast(tmpl, ctypes.POINTER(CK_ATTRIBUTE)),
        5,
        ctypes.byref(key),
    )
    if rv != CKR_OK:
        generated = probe_generated_instead(
            rv,
            raw,
            sh,
            key_type=CKK_GENERIC_SECRET,
            size=32,
            attrs={CKA_TOKEN: False, CKA_VERIFY: True},
        )
        if generated is None:
            emit_setup_xfail("C_CreateObject", rv, "HMAC verify key import rejected")
            cleanup()
            raise SystemExit(0)
        key = CK_OBJECT_HANDLE(generated)
        signature = bytes(32)  # nobody knows the value of this key

    # --- C_VerifyInit ---
    mech = CK_MECHANISM()
    mech.mechanism = CKM_SHA256_HMAC
    mech.pParameter = None
    mech.ulParameterLen = 0
    rv = raw.C_VerifyInit(sh, ctypes.byref(mech), key.value)
    if rv != CKR_OK:
        emit_setup_xfail("C_VerifyInit", rv, "C_VerifyInit(CKM_SHA256_HMAC) failed")
        raw.C_DestroyObject(sh, key.value)
        cleanup()
        raise SystemExit(0)

    # --- C_DestroyObject while verify operation is active ---
    destroy_rv = raw.C_DestroyObject(sh, key.value)
    print(f"DESTROY_RV:0x{destroy_rv:08x}")

    # --- C_Verify on possibly-freed state: only the right key accepts the right HMAC ---
    print(f"VERIFY_INPUT:{'right' if any(signature) else 'zeros'}")
    verify_rv = raw.C_Verify(sh, data, 16, (ctypes.c_ubyte * 32)(*signature), 32)
    print(f"VERIFY_RV:0x{verify_rv:08x}")

    cleanup()


def _destroy_derive_setup_handles(
    raw: Any, sh: int, handles: tuple[int, ...], cleanup: Callable[[], None]
) -> None:
    """Destroy each setup handle once, then run child teardown, preserving errors."""
    first_error: BaseException | None = None
    access_violation: BaseException | None = None
    for handle in handles:
        try:
            raw.C_DestroyObject(sh, handle)
        except BaseException as exc:
            if first_error is None:
                first_error = exc
            if ctypes_access_violation_code(exc) is not None:
                access_violation = exc
    try:
        cleanup()
    except BaseException as exc:
        if first_error is None:
            first_error = exc
        if ctypes_access_violation_code(exc) is not None:
            access_violation = exc
    if access_violation is not None:
        raise access_violation
    if first_error is not None:
        raise first_error


def _read_derive_peer_point(raw: Any, sh: int, pub_b_h: int) -> tuple[bool, Any]:
    """Read the peer point while distinguishing omission from a present value."""
    from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
    from pkcs11_check.testcases._probes._attribute_facts import read_required_attribute

    value = read_required_attribute(
        raw, sh, pub_b_h, CKA_EC_POINT, protocol="UAF", context="derive"
    )
    if value is MISSING_ATTRIBUTE:
        sys.stdout.flush()
        return False, None
    return True, value


def _run_derive(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """EC base private key destroyed before C_DeriveKey (use-after-destroy of base key)."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    cleanup = ctx.cleanup

    # --- generate two EC keypairs on P-256 ---

    try:
        pub_a_h, priv_a_h = gen_nist_keypair(
            raw,
            sh,
            public_attrs={CKA_DERIVE: False, CKA_TOKEN: False},
            private_attrs={CKA_DERIVE: True, CKA_TOKEN: False},
        )
    except CkrAssertionError as exc:
        emit_setup_xfail("C_GenerateKeyPair", exc.rv, "EC keypair generation rejected")
        cleanup()
        raise SystemExit(0) from None

    try:
        pub_b_h, priv_b_h = gen_nist_keypair(
            raw,
            sh,
            public_attrs={CKA_DERIVE: False, CKA_TOKEN: False},
            private_attrs={CKA_DERIVE: True, CKA_TOKEN: False},
        )
    except CkrAssertionError as exc:
        emit_setup_xfail("C_GenerateKeyPair", exc.rv, "EC keypair (peer) generation rejected")
        raw.C_DestroyObject(sh, pub_a_h)
        raw.C_DestroyObject(sh, priv_a_h)
        cleanup()
        raise SystemExit(0) from None

    # --- read the peer public-key EC point ---
    setup_handles = (pub_a_h, priv_a_h, pub_b_h, priv_b_h)
    try:
        point_present, point_value = _read_derive_peer_point(raw, sh, pub_b_h)
    except CkrAssertionError as exc:
        if isinstance(exc.rv, bool) or not isinstance(exc.rv, int) or exc.rv <= 0:
            raise
        from pkcs11_check.testcases._probes._attribute_facts import emit_uaf_setup_fact

        emit_uaf_setup_fact(state="read_error", rv=exc.rv)
        sys.stdout.flush()
        _destroy_derive_setup_handles(raw, sh, setup_handles, cleanup)
        return
    if not point_present:
        _destroy_derive_setup_handles(raw, sh, setup_handles, cleanup)
        return
    if not isinstance(point_value, bytes) or not point_value:
        from pkcs11_check.testcases._probes._attribute_facts import emit_uaf_setup_fact

        emit_uaf_setup_fact(state="unusable", value=point_value)
        sys.stdout.flush()
        _destroy_derive_setup_handles(raw, sh, setup_handles, cleanup)
        return
    try:
        normalized_point = parse_provider_ec_point(
            point_value,
            nist_curve(pub_b_h).host,
            label="derive peer CKA_EC_POINT",
        )
    except ProviderECPointEncodingError as exc:
        from pkcs11_check.testcases._probes._attribute_facts import emit_uaf_setup_fact

        emit_uaf_setup_fact(state="malformed_encoding", diagnostic=str(exc))
        sys.stdout.flush()
        _destroy_derive_setup_handles(raw, sh, setup_handles, cleanup)
        return
    except InvalidProviderECPointError as exc:
        from pkcs11_check.testcases._probes._attribute_facts import emit_uaf_setup_fact

        emit_uaf_setup_fact(state="invalid_point", diagnostic=str(exc))
        sys.stdout.flush()
        _destroy_derive_setup_handles(raw, sh, setup_handles, cleanup)
        return
    ec_point_b = normalized_point.sec1_bytes

    # Destroy peer keypair -- only the peer's public point is needed hereafter.
    raw.C_DestroyObject(sh, pub_b_h)
    raw.C_DestroyObject(sh, priv_b_h)

    # --- destroy the *base* private key before C_DeriveKey ---
    destroy_rv = raw.C_DestroyObject(sh, priv_a_h)
    print(f"DESTROY_RV:0x{destroy_rv:08x}")
    raw.C_DestroyObject(sh, pub_a_h)

    # --- derive template: a 32-byte generic-secret ---
    cls_val = CK_ULONG(CKO_SECRET_KEY)
    key_type_val = CK_ULONG(CKK_GENERIC_SECRET)
    token_false = ctypes.c_ubyte(0)
    sensitive_false = ctypes.c_ubyte(0)
    extractable_true = ctypes.c_ubyte(1)

    derive_tmpl = (CK_ATTRIBUTE * 5)()
    derive_tmpl[0].type = CKA_CLASS
    derive_tmpl[0].pValue = ctypes.cast(ctypes.pointer(cls_val), ctypes.c_void_p)
    derive_tmpl[0].ulValueLen = ctypes.sizeof(cls_val)
    derive_tmpl[1].type = CKA_KEY_TYPE
    derive_tmpl[1].pValue = ctypes.cast(ctypes.pointer(key_type_val), ctypes.c_void_p)
    derive_tmpl[1].ulValueLen = ctypes.sizeof(key_type_val)
    derive_tmpl[2].type = CKA_TOKEN
    derive_tmpl[2].pValue = ctypes.cast(ctypes.pointer(token_false), ctypes.c_void_p)
    derive_tmpl[2].ulValueLen = 1
    derive_tmpl[3].type = CKA_SENSITIVE
    derive_tmpl[3].pValue = ctypes.cast(ctypes.pointer(sensitive_false), ctypes.c_void_p)
    derive_tmpl[3].ulValueLen = 1
    derive_tmpl[4].type = CKA_EXTRACTABLE
    derive_tmpl[4].pValue = ctypes.cast(ctypes.pointer(extractable_true), ctypes.c_void_p)
    derive_tmpl[4].ulValueLen = 1

    packed_mech = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=ec_point_b)
    derived_key = CK_OBJECT_HANDLE(0)

    # --- C_DeriveKey with the already-destroyed private key handle ---
    derive_rv = raw.C_DeriveKey(
        sh,
        packed_mech.byref(),
        priv_a_h,
        ctypes.cast(derive_tmpl, ctypes.POINTER(CK_ATTRIBUTE)),
        5,
        ctypes.byref(derived_key),
    )
    print(f"DERIVE_RV:0x{derive_rv:08x}")

    if derive_rv == CKR_OK and derived_key.value != 0:
        raw.C_DestroyObject(sh, derived_key.value)

    cleanup()


def _run_cross_session(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """Token HMAC key sign-inited in session A, destroyed from session B, then C_Sign in A."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    assert ctx.slot_id is not None, "probe requires a slot (Level.LOGIN)"
    sh = ctx.sh
    slot_id = ctx.slot_id
    cleanup = ctx.cleanup

    # --- create a TOKEN sign key on session A (sh) ---
    key_bytes = (ctypes.c_ubyte * 32)(*range(32))
    cls_val = CK_ULONG(CKO_SECRET_KEY)
    key_type_val = CK_ULONG(CKK_GENERIC_SECRET)
    token_true = ctypes.c_ubyte(1)
    sign_true = ctypes.c_ubyte(1)

    label = new_object_label().encode()
    tmpl = (CK_ATTRIBUTE * 6)()
    tmpl[0].type = CKA_CLASS
    tmpl[0].pValue = ctypes.cast(ctypes.pointer(cls_val), ctypes.c_void_p)
    tmpl[0].ulValueLen = ctypes.sizeof(cls_val)
    tmpl[1].type = CKA_KEY_TYPE
    tmpl[1].pValue = ctypes.cast(ctypes.pointer(key_type_val), ctypes.c_void_p)
    tmpl[1].ulValueLen = ctypes.sizeof(key_type_val)
    tmpl[2].type = CKA_TOKEN
    tmpl[2].pValue = ctypes.cast(ctypes.pointer(token_true), ctypes.c_void_p)
    tmpl[2].ulValueLen = 1
    tmpl[3].type = CKA_VALUE
    tmpl[3].pValue = ctypes.cast(key_bytes, ctypes.c_void_p)
    tmpl[3].ulValueLen = 32
    tmpl[4].type = CKA_SIGN
    tmpl[4].pValue = ctypes.cast(ctypes.pointer(sign_true), ctypes.c_void_p)
    tmpl[4].ulValueLen = 1
    tmpl[5].type = CKA_LABEL
    tmpl[5].pValue = ctypes.cast(ctypes.c_char_p(label), ctypes.c_void_p)
    tmpl[5].ulValueLen = len(label)

    token_key = CK_OBJECT_HANDLE(0)
    value: Any = key_bytes
    rv = raw.C_CreateObject(
        sh,
        ctypes.cast(tmpl, ctypes.POINTER(CK_ATTRIBUTE)),
        6,
        ctypes.byref(token_key),
    )
    if rv != CKR_OK:
        value = None
        generated = probe_generated_instead(
            rv,
            raw,
            sh,
            key_type=CKK_GENERIC_SECRET,
            size=32,
            attrs={CKA_TOKEN: True, CKA_SIGN: True, CKA_LABEL: label},
        )
        if generated is None:
            emit_setup_xfail("C_CreateObject", rv, "TOKEN HMAC key creation not operational")
            cleanup()
            raise SystemExit(0)
        token_key = CK_OBJECT_HANDLE(generated)

    # --- open session B on the same slot ---
    try:
        further = open_in_probe(raw, slot_id)
    except CkrAssertionError as exc:
        emit_setup_xfail("C_OpenSession", exc.rv, "C_OpenSession(session B) failed")
        raw.C_DestroyObject(sh, token_key.value)
        cleanup()
        raise SystemExit(0) from None
    if further is None:
        raw.C_DestroyObject(sh, token_key.value)
        cleanup()
        raise SystemExit(0)
    sh_b, can_write = further
    # Only a read/write session may destroy a token object: where session B cannot write,
    # it signs and the session of the probe destroys.
    signer, destroyer = (sh, sh_b) if can_write else (sh_b, sh)

    # --- C_SignInit in session A with the token key ---
    mech = CK_MECHANISM()
    mech.mechanism = CKM_SHA256_HMAC
    mech.pParameter = None
    mech.ulParameterLen = 0
    data = (ctypes.c_ubyte * 16)(*range(16))
    _expect_hmac(raw, signer, mech, token_key.value, value, data)
    rv = raw.C_SignInit(signer, ctypes.byref(mech), token_key.value)
    if rv != CKR_OK:
        emit_setup_xfail("C_SignInit", rv, "C_SignInit(CKM_SHA256_HMAC) in session A failed")
        raw.C_DestroyObject(sh, token_key.value)
        raw.C_CloseSession(sh_b)
        cleanup()
        raise SystemExit(0)

    # --- C_DestroyObject from session B ---
    destroy_rv = raw.C_DestroyObject(destroyer, token_key.value)
    print(f"DESTROY_RV:0x{destroy_rv:08x}")

    # --- C_Sign in session A (operation may reference freed/invalid key) ---
    sig_len = CK_ULONG(0)
    xsession_rv = raw.C_Sign(signer, data, 16, None, ctypes.byref(sig_len))
    print(f"XSESSION_SIGN_RV:0x{xsession_rv:08x}")
    try:
        if xsession_rv == CKR_OK:
            sig_buf = (ctypes.c_ubyte * sig_len.value)()
            xsession_rv2 = raw.C_Sign(signer, data, 16, sig_buf, ctypes.byref(sig_len))
            print(f"XSESSION_SIGN_RV2:0x{xsession_rv2:08x}")
            if xsession_rv2 == CKR_OK:
                print("SIGN_OUT:" + output_bytes("C_Sign", sig_buf, sig_len.value).hex())
    except OutputLengthOverrunError:
        if destroy_rv != CKR_OK:
            raw.C_DestroyObject(destroyer, token_key.value)  # it would stay on the token
        raise

    # --- clean up session B and the token object, whose number is free once it is gone ---
    if destroy_rv != CKR_OK:
        raw.C_DestroyObject(destroyer, token_key.value)
    raw.C_CloseSession(sh_b)

    cleanup()


def _run_closed_session(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """Use the handle of a session key from another session, before and after its owner closes."""
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None and ctx.slot_id is not None, "probe requires Level.LOGIN"
    try:
        # A session key can be made in a read-only session, so either kind can own it.
        further = open_in_probe(raw, ctx.slot_id)
        if further is None:
            return
        owner = further[0]
        key = gen_aes_key(raw, owner, attrs={CKA_TOKEN: False})
    except CkrAssertionError as exc:
        function = exc.operation or "C_GenerateKey"
        emit_setup_xfail(function, exc.rv, "session key in a second session")
        return

    cipher = probe_block_cipher(ctx)

    def use_key() -> Iterator[tuple[str, int]]:
        """Yield each call and its CKR; a refused C_EncryptInit ends the sequence."""
        key_class = CK_ULONG(0)
        address = ctypes.cast(ctypes.byref(key_class), ctypes.c_void_p)
        attrs = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(CKA_CLASS, address, ctypes.sizeof(key_class)))
        yield "C_GetAttributeValue", raw.C_GetAttributeValue(sh, key, attrs, 1)
        rv = raw.C_EncryptInit(sh, cipher.packed().byref(), key)
        yield "C_EncryptInit", rv
        if rv == CKR_OK:
            block = (ctypes.c_ubyte * 16)()
            out_len = CK_ULONG(16)
            out = (ctypes.c_ubyte * 16)()
            yield "C_Encrypt", raw.C_Encrypt(sh, block, 16, out, ctypes.byref(out_len))

    for operation, rv in use_key():
        if rv != CKR_OK:
            emit_setup_xfail(operation, rv, f"{operation} from another session before the close")
            return
    rv = raw.C_CloseSession(owner)
    if rv != CKR_OK:
        emit_setup_xfail("C_CloseSession", rv, "C_CloseSession of the owner session")
        return
    # Create nothing from here on: a new object could take over the old handle.
    for operation, rv in use_key():
        print(f"{operation}:0x{rv:08x}", flush=True)
    print("OK")


def _run_ecdsa_sign(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """EC private key destroyed between C_SignInit(CKM_ECDSA) and C_Sign."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    cleanup = ctx.cleanup

    # --- generate a session EC keypair (CKA_SIGN on private) ---
    try:
        pub_h, priv_h = gen_nist_keypair(
            raw,
            sh,
            public_attrs={CKA_VERIFY: True, CKA_TOKEN: False},
            private_attrs={CKA_SIGN: True, CKA_TOKEN: False},
        )
    except AssertionError as exc:
        if child_setup_reject_known(
            exc, KEYPAIR_RUNTIME_REJECT_RVS, "EC keypair generation rejected"
        ):
            cleanup()
            raise SystemExit(0) from None
        raise

    # --- C_SignInit with CKM_ECDSA ---
    mech = CK_MECHANISM()
    mech.mechanism = CKM_ECDSA
    mech.pParameter = None
    mech.ulParameterLen = 0
    rv = raw.C_SignInit(sh, ctypes.byref(mech), priv_h)
    if rv != CKR_OK:
        emit_setup_xfail("C_SignInit", rv, "C_SignInit(CKM_ECDSA) failed")
        raw.C_DestroyObject(sh, priv_h)
        raw.C_DestroyObject(sh, pub_h)
        cleanup()
        raise SystemExit(0)

    # --- C_DestroyObject on the private key while sign operation is active ---
    destroy_rv = raw.C_DestroyObject(sh, priv_h)
    print(f"DESTROY_RV:0x{destroy_rv:08x}")

    # --- C_Sign on possibly-freed key reference (two-pass) ---
    data = (ctypes.c_ubyte * 32)(*range(32))
    sig_len = CK_ULONG(0)
    sign_rv = raw.C_Sign(sh, data, 32, None, ctypes.byref(sig_len))
    print(f"SIGN_RV:0x{sign_rv:08x}")
    if sign_rv == CKR_OK and sig_len.value > 0:
        sig_buf = (ctypes.c_ubyte * sig_len.value)()
        sign_rv2 = raw.C_Sign(sh, data, 32, sig_buf, ctypes.byref(sig_len))
        print(f"SIGN_RV2:0x{sign_rv2:08x}")
        if sign_rv2 == CKR_OK:
            print("SIGN_OUT:" + output_bytes("C_Sign", sig_buf, sig_len.value).hex())
            point = _read_public(raw, sh, pub_h, CKA_EC_POINT)
            print(f"EC_CURVE:{key_size(EC, pub_h)}")
            print("EC_POINT:" + ("" if point is None else point[0].hex()))

    raw.C_DestroyObject(sh, pub_h)
    cleanup()


_RSA_PLAINTEXT = b"key destroyed during decryption"


def _rsa_ciphertext(modulus: bytes, exponent: bytes) -> bytes | None:
    """``_RSA_PLAINTEXT`` encrypted here for the public key, or None for no usable key."""
    try:
        numbers = rsa.RSAPublicNumbers(int.from_bytes(exponent), int.from_bytes(modulus))
        blob = numbers.public_key().encrypt(_RSA_PLAINTEXT, padding.PKCS1v15())
    except ValueError:
        return None
    return blob


def _run_rsa_decrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """RSA private key destroyed between C_DecryptInit(CKM_RSA_PKCS) and C_Decrypt."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh = ctx.sh
    cleanup = ctx.cleanup

    # --- generate a session RSA-2048 keypair (CKA_DECRYPT on private) ---
    try:
        pub_h, priv_h = gen_rsa_keypair(raw, sh, 2048, usage=RSAUsage.DECRYPT)
    except AssertionError as exc:
        if child_setup_reject_known(
            exc, KEYPAIR_RUNTIME_REJECT_RVS, "RSA keypair generation rejected"
        ):
            cleanup()
            raise SystemExit(0) from None
        raise

    # A wrong ciphertext may be answered with CKR_OK and random bytes (implicit rejection), so
    # only a genuine one shows whether the right key was used.
    size = rsa_len(priv_h)
    ciphertext = (ctypes.c_ubyte * size)(0)
    public = _read_public(raw, sh, pub_h, CKA_MODULUS, CKA_PUBLIC_EXPONENT)
    if public is not None:
        genuine = _rsa_ciphertext(*public)
        if genuine is not None and len(genuine) == size:
            ciphertext = (ctypes.c_ubyte * size)(*genuine)
            print("EXPECTED:" + _RSA_PLAINTEXT.hex())
    raw.C_DestroyObject(sh, pub_h)

    # --- C_DecryptInit with CKM_RSA_PKCS ---
    mech = CK_MECHANISM()
    mech.mechanism = CKM_RSA_PKCS
    mech.pParameter = None
    mech.ulParameterLen = 0
    rv = raw.C_DecryptInit(sh, ctypes.byref(mech), priv_h)
    if rv != CKR_OK:
        print(f"DECRYPT_INIT_RV:0x{rv:08x}")
        emit_setup_xfail("C_DecryptInit", rv, "C_DecryptInit(CKM_RSA_PKCS) failed")
        raw.C_DestroyObject(sh, priv_h)
        cleanup()
        raise SystemExit(0)

    # --- C_DestroyObject on the private key while decrypt operation is active ---
    destroy_rv = raw.C_DestroyObject(sh, priv_h)
    print(f"DESTROY_RV:0x{destroy_rv:08x}")

    # --- C_Decrypt on possibly-freed key reference (two-pass) ---
    dec_len = CK_ULONG(0)
    dec_rv = raw.C_Decrypt(sh, ciphertext, len(ciphertext), None, ctypes.byref(dec_len))
    print(f"DECRYPT_RV:0x{dec_rv:08x}")
    if dec_rv == CKR_OK and dec_len.value > 0:
        dec_buf = (ctypes.c_ubyte * dec_len.value)()
        dec_rv2 = raw.C_Decrypt(sh, ciphertext, len(ciphertext), dec_buf, ctypes.byref(dec_len))
        print(f"DECRYPT_RV2:0x{dec_rv2:08x}")
        if dec_rv2 == CKR_OK:
            print("DECRYPT_OUT:" + output_bytes("C_Decrypt", dec_buf, dec_len.value).hex())

    cleanup()


_DISPATCH: dict[str, Callable[[ProbeContext, dict[str, Any]], None]] = {
    "sign": _run_sign,
    "aes_encrypt": _run_aes_encrypt,
    "aes_decrypt": _run_aes_decrypt,
    "digest": _run_digest,
    "verify": _run_verify,
    "derive": _run_derive,
    "cross_session": _run_cross_session,
    "closed_session": _run_closed_session,
    "ecdsa_sign": _run_ecdsa_sign,
    "rsa_decrypt": _run_rsa_decrypt,
}


def _main(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    probe: str = extra["probe"]
    handler = _DISPATCH.get(probe)
    if handler is None:
        raise ValueError(f"operation_state_uaf probe: unknown 'probe' value {probe!r}")
    handler(ctx, extra)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOGIN)
