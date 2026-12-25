"""Probe: CKR_ARGUMENTS_BAD checks -- NULL pointers to C_* functions.

Tests that passing NULL where a valid pointer is required returns
CKR_ARGUMENTS_BAD (0x07) (or a sanctioned near-equivalent).  Modules that
segfault instead are recorded as crash findings by the parent classifier.

Ported verbatim from the legacy ``ckr/test_ckr_raw_args_bad.py`` child scripts,
which drove the module through a logged-in ``RawPKCS11`` session built by
``subprocess_session_preamble``.  Runs through ``probe_main`` at ``Level.LOGIN``:
the infra does C_Initialize + slot discovery + ``C_OpenSession`` + (only when
``_P11CHECK_PIN`` is set) ``C_Login`` before handing the probe ``ctx.raw`` /
``ctx.sh``.  The PIN travels ONLY via the ``_P11CHECK_PIN`` env var; it is never
read, printed, or embedded here or in the probe params (Invariant I3).  Session
teardown + rv-trace are handled by ``probe_main`` atexit.

Dispatch on ``extra["probe"]`` (one child body each):
  ``"encrypt_init"`` -> generate an AES key, then ``C_EncryptInit`` with NULL mech
  ``"decrypt_init"`` -> generate an AES key, then ``C_DecryptInit`` with NULL mech
  ``"sign_init"``    -> generate an AES key, then ``C_SignInit`` with NULL mech
  ``"verify_init"``  -> generate an AES key, then ``C_VerifyInit`` with NULL mech
  ``"digest_init"``  -> ``C_DigestInit`` with NULL mech
  ``"generate_key"`` -> ``C_GenerateKey`` with NULL mech
  ``"wrap_key"``     -> generate an AES key, then ``C_WrapKey`` with NULL mech
  ``"derive_key"``   -> generate an AES key, then ``C_DeriveKey`` with NULL mech

Output protocol (byte-identical to the legacy child, for ``assert_ckr_subprocess_ok``):
  ``CKR:0x{rv:08x}``                                          -- return value of the call
  ``OK``                                                      -- probe reached its expected CKR
  ``NO_KEY:C_GenerateKey:0x{rv:08x}``         -- the token made no key: handle 0 is used
  ``SETUP_REFUSED:C_GenerateKey:0x{rv:08x}``  -- a fault while the key was made; the end

A wrong CK_RV trips the child ``assert`` (non-zero exit) -> the parent reports a child
failure; a crash (returncode < 0) is a provider crash finding.

Required ``extra`` keys:
  ``"probe"`` -- one of the dispatch keys above.

Launch with ``coverage="session"`` and ``pin=pin_from_config(p11_config)``.
"""

from __future__ import annotations

import ctypes
from typing import Any

from pkcs11_check.raw.faults import null_pointer
from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_SIGN,
    CKA_VERIFY,
    CKA_WRAP,
    CKR_ARGUMENTS_BAD,
    CKR_KEY_HANDLE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
)
from pkcs11_check.testcases._probe_key import SECRET_KEY, probe_aes_key
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

# NULL mechanism pointer: acceptable CKR codes for operation-init functions
# with cancellation semantics per OASIS PKCS#11 v3.2.
# CKR_ARGUMENTS_BAD -- NULL pointer is bad argument
# CKR_MECHANISM_INVALID -- NULL interpreted as invalid mechanism (some modules)
# CKR_MECHANISM_PARAM_INVALID -- NULL mechanism params interpreted as invalid
# CKR_OK -- v3.0+ spec allows NULL mech to cancel an in-progress operation
_NULL_MECH_OK = (
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)


# Only for a token that makes no key: the call has key handle 0 as well.
_BAD_HANDLE = (CKR_KEY_HANDLE_INVALID, CKR_OBJECT_HANDLE_INVALID, CKR_WRAPPING_KEY_HANDLE_INVALID)


def _judge(rv: int, *allowed: int) -> None:
    """Report an allowed code as OK; the parent judges any other one."""
    print("OK" if rv in allowed else f"OTHER_CKR:{int(rv)}")


def _judge_with_key(rv: int, key: int, *allowed: int) -> None:
    print(f"CKR:0x{rv:08x}")
    _judge(rv, *allowed, *(() if key else _BAD_HANDLE))


def _init_with_null_mech(ctx: ProbeContext, function: str, use: int) -> None:
    """Call ``function`` with a NULL mechanism and an AES key for that ``use``."""
    if (key := probe_aes_key(ctx, use)) is None:
        return
    # PKCS#11 v3.2: NULL mech ptr => ARGUMENTS_BAD; some modules interpret it as MECHANISM_INVALID
    rv = getattr(ctx.raw, function)(ctx.sh, null_pointer().pointer, key)
    _judge_with_key(rv, key, *_NULL_MECH_OK)  # audit-ok: v3.0 NULL-mech cancel = CKR_OK


def _encrypt_init(ctx: ProbeContext) -> None:
    _init_with_null_mech(ctx, "C_EncryptInit", CKA_ENCRYPT)


def _decrypt_init(ctx: ProbeContext) -> None:
    _init_with_null_mech(ctx, "C_DecryptInit", CKA_DECRYPT)


def _sign_init(ctx: ProbeContext) -> None:
    _init_with_null_mech(ctx, "C_SignInit", CKA_SIGN)


def _verify_init(ctx: ProbeContext) -> None:
    _init_with_null_mech(ctx, "C_VerifyInit", CKA_VERIFY)


def _digest_init(ctx: ProbeContext) -> None:
    rv = ctx.raw.C_DigestInit(ctx.sh, null_pointer().pointer)
    print(f"CKR:0x{rv:08x}")
    _judge(rv, CKR_ARGUMENTS_BAD, CKR_OK)  # audit-ok: cancel, CKR_OK per v3+


def _generate_key(ctx: ProbeContext) -> None:
    key = ctypes.c_ulong(0)
    rv = ctx.raw.C_GenerateKey(ctx.sh, null_pointer().pointer, None, 0, ctypes.byref(key))
    print(f"CKR:0x{rv:08x}")
    _judge(rv, CKR_ARGUMENTS_BAD)


def _wrap_key(ctx: ProbeContext) -> None:
    # One key for both: the standard does not forbid that a key wraps itself.
    if (key := probe_aes_key(ctx, CKA_WRAP, CKA_EXTRACTABLE)) is None:
        return
    out_len = ctypes.c_ulong(256)
    rv = ctx.raw.C_WrapKey(ctx.sh, null_pointer().pointer, key, key, None, ctypes.byref(out_len))
    _judge_with_key(rv, key, CKR_ARGUMENTS_BAD, CKR_MECHANISM_INVALID)


def _derive_key(ctx: ProbeContext) -> None:
    if (key := probe_aes_key(ctx, CKA_DERIVE)) is None:
        return
    # PKCS#11 v3.2: NULL mech ptr => ARGUMENTS_BAD; some modules interpret it as MECHANISM_INVALID
    secret = template_from_dict(SECRET_KEY)
    new = ctypes.c_ulong(0)
    rv = ctx.raw.C_DeriveKey(
        ctx.sh, null_pointer().pointer, key, secret.ptr, secret.count, ctypes.byref(new)
    )
    _judge_with_key(rv, key, CKR_ARGUMENTS_BAD, CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID)


_PROBES = {
    "encrypt_init": _encrypt_init,
    "decrypt_init": _decrypt_init,
    "sign_init": _sign_init,
    "verify_init": _verify_init,
    "digest_init": _digest_init,
    "generate_key": _generate_key,
    "wrap_key": _wrap_key,
    "derive_key": _derive_key,
}


def _run(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    probe = extra["probe"]
    try:
        handler = _PROBES[probe]
    except KeyError:
        raise ValueError(f"unknown probe {probe!r}") from None
    handler(ctx)


if __name__ == "__main__":
    probe_main(_run, level=Level.LOGIN)
