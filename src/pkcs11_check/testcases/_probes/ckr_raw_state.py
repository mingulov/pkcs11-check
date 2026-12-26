"""Probe: CKR operation-state violations driven through a logged-in RawPKCS11 session.

Five double-Init / cross-operation state-machine violations, ported verbatim from the
legacy ``ckr/test_ckr_raw_state.py`` child scripts.  Each shares a preamble that generates
a 32-byte AES key (ENCRYPT | DECRYPT | SIGN, session object) then drives the per-probe state
violation; the parent classifies the child's ``CKR:0x...`` line via ``_classify_state_ckr``.

Runs through ``probe_main`` at ``Level.LOGIN``: the infra does C_Initialize + slot discovery
+ ``C_OpenSession`` + (only when ``_P11CHECK_PIN`` is set) ``C_Login`` before handing the
probe ``ctx.raw`` / ``ctx.sh`` -- mirroring the legacy child, which opened a session and
logged in *only* when a PIN was configured.  The PIN travels ONLY via the ``_P11CHECK_PIN``
env var; it is never read, printed, or embedded here or in the probe params (Invariant I3).
This CLOSES the legacy leak that formatted the PIN literal into the generated child script.
Session teardown + rv-trace are handled by ``probe_main`` atexit, matching the legacy
``_p11check_cleanup_session`` / rv-trace setup.  All five probes run the shared keygen
(and hence require login) exactly as the legacy shared preamble did.

Dispatch on ``extra["probe"]`` (one child body each):
  ``"double_encrypt_init"``    -> two ``C_EncryptInit`` (first CKR_OK, print second rv)
  ``"encrypt_then_sign_init"`` -> ``C_EncryptInit`` then ``C_SignInit`` (print sign rv)
  ``"double_digest_init"``     -> two ``C_DigestInit`` (first CKR_OK, print second rv)
  ``"double_sign_init"``       -> two ``C_SignInit`` (first CKR_OK, print second rv)
  ``"double_decrypt_init"``    -> two ``C_DecryptInit`` (first CKR_OK, print second rv)

Output protocol (for ``assert_ckr_subprocess_ok`` + the parent ``_classify_state_ckr``):
  ``CKR:0x{rv:08x}``                   -- return value of the second *Init call
  ``OK``                               -- probe reached its expected point
  ``SETUP_REFUSED:C_GenerateKey:0x<rv>`` -- shared AES keygen refused with valid
                                       -- inputs (target untested, issue #28)

A refused first call raises ``CkrAssertionError`` with its function and code, and the common
rule judges it (``_unjudged_refusal.py``); a crash (returncode < 0) is a provider crash finding.

Required ``extra`` keys:
  ``"probe"`` -- one of the dispatch keys above.

Launch with ``coverage="session"`` and ``pin=pin_from_config(p11_config)``.
"""

from __future__ import annotations

from ctypes import cast
from typing import Any

from pkcs11_check.raw.pack import attr_bool, mech_simple
from pkcs11_check.raw.recipes import gen_secret_key, get_mechanism_list, import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE_PTR,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKK_GENERIC_SECRET,
    CKK_SHA256_HMAC,
    CKM_AES_CMAC,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKR_MECHANISM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._block_cipher import probe_block_cipher
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases._usable_sizes import ask_for_aes_key


def _template_ptr(attrs: Any) -> Any:
    return cast(attrs.array, CK_ATTRIBUTE_PTR)


def _gen_key(ctx: ProbeContext) -> int | None:
    """Generate the shared AES key (mirrors the legacy preamble).

    Returns the key handle, or ``None`` after printing the setup-refused line when
    ``C_GenerateKey`` cleanly refuses (advertised-but-not-operational keygen).
    """
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    rv, key = ask_for_aes_key(
        ctx.raw,
        ctx.sh,
        256,
        attr_bool(CKA_ENCRYPT, True),
        attr_bool(CKA_DECRYPT, True),
        attr_bool(CKA_SIGN, True),
        attr_bool(CKA_TOKEN, False),
    )
    if rv != CKR_OK:
        print(f"SETUP_REFUSED:C_GenerateKey:0x{rv:08x}")
        return None
    return key


def _double_encrypt_init(ctx: ProbeContext, key_handle: int) -> None:
    mech = probe_block_cipher(ctx).packed()
    rv1 = ctx.raw.C_EncryptInit(ctx.sh, mech.byref(), key_handle)
    expect_rv(rv1, CKR_OK)
    rv2 = ctx.raw.C_EncryptInit(ctx.sh, mech.byref(), key_handle)
    print(f"CKR:0x{rv2:08x}")
    # Second should be OPERATION_ACTIVE (or module may cancel first -> CKR_OK)
    print("OK")


def _encrypt_then_sign_init(ctx: ProbeContext, key_handle: int) -> None:
    mech = probe_block_cipher(ctx).packed()
    rv1 = ctx.raw.C_EncryptInit(ctx.sh, mech.byref(), key_handle)
    expect_rv(rv1, CKR_OK)

    sign_mech = mech_simple(CKM_AES_CMAC)  # it fits the key, so only the state is unusual
    rv2 = ctx.raw.C_SignInit(ctx.sh, sign_mech.byref(), key_handle)
    print(f"CKR:0x{rv2:08x}")
    # OPERATION_ACTIVE, OK (dual-crypto), MECHANISM_INVALID (no CMAC support),
    # KEY_FUNCTION_NOT_PERMITTED, or other init errors - all acceptable
    # The key test: did NOT segfault.
    print("OK")


def _double_digest_init(ctx: ProbeContext, _key_handle: int) -> None:
    # Child-local capability check on the resolved slot (see ckr_dual).
    if ctx.slot_id is None or int(CKM_SHA256) not in get_mechanism_list(ctx.raw, ctx.slot_id):
        print("SKIP_NO_SHA256")
        return
    mech = mech_simple(CKM_SHA256)
    rv1 = ctx.raw.C_DigestInit(ctx.sh, mech.byref())
    expect_rv(rv1, CKR_OK)

    rv2 = ctx.raw.C_DigestInit(ctx.sh, mech.byref())
    print(f"CKR:0x{rv2:08x}")
    print("OK")


def _hmac_key(ctx: ProbeContext) -> int:
    """A key for HMAC-SHA256: generated, or imported if the token cannot generate one."""
    assert ctx.sh is not None
    uses = {CKA_SIGN: True, CKA_TOKEN: False}
    generic = {CKA_KEY_TYPE: CKK_GENERIC_SECRET, CKA_VALUE_LEN: 32, **uses}
    try:
        return gen_secret_key(ctx.raw, ctx.sh, CKM_GENERIC_SECRET_KEY_GEN, generic)
    except CkrAssertionError as exc:
        if not is_clean_refusal(exc):
            raise
        refused = exc
    for key_type in (CKK_GENERIC_SECRET, CKK_SHA256_HMAC):
        try:
            return import_secret_key(ctx.raw, ctx.sh, key_type, bytes(range(32)), uses)
        except CkrAssertionError as exc:
            if not is_clean_refusal(exc):
                raise
    raise refused


def _double_sign_init(ctx: ProbeContext, key_handle: int) -> None:
    mech = mech_simple(CKM_AES_CMAC)
    rv1 = ctx.raw.C_SignInit(ctx.sh, mech.byref(), key_handle)
    if rv1 == CKR_MECHANISM_INVALID:  # the token need not offer it: HMAC with a key for it
        key_handle = _hmac_key(ctx)
        mech = mech_simple(CKM_SHA256_HMAC)
        rv1 = ctx.raw.C_SignInit(ctx.sh, mech.byref(), key_handle)
    expect_rv(rv1, CKR_OK)
    rv2 = ctx.raw.C_SignInit(ctx.sh, mech.byref(), key_handle)
    print(f"CKR:0x{rv2:08x}")
    print("OK")


def _double_decrypt_init(ctx: ProbeContext, key_handle: int) -> None:
    mech = probe_block_cipher(ctx).packed()
    rv1 = ctx.raw.C_DecryptInit(ctx.sh, mech.byref(), key_handle)
    expect_rv(rv1, CKR_OK)
    rv2 = ctx.raw.C_DecryptInit(ctx.sh, mech.byref(), key_handle)
    print(f"CKR:0x{rv2:08x}")
    print("OK")


_PROBES = {
    "double_encrypt_init": _double_encrypt_init,
    "encrypt_then_sign_init": _encrypt_then_sign_init,
    "double_digest_init": _double_digest_init,
    "double_sign_init": _double_sign_init,
    "double_decrypt_init": _double_decrypt_init,
}


def _run(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    probe = extra["probe"]
    try:
        handler = _PROBES[probe]
    except KeyError:
        raise ValueError(f"unknown probe {probe!r}") from None
    key_handle = _gen_key(ctx)
    if key_handle is None:
        return
    handler(ctx, key_handle)


if __name__ == "__main__":
    probe_main(_run, level=Level.LOGIN)
