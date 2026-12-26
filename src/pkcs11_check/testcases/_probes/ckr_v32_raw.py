"""Probe: PKCS#11 v3.2 function error conditions via a raw session.

Nine child bodies ported from the legacy ``ckr/test_ckr_v32_raw.py`` scripts,
dispatched on ``extra["probe"]``.  Each drives a v3.2 function
(``C_VerifySignatureInit`` / ``C_VerifySignature`` / ``C_EncapsulateKey`` /
``C_DecapsulateKey`` / ``C_AsyncGetID`` / ``C_WrapKeyAuthenticated``) through a
logged-in ``RawPKCS11`` session and emits phase-labelled results for the parent-side
``_check`` classifier.

Runs through ``probe_main`` at ``Level.LOGIN``: the infra does C_Initialize + slot
discovery + ``C_OpenSession`` + (only when ``_P11CHECK_PIN`` is set) ``C_Login`` before
handing the probe ``ctx.raw`` / ``ctx.sh`` -- mirroring the legacy child, which opened a
session and logged in *only* when a PIN was configured.  The PIN travels ONLY via the
``_P11CHECK_PIN`` env var; it is never read, printed, or embedded here or in the probe
params.  This CLOSES the legacy leak that formatted the PIN literal into the generated
child-script source (Invariant I3).  Session teardown + rv-trace are handled by
``probe_main`` atexit, matching the legacy ``_p11check_cleanup_session`` / rv-trace setup.

The shared v3.2-availability gate (``SKIP:no_v32`` / ``SKIP:no_v32_funcs``) runs at the
top of ``_run`` before dispatching, exactly as the legacy template did before the test body
(the legacy checked these *before* opening a session; the ordering difference is invisible in
the output, and the parent gates every method with ``@pytest.mark.needs_function`` so a
non-v3.2 module never reaches the probe).

Output protocol:
  ``SKIP:no_v32``                            -- module does not advertise the v3.2 interface
  ``SKIP:no_v32_funcs``                      -- module lacks ``C_VerifySignatureInit``
  ``NO_KEY:<function>:0x{rv:08x}``           -- the token made no key: the calls have handle 0
  ``SETUP_REFUSED:<function>:0x{rv:08x}``    -- a fault while the key was made; nothing follows
  ``RESULT:<phase>:CKR:0x{rv:08x}``           -- return value of each tested call
  ``OK:<phase>``                              -- probe reached its expected point

Provider CKRs, including unexpected clean codes, are emitted and returned normally so
the parent can distinguish provider deviations from harness failures. A crash
(returncode < 0) remains a provider crash finding.

Required ``extra`` keys:
  ``"probe"`` -- one of the dispatch keys below.

Launch with ``coverage="session"`` and ``pin=pin_from_config(p11_config)``.
"""

from __future__ import annotations

import ctypes
from typing import Any

from pkcs11_check.raw.pack import mech_simple, template_from_dict
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_VERIFY,
    CKA_WRAP,
    CKM_AES_ECB,
    CKM_ML_KEM,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_SHA256,
)
from pkcs11_check.testcases._probe_key import SECRET_KEY, probe_aes_key, probe_ml_kem_keys
from pkcs11_check.testcases._probes.session import (
    Level,
    ProbeContext,
    mechanism_advertised,
    probe_main,
)
from pkcs11_check.testcases._usable_sizes import ml_kem_ciphertext_len


def _emit_result(phase: str, rv: int) -> None:
    """Emit one provider measurement without making a child assertion."""
    print(f"RESULT:{phase}:CKR:0x{rv:08x}", flush=True)


def _emit_complete(probe: str) -> None:
    print(f"OK:{probe}", flush=True)


def _verify_signature_mech_invalid(ctx: ProbeContext) -> None:
    """C_VerifySignatureInit with an encrypt mechanism -> must reject (not CKR_OK)."""
    if (key := probe_aes_key(ctx, CKA_VERIFY)) is None:
        return
    mech = mech_simple(CKM_AES_ECB)  # AES_ECB - not a verify mechanism
    sig = (ctypes.c_ubyte * 32)(*([0] * 32))
    rv = ctx.raw.C_VerifySignatureInit(ctx.sh, mech.byref(), key, sig, 32)
    _emit_result("C_VerifySignatureInit", rv)
    _emit_complete("C_VerifySignatureInit")


def _verify_signature_no_init(ctx: ProbeContext) -> None:
    """C_VerifySignature without Init -> CKR_OPERATION_NOT_INITIALIZED."""
    data = (ctypes.c_ubyte * 16)(*([0] * 16))
    rv = ctx.raw.C_VerifySignature(ctx.sh, data, 16)
    _emit_result("C_VerifySignature", rv)
    _emit_complete("C_VerifySignature")


def _encapsulate(
    ctx: ProbeContext, phase: str, public: int, mechanism: int | None, *, length: bool = True
) -> None:
    """C_EncapsulateKey with a good key and template; None and ``length=False`` give NULL."""
    mech = None if mechanism is None else mech_simple(mechanism).byref()
    secret = template_from_dict(SECRET_KEY)
    ct = (ctypes.c_ubyte * ml_kem_ciphertext_len(public))()
    ct_len = ctypes.byref(ctypes.c_ulong(len(ct))) if length else None
    new = ctypes.c_ulong(0)
    rv = ctx.raw.C_EncapsulateKey(
        ctx.sh, mech, public, secret.ptr, secret.count, ct, ct_len, ctypes.byref(new)
    )
    _emit_result(phase, rv)


def _encapsulate_wrong_mechanism(ctx: ProbeContext) -> None:
    """C_EncapsulateKey with the mechanism that made the key -> must reject (not CKR_OK)."""
    if (keys := probe_ml_kem_keys(ctx)) is None:
        return
    _encapsulate(ctx, "C_EncapsulateKey", keys[0], CKM_ML_KEM_KEY_PAIR_GEN)
    _emit_complete("C_EncapsulateKey")


def _encapsulate_null_pointers(ctx: ProbeContext) -> None:
    """C_EncapsulateKey with NULL pointers must return CKR_ARGUMENTS_BAD without crashing."""
    if (keys := probe_ml_kem_keys(ctx)) is None:
        return
    _encapsulate(ctx, "C_EncapsulateKey.pMechanism", keys[0], None)
    _encapsulate(ctx, "C_EncapsulateKey.pulCiphertextLen", keys[0], CKM_ML_KEM, length=False)
    _emit_complete("C_EncapsulateKey_NULLs")


def _decapsulate(
    ctx: ProbeContext,
    phase: str,
    private: int,
    mechanism: int | None,
    *,
    ciphertext: bool = True,
    new_key: bool = True,
) -> None:
    """C_DecapsulateKey with a good key and template; None and False give NULL pointers.

    ML-KEM has an answer for every ciphertext of the right length.
    """
    mech = None if mechanism is None else mech_simple(mechanism).byref()
    secret = template_from_dict(SECRET_KEY)
    size = ml_kem_ciphertext_len(private)
    ct = (ctypes.c_ubyte * size)(*([0xFF] * size))
    new = ctypes.c_ulong(0)
    rv = ctx.raw.C_DecapsulateKey(
        ctx.sh,
        mech,
        private,
        secret.ptr,
        secret.count,
        ct if ciphertext else None,
        size,
        ctypes.byref(new) if new_key else None,
    )
    _emit_result(phase, rv)


def _decapsulate_wrong_mechanism(ctx: ProbeContext) -> None:
    """C_DecapsulateKey with the mechanism that made the key -> must reject (not CKR_OK)."""
    if (keys := probe_ml_kem_keys(ctx)) is None:
        return
    _decapsulate(ctx, "C_DecapsulateKey", keys[1], CKM_ML_KEM_KEY_PAIR_GEN)
    _emit_complete("C_DecapsulateKey")


def _decapsulate_null_pointers(ctx: ProbeContext) -> None:
    """C_DecapsulateKey with NULL pointers must return CKR_ARGUMENTS_BAD without crashing."""
    if (keys := probe_ml_kem_keys(ctx)) is None:
        return
    _decapsulate(ctx, "C_DecapsulateKey.pMechanism", keys[1], None)
    _decapsulate(ctx, "C_DecapsulateKey.phKey", keys[1], CKM_ML_KEM, new_key=False)
    _decapsulate(ctx, "C_DecapsulateKey.pCiphertext", keys[1], CKM_ML_KEM, ciphertext=False)
    _emit_complete("C_DecapsulateKey_NULLs")


def _async_get_id_no_operation(ctx: ProbeContext) -> None:
    """C_AsyncGetID with a valid selector and no pending async operation (fw#35)."""
    selector = b"C_Digest\0"
    name = (ctypes.c_ubyte * len(selector)).from_buffer_copy(selector)
    async_id = ctypes.c_ulong(0)
    rv = ctx.raw.C_AsyncGetID(ctx.sh, name, ctypes.byref(async_id))
    _emit_result("C_AsyncGetID", rv)
    _emit_complete("C_AsyncGetID")


def _async_get_id_empty_selector(ctx: ProbeContext) -> None:
    """C_AsyncGetID with an empty selector must return CKR_ARGUMENTS_BAD (fw#35)."""
    name = (ctypes.c_ubyte * 1)(0)
    async_id = ctypes.c_ulong(0)
    rv = ctx.raw.C_AsyncGetID(ctx.sh, name, ctypes.byref(async_id))
    _emit_result("C_AsyncGetID.empty_selector", rv)
    _emit_complete("C_AsyncGetID_empty_selector")


def _wrap_auth_wrong_mechanism(ctx: ProbeContext) -> None:
    """C_WrapKeyAuthenticated with a digest mechanism -> must reject (not CKR_OK)."""
    if not mechanism_advertised(ctx, int(CKM_SHA256)):
        # Capability absence, not a rejection observation: without the digest
        # mechanism the expectation is vacuous, so skip instead of passing.
        print("SKIP:no_sha256", flush=True)
        return
    # One key for both: the standard does not forbid that a key wraps itself.
    if (key := probe_aes_key(ctx, CKA_WRAP, CKA_EXTRACTABLE)) is None:
        return
    mech = mech_simple(CKM_SHA256)  # SHA256 - not a wrap mechanism
    ct = (ctypes.c_ubyte * 256)()
    ct_len = ctypes.c_ulong(256)
    out = (ctypes.c_ubyte * 256)()
    out_len = ctypes.c_ulong(256)
    rv = ctx.raw.C_WrapKeyAuthenticated(
        ctx.sh, mech.byref(), key, key, ct, ct_len, out, ctypes.byref(out_len)
    )
    _emit_result("C_WrapKeyAuthenticated", rv)
    _emit_complete("C_WrapKeyAuthenticated")


_PROBES = {
    "verify_signature_mech_invalid": _verify_signature_mech_invalid,
    "verify_signature_no_init": _verify_signature_no_init,
    "encapsulate_wrong_mechanism": _encapsulate_wrong_mechanism,
    "encapsulate_null_pointers": _encapsulate_null_pointers,
    "decapsulate_wrong_mechanism": _decapsulate_wrong_mechanism,
    "decapsulate_null_pointers": _decapsulate_null_pointers,
    "async_get_id_no_operation": _async_get_id_no_operation,
    "async_get_id_empty_selector": _async_get_id_empty_selector,
    "wrap_auth_wrong_mechanism": _wrap_auth_wrong_mechanism,
}


def _run(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    # Shared v3.2-availability gate (mirrors the legacy template's pre-body checks).
    if ctx.raw.interface_version != "3.2":
        print("SKIP:no_v32")
        return
    if "C_VerifySignatureInit" not in ctx.raw._funcs:
        print("SKIP:no_v32_funcs")
        return
    probe = extra["probe"]
    try:
        handler = _PROBES[probe]
    except KeyError:
        raise ValueError(f"unknown probe {probe!r}") from None
    handler(ctx)


if __name__ == "__main__":
    probe_main(_run, level=Level.LOGIN)
