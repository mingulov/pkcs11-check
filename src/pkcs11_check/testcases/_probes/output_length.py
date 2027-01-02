"""Probe: C_Encrypt/C_Decrypt of more than 4 GiB with a stream cipher in one call.

The child of ``security/test_output_length_truncation.py``. The input is demand-zero memory
that is only read, so it costs nothing. The output goes to `honeypot.output_region`: a pattern
stands at one place 1 MiB from the start and at the end, and after the call the probe looks at
what became of it. The end has memory of its own, so nothing that was written earlier can
stand there.

Output protocol for the parent, which gives the verdict:
  SETUP_XFAIL:<reason>        — setup rejected; parent xfails as not_operational
  TARGET_RV:0x%08x            — return value from the probed C_Encrypt / C_Decrypt call
  TARGET_RV_NAME:<name>       — human-readable name of the return value
  UNDERFILL:%d                — 1 if nothing was written 1 MiB from the start, else 0
  END:<state> 0x%x            — what stands at the end, and where that begins; see `_judge_end`
  OUT_LEN:0x%016x             — *pulEncryptedDataLen / *pulDataLen after the call

Dispatch on ``params["which"]``:
  ``"aes_ctr_encrypt"``    — AES-CTR C_Encrypt oversize-length probe
  ``"aes_ctr_decrypt"``    — AES-CTR C_Decrypt oversize-length probe
  ``"aes_ofb_encrypt"``    — AES-OFB C_Encrypt oversize-length probe
  ``"aes_ofb_decrypt"``    — AES-OFB C_Decrypt oversize-length probe
  ``"aes_cfb128_encrypt"`` — AES-CFB128 C_Encrypt oversize-length probe
  ``"aes_cfb128_decrypt"`` — AES-CFB128 C_Decrypt oversize-length probe
  ``"aes_cfb8_encrypt"``   — AES-CFB8 C_Encrypt oversize-length probe
  ``"aes_cfb8_decrypt"``   — AES-CFB8 C_Decrypt oversize-length probe
  ``"chacha20_encrypt"``   — ChaCha20 C_Encrypt oversize-length probe
  ``"chacha20_decrypt"``   — ChaCha20 C_Decrypt oversize-length probe

Required extra key:
  ``"which"`` — dispatch key (see above)
"""

from __future__ import annotations

import ctypes
import mmap
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw.pack import mech_chacha20
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    import_secret_key,
    told_attribute,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_AES_CTR_PARAMS,
    CK_MECHANISM,
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKK_AES,
    CKK_CHACHA20,
    CKM_AES_CFB8,
    CKM_AES_CFB128,
    CKM_AES_CTR,
    CKM_AES_KEY_GEN,
    CKM_AES_OFB,
    CKM_CHACHA20,
    CKM_CHACHA20_KEY_GEN,
    CKR_OK,
)
from pkcs11_check.testcases._generated_key import import_refused
from pkcs11_check.testcases._probes._emit import (
    cleanup_guard,
    emit_harness_error,
    emit_setup_xfail,
    note_large_request,
)
from pkcs11_check.testcases._probes.honeypot import (
    HoneypotUnavailable,
    OutputRegion,
    in_large_pages,
    output_region,
)
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main
from pkcs11_check.testcases._usable_sizes import aes_len, gen_aes_key
from pkcs11_check.testcases.conftest import AES_KEYGEN_RUNTIME_REJECT_RVS, is_known_refusal
from pkcs11_check.testcases.security._boundary_values import OVERSIZE_WRITE_LEN, PROBE_OFFSET
from pkcs11_check.testcases.security.conftest import child_setup_reject_known


class _SetupXfailError(Exception):
    """Internal signal: a clean setup rejection was encountered; SETUP_XFAIL already printed."""


# ---------------------------------------------------------------------------
# Key-generation helpers
# ---------------------------------------------------------------------------

_KEYGEN = {
    int(CKK_AES): ("AES", CKM_AES_KEY_GEN),
    int(CKK_CHACHA20): ("ChaCha20", CKM_CHACHA20_KEY_GEN),
}


def _setup_key(raw: Any, sh: int, key_type: int) -> tuple[int, bytes | None]:
    """A new 256-bit session key and its value, or None for the value if the module keeps it.

    An AES key has another size if the token has no AES-256.

    The value is needed only to compute what the output has to be. So a module that makes no
    readable key gets a known one, and if it takes none either, it makes one that it keeps.
    Raises _SetupXfailError on a known-clean refusal of that last request.
    """
    name, mechanism = _KEYGEN[key_type]
    length = 32
    readable = {CKA_EXTRACTABLE: True, CKA_SENSITIVE: False}
    try:
        key = gen_aes_key(raw, sh, 256, attrs=readable, mechanism=mechanism)
    except CkrAssertionError as exc:
        if not is_known_refusal(exc, AES_KEYGEN_RUNTIME_REJECT_RVS):
            raise
    else:
        if key_type == CKK_AES:
            length = aes_len(key)
        value = told_attribute(raw, sh, key, CKA_VALUE)
        if isinstance(value, bytes) and len(value) == length:
            return key, value
        destroy_quietly(raw, sh, key)
    value = bytes(range(length))
    uses = {CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True}
    try:
        return import_secret_key(raw, sh, key_type, value, attrs=uses), value
    except CkrAssertionError as exc:
        if not import_refused(exc):
            raise
    try:
        return gen_aes_key(raw, sh, 256, mechanism=mechanism), None
    except AssertionError as exc:
        if child_setup_reject_known(
            exc, AES_KEYGEN_RUNTIME_REJECT_RVS, f"{name} key generation rejected"
        ):
            raise _SetupXfailError() from exc
        raise


# ---------------------------------------------------------------------------
# Mechanism-construction helpers
# ---------------------------------------------------------------------------

#: The counter block or IV. The low 32 bits of the counter do not overflow within 4 GiB.
_AES_IV = bytes(range(1, 17))
#: The block counter starts at 0.
_CHACHA20_NONCE = bytes(range(12))


def _make_aes_ctr_mech() -> tuple[CK_MECHANISM, tuple[Any, ...]]:
    """Build a CK_MECHANISM for AES-CTR with a deterministic counter block."""
    ctr_params = CK_AES_CTR_PARAMS()
    ctr_params.ulCounterBits = 32
    ctr_params.cb[:] = _AES_IV
    mech = CK_MECHANISM()
    mech.mechanism = CKM_AES_CTR
    mech.pParameter = ctypes.cast(ctypes.pointer(ctr_params), ctypes.c_void_p)
    mech.ulParameterLen = ctypes.sizeof(ctr_params)
    return mech, (ctr_params,)


def _make_aes_iv16_mech(mech_const: int) -> tuple[CK_MECHANISM, tuple[Any, ...]]:
    """Build a CK_MECHANISM using a raw 16-byte IV (AES-OFB / AES-CFB128 / AES-CFB8)."""
    iv = (ctypes.c_ubyte * 16)(*_AES_IV)
    mech = CK_MECHANISM()
    mech.mechanism = mech_const
    mech.pParameter = ctypes.cast(iv, ctypes.c_void_p)
    mech.ulParameterLen = 16
    return mech, (iv,)


def _make_chacha20_mech() -> tuple[CK_MECHANISM, tuple[Any, ...]]:
    """Build canonical ChaCha20 params: 32-bit counter and 96-bit nonce."""
    packed = mech_chacha20(CKM_CHACHA20, _CHACHA20_NONCE)
    return packed.ck, (packed,)


# ---------------------------------------------------------------------------
# What has to stand at the end of the output
# ---------------------------------------------------------------------------

#: So many bytes are looked at 1 MiB from the start.
_SAMPLE_SIZE = 64
#: So many bytes at the end are looked at: whole blocks and the 8 bytes past 4 GiB.
_END_SIZE = 1024 + 8


def _right_end(
    mech: CK_MECHANISM, encrypt: bool, value: bytes, start: int, end: bytes
) -> bytes | None:
    """What an input of zeros gives from ``start`` on, instead of ``end``, with this key.

    The counter modes and the decryption are computed for the place itself. In the other modes
    each block depends on the one before it, so 4 GiB would have to be computed. There the first
    16 bytes are taken as they are, and the others have to follow from them.
    None if this host cannot compute it.
    """
    size = len(end)
    if mech.mechanism == CKM_CHACHA20:
        nonce = (start // 64).to_bytes(4, "little") + _CHACHA20_NONCE
        try:
            return Cipher(algorithms.ChaCha20(value, nonce), None).encryptor().update(bytes(size))
        except UnsupportedAlgorithm:  # a host in FIPS mode
            return None
    if mech.mechanism == CKM_AES_CTR:
        counter = (int.from_bytes(_AES_IV, "big") + start // 16).to_bytes(16, "big")
        return Cipher(algorithms.AES(value), modes.CTR(counter)).encryptor().update(bytes(size))
    block = Cipher(algorithms.AES(value), modes.ECB()).encryptor()  # nosec B305
    if mech.mechanism == CKM_AES_CFB128 and not encrypt:
        return (block.update(bytes(16)) * (size // 16 + 1))[:size]
    if mech.mechanism == CKM_AES_CFB8:
        if not encrypt:
            return block.update(bytes(16))[:1] * size
        before = b"".join(end[at : at + 16] for at in range(size - 16))
        return end[:16] + block.update(before)[::16]
    whole = (size - 1) // 16 * 16
    return end[:16] + block.update(end[:whole])[: size - 16]


def _may_be_zeros(mech: CK_MECHANISM, encrypt: bool) -> bool:
    """AES-CFB8 decrypts zeros to one byte again and again, which is 0 for one key in 256."""
    return bool(mech.mechanism == CKM_AES_CFB8) and not encrypt


def _judge_end(
    region: OutputRegion, mech: CK_MECHANISM, encrypt: bool, value: bytes | None
) -> tuple[str, int]:
    """Say what stands at the end of the output, and from which byte on.

    ``unwritten``: nothing was written there, or only zeros. ``wrong``: not what this key gives.
    ``right``: the bytes that the key gives at this place. ``follows``: they follow from the
    bytes before them. ``written``: something was written, and the value of the key is not
    known, or the host cannot compute what is right.
    """
    start = region.length - _END_SIZE
    unwritten = region.first_unwritten(
        start, _END_SIZE, zeros_are_data=_may_be_zeros(mech, encrypt)
    )
    if unwritten is not None:
        return "unwritten", unwritten
    end = bytes(region.mapping[start : region.length])
    right = None if value is None else _right_end(mech, encrypt, value, start, end)
    if right is None:
        return "written", start
    wrong = next((at for at, (a, b) in enumerate(zip(end, right, strict=True)) if a != b), None)
    if wrong is not None:
        return "wrong", start + wrong
    computed = mech.mechanism in (CKM_AES_CTR, CKM_CHACHA20) or (
        not encrypt and mech.mechanism != CKM_AES_OFB
    )
    return ("right" if computed else "follows"), start


# ---------------------------------------------------------------------------
# Memory for the input and the output
# ---------------------------------------------------------------------------


def _demand_zero_pair() -> tuple[mmap.mmap, OutputRegion]:
    """Memory for an input and an output of OVERSIZE_WRITE_LEN bytes.

    Raises _SetupXfailError (after printing SETUP_XFAIL:) on non-POSIX or alloc failure.
    If the output fails, the input is closed before raising.
    """
    if not hasattr(mmap, "MAP_ANONYMOUS"):
        print("SETUP_XFAIL:demand-zero honeypot needs POSIX mmap (unavailable on this platform)")
        raise _SetupXfailError()
    flags = mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS
    flags |= getattr(mmap, "MAP_NORESERVE", 0)
    try:
        in_mm = mmap.mmap(-1, OVERSIZE_WRITE_LEN, flags=flags)
    except (OSError, ValueError) as exc:
        print(f"SETUP_XFAIL:demand-zero input mmap failed: {exc}")
        raise _SetupXfailError() from exc
    in_large_pages(in_mm)
    try:
        return in_mm, output_region(OVERSIZE_WRITE_LEN)
    except HoneypotUnavailable as exc:
        in_mm.close()
        print(f"SETUP_XFAIL:demand-zero output mmap failed: {exc}")
        raise _SetupXfailError() from exc


# ---------------------------------------------------------------------------
# Shared oracle body
# ---------------------------------------------------------------------------


def _run_oracle(
    raw: Any,
    sh: int,
    *,
    init_fn: str,
    op_fn: str,
    mech: CK_MECHANISM,
    key: int,
    value: bytes | None,
) -> None:
    """Init the cipher, run the call over the oversize buffers, look at the output.

    ``value`` is the value of the key, or None if the module does not give it.
    Prints SETUP_XFAIL: and raises _SetupXfailError if Init rejects.
    Prints TARGET_RV / TARGET_RV_NAME unconditionally; UNDERFILL, END and OUT_LEN on CKR_OK.
    """
    init_rv = getattr(raw, init_fn)(sh, ctypes.byref(mech), key)
    if init_rv != CKR_OK:
        emit_setup_xfail(init_fn, init_rv, f"{init_fn} not operational")
        raise _SetupXfailError()

    # Oversize demand-zero input + output buffers.  For 1:1 stream ciphers the
    # output length equals the input length: an oversize input drives an oversize
    # write.  A truncating provider casts OVERSIZE_WRITE_LEN to 32 bits (=8),
    # processes 8 input bytes, writes ~8 output bytes -> the pattern at PROBE_OFFSET stays.
    in_mm: mmap.mmap | None = None
    out_region: OutputRegion | None = None
    in_view = None
    out_view = None
    try:
        in_mm, out_region = _demand_zero_pair()
        in_view = (ctypes.c_ubyte * OVERSIZE_WRITE_LEN).from_buffer(in_mm)
        out_region.mark_unwritten(PROBE_OFFSET, _SAMPLE_SIZE)
        out_region.mark_unwritten(OVERSIZE_WRITE_LEN - _END_SIZE, _END_SIZE)
        out_view = out_region.view
        out_len = CK_ULONG(OVERSIZE_WRITE_LEN)

        # Pass the arrays directly: ctypes converts them to the CK_BYTE_PTR arguments
        # declared by the real PKCS#11 function type without creating another exported
        # pointer that keeps the mmap alive. ``cast`` leaks an export into teardown, while
        # ``byref`` produces pointer-to-array and fails typed argument conversion (GH #11).
        try:
            note_large_request(op_fn)
            rv = getattr(raw, op_fn)(
                sh,
                in_view,
                OVERSIZE_WRITE_LEN,
                out_view,
                ctypes.byref(out_len),
            )
        except ctypes.ArgumentError as exc:
            emit_harness_error(exc, phase=f"{op_fn} dispatch")
            raise
        print(f"TARGET_RV:0x{rv:08x}")
        print(f"TARGET_RV_NAME:{ckr_name(rv)}")
        if rv == CKR_OK:
            encrypt = op_fn == "C_Encrypt"
            unwritten = out_region.first_unwritten(
                PROBE_OFFSET, _SAMPLE_SIZE, zeros_are_data=_may_be_zeros(mech, encrypt)
            )
            print(f"UNDERFILL:{unwritten is not None:d}")
            state, at = _judge_end(out_region, mech, encrypt, value)
            print(f"END:{state} 0x{at:x}")
            print(f"OUT_LEN:0x{out_len.value:016x}")
    finally:
        # Release ctypes views before their mmaps. Guarded: releasing OUR buffers is
        # harness work, so if it ever breaks again the parent blames us, not the module,
        # and the measurement printed above still reaches the verdict (GH #11).
        with cleanup_guard("output_length buffer release"):
            if in_view is not None:
                del in_view
            if out_view is not None:
                del out_view
            if in_mm is not None:
                in_mm.close()
            if out_region is not None:
                out_region.close()


# ---------------------------------------------------------------------------
# Cipher-family helpers (shared between encrypt and decrypt)
# ---------------------------------------------------------------------------


def _run_aes_ctr_cipher(ctx: ProbeContext, *, init_fn: str, op_fn: str) -> None:
    """AES-CTR demand-zero oracle (shared body for encrypt and decrypt)."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh: int = ctx.sh
    key = 0
    try:
        key, value = _setup_key(raw, sh, CKK_AES)
        mech, _refs = _make_aes_ctr_mech()
        _run_oracle(raw, sh, init_fn=init_fn, op_fn=op_fn, mech=mech, key=key, value=value)
    except _SetupXfailError:
        pass
    finally:
        if key:
            destroy_quietly(raw, sh, key)


def _run_aes_iv16_cipher(ctx: ProbeContext, *, mech_const: int, init_fn: str, op_fn: str) -> None:
    """AES-OFB / AES-CFB128 / AES-CFB8 demand-zero oracle (shared body for encrypt and decrypt)."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh: int = ctx.sh
    key = 0
    try:
        key, value = _setup_key(raw, sh, CKK_AES)
        mech, _refs = _make_aes_iv16_mech(mech_const)
        _run_oracle(raw, sh, init_fn=init_fn, op_fn=op_fn, mech=mech, key=key, value=value)
    except _SetupXfailError:
        pass
    finally:
        if key:
            destroy_quietly(raw, sh, key)


def _run_chacha20_cipher(ctx: ProbeContext, *, init_fn: str, op_fn: str) -> None:
    """ChaCha20 demand-zero oracle (shared body for encrypt and decrypt)."""
    raw = ctx.raw
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    sh: int = ctx.sh
    key = 0
    try:
        key, value = _setup_key(raw, sh, CKK_CHACHA20)
        mech, _refs = _make_chacha20_mech()
        _run_oracle(raw, sh, init_fn=init_fn, op_fn=op_fn, mech=mech, key=key, value=value)
    except _SetupXfailError:
        pass
    finally:
        if key:
            destroy_quietly(raw, sh, key)


# ---------------------------------------------------------------------------
# Dispatch functions (one per which value)
# ---------------------------------------------------------------------------


def _run_aes_ctr_encrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """AES-CTR C_Encrypt oversize-length probe."""
    _run_aes_ctr_cipher(ctx, init_fn="C_EncryptInit", op_fn="C_Encrypt")


def _run_aes_ctr_decrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """AES-CTR C_Decrypt oversize-length probe."""
    _run_aes_ctr_cipher(ctx, init_fn="C_DecryptInit", op_fn="C_Decrypt")


def _run_aes_ofb_encrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """AES-OFB C_Encrypt oversize-length probe."""
    _run_aes_iv16_cipher(ctx, mech_const=CKM_AES_OFB, init_fn="C_EncryptInit", op_fn="C_Encrypt")


def _run_aes_ofb_decrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """AES-OFB C_Decrypt oversize-length probe."""
    _run_aes_iv16_cipher(ctx, mech_const=CKM_AES_OFB, init_fn="C_DecryptInit", op_fn="C_Decrypt")


def _run_aes_cfb128_encrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """AES-CFB128 C_Encrypt oversize-length probe."""
    _run_aes_iv16_cipher(ctx, mech_const=CKM_AES_CFB128, init_fn="C_EncryptInit", op_fn="C_Encrypt")


def _run_aes_cfb128_decrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """AES-CFB128 C_Decrypt oversize-length probe."""
    _run_aes_iv16_cipher(ctx, mech_const=CKM_AES_CFB128, init_fn="C_DecryptInit", op_fn="C_Decrypt")


def _run_aes_cfb8_encrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """AES-CFB8 C_Encrypt oversize-length probe."""
    _run_aes_iv16_cipher(ctx, mech_const=CKM_AES_CFB8, init_fn="C_EncryptInit", op_fn="C_Encrypt")


def _run_aes_cfb8_decrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """AES-CFB8 C_Decrypt oversize-length probe."""
    _run_aes_iv16_cipher(ctx, mech_const=CKM_AES_CFB8, init_fn="C_DecryptInit", op_fn="C_Decrypt")


def _run_chacha20_encrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """ChaCha20 C_Encrypt oversize-length probe."""
    _run_chacha20_cipher(ctx, init_fn="C_EncryptInit", op_fn="C_Encrypt")


def _run_chacha20_decrypt(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """ChaCha20 C_Decrypt oversize-length probe."""
    _run_chacha20_cipher(ctx, init_fn="C_DecryptInit", op_fn="C_Decrypt")


_DISPATCH = {
    "aes_ctr_encrypt": _run_aes_ctr_encrypt,
    "aes_ctr_decrypt": _run_aes_ctr_decrypt,
    "aes_ofb_encrypt": _run_aes_ofb_encrypt,
    "aes_ofb_decrypt": _run_aes_ofb_decrypt,
    "aes_cfb128_encrypt": _run_aes_cfb128_encrypt,
    "aes_cfb128_decrypt": _run_aes_cfb128_decrypt,
    "aes_cfb8_encrypt": _run_aes_cfb8_encrypt,
    "aes_cfb8_decrypt": _run_aes_cfb8_decrypt,
    "chacha20_encrypt": _run_chacha20_encrypt,
    "chacha20_decrypt": _run_chacha20_decrypt,
}


def _main(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    which = extra["which"]
    if which not in _DISPATCH:
        raise ValueError(f"output_length probe: unknown 'which' value {which!r}")
    _DISPATCH[which](ctx, extra)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOGIN)
