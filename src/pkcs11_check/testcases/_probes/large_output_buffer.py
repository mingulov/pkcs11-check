"""Probe: a small result into an output buffer of 64 MiB, or of more than 32 bits can count.

The child of ``security/test_large_output_buffer.py``. Each call is made with a small buffer
first and then with untouched memory of ``params["size"]`` bytes, declared with its real size.

``params["which"]`` is ``"digest"``, ``"sign_rsa"``, ``"sign_ec"``, ``"encrypt"`` or
``"attribute"``. Output protocol, for the parent, which gives the verdict:
  SETUP_REFUSED:<function>:0x<rv> -- a call before the measurement was refused
  TARGET_RV:0x%08x  -- the answer to the call with the large buffer
  LENGTH:<small>/<large> -- the length that the module gave with each buffer
  SAME:0|1          -- whether both results are the same (always 1 for a randomized one)
  RESULT:<hex>      -- the result with the small buffer, if this computer can check it
  EC_POINT:<hex>, SIGNATURE:<hex> -- the public key, and each signature that it must verify
  BEHIND:<n>        -- how many bytes in the first 64 MiB behind the result are not zero any more
  PAGES:<n>/<all>   -- how many pages of the buffer are in memory now, if the host tells it
                       and the buffer is not larger than 64 MiB
  SECONDS:<small>/<large> -- the shortest of up to three calls with each buffer
"""

from __future__ import annotations

import ctypes
import mmap
import sys
import time
from collections.abc import Callable
from typing import Any

from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import (
    RSAUsage,
    destroy_quietly,
    gen_ec_keypair,
    gen_rsa_keypair,
    to_ubyte_buf,
)
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_ULONG,
    CKA_EC_POINT,
    CKA_LABEL,
    CKM_ECDSA,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKR_OK,
)
from pkcs11_check.testcases._block_cipher import probe_block_cipher
from pkcs11_check.testcases._probes._emit import emit_setup_refused
from pkcs11_check.testcases._probes.ckr_raw_buffer import labelled_object
from pkcs11_check.testcases._probes.honeypot import (
    SETUP_XFAIL_PREFIX,
    HoneypotUnavailable,
    output_region,
)
from pkcs11_check.testcases._probes.operation_state_uaf import _read_public
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main
from pkcs11_check.testcases._usable_sizes import gen_aes_key

LARGE = 64 << 20
DIGESTED = b"large output buffer"
SIGNED = bytes(range(1, 33))
_SMALL = 1024
_ROUNDS = 3
#: A module on another machine may send the whole buffer: one such call is enough then.
_SLOW_CALL_SECONDS = stretched(3.0)
_CHUNK = 1 << 20

#: Makes the call with an output of so many bytes: the code and the length afterwards.
Call = Callable[[Any, int], tuple[int, int]]


class _RefusedError(Exception):
    """A call that has to come before the measured one was refused."""


def _started(function: str, rv: int) -> None:
    if rv != CKR_OK:
        emit_setup_refused(function, rv)
        raise _RefusedError


def _output(call: Callable[[Any, Any], int]) -> Call:
    """``call`` for a function that has a pointer and a separate length."""

    def made(room: Any, size: int) -> tuple[int, int]:
        length = CK_ULONG(size)
        pointer = ctypes.cast(room, ctypes.POINTER(ctypes.c_ubyte))
        rv = call(pointer, ctypes.byref(length))
        return int(rv), int(length.value)

    return made


def _digest(ctx: ProbeContext) -> tuple[str, Call, list[int], bool]:
    raw, sh = ctx.raw, ctx.sh
    mechanism, data = mech_simple(CKM_SHA256), to_ubyte_buf(DIGESTED)

    def call(out: Any, length: Any) -> int:
        _started("C_DigestInit", raw.C_DigestInit(sh, mechanism.byref()))
        return int(raw.C_Digest(sh, data, len(data), out, length))

    return "C_Digest", _output(call), [], True


def _sign(ctx: ProbeContext, *, rsa: bool) -> tuple[str, Call, list[int], bool]:
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None
    if rsa:
        keys = gen_rsa_keypair(raw, sh, 2048, usage=RSAUsage.SIGN)
    else:
        keys = gen_ec_keypair(raw, sh, encode_named_curve_parameters("secp256r1"))
        point = _read_public(raw, sh, keys[0], CKA_EC_POINT)
        print("EC_POINT:" + ("" if point is None else point[0].hex()))
    mechanism = mech_simple(CKM_SHA256_RSA_PKCS if rsa else CKM_ECDSA)
    data = to_ubyte_buf(SIGNED)

    def call(out: Any, length: Any) -> int:
        _started("C_SignInit", raw.C_SignInit(sh, mechanism.byref(), keys[1]))
        return int(raw.C_Sign(sh, data, len(data), out, length))

    return "C_Sign", _output(call), list(keys), rsa


def _encrypt(ctx: ProbeContext) -> tuple[str, Call, list[int], bool]:
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None
    mechanism = probe_block_cipher(ctx).packed()
    key = gen_aes_key(raw, sh, 256)
    data = to_ubyte_buf(b"exactly 16 bytes")

    def call(out: Any, length: Any) -> int:
        _started("C_EncryptInit", raw.C_EncryptInit(sh, mechanism.byref(), key))
        return int(raw.C_Encrypt(sh, data, len(data), out, length))

    return "C_Encrypt", _output(call), [key], True


def _attribute(ctx: ProbeContext) -> tuple[str, Call, list[int], bool]:
    raw, sh = ctx.raw, ctx.sh
    handle = labelled_object(ctx, b"p11chk-large-output-buffer")
    if handle is None:
        raise _RefusedError

    def call(room: Any, size: int) -> tuple[int, int]:
        asked = CK_ATTRIBUTE()
        asked.type = CKA_LABEL
        asked.pValue = ctypes.cast(room, ctypes.c_void_p)
        asked.ulValueLen = size
        rv = raw.C_GetAttributeValue(sh, handle, ctypes.pointer(asked), 1)
        return int(rv), int(asked.ulValueLen)

    return "C_GetAttributeValue", call, [handle], True


_KINDS: dict[str, Callable[[ProbeContext], tuple[str, Call, list[int], bool]]] = {
    "digest": _digest,
    "sign_rsa": lambda ctx: _sign(ctx, rsa=True),
    "sign_ec": lambda ctx: _sign(ctx, rsa=False),
    "encrypt": _encrypt,
    "attribute": _attribute,
}


def _pages_in_memory(address: int, size: int) -> int | None:
    """How many pages of the region the process has got, or None if the host does not say."""
    if not sys.platform.startswith("linux"):
        return None
    seen = (ctypes.c_ubyte * (size // mmap.PAGESIZE))()
    try:
        mincore = ctypes.CDLL(None).mincore
    except (AttributeError, OSError):
        return None
    if mincore(ctypes.c_void_p(address), ctypes.c_size_t(size), seen) != 0:
        return None
    return sum(page & 1 for page in seen)


def _untouched(size: int) -> mmap.mmap:
    if size > LARGE:
        return output_region(size, own_start=True).mapping
    memory = mmap.mmap(-1, size)
    # With huge pages one written byte would bring 2 MiB into memory.
    small_pages = getattr(mmap, "MADV_NOHUGEPAGE", None)
    if small_pages is not None:
        try:
            memory.madvise(small_pages)
        except OSError:
            pass  # a kernel without huge pages
    return memory


def _not_zero_behind(memory: mmap.mmap, start: int) -> int:
    changed = 0
    for place in range(start, LARGE, _CHUNK):
        piece = memory[place : min(place + _CHUNK, LARGE)]
        changed += len(piece) - piece.count(0)
    return changed


def measure(which: str, ctx: ProbeContext, size: int = LARGE) -> None:
    """Make the calls and print what they did."""
    try:
        function, call, handles, same_each_time = _KINDS[which](ctx)
    except _RefusedError:
        return
    assert ctx.sh is not None
    kept: list[mmap.mmap] = []
    try:
        small_seconds, large_seconds = [], []
        for _ in range(_ROUNDS):
            room = (ctypes.c_ubyte * _SMALL)()
            begun = time.perf_counter()
            rv, small_length = call(room, _SMALL)
            small_seconds.append(time.perf_counter() - begun)
            _started(function, rv)
            result = bytes(room[: min(small_length, _SMALL)])
            if not same_each_time:
                print(f"SIGNATURE:{result.hex()}")
        if which == "digest":
            print(f"RESULT:{result.hex()}")

        for number in range(_ROUNDS):
            memory = _untouched(size)
            view = (ctypes.c_ubyte * size).from_buffer(memory)
            # `ctypes.cast` keeps the view alive in a cycle, so the memory lives as long.
            kept.append(memory)
            begun = time.perf_counter()
            rv, length = call(view, size)
            large_seconds.append(time.perf_counter() - begun)
            same = not same_each_time or memory[: len(result)] == result
            if rv == CKR_OK and not same_each_time:
                print(f"SIGNATURE:{memory[: min(length, _SMALL)].hex()}")
            if number and rv == CKR_OK and same and length == small_length:
                continue  # as with the first call
            print(f"TARGET_RV:0x{rv:08x}", flush=True)
            if rv != CKR_OK:
                return
            print(f"LENGTH:{small_length}/{length}")
            pages = _pages_in_memory(ctypes.addressof(view), size) if size <= LARGE else None
            if pages is not None:
                print(f"PAGES:{pages}/{size // mmap.PAGESIZE}")
            print(f"SAME:{int(same)}")
            print(f"BEHIND:{_not_zero_behind(memory, min(length, LARGE))}", flush=True)
            if number or large_seconds[0] > _SLOW_CALL_SECONDS:
                break
        print(f"SECONDS:{min(small_seconds):.6f}/{min(large_seconds):.6f}")
    except _RefusedError:
        return
    except HoneypotUnavailable as error:
        print(f"{SETUP_XFAIL_PREFIX}{error}")
    finally:
        for handle in handles:
            destroy_quietly(ctx.raw, ctx.sh, handle)


def _run(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    measure(str(extra["which"]), ctx, int(extra["size"]))


if __name__ == "__main__":
    probe_main(_run, level=Level.LOGIN)
