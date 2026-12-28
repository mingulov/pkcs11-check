"""ACVP AES simple mode test runners (CFB, OFB)."""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check._vector_effect import VectorCase
from pkcs11_check.classification import (
    Classification,
    classify,
    raise_strongest,
    record_as,
    set_mechanism,
)
from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.recipes import (
    _cancel_operation,
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    output_bytes,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import expect_rv, gives_no_reason, refusal_name
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_WRAP,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKK_AES,
    CKM,
    CKM_AES_CFB8,
    CKM_AES_OFB,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases._error_tuples import lists_refusal
from pkcs11_check.testcases.conftest import (
    assert_correct,
    import_secret_key_negotiated,
    is_known_refusal,
    is_refusal_without_a_reason,
)

_AES_RUNTIME_REJECT_RVS = (
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

_MCT_MULTIPART_FALLBACK_RVS = (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_OPERATION_ACTIVE,
    *_AES_RUNTIME_REJECT_RVS,
)


def _cfb1_mask(data: bytes, payload_len_bits: int) -> bytes:
    """Mask a byte string to keep only the top *payload_len_bits* bits.

    PKCS#11 CKM_AES_CFB1 processes full bytes (8 CFB1 operations per byte),
    but ACVP vectors may specify fewer significant bits via payloadLen.
    Mask the output so only the significant bits are compared.
    """
    n_bytes = (payload_len_bits + 7) // 8
    result = bytearray(n_bytes)
    for i in range(min(payload_len_bits, len(data) * 8)):
        byte_idx = i // 8
        bit_idx = 7 - (i % 8)
        if byte_idx < len(data) and (data[byte_idx] & (1 << bit_idx)):
            result[byte_idx] |= 1 << bit_idx
    return bytes(result)


def _significant(
    actual: bytes, expected: bytes, payload_len_bits: int | None
) -> tuple[bytes, bytes]:
    """Both without the bits that the vector does not use.

    An answer of another length stays as it is. The mask would fill up the bytes that are missing.
    """
    if payload_len_bits is None or payload_len_bits % 8 == 0 or len(actual) != len(expected):
        return actual, expected
    return _cfb1_mask(actual, payload_len_bits), _cfb1_mask(expected, payload_len_bits)


def _import_aes_key(
    rs: Any,
    key_bytes: bytes,
    *,
    encrypt: bool = True,
    decrypt: bool = True,
    wrap: bool = False,
    unwrap: bool = False,
    observe_import: VectorCase | None = None,
) -> int:
    """Import a raw AES key into the session as a session object."""
    attrs: dict[Any, bool] = {
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
    }
    if encrypt:
        attrs[CKA_ENCRYPT] = True
    if decrypt:
        attrs[CKA_DECRYPT] = True
    if wrap:
        attrs[CKA_WRAP] = True
    if unwrap:
        attrs[CKA_UNWRAP] = True
    return import_secret_key_negotiated(
        rs,
        int(CKK_AES),
        key_bytes,
        attrs=attrs,
        on_unsupported=observe_import.unsupported_function if observe_import is not None else None,
    )


def run_simple_encrypt_test(
    p11_module_session: Any,
    vec_id: str,
    vec: dict[str, Any],
    mech_name: str,
    mech_constant: CKM,
    mech_param_func: Callable[[], Any] | None = None,
    *,
    case: VectorCase | None = None,
) -> None:
    """Run a simple encrypt test for CFB/OFB modes.

    Args:
        p11_module_session: Pytest fixture with RawSession
        vec_id: Vector identifier string
        vec: Vector data dictionary
        mech_name: Mechanism name for has_mechanism check (e.g., "AES_CFB128")
        mech_constant: CKM constant for the mechanism
        mech_param_func: Optional function to create mechanism parameter
    """
    rs = p11_module_session
    if not rs.has_mechanism(mech_name):
        if case is not None:
            case.note_missing_mechanism(mech_name, int(mech_constant))
        pytest.skip(f"{mech_name} not supported by module")

    set_mechanism(mech_name, operation="C_Encrypt", expect_success=True)

    key = 0
    try:
        key = _import_aes_key(rs, vec["key"], encrypt=True, decrypt=False, observe_import=case)
        try:
            if mech_param_func:
                mech = mech_param_func()
            else:
                mech = mech_bytes(mech_constant, vec["iv"])
            data = vec["pt"]
            output_size = len(data)
            if case is not None:
                case.begin()
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                mech_constant,
                data,
                mech_param=mech,
                # CFB/OFB: ciphertext length == plaintext length, so skip the
                # NULL-buffer size query (one fewer round-trip per op on
                # transport-bound modules). retry recovers if a module disagrees.
                output_size_hint=output_size,
                retry_on_buffer_too_small=True,
            )
        except AssertionError as exc:
            if is_known_refusal(exc, _AES_RUNTIME_REJECT_RVS):
                classify(
                    "not_operational",
                    kind="crypto",
                    label=f"{mech_name}:encrypt",
                    summary=f"{mech_name} advertised but encrypt is not operational: {exc}",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            raise

        payload_bits = vec.get("payload_len_bits")
        ct, expected = _significant(ct, vec["ct_expected"], payload_bits)
        assert_correct(
            actual=ct,
            expected=expected,
            label=f"{mech_name}:C_Encrypt KAT {vec_id}"
            + (f" (payloadLen={payload_bits} bits)" if payload_bits is not None else ""),
            operation="C_Encrypt",
            mechanism=mech_name,
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
            on_compared=case.checked if case is not None else None,
        )
    finally:
        if key:
            destroy_quietly(rs.raw, rs.sh, key)


def run_simple_decrypt_test(
    p11_module_session: Any,
    vec_id: str,
    vec: dict[str, Any],
    mech_name: str,
    mech_constant: CKM,
    mech_param_func: Callable[[], Any] | None = None,
    *,
    case: VectorCase | None = None,
) -> None:
    """Run a simple decrypt test for CFB/OFB modes.

    Args:
        p11_module_session: Pytest fixture with RawSession
        vec_id: Vector identifier string
        vec: Vector data dictionary
        mech_name: Mechanism name for has_mechanism check
        mech_constant: CKM constant for the mechanism
        mech_param_func: Optional function to create mechanism parameter
    """
    rs = p11_module_session
    if not rs.has_mechanism(mech_name):
        if case is not None:
            case.note_missing_mechanism(mech_name, int(mech_constant))
        pytest.skip(f"{mech_name} not supported by module")

    set_mechanism(mech_name, operation="C_Decrypt", expect_success=True)

    key = 0
    try:
        key = _import_aes_key(rs, vec["key"], encrypt=False, decrypt=True, observe_import=case)
        try:
            if mech_param_func:
                mech = mech_param_func()
            else:
                mech = mech_bytes(mech_constant, vec["iv"])
            data = vec["ct"]
            output_size = len(data)
            if case is not None:
                case.begin()
            pt = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                mech_constant,
                data,
                mech_param=mech,
                # CFB/OFB: plaintext length == ciphertext length (see encrypt).
                output_size_hint=output_size,
                retry_on_buffer_too_small=True,
            )
        except AssertionError as exc:
            if is_known_refusal(exc, _AES_RUNTIME_REJECT_RVS):
                classify(
                    "not_operational",
                    kind="crypto",
                    label=f"{mech_name}:decrypt",
                    summary=f"{mech_name} advertised but decrypt is not operational: {exc}",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            raise

        payload_bits = vec.get("payload_len_bits")
        pt, expected = _significant(pt, vec["pt_expected"], payload_bits)
        assert_correct(
            actual=pt,
            expected=expected,
            label=f"{mech_name}:C_Decrypt KAT {vec_id}"
            + (f" (payloadLen={payload_bits} bits)" if payload_bits is not None else ""),
            operation="C_Decrypt",
            mechanism=mech_name,
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
            on_compared=case.checked if case is not None else None,
        )
    finally:
        if key:
            destroy_quietly(rs.raw, rs.sh, key)


_MCT_ITERATIONS = 1000


def _mct_next_iv(
    mech_constant: CKM,
    iv: bytes,
    ct: bytes,
    pt: bytes,
) -> bytes:
    """Compute the IV for the next independent MCT call.

    * CFB128/CFB8: shift register = previous ciphertext output.
      For CFB128 this is the full 16-byte ct.
      For CFB8 the 16-byte register shifts left by 1 byte; ct is appended.
    * OFB: keystream output = ct XOR pt; this becomes the next IV.
    """
    if mech_constant == CKM_AES_OFB:
        return bytes(a ^ b for a, b in zip(ct, pt))
    if mech_constant == CKM_AES_CFB8:
        return iv[1:] + ct  # shift register: drop first byte, append ct
    # CFB128 (and any other mode): IV = ciphertext output
    return ct


def _mct_enc_next_input(
    mech_constant: CKM,
    j: int,
    initial_iv: bytes,
    output_history: list[bytes],
) -> bytes:
    """Compute the next plaintext for MCT encrypt (per ACVP spec).

    CFB128/OFB: PT[1]=IV, PT[j>=2]=CT[j-2].
    CFB8: PT[1..16]=IV[0..15] (one byte each), PT[j>16]=CT[j-17].
    """
    if mech_constant == CKM_AES_CFB8:
        if j <= 16:
            return initial_iv[j - 1 : j]
        return output_history[j - 17]
    # CFB128, OFB
    if j == 1:
        return initial_iv
    return output_history[j - 2]


def _mct_dec_next_input(
    mech_constant: CKM,
    j: int,
    initial_iv: bytes,
    output_history: list[bytes],
) -> bytes:
    """Compute the next ciphertext for MCT decrypt (PT<->CT swap)."""
    if mech_constant == CKM_AES_CFB8:
        if j <= 16:
            return initial_iv[j - 1 : j]
        return output_history[j - 17]
    if j == 1:
        return initial_iv
    return output_history[j - 2]


_reported_multipart_faults: set[tuple[str, int | str]] = set()
_unraised_multipart_faults: list[Classification] = []


def reset_multipart_faults() -> None:
    """Test hook: forget what was reported."""
    _reported_multipart_faults.clear()
    _unraised_multipart_faults.clear()


def _note_multipart_fault(function: str, rv: int) -> None:
    """Record once an error that is no refusal of calls in several parts.

    The operation was already running, so also a code that gives no reason is one. The chain
    goes on with single calls.
    """
    fault = is_refusal_without_a_reason(rv) or gives_no_reason(rv)
    if not fault or (function, rv) in _reported_multipart_faults:
        return
    _reported_multipart_faults.add((function, rv))
    label = f"{function} in a chain of AES calls"
    _unraised_multipart_faults.append(
        record_as(
            "not_operational",
            label=label,
            operation=function,
            actual=rv,
            summary=f"{label} returned {refusal_name(rv)}; single calls are used (reported once)",
        )
    )


def _note_multipart_length(update_fn: str, final_fn: str, given: int, wanted: int) -> None:
    """Record once that a stream in several parts gives its bytes late, or not all of them.

    For CFB and OFB each call gives as many bytes as it takes, and there is no last part
    (PKCS#11 v3.2, tables 109 and 110). Bytes that come later are only a deviation.
    """
    key = update_fn, "late" if given == wanted else "length"
    if key in _reported_multipart_faults:
        return
    _reported_multipart_faults.add(key)
    label = f"{update_fn} in a chain of AES calls"
    if given == wanted:
        summary = f"{label} held bytes back, and {final_fn} gave them; single calls are used"
    else:
        summary = f"{label} and {final_fn} gave {given} bytes for {wanted} bytes of input"
    _unraised_multipart_faults.append(
        record_as(
            "honest_deviation" if given == wanted else "wrong_result",
            kind="crypto",
            label=label,
            operation=update_fn,
            expected=f"{wanted} bytes",
            actual=f"{given} bytes",
            spec_ref="PKCS#11 v3.2, tables 109 and 110",
            summary=f"{summary} (reported once)",
        )
    )


def _raise_multipart_faults() -> None:
    """Raise what was recorded, when the vector itself is checked."""
    faults = list(_unraised_multipart_faults)
    _unraised_multipart_faults.clear()
    raise_strongest(faults)


def _mct_update_part(
    rs: Any,
    update_fn: str,
    chunk: bytes,
) -> bytes | None:
    """Run one multipart Update chunk, returning None for clean fallback CKRs.

    The output can have another length than the input.
    """
    try:
        fn = getattr(rs.raw, update_fn)
    except AttributeError:
        return None
    in_buf = to_ubyte_buf(chunk)
    max_out = len(chunk) + 256
    out_buf = (ctypes.c_ubyte * max_out)()
    out_len = CK_ULONG(max_out)
    rv = fn(rs.sh, in_buf, len(chunk), out_buf, byref(out_len))
    if lists_refusal(rv, _MCT_MULTIPART_FALLBACK_RVS):
        _note_multipart_fault(update_fn, rv)
        return None
    expect_rv(rv, CKR_OK)
    return output_bytes(update_fn, out_buf, out_len.value)


def _mct_finish(
    rs: Any,
    final_fn: str,
) -> int | None:
    """Finish a multipart stream: the length of its last part, or None for a clean refusal."""
    try:
        fn = getattr(rs.raw, final_fn)
    except AttributeError:
        return None
    out_buf = (ctypes.c_ubyte * 256)()
    out_len = CK_ULONG(256)
    rv = fn(rs.sh, out_buf, byref(out_len))
    if lists_refusal(rv, _MCT_MULTIPART_FALLBACK_RVS):
        _note_multipart_fault(final_fn, rv)
        return None
    expect_rv(rv, CKR_OK)
    return len(output_bytes(final_fn, out_buf, out_len.value))


def _begin_chain(case: VectorCase | None) -> None:
    """One case can start several streams and fall back to scalar calls."""
    if case is not None and case.stage != "attempted":
        case.begin()


def _run_mct_multipart_stream(
    rs: Any,
    key_handle: int,
    mech_constant: CKM,
    initial_iv: bytes,
    first_input: bytes,
    *,
    init_fn: str,
    update_fn: str,
    final_fn: str,
    cancel_flag: int,
    next_input_func: Callable[[CKM, int, bytes, list[bytes]], bytes],
    case: VectorCase | None = None,
) -> bytes | None:
    """Run one CFB/OFB MCT block as a single multipart stream when supported."""
    mech = mech_bytes(mech_constant, initial_iv)
    try:
        init = getattr(rs.raw, init_fn)
    except AttributeError:
        return None

    param = mech.byref()
    _begin_chain(case)
    rv = init(rs.sh, param, key_handle)
    expect_rv(rv, CKR_OK)
    try:
        chunk = first_input
        output_history: list[bytes] = []
        taken = 0
        for j in range(_MCT_ITERATIONS):
            out = _mct_update_part(rs, update_fn, chunk)
            if out is None:
                _cancel_operation(rs.raw, rs.sh, cancel_flag)
                return None
            output_history.append(out)
            taken += len(chunk)
            if len(out) != len(chunk):
                break  # the next input depends on the missing bytes
            if j + 1 < _MCT_ITERATIONS:
                chunk = next_input_func(mech_constant, j + 1, initial_iv, output_history)
        last_part = _mct_finish(rs, final_fn)
        if last_part is None:
            _cancel_operation(rs.raw, rs.sh, cancel_flag)
            return None
        if last_part or len(output_history[-1]) != len(chunk):
            given = sum(map(len, output_history)) + last_part
            _note_multipart_length(update_fn, final_fn, given, taken)
            return None
        return output_history[-1]
    except BaseException:
        _cancel_operation(rs.raw, rs.sh, cancel_flag)
        raise


def run_multiblock_encrypt_test(
    p11_module_session: Any,
    vec_id: str,
    vec: dict[str, Any],
    mech_name: str,
    mech_constant: CKM,
    mech_param_func: Callable[[], Any] | None = None,
    *,
    case: VectorCase | None = None,
) -> None:
    """Run ACVP MCT encryption test (1000 iterations per block).

    Each MCT ``resultsArray`` entry has a unique key/IV and records the
    final ciphertext after 1000 inner encrypt-with-feedback iterations.
    The feedback pattern is mode-specific (see ACVP spec Sec.4).
    """
    rs = p11_module_session
    if not rs.has_mechanism(mech_name):
        if case is not None:
            case.note_missing_mechanism(mech_name, int(mech_constant))
        pytest.skip(f"{mech_name} not supported by module")

    set_mechanism(mech_name, operation="C_Encrypt", expect_success=True)

    blocks = vec.get("blocks", [])
    assert blocks, f"{vec_id}: No blocks found in multi-block test"

    for position, block in enumerate(blocks):
        key_handle = 0
        try:
            key_handle = _import_aes_key(
                rs,
                block["key"],
                # A later refusal cannot establish absence for an
                # already attempted chain.
                observe_import=case if position == 0 else None,
                encrypt=True,
                decrypt=False,
            )
            initial_iv = block["iv"]
            iv = initial_iv
            pt = block["pt"]
            ct_history: list[bytes] = []
            ct: bytes | None = None

            if mech_param_func is None:
                try:
                    ct = _run_mct_multipart_stream(
                        rs,
                        key_handle,
                        mech_constant,
                        initial_iv,
                        pt,
                        init_fn="C_EncryptInit",
                        update_fn="C_EncryptUpdate",
                        final_fn="C_EncryptFinal",
                        cancel_flag=int(CKF_ENCRYPT),
                        next_input_func=_mct_enc_next_input,
                        case=case,
                    )
                except AssertionError as exc:
                    if is_known_refusal(exc, _AES_RUNTIME_REJECT_RVS):
                        classify(
                            "not_operational",
                            kind="crypto",
                            label=f"{mech_name}:encrypt",
                            summary=(
                                f"{mech_name} advertised but MCT encrypt is not operational: {exc}"
                            ),
                            source=vec.get("_source"),
                            vector_id=vec.get("_vector_id"),
                        )
                    raise

            if ct is None:
                for j in range(_MCT_ITERATIONS):
                    if mech_param_func:
                        mech = mech_param_func()
                    else:
                        mech = mech_bytes(mech_constant, iv)
                    if j == 0:
                        _begin_chain(case)
                    try:
                        ct = encrypt_single(
                            rs.raw,
                            rs.sh,
                            key_handle,
                            mech_constant,
                            pt,
                            mech_param=mech,
                            # MCT inner loop is the hot path: ~100k chained ops, each
                            # a fresh init+encrypt. CFB/OFB ct len == pt len, so skip
                            # the size-query round-trip; retry recovers a bad guess.
                            output_size_hint=len(pt),
                            retry_on_buffer_too_small=True,
                        )
                    except AssertionError as exc:
                        if is_known_refusal(exc, _AES_RUNTIME_REJECT_RVS):
                            classify(
                                "not_operational",
                                kind="crypto",
                                label=f"{mech_name}:encrypt",
                                summary=(
                                    f"{mech_name} advertised but MCT encrypt is not "
                                    f"operational: {exc}"
                                ),
                                source=vec.get("_source"),
                                vector_id=vec.get("_vector_id"),
                            )
                        raise
                    ct_history.append(ct)
                    iv = _mct_next_iv(mech_constant, iv, ct, pt)
                    if j + 1 < _MCT_ITERATIONS:
                        pt = _mct_enc_next_input(
                            mech_constant,
                            j + 1,
                            initial_iv,
                            ct_history,
                        )

            assert ct is not None
            assert_correct(
                actual=ct,
                expected=block["ct_expected"],
                label=(
                    f"{mech_name}:C_Encrypt MCT KAT {vec_id} block {block['block_index']} "
                    f"({_MCT_ITERATIONS} iterations)"
                ),
                operation="C_Encrypt",
                mechanism=mech_name,
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
                on_compared=case.checked if case is not None else None,
                final_comparison=position + 1 == len(blocks),
            )
        finally:
            if key_handle:
                destroy_quietly(rs.raw, rs.sh, key_handle)

    _raise_multipart_faults()


def run_multiblock_decrypt_test(
    p11_module_session: Any,
    vec_id: str,
    vec: dict[str, Any],
    mech_name: str,
    mech_constant: CKM,
    mech_param_func: Callable[[], Any] | None = None,
    *,
    case: VectorCase | None = None,
) -> None:
    """Run ACVP MCT decryption test (1000 iterations per block).

    Mirrors the encrypt MCT with PT<->CT swapped (per ACVP spec).
    For CFB modes the IV/shift-register tracks the ciphertext input,
    not the plaintext output.
    """
    rs = p11_module_session
    if not rs.has_mechanism(mech_name):
        if case is not None:
            case.note_missing_mechanism(mech_name, int(mech_constant))
        pytest.skip(f"{mech_name} not supported by module")

    set_mechanism(mech_name, operation="C_Decrypt", expect_success=True)

    blocks = vec.get("blocks", [])
    assert blocks, f"{vec_id}: No blocks found in multi-block test"

    for position, block in enumerate(blocks):
        key_handle = 0
        try:
            key_handle = _import_aes_key(
                rs,
                block["key"],
                # A later refusal cannot establish absence for an
                # already attempted chain.
                observe_import=case if position == 0 else None,
                encrypt=False,
                decrypt=True,
            )
            initial_iv = block["iv"]
            iv = initial_iv
            ct = block["ct"]
            pt_history: list[bytes] = []
            pt: bytes | None = None

            if mech_param_func is None:
                try:
                    pt = _run_mct_multipart_stream(
                        rs,
                        key_handle,
                        mech_constant,
                        initial_iv,
                        ct,
                        init_fn="C_DecryptInit",
                        update_fn="C_DecryptUpdate",
                        final_fn="C_DecryptFinal",
                        cancel_flag=int(CKF_DECRYPT),
                        next_input_func=_mct_dec_next_input,
                        case=case,
                    )
                except AssertionError as exc:
                    if is_known_refusal(exc, _AES_RUNTIME_REJECT_RVS):
                        classify(
                            "not_operational",
                            kind="crypto",
                            label=f"{mech_name}:decrypt",
                            summary=(
                                f"{mech_name} advertised but MCT decrypt is not operational: {exc}"
                            ),
                            source=vec.get("_source"),
                            vector_id=vec.get("_vector_id"),
                        )
                    raise

            if pt is None:
                for j in range(_MCT_ITERATIONS):
                    if mech_param_func:
                        mech = mech_param_func()
                    else:
                        mech = mech_bytes(mech_constant, iv)
                    if j == 0:
                        _begin_chain(case)
                    try:
                        pt = decrypt_single(
                            rs.raw,
                            rs.sh,
                            key_handle,
                            mech_constant,
                            ct,
                            mech_param=mech,
                            # MCT inner loop (see encrypt): CFB/OFB pt len == ct len.
                            output_size_hint=len(ct),
                            retry_on_buffer_too_small=True,
                        )
                    except AssertionError as exc:
                        if is_known_refusal(exc, _AES_RUNTIME_REJECT_RVS):
                            classify(
                                "not_operational",
                                kind="crypto",
                                label=f"{mech_name}:decrypt",
                                summary=(
                                    f"{mech_name} advertised but MCT decrypt is not "
                                    f"operational: {exc}"
                                ),
                                source=vec.get("_source"),
                                vector_id=vec.get("_vector_id"),
                            )
                        raise
                    pt_history.append(pt)
                    # CFB: shift register tracks ct INPUT (not pt output)
                    iv = _mct_next_iv(mech_constant, iv, ct, pt)
                    if j + 1 < _MCT_ITERATIONS:
                        ct = _mct_dec_next_input(
                            mech_constant,
                            j + 1,
                            initial_iv,
                            pt_history,
                        )

            assert pt is not None
            assert_correct(
                actual=pt,
                expected=block["pt_expected"],
                label=(
                    f"{mech_name}:C_Decrypt MCT KAT {vec_id} block {block['block_index']} "
                    f"({_MCT_ITERATIONS} iterations)"
                ),
                operation="C_Decrypt",
                mechanism=mech_name,
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
                on_compared=case.checked if case is not None else None,
                final_comparison=position + 1 == len(blocks),
            )
        finally:
            if key_handle:
                destroy_quietly(rs.raw, rs.sh, key_handle)

    _raise_multipart_faults()
