"""Readability recipes on top of pkcs11_check.raw.

These helpers simplify common test patterns without hiding the underlying
PKCS#11 operations. A recipe must be mentally expandable to its raw calls.
"""

from __future__ import annotations

import ctypes
import datetime
import hashlib
import os
import sys
import warnings
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import contextmanager
from ctypes import byref
from dataclasses import dataclass, replace
from enum import Flag, auto
from typing import Any, Literal, Protocol, overload

from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.raw.rv import (
    ObjectCall,
    ever_accepted,
    last_object_call,
    note_object_call,
    same_was_accepted,
)
from pkcs11_check.refused_cleanups import note_refused_destroy

from . import key_login, types_std
from .api import RawPKCS11
from .attr_metadata import ATTR_VALUE_TYPES
from .bootstrap import get_slot_ids, login_user, open_session
from .ec import curve_bits, named_curve
from .known_state import (
    KeyRules,
    ObjectFacts,
    facts_of,
    key_facts,
    key_for,
    key_rules,
    not_destroyable,
    note_destroyable,
    object_facts,
    session_state,
    unusual,
)
from .metadata_std import ATTR_NAMES, KEY_TYPE_NAMES, MECHANISM_NAMES, OBJECT_CLASS_NAMES
from .nonce_units import start_cipher
from .pack import (
    PackedMechanism,
    TemplateArg,
    attr_bytes,
    attr_ulong,
    mech_simple,
    template,
    template_ptr_count,
)
from .parameter_sets import PUBLIC_KEY_BYTES, SIZED_BY_THE_PUBLIC_KEY
from .rng_evidence import observe_rng_flag
from .rv import (
    NO_REASON_RVS,
    CkrAssertionError,
    SizeAsked,
    ckr_name,
    expect_rv,
    is_refusal,
    is_standard_ckr,
    is_vendor_defined_ckr,
    may_contradict_import,
)
from .same_object import read_or_none, with_known_handles
from .shared_objects import (
    is_ordinary,
    is_unobjectionable,
    looks_random,
    note_given,
    note_object,
    note_refused_object,
    was_given,
)
from .struct_evidence import observe_written_members
from .types_std import (
    CK_ATTRIBUTE,
    CK_BBOOL,
    CK_MECHANISM_INFO,
    CK_OBJECT_HANDLE,
    CK_SESSION_INFO,
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CK_UNAVAILABLE_INFORMATION_32,
    CK_VERSION,
    CKA,
    CKA_ALLOWED_MECHANISMS,
    CKA_BASE,
    CKA_CERTIFICATE_TYPE,
    CKA_CLASS,
    CKA_COEFFICIENT,
    CKA_DECRYPT,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_ENCRYPT,
    CKA_EXPONENT_1,
    CKA_EXPONENT_2,
    CKA_EXTRACTABLE,
    CKA_GOSTR3410_PARAMS,
    CKA_GOSTR3411_PARAMS,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_MODULUS_BITS,
    CKA_PARAMETER_SET,
    CKA_PRIME,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_PRIME_BITS,
    CKA_PRIVATE,
    CKA_PRIVATE_EXPONENT,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_SIGN_RECOVER,
    CKA_SUBPRIME,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKA_VERIFY_RECOVER,
    CKF_ARRAY_ATTRIBUTE,
    CKF_DECRYPT,
    CKF_DIGEST,
    CKF_ENCRYPT,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKF_SIGN,
    CKF_SIGN_RECOVER,
    CKF_VERIFY,
    CKF_VERIFY_RECOVER,
    CKK,
    CKK_AES,
    CKK_DSA,
    CKK_EC,
    CKK_GOSTR3410,
    CKK_ML_DSA,
    CKK_ML_KEM,
    CKK_RSA,
    CKK_SLH_DSA,
    CKM,
    CKM_AES_KEY_GEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_RANDOM_NO_RNG,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)

_VERIFY_FAIL_RVS = (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE)
_MAX_MECHANISM_COUNT = 100_000


class CutShort(bytes):
    """The first bytes of a genuine value; ``whole`` is what the caller's buffer holds."""

    whole: bytes


def cut_short(genuine: bytes, length: int) -> CutShort:
    """Declare only *length* bytes of *genuine*, and still put all of it in the buffer.

    A module that reads past the declared length then finds the genuine rest and accepts it
    every time, not by chance. ``to_ubyte_buf`` gives the buffer and ``len`` the length;
    a copy or a slice of the value loses the rest.
    """
    assert 0 <= length < len(genuine), (length, len(genuine))
    short = CutShort(genuine[:length])
    short.whole = bytes(genuine)
    return short


def to_ubyte_buf(data: bytes) -> ctypes.Array[ctypes.c_ubyte]:
    """Convert bytes to a ctypes c_ubyte array.

    Uses ``from_buffer_copy`` so large payloads (AEAD plaintext, wrapped keys,
    signed data) copy at memcpy speed instead of per-byte Python conversion
    that ``(c_ubyte * N)(*data)`` would impose.

    A value made by ``cut_short`` gets the buffer of the whole value.
    """
    if isinstance(data, CutShort):
        data = data.whole
    n = len(data)
    if n == 0:
        return (ctypes.c_ubyte * 0)()
    return (ctypes.c_ubyte * n).from_buffer_copy(data)


class ImplausibleModuleLengthError(ValueError):
    """A module reported an absurd output length (e.g. an error sentinel left in a
    length out-param). A ``ValueError`` subclass so existing generic handlers keep
    working; collection-time probes catch the subclass to contain provider
    misbehavior without masking true harness bugs."""


class OutputLengthOverrunError(ImplausibleModuleLengthError):
    """A module returned CKR_OK claiming more output bytes than buffer capacity.

    Raised by the two-call output helpers when the final successful call
    reports a length beyond the allocated buffer (N-003). Subclasses
    :class:`ImplausibleModuleLengthError` so existing generic handlers keep
    working; carries the call name plus both lengths so the report boundary
    can classify it as provider malformed output instead of an unexplained
    exception. This post-call check cannot prevent a native provider from
    already having written out of bounds; such a crash or corruption remains
    provider evidence.
    """

    def __init__(
        self, *, call: str, capacity: int, reported: int, what: str = "output bytes"
    ) -> None:
        self.call = call
        self.capacity = capacity
        self.reported = reported
        self.what = what
        super().__init__(
            f"{call}: module returned CKR_OK claiming {reported} {what} "
            f"but buffer capacity was {capacity}"
        )


def fitting(function: str, capacity: int, reported: int, what: str = "output bytes") -> int:
    """``reported``, the length or count that came with CKR_OK, if the buffer has that much room.

    A slice up to a longer one would end at the buffer, and nobody would see that the module
    named a wrong length.
    """
    if reported > capacity:
        raise OutputLengthOverrunError(
            call=function, capacity=capacity, reported=reported, what=what
        )
    return reported


def output_bytes(function: str, buffer: Any, reported: int, *, room: int | None = None) -> bytes:
    """The output of a call of ``function`` that returned CKR_OK.

    ``room`` is the size that the module was told, if the buffer is larger than that.
    """
    capacity = len(buffer) if room is None else room
    return bytes(buffer[: fitting(function, capacity, reported)])


def output_of(function: str, rv: int, buffer: Any, reported: int) -> bytes:
    """`output_bytes`, or nothing if the call was refused."""
    return output_bytes(function, buffer, reported) if rv == CKR_OK else b""


# Default ceiling for a single module-reported output allocation (H-6). No PKCS#11
# single-shot output legitimately approaches this; a module reporting more is
# either handing back an error sentinel or probing the harness's allocator.
DEFAULT_MAX_MODULE_OUTPUT_BYTES = 1 << 30  # 1 GiB
MAX_MODULE_OUTPUT_BYTES_ENV = "PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES"


def _max_module_output_bytes() -> int:
    """Return the effective module-output allocation cap in bytes.

    ``PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES`` (plain integer bytes) overrides the
    1 GiB default for deployments with genuinely huge outputs. A missing or
    empty value quietly means the default; an unparsable or non-positive
    value warns loudly (S14, mirroring the counters flush-K knob) and fails
    closed to the default: a typo'd override must not silently disable the cap.
    """
    raw_value = os.environ.get(MAX_MODULE_OUTPUT_BYTES_ENV)
    if raw_value is None or not raw_value.strip():
        return DEFAULT_MAX_MODULE_OUTPUT_BYTES
    try:
        parsed = int(raw_value.strip())
    except ValueError:
        parsed = 0
    if parsed <= 0:
        warnings.warn(
            f"invalid {MAX_MODULE_OUTPUT_BYTES_ENV}={raw_value.strip()!r}: "
            "expected a positive int; falling back to 1 GiB",
            UserWarning,
            stacklevel=2,
        )
        return DEFAULT_MAX_MODULE_OUTPUT_BYTES
    return parsed


#: What an output buffer has before the call. With zeros there, a module that writes nothing
#: would give the right answer to every vector with an answer of zeros.
_FILL = 0xC7
#: A larger buffer is not filled, since a module can ask for one of any size.
_FILLED_UP_TO = 1 << 20


def _unwritten(size: int) -> ctypes.Array[ctypes.c_ubyte]:
    buffer = (ctypes.c_ubyte * size)()
    if size <= _FILLED_UP_TO:
        ctypes.memset(buffer, _FILL, size)
    return buffer


def _alloc_module_output(
    size: int, *, what: str, zeros: bool = False
) -> ctypes.Array[ctypes.c_ubyte]:
    """Allocate a ``CK_BYTE * size`` output buffer sized from a module-reported length.

    A conformant module reports its real output length; a module that reports an absurd
    length (e.g. an error sentinel left in the length out-param) would make the allocation
    raise an opaque ``OverflowError``/``MemoryError`` that surfaces as a cryptic harness
    error and masks the real finding.  Re-raise it as a legible
    ``ImplausibleModuleLengthError`` naming the reported size and call so the module's
    bad length report stays diagnosable.  Sizes over the cap (1 GiB by default,
    ``PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES`` to override) are rejected before
    allocating, so a garbage length cannot OOM the runner.

    The caller asks for no output then, so its operation stays active. The next test must not
    meet it, and gets another session.
    """
    cap = _max_module_output_bytes()
    if size > cap:
        request_session_reopen()
        raise ImplausibleModuleLengthError(
            f"{what}: module reported an implausible output length ({size} bytes; "
            f"cap is {cap} bytes, override with {MAX_MODULE_OUTPUT_BYTES_ENV})"
        )
    try:
        return (ctypes.c_ubyte * size)() if zeros else _unwritten(size)
    except (OverflowError, MemoryError) as exc:
        request_session_reopen()
        raise ImplausibleModuleLengthError(
            f"{what}: module reported an implausible output length ({size} bytes)"
        ) from exc


def _cancel_operation(raw: RawPKCS11, session: int, flags: int) -> None:
    """Best-effort cancel of a dangling active operation on ``session``.

    Used by single-shot recipes when the terminal call raises after a
    successful ``*Init``: without this, the session is left with an active
    operation and a later op may return a spurious ``CKR_OPERATION_ACTIVE``,
    mis-attributing a finding to the wrong call.

    Uses ``C_SessionCancel`` (PKCS#11 v3.0+, the spec-blessed way to abort an
    in-progress operation). Behaviour-based, not version-based: it simply tries
    the call. A module that does not expose ``C_SessionCancel`` (pre-v3.0, or a
    v3.x module whose function pointer is NULL) raises ``AttributeError`` from
    the binding; a malformed invocation raises ``OSError`` / ``ctypes.ArgumentError``.
    Other errors are swallowed, or they would hide the one that led here. Only a Windows
    access violation propagates: it is a crash of the module. The return value is
    ignored too: the caller verifies the effect, never the claim.
    """
    try:
        raw.C_SessionCancel(session, flags)
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
    except (AttributeError, ctypes.ArgumentError):
        # C_SessionCancel absent (pre-v3.0 / NULL pointer) or the call failed.
        # Nothing portable to do here; the caller's retry + reopen fallback (or
        # the per-test/subprocess session teardown) still bounds the leak.
        pass


# Every single-shot crypto operation class -- the mask used when recovering from
# a stale operation whose class we do not know (it may differ from the init we
# are retrying, e.g. a leftover verify op blocking a later init on a buggy module).
_ALL_OP_FLAGS = (
    CKF_ENCRYPT
    | CKF_DECRYPT
    | CKF_DIGEST
    | CKF_SIGN
    | CKF_SIGN_RECOVER
    | CKF_VERIFY
    | CKF_VERIFY_RECOVER
)


# Set when a single-shot recipe meets a CKR_OPERATION_ACTIVE it cannot clear in
# place (e.g. a v2.40 module with no C_SessionCancel, whose NULL-mechanism
# C_VerifyInit does not cancel either -- only closing+reopening the session clears
# the stale op). The module-scoped session holder consumes this on the next handout
# and reopens, so the cascade stops at one collateral failure instead of running to
# the end of the file. Process-global is safe under the per-file subprocess runner
# (one session, one thread); a spurious reopen for a function-scoped session is
# harmless.
_SESSION_REOPEN_REQUESTED = False
_LAST_OPERATION: StartedOperation | None = None
# Operations the standard keeps active after their last return, by session and C_*Init.
_KEPT_ACTIVE: dict[tuple[int, str], StartedOperation] = {}


def request_session_reopen() -> None:
    """Ask the shared-session holder to reopen before the next handout."""
    global _SESSION_REOPEN_REQUESTED
    _SESSION_REOPEN_REQUESTED = True


def session_reopen_requested() -> bool:
    """Return whether a reopen is still due, without clearing the request."""
    return _SESSION_REOPEN_REQUESTED


def consume_session_reopen_request() -> bool:
    """Return whether a reopen was requested since the last call, and clear it."""
    global _SESSION_REOPEN_REQUESTED, _LAST_OPERATION
    requested = _SESSION_REOPEN_REQUESTED
    _SESSION_REOPEN_REQUESTED = False
    if requested:
        _LAST_OPERATION = None  # it ends with the session that is replaced
        _KEPT_ACTIVE.clear()
    return requested


@dataclass(frozen=True)
class StartedOperation:
    """An operation a recipe started, and the last return about it where one is known.

    ``kept_active``: the standard keeps the operation active after that return.
    """

    session: int
    operation: str
    owner: str
    result: int | None = None
    returned_by: str | None = None
    kept_active: bool = False


@dataclass(frozen=True)
class BlockedOperation:
    """A ``C_*Init`` that met an active operation which could not be cancelled."""

    operation: str
    previous: StartedOperation | None


_BLOCK_OBSERVER: Callable[[BlockedOperation], None] | None = None


def _note_operation_started(session: int, operation: str) -> None:
    global _LAST_OPERATION
    # pytest appends the phase: "file.py::test[id] (call)".
    owner = os.environ.get("PYTEST_CURRENT_TEST", "").rsplit(" (", 1)[0]
    _LAST_OPERATION = StartedOperation(session, operation, owner)
    _KEPT_ACTIVE.pop((session, operation), None)


def _note_operation_result(rv: int) -> None:
    """Note the return of C_Verify or C_VerifyFinal, which always end the operation."""
    global _LAST_OPERATION
    if _LAST_OPERATION is not None:
        _LAST_OPERATION = replace(_LAST_OPERATION, result=int(rv))


#: Functions with an output buffer, and the C_*Init of the operation they work on.
_OUTPUT_OPERATION = {
    "C_Encrypt": "C_EncryptInit",
    "C_EncryptUpdate": "C_EncryptInit",
    "C_EncryptFinal": "C_EncryptInit",
    "C_Decrypt": "C_DecryptInit",
    "C_DecryptUpdate": "C_DecryptInit",
    "C_DecryptFinal": "C_DecryptInit",
    "C_Digest": "C_DigestInit",
    "C_DigestFinal": "C_DigestInit",
    "C_Sign": "C_SignInit",
    "C_SignFinal": "C_SignInit",
    "C_SignRecover": "C_SignRecoverInit",
    "C_VerifyRecover": "C_VerifyRecoverInit",
}


def _note_output_result(session: int, call_fn: str, rv: int, *, size_query: bool = False) -> None:
    """Note what a function with an output buffer returned about its operation.

    Such a call ends the operation "unless it returns CKR_BUFFER_TOO_SMALL or is a
    successful call [...] to determine the length of the buffer". The caller then has to
    finish or cancel the operation. A recipe that gives up there leaves it active itself.
    """
    global _LAST_OPERATION
    last = _LAST_OPERATION
    key = (session, _OUTPUT_OPERATION.get(call_fn, ""))
    if last is None or (last.session, last.operation) != key:
        return
    kept = rv == CKR_BUFFER_TOO_SMALL or (size_query and rv == CKR_OK)
    _LAST_OPERATION = replace(last, result=int(rv), returned_by=call_fn, kept_active=kept)
    if kept:
        _KEPT_ACTIVE[key] = _LAST_OPERATION
    else:
        _KEPT_ACTIVE.pop(key, None)


@contextmanager
def observe_blocked_operations(observer: Callable[[BlockedOperation], None]) -> Iterator[None]:
    """Tell ``observer`` about each blocked start. It makes no module call itself."""
    global _BLOCK_OBSERVER
    outer = _BLOCK_OBSERVER
    _BLOCK_OBSERVER = observer
    try:
        yield
    finally:
        _BLOCK_OBSERVER = outer


def _init_or_recover(
    raw: RawPKCS11, session: int, init_fn: Callable[[], int], *, operation: str = "C_*Init"
) -> int:
    """Run a single-shot ``C_*Init``; recover from a non-compliant provider's stale op.

    A ``C_*Init`` returns ``CKR_OPERATION_ACTIVE`` when an operation of that class
    is already active on the session. Some modules violate the spec by leaving
    a verify operation active after ``C_Verify`` rejects a signature ("a call to
    C_Verify always terminates the active verification operation"); on a shared
    module-scoped session that makes
    the NEXT test's ``C_*Init`` return ``CKR_OPERATION_ACTIVE`` and cascade onto
    every following test.

    Recovery is tiered and fires ONLY on ``CKR_OPERATION_ACTIVE`` (the common clean
    path runs the init exactly once, so this does not regress RPC-bound modules):

    1. ``C_SessionCancel`` the stale op and retry the init once (works on
       PKCS#11 v3.0+ modules -- cheap, same session handle).
    2. If the init still reports the op active (e.g. a v2.40 module with no
       ``C_SessionCancel``, and no other in-place cancel works), request a session
       reopen via :func:`request_session_reopen`. The recipe cannot reopen itself
       (that would change the handle the caller holds), so the current call still
       surfaces ``CKR_OPERATION_ACTIVE``; the holder reopens before the next test,
       stopping the cascade at a single collateral failure.

    The return value is surfaced unchanged (never looped, never masked); the
    genuine provider bug is reported as a FAIL by
    ``testcases/test_operation_termination.py``. A vector case on the shared session
    also reports the leak and runs again on a reopened session (``_blocked_case.py``).
    It only runs again when the standard keeps the earlier operation active.
    """
    rv = init_fn()
    if rv == CKR_OPERATION_ACTIVE:
        _cancel_operation(raw, session, _ALL_OP_FLAGS)
        rv = init_fn()
        if rv == CKR_OPERATION_ACTIVE:
            request_session_reopen()
            if _BLOCK_OBSERVER is not None:
                last = _LAST_OPERATION
                if last is not None and last.session != session:
                    last = None
                # An operation of the same kind that is still open explains the block, also
                # when the module ran an operation of another kind beside it.
                previous = _KEPT_ACTIVE.get((session, operation), last)
                _BLOCK_OBSERVER(BlockedOperation(operation, previous))
    if rv == CKR_OK:
        _note_operation_started(session, operation)
    return rv


def _resolve_mech(
    mechanism: CKM | int,
    mech_param: PackedMechanism | None,
) -> PackedMechanism:
    """Return mech_param if given, otherwise wrap mechanism as mech_simple.

    Omitted parameters always mean NULL/zero fields, including CKM_EDDSA:
    callers that need a CK_EDDSA_PARAMS structure pass one explicitly.
    """
    if mech_param is not None:
        return mech_param
    return mech_simple(mechanism)


#: Answers to a call with a buffer that can be about the buffer.
_MAY_BE_ABOUT_THE_BUFFER = (
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
)


def _keep_output(refused: CkrAssertionError, function: str, buffer: Any) -> None:
    """Keep what a refused decryption or wrap wrote, with zeros behind it."""
    if function in ("C_Decrypt", "C_WrapKey"):
        written = bytes(buffer).rstrip(bytes([_FILL]))
        refused.__dict__["output_left"] = written.ljust(len(buffer), b"\0")


def output_left_by(refused: BaseException | None) -> bytes:
    """The output buffer of a refused C_Decrypt or C_WrapKey, empty after anything else."""
    left = getattr(refused, "output_left", b"")
    return left if isinstance(left, bytes) else b""


def _two_call_output(
    raw: RawPKCS11,
    call_fn: str,
    *args: Any,
    output_size_hint: int = 0,
    retry_on_buffer_too_small: bool = False,
) -> bytes:
    """Execute a PKCS#11 function using the standard two-call size pattern.

    ``args`` are ALL arguments before the output (buffer_ptr, buffer_len_ptr) pair,
    including session. The function appends the buffer pair automatically.

    Works for: C_Encrypt, C_Sign, C_Decrypt, C_Digest, C_WrapKey, C_GetOperationState,
    C_SignFinal, C_DigestFinal.

    NOT suitable for:
    - C_EncryptUpdate / C_DecryptUpdate (conditional zero-length output, use _multipart_output)
    - C_EncryptMessage / C_DecryptMessage (extra aad args, use _message_crypto)
    - C_EncapsulateKey (output buffer not the last arg, extra handle output after it)
    - C_GetMechanismList / C_GetSlotList / C_GetAttributeValue (non-byte array types)

    ``output_size_hint`` enables single-call mode for modules that do not support the
    NULL-buffer size-query pass (e.g. for AES-GCM / AES-KEY-WRAP-KWP on some modules).
    When provided, the NULL-buffer query is skipped entirely and a single call is made
    with a pre-allocated buffer of ``output_size_hint`` bytes.  The output is truncated
    to the length reported by the module after the call.

    ``retry_on_buffer_too_small`` when True, if the second call returns
    CKR_BUFFER_TOO_SMALL and the module provides a larger required size,
    re-allocates and retries once.  Needed for modules that under-report the
    required size on the NULL-buffer query (returning plaintext length without
    AEAD tag overhead).

    Per PKCS#11 spec section 5.2, the standard two-call pattern is used when
    ``output_size_hint`` is 0: first call with NULL buffer to obtain the required size,
    then second call with a properly allocated buffer.
    """
    fn = getattr(raw, call_fn)
    session = args[0]
    if output_size_hint > 0:
        # Single-call mode: allocate upfront and call once.
        # Required for modules where passing NULL on the first
        # call either fails to set the output length or consumes the operation state.
        out_len = CK_ULONG(output_size_hint)
        out_buf = _unwritten(output_size_hint)
        rv = fn(*args, out_buf, byref(out_len))
        if (
            retry_on_buffer_too_small
            and rv == CKR_BUFFER_TOO_SMALL
            and out_len.value > output_size_hint
        ):
            # The hint under-estimated the output; the module reported the true
            # size in out_len on the failing call. Re-allocate and retry once.
            # This keeps callers that pass an exact-size hint (e.g. CFB/OFB,
            # where ciphertext length == plaintext length) correct even if a
            # module unexpectedly needs more space — the size query is skipped
            # for speed, but a wrong guess is recovered, never silently dropped.
            size = out_len.value
            out_buf = _alloc_module_output(size, what=call_fn)
            out_len = CK_ULONG(size)
            rv = fn(*args, out_buf, byref(out_len))
        _note_output_result(session, call_fn, rv)
        try:
            expect_rv(rv, CKR_OK, context=call_fn, operation=call_fn)
        except CkrAssertionError as exc:
            _keep_output(exc, call_fn, out_buf)
            raise
        return output_bytes(call_fn, out_buf, out_len.value)
    # Standard two-call pattern: query size with NULL, then allocate and call again.
    out_len = CK_ULONG(0)
    rv = fn(*args, None, byref(out_len))
    _note_output_result(session, call_fn, rv, size_query=True)
    expect_rv(rv, CKR_OK, CKR_BUFFER_TOO_SMALL, context=f"{call_fn} size query", operation=call_fn)
    size = out_len.value
    out_buf = _alloc_module_output(size, what=call_fn)
    out_len = CK_ULONG(size)
    rv = fn(*args, out_buf, byref(out_len))
    if retry_on_buffer_too_small and rv == CKR_BUFFER_TOO_SMALL and out_len.value > size:
        # Module under-reported the required size but set out_len to the
        # correct value on failure.  Re-allocate and retry.
        size = out_len.value
        out_buf = _alloc_module_output(size, what=call_fn)
        out_len = CK_ULONG(size)
        rv = fn(*args, out_buf, byref(out_len))
    _note_output_result(session, call_fn, rv)
    with_buffer = f" with a buffer of {size} bytes, the size that it had asked for"
    context = call_fn + (with_buffer if rv in _MAY_BE_ABOUT_THE_BUFFER else "")
    try:
        expect_rv(rv, CKR_OK, context=context, operation=call_fn)
    except CkrAssertionError as exc:
        exc.refused_own_size(size)
        _keep_output(exc, call_fn, out_buf)
        raise
    return output_bytes(call_fn, out_buf, out_len.value)


def quick_session(
    raw: RawPKCS11,
    slot_id: int | None = None,
    flags: int = CKF_SERIAL_SESSION | CKF_RW_SESSION,
    pin: bytes | None = None,
    user_type: int = 1,  # CKU_USER
) -> int:
    """Open a session and optionally login in one call.

    If slot_id is None, the first available slot with a token is used.
    """
    if slot_id is None:
        slots = get_slot_ids(raw)
        if not slots:
            raise RuntimeError("No slots with tokens found")
        slot_id = slots[0]

    sh = open_session(raw, slot_id, flags)

    if pin is not None:
        login_user(raw, sh, user_type, pin)

    return sh


def pack_attrs(
    attrs: Mapping[Any, Any] | None,
    *,
    skip: set[Any] | frozenset[Any] | None = None,
) -> list[Any]:
    """Convert a {attr_type: value} dict to a list of PackedAttributes.

    Uses attr_auto for spec-correct type packing based on ATTR_VALUE_TYPES.
    Skips attr types in skip set. Both `attrs` keys and `skip` members are
    treated as integers internally (CKA values are `int` subclasses); the
    parameter types are intentionally `Mapping[Any, Any]` / `set[Any]`
    because `dict`/`set` type parameters are invariant — narrower types
    would reject `dict[CKA, ...]` / `set[CKA]` at every callsite.
    """
    if not attrs:
        return []
    from .pack import attr_auto

    return [
        attr_auto(attr_type, value)
        for attr_type, value in attrs.items()
        if not (skip and attr_type in skip)
    ]


#: Numbers of a key: two ordinary ones of one length are the same request.
_KEY_NUMBERS = frozenset(
    int(attr)
    for attr in (
        CKA_VALUE,
        CKA_EC_POINT,
        CKA_MODULUS,
        CKA_PRIVATE_EXPONENT,
        CKA_PRIME_1,
        CKA_PRIME_2,
        CKA_EXPONENT_1,
        CKA_EXPONENT_2,
        CKA_COEFFICIENT,
    )
)
_NAMES = frozenset({int(CKA_ID), int(CKA_LABEL)})
#: What tells one kind of key from another: its type, and its size or curve.
_KEY_KIND = (CKA_KEY_TYPE, CKA_EC_PARAMS, CKA_PARAMETER_SET)


#: Lengths in bytes that a module may allow for a label or an ID at most. Names between the
#: same two limits are the same request: with the exact length, hardly two tests would ask for
#: the same, and a module that contradicts itself would not be noticed.
_USUAL_NAME_LIMITS = (0, 20, 32, 64)


#: How the note begins that names the attributes of a refused key generation.
ASKED_FOR = "asked for "


def _describe_value(attr: int, given: Any, is_key: bool) -> object:
    """``given`` in one form, however it was written: a name of a number is that number."""
    if isinstance(given, ctypes.Structure | ctypes.Array | bytearray):
        given = bytes(given)
    elif isinstance(given, str):
        given = given.encode()
    elif isinstance(given, datetime.date):
        given = given.strftime("%Y%m%d").encode()
    if isinstance(given, bytes):
        if attr in _NAMES:
            return ("named", sum(len(given) > most for most in _USUAL_NAME_LIMITS))
        if is_key and attr in _KEY_NUMBERS and looks_random(given):
            return len(given)
        # Never the bytes themselves: they may be a key.
        return hashlib.sha256(given).hexdigest()
    if isinstance(given, list | tuple):
        return tuple(_describe_value(attr, each, is_key) for each in given)
    if isinstance(given, int) and not isinstance(given, bool):
        return int(given)
    return repr(given)


def describe_request(*templates: Mapping[Any, Any] | None) -> tuple[object, ...]:
    """What a module decides on when it is asked for a key or object with ``templates``.

    Two ordinary keys of one type, size and set of attributes are the same request. The value
    of a secret key that a module may dislike, such as one with wrong parity, is part of it.
    """
    return tuple(_describe_template(each or {}) for each in templates)


def describe_call(
    function: str, mech: PackedMechanism, *templates: Mapping[Any, Any] | None, keys: object = ()
) -> tuple[object, ...]:
    """A request for a key with ``mech``, for `expect_rv`. Read it before the call is made.

    Another hash, KDF or stage is another request, which a module need not offer.
    """
    return (
        function,
        int(mech.ck.mechanism),
        keys,
        mech.choices(),
        describe_request(*templates),
    )


def _describe_template(attrs: Mapping[Any, Any]) -> tuple[object, ...]:
    by_size = attrs.get(CKA_CLASS) != CKO_SECRET_KEY or is_unobjectionable(attrs)
    return tuple(
        sorted(
            (
                int(attr),
                _describe_value(
                    int(attr), given, CKA_KEY_TYPE in attrs and (by_size or attr != CKA_VALUE)
                ),
            )
            for attr, given in attrs.items()
        )
    )


def size_asked(
    function: str, mechanism: int | None, *templates: Mapping[Any, Any] | None
) -> SizeAsked | None:
    """The key that ``templates`` describe, or None if they tell neither its size nor its type."""
    attrs = {int(attr): _plain(value) for each in templates for attr, value in (each or {}).items()}
    bits, given = _announced_bits(attrs), attrs.get(CKA_KEY_TYPE)
    key_type = given if isinstance(given, int) else None
    if bits is None and (mechanism is not None or key_type is None):
        return None
    return SizeAsked(function, mechanism, key_type, bits, named_curve(attrs.get(CKA_EC_PARAMS)))


def _announced_bits(attrs: Mapping[int, object]) -> int | None:
    """The size as C_GetMechanismInfo counts it for this type of key.

    That is the length of CKA_VALUE for a secret key only. For Diffie-Hellman and DSA it is the
    prime, and for the post-quantum keys the public key, also if ``attrs`` describe a private one.
    """
    if (curve := attrs.get(CKA_EC_PARAMS)) is not None:
        return curve_bits(curve)
    if isinstance(prime := attrs.get(CKA_PRIME), bytes):
        return len(prime.lstrip(b"\0")) * 8
    key_type = attrs.get(CKA_KEY_TYPE)
    if attrs.get(CKA_CLASS) == CKO_PRIVATE_KEY and key_type in SIZED_BY_THE_PUBLIC_KEY:
        parameter_set = attrs.get(CKA_PARAMETER_SET)
        if not isinstance(key_type, int) or not isinstance(parameter_set, int):
            return None
        length = PUBLIC_KEY_BYTES.get((key_type, parameter_set))
        return None if length is None else length * 8
    if (bits := _length_in_bits(attrs)) is not None:
        return bits
    prime_bits = attrs.get(CKA_PRIME_BITS)
    return prime_bits if isinstance(prime_bits, int) else None


def _length_in_bits(attrs: Mapping[int, object]) -> int | None:
    for attr, bits in ((CKA_VALUE_LEN, 8), (CKA_MODULUS_BITS, 1)):
        given = attrs.get(attr)
        if isinstance(given, bytes):
            given = int.from_bytes(given, sys.byteorder)
        if isinstance(given, int):
            return given * bits
    modulus, value = attrs.get(CKA_MODULUS), attrs.get(CKA_VALUE)
    if isinstance(modulus, bytes):
        return len(modulus.lstrip(b"\0")) * 8
    if isinstance(value, bytes):
        return len(value) * 8
    return None


def _attribute_text(attr: int, given: Any) -> str:
    """``attr`` with its value, or only its name if the value may be a secret or is long."""
    name = ATTR_NAMES.get(attr, f"0x{attr:08x}")
    if isinstance(given, bool):
        return f"{name}={str(given).upper()}"
    if isinstance(given, int):
        names = {int(CKA_CLASS): OBJECT_CLASS_NAMES, int(CKA_KEY_TYPE): KEY_TYPE_NAMES}
        return f"{name}={names.get(attr, {}).get(int(given), int(given))}"
    if isinstance(given, bytes) and attr == CKA_PUBLIC_EXPONENT:
        return f"{name}={int.from_bytes(given)}"
    if isinstance(given, bytes) and attr == CKA_EC_PARAMS and len(given) <= 32:
        return f"{name}={given.hex()}"
    return name


def _place(attrs: Mapping[Any, Any]) -> list[str]:
    """What a template without CKA_TOKEN asks for: some modules keep keys on the token only."""
    return [] if CKA_TOKEN in attrs else ["no CKA_TOKEN: a session object"]


def _expect_made(rv: int, templates: Mapping[str, Mapping[Any, Any] | None], **about: Any) -> None:
    """`expect_rv` for a key generation. The error gets a note with the attributes asked for."""
    try:
        expect_rv(rv, CKR_OK, **about)
    except CkrAssertionError as exc:
        parts = [
            side + ", ".join([_attribute_text(int(k), v) for k, v in attrs.items()] + _place(attrs))
            for side, attrs in templates.items()
            if attrs
        ]
        exc.add_note(ASKED_FOR + "; ".join(parts))
        function, mechanism = about["request"][:2]
        exc.key_size = size_asked(function, mechanism, *templates.values())
        raise


def describe_import(session: int, attrs: Mapping[Any, Any]) -> tuple[object, ...]:
    """A C_CreateObject with ``attrs`` in a session in its present state, as a request."""
    return ("C_CreateObject", session_state(session), describe_request(attrs))


def import_call(session: int, attrs: Mapping[Any, Any]) -> ObjectCall:
    """What a C_CreateObject with ``attrs`` counts as when the module says it has none."""
    return ObjectCall(
        "C_CreateObject",
        None,
        *_object_facts(attrs),
        session=session_state(session),
        attributes=unusual(attrs),
    )


def _object_facts(*templates: Mapping[Any, Any] | None) -> ObjectFacts:
    """What ``templates`` ask for.

    Without CKA_TOKEN that is a session object: PKCS#11 has CK_FALSE as its default. The
    default of CKA_PRIVATE is a choice of the module, and so not known.
    """
    attrs = {int(attr): value for each in templates for attr, value in (each or {}).items()}
    its_type = attrs.get(int(CKA_KEY_TYPE), attrs.get(int(CKA_CERTIFICATE_TYPE)))
    return ObjectFacts(
        _plain(attrs.get(int(CKA_CLASS))),
        _plain(its_type),
        _plain(attrs.get(int(CKA_TOKEN), False)),
        _plain(attrs.get(int(CKA_PRIVATE))),
        _parameters(attrs, _plain(its_type)),
    )


#: The names of the parameter sets of each key type that has them, by number.
_PARAMETER_SETS = {
    int(key_type): {
        int(value): name for name, value in vars(types_std).items() if name.startswith(prefix)
    }
    for key_type, prefix in (
        (CKK_ML_DSA, "CKP_ML_DSA_"),
        (CKK_ML_KEM, "CKP_ML_KEM_"),
        (CKK_SLH_DSA, "CKP_SLH_DSA_"),
    )
}


def _parameters(attrs: Mapping[int, Any], its_type: object) -> str | None:
    """The curve or parameter set of a key by name, or None if none of the known ones is given.

    One that is not known may be malformed, and says nothing about what the module offers.
    """
    curve, number = (_plain(attrs.get(int(attr))) for attr in (CKA_EC_PARAMS, CKA_PARAMETER_SET))
    if isinstance(curve, bytes):
        return named_curve(curve)
    sets = _PARAMETER_SETS.get(its_type, {}) if isinstance(its_type, int) else {}
    return sets.get(number) if isinstance(number, int) else None


def _expect_offered(rv: int, call: ObjectCall) -> None:
    """Judge the answer to a ``call`` with a template, which only its recipe can describe."""
    try:
        expect_rv(rv, CKR_OK, context=call.function)
    except CkrAssertionError as exc:
        _compare_with_the_same(exc, call)
        raise
    note_object_call(call)


def _compare_with_the_same(exc: CkrAssertionError, call: ObjectCall) -> None:
    """Only the same ``call`` accepted earlier contradicts its refusal.

    A policy may allow the copy or change of one kind of object, or of one attribute, and
    forbid another. If the object is not known, any accepted call of the function counts.
    """
    if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
        _set_missing(exc, call)
    elif call.session is not None:
        exc.accepted_before = call in ever_accepted
        exc.unless_before = () if exc.seen_accepted else (call,)


def _set_missing(exc: CkrAssertionError, call: ObjectCall) -> None:
    """If the module says it has no function for ``call``: compare with the calls it accepted."""
    if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
        exc.missing = call
        exc.accepted_before = exc.seen_accepted or call in ever_accepted
        exc.unless_before = () if call.session is None else (call,)


def _expect_created(rv: int, session: int, attrs: Mapping[Any, Any], sent: TemplateArg) -> None:
    """Judge the answer to C_CreateObject.

    A key that any module takes contradicts an earlier one of its kind. Everything else may be
    refused for its value, so only the very same object says something about it, and no token
    object: that may exist. Nor does an object with a label, an ID or a value that this process
    gave to another one, which may be there still.
    """
    if is_refusal(rv):
        note_refused_object(session, attrs)
    asked = describe_import(session, attrs)
    name = "C_CreateObject"
    try:
        expect_rv(rv, CKR_OK, context=name, operation=name, request=asked, details=_exactly(sent))
    except CkrAssertionError as exc:
        same = exc.same_object
        only = () if same is None or attrs.get(CKA_TOKEN) else (same,)
        if attrs.get(CKA_TOKEN) or not is_unobjectionable(attrs):
            others = (kind for kind in exc.unless_before if kind != asked)
            exc.unless_before = (*others, *(only if may_contradict_import(rv) else ()))
        if was_given(attrs):
            exc.unless_before = ()
        _set_missing(exc, import_call(session, attrs))  # not about this object, but its kind
        exc.key_size = size_asked(name, None, attrs)
        raise
    note_object(session, attrs)
    note_object_call(import_call(session, attrs))


def _exactly(sent: TemplateArg) -> tuple[object, ...]:
    """The whole of ``sent`` as the module gets it, whatever the order or Python type was.

    It is a hash because it goes to the report log, where the later files of the run are
    compared with it, and ``sent`` may hold a secret: also the wrapping key of the user.
    """
    values = sorted(
        (int(each.type), ctypes.string_at(each.pValue, each.ulValueLen) if each.ulValueLen else b"")
        for each in sent.array
    )
    return (hashlib.sha256(repr(values).encode()).hexdigest(),)


def _plain(value: Any) -> object:
    """``value`` as a number or bytes, however it was written; None for anything else."""
    if isinstance(value, bytes):
        return value
    return int(value) if isinstance(value, int) else None


_GENERATES = frozenset({"C_GenerateKey", "C_GenerateKeyPair"})


def _note_key(
    origin: str,
    handle: int,
    *templates: Mapping[Any, Any] | None,
    policy: Mapping[Any, Any] | None = None,
    object_class: int | None = None,
    made_with: int | None = None,
) -> None:
    """Remember the object that ``origin`` made: its type and size, and all its attributes.

    ``object_class`` and the type of the mechanism ``made_with`` are what the function makes if
    ``templates`` do not say it.

    ``policy`` says what it may be used for if ``templates`` do not: the size of a private
    key is in the template of its public key, but its uses are not.
    """
    note_given(*templates)
    attrs = {int(attr): _plain(value) for each in templates for attr, value in (each or {}).items()}
    # The curve says it, for both keys of a pair.
    size = None if CKA_EC_PARAMS in attrs else _length_in_bits(attrs)
    exponent = attrs.get(CKA_PUBLIC_EXPONENT)
    if isinstance(exponent, bytes):
        exponent = int.from_bytes(exponent, "big")
    value = attrs.get(CKA_VALUE)
    ordinary = not isinstance(value, bytes) or is_ordinary(value)
    rules = templates if policy is None else (policy,)
    given_as = {int(attr): value for each in rules for attr, value in (each or {}).items()}
    note_destroyable(int(handle), given_as)
    kind = tuple(attrs.get(attr) for attr in _KEY_KIND)
    key_facts[int(handle)] = (*kind, size, exponent, ordinary)
    made = {CKA_CLASS: object_class, CKA_KEY_TYPE: _type_made_by(made_with)}
    # Curve and parameter set of a private key are in the template of its public key.
    facts = _object_facts(made, *rules)
    facts = facts._replace(
        parameters=_parameters(attrs, facts.object_type), generated=origin in _GENERATES
    )
    if facts.object_class is not None:  # otherwise nobody can tell which objects are of its kind
        object_facts[int(handle)] = facts
    allowed = given_as.get(int(CKA_ALLOWED_MECHANISMS))
    # A list in a form that is not read here allows nothing for sure.
    listed = allowed if isinstance(allowed, list | tuple) else ()
    key_rules[int(handle)] = KeyRules(
        uses=frozenset(attr for attr, value in given_as.items() if value == 1),
        mechanisms=None if allowed is None else frozenset(int(each) for each in listed),
        whole=(origin, describe_request(*templates, policy)),
    )


def _type_made_by(mechanism: int | None) -> int | None:
    """The type of the keys that a CKM_*_KEY_GEN or CKM_*_KEY_PAIR_GEN makes, by its name."""
    name = MECHANISM_NAMES.get(mechanism, "") if mechanism is not None else ""
    base = name.removeprefix("CKM_").partition("_KEY_")[0]
    for key in (base, f"{base}_HMAC", base.partition("_")[0]):
        if (found := getattr(types_std, f"CKK_{key}", None)) is not None:
            return int(found)
    return None


class KeyObserver(Protocol):
    """What wants to know about generated keys and their signatures."""

    def made(
        self, raw: Any, session: int, key: int, mechanism: int, attribute: int, asked: object
    ) -> None: ...

    def signed(self, key: int, signature: bytes) -> None: ...


_KEY_OBSERVER: KeyObserver | None = None


@contextmanager
def observe_keys(observer: KeyObserver) -> Iterator[None]:
    """Tell ``observer`` about each generated key with a requested strength, and signatures."""
    global _KEY_OBSERVER
    outer = _KEY_OBSERVER
    _KEY_OBSERVER = observer
    try:
        yield
    finally:
        _KEY_OBSERVER = outer


def gen_secret_key(
    raw: RawPKCS11,
    sh: int,
    mechanism: int | PackedMechanism,
    attrs: Mapping[Any, Any],
    *,
    context: str | None = None,
    handle: CK_OBJECT_HANDLE | None = None,
) -> int:
    """Call C_GenerateKey with exactly ``attrs``, for a key or domain parameters.

    The request is described to `expect_rv`: the refusal of one kind of key does not
    contradict that the module made another kind, whichever test came first.
    ``handle`` receives what the module wrote, also with an error, for a caller that cleans up.
    """
    tmpl = template(*pack_attrs(attrs))
    mech = mechanism if isinstance(mechanism, PackedMechanism) else mech_simple(mechanism)
    sent, details = mech.byref(), mech.describe()  # before the module writes an IV there
    asked = describe_call("C_GenerateKey", mech, attrs)
    key = CK_OBJECT_HANDLE(0) if handle is None else handle
    rv = raw.C_GenerateKey(sh, sent, tmpl.ptr, tmpl.count, byref(key))
    _expect_made(rv, {"": attrs}, context=context, request=asked, details=details)
    made = None if CKA_PRIME_BITS in attrs else CKO_SECRET_KEY  # or domain parameters
    _note_key(
        "C_GenerateKey",
        key.value,
        attrs,
        object_class=made,
        made_with=int(mech.ck.mechanism),
    )
    return key.value


def gen_aes_key(
    raw: RawPKCS11,
    sh: int,
    bits: int = 256,
    attrs: Mapping[Any, Any] | None = None,
    mechanism: int = CKM_AES_KEY_GEN,
) -> int:
    """Generate an AES key with explicit attributes."""
    _defaults: dict[int, Any] = {
        CKA_ENCRYPT: True,
        CKA_DECRYPT: True,
    }
    if mechanism == CKM_AES_KEY_GEN:
        _defaults[CKA_KEY_TYPE] = CKK_AES
    if attrs:
        _defaults.update(attrs)
    _defaults.pop(CKA_VALUE_LEN, None)
    key = gen_secret_key(raw, sh, mechanism, {CKA_VALUE_LEN: bits // 8, **_defaults})
    if _KEY_OBSERVER is not None:
        _KEY_OBSERVER.made(raw, sh, key, int(mechanism), int(CKA_VALUE_LEN), bits // 8)
    return key


def gen_keypair(
    raw: RawPKCS11,
    session: int,
    mechanism: int,
    pub_base: list[Any],
    priv_base: list[Any],
    public_attrs: Mapping[Any, Any] | None,
    private_attrs: Mapping[Any, Any] | None,
    pub_skip: set[Any] | frozenset[Any] | None = None,
) -> tuple[int, int]:
    """Shared keypair generation logic."""
    pub_packed = pub_base + pack_attrs(public_attrs, skip=pub_skip)
    priv_packed = priv_base + pack_attrs(private_attrs)
    pub_tmpl = template(*pub_packed)
    priv_tmpl = template(*priv_packed)
    mech = mech_simple(mechanism)
    pub_handle = CK_OBJECT_HANDLE(0)
    priv_handle = CK_OBJECT_HANDLE(0)

    rv = raw.C_GenerateKeyPair(
        session,
        mech.byref(),
        pub_tmpl.ptr,
        pub_tmpl.count,
        priv_tmpl.ptr,
        priv_tmpl.count,
        byref(pub_handle),
        byref(priv_handle),
    )
    fixed = [
        {
            int(attr.attribute.type): ctypes.string_at(
                attr.attribute.pValue, attr.attribute.ulValueLen
            )
            for attr in base
        }
        for base in (pub_base, priv_base)
    ]
    asked = describe_request(*fixed, public_attrs, private_attrs)
    numbers = {
        attr: int.from_bytes(given, sys.byteorder) if attr == CKA_MODULUS_BITS else given
        for attr, given in fixed[0].items()
    }
    both: dict[str, Mapping[Any, Any]] = {
        "public key: ": numbers | dict(public_attrs or {}),
        "private key: ": fixed[1] | dict(private_attrs or {}),
    }
    name = "C_GenerateKeyPair"
    _expect_made(rv, both, context=name, request=(name, int(mechanism), asked))
    _note_key(
        "C_GenerateKeyPair",
        pub_handle.value,
        {CKA_KEY_TYPE: int(mechanism)},
        fixed[0],
        public_attrs,
        policy=public_attrs or {},
        object_class=CKO_PUBLIC_KEY,
        made_with=int(mechanism),
    )
    kind = {CKA_KEY_TYPE: int(mechanism)}
    _note_key(
        "C_GenerateKeyPair",
        priv_handle.value,
        kind,
        fixed[0],
        public_attrs,
        policy=private_attrs or {},
        object_class=CKO_PRIVATE_KEY,
        made_with=int(mechanism),
    )
    parameter_set = {**fixed[0], **(public_attrs or {})}.get(CKA_PARAMETER_SET)
    if _KEY_OBSERVER is not None and parameter_set is not None:
        _KEY_OBSERVER.made(
            raw,
            session,
            pub_handle.value,
            int(mechanism),
            int(CKA_PARAMETER_SET),
            parameter_set,
        )
    return pub_handle.value, priv_handle.value


class RSAUsage(Flag):
    """Declared purpose of an RSA key pair, mapped to capability attributes.

    Purpose is a *crypto-visible* attribute: it changes what the key is and
    which operation may use it, so it must be declared explicitly by the caller
    rather than inferred or silently negotiated. Single-purpose providers
    (Cloud-KMS-class) back keys that are sign-only XOR decrypt-only
    and reject the multi-purpose combination with CKR_TEMPLATE_INCONSISTENT;
    pass ``RSAUsage.SIGN`` or ``RSAUsage.DECRYPT`` to target them.
    """

    SIGN = auto()  # private CKA_SIGN / public CKA_VERIFY
    DECRYPT = auto()  # private CKA_DECRYPT / public CKA_ENCRYPT
    RECOVER = auto()  # private CKA_SIGN_RECOVER / public CKA_VERIFY_RECOVER


def rsa_usage_attrs(usage: RSAUsage) -> tuple[dict[CKA, Any], dict[CKA, Any]]:
    """Map an RSAUsage to ``(public_attrs, private_attrs)`` capability flags."""
    pub: dict[CKA, Any] = {}
    priv: dict[CKA, Any] = {}
    if RSAUsage.SIGN in usage:
        priv[CKA_SIGN] = True
        pub[CKA_VERIFY] = True
    if RSAUsage.DECRYPT in usage:
        priv[CKA_DECRYPT] = True
        pub[CKA_ENCRYPT] = True
    if RSAUsage.RECOVER in usage:
        priv[CKA_SIGN_RECOVER] = True
        pub[CKA_VERIFY_RECOVER] = True
    return pub, priv


def gen_rsa_keypair(
    raw: RawPKCS11,
    session: int,
    bits: int = 2048,
    *,
    usage: RSAUsage = RSAUsage.SIGN | RSAUsage.DECRYPT,
    public_attrs: Mapping[Any, Any] | None = None,
    private_attrs: Mapping[Any, Any] | None = None,
    mechanism: CKM = CKM_RSA_PKCS_KEY_PAIR_GEN,
) -> tuple[int, int]:
    """Generate an RSA key pair. Returns (pub_handle, priv_handle).

    ``usage`` declares the key's purpose (default: multi-purpose sign+decrypt,
    preserving legacy behaviour). Pass ``RSAUsage.SIGN`` / ``RSAUsage.DECRYPT``
    for a single-purpose key on Cloud-KMS-class providers. ``public_attrs`` /
    ``private_attrs`` remain an explicit per-attribute override (escape hatch).
    """
    pub_caps, priv_caps = rsa_usage_attrs(usage)
    _pub_defaults: dict[CKA, Any] = {
        **pub_caps,
        CKA_PUBLIC_EXPONENT: b"\x01\x00\x01",  # 65537 (standard RSA public exponent)
    }
    _priv_defaults: dict[CKA, Any] = {**priv_caps}
    if public_attrs:
        _pub_defaults.update(public_attrs)
    if private_attrs:
        _priv_defaults.update(private_attrs)
    return gen_keypair(
        raw,
        session,
        mechanism,
        pub_base=[attr_ulong(CKA_MODULUS_BITS, bits)],
        priv_base=[],
        public_attrs=_pub_defaults,
        private_attrs=_priv_defaults,
        pub_skip={CKA_MODULUS_BITS},
    )


def gen_ec_keypair(
    raw: RawPKCS11,
    session: int,
    curve_oid: bytes,
    public_attrs: Mapping[Any, Any] | None = None,
    private_attrs: Mapping[Any, Any] | None = None,
) -> tuple[int, int]:
    """Generate an EC key pair. Returns (pub_handle, priv_handle)."""
    _pub_defaults: dict[CKA, Any] = {CKA_VERIFY: True}
    _priv_defaults: dict[CKA, Any] = {CKA_SIGN: True}
    if public_attrs:
        _pub_defaults.update(public_attrs)
    if private_attrs:
        _priv_defaults.update(private_attrs)
    return gen_keypair(
        raw,
        session,
        CKM_EC_KEY_PAIR_GEN,
        pub_base=[attr_bytes(CKA_EC_PARAMS, curve_oid)],
        priv_base=[],
        public_attrs=_pub_defaults,
        private_attrs=_priv_defaults,
        pub_skip={CKA_EC_PARAMS},
    )


def import_secret_key(
    raw: RawPKCS11,
    session: int,
    key_type: CKK | int,
    value: bytes,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Import a secret key by value using C_CreateObject."""
    base = {CKA_CLASS, CKA_KEY_TYPE, CKA_VALUE}
    packed = [
        attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
        attr_ulong(CKA_KEY_TYPE, key_type),
        attr_bytes(CKA_VALUE, value),
    ]
    packed.extend(pack_attrs(attrs, skip=base))

    tmpl = template(*packed)
    handle = CK_OBJECT_HANDLE(0)

    rv = raw.C_CreateObject(session, tmpl.ptr, tmpl.count, byref(handle))
    sent = {**(attrs or {}), CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: key_type, CKA_VALUE: value}
    _expect_created(rv, session, sent, tmpl)
    _note_key("C_CreateObject", handle.value, sent)

    return handle.value


def import_rsa_private_key(
    raw: Any,
    session: int,
    *,
    n: bytes,
    e: bytes,
    d: bytes,
    p: bytes,
    q: bytes,
    dmp1: bytes,
    dmq1: bytes,
    iqmp: bytes,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Import RSA private key from CRT components."""
    base: dict[int, Any] = {
        CKA_CLASS: CKO_PRIVATE_KEY,
        CKA_KEY_TYPE: CKK_RSA,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_MODULUS: n,
        CKA_PUBLIC_EXPONENT: e,
        CKA_PRIVATE_EXPONENT: d,
        CKA_PRIME_1: p,
        CKA_PRIME_2: q,
        CKA_EXPONENT_1: dmp1,
        CKA_EXPONENT_2: dmq1,
        CKA_COEFFICIENT: iqmp,
    }
    if attrs:
        base.update(attrs)
    return create_object(raw, session, base)


def import_rsa_public_key(
    raw: Any,
    session: int,
    *,
    n: bytes,
    e: bytes,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Import RSA public key from modulus + exponent."""
    base: dict[int, Any] = {
        CKA_CLASS: CKO_PUBLIC_KEY,
        CKA_KEY_TYPE: CKK_RSA,
        CKA_TOKEN: False,
        CKA_MODULUS: n,
        CKA_PUBLIC_EXPONENT: e,
    }
    if attrs:
        base.update(attrs)
    return create_object(raw, session, base)


def import_ec_private_key(
    raw: Any,
    session: int,
    *,
    ec_params: bytes,
    value: bytes,
    key_type: int = int(CKK_EC),
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Import EC/Edwards/Montgomery private key from scalar.

    ``ec_params``: DER-encoded curve OID.
    ``value``: raw big-endian private scalar (or seed for EdDSA).
    ``key_type``: CKK_EC (default), CKK_EC_EDWARDS, or CKK_EC_MONTGOMERY.
    """
    base: dict[int, Any] = {
        CKA_CLASS: CKO_PRIVATE_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_EC_PARAMS: ec_params,
        CKA_VALUE: value,
    }
    if attrs:
        base.update(attrs)
    return create_object(raw, session, base)


def import_ec_public_key(
    raw: Any,
    session: int,
    *,
    ec_params: bytes,
    ec_point: bytes,
    key_type: int = int(CKK_EC),
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Import EC/Edwards/Montgomery public key from point.

    ``ec_params``: DER-encoded curve OID.
    ``ec_point``: for CKK_EC, DER-wrapped ANSI X9.62 point; for Edwards and
        Montgomery keys, raw public key bytes as defined by their RFCs.
    ``key_type``: CKK_EC (default), CKK_EC_EDWARDS, or CKK_EC_MONTGOMERY.
    """
    base: dict[int, Any] = {
        CKA_CLASS: CKO_PUBLIC_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
        CKA_EC_PARAMS: ec_params,
        CKA_EC_POINT: ec_point,
    }
    if attrs:
        base.update(attrs)
    return create_object(raw, session, base)


def import_pqc_private_key(
    raw: Any,
    session: int,
    *,
    key_type: int,
    value: bytes,
    parameter_set: int,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Import PQC private key (ML-DSA, ML-KEM, SLH-DSA).

    ``key_type``: CKK_ML_DSA, CKK_ML_KEM, or CKK_SLH_DSA.
    ``value``: raw private key bytes.
    ``parameter_set``: CKP_* parameter set constant.
    """
    base: dict[int, Any] = {
        CKA_CLASS: CKO_PRIVATE_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_VALUE: value,
        CKA_PARAMETER_SET: parameter_set,
    }
    if attrs:
        base.update(attrs)
    return create_object(raw, session, base)


def import_pqc_public_key(
    raw: Any,
    session: int,
    *,
    key_type: int,
    value: bytes,
    parameter_set: int,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Import PQC public key (ML-DSA, SLH-DSA)."""
    base: dict[int, Any] = {
        CKA_CLASS: CKO_PUBLIC_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
        CKA_VALUE: value,
        CKA_PARAMETER_SET: parameter_set,
    }
    if attrs:
        base.update(attrs)
    return create_object(raw, session, base)


def import_dsa_public_key(
    raw: Any,
    session: int,
    *,
    prime: bytes,
    subprime: bytes,
    base_g: bytes,
    value: bytes,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Import DSA public key from domain parameters + public value.

    ``prime``: p. ``subprime``: q. ``base_g``: g. ``value``: y.
    """
    base_attrs: dict[int, Any] = {
        CKA_CLASS: CKO_PUBLIC_KEY,
        CKA_KEY_TYPE: CKK_DSA,
        CKA_TOKEN: False,
        CKA_PRIME: prime,
        CKA_SUBPRIME: subprime,
        CKA_BASE: base_g,
        CKA_VALUE: value,
    }
    if attrs:
        base_attrs.update(attrs)
    return create_object(raw, session, base_attrs)


def import_gost_private_key(
    raw: Any,
    session: int,
    *,
    gostr3410_params: bytes,
    value: bytes,
    gostr3411_params: bytes | None = None,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Import GOST R 34.10-2012 private key.

    ``gostr3410_params``: DER-encoded OID for the curve parameters.
    ``value``: raw big-endian private key scalar.
    ``gostr3411_params``: optional DER-encoded hash parameter OID.
    """
    base: dict[int, Any] = {
        CKA_CLASS: CKO_PRIVATE_KEY,
        CKA_KEY_TYPE: CKK_GOSTR3410,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_GOSTR3410_PARAMS: gostr3410_params,
        CKA_VALUE: value,
    }
    if gostr3411_params is not None:
        base[CKA_GOSTR3411_PARAMS] = gostr3411_params
    if attrs:
        base.update(attrs)
    return create_object(raw, session, base)


def import_gost_public_key(
    raw: Any,
    session: int,
    *,
    gostr3410_params: bytes,
    value: bytes,
    gostr3411_params: bytes | None = None,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Import GOST R 34.10-2012 public key."""
    base: dict[int, Any] = {
        CKA_CLASS: CKO_PUBLIC_KEY,
        CKA_KEY_TYPE: CKK_GOSTR3410,
        CKA_TOKEN: False,
        CKA_GOSTR3410_PARAMS: gostr3410_params,
        CKA_VALUE: value,
    }
    if gostr3411_params is not None:
        base[CKA_GOSTR3411_PARAMS] = gostr3411_params
    if attrs:
        base.update(attrs)
    return create_object(raw, session, base)


def create_object(
    raw: RawPKCS11,
    session: int,
    attrs: dict[int, Any],
) -> int:
    """Create a PKCS#11 object with arbitrary attributes. Returns handle.

    attrs maps CKA_* int constants to values (bool, int, bytes, or str).
    str values auto-encode to UTF-8. For secret key import, prefer
    import_secret_key() which handles CKA_CLASS/CKA_KEY_TYPE/CKA_VALUE.
    """
    packed = pack_attrs(attrs)
    tmpl = template(*packed)
    handle = CK_OBJECT_HANDLE(0)
    rv = raw.C_CreateObject(session, tmpl.ptr, tmpl.count, byref(handle))
    _expect_created(rv, session, attrs, tmpl)
    _note_key("C_CreateObject", handle.value, attrs)
    return handle.value


def destroy_quietly(raw: RawPKCS11, session: int, handle: int) -> int | None:
    """Destroy an object, returning the raw CK_RV (R3F2, R4-F2).

    Still ignores clean teardown errors and surfaces provider faults;
    returning the RV (instead of discarding it) lets owned-handle
    cleanup observe a refused destroy rather than leak silently. A
    harness-side failure (dead binding, bad handle shape -- anything
    that never produced a provider RV) returns None, distinct from
    every CK_RV: inventing CKR_FUNCTION_FAILED for it would report a
    returned refusal the provider never made.

    No object has the handle 0, so there is no call for it: the test made nothing. Anything else
    than CKR_OK is recorded for the report, see `refused_cleanups`, and changes no verdict.
    """
    number = getattr(handle, "value", handle)
    if number == 0:
        return None
    # The call layer forgets an object that is gone, so this is asked first.
    known = isinstance(number, int) and facts_of(session, number) is not None
    asked_for = number in not_destroyable
    rv = None
    try:
        rv = int(raw.C_DestroyObject(session, handle))
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
    except (AttributeError, ctypes.ArgumentError):  # audit-ok: recorded below
        pass
    if rv != CKR_OK:
        note_refused_destroy(rv, known=known, asked_for=asked_for)
    return rv


def function_is_missing(rv: int, call: ObjectCall) -> bool:
    """Whether ``rv`` says that the module has no function for ``call``, and nothing shows more.

    For a step that a test can do without, such as a cleanup: the test goes on, with a note.
    ``call`` is what the module was asked for: the ``missing`` of the error, `last_object_call`
    directly after the call, or what a probe process did. False is noted for the end of the
    run, where the other files count too. If it is not known what ``call`` asked for, nobody
    can compare it, and the note in the report says that.
    """
    if rv != CKR_FUNCTION_NOT_SUPPORTED or same_was_accepted(call):
        return False
    from pkcs11_check.compliance import ComplianceLevel, get_notes, note

    text = f"{call.function} is not supported by the module; the tests go on where they can"
    if call.session is None:
        text += " (not compared with earlier calls: what this one asked for is not known)"
    if all(each.description != text for each in get_notes()):
        note(text, ComplianceLevel.STANDARD, reference=f"PKCS#11 {call.function}")
    return True


def destroy_object(raw: RawPKCS11, session: int, handle: int) -> None:
    """Destroy an object for a test of what follows; use `destroy_quietly` for a cleanup."""
    expect_rv(raw.C_DestroyObject(session, handle), CKR_OK, operation="C_DestroyObject")


def destroy_labeled(
    raw: RawPKCS11, session: int, found: Iterable[int], label: str | bytes
) -> list[int]:
    """Destroy the found objects that show ``label``, and return their handles.

    A search that ignores its template returns the objects of the user too, so a search
    result alone never proves that an object is ours to destroy.
    """
    want = label.encode() if isinstance(label, str) else label
    ours = [h for h in dict.fromkeys(found) if read_or_none(raw, session, h, CKA_LABEL) == want]
    for handle in ours:
        destroy_quietly(raw, session, handle)
    return ours


def encrypt_single(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    plaintext: bytes,
    *,
    mech_param: PackedMechanism | None = None,
    output_overhead: int = 0,
    output_size_hint: int = 0,
    retry_on_buffer_too_small: bool = False,
) -> bytes:
    """Encrypt data in a single operation. Returns ciphertext.

    ``output_overhead`` is the number of bytes the mechanism appends beyond the
    plaintext length (e.g. 16 for AES-GCM with a 128-bit tag).  This is only
    needed for modules that do not set the output length
    when called with a NULL buffer pointer during the size-query pass.

    ``output_size_hint`` (> 0) skips the NULL-buffer size-query pass entirely
    and goes straight to a single call with a pre-allocated buffer of that
    size.  Pass it for stream/feedback modes where the ciphertext length equals
    the plaintext length exactly (CFB/OFB) to halve the per-op round-trips on
    transport-bound modules.  It takes precedence over ``output_overhead``.

    ``retry_on_buffer_too_small`` when True, if the (single or post-probe) call
    returns CKR_BUFFER_TOO_SMALL with an updated size, re-allocates and retries
    once — the safety net that makes a too-small ``output_size_hint`` correct
    rather than a hard failure.
    """
    mech = _resolve_mech(mechanism, mech_param)
    rv = _init_or_recover(
        raw,
        session,
        lambda: start_cipher(raw, "C_EncryptInit", session, mech, key),
        operation="C_EncryptInit",
    )
    expect_rv(rv, CKR_OK, context="C_EncryptInit", operation="C_EncryptInit")
    in_buf = to_ubyte_buf(plaintext)
    hint = output_size_hint or ((len(plaintext) + output_overhead) if output_overhead > 0 else 0)
    try:
        return _two_call_output(
            raw,
            "C_Encrypt",
            session,
            in_buf,
            len(plaintext),
            output_size_hint=hint,
            retry_on_buffer_too_small=retry_on_buffer_too_small,
        )
    except BaseException:
        # Terminal call failed after C_EncryptInit succeeded: cancel the
        # dangling operation so it does not leak into the next op on a reused
        # session, then re-raise the original error unchanged.
        _cancel_operation(raw, session, int(CKF_ENCRYPT))
        raise


@key_login.with_login
def sign_single(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    data: bytes,
    *,
    mech_param: PackedMechanism | None = None,
    output_size_hint: int = 0,
) -> bytes:
    """Sign data in a single operation. Returns signature.

    ``output_size_hint`` skips the NULL-buffer size-query and pre-allocates a
    fixed-size buffer.  Useful for fixed-length signatures (ECDSA, Ed25519)
    on modules that fail the NULL probe.
    """
    mech = _resolve_mech(mechanism, mech_param)
    rv = _init_or_recover(
        raw,
        session,
        lambda: raw.C_SignInit(session, mech.byref(), key),
        operation="C_SignInit",
    )
    expect_rv(rv, CKR_OK, operation="C_SignInit")
    in_buf = to_ubyte_buf(data)
    key_login.log_in(raw, session, key)
    try:
        signature = _two_call_output(
            raw,
            "C_Sign",
            session,
            in_buf,
            len(data),
            output_size_hint=output_size_hint,
        )
    except BaseException as exc:
        _cancel_operation(raw, session, int(CKF_SIGN))
        if isinstance(exc, CkrAssertionError):
            _look_for_a_refused_size(raw, session, key, mech, data, exc)
        raise
    if _KEY_OBSERVER is not None:
        _KEY_OBSERVER.signed(int(key), signature)
    return signature


def _signature_lengths(mechanism: int) -> tuple[int, ...]:
    """The lengths of the usual signatures of ``mechanism``, as far as its name tells them."""
    name = MECHANISM_NAMES.get(mechanism, "")
    if name == "CKM_EDDSA":
        return 64, 114
    if name == "CKM_ECDSA" or name.startswith("CKM_ECDSA_SHA"):
        return 64, 96, 132
    if name == "CKM_DSA" or name.startswith("CKM_DSA_SHA"):
        return 40, 56, 64
    return ()


#: Answers to a call with a buffer of the size that the module asked for, which do not say that
#: something else is wrong.
_MAY_BE_ABOUT_ITS_OWN_SIZE = {*map(int, _MAY_BE_ABOUT_THE_BUFFER), *NO_REASON_RVS}


def _look_for_a_refused_size(
    raw: RawPKCS11,
    session: int,
    key: int,
    mech: PackedMechanism,
    data: bytes | Collection[bytes],
    refused: CkrAssertionError,
) -> None:
    """Find out whether C_Sign or C_SignFinal refused a buffer only because of its size.

    If the same request works with a buffer of the real length, the module contradicts its
    answer to the query for the length. ``data`` in parts goes to C_SignUpdate.
    """
    if refused.own_size is None or refused.rv not in _MAY_BE_ABOUT_ITS_OWN_SIZE:
        return
    for length in _signature_lengths(int(mech.ck.mechanism)):
        if length == refused.own_size:
            continue
        if raw.C_SignInit(session, mech.byref(), key) != CKR_OK:
            return
        key_login.log_in(raw, session, key)
        # Real room for the size that it asked for, in case it writes that much all the same.
        out, out_len = (ctypes.c_ubyte * max(length, refused.own_size))(), CK_ULONG(length)
        whole = (to_ubyte_buf(data), len(data)) if isinstance(data, bytes) else ()
        for part in () if isinstance(data, bytes) else data:
            if raw.C_SignUpdate(session, to_ubyte_buf(part), len(part)) != CKR_OK:
                return  # it says nothing about the size
        finish = raw.C_Sign if whole else raw.C_SignFinal
        rv = finish(session, *whole, out, byref(out_len))
        if rv == CKR_BUFFER_TOO_SMALL:  # The operation goes on, and a module can have no cancel.
            out_len.value = len(out)
            finish(session, *whole, out, byref(out_len))
        if rv == CKR_OK:
            if out_len.value <= length:
                refused.only_the_size_was_wrong(length)
            return
        _cancel_operation(raw, session, int(CKF_SIGN))


@key_login.with_login
def decrypt_single(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    ciphertext: bytes,
    *,
    mech_param: PackedMechanism | None = None,
    retry_on_buffer_too_small: bool = False,
    output_size_hint: int = 0,
) -> bytes:
    """Decrypt data in a single operation. Returns plaintext.

    The two output-sizing kwargs are independent and combine cleanly:

    - ``output_size_hint > 0`` skips the NULL-buffer size probe and goes
      straight to a single call with a pre-allocated ``output_size_hint``-byte
      buffer.  Needed for modules that fail the NULL
      probe or consume operation state during it.  Pass ``len(ciphertext)``
      for AEAD (plaintext is at most that size).
    - ``retry_on_buffer_too_small`` when True, if the (single or post-probe)
      call returns CKR_BUFFER_TOO_SMALL with an updated size, re-allocates
      and retries once.  Useful as a safety net when ``output_size_hint``
      might under-estimate the real output (e.g. AEAD with unknown padding).
    """
    mech = _resolve_mech(mechanism, mech_param)
    rv = _init_or_recover(
        raw,
        session,
        lambda: start_cipher(raw, "C_DecryptInit", session, mech, key),
        operation="C_DecryptInit",
    )
    expect_rv(rv, CKR_OK, context="C_DecryptInit", operation="C_DecryptInit")
    in_buf = to_ubyte_buf(ciphertext)
    key_login.log_in(raw, session, key)
    try:
        return _two_call_output(
            raw,
            "C_Decrypt",
            session,
            in_buf,
            len(ciphertext),
            retry_on_buffer_too_small=retry_on_buffer_too_small,
            output_size_hint=output_size_hint,
        )
    except BaseException:
        _cancel_operation(raw, session, int(CKF_DECRYPT))
        raise


def verify_single(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    data: bytes,
    signature: bytes,
    *,
    mech_param: PackedMechanism | None = None,
) -> bool:
    """Verify a signature in a single operation.

    Returns True if verification succeeds (CKR_OK), False if CKR_SIGNATURE_INVALID
    or CKR_SIGNATURE_LEN_RANGE. Other errors raise AssertionError.
    """
    mech = _resolve_mech(mechanism, mech_param)
    rv = _init_or_recover(
        raw,
        session,
        lambda: raw.C_VerifyInit(session, mech.byref(), key),
        operation="C_VerifyInit",
    )
    expect_rv(rv, CKR_OK, operation="C_VerifyInit")

    data_buf = to_ubyte_buf(data)
    sig_buf = to_ubyte_buf(signature)
    rv = raw.C_Verify(session, data_buf, len(data), sig_buf, len(signature))
    _note_operation_result(rv)

    if rv == CKR_OK:
        return True
    if rv in _VERIFY_FAIL_RVS:
        # Per spec a completed C_Verify terminates the operation, including the
        # signature-mismatch outcomes -- no cancel needed here.
        return False
    # Unexpected CKR: the operation may still be active (C_Verify did not
    # complete). Cancel before surfacing the wrong-code finding.
    try:
        expect_rv(rv, CKR_OK, operation="C_Verify", context="C_Verify")
    except BaseException:
        _cancel_operation(raw, session, int(CKF_VERIFY))
        raise
    return False  # unreachable


@key_login.with_login
def sign_recover_single(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    data: bytes,
    *,
    mech_param: PackedMechanism | None = None,
) -> bytes:
    """Sign and recover data in a single operation (C_SignRecoverInit + C_SignRecover)."""
    mech = _resolve_mech(mechanism, mech_param)
    rv = _init_or_recover(
        raw,
        session,
        lambda: raw.C_SignRecoverInit(session, mech.byref(), key),
        operation="C_SignRecoverInit",
    )
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        raise NotImplementedError("C_SignRecover not supported by this module")
    expect_rv(rv, CKR_OK)
    key_login.log_in(raw, session, key)
    in_buf = to_ubyte_buf(data)
    return _two_call_output(raw, "C_SignRecover", session, in_buf, len(data))


def verify_recover_single(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    signature: bytes,
) -> tuple[bool, bytes]:
    """Verify and recover data (C_VerifyRecoverInit + C_VerifyRecover).

    Returns (True, recovered_data) on valid signature,
    (False, b"") on CKR_SIGNATURE_INVALID or CKR_SIGNATURE_LEN_RANGE.
    Raises on unexpected CKR values.

    Per PKCS#11 spec, CKR_SIGNATURE_INVALID has higher priority than
    CKR_BUFFER_TOO_SMALL for C_VerifyRecover.
    """
    mech = _resolve_mech(mechanism, None)
    rv = _init_or_recover(
        raw,
        session,
        lambda: raw.C_VerifyRecoverInit(session, mech.byref(), key),
        operation="C_VerifyRecoverInit",
    )
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        raise NotImplementedError("C_VerifyRecover not supported by this module")
    expect_rv(rv, CKR_OK)
    sig_buf = to_ubyte_buf(signature)
    rec_len = CK_ULONG(0)
    rv = raw.C_VerifyRecover(session, sig_buf, len(signature), None, byref(rec_len))
    _note_output_result(session, "C_VerifyRecover", rv, size_query=True)
    if rv in _VERIFY_FAIL_RVS:
        return False, b""
    expect_rv(rv, CKR_OK, context="C_VerifyRecover")
    rec_buf = _alloc_module_output(rec_len.value, what="C_VerifyRecover")
    rv = raw.C_VerifyRecover(session, sig_buf, len(signature), rec_buf, byref(rec_len))
    _note_output_result(session, "C_VerifyRecover", rv)
    if rv in _VERIFY_FAIL_RVS:
        return False, b""
    expect_rv(rv, CKR_OK, context="C_VerifyRecover")
    return True, output_bytes("C_VerifyRecover", rec_buf, rec_len.value)


def digest_single(
    raw: RawPKCS11,
    session: int,
    mechanism: CKM | int,
    data: bytes,
    *,
    mech_param: PackedMechanism | None = None,
) -> bytes:
    """Digest data in a single operation. Returns digest."""
    mech = _resolve_mech(mechanism, mech_param)
    rv = _init_or_recover(
        raw, session, lambda: raw.C_DigestInit(session, mech.byref()), operation="C_DigestInit"
    )
    expect_rv(rv, CKR_OK, context="C_DigestInit")
    in_buf = to_ubyte_buf(data)
    return _two_call_output(raw, "C_Digest", session, in_buf, len(data))


def digest_single_with_key(
    raw: RawPKCS11,
    session: int,
    mechanism: CKM | int,
    key: int,
) -> bytes:
    """Digest a secret key value (C_DigestInit + C_DigestKey + C_DigestFinal).

    The key material is digested directly without exposing it outside the token.
    """
    mech = _resolve_mech(mechanism, None)
    rv = _init_or_recover(
        raw, session, lambda: raw.C_DigestInit(session, mech.byref()), operation="C_DigestInit"
    )
    expect_rv(rv, CKR_OK, context="C_DigestInit")
    rv = raw.C_DigestKey(session, key)
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        raise NotImplementedError("C_DigestKey not supported by this module")
    expect_rv(rv, CKR_OK, context="C_DigestKey")
    return _two_call_output(raw, "C_DigestFinal", session)


@dataclass(frozen=True)
class AttrRefusal:
    """Why an attribute type is absent from an :class:`AttrReadResult`.

    ``ckr`` is the actual CK_RV the module returned for the read attempt that
    produced this absence -- ``CKR_ATTRIBUTE_SENSITIVE`` or
    ``CKR_ATTRIBUTE_TYPE_INVALID``. These are opposite provider behaviours
    (a legitimate refusal vs. an unrecognised attribute type) and callers
    must distinguish them; this class exists so ``read_attributes`` never has
    to collapse them into one undifferentiated omission.

    ``leaked_len`` is not ``None`` when the module answered with a refusal
    CKR but *also* wrote real attribute data into the template -- a
    self-contradiction worth recording. It counts proven-changed bytes (a
    lower bound: zero-writes are invisible against zeroed allocation), so
    a retained length alone never counts as a write. The proof is either
    the single call's own pattern fill, or -- for an attribute withheld
    after its single re-read -- the paired call's zero fill, under which
    non-zero bytes prove a write (R3-1 paired-only leak). The decoded
    bytes themselves are never carried here or anywhere derived from this
    class; only the length is bounded metadata.

    ``malformed`` marks a refusal that retained a finite length without
    writing anything (R8-1): sloppy but not a leak -- the refusal is
    honored (no value is surfaced), yet the length field contradicts it.
    Report as malformed, never as clean and never as leaked.

    ``reported_len`` is the provider's own finite length alongside the
    refusal, kept distinct from the proven ``leaked_len`` (R9-1): the two
    agree except when the write contains canary bytes or the length was
    resized after writing. ``None`` when no finite length was reported
    (sentinel-shaped refusals).

    ``capacity`` is set only for a value withheld under an aggregate
    multi-attribute refusal: the allocated buffer size. The ``ckr`` on
    such a refusal is the aggregate call RV -- contextual call evidence,
    never this attribute's attributed cause (no per-attribute cause is
    guessed). An overrun (R17-1: ``reported_len`` exceeding ``capacity``)
    is per-attribute proven by its own length vs its own buffer, and the
    value is withheld, never a sliced prefix; a bounded withhold
    (``reported_len`` within ``capacity``) is fail-closed on a call no
    sibling attributed via the sentinel whose single re-read proved
    nothing -- unattributed, and likewise never decoded. A bounded
    withhold whose paired bytes were non-zero additionally carries
    ``leaked_len`` (R3-1 paired-only leak).

    ``paired_ckr`` is set only when a paired-only leak proof lands on a
    single-call record: ``ckr`` then names the single re-read's own CKR
    while ``paired_ckr`` names the paired DATA call's own RV (rv2 --
    CKR_OK after paired success, else the data call's own refusal
    code) -- never the size-query RV -- so the leak record names both
    calls instead of blaming the single one for bytes it never wrote
    (F3, R4-2). ``None`` everywhere else -- in particular on aggregate
    records, where ``ckr`` already is the paired call's RV, and on
    single reads, which never re-read.

    Whether a given refusal is *conformant* (the attribute may legitimately
    be sensitive, e.g. a private-key component) or a *defect* (refused an
    attribute -- e.g. public metadata -- that can never legitimately be
    sensitive) is not decidable here: only the call site knows which
    attribute it asked for and why. This class only carries the observation;
    classifying it is deliberately left to the caller.
    """

    ckr: int
    leaked_len: int | None = None
    malformed: bool = False
    reported_len: int | None = None
    capacity: int | None = None
    paired_ckr: int | None = None


class AttrReadResult(dict[int, Any]):
    """``read_attributes``' return type.

    A plain ``dict[int, Any]`` -- unchanged external shape, so existing
    callers keep working -- plus additive ``refusals`` and
    ``unavailable_without_ckr`` channels.

    ``refusals`` maps an attribute type absent from this mapping to the
    :class:`AttrRefusal` describing the module's refusal, *when one was
    actually observed*. ``unavailable_without_ckr`` holds attribute types for
    which the CK_UNAVAILABLE_INFORMATION sentinel was observed but no refusal
    CKR was -- CKR_OK with no value delivered. ``unproved_delivery`` holds
    attribute types whose read claimed success over an untouched fill
    pattern (R11-2): delivery unproved; bools omit fail-closed, while
    non-bool values may decode with the mark; never silent. ``two_values``
    holds those of them that were written twice in a row, with another
    byte at the same place (see `_wrote_another_value`). Only a value that needs a second
    read to prove its delivery is compared: no call is made for the comparison alone.
    An attribute type absent from the mapping and all channels is a plain
    absence with nothing observed for it at all -- callers must never
    invent a CKR for that case.
    """

    def __init__(self) -> None:
        super().__init__()
        self.refusals: dict[int, AttrRefusal] = {}
        self.unavailable_without_ckr: set[int] = set()
        self.unproved_delivery: set[int] = set()
        self.two_values: set[int] = set()


# CK_RVs that mean "this attribute's value was not returned", per spec --
# opposite provider behaviours (see AttrRefusal) that read_attributes must
# still distinguish for callers rather than collapsing into one omission.
_ATTR_REFUSAL_CODES = (CKR_ATTRIBUTE_SENSITIVE, CKR_ATTRIBUTE_TYPE_INVALID)


def _is_unavailable_length(val: int) -> bool:
    """Whether a returned length is the CK_UNAVAILABLE_INFORMATION sentinel.

    Sensitive or type-invalid attributes report ``ulValueLen`` as
    ``(CK_ULONG)-1``; some modules use the 32-bit spelling even on 64-bit
    platforms, so both generated spellings count. On a 4-byte ``CK_ULONG``
    host the two values coincide.
    """
    return val in (int(CK_UNAVAILABLE_INFORMATION), int(CK_UNAVAILABLE_INFORMATION_32))


def _is_template_like(at: int) -> bool:
    """True when reads of `at` return nested ``CK_ATTRIBUTE`` storage (fw#113).

    Template-vtype attributes decode to nested structs, so a pattern fill
    would hand the module wild inner pointers. Attributes missing from
    ATTR_VALUE_TYPES with the array bit are treated the same way
    (defensive: unknown arrays may nest). Flat arrays such as
    CKA_ALLOWED_MECHANISMS resolve through the table (``ulong_array``),
    never here.
    """
    vtype = ATTR_VALUE_TYPES.get(at)
    if vtype is not None:
        return vtype == "template"
    return bool(int(at) & int(CKF_ARRAY_ATTRIBUTE))


#: Fill pattern prefilling filled flat-attribute read buffers (R11-2). Position
#: dependent with period 256 (dividing the 64 KiB chunk size, so every
#: chunk is phase-aligned): untouched allocation is exactly the pattern,
#: while any genuine value -- even sixteen ``0xA5`` bytes -- differs from
#: it somewhere. Byte 0 is non-boolean (distinct from FALSE and canonical
#: TRUE) so single-byte flag reads stay sound.
_PATTERN_PERIOD = 256
_PATTERN_CHUNK = _PATTERN_PERIOD * 256
_PATTERN_BLOCK = bytes((0xA5 + i) & 0xFF for i in range(_PATTERN_PERIOD)) * 256
_PATTERN_BLOCK_ALT = bytes(b ^ 0xFF for b in _PATTERN_BLOCK[:_PATTERN_PERIOD]) * 256
#: Larger than every key and certificate of the tests.
_MOST_COMPARED = 16 * 1024


def _fill_pattern(buf: Any, size: int, *, alternate: bool = False) -> None:
    """Fill ``buf[0:size]`` with the pattern in bounded chunks (R11-2)."""
    block = _PATTERN_BLOCK_ALT if alternate else _PATTERN_BLOCK
    base = ctypes.addressof(buf)
    for off in range(0, size, _PATTERN_CHUNK):
        clen = min(_PATTERN_CHUNK, size - off)
        ctypes.memmove(base + off, block, clen)


def _changed_byte_count(buf: Any, size: int, *, alternate: bool = False) -> int:
    """Bytes in ``buf[0:size]`` differing from the fill (R9-1b, R11-2).

    Chunked raw reads: bounded space regardless of buffer size (no
    snapshot, no full copy, no int list). The range clamps to the
    allocation; a lower bound, since fill-matching bytes are invisible.
    Call only for filled flat-attribute buffers, with the matching
    ``alternate`` selection.
    """
    block = _PATTERN_BLOCK_ALT if alternate else _PATTERN_BLOCK
    bound = min(size, len(buf))
    base = ctypes.addressof(buf)
    changed = 0
    for off in range(0, bound, _PATTERN_CHUNK):
        clen = min(_PATTERN_CHUNK, bound - off)
        chunk = ctypes.string_at(base + off, clen)
        want = block[:clen]
        if chunk != want:
            changed += sum(1 for a, b in zip(chunk, want) if a != b)
    return changed


def _wrote_another_value(first: bytes, second: bytes) -> bool:
    """Whether two reads in a row wrote different bytes at the same place of the value.

    A byte that is not that of the fill was written: ``first`` was read over the usual pattern
    and ``second`` over the other one. So what the module did not write proves nothing here.
    """
    fills = zip(_PATTERN_BLOCK, _PATTERN_BLOCK_ALT, strict=True)
    return any(
        one != other and one != fill and other != other_fill
        for one, other, (fill, other_fill) in zip(first, second, fills, strict=False)
    )


def _digest_range(buf: Any, size: int) -> bytes:
    """SHA-256 over ``buf[0:size]`` in bounded chunks (R12-3).

    O(1) space regardless of buffer size. Used to compare a retried
    read against its baseline without retaining either buffer.
    """
    digest = hashlib.sha256()
    bound = min(size, len(buf))
    base = ctypes.addressof(buf)
    for off in range(0, bound, _PATTERN_CHUNK):
        clen = min(_PATTERN_CHUNK, bound - off)
        digest.update(ctypes.string_at(base + off, clen))
    return digest.digest()


def _nonzero_byte_count(
    buf: Any, size: int, *, alternate: bool = False, filled: bool = False
) -> int:
    """Bytes in ``buf[0:size]`` proving the module wrote (paired-leak proof).

    For pattern-filled buffers (``filled``, flat attributes) this counts
    bytes differing from that buffer's own position-dependent fill -- the
    SOME-write proof; for zero-filled buffers (template-like attributes,
    never filled) it counts non-zero bytes, as before. Either way a
    lower bound on changed bytes, since fill-matching bytes are
    invisible. Chunked raw reads: bounded space regardless of buffer
    size. Call with the recorded fill decision, never a re-derived one,
    and with a clamped size.
    """
    if filled:
        return _changed_byte_count(buf, size, alternate=alternate)
    bound = min(size, len(buf))
    base = ctypes.addressof(buf)
    nonzero = 0
    for off in range(0, bound, _PATTERN_CHUNK):
        clen = min(_PATTERN_CHUNK, bound - off)
        nonzero += clen - ctypes.string_at(base + off, clen).count(0)
    return nonzero


def _merge_single_reread(
    result: AttrReadResult,
    raw: RawPKCS11,
    session: int,
    handle: int,
    at: int,
    *,
    first_size: int,
    first_capacity: int,
    paired_proof: int,
    aggregate_ckr: int,
    paired_data_rv: int,
    raw_bool: bool,
) -> None:
    """Resolve one paired attribute with a single re-read (R3-1).

    Called only for a bounded finite length under an aggregate refusal
    no sibling attributed via the sentinel. The single re-read
    pattern-fills, so it proves per-attribute writes -- including
    genuine zeros -- that the paired fill cannot distinguish from
    untouched fill. Termination is structural: the re-read is a
    single-attribute call, and the re-read arm requires a multi-attribute
    one, so a re-read never re-triggers (recursion depth at most one);
    the forced delivery verification below retries at most once (the
    retry runs unverified with the alternate fill, so its own gate
    never re-triggers) -- one re-read plus one retry at most.

    The re-read ALWAYS verifies delivery (F1): the retry proves
    byte-stable genuine content -- including coincidental fill bytes
    and genuine zeros -- while truly unwritten buffers stay marked
    and withhold. Passing the caller's flag through instead would
    drop genuine values a direct single read returns.

    The paired proof arrives pre-scanned at whole allocation capacity
    (R4-1: a length resized after writing cannot hide proven bytes)
    as a bounded count, never a buffer ref (R4-3): the caller
    releases every paired buffer before the first re-read allocates
    (the R13-3 discipline), so this merge never holds two buffer
    generations at once.

    Fail-closed merge, per attribute:

    - proven re-read value (present, with no refusal, unavailable, or
      unproved mark): decodes. For a template-like attribute (B2)
      the zero-filled re-read buffer IS the proof baseline:
      zero-fill is exact (value-initialized), so nonzero bytes prove
      the module wrote -- the value decodes with the unproved mark
      (weaker proof than a pattern fill: partial-write tails inside
      nested storage decode unflagged beyond the mark, since no
      nested-structure validation exists). All-zero proves nothing
      either way: it withholds below with the mark. The single call
      is the authoritative per-attribute observation and supersedes
      the unattributed aggregate context -- retaining the aggregate
      RV here would misattribute an unrelated call's CKR to a cleanly
      answered attribute and re-hide the proven value (the R3-1
      false green).
    - re-read refusal: withholds with the single call's own record --
      attributed (a lone call's CKR is unambiguous), strictly more
      informative than the aggregate context it supersedes.
    - anything else (sentinel without CKR, unproved delivery, plain
      omission): fail closed -- the aggregate refusal sticks with its
      bounded evidence, any decoded-but-unproven value is dropped
      (never surfaced), and the re-read's unavailable/unproved marks
      propagate for evidence.

    Paired-only leak: paired-call bytes differing from the fill
    anywhere in the allocation prove the module wrote (untouched
    fill cannot produce them, at any reported length), so when the
    attribute withholds they fill ``leaked_len`` -- loud by
    construction, since a set ``leaked_len`` renders as
    self-contradiction downstream. A leak the re-read proved itself
    (pattern fill) is kept instead: the attributed call's own proof
    wins. When the paired proof lands on a single-call record, the
    paired DATA call's RV rides alongside as ``paired_ckr`` (F3,
    R4-2): the record's own CKR names the single re-read, so the
    leak names both calls instead of blaming the single one for
    bytes it never wrote. The aggregate CKR -- which keeps the
    size-query fallback for refusal routing -- never rides here. On
    an aggregate record the CKR already is the paired call's, so no
    second CKR is stored. Raises from the re-read (unexpected CKR,
    success-claimed overrun) propagate -- fail loud, as for any read.
    """
    single = read_attributes(raw, session, handle, [at], raw_bool=raw_bool, verify_delivery=True)
    single_proved = (
        at in single
        and at not in single.refusals
        and at not in single.unavailable_without_ckr
        and at not in single.unproved_delivery
    )
    if single_proved and not _is_template_like(at):
        result[at] = single[at]
        return
    if single_proved:
        # Template-like only (proven flat values decoded above). The
        # re-read buffer is zero-filled and exact, so nonzero bytes
        # prove the module wrote: decode with the unproved mark (the
        # established flat-attr contract -- lenient callers get the
        # value, strict callers fail closed). The paired proof never
        # attaches on a decode. All-zero proves nothing either way
        # and falls through to the withhold below, marked.
        observed = single[at]
        if isinstance(observed, bytes) and any(observed):
            result[at] = single[at]
            result.unproved_delivery.add(at)
            return
    refusal = single.refusals.get(at)
    if refusal is None:
        refusal = AttrRefusal(
            ckr=aggregate_ckr,
            malformed=True,
            reported_len=first_size,
            capacity=first_capacity,
        )
    if refusal.leaked_len is None and paired_proof:
        refusal = AttrRefusal(
            ckr=refusal.ckr,
            leaked_len=paired_proof,
            malformed=refusal.malformed,
            reported_len=refusal.reported_len,
            capacity=refusal.capacity,
            # F3: on a single-call record (capacity-less) the paired
            # proof's CKR differs in provenance from the record's own,
            # so both ride the record. The paired CKR is the DATA
            # call's own RV (R4-2) -- never the aggregate CKR, whose
            # size-query fallback would misattribute a query-only
            # refusal to bytes the data call wrote. On an aggregate
            # record the CKR already is the paired call's.
            paired_ckr=paired_data_rv if refusal.capacity is None else refusal.paired_ckr,
        )
    result.refusals[at] = refusal
    if at in single.unavailable_without_ckr:
        result.unavailable_without_ckr.add(at)
    if at in single.unproved_delivery:
        result.unproved_delivery.add(at)
    result.two_values |= single.two_values
    if single_proved:
        # B2: only all-zero template-like successes reach here --
        # nonzero decoded above, proven flat decoded earlier. Nothing
        # proven either way, so the aggregate withhold keeps the mark.
        result.unproved_delivery.add(at)


def _merge_success_reread(
    result: AttrReadResult,
    raw: RawPKCS11,
    session: int,
    handle: int,
    at: int,
    *,
    paired_proof: int,
    paired_ckr: int,
    raw_bool: bool,
) -> None:
    """Resolve one paired attribute with a single re-read (success context).

    Called only for a flat peer the paired call left unproven -- some or
    all bytes still match the pattern fill -- on a call whose outcome
    for this peer was success (CKR_OK, or an aggregate refusal a
    sibling attributed via the sentinel). Unlike the aggregate-refusal
    merge above there is no aggregate CKR here and none is ever
    invented: the re-read ALWAYS verifies delivery, and this merge
    defers to its verdict. Termination is structural, as above: the
    re-read is a single-attribute call and this arm requires a
    multi-attribute one, so a re-read never re-triggers.

    Success-context merge, per peer, by re-read outcome:

    - clean (present, no refusal, no sentinel, no mark): the re-read
      value decodes, whatever type or width. A digest-stable retry
      under complementary fills is proven genuine -- identical bytes
      under both fills, every byte written in at least one attempt --
      mirroring the single-read byte-stable arm exactly (R-10a
      amendment); stability is the predicate, and no
      fully-proven-attempt requirement survives here.
    - marked (unstable, shrunk, or otherwise unproved): the re-read
      value decodes for non-bool types with the unproved mark; bools
      omit by TYPE, regardless of width (flags fail closed -- the
      single call's own omission is width-gated to CK_BBOOL size, so
      a present marked value may still be bool-typed).
    - refusal (an actually observed CKR): withholds with the single
      call's own record (a lone call's CKR is unambiguous), plus the
      paired proof when the single record carries no leak of its own
      (paired bytes attach only from the paired observation, never
      invented; the paired DATA call's own RV rides as
      ``paired_ckr`` -- CKR_OK on paired success, else the data
      call's own refusal code, never the size-query RV (R4-2) -- so
      the record names both calls instead of blaming the re-read for
      bytes it never wrote). The retry contradicts the first-read
      success, so the mark rides with the record, keeping that
      success visible.
    - sentinel with CKR_OK: omits with the sentinel channel set plus
      the mark (success-then-sentinel contradicts the first read).
    - valid-empty (size 0) on first observation, with no positive
      baseline and no retry in its history: silent ``b''`` (claims no
      bytes). Marked or unstable results take precedence: a re-read
      that shrinks to zero, disagrees, or carries a mark resolves
      marked, never silent.
    - success-claimed overrun: the re-read raises, unchanged.

    Raises from the re-read (unexpected CKR, overrun) propagate -- fail
    loud, as for any read.
    """
    single = read_attributes(raw, session, handle, [at], raw_bool=raw_bool, verify_delivery=True)
    refusal = single.refusals.get(at)
    if refusal is not None:
        if refusal.leaked_len is None and paired_proof:
            refusal = AttrRefusal(
                ckr=refusal.ckr,
                leaked_len=paired_proof,
                malformed=refusal.malformed,
                reported_len=refusal.reported_len,
                capacity=refusal.capacity,
                # Codex-2 (F3 channel): the paired proof lands on a
                # single-call record, so the paired call's own RV rides
                # alongside -- the classifier then names both calls
                # instead of claiming the refusing re-read wrote bytes
                # proven in the paired buffer.
                paired_ckr=paired_ckr,
            )
        result.refusals[at] = refusal
        result.unproved_delivery.add(at)
        return
    if at in single.unavailable_without_ckr:
        result.unavailable_without_ckr.add(at)
        result.unproved_delivery.add(at)
        return
    if at in single.unproved_delivery:
        # Unstable, shrunk, or otherwise unproved: the single call's
        # bool omission is width-gated (CK_BBOOL size only), so a
        # present value may still be bool-typed -- omit by type,
        # never copy a marked bool at any width. A present non-bool
        # value decodes with the mark; an absent one stays omitted.
        if at in single and ATTR_VALUE_TYPES.get(at, "bytes") != "bool":
            result[at] = single[at]
        result.unproved_delivery.add(at)
        result.two_values |= single.two_values
        return
    if at not in single:
        # Unreached on current single-read machinery (a clean result
        # omits only through the refusal, sentinel, or marked arms,
        # all handled above): fail closed -- omit with the mark
        # rather than a silent absence.
        result.unproved_delivery.add(at)
        return
    # Clean re-read: decode as the single-read byte-stable arm decoded
    # it (R-10a amendment). First-observation size 0 lands here too.
    result[at] = single[at]


def told_attribute(raw: Any, sh: int, handle: int, attribute: int) -> Any:
    """The value of one attribute, or None if the module does not tell it.

    For setup code that can go on without the value. A test that is about the attribute reads
    it with `read_attributes` and has to record that it is missing. Errors are raised.
    """
    return read_attributes(raw, sh, handle, [attribute]).get(attribute)


def read_attributes(
    raw: RawPKCS11,
    session: int,
    handle: int,
    attr_types: list[int] | tuple[int, ...] | set[int] | frozenset[int],
    *,
    raw_bool: bool = False,
    verify_delivery: bool = False,
    _alternate_fill: bool = False,
    _baseline: tuple[bytes, int, bytes] | None = None,
) -> AttrReadResult:
    """Read attribute values from an object.

    Returns an :class:`AttrReadResult` (a ``dict[int, Any]`` subclass, so it
    is fully backward compatible with plain dict use) mapping attribute type
    to its value. Uses the generated ATTR_VALUE_TYPES table for
    spec-correct decoding: bool attrs as bool, ulong attrs as int, str attrs
    as str, date attrs as 'YYYYMMDD' str, ulong_array attrs as list[int],
    template and unknown attrs as bytes. With ``raw_bool``, bool attrs come
    back as the raw byte instead, so callers needing canonical-TRUE proof
    (the sign-probe twin check) can require exactly ``0x01``.

    An attribute type that the module refused (CKR_ATTRIBUTE_SENSITIVE or
    CKR_ATTRIBUTE_TYPE_INVALID) is never a key in the returned mapping, and
    the actual observed CKR is additionally carried in
    ``result.refusals[attr_type]`` so callers can distinguish "legitimately
    sensitive" from "unrecognised attribute type" instead of seeing one
    undifferentiated omission. A plain absence with no CKR observed for that
    attribute carries no ``refusals`` entry.

    Flat-attribute buffers prefill with a position-dependent pattern
    (R11-2): refusal-with-data claims are proven by changed bytes, and a
    success whose returned range matches the pattern lands on the
    ``unproved_delivery`` channel -- delivery unproved, never silent.
    Bools additionally omit (flags fail closed); other types decode
    with the mark riding for strict callers, so pattern-matching bytes
    ARE handed back -- but only AS marked (C1: the marked ``b'ZYXW'``
    decode carries the delivery mark with the bytes). Genuine data can
    coincide with the fill; the complementary (alternate) fill proves
    the negative -- bytes that follow the fill on retry confirm
    unproved delivery, while byte-stable content proves genuine
    (compared by digest, so stable genuine data with coincidental fill
    bytes still decodes cleanly). Template-like attributes (nested
    ``CK_ATTRIBUTE`` storage, fw#113) are excepted: they keep
    zero-fill, and the changed-byte comparison plus the delivery retry
    are skipped for them -- with no fill there is no baseline to prove
    anything against.

    With ``verify_delivery``, a success the fill cannot fully prove --
    some bytes match the fill, or all of them do (R12-3, R13-2) -- retries
    once with the alternate fill: a tail that follows the fill confirms
    unproved delivery, while byte-stable content proves genuine (compared
    by digest, so stable genuine data with coincidental fill bytes still
    decodes cleanly). The retry supersedes the first read and never
    re-triggers, and it releases the first attempt's buffers before
    allocating its own (R13-3); anything but a length- and content-stable
    retry stays marked, and a retry refusal after a first-read success
    stays marked too (R13-1). ``_alternate_fill`` and ``_baseline``
    are internal retry machinery, not caller knobs. Opt in at callers
    whose verdicts must not rest on partially proven bytes.

    A multi-attribute read refused with no sentinel anywhere in the call
    (R3-1) re-reads each bounded finite-length attribute singly --
    ``raw_bool`` passes through and delivery is always verified, so
    genuine values with coincidental fill bytes still decode -- and
    merges fail-closed: a proven re-read value decodes (the single
    call is the authoritative per-attribute observation), a re-read
    refusal withholds with its own attributed record, and anything
    unproven keeps the aggregate refusal with its bounded evidence.
    Fill-differing paired bytes anywhere in the allocation on a
    withheld attribute record a paired-only leak (the pattern fill
    cannot produce them, at any reported length); template-like peers
    keep the zero-fill reading (non-zero bytes prove the write).
    Template-like re-read successes decode when the zero-filled buffer
    holds nonzero bytes (which prove the module wrote), with the
    unproved mark riding for strict callers; all-zero re-reads
    withhold with the mark. The re-read never re-triggers, releases
    the paired buffers before allocating its own, and runs only on
    failure paths, so conformant reads pay nothing.

    A multi-attribute peer left unproven on a call whose outcome for it
    was success (CKR_OK, or an aggregate refusal a sibling attributed
    via the sentinel) resolves the same way: the peer alone re-reads
    singly with delivery always verified, and merges in success
    context -- a clean re-read decodes (digest-stable retries prove
    genuine, mirroring the single-read byte-stable arm), anything less
    marks (never silent zeros), and refusal/sentinel rows keep the
    first-read success visible via the mark without inventing any CKR.
    Fully proven peers decode with no re-read; template-like peers
    keep zero-fill and never resolve.

    Returns `dict[int, Any]`-shaped values (not a precise union) because
    callers typically know the expected attribute type and call
    type-specific methods (`.hex()`, `len()`, etc.); a precise union would
    force `isinstance` narrowing at every callsite without adding safety.
    """
    count = len(attr_types)
    tmpl = (CK_ATTRIBUTE * count)()
    for i, at in enumerate(attr_types):
        tmpl[i].type = at
        tmpl[i].pValue = None
        tmpl[i].ulValueLen = 0

    # First call: query sizes
    rv1 = raw.C_GetAttributeValue(session, handle, tmpl, count)
    expect_rv(
        rv1,
        CKR_OK,
        CKR_ATTRIBUTE_SENSITIVE,
        CKR_ATTRIBUTE_TYPE_INVALID,
        context="C_GetAttributeValue",
    )

    # Allocate buffers (skip unavailable attributes)
    buffers: list[Any] = []
    # For `red_zones`, which cannot tell the size of a buffer from its address.
    setattr(tmpl, "_buffers", buffers)
    # One recorded fill decision per attribute (fw#113): the comparisons
    # below must agree with what actually happened here, never re-derive it.
    filled_flags: list[bool] = []
    for i, at in enumerate(attr_types):
        size = tmpl[i].ulValueLen
        if _is_unavailable_length(size):
            buffers.append(None)
            filled_flags.append(False)
            continue
        # Zeros, since this may be the array of a template: a pattern there would be pointers.
        buf = _alloc_module_output(size, what="C_GetAttributeValue", zeros=True)
        # R13-3: take the address, never ctypes.cast: cast() plants a
        # self-cycle in the buffer's _objects keep-alive dict, which pins
        # the allocation until the cyclic GC runs. The plain address keeps
        # no keeper, so dropping our names below frees deterministically
        # (the buffers list owns the memory across the provider call).
        tmpl[i].pValue = ctypes.addressof(buf)
        tmpl[i].ulValueLen = size
        buffers.append(buf)
        # R11-2: pattern-fill flat-attribute buffers so untouched
        # allocation is exactly the pattern while any genuine value --
        # even FALSE/zero bytes or sixteen 0xA5 bytes -- differs from it
        # somewhere. No snapshot is stored: comparisons run against the
        # known pattern in bounded chunks. Multi-attribute peers fill
        # exactly like single reads, so per-peer fill comparison can
        # prove delivery (or resolve the peer singly below) instead of
        # decoding silent zeros. Template-like attributes are never
        # filled: their buffer IS the nested CK_ATTRIBUTE array, so fill
        # bytes would pose as inner pointers (fw#113).
        filled = size > 0 and not _is_template_like(at)
        filled_flags.append(filled)
        if filled:
            _fill_pattern(buf, size, alternate=_alternate_fill)

    # Second call: read values
    rv2 = raw.C_GetAttributeValue(session, handle, tmpl, count)
    expect_rv(
        rv2,
        CKR_OK,
        CKR_ATTRIBUTE_SENSITIVE,
        CKR_ATTRIBUTE_TYPE_INVALID,
        context="C_GetAttributeValue",
    )

    # The CKR actually observed for this read attempt, when it was a refusal code --
    # used below to populate AttrRefusal.ckr. Prefer rv2 (the call that actually
    # produced the returned/omitted values); fall back to rv1 so a refusal signalled
    # only on the size-query call is not lost.
    _observed_refusal_ckr = (
        rv2 if rv2 in _ATTR_REFUSAL_CODES else (rv1 if rv1 in _ATTR_REFUSAL_CODES else None)
    )

    # Whether any attribute in this call took the CK_UNAVAILABLE_INFORMATION
    # sentinel path (post-data-call lengths, mirroring the per-attribute gate
    # in the loop): a sentinel attributes the aggregate refusal to its own
    # attribute, so the call RV is explained for the remaining peers.
    _any_sentinel = any(
        buffers[i] is None or _is_unavailable_length(tmpl[i].ulValueLen) for i in range(count)
    )

    result = AttrReadResult()
    # R4-3: single re-reads pending resolution -- one (attribute,
    # paired report length, paired capacity, whole-capacity paired
    # proof, aggregate CKR, paired data-call RV) per entry, all
    # bounded ints, never buffer refs. The re-read phase runs after
    # the loop releases every paired buffer. The aggregate CKR keeps
    # the size-query fallback for refusal routing; the data-call RV
    # rides the paired byte count for write provenance (R4-2).
    _reread_pending: list[tuple[int, int, int, int, int, int]] = []
    # Success-context peers pending resolution -- one (attribute,
    # whole-capacity paired proof, paired data-call RV) per entry,
    # bounded ints only, same release-before-resolve discipline as
    # above. The paired RV is the DATA call's own RV (rv2) -- CKR_OK
    # on paired success, else the data call's own refusal code -- so
    # the merge's paired_ckr names the call that wrote the bytes; the
    # size-query CKR never rides here (R4-2 provenance).
    _d_pending: list[tuple[int, int, int]] = []
    for i, at in enumerate(attr_types):
        size = tmpl[i].ulValueLen
        buf = buffers[i]
        if (
            rv2 == CKR_OK
            and buf is not None
            and not _is_unavailable_length(size)
            and size > len(buf)
        ):
            # R16-1/R16-2 (N-003): a successful data call claiming more
            # bytes than the buffer holds is malformed provider output --
            # fail closed with both lengths instead of hashing or
            # decoding a clamped prefix. Checked for every attribute on
            # the data call's own RV (not the cached size-query CKR), so
            # a size-query refusal can never route an overrun into the
            # refusal branches below.
            raise OutputLengthOverrunError(
                call="C_GetAttributeValue", capacity=len(buf), reported=size
            )
        # Whole-allocation change count, filled reads only (the recorded
        # decision: template-like reads are never filled, so there is no
        # baseline to compare against and no proven-change claims).
        changed_all = (
            _changed_byte_count(buf, len(buf), alternate=_alternate_fill)
            if filled_flags[i] and buf is not None
            else 0
        )
        if _is_unavailable_length(size) or buf is None:
            # Attribute sensitive or type invalid, correctly signalled via the
            # CK_UNAVAILABLE_INFORMATION sentinel -- do not invent a CKR: only
            # record a refusal when one was actually observed on this call.
            if _observed_refusal_ckr is not None:
                # R8-1: a write proven by changed bytes counts even when the
                # module hid behind the sentinel afterwards. Single reads
                # only: the sentinel peer of a multi-attribute call takes
                # the refusal path as before (per-peer fill proofs apply
                # to non-sentinel peers), so its record shape is unchanged.
                result.refusals[at] = AttrRefusal(
                    ckr=_observed_refusal_ckr,
                    leaked_len=(changed_all or None) if count == 1 else None,
                )
            else:
                # F20: the sentinel was observed but the calls returned CKR_OK --
                # success claimed, no value delivered. No CKR is invented, but
                # the observation is kept so attr_or_record can tell this
                # spec-shape deviation from a plain omission.
                result.unavailable_without_ckr.add(at)
            if _baseline is not None:
                # R13-1: a baseline exists only when the first attempt was a
                # success for this attribute, so a retry ending at the
                # sentinel contradicts it -- the delivery stays marked and
                # can never read as silent capability absence downstream.
                result.unproved_delivery.add(at)
            continue
        if _observed_refusal_ckr is not None and count == 1:
            # This is the sole requested attribute, so an observed refusal CKR is
            # unambiguously about it -- even though the module used a real
            # length/buffer instead of the CK_UNAVAILABLE_INFORMATION sentinel.
            # Never surface this as a present value (that would hand back
            # material the module just declared sensitive/invalid). R8-1: a
            # leak needs proven-changed bytes (never a bare length); a
            # retained finite length without a write is malformed, not a
            # leak. With multiple requested attributes the overall rv alone
            # cannot attribute the refusal, so the multi arm below re-reads
            # each finite length singly and merges fail-closed -- likewise
            # without guessing a per-attribute cause.
            if changed_all:
                result.refusals[at] = AttrRefusal(
                    ckr=_observed_refusal_ckr,
                    leaked_len=changed_all,
                    reported_len=size,
                )
            else:
                result.refusals[at] = AttrRefusal(
                    ckr=_observed_refusal_ckr, malformed=True, reported_len=size
                )
            if _baseline is not None:
                # R13-1: the first attempt observed a success (that is the
                # only way a baseline exists), so a retry refusal
                # contradicts it -- keep the refusal, and mark the delivery
                # so strict callers stay loud instead of skipping.
                result.unproved_delivery.add(at)
            continue
        if count != 1 and buf is not None and not _is_unavailable_length(size) and size > len(buf):
            # R17-1: an overrun under an aggregate multi-attribute refusal.
            # Success-claimed overruns never reach here (raised above), so
            # the data call refused: withhold this attribute from decoding
            # (never a silently sliced prefix) and retain capacity +
            # reported length + the aggregate call RV. The RV stays
            # explicitly aggregate (see AttrRefusal.capacity): no
            # per-attribute cause is guessed. Bounded peers fall to the
            # fail-closed arm below; single-attribute shapes never reach here.
            result.refusals[at] = AttrRefusal(
                ckr=int(_observed_refusal_ckr) if _observed_refusal_ckr is not None else int(rv2),
                malformed=True,
                reported_len=size,
                capacity=len(buf),
            )
            continue
        if (
            _observed_refusal_ckr is not None
            and count != 1
            and buf is not None
            and not _is_unavailable_length(size)
            and not _any_sentinel
        ):
            # R3-1: a finite length under an aggregate refusal that NO
            # sibling attributed via the sentinel cannot be attributed
            # without guessing -- and neither blanket rule is correct:
            # withholding hides genuinely written values security oracles
            # need to fail on, while decoding mistakes harness fill for
            # provider data. So each such attribute is recorded for
            # a single re-read after the loop (pattern fill proves the
            # write, including genuine zeros): its paired proof is
            # pre-scanned at whole capacity (R4-1) into a bounded count,
            # all paired buffers release (R4-3), and only then each
            # re-read runs and merges fail-closed: proven values decode,
            # re-read refusals withhold with their own attributed record,
            # and anything unproven keeps the aggregate refusal -- which
            # stays explicitly aggregate (see AttrRefusal.capacity): no
            # per-attribute cause is guessed. Peers of a
            # sentinel-explained refusal resolve per peer below: a
            # written FALSE differs from the pattern fill, so it proves
            # itself and decodes with no re-read, while an unwritten
            # peer resolves singly and marks -- per-attribute write
            # proofs for multi reads, no residual.
            _reread_pending.append(
                (
                    at,
                    size,
                    len(buf),
                    _nonzero_byte_count(
                        buf, len(buf), alternate=_alternate_fill, filled=filled_flags[i]
                    ),
                    int(_observed_refusal_ckr),
                    int(rv2),
                )
            )
            continue
        if (
            count != 1
            and buf is not None
            and not _is_unavailable_length(size)
            and filled_flags[i]
            and size > 0
            and _changed_byte_count(buf, size, alternate=_alternate_fill) < size
        ):
            # Success-context resolve: this flat peer is unproven (some
            # or all bytes still match the pattern fill) on a call
            # whose outcome for it was success -- CKR_OK, or an
            # aggregate refusal a sibling attributed via the sentinel
            # (unattributed aggregate peers took the R3-1 arm above).
            # Record it for a single resolving re-read after the loop;
            # its paired proof is the pre-scanned whole-capacity count
            # (R4-1), all paired buffers release first, and only then
            # each re-read runs and merges in success context (proven
            # decodes, anything less marks, no CKR ever invented).
            # Fully proven peers decode below with no re-read;
            # template-like and size-0 peers never reach here (their
            # recorded fill decision is False).
            _d_pending.append(
                (
                    at,
                    changed_all,
                    # R4-2: the data call's own RV (rv2) rides the
                    # paired byte count -- always. The observed CKR's
                    # size-query fallback stays out: it exists for
                    # refusal routing, and here it would attribute a
                    # query-only refusal to bytes the data call wrote.
                    int(rv2),
                )
            )
            continue
        # R14-3: a retry runs the stability check at every length --
        # including zero, which always contradicts a positive baseline.
        # The gate is the recorded fill decision: template-like reads
        # never fill, so they skip delivery proofs entirely (fw#113).
        # The baseline arm preserves the flat zero-length retry check.
        if (
            _observed_refusal_ckr is None
            and count == 1
            and (filled_flags[i] or _baseline is not None)
        ):
            changed = _changed_byte_count(buf, size, alternate=_alternate_fill)
            if changed < size and verify_delivery and not _alternate_fill:
                # R12-3/R13-2: unproven success on a verified read -- a
                # partial write, an untouched buffer, or a wholly
                # fill-matching one: one retry with the alternate fill
                # distinguishes an unwritten tail (which follows the fill)
                # from genuine content (which stays stable). The retry
                # supersedes this read and never re-triggers; the baseline
                # digest lets it recognize byte-stable genuine content.
                # R13-3: release this attempt's buffers before the retry
                # allocates its own -- the template holds only addresses,
                # so dropping these names frees the provider buffer and the
                # retry never holds two at once.
                # A value of the usual size is kept for one comparison.
                _first = bytes(buf[:size]) if size <= _MOST_COMPARED else b""
                _retry_baseline = (_digest_range(buf, size), size, _first)
                del buf, buffers, tmpl, result
                return read_attributes(
                    raw,
                    session,
                    handle,
                    attr_types,
                    raw_bool=raw_bool,
                    verify_delivery=False,
                    _alternate_fill=True,
                    _baseline=_retry_baseline,
                )
            stable = (
                _baseline is not None
                and changed > 0
                and size == _baseline[1]
                and _digest_range(buf, size) == _baseline[0]
            )
            if (changed < size or _baseline is not None) and not stable:
                # Delivery not fully proven: intact fill, or a partial
                # write the caller did not ask to verify (or that proved
                # unstable on retry). On a retry anything but a stable
                # match stays marked -- even fully changed bytes, which
                # then disagree with the first read. Mark it; bools
                # additionally omit (flags fail closed -- a fabricated
                # True must never read as enabled), while other types
                # decode below with the mark riding for strict callers.
                # Byte-stable retries skip the mark: identical bytes under
                # both fills are proven genuine.
                result.unproved_delivery.add(at)
                if _baseline is not None and size == len(_baseline[2]):
                    if _wrote_another_value(_baseline[2], bytes(buf[:size])):
                        result.two_values.add(at)
                vtype = ATTR_VALUE_TYPES.get(at, "bytes")
                if vtype == "bool" and size == ctypes.sizeof(CK_BBOOL):
                    continue
        vtype = ATTR_VALUE_TYPES.get(at, "bytes")
        raw_bytes = bytes(buffers[i][:size])
        if vtype == "bool" and size == ctypes.sizeof(CK_BBOOL):
            result[at] = raw_bytes[0] if raw_bool else raw_bytes[0] != 0
        elif vtype == "ulong" and size == ctypes.sizeof(CK_ULONG):
            result[at] = int.from_bytes(raw_bytes, byteorder=sys.byteorder)
        elif vtype == "str":
            try:
                result[at] = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                # Malformed encoding readback: surface raw bytes rather than
                # crash the harness on an unclassified Python exception.
                result[at] = raw_bytes
        elif vtype == "date":
            # Return as str 'YYYYMMDD' -- callers can parse if needed
            try:
                result[at] = raw_bytes.decode("ascii") if raw_bytes else ""
            except UnicodeDecodeError:
                result[at] = raw_bytes
        elif vtype == "ulong_array":
            # Decode CK_ULONG array
            ulong_size = ctypes.sizeof(CK_ULONG)
            count_elems = size // ulong_size
            result[at] = [
                int.from_bytes(
                    raw_bytes[j * ulong_size : (j + 1) * ulong_size],
                    byteorder=sys.byteorder,
                )
                for j in range(count_elems)
            ]
        elif vtype == "template":
            # Template attributes are complex -- return raw bytes
            # Proper decoding requires recursive CK_ATTRIBUTE parsing
            result[at] = raw_bytes
        else:
            # 'bytes' or any unrecognized type
            result[at] = raw_bytes
    if _reread_pending or _d_pending:
        # R4-3: two-phase lifetime -- the paired buffers release BEFORE
        # the first single re-read allocates its own (the R13-3
        # discipline): the template holds only addresses, and every
        # decoded value above is a copy, never a view, so dropping
        # these names frees the paired generation deterministically and
        # the re-read phase never holds two generations at once. Each
        # pending entry carries only bounded ints (no buffer refs), so
        # nothing aliases the freed buffers.
        del buf, buffers, tmpl
        for (
            _at,
            _first_size,
            _first_capacity,
            _paired_proof,
            _aggregate_ckr,
            _paired_data_rv,
        ) in _reread_pending:
            _merge_single_reread(
                result,
                raw,
                session,
                handle,
                _at,
                first_size=_first_size,
                first_capacity=_first_capacity,
                paired_proof=_paired_proof,
                aggregate_ckr=_aggregate_ckr,
                paired_data_rv=_paired_data_rv,
                raw_bool=raw_bool,
            )
        for _at, _paired_proof, _paired_ckr in _d_pending:
            _merge_success_reread(
                result,
                raw,
                session,
                handle,
                _at,
                paired_proof=_paired_proof,
                paired_ckr=_paired_ckr,
                raw_bool=raw_bool,
            )
    return result


def get_object_size(
    raw: RawPKCS11,
    session: int,
    handle: int,
) -> int:
    """Return the size of an object in bytes."""
    size = CK_ULONG(0)
    rv = raw.C_GetObjectSize(session, handle, byref(size))
    expect_rv(rv, CKR_OK, context="C_GetObjectSize")
    return size.value


def _note_repeating_search() -> None:
    from pkcs11_check.compliance import ComplianceLevel, get_notes, note

    text = "C_FindObjects returned the same handles again instead of ending the search"
    if all(n.description != text for n in get_notes()):
        note(text, ComplianceLevel.STANDARD, reference="PKCS#11 C_FindObjects")


def _found_count(reported: int, capacity: int) -> int:
    """PKCS #11 v3.2 §5.7.8: at most ulMaxObjectCount handles are returned."""
    return fitting("C_FindObjects", capacity, reported, "handles")


def find_objects(
    raw: RawPKCS11,
    session: int,
    tmpl: Any = None,
    *,
    max_count: int = 256,
    known: Iterable[int] = (),
) -> list[int]:
    """Find objects matching a template.

    tmpl can be a TemplateArg from pack.py, or None for all objects.
    Returns a list of object handles. An object whose handle is in ``known`` comes back
    with that handle, also when the module returns it under a new one.

    A module may return fewer objects per call than asked for; only an empty answer ends
    the search. A module that repeats itself instead is stopped, with a note in the report.
    """
    if tmpl is not None:
        rv = raw.C_FindObjectsInit(session, tmpl.ptr, tmpl.count)
    else:
        rv = raw.C_FindObjectsInit(session, None, 0)
    expect_rv(rv, CKR_OK, operation="C_FindObjectsInit", context="C_FindObjectsInit")

    handles = (CK_OBJECT_HANDLE * max_count)()
    result: list[int] = []
    try:
        while len(result) < max_count:
            found, room = CK_ULONG(0), max_count - len(result)
            rv = raw.C_FindObjects(session, handles, room, byref(found))
            expect_rv(rv, CKR_OK, operation="C_FindObjects", context="C_FindObjects")
            page = handles[: _found_count(found.value, room)]
            if set(page) <= set(result):
                if page:
                    _note_repeating_search()
                break
            result += page
    except BaseException:
        # C_FindObjects raised after C_FindObjectsInit succeeded: release the
        # active search operation (its terminator is C_FindObjectsFinal) so a
        # later op on a reused session is not blocked, then re-raise.
        try:
            raw.C_FindObjectsFinal(session)
        except AttributeError:
            pass
        raise

    rv = raw.C_FindObjectsFinal(session)
    expect_rv(rv, CKR_OK, operation="C_FindObjectsFinal", context="C_FindObjectsFinal")

    return with_known_handles(raw, session, result, known)


_FIND_EXHAUSTIVE_PAGE_SIZE = 256
_FIND_EXHAUSTIVE_MAX_PAGES = 1024
_PROOF_MATERIAL_ATTRS = (
    int(CKA_MODULUS),
    int(CKA_PUBLIC_EXPONENT),
    int(CKA_EC_PARAMS),
    int(CKA_EC_POINT),
    int(CKA_PARAMETER_SET),
    int(CKA_VALUE),
)
#: Material whose equality is causally strong on its own (a shared public
#: exponent or curve OID is not).
_PROOF_STRONG_MATERIAL_ATTRS = (
    int(CKA_MODULUS),
    int(CKA_EC_POINT),
    int(CKA_VALUE),
)


# Cryptographically identifying strong material: a fresh modulus/EC point
# cannot collide, so it proves without label agreement. CKA_VALUE is
# excluded: data objects (and fixture constants) reuse public values, so a
# value-only match proves only when the label does not contradict (G3-codex).
_PROOF_CRYPTO_STRONG_MATERIAL_ATTRS = (
    int(CKA_MODULUS),
    int(CKA_EC_POINT),
)


def find_objects_if_offered(
    raw: RawPKCS11, session: int, tmpl: Any = None, *, known: Iterable[int] = ()
) -> list[int] | None:
    """`find_objects`, or None from a module without a search, for a cleanup or a side check."""
    try:
        return find_objects(raw, session, tmpl, known=known)
    except CkrAssertionError as exc:
        searches = exc.operation == "C_FindObjectsInit"
        if searches and exc.missing is not None and function_is_missing(exc.rv, exc.missing):
            return None
        raise


def find_objects_exhaustive(
    raw: RawPKCS11,
    session: int,
    tmpl: Any = None,
    *,
    page_size: int = _FIND_EXHAUSTIVE_PAGE_SIZE,
    max_pages: int = _FIND_EXHAUSTIVE_MAX_PAGES,
    known: Iterable[int] = (),
) -> list[int]:
    """Find every matching object by paging to the terminating empty page.

    ``find_objects`` deliberately keeps its single-call semantics for
    ordinary callers. This inventory helper is for before/after deltas:
    a short page is never exhaustion, a reported count above capacity
    fails before indexing, and the search is finalized on error paths.
    An inventory taken after an operation passes the handles from before it, and the one
    the operation returned, as ``known`` (see ``find_objects``).
    """
    out: list[int] = []

    def collect(page: list[int]) -> bool:
        out.extend(page)
        return False

    _walk_object_search(raw, session, tmpl, page_size, max_pages, collect)
    return with_known_handles(raw, session, out, known)


def find_object_witnesses(
    raw: RawPKCS11,
    session: int,
    tmpl: Any,
    *,
    minimum: int | None = None,
    target_handles: Iterable[int] = (),
    page_size: int = _FIND_EXHAUSTIVE_PAGE_SIZE,
    max_pages: int = _FIND_EXHAUSTIVE_MAX_PAGES,
) -> list[int]:
    """Find distinct candidates for one positive predicate, not a full inventory.

    Supply either a minimum count or known, live handles from this session.
    In the latter case, if all requested handles appear, only they need
    readback. Otherwise search to exhaustion and return all distinct
    candidates: callers still check labels/values, not handle stability.
    No application reads are performed during an active search. A page
    limit is not evidence of absence.
    """
    targets = tuple(target_handles)
    remaining = set(targets)
    if minimum is None:
        if not targets or len(remaining) != len(targets) or 0 in remaining:
            raise ValueError("target_handles must be distinct and nonzero")
    elif minimum <= 0 or targets:
        raise ValueError("specify only a positive minimum or target_handles")

    seen: dict[int, None] = {}

    def sufficient(page: list[int]) -> bool:
        for handle in page:
            if not handle:
                raise AssertionError("C_FindObjects returned an invalid zero handle")
            seen[handle] = None
            remaining.discard(handle)
        return len(seen) >= minimum if minimum is not None else not remaining

    _walk_object_search(raw, session, tmpl, page_size, max_pages, sufficient)
    if targets and not remaining:
        return list(targets)
    return with_known_handles(raw, session, seen, targets)


def _walk_object_search(
    raw: RawPKCS11,
    session: int,
    tmpl: Any,
    page_size: int,
    max_pages: int,
    sufficient: Callable[[list[int]], bool],
) -> None:
    """PKCS #11 v3.2 §5.7.8: a short nonempty page does not imply exhaustion."""
    if page_size <= 0 or max_pages <= 0:
        raise ValueError("page_size and max_pages must be positive")
    if tmpl is not None:
        rv = raw.C_FindObjectsInit(session, tmpl.ptr, tmpl.count)
    else:
        rv = raw.C_FindObjectsInit(session, None, 0)
    expect_rv(rv, CKR_OK, operation="C_FindObjectsInit", context="C_FindObjectsInit")
    try:
        for _page in range(max_pages):
            handles = (CK_OBJECT_HANDLE * page_size)()
            found = CK_ULONG(0)
            rv = raw.C_FindObjects(session, handles, page_size, byref(found))
            expect_rv(rv, CKR_OK, operation="C_FindObjects", context="C_FindObjects")
            raw_count = _found_count(found.value, page_size)
            if raw_count == 0 or sufficient([int(handles[i]) for i in range(raw_count)]):
                break
        else:
            raise AssertionError(
                f"C_FindObjects did not report an empty page within {max_pages} pages; "
                "search is incomplete"
            )
    except BaseException:
        try:
            raw.C_FindObjectsFinal(session)
        except AttributeError:
            pass
        raise
    rv = raw.C_FindObjectsFinal(session)
    expect_rv(rv, CKR_OK, operation="C_FindObjectsFinal", context="C_FindObjectsFinal")


def _proof_label_bytes(value: Any) -> bytes | None:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    return None


def _proof_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, (bytes, bytearray)) and len(value) == 1 and value[0] in (0, 1):
        return bool(value[0])
    return None


def _proof_ulong(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)
    if isinstance(value, (bytes, bytearray)) and len(value) in (4, 8):
        return int.from_bytes(value, byteorder=sys.byteorder)
    return None


def _proof_nonempty_material(value: Any) -> bool:
    if isinstance(value, (bytes, bytearray, str)):
        return len(value) > 0
    return value is not None and value != 0


def _proof_material_equal(expected: Any, actual: Any) -> bool:
    expected_bytes = _proof_label_bytes(expected)
    actual_bytes = _proof_label_bytes(actual)
    if expected_bytes is not None or isinstance(expected, (bytes, bytearray, str)):
        return expected_bytes is not None and expected_bytes == actual_bytes
    if isinstance(expected, int) and not isinstance(expected, bool):
        return _proof_ulong(actual) == int(expected)
    return bool(actual == expected)


def partition_proved_new(
    raw: RawPKCS11,
    session: int,
    before: Iterable[int],
    after: Iterable[int],
    *,
    attempt_templates: Iterable[Mapping[Any, Any]] = (),
    identities: Iterable[tuple[int, int]] = (),
    error_handles: Iterable[int] = (),
) -> tuple[list[int], list[int]]:
    """Partition an inventory delta into proved-owned and unproved handles.

    A delta handle is proved only by per-template correlation to the
    attempt: the token flag must match (an omitted flag excludes only a
    readable token object), no readable attempted material attribute
    may be contradicted by any attempt template, and at least one
    attempt-specific link must hold -- the exact attempt label (in a
    single-spec cell regardless of identity -- base semantics; in a
    multi-spec cell only with a compatible identity, where a readable
    identity contradicting the attempt template vetoes unless it is a
    coherent alternative the caller passed via ``identities`` that
    matches no spec's own identity -- a swap normalization, not a
    cross-spec or foreign claim; unknown identity stays compatible),
    a matching cryptographic material value (modulus or EC point,
    which cannot collide), a matching CKA_VALUE when neither the
    label nor the identity contradicts the attempt (no coherent
    exemption on the value arm -- reusable data/fixture values are
    not identifying on their own; common selectors such as an
    exponent or parameter set never prove alone),
    error-output membership combined with a matching identity
    (vetoed by a readable label contradicting the attempt),
    or completion of a complementary public/private pair anchored by an
    independently proved half and sharing strong material with it
    (CKA_ID equality is not pairing evidence: PKCS#11 does not enforce
    its association or uniqueness; a half whose readable label
    contradicts its own compatible attempt template vetoes completion
    unless the shared material is cryptographically identifying).
    Class/type alone never proves. A clean
    correlation-read refusal leaves the handle unproved; an undefined
    read RV propagates so it keeps its failure classification. Anything
    unproved must be left alive by the caller.
    """
    identity_set: set[tuple[int, int]] = {(int(cls), int(typ)) for cls, typ in identities}
    # Each spec: (label, token, (class, type) | None, {attr: expected values}).
    specs: list[tuple[bytes | None, bool | None, tuple[int, int] | None, dict[int, set[Any]]]] = []
    all_material: set[int] = set()
    for tmpl in attempt_templates:
        norm: dict[int, Any] = {}
        for key, value in tmpl.items():
            try:
                norm[int(key)] = value  # noqa: B909 - enum keys are ints by design
            except (TypeError, ValueError):
                continue
        obj_class = _proof_ulong(norm.get(int(CKA_CLASS)))
        key_type = _proof_ulong(norm.get(int(CKA_KEY_TYPE)))
        spec_identity = (
            (obj_class, key_type) if obj_class is not None and key_type is not None else None
        )
        spec_material: dict[int, set[Any]] = {}
        for attr in _PROOF_MATERIAL_ATTRS:
            if attr in norm and isinstance(norm[attr], (bytes, bytearray, str, int)):
                if not isinstance(norm[attr], bool):
                    spec_material.setdefault(attr, set()).add(norm[attr])
                    all_material.add(attr)
        specs.append(
            (
                _proof_label_bytes(norm.get(int(CKA_LABEL))),
                _proof_bool(norm.get(int(CKA_TOKEN))),
                spec_identity,
                spec_material,
            )
        )
    if not specs and identity_set:
        specs.append((None, None, None, {}))
    # C1: identities the attempt templates themselves carry. A coherent
    # alternative from ``identities`` exempts the veto ONLY when it
    # matches none of these (a cross-spec claim still vetoes).
    spec_identity_set = {spec[2] for spec in specs if spec[2] is not None}

    before_set = {int(handle) for handle in before}
    delta = [int(handle) for handle in after if int(handle) not in before_set]
    error_set = {int(handle) for handle in error_handles if handle}
    read_attrs = [int(CKA_LABEL), int(CKA_TOKEN), int(CKA_CLASS), int(CKA_KEY_TYPE)]
    read_attrs.extend(attr for attr in sorted(all_material) if attr not in read_attrs)
    for attr in _PROOF_STRONG_MATERIAL_ATTRS:
        if attr not in read_attrs:
            read_attrs.append(attr)
    proved: list[int] = []
    unproved: list[int] = []
    infos: dict[
        int, tuple[tuple[int, int] | None, bool | None, bool, dict[int, Any], dict[int, Any]]
    ] = {}
    for handle in delta:
        try:
            attrs: dict[int, Any] = read_attributes(raw, session, handle, read_attrs)
        except CkrAssertionError as exc:
            if is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv):
                infos[handle] = (None, None, False, {}, {})
                unproved.append(handle)
                continue
            raise
        # Marked values are excluded from positive proof only: a marked
        # value can never prove ownership, but a marked value that
        # differs from every expected value is still a contradiction
        # and keeps the handle unproved (safe: the caller leaves it
        # alive instead of judging it a leak and destroying a
        # possibly-foreign object). The filtered view feeds proof
        # below; contradictions read the unfiltered result.
        marked = getattr(attrs, "unproved_delivery", None) or set()
        unfiltered: dict[int, Any] = dict(attrs)
        if marked:
            attrs = {key: value for key, value in attrs.items() if key not in marked}
        label = _proof_label_bytes(attrs.get(int(CKA_LABEL)))
        full_label = _proof_label_bytes(unfiltered.get(int(CKA_LABEL)))
        token = _proof_bool(attrs.get(int(CKA_TOKEN)))
        obj_class = _proof_ulong(attrs.get(int(CKA_CLASS)))
        key_type = _proof_ulong(attrs.get(int(CKA_KEY_TYPE)))
        actual_identity = (
            (obj_class, key_type) if obj_class is not None and key_type is not None else None
        )

        def _material_contradicted(spec_material: dict[int, set[Any]]) -> bool:
            return any(
                attr in unfiltered
                and not any(
                    _proof_material_equal(expected, unfiltered[attr])
                    for expected in expected_values
                )
                for attr, expected_values in spec_material.items()
            )

        any_contradiction = any(_material_contradicted(spec[3]) for spec in specs)
        infos[handle] = (actual_identity, token, any_contradiction, attrs, unfiltered)
        if any_contradiction:
            unproved.append(handle)
            continue

        def _spec_matches(
            spec: tuple[bytes | None, bool | None, tuple[int, int] | None, dict[int, set[Any]]],
        ) -> bool:
            spec_label, spec_token, spec_identity, spec_material = spec
            # X1+Y1 unified gate (one rule per arm, by spec count).
            # Label arm: the F1 identity veto fires ONLY in
            # multi-spec (>=2 specs) cells -- the cross-labeled mate
            # the veto protects against needs a second spec. A
            # single-spec clean exact-label match proves regardless
            # of identity (base 0.3.9 semantics; the Y1 unlisted
            # leaks). In multi-spec cells the C1 listed-coherent
            # exemption survives, clean-match-only: the filtered
            # label below IS the clean match (a marked/absent label
            # reads None and never matches, so it cannot prove by
            # label anywhere). UNKNOWN identity stays compatible.
            # Value (strong_hits) arm: a readable identity
            # contradicting THIS spec vetoes EVERYWHERE (single +
            # multi) with NO exemption (X1: fixture constants reuse
            # public values, so the value alone is not identifying).
            # Cryptographically identifying material still overrides
            # below (a fresh modulus/EC point cannot collide).
            multi_spec = len(specs) >= 2
            coherent_exempt = (
                multi_spec
                and actual_identity is not None
                and actual_identity in identity_set
                and actual_identity not in spec_identity_set
            )
            label_contradicts = (
                multi_spec
                and actual_identity is not None
                and spec_identity is not None
                and actual_identity != spec_identity
                and not coherent_exempt
            )
            value_contradicts = (
                actual_identity is not None
                and spec_identity is not None
                and actual_identity != spec_identity
            )
            if spec_token is None:
                # Omitted flag: the session default is False, but a
                # missing readback is not a token object either.
                if token is True:
                    return False
            elif token != spec_token:
                return False
            strong_hits = 0
            crypto_strong = False
            for attr, expected_values in spec_material.items():
                if attr not in attrs:
                    continue
                if not any(
                    _proof_material_equal(expected, attrs[attr]) for expected in expected_values
                ):
                    return False  # Readable attempted material contradicted.
                if attr in _PROOF_STRONG_MATERIAL_ATTRS and _proof_nonempty_material(attrs[attr]):
                    strong_hits += 1
                    if attr in _PROOF_CRYPTO_STRONG_MATERIAL_ATTRS:
                        crypto_strong = True
            if spec_label is not None and label == spec_label and not label_contradicts:
                return True
            if crypto_strong:
                return True
            if spec_label is not None and full_label is not None and full_label != spec_label:
                # G3: a readable label contradicting the attempt vetoes the
                # weak error-output+identity path below (a foreign object can
                # share the identity and land in the output slot), and likewise
                # a reusable-value (CKA_VALUE) strong match (G3-codex: data
                # objects and fixture constants reuse public values, so the
                # value alone is not identifying). The veto reads the
                # UNFILTERED label: a marked value that differs is still a
                # contradiction and keeps the handle unproved (only the
                # positive match above stays filtered). An unreadable label
                # (None) is not a contradiction: the fallback still covers
                # refused creations that cannot be read back.
                return False
            if strong_hits and not value_contradicts:
                return True
            identity_ok = actual_identity is not None and (
                actual_identity == spec_identity or actual_identity in identity_set
            )
            return handle in error_set and identity_ok

        if any(_spec_matches(spec) for spec in specs):
            proved.append(handle)
        else:
            unproved.append(handle)
    if len(delta) == 2 and len(specs) >= 2 and unproved and proved:
        # Pair completion only extends an independently proved half to a
        # complementary mate that is cryptographically paired with it:
        # a shared readable strong material value (e.g. the RSA modulus
        # or EC point present on both halves), and no half carrying a
        # readable label that contradicts its OWN compatible attempt
        # template (unfiltered, so a marked foreign or cross label
        # still vetoes) unless the shared material is
        # cryptographically identifying. A whole foreign pair, or a
        # foreign mate beside a proved anchor, stays unproved/alive.
        pair_ids = [infos[handle][0] for handle in delta]
        first_attrs, second_attrs = (infos[handle][3] for handle in delta)
        first_full, second_full = (infos[handle][4] for handle in delta)

        shared_strong = False
        crypto_strong_shared = False
        strong_contradiction = False
        for attr in _PROOF_STRONG_MATERIAL_ATTRS:
            # Pairing evidence stays filtered (a marked value never
            # proves pairing); pairing contradictions read unfiltered
            # (a marked value that differs still blocks completion).
            if attr in first_attrs and attr in second_attrs:
                if _proof_material_equal(first_attrs[attr], second_attrs[attr]):
                    if _proof_nonempty_material(first_attrs[attr]) and _proof_nonempty_material(
                        second_attrs[attr]
                    ):
                        shared_strong = True
                        if attr in _PROOF_CRYPTO_STRONG_MATERIAL_ATTRS:
                            crypto_strong_shared = True
            if attr in first_full and attr in second_full:
                if not _proof_material_equal(first_full[attr], second_full[attr]):
                    strong_contradiction = True
        paired = not strong_contradiction and shared_strong
        # Codex-1: a half whose readable label contradicts the attempt
        # vetoes weak completion (a foreign mate can share the
        # identity and a reusable CKA_VALUE). The veto reads the
        # UNFILTERED labels, marked or not; only shared
        # cryptographically identifying material (modulus/EC point,
        # never a reusable value) overrides it. An unreadable label
        # (None) is not a contradiction, and with no attempted label
        # there is nothing to contradict.
        # R4-3: each half vetoes against ITS OWN compatible attempt
        # template (matched by class/key-type identity), not the
        # combined spec-label set -- a mate carrying the OTHER half's
        # label (in the union, contradicting its own template) still
        # vetoes. An unreadable half identity keeps the union
        # reading (every spec is compatible); when no compatible
        # template carries a label there is nothing attributable to
        # contradict, so that half does not veto.
        # N1: for live callers this collapses to the union reading --
        # every live two-template caller gives both halves one shared
        # label (always-auth templates additionally carry no identity,
        # so every template counts compatible) -- live behavior
        # unchanged; the per-half distinction is exercised by tests
        # with distinct per-half labels only.
        spec_labels = {spec[0] for spec in specs if spec[0] is not None}
        first_label = _proof_label_bytes(first_full.get(int(CKA_LABEL)))
        second_label = _proof_label_bytes(second_full.get(int(CKA_LABEL)))

        def _half_label_vetoes(
            half_label: bytes | None, half_identity: tuple[int, int] | None
        ) -> bool:
            if half_label is None:
                return False
            own_labels = {
                spec_label
                for spec_label, _token, spec_identity, _material in specs
                if spec_label is not None
                and (
                    spec_identity is None or half_identity is None or spec_identity == half_identity
                )
            }
            if not own_labels:
                return False
            return half_label not in own_labels

        label_veto = (
            bool(spec_labels)
            and not crypto_strong_shared
            and (
                _half_label_vetoes(first_label, pair_ids[0])
                or _half_label_vetoes(second_label, pair_ids[1])
            )
        )
        spec_tokens = {spec[1] for spec in specs if spec[1] is not None}
        pair_token_ok = all(
            (infos[handle][1] in spec_tokens) if spec_tokens else (infos[handle][1] is False)
            for handle in delta
        )
        if (
            paired
            and not label_veto
            and pair_token_ok
            and all(identity is not None for identity in pair_ids)
            and {identity[0] for identity in pair_ids if identity is not None}
            == {int(CKO_PUBLIC_KEY), int(CKO_PRIVATE_KEY)}
            and len({identity[1] for identity in pair_ids if identity is not None}) == 1
            and not any(infos[handle][2] for handle in delta)
        ):
            proved = list(delta)
            unproved = []
    return proved, unproved


def wrap_key(
    raw: RawPKCS11,
    session: int,
    wrapping_key: int,
    target_key: int,
    mechanism: CKM | int,
    *,
    mech_param: PackedMechanism | None = None,
    output_size_hint: int = 0,
) -> bytes:
    """Wrap a key using C_WrapKey (two-call output pattern). Returns wrapped key.

    ``output_size_hint`` is used as the buffer allocation size when the module
    does not set the output length during the NULL-buffer size-query pass (e.g.
    for AES-KEY-WRAP-KWP on some modules).  It should be at least as large as the
    actual wrapped-key output.
    """
    mech = _resolve_mech(mechanism, mech_param)
    return _two_call_output(
        raw,
        "C_WrapKey",
        session,
        mech.byref(),
        wrapping_key,
        target_key,
        output_size_hint=output_size_hint,
    )


def unwrap_key(
    raw: RawPKCS11,
    session: int,
    unwrapping_key: int,
    wrapped_key: bytes,
    mechanism: CKM | int,
    attrs: Mapping[Any, Any] | None = None,
    *,
    mech_param: PackedMechanism | None = None,
) -> int:
    """Unwrap a key using C_UnwrapKey. Returns new key handle."""
    mech = _resolve_mech(mechanism, mech_param)
    packed = pack_attrs(attrs)
    tmpl = template(*packed) if packed else None
    in_buf = to_ubyte_buf(wrapped_key)
    handle = CK_OBJECT_HANDLE(0)
    used = key_for("C_UnwrapKey", int(unwrapping_key))
    sent, asked = mech.byref(), describe_call("C_UnwrapKey", mech, attrs, keys=used)
    details: tuple[object, ...] = (len(wrapped_key), *mech.describe())
    rv = raw.C_UnwrapKey(
        session,
        sent,
        unwrapping_key,
        in_buf,
        len(wrapped_key),
        *template_ptr_count(tmpl),
        byref(handle),
    )
    if CKA_VALUE_LEN not in (attrs or {}):
        # The size of the wrapped key is not known: under RSA every blob is equally long.
        details = (*details, hashlib.sha256(wrapped_key).hexdigest())
    expect_rv(rv, CKR_OK, request=asked, details=details, context="C_UnwrapKey")
    _note_key("C_UnwrapKey", handle.value, attrs)
    return handle.value


def derive_key(
    raw: RawPKCS11,
    session: int,
    base_key: int,
    mechanism: CKM | int,
    attrs: Mapping[Any, Any] | None = None,
    *,
    mech_param: PackedMechanism | None = None,
) -> int:
    """Derive a key using C_DeriveKey. Returns new key handle."""
    mech = _resolve_mech(mechanism, mech_param)
    packed = pack_attrs(attrs)
    tmpl = template(*packed)
    handle = CK_OBJECT_HANDLE(0)
    used = key_for("C_DeriveKey", int(base_key))
    sent, asked = mech.byref(), describe_call("C_DeriveKey", mech, attrs, keys=used)
    details = mech.describe()
    rv = raw.C_DeriveKey(
        session,
        sent,
        base_key,
        *template_ptr_count(tmpl),
        byref(handle),
    )
    expect_rv(rv, CKR_OK, request=asked, details=details, context="C_DeriveKey")
    _note_key("C_DeriveKey", handle.value, attrs)
    return handle.value


def generate_random(raw: RawPKCS11, session: int, length: int) -> bytes:
    """Generate random bytes using C_GenerateRandom."""
    buf = (ctypes.c_ubyte * length)()
    rv = raw.C_GenerateRandom(session, buf, length)
    expect_rv(rv, CKR_OK, context="C_GenerateRandom")
    return bytes(buf)


class RandomInputContext(Protocol):
    """Slot context for `input_random_bytes` (satisfied by the session fixture)."""

    @property
    def slot_id(self) -> int:
        """Slot whose token-info CKF_RNG flag disambiguates RNG refusals."""
        ...


_RNG_ABSENCE_RVS = (int(CKR_RANDOM_NO_RNG), int(CKR_FUNCTION_NOT_SUPPORTED))

_HOST_RANDOM_NOTE = (
    "Random test input came from the host (os.urandom): the token does not advertise CKF_RNG"
)


def _record_host_random_note(*, advertised: bool | None, rv: int) -> None:
    """Record each distinct host-input reason once per test."""
    from pkcs11_check.compliance import ComplianceLevel, get_notes, note

    description = _HOST_RANDOM_NOTE
    if advertised is None:
        description = (
            f"Random test input came from the host (os.urandom): C_GenerateRandom returned "
            f"{ckr_name(rv)} and CKF_RNG could not be established"
        )
    if any(n.description == description for n in get_notes()):
        return
    note(description, ComplianceLevel.STANDARD, reference="pkcs11-check#126")


def input_random_bytes(
    raw: RawPKCS11, session: int, length: int, *, context: RandomInputContext
) -> tuple[bytes, bool]:
    """Random input bytes for tests that do not test the generator itself.

    Calls C_GenerateRandom first, so a capable token sees byte-identical
    behavior (no extra calls). Only a clean RNG-absence refusal
    (CKR_RANDOM_NO_RNG, or CKR_FUNCTION_NOT_SUPPORTED as in
    ``skip_unless_generate_random_supported``) consults CKF_RNG. Host
    bytes (``os.urandom``) are appropriate for unrelated inputs when the
    flag is proved absent or a successful metadata lookup leaves it
    unknown; the run note distinguishes those outcomes. A set flag and a
    refusal are a finding without fallback. A metadata error stays loud.
    Any other generator RV raises exactly
    as `generate_random` does. Tests of the generator itself
    (C_GenerateRandom/C_SeedRandom behavior, CKF_RNG consistency,
    randomness checks) must keep calling the module directly.
    """
    buf = (ctypes.c_ubyte * length)()
    rv = raw.C_GenerateRandom(session, buf, length)
    if int(rv) in _RNG_ABSENCE_RVS:
        observed = observe_rng_flag(raw, context.slot_id)
        expect_rv(observed.return_codes[-1], CKR_OK, operation="C_GetTokenInfo")
        if observed.advertised is True:
            from pkcs11_check.classification import xfail_as

            xfail_as(
                "not_operational",
                kind="metadata",
                label="CKF_RNG",
                operation="C_GenerateRandom",
                actual=int(rv),
                summary=f"CKF_RNG is set but C_GenerateRandom returned {ckr_name(rv)}",
            )
        _record_host_random_note(advertised=observed.advertised, rv=int(rv))
        return os.urandom(length), True
    expect_rv(rv, CKR_OK, context="C_GenerateRandom")
    return bytes(buf), False


def copy_object(
    raw: RawPKCS11,
    session: int,
    handle: int,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Copy an object using C_CopyObject. Returns new handle."""
    packed = pack_attrs(attrs)
    tmpl = template(*packed) if packed else None
    new_handle = CK_OBJECT_HANDLE(0)
    rv = raw.C_CopyObject(
        session,
        handle,
        *template_ptr_count(tmpl),
        byref(new_handle),
    )
    source = facts_of(session, int(handle))
    changes = attrs or {}
    if source is None:
        _expect_offered(rv, ObjectCall("C_CopyObject"))
        note_destroyable(new_handle.value, changes, like=int(handle))
        return new_handle.value
    copy = source._replace(
        token=_plain(changes.get(CKA_TOKEN, source.token)),
        private=_plain(changes.get(CKA_PRIVATE, source.private)),
    )
    call = ObjectCall(
        "C_CopyObject",
        None,
        *copy,
        source=source[:4],  # the rest is the same for the copy
        session=session_state(session),
        attributes=unusual(changes),
    )
    _expect_offered(rv, call)
    object_facts[new_handle.value] = copy
    note_destroyable(new_handle.value, changes, like=int(handle))
    return new_handle.value


def set_attributes(
    raw: RawPKCS11,
    session: int,
    handle: int,
    attrs: dict[int, Any],
) -> None:
    """Set attribute values on an object using C_SetAttributeValue."""
    packed = pack_attrs(attrs)
    tmpl = template(*packed)
    rv = raw.C_SetAttributeValue(session, handle, tmpl.ptr, tmpl.count)
    call = last_object_call("C_SetAttributeValue", rv)
    try:
        expect_rv(rv, CKR_OK, context="C_SetAttributeValue")
    except CkrAssertionError as exc:
        _compare_with_the_same(exc, call)
        raise
    note_destroyable(int(handle), attrs, like=int(handle))


# --- Multipart operation helpers ---


def _multipart_output(
    raw: RawPKCS11,
    session: int,
    init_fn: str,
    update_fn: str,
    final_fn: str,
    mech: PackedMechanism,
    key: int,
    chunks: list[bytes] | tuple[bytes, ...],
    *,
    cancel_flag: int,
    final_size_hint: int,
) -> bytes:
    """Shared Init -> Update(chunks) -> Final for encrypt/decrypt.

    Only for operations where Update produces output (C_EncryptUpdate,
    C_DecryptUpdate). Sign/Digest Update calls do not produce output --
    use the manual Init+Update+_two_call_output(Final) pattern instead.

    ``cancel_flag`` is the operation-class flag (e.g. ``CKF_ENCRYPT``) used to
    cancel the dangling operation if an Update or Final call raises after the
    ``*Init`` succeeded -- mirroring the single-shot cancel-on-error fix
    (commit c509013) so a reused session is not left with an active op that
    would mis-attribute a spurious ``CKR_OPERATION_ACTIVE`` to a later call.

    ``final_size_hint`` is the buffer for the Final call. With 0 the module is asked for the
    size first, as most clients do.
    """
    rv = start_cipher(raw, init_fn, session, mech, key)
    expect_rv(rv, CKR_OK, context=init_fn)
    _note_operation_started(session, init_fn)
    key_login.log_in(raw, session, key)
    try:
        parts: list[bytes] = []
        for chunk in chunks:
            in_buf = to_ubyte_buf(chunk)
            # Allocate a conservative output buffer upfront: chunk + 256 bytes. A single
            # C_EncryptUpdate/C_DecryptUpdate emits at most the input length plus one cipher
            # block held back for buffering/padding (<=32 bytes for every PKCS#11 block cipher;
            # AEAD tags are emitted at Final, not Update), so +256 is an ~8x margin that is
            # provably sufficient for every conformant mechanism. Do NOT fall back to the
            # two-call size-probe / re-feed-the-chunk pattern for Update functions -- that
            # corrupts cipher state; the Final two-call pattern remains correct. A module that
            # still returns CKR_BUFFER_TOO_SMALL here needed more than a block over the input on
            # an Update, which is non-conformant -- expect_rv(CKR_OK) surfaces it as a finding.
            max_out = len(chunk) + 256
            out_buf = (ctypes.c_ubyte * max_out)()
            out_len = CK_ULONG(max_out)
            rv = getattr(raw, update_fn)(
                session,
                in_buf,
                len(chunk),
                out_buf,
                byref(out_len),
            )
            if rv != CKR_OK:
                _note_output_result(session, update_fn, rv)
            expect_rv(rv, CKR_OK, context=update_fn)
            if out_len.value > 0:
                parts.append(output_bytes(update_fn, out_buf, out_len.value))
        parts.append(_two_call_output(raw, final_fn, session, output_size_hint=final_size_hint))
        return b"".join(parts)
    except BaseException:
        # An Update or Final call raised after *Init succeeded: cancel the
        # dangling operation so it does not leak into the next op on a reused
        # session, then re-raise the original error unchanged.
        _cancel_operation(raw, session, cancel_flag)
        raise


def encrypt_multipart(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    chunks: list[bytes] | tuple[bytes, ...],
    *,
    mech_param: PackedMechanism | None = None,
    final_size_hint: int = 0,
) -> bytes:
    """Encrypt data in multiple parts. Returns ciphertext."""
    mech = _resolve_mech(mechanism, mech_param)
    return _multipart_output(
        raw,
        session,
        "C_EncryptInit",
        "C_EncryptUpdate",
        "C_EncryptFinal",
        mech,
        key,
        chunks,
        cancel_flag=int(CKF_ENCRYPT),
        final_size_hint=final_size_hint,
    )


@key_login.with_login
def decrypt_multipart(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    chunks: list[bytes] | tuple[bytes, ...],
    *,
    mech_param: PackedMechanism | None = None,
    final_size_hint: int = 0,
) -> bytes:
    """Decrypt data in multiple parts. Returns plaintext."""
    mech = _resolve_mech(mechanism, mech_param)
    return _multipart_output(
        raw,
        session,
        "C_DecryptInit",
        "C_DecryptUpdate",
        "C_DecryptFinal",
        mech,
        key,
        chunks,
        cancel_flag=int(CKF_DECRYPT),
        final_size_hint=final_size_hint,
    )


@key_login.with_login
def sign_multipart(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    chunks: list[bytes] | tuple[bytes, ...],
    *,
    mech_param: PackedMechanism | None = None,
) -> bytes:
    """Sign data in multiple parts. Returns signature."""
    mech = _resolve_mech(mechanism, mech_param)
    rv = _init_or_recover(
        raw,
        session,
        lambda: raw.C_SignInit(session, mech.byref(), key),
        operation="C_SignInit",
    )
    expect_rv(rv, CKR_OK, operation="C_SignInit")
    key_login.log_in(raw, session, key)
    for chunk in chunks:
        in_buf = to_ubyte_buf(chunk)
        rv = raw.C_SignUpdate(session, in_buf, len(chunk))
        expect_rv(rv, CKR_OK, context="C_SignUpdate")
    try:
        signature = _two_call_output(raw, "C_SignFinal", session)
    except CkrAssertionError as exc:
        if exc.own_size is not None:
            _cancel_operation(raw, session, int(CKF_SIGN))
            _look_for_a_refused_size(raw, session, key, mech, chunks, exc)
        raise
    if _KEY_OBSERVER is not None:
        _KEY_OBSERVER.signed(int(key), signature)
    return signature


def verify_multipart(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    chunks: list[bytes] | tuple[bytes, ...],
    signature: bytes,
    *,
    mech_param: PackedMechanism | None = None,
) -> bool:
    """Verify a signature over multiple data parts.

    Returns True if valid, False if CKR_SIGNATURE_INVALID/CKR_SIGNATURE_LEN_RANGE.
    """
    mech = _resolve_mech(mechanism, mech_param)
    rv = _init_or_recover(
        raw,
        session,
        lambda: raw.C_VerifyInit(session, mech.byref(), key),
        operation="C_VerifyInit",
    )
    expect_rv(rv, CKR_OK)
    for chunk in chunks:
        in_buf = to_ubyte_buf(chunk)
        rv = raw.C_VerifyUpdate(session, in_buf, len(chunk))
        expect_rv(rv, CKR_OK, context="C_VerifyUpdate")
    sig_buf = to_ubyte_buf(signature)
    rv = raw.C_VerifyFinal(session, sig_buf, len(signature))
    _note_operation_result(rv)
    if rv == CKR_OK:
        return True
    if rv in _VERIFY_FAIL_RVS:
        return False
    expect_rv(rv, CKR_OK, context="C_VerifyFinal")
    return False  # unreachable


def digest_multipart(
    raw: RawPKCS11,
    session: int,
    mechanism: CKM | int,
    chunks: list[bytes] | tuple[bytes, ...],
    *,
    mech_param: PackedMechanism | None = None,
) -> bytes:
    """Digest data in multiple parts. Returns digest."""
    mech = _resolve_mech(mechanism, mech_param)
    rv = _init_or_recover(
        raw, session, lambda: raw.C_DigestInit(session, mech.byref()), operation="C_DigestInit"
    )
    expect_rv(rv, CKR_OK, context="C_DigestInit")
    for chunk in chunks:
        in_buf = to_ubyte_buf(chunk)
        rv = raw.C_DigestUpdate(session, in_buf, len(chunk))
        expect_rv(rv, CKR_OK, context="C_DigestUpdate")
    return _two_call_output(raw, "C_DigestFinal", session)


# --- Operation state ---


def save_operation_state(raw: RawPKCS11, session: int) -> bytes:
    """C_GetOperationState -- two-call output pattern."""
    return _two_call_output(raw, "C_GetOperationState", session)


def restore_operation_state(
    raw: RawPKCS11,
    session: int,
    state: bytes,
    encrypt_key: int = 0,
    auth_key: int = 0,
) -> None:
    """C_SetOperationState -- restore previously saved operation state."""
    buf = to_ubyte_buf(state)
    rv = raw.C_SetOperationState(session, buf, len(state), encrypt_key, auth_key)
    expect_rv(rv, CKR_OK, context="C_SetOperationState")


# --- Token/PIN management ---


def init_token(raw: RawPKCS11, slot_id: int, so_pin: bytes, label: str) -> None:
    """Initialize a token with C_InitToken. Label is padded to 32 bytes with spaces."""
    label_bytes = label.encode().ljust(32)[:32]
    label_buf = to_ubyte_buf(label_bytes)
    pin_buf = to_ubyte_buf(so_pin)
    rv = raw.C_InitToken(slot_id, pin_buf, len(so_pin), label_buf)
    expect_rv(rv, CKR_OK, context="C_InitToken")


def init_pin(raw: RawPKCS11, session: int, pin: bytes) -> None:
    """Set user PIN with C_InitPIN."""
    pin_buf = to_ubyte_buf(pin)
    rv = raw.C_InitPIN(session, pin_buf, len(pin))
    expect_rv(rv, CKR_OK, context="C_InitPIN")


def set_pin(raw: RawPKCS11, session: int, old_pin: bytes, new_pin: bytes) -> None:
    """Change PIN with C_SetPIN."""
    old_buf = to_ubyte_buf(old_pin)
    new_buf = to_ubyte_buf(new_pin)
    rv = raw.C_SetPIN(session, old_buf, len(old_pin), new_buf, len(new_pin))
    expect_rv(rv, CKR_OK, context="C_SetPIN")


def seed_random(
    raw: RawPKCS11, session: int, seed: bytes, *, extra_ok: tuple[int, ...] = ()
) -> int:
    """Seed the RNG with C_SeedRandom.  Returns the raw CK_RV."""
    buf = to_ubyte_buf(seed)
    rv = raw.C_SeedRandom(session, buf, len(seed))
    expect_rv(rv, CKR_OK, *extra_ok, context="C_SeedRandom")  # type: ignore[arg-type]
    return int(rv)


def _fail_not_delivered(operation: str, what: str, *, mechanism: str | None = None) -> None:
    from pkcs11_check.classification import fail_as

    fail_as(
        "self_contradiction",
        kind="metadata",
        label=f"{operation}:output-not-written",
        operation=operation,
        mechanism=mechanism,
        actual=CKR_OK,
        summary=f"{operation} returned CKR_OK without delivering {what}",
    )


class DeliveredFields(Mapping[str, Any]):
    """The fields of a structure the module returned with CKR_OK.

    Reading a field the module never wrote is a finding rather than a value, so
    it cannot pass for 0. A field whose bytes all differ from the prefill is
    proven by the one call; the others are settled by further calls, made only
    when such a field is read.
    """

    def __init__(
        self,
        operation: str,
        values: Mapping[str, Any],
        ambiguous: Iterable[str],
        confirm: Callable[[], tuple[Mapping[str, Any], frozenset[str]]],
        mechanism: str | None = None,
    ) -> None:
        self._operation = operation
        self._values = dict(values)
        self._ambiguous = frozenset(ambiguous)
        self._confirm = confirm
        self._lost: frozenset[str] | None = None
        self._mechanism = mechanism

    @property
    def unwritten(self) -> frozenset[str]:
        """The fields the module did not deliver, without judging them."""
        if self._lost is None:
            self._lost = frozenset()
            if self._ambiguous:
                values, lost = self._confirm()
                self._lost = lost & self._ambiguous
                self._values.update({key: values[key] for key in self._ambiguous})
        return self._lost

    def __getitem__(self, key: str) -> Any:
        if key in self._ambiguous and key in self.unwritten:
            _fail_not_delivered(self._operation, key, mechanism=self._mechanism)
        return self._values[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)


def _read_delivered(
    operation: str,
    struct: type[ctypes.Structure],
    invoke: Callable[[Any], int],
    members: Mapping[str, str],
    *,
    transient: Collection[str] = (),
    mechanism: str | None = None,
) -> DeliveredFields:
    """Read ``members`` (field name to structure member) from non-zero prefills."""
    kinds = {field[0]: field[1] for field in struct._fields_}

    def decode(sample: Mapping[str, bytes]) -> dict[str, Any]:
        values: dict[str, Any] = {}
        for name, member in members.items():
            data = sample[member]
            if kinds[member] is CK_VERSION:
                values[name] = (data[0], data[1])
            elif len(data) > ctypes.sizeof(CK_ULONG):
                values[name] = data.decode("utf-8", errors="replace").rstrip("\x00")
            else:
                values[name] = int.from_bytes(data, sys.byteorder)
        return values

    first = observe_written_members(struct, invoke, members.values(), max_samples=1)
    expect_rv(first.ckrs[-1], CKR_OK, operation=operation)
    sample, prefill = first.samples[0], first.prefills[0]

    def confirm() -> tuple[Mapping[str, Any], frozenset[str]]:
        evidence = observe_written_members(struct, invoke, members.values(), transient=transient)
        expect_rv(evidence.ckrs[-1], CKR_OK, operation=operation)
        lost = {*evidence.unwritten, *evidence.follows_prefill}
        return decode(evidence.samples[-1]), frozenset(n for n, m in members.items() if m in lost)

    ambiguous = (
        name
        for name, member in members.items()
        if any(a == b for a, b in zip(sample[member], prefill[member], strict=True))
    )
    return DeliveredFields(operation, decode(sample), ambiguous, confirm, mechanism)


def get_mechanism_list(raw: RawPKCS11, slot_id: int) -> list[int]:
    """Get mechanisms supported by a slot. Returns list of CKM_* ints.

    This list selects tests, so the entries start from zeroed memory: a module
    that only ORs into its outputs keeps its mechanisms, and
    ``test_output_fields_written`` reports it. A count the module never wrote is
    a finding, not an empty list. An entry it never wrote is left out instead of
    being returned as mechanism 0.

    Every test needs this list, so a second answer with a larger count is cut to the room
    here. The test of a too small buffer for ``C_GetMechanismList`` reports that count.
    """
    count = CK_ULONG(CK_UNAVAILABLE_INFORMATION)
    expect_rv(raw.C_GetMechanismList(slot_id, None, byref(count)), CKR_OK)
    if count.value > _MAX_MECHANISM_COUNT:
        # Left unwritten, or ORed into the prefill: from zero the second is a count.
        count = CK_ULONG(0)
        expect_rv(raw.C_GetMechanismList(slot_id, None, byref(count)), CKR_OK)
        if not 0 < count.value <= _MAX_MECHANISM_COUNT:
            _fail_not_delivered("C_GetMechanismList", "a plausible mechanism count")
    if count.value == 0:
        return []
    from .types_std import CK_MECHANISM_TYPE

    size = count.value
    mechs = (CK_MECHANISM_TYPE * size)()
    expect_rv(raw.C_GetMechanismList(slot_id, mechs, byref(count)), CKR_OK)
    values = [mechs[i] for i in range(min(count.value, size))]
    if 0 not in values:
        return values
    # 0 is a mechanism and also what an unwritten entry still holds.
    prefill = int.from_bytes(b"\xa5" * ctypes.sizeof(CK_MECHANISM_TYPE), sys.byteorder)
    marked = (CK_MECHANISM_TYPE * size)(*([prefill] * size))
    expect_rv(raw.C_GetMechanismList(slot_id, marked, byref(CK_ULONG(size))), CKR_OK)
    ors = any(v and marked[i] != v and marked[i] == prefill | v for i, v in enumerate(values))
    return [v for i, v in enumerate(values) if v or ors or marked[i] != prefill]


def get_session_info(raw: RawPKCS11, session: int) -> Mapping[str, int]:
    """C_GetSessionInfo -- returns session info as a mapping."""
    return _read_delivered(
        "C_GetSessionInfo",
        CK_SESSION_INFO,
        lambda pointer: raw.C_GetSessionInfo(session, pointer),
        {
            "slot_id": "slotID",
            "state": "state",
            "flags": "flags",
            "device_error": "ulDeviceError",
        },
        transient=("state", "ulDeviceError"),
    )


@overload
def get_mechanism_info(
    raw: RawPKCS11,
    slot_id: int,
    mechanism: CKM | int,
    *,
    require_written: Literal[False] = False,
) -> dict[str, int]: ...


@overload
def get_mechanism_info(
    raw: RawPKCS11, slot_id: int, mechanism: CKM | int, *, require_written: Literal[True]
) -> DeliveredFields: ...


def get_mechanism_info(
    raw: RawPKCS11, slot_id: int, mechanism: CKM | int, *, require_written: bool = False
) -> dict[str, int] | DeliveredFields:
    """C_GetMechanismInfo -- returns mechanism info.

    Pass ``require_written=True`` wherever a verdict rests on a value: the
    structure is then read from non-zero prefills and an undelivered field is a
    finding. The default is for capability selection only and starts from
    zeros. SoftHSM 2.6.1 ORs into ``flags``, so a non-zero start would invent
    capabilities there and select operations the module never advertised.
    """
    if require_written:
        return _read_delivered(
            "C_GetMechanismInfo",
            CK_MECHANISM_INFO,
            lambda pointer: raw.C_GetMechanismInfo(slot_id, mechanism, pointer),
            {"min_key_size": "ulMinKeySize", "max_key_size": "ulMaxKeySize", "flags": "flags"},
            mechanism=MECHANISM_NAMES.get(int(mechanism)),
        )
    info = CK_MECHANISM_INFO()
    expect_rv(raw.C_GetMechanismInfo(slot_id, mechanism, byref(info)), CKR_OK)
    return {
        "min_key_size": info.ulMinKeySize,
        "max_key_size": info.ulMaxKeySize,
        "flags": info.flags,
    }


def get_slot_info(raw: RawPKCS11, slot_id: int) -> Mapping[str, Any]:
    """C_GetSlotInfo -- returns slot info as a mapping."""
    return _read_delivered(
        "C_GetSlotInfo",
        CK_SLOT_INFO,
        lambda pointer: raw.C_GetSlotInfo(slot_id, pointer),
        {
            "description": "slotDescription",
            "manufacturer": "manufacturerID",
            "flags": "flags",
            "hardware_version": "hardwareVersion",
            "firmware_version": "firmwareVersion",
        },
        transient=("flags",),
    )


def get_token_flags(raw: RawPKCS11, slot_id: int) -> int:
    """C_GetTokenInfo -- returns the token flags; flags the module never wrote are a finding."""
    info = _read_delivered(
        "C_GetTokenInfo",
        CK_TOKEN_INFO,
        lambda pointer: raw.C_GetTokenInfo(slot_id, pointer),
        {"flags": "flags"},
        transient=("flags",),
    )
    return int(info["flags"])


# --- v3.0 Message-based crypto ---


def _message_crypto(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    data: bytes,
    init_fn: str,
    msg_fn: str,
    *,
    cancel_flag: int,
    final_fn: str,
    aad: bytes | None = None,
    mech_param: PackedMechanism | None = None,
    msg_param: bytes | None = None,
) -> bytes:
    """Shared Init + two-call Message + Final pattern for encrypt/decrypt.

    ``cancel_flag`` is the message operation-class flag (e.g.
    ``CKF_MESSAGE_ENCRYPT``) used to cancel the dangling operation if a
    ``C_*Message`` call raises after ``C_Message*Init`` succeeded -- mirroring
    the single-shot cancel-on-error fix (commit c509013) so a reused session is
    not left with an active op that would mis-attribute a spurious
    ``CKR_OPERATION_ACTIVE`` to a later call.

    ``mech_param`` carries the Init mechanism parameters (omitted means NULL
    per ``_resolve_mech``); ``msg_param`` carries the per-message parameters
    (e.g. the CBC IV) for both ``C_*Message`` calls. The operation always ends
    with ``final_fn`` on success: message completion and process finalization
    are distinct (PKCS#11 base v3.0, sections 5.9, 5.11).
    """
    mech = _resolve_mech(mechanism, mech_param)
    rv = getattr(raw, init_fn)(session, mech.byref(), key)
    expect_rv(rv, CKR_OK, context=init_fn)
    try:
        msg_buf = to_ubyte_buf(msg_param) if msg_param else None
        msg_len = len(msg_param) if msg_param else 0
        aad_buf = to_ubyte_buf(aad) if aad else None
        aad_len = len(aad) if aad else 0
        in_buf = to_ubyte_buf(data)

        out_len = CK_ULONG(0)
        fn = getattr(raw, msg_fn)
        rv = fn(
            session,
            msg_buf,
            msg_len,
            aad_buf,
            aad_len,
            in_buf,
            len(data),
            None,
            byref(out_len),
        )
        expect_rv(rv, CKR_OK, context=msg_fn)
        out_buf = _alloc_module_output(out_len.value, what=msg_fn)
        rv = fn(
            session,
            msg_buf,
            msg_len,
            aad_buf,
            aad_len,
            in_buf,
            len(data),
            out_buf,
            byref(out_len),
        )
        expect_rv(rv, CKR_OK, context=msg_fn)
        if out_len.value > len(out_buf):
            raise OutputLengthOverrunError(
                call=msg_fn, capacity=len(out_buf), reported=out_len.value
            )
        rv = getattr(raw, final_fn)(session)
        expect_rv(rv, CKR_OK, context=final_fn)
        return bytes(out_buf[: out_len.value])
    except BaseException:
        # A C_*Message call raised after C_Message*Init succeeded: cancel the
        # dangling operation so it does not leak into the next op on a reused
        # session, then re-raise the original error unchanged.
        _cancel_operation(raw, session, cancel_flag)
        raise


def message_encrypt(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    data: bytes,
    *,
    aad: bytes | None = None,
    mech_param: PackedMechanism | None = None,
    msg_param: bytes | None = None,
) -> bytes:
    """Single-message encrypt via C_MessageEncryptInit + C_EncryptMessage + Final."""
    return _message_crypto(
        raw,
        session,
        key,
        mechanism,
        data,
        "C_MessageEncryptInit",
        "C_EncryptMessage",
        cancel_flag=int(CKF_MESSAGE_ENCRYPT),
        final_fn="C_MessageEncryptFinal",
        aad=aad,
        mech_param=mech_param,
        msg_param=msg_param,
    )


def message_decrypt(
    raw: RawPKCS11,
    session: int,
    key: int,
    mechanism: CKM | int,
    ciphertext: bytes,
    *,
    aad: bytes | None = None,
    mech_param: PackedMechanism | None = None,
    msg_param: bytes | None = None,
) -> bytes:
    """Single-message decrypt via C_MessageDecryptInit + C_DecryptMessage + Final."""
    return _message_crypto(
        raw,
        session,
        key,
        mechanism,
        ciphertext,
        "C_MessageDecryptInit",
        "C_DecryptMessage",
        cancel_flag=int(CKF_MESSAGE_DECRYPT),
        final_fn="C_MessageDecryptFinal",
        aad=aad,
        mech_param=mech_param,
        msg_param=msg_param,
    )


# --- v3.2 KEM operations ---


def encapsulate_key(
    raw: RawPKCS11,
    session: int,
    pub_key: int,
    mechanism: CKM | int,
    attrs: Mapping[Any, Any] | None = None,
    *,
    mech_param: PackedMechanism | None = None,
) -> tuple[int, bytes]:
    """C_EncapsulateKey -- returns (secret_key_handle, ciphertext).

    Uses the two-call pattern: first call with pCiphertext=NULL to get the required buffer
    size, second call with a properly allocated buffer.

    Some modules return CKR_BUFFER_TOO_SMALL (not CKR_OK) on the first NULL-buffer call,
    which is valid PKCS#11 behavior analogous to C_Encrypt.  Others may create the key on
    the first call and return CKR_OK -- we preserve that handle and reuse it on the second
    call.
    """
    mech = _resolve_mech(mechanism, mech_param)
    packed = pack_attrs(attrs)
    tmpl = template(*packed) if packed else None

    # First call: query ciphertext buffer size.
    # Accept both CKR_OK (some modules create the key already) and
    # CKR_BUFFER_TOO_SMALL (the standard two-pass indicator).
    ct_len = CK_ULONG(0)
    key_handle = CK_OBJECT_HANDLE(0)
    rv = raw.C_EncapsulateKey(
        session,
        mech.byref(),
        pub_key,
        *template_ptr_count(tmpl),
        None,  # pCiphertext -- NULL signals size query
        byref(ct_len),
        byref(key_handle),  # some modules require non-NULL even for size query
    )
    if rv not in (CKR_OK, CKR_BUFFER_TOO_SMALL):
        expect_rv(rv, CKR_OK)  # raises with descriptive error

    # Second call: pass properly sized buffer.
    # If the first call already created the key (CKR_OK + non-zero handle),
    # reset the handle so the second call can overwrite it safely.
    first_call_handle = key_handle.value
    if rv == CKR_BUFFER_TOO_SMALL:
        key_handle = CK_OBJECT_HANDLE(0)  # key not yet created
    # H-6: route the module-reported size through the capped allocator -- a raw
    # ctypes alloc here let a garbage ct_len OOM the runner with no diagnosis.
    ct_buf = _alloc_module_output(ct_len.value, what="C_EncapsulateKey")
    made_by_the_question = first_call_handle if rv == CKR_OK else 0
    rv = raw.C_EncapsulateKey(
        session,
        mech.byref(),
        pub_key,
        *template_ptr_count(tmpl),
        ct_buf,
        byref(ct_len),
        byref(key_handle),
    )
    if made_by_the_question and (rv != CKR_OK or key_handle.value != made_by_the_question):
        destroy_quietly(raw, session, made_by_the_question)  # the caller learns of one key only
    expect_rv(rv, CKR_OK, context="C_EncapsulateKey")
    # Use the handle returned by whichever call actually created the key.
    final_handle = key_handle.value if key_handle.value else first_call_handle
    if ct_len.value > len(ct_buf):
        destroy_quietly(raw, session, final_handle)  # the caller does not learn of this key
        raise OutputLengthOverrunError(
            call="C_EncapsulateKey", capacity=len(ct_buf), reported=ct_len.value
        )
    return final_handle, bytes(ct_buf[: ct_len.value])


def decapsulate_key(
    raw: RawPKCS11,
    session: int,
    priv_key: int,
    mechanism: CKM | int,
    ciphertext: bytes,
    attrs: Mapping[Any, Any] | None = None,
    *,
    mech_param: PackedMechanism | None = None,
) -> int:
    """C_DecapsulateKey -- returns secret_key_handle."""
    mech = _resolve_mech(mechanism, mech_param)
    packed = pack_attrs(attrs)
    tmpl = template(*packed)
    ct_buf = to_ubyte_buf(ciphertext)
    key_handle = CK_OBJECT_HANDLE(0)
    rv = raw.C_DecapsulateKey(
        session,
        mech.byref(),
        priv_key,
        *template_ptr_count(tmpl),
        ct_buf,
        len(ciphertext),
        byref(key_handle),
    )
    expect_rv(rv, CKR_OK, context="C_DecapsulateKey")
    return key_handle.value


# --- v3.2 Authenticated wrapping ---


def wrap_key_authenticated(
    raw: RawPKCS11,
    session: int,
    wrapping_key: int,
    target_key: int,
    mechanism: CKM | int,
    *,
    aad: bytes = b"",
    mech_param: PackedMechanism | None = None,
    output_size_hint: int = 0,
) -> bytes:
    """C_WrapKeyAuthenticated — wrap ``target_key`` and return wrapped bytes.

    PKCS#11 v3.2 §5.13 signature:
        (hSession, pMechanism, hWrappingKey, hKey,
         pAssociatedData, ulAssociatedDataLen,
         pWrappedKey,      pulWrappedKeyLen)

    The C function does NOT return the authentication tag.  For AEAD modes
    (AES-GCM, AES-CCM) the tag is written into a buffer inside the mechanism
    parameter struct (e.g. ``CK_GCM_MESSAGE_PARAMS.pTag``).  Build the
    mech_param with a packer that registers a "tag" buffer (e.g.
    ``mech_gcm_message``) and retrieve it via
    ``mech_param.buffer_bytes("tag")`` after the call.  The classical
    ``mech_gcm`` packer has no pTag field and is NOT a valid mech_param for
    this function.

    ``output_size_hint`` skips the NULL-buffer size-query first call and
    issues a single call with a pre-allocated buffer of that size.  Needed
    for modules that either fail to report the required
    size on a NULL probe or consume operation state during it.
    """
    mech = _resolve_mech(mechanism, mech_param)
    aad_buf = to_ubyte_buf(aad) if aad else None
    return _two_call_output(
        raw,
        "C_WrapKeyAuthenticated",
        session,
        mech.byref(),
        wrapping_key,
        target_key,
        aad_buf,
        len(aad),
        output_size_hint=output_size_hint,
    )


def unwrap_key_authenticated(
    raw: RawPKCS11,
    session: int,
    unwrapping_key: int,
    wrapped_key: bytes,
    mechanism: CKM | int,
    attrs: Mapping[Any, Any] | None = None,
    *,
    aad: bytes = b"",
    mech_param: PackedMechanism | None = None,
) -> int:
    """C_UnwrapKeyAuthenticated — returns key handle.

    PKCS#11 v3.2 §5.13 signature:
        (hSession, pMechanism, hUnwrappingKey,
         pWrappedKey, ulWrappedKeyLen,
         pTemplate,   ulAttributeCount,
         pAssociatedData, ulAssociatedDataLen,
         phKey)

    The ``aad`` argument is the same AAD that was supplied to the corresponding
    ``wrap_key_authenticated`` call; AEAD modes cross-verify it.  The
    authentication tag is conveyed via the mechanism parameter struct
    (e.g. ``CK_GCM_MESSAGE_PARAMS.pTag``), not via this argument.
    """
    mech = _resolve_mech(mechanism, mech_param)
    packed = pack_attrs(attrs)
    tmpl = template(*packed) if packed else None
    wrapped_buf = to_ubyte_buf(wrapped_key)
    aad_buf = to_ubyte_buf(aad) if aad else None
    key_handle = CK_OBJECT_HANDLE(0)
    rv = raw.C_UnwrapKeyAuthenticated(
        session,
        mech.byref(),
        unwrapping_key,
        wrapped_buf,
        len(wrapped_key),
        *template_ptr_count(tmpl),
        aad_buf,
        len(aad),
        byref(key_handle),
    )
    expect_rv(rv, CKR_OK, context="C_UnwrapKeyAuthenticated", operation="C_UnwrapKeyAuthenticated")
    return key_handle.value


__all__ = [
    "AttrReadResult",
    "AttrRefusal",
    "DeliveredFields",
    "copy_object",
    "create_object",
    "decapsulate_key",
    "decrypt_multipart",
    "decrypt_single",
    "derive_key",
    "destroy_quietly",
    "digest_multipart",
    "digest_single",
    "encapsulate_key",
    "encrypt_multipart",
    "encrypt_single",
    "find_objects",
    "gen_aes_key",
    "gen_ec_keypair",
    "gen_keypair",
    "gen_rsa_keypair",
    "gen_secret_key",
    "generate_random",
    "get_mechanism_list",
    "get_object_size",
    "import_dsa_public_key",
    "import_ec_private_key",
    "import_ec_public_key",
    "import_gost_private_key",
    "import_gost_public_key",
    "import_pqc_private_key",
    "import_pqc_public_key",
    "import_rsa_private_key",
    "import_rsa_public_key",
    "import_secret_key",
    "init_pin",
    "init_token",
    "input_random_bytes",
    "message_decrypt",
    "message_encrypt",
    "pack_attrs",
    "quick_session",
    "read_attributes",
    "restore_operation_state",
    "save_operation_state",
    "seed_random",
    "set_attributes",
    "set_pin",
    "sign_multipart",
    "sign_recover_single",
    "sign_single",
    "cut_short",
    "to_ubyte_buf",
    "unwrap_key",
    "unwrap_key_authenticated",
    "verify_multipart",
    "verify_recover_single",
    "verify_single",
    "wrap_key",
    "wrap_key_authenticated",
]
