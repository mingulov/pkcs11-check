"""One-shot Profile cipher calls with a caller-provided capacity and exact stages."""

from collections.abc import Callable
from ctypes import Array, byref

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.recipes import to_ubyte_buf
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_ULONG,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_PENDING,
)
from pkcs11_check.testcases.characterization._measure import (
    Comparison,
    PublicFields,
    fail_measurement,
    unexpected_return,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    defer_owned_key_destruction,
)


def cipher_output(
    s: RawSession, encrypt: bool, data: bytes, output: Array[CK_BYTE] | None, size: CK_ULONG
) -> int:
    """Issue a single one-shot query or data call with the original input."""
    buf = to_ubyte_buf(data)
    if encrypt:
        return int(s.raw.C_Encrypt(s.sh, buf, len(data), output, byref(size)))
    return int(s.raw.C_Decrypt(s.sh, buf, len(data), output, byref(size)))


def defined_output_length(rv: int, size: CK_ULONG, initial: int) -> int | None:
    """Keep the length only when defined and not just the caller's error-path input."""
    if rv == CKR_OK or (rv == CKR_BUFFER_TOO_SMALL and size.value != initial):
        return int(size.value)
    return None


def record_output_rejection(
    s: RawSession,
    encrypt: bool,
    data: bytes,
    obs: CryptoObservation,
    rv: int,
    facts: PublicFields,
    *,
    key: int,
    cleanup_capacity: int = 64,
) -> None:
    if rv != CKR_BUFFER_TOO_SMALL:
        if not obs.refusal_if_measured(rv, obs.operation, facts=facts):
            raise unexpected_return(obs.operation, rv)
        return
    # A too-small one-shot output can keep the operation and its key active.
    # Retry the original input once at a caller-bounded capacity; discard the bytes.
    size = CK_ULONG(cleanup_capacity)
    facts["cleanup_capacity"] = cleanup_capacity
    ended = False
    try:
        cleanup = cipher_output(s, encrypt, data, (CK_BYTE * cleanup_capacity)(), size)
        facts["cleanup_ckr"] = cleanup
        cleanup_length = defined_output_length(cleanup, size, cleanup_capacity)
        if cleanup_length is not None:
            facts["cleanup_length"] = cleanup_length
        ended = cleanup not in (CKR_BUFFER_TOO_SMALL, CKR_PENDING)
        if not ended and "C_SessionCancel" in s.raw.available_function_names():
            cancel = int(s.raw.C_SessionCancel(s.sh, CKF_ENCRYPT if encrypt else CKF_DECRYPT))
            facts["cleanup_cancel_ckr"] = cancel
            ended = cancel == CKR_OK
            if not ended and cancel != CKR_FUNCTION_NOT_SUPPORTED:
                fail_measurement(obs.record_property, "C_SessionCancel", cancel, obs.mechanism)
            return
        if cleanup not in (CKR_OK, CKR_OPERATION_NOT_INITIALIZED):
            fail_measurement(obs.record_property, obs.operation, cleanup, obs.mechanism)
    finally:
        if not ended:
            defer_owned_key_destruction(s, key)
            facts["cleanup_deferred_to_session_close"] = True
        obs.refusal_if_measured(rv, obs.operation, facts=facts)


def cipher_once(
    s: RawSession,
    obs: CryptoObservation,
    key: int,
    packed: PackedMechanism,
    data: bytes,
    capacity: int,
    check: Callable[[bytes], bool],
    *,
    another_form: Callable[[bytes], PublicFields] | None = None,
) -> None:
    """Compare only the output of this exact data call. Keep cleanup separate.

    ``another_form`` says which other form that the standard allows made this output, if any.
    """
    encrypt = obs.operation == "C_Encrypt"
    assert encrypt or obs.operation == "C_Decrypt"
    assert obs.parameters["output_capacity"] == capacity
    if encrypt:
        rv = int(s.raw.C_EncryptInit(s.sh, packed.byref(), key))
    else:
        rv = int(s.raw.C_DecryptInit(s.sh, packed.byref(), key))
    facts: PublicFields = {"init_ckr": rv}
    if rv:
        init = obs.operation + "Init"
        if not obs.refusal_if_measured(rv, init, facts=facts):
            raise unexpected_return(init, rv)
        return
    output = (CK_BYTE * capacity)()
    size = CK_ULONG(capacity)
    rv = cipher_output(s, encrypt, data, output, size)
    facts["output_pointer_present"] = True
    returned_length = defined_output_length(rv, size, capacity)
    if returned_length is not None:
        facts["returned_length"] = returned_length
    if rv:
        record_output_rejection(
            s, encrypt, data, obs, rv, facts, key=key, cleanup_capacity=max(64, capacity + 16)
        )
        return
    actual = bytes(output[: size.value]) if size.value <= capacity else None
    comparison: Comparison = "match" if actual is not None and check(actual) else "mismatch"
    if comparison == "mismatch" and actual is not None and another_form is not None:
        form = another_form(actual)
        if form:
            facts.update(form)
            comparison = "not_applicable"
    obs.complete(comparison=comparison, facts=facts)
