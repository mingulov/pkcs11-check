"""One-shot Profile cipher calls with a caller-provided capacity and exact stages."""

from collections.abc import Callable
from ctypes import Array, byref

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.recipes import to_ubyte_buf
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_ULONG,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    fail_measurement,
    unexpected_return,
)
from pkcs11_check.testcases.characterization_disposable._crypto import CryptoObservation


def cipher_output(
    s: RawSession, encrypt: bool, data: bytes, output: Array[CK_BYTE] | None, size: CK_ULONG
) -> int:
    """Issue a single one-shot query or data call with the original input."""
    buf = to_ubyte_buf(data)
    if encrypt:
        return int(s.raw.C_Encrypt(s.sh, buf, len(data), output, byref(size)))
    return int(s.raw.C_Decrypt(s.sh, buf, len(data), output, byref(size)))


def record_output_rejection(
    s: RawSession,
    encrypt: bool,
    data: bytes,
    obs: CryptoObservation,
    rv: int,
    facts: PublicFields,
    *,
    cleanup_capacity: int = 64,
) -> None:
    # CKR_BUFFER_TOO_SMALL can keep the operation (and the key) active.
    # Finish it once, separately from the measured call. Discard these bytes.
    if rv == CKR_BUFFER_TOO_SMALL:
        capacity = cleanup_capacity
        size = CK_ULONG(capacity)
        cleanup = cipher_output(s, encrypt, data, (CK_BYTE * capacity)(), size)
        facts.update(cleanup_capacity=capacity, cleanup_ckr=cleanup, cleanup_length=int(size.value))
        if cleanup not in (CKR_OK, CKR_OPERATION_NOT_INITIALIZED):
            obs.refusal_if_measured(rv, obs.operation, facts=facts)
            fail_measurement(obs.record_property, obs.operation, cleanup, obs.mechanism)
    if not obs.refusal_if_measured(rv, obs.operation, facts=facts):
        raise unexpected_return(obs.operation, rv)


def cipher_once(
    s: RawSession,
    obs: CryptoObservation,
    key: int,
    packed: PackedMechanism,
    data: bytes,
    capacity: int,
    check: Callable[[bytes], bool],
) -> None:
    """Compare only the output of this exact data call. Keep cleanup separate."""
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
    facts.update(returned_length=int(size.value), output_pointer_present=True)
    if rv:
        record_output_rejection(
            s, encrypt, data, obs, rv, facts, cleanup_capacity=max(64, capacity + 16)
        )
        return
    matches = size.value <= capacity and check(bytes(output[: size.value]))
    obs.complete(comparison="match" if matches else "mismatch", facts=facts)
