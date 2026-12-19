"""One-shot AES-GCM with explicit output capacities and caller-owned IV storage."""

from ctypes import Array, byref
from dataclasses import dataclass

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import mech_gcm_generated_iv
from pkcs11_check.raw.recipes import import_secret_key, to_ubyte_buf
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKK_AES,
    CKM_AES_GCM,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases.characterization._measure import (
    Comparison,
    PublicFields,
    RecordProperty,
    fail_measurement,
    public_vector_or_skip,
    unexpected_return,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable.probe_aes import aes_vector


@dataclass(frozen=True)
class _Plan:
    encrypt: bool
    capacity: int
    iv_form: str = "caller"
    query: bool = False


_PLANS = {
    "decrypt-short": _Plan(False, 31),
    "decrypt-exact": _Plan(False, 32),
    "decrypt-upper": _Plan(False, 48),
    "decrypt-query": _Plan(False, 48, query=True),
    "encrypt-exact": _Plan(True, 48),
    "encrypt-query": _Plan(True, 48, query=True),
    "encrypt-strict": _Plan(True, 48, "strict"),
    "encrypt-zeroed": _Plan(True, 48, "zeroed"),
    "encrypt-zeroed-bits": _Plan(True, 48, "zeroed-bits"),
}
_VECTOR_ID = "aes_gcm_128_with_aad"


def _pack(iv: bytes, aad: bytes, tag_bits: int, form: str) -> PackedMechanism:
    # Keep a reference to the original writable buffer independent of pIv.
    packed = mech_gcm_generated_iv(
        CKM_AES_GCM,
        iv_len=len(iv),
        aad=aad,
        tag_bits=tag_bits,
        convention="strict" if form == "strict" else "zeroed",
    )
    if form in ("caller", "zeroed-bits"):
        packed.params.ulIvBits = len(iv) * 8
    if form == "caller":
        buf, capacity = packed.buffer_storage("iv")
        buf[:capacity] = iv
    return packed


def _check_encryption(
    actual: bytes,
    key: bytes,
    plain: bytes,
    aad: bytes,
    packed: PackedMechanism,
    initial: bytes,
    form: str,
    facts: PublicFields,
) -> Comparison:
    # Check only our own original storage. A new pointer or an unusable
    # returned size does not grant permission to follow a different buffer.
    observed = packed.buffer_bytes("iv")
    if (
        not facts["iv_pointer_same"]
        or packed.params.ulIvLen not in (0, len(initial))
        or packed.params.ulIvBits not in (0, 8 * len(initial))
    ):
        facts["iv_check"] = "unresolved"
        return "not_applicable"
    matches = actual == AESGCM(key).encrypt(observed, plain, aad)
    if form == "strict" and observed == initial and not matches:
        # The zero-filled output buffer does not identify a usable IV.
        facts["iv_check"] = "unresolved"
        return "not_applicable"
    facts["iv_check"] = "changed_buffer" if observed != initial else "unchanged_buffer"
    return "match" if matches else "mismatch"


def _output(
    s: RawSession, encrypt: bool, data: bytes, output: Array[CK_BYTE] | None, size: CK_ULONG
) -> int:
    """Issue a single one-shot query or data call with the original input."""
    buf = to_ubyte_buf(data)
    if encrypt:
        return int(s.raw.C_Encrypt(s.sh, buf, len(data), output, byref(size)))
    return int(s.raw.C_Decrypt(s.sh, buf, len(data), output, byref(size)))


def _record_rejection(
    s: RawSession,
    shape: _Plan,
    data: bytes,
    obs: CryptoObservation,
    rv: int,
    facts: PublicFields,
) -> None:
    # CKR_BUFFER_TOO_SMALL can keep the operation (and the key) active.
    # Finish it once, separately from the measured call. Discard these bytes.
    if rv == CKR_BUFFER_TOO_SMALL:
        capacity = 64
        size = CK_ULONG(capacity)
        cleanup = _output(s, shape.encrypt, data, (CK_BYTE * capacity)(), size)
        facts.update(cleanup_capacity=capacity, cleanup_ckr=cleanup, cleanup_length=int(size.value))
        if cleanup not in (CKR_OK, CKR_OPERATION_NOT_INITIALIZED):
            obs.refusal_if_measured(rv, obs.operation, facts=facts)
            fail_measurement(obs.record_property, obs.operation, cleanup, CKM_AES_GCM)
    if not obs.refusal_if_measured(rv, obs.operation, facts=facts):
        raise unexpected_return(obs.operation, rv)


@pytest.mark.parametrize("plan", tuple(_PLANS))
def test_gcm_buffer_and_iv(
    disposable_objects: OwnedObjects, record_property: RecordProperty, plan: str
) -> None:
    """Distinguish a returned size from the bytes delivered by a data call."""
    shape = _PLANS[plan]
    s = disposable_objects.session
    operation = "C_Encrypt" if shape.encrypt else "C_Decrypt"
    vector = public_vector_or_skip(
        lambda: aes_vector("gcm", _VECTOR_ID), record_property, operation, CKM_AES_GCM
    )
    key = bytes.fromhex(vector["key_hex"])
    plain = bytes.fromhex(vector["plaintext_hex"])
    ciphertext = bytes.fromhex(vector["ciphertext_hex"] + vector["tag_hex"])
    iv = bytes.fromhex(vector["params"]["iv_hex"])
    aad = bytes.fromhex(vector["params"]["aad_hex"])
    tag_bits = vector["params"]["tag_bits"]
    assert (len(plain), len(ciphertext), len(iv), len(aad), tag_bits) == (32, 48, 12, 16, 128)
    data = plain if shape.encrypt else ciphertext
    packed = _pack(iv, aad, tag_bits, shape.iv_form)
    params = packed.params
    pointer = params.pIv
    initial = packed.buffer_bytes("iv")
    obs = CryptoObservation(
        operation,
        CKM_AES_GCM,
        {
            "key_bits": len(key) * 8,
            "key_usage": "encrypt" if shape.encrypt else "decrypt",
            "message_length": len(plain),
            "input_length": len(data),
            "iv_form": shape.iv_form,
            "iv_capacity": len(initial),
            "iv_pointer_present": bool(pointer),
            "iv_length": int(params.ulIvLen),
            "iv_bits": int(params.ulIvBits),
            "aad_pointer_present": bool(params.pAAD),
            "aad_length": int(params.ulAADLen),
            "tag_bits": tag_bits,
            "tag_layout": "appended",
            "output_capacity": shape.capacity,
            "output_buffer": "query_then_bounded" if shape.query else "single_known_capacity",
        },
        ("host-aesgcm-observed-iv-" if shape.encrypt else "bundled-") + _VECTOR_ID,
        record_property,
        import_key_encoding="aes",
    )
    obs.no_operation_if_unadvertised(s)
    handle = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            s.raw,
            s.sh,
            CKK_AES,
            key,
            {
                CKA_TOKEN: False,
                CKA_PRIVATE: False,
                CKA_SENSITIVE: True,
                CKA_EXTRACTABLE: False,
                CKA_ENCRYPT: shape.encrypt,
                CKA_DECRYPT: not shape.encrypt,
            },
        ),
    )
    init = operation + "Init"
    rv = int(getattr(s.raw, init)(s.sh, packed.byref(), handle))
    facts: PublicFields = {
        "init_ckr": rv,
        "iv_changed_at_init": packed.buffer_bytes("iv") != initial,
        "iv_length_at_init": int(params.ulIvLen),
        "iv_bits_at_init": int(params.ulIvBits),
        "iv_pointer_same": params.pIv == pointer,
    }
    if rv:
        if not obs.refusal_if_measured(rv, init, facts=facts):
            raise unexpected_return(init, rv)
        return
    if shape.query:
        size = CK_ULONG(0)
        rv = _output(s, shape.encrypt, data, None, size)
        facts.update(
            query_ckr=rv,
            query_length=int(size.value),
            output_pointer_present=False,
            iv_changed_at_query=packed.buffer_bytes("iv") != initial,
            iv_length_at_query=int(params.ulIvLen),
            iv_bits_at_query=int(params.ulIvBits),
            iv_pointer_same=bool(facts["iv_pointer_same"]) and params.pIv == pointer,
        )
        if rv:
            _record_rejection(s, shape, data, obs, rv, facts)
            return
    before_data = packed.buffer_bytes("iv")
    # Never allocate from the module's query response.
    output = (CK_BYTE * shape.capacity)()
    size = CK_ULONG(shape.capacity)
    rv = _output(s, shape.encrypt, data, output, size)
    facts.update(
        output_pointer_present=True,
        returned_length=int(size.value),
        iv_changed_on_data=packed.buffer_bytes("iv") != before_data,
        iv_changed_after_data=packed.buffer_bytes("iv") != initial,
        iv_length_after_data=int(params.ulIvLen),
        iv_bits_after_data=int(params.ulIvBits),
        iv_pointer_same=bool(facts["iv_pointer_same"]) and params.pIv == pointer,
    )
    if rv:
        _record_rejection(s, shape, data, obs, rv, facts)
        return
    comparison: Comparison
    if size.value > shape.capacity:
        comparison = "mismatch"
    elif shape.encrypt:
        comparison = _check_encryption(
            bytes(output[: size.value]), key, plain, aad, packed, initial, shape.iv_form, facts
        )
    else:
        comparison = "match" if bytes(output[: size.value]) == plain else "mismatch"
    obs.complete(comparison=comparison, facts=facts)
