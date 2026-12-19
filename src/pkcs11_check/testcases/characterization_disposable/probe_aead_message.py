"""Matched public AES-GCM answers for classic multipart and v3 message APIs."""

import ctypes
from typing import Literal

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_gcm, mech_gcm_message
from pkcs11_check.raw.recipes import (
    _two_call_output,
    import_secret_key,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKG_NO_GENERATE,
    CKK_AES,
    CKM_AES_GCM,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._inventory import read_metadata
from pkcs11_check.testcases.characterization._measure import (
    RecordProperty,
    fail_measurement,
    public_vector_or_skip,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable.probe_aes import aes_vector

# A matched anchor for the one-shot suite, not a sweep of key/nonce/tag sizes.
_VECTORS = ("aes_gcm_128_no_aad", "aes_gcm_128_with_aad")
_MODE_STAGES = {
    ("multipart", True): ("C_EncryptInit", "C_EncryptUpdate", "C_EncryptFinal"),
    ("multipart", False): ("C_DecryptInit", "C_DecryptUpdate", "C_DecryptFinal"),
    ("message", True): ("C_MessageEncryptInit", "C_EncryptMessage", "C_MessageEncryptFinal"),
    ("message", False): ("C_MessageDecryptInit", "C_DecryptMessage", "C_MessageDecryptFinal"),
}
_AUTH_REJECT = tuple(map(int, (CKR_ENCRYPTED_DATA_INVALID, CKR_ENCRYPTED_DATA_LEN_RANGE)))


def _require_message_api(
    s: RawSession, stages: tuple[str, str, str], encrypt: bool, obs: CryptoObservation
) -> None:
    # A missing entry point is not a returned CKR. Do not import an object
    # before checking the negotiated function availability and advertised flag.
    available = s.raw.available_function_names()
    for entry in stages:
        if entry not in available:
            obs.not_attempted("function_entry_point_unavailable", entry)
    info = read_metadata(s, CKM_AES_GCM)
    if info["ckrs"][-1] != CKR_OK:
        rv = info["ckrs"][-1]
        fail_measurement(obs.record_property, "C_GetMechanismInfo", rv, CKM_AES_GCM)
    if "flags" not in info:
        pytest.skip("Message flags unproven. Operation not attempted.")
    if not info["flags"] & (CKF_MESSAGE_ENCRYPT if encrypt else CKF_MESSAGE_DECRYPT):
        obs.not_attempted(
            "mechanism_flag_not_advertised",
            "CKF_MESSAGE_ENCRYPT" if encrypt else "CKF_MESSAGE_DECRYPT",
        )


def _multipart(
    s: RawSession,
    key: int,
    stages: tuple[str, str, str],
    data: bytes,
    iv: bytes,
    aad: bytes,
    tag_bits: int,
) -> bytes:
    init, update, final = stages
    packed = mech_gcm(CKM_AES_GCM, iv, aad=aad or None, tag_bits=tag_bits)
    expect_rv(getattr(s.raw, init)(s.sh, packed.byref(), key), CKR_OK, operation=init)
    # Each normal output needs at most the total output length. The native
    # output helper validates the reported size without refeeding any chunk.
    capacity = len(data) + tag_bits // 8
    parts = [
        _two_call_output(
            s.raw, update, s.sh, to_ubyte_buf(chunk), len(chunk), output_size_hint=capacity
        )
        for chunk in (data[:13], data[13:])
    ]
    parts.append(_two_call_output(s.raw, final, s.sh, output_size_hint=capacity))
    return b"".join(parts)


def _message(
    s: RawSession,
    key: int,
    stages: tuple[str, str, str],
    data: bytes,
    iv: bytes,
    aad: bytes,
    tag: bytes,
    encrypt: bool,
) -> bytes:
    # PKCS#11 v3.1 §6.13.2: message parameter structure at the data call;
    # fixed caller IV and separate pTag. Key/nonce are public test-only bytes.
    init, operation, final = stages
    mechanism = mech_simple(CKM_AES_GCM)
    packed = mech_gcm_message(CKM_AES_GCM, iv, iv_generator=CKG_NO_GENERATE, tag_bits=len(tag) * 8)
    tag_storage, length = packed.buffer_storage("tag")
    if not encrypt:
        ctypes.memmove(tag_storage, tag, length)
    expect_rv(getattr(s.raw, init)(s.sh, mechanism.byref(), key), CKR_OK, operation=init)
    output = _two_call_output(
        s.raw,
        operation,
        s.sh,
        packed.ck.pParameter,
        packed.ck.ulParameterLen,
        to_ubyte_buf(aad) if aad else None,
        len(aad),
        to_ubyte_buf(data),
        len(data),
        output_size_hint=len(data),
    )
    expect_rv(getattr(s.raw, final)(s.sh), CKR_OK, operation=final)
    return output + packed.buffer_bytes("tag") if encrypt else output


@pytest.mark.parametrize("vector_id", _VECTORS)
@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
@pytest.mark.parametrize("shape", ("multipart", "message"))
def test_aes_gcm_public_answer_by_call_shape(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    vector_id: str,
    direction: Literal["encrypt", "decrypt"],
    shape: Literal["multipart", "message"],
) -> None:
    s = disposable_objects.session
    enc = direction == "encrypt"
    stages = _MODE_STAGES[shape, enc]
    operation = ("C_Encrypt" if enc else "C_Decrypt") if shape == "multipart" else stages[1]
    vector = public_vector_or_skip(
        lambda: aes_vector("gcm", vector_id), record_property, operation, CKM_AES_GCM, shape
    )
    plaintext = bytes.fromhex(vector["plaintext_hex"])
    ciphertext = bytes.fromhex(vector["ciphertext_hex"])
    tag = bytes.fromhex(vector["tag_hex"])
    iv = bytes.fromhex(vector["params"]["iv_hex"])
    aad = bytes.fromhex(vector["params"]["aad_hex"])
    tag_bits = vector["params"]["tag_bits"]
    data = plaintext if enc else ciphertext + (tag if shape == "multipart" else b"")
    # Classic multipart belongs to the same operation family as classic one
    # shot. Its distinct call_shape/chunks, unlike a provider name, are scope.
    obs = CryptoObservation(
        operation=operation,
        mechanism=CKM_AES_GCM,
        parameters={
            "key_bits": vector["key_bits"],
            "key_usage": direction,
            "message_length": len(plaintext),
            "iv_length": len(iv),
            "aad_length": len(aad),
            "tag_bits": tag_bits,
            "output_buffer": "single_known_capacity",
            **({"chunk_lengths": [13, len(data) - 13]} if shape == "multipart" else {}),
        },
        oracle_id=f"bundled-{vector_id}",
        record_property=record_property,
        call_shape=shape,
        import_key_encoding="aes",
    )
    obs.no_operation_if_unadvertised(s)
    if shape == "message":
        _require_message_api(s, stages, enc, obs)
    handle = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            s.raw,
            s.sh,
            CKK_AES,
            bytes.fromhex(vector["key_hex"]),
            {
                CKA_TOKEN: False,
                CKA_PRIVATE: False,
                CKA_SENSITIVE: True,
                CKA_EXTRACTABLE: False,
                CKA_ENCRYPT: enc,
                CKA_DECRYPT: not enc,
            },
        ),
    )

    try:
        actual = (
            _multipart(s, handle, stages, data, iv, aad, tag_bits)
            if shape == "multipart"
            else _message(s, handle, stages, data, iv, aad, tag, enc)
        )
    except CkrAssertionError as exc:
        stage = exc.operation
        if stage is None or not obs.refusal_if_measured(
            int(exc.rv),
            stage,
            extra_rejections=_AUTH_REJECT if not enc and stage != stages[0] else (),
        ):
            raise
        # Own fixture closes rather than borrowing or recovering another session.
        return
    expected = ciphertext + tag if enc else plaintext
    obs.complete(comparison="match" if actual == expected else "mismatch", stage=stages[2])
