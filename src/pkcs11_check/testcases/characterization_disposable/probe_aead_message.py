"""Matched public AEAD controls for classic multipart and v3 message APIs."""

import ctypes
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import (
    mech_ccm_message,
    mech_ccm_message_generated_nonce,
    mech_chacha20_poly1305_message,
    mech_gcm,
    mech_gcm_message,
)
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
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._inventory import read_metadata
from pkcs11_check.testcases.characterization._measure import (
    Comparison,
    PublicFields,
    RecordProperty,
    fail_measurement,
    public_vector_or_skip,
)
from pkcs11_check.testcases.characterization_disposable._cipher import defined_output_length
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable.probe_aes import aes_vector
from pkcs11_check.testcases.characterization_disposable.probe_cipher_modes import _positive_vector

# A matched anchor for the one-shot suite, not a sweep of key/nonce/tag sizes.
_VECTORS = ("aes_gcm_128_no_aad", "aes_gcm_128_with_aad")
_MODE_STAGES = {
    ("multipart", True): ("C_EncryptInit", "C_EncryptUpdate", "C_EncryptFinal"),
    ("multipart", False): ("C_DecryptInit", "C_DecryptUpdate", "C_DecryptFinal"),
    ("message", True): ("C_MessageEncryptInit", "C_EncryptMessage", "C_MessageEncryptFinal"),
    ("message", False): ("C_MessageDecryptInit", "C_DecryptMessage", "C_MessageDecryptFinal"),
}
_AUTH_REJECT = tuple(map(int, (CKR_ENCRYPTED_DATA_INVALID, CKR_ENCRYPTED_DATA_LEN_RANGE)))
_MESSAGE_AUTH_REJECT = (*_AUTH_REJECT, int(ck.CKR_AEAD_DECRYPT_FAILED))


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
            error_context={"call_shape": obs.call_shape},
        ):
            raise
        # Own fixture closes rather than borrowing or recovering another session.
        return
    expected = ciphertext + tag if enc else plaintext
    obs.complete(comparison="match" if actual == expected else "mismatch", stage=stages[2])


type MessageShape = Literal["message", "message_multipart"]

_MESSAGE_CASES = (
    *(
        (vector, direction, "message_multipart", False)
        for vector in _VECTORS
        for direction in ("encrypt", "decrypt")
    ),
    *(
        (vector, direction, shape, False)
        for vector in ("aes_ccm_128_with_aad", "chacha20_poly1305_256_with_aad")
        for direction in ("encrypt", "decrypt")
        for shape in ("message", "message_multipart")
    ),
    *(
        ("aes_ccm_128_with_aad", "encrypt", shape, True)
        for shape in ("message", "message_multipart")
    ),
)


@dataclass(frozen=True)
class _MessageParameters:
    packed: PackedMechanism
    nonce_field: str
    nonce_length_field: str
    tag_field: str
    storage_name: str
    scalar_fields: tuple[str, ...] = ()

    def geometry(self) -> tuple[int, int, int, tuple[int, ...]]:
        p = self.packed.params
        return (
            ctypes.cast(getattr(p, self.nonce_field), ctypes.c_void_p).value or 0,
            int(getattr(p, self.nonce_length_field)),
            ctypes.cast(getattr(p, self.tag_field), ctypes.c_void_p).value or 0,
            tuple(int(getattr(p, name)) for name in self.scalar_fields),
        )


def _pack_message(
    mechanism: ck.CKM, nonce: bytes, capacity: int, tag_size: int, generated: bool
) -> _MessageParameters:
    if mechanism == CKM_AES_GCM:
        gcm = mech_gcm_message(mechanism, nonce, tag_bits=tag_size * 8)
        return _MessageParameters(
            gcm, "pIv", "ulIvLen", "pTag", "tag", ("ulTagBits", "ulIvFixedBits", "ivGenerator")
        )
    if mechanism == ck.CKM_AES_CCM:
        ccm = (
            mech_ccm_message_generated_nonce(
                mechanism,
                data_len=capacity,
                nonce_len=len(nonce),
                nonce_generator=ck.CKG_GENERATE,
                mac_len=tag_size,
            )
            if generated
            else mech_ccm_message(mechanism, nonce, data_len=capacity, mac_len=tag_size)
        )
        return _MessageParameters(
            ccm,
            "pNonce",
            "ulNonceLen",
            "pMAC",
            "mac",
            ("ulMACLen", "ulDataLen", "ulNonceFixedBits", "nonceGenerator"),
        )
    chacha = mech_chacha20_poly1305_message(mechanism, nonce, tag_len=tag_size)
    return _MessageParameters(chacha, "pNonce", "ulNonceLen", "pTag", "tag")


def _cancel_message(objects: OwnedObjects, key: int, encrypt: bool, facts: PublicFields) -> None:
    s = objects.session
    ended = False
    try:
        if "C_SessionCancel" in s.raw.available_function_names():
            flag = CKF_MESSAGE_ENCRYPT if encrypt else CKF_MESSAGE_DECRYPT
            facts["cleanup_stage"] = "C_SessionCancel"
            rv = int(s.raw.C_SessionCancel(s.sh, flag))
            facts["cleanup_cancel_ckr"] = rv
            ended = rv == CKR_OK
            if not ended and rv != CKR_FUNCTION_NOT_SUPPORTED:
                expect_rv(rv, CKR_OK, operation="C_SessionCancel")
    finally:
        if not ended:
            objects.defer_destroy_until_session_close(key)
            facts["cleanup_deferred_to_session_close"] = True


def _check_message(
    objects: OwnedObjects,
    obs: CryptoObservation,
    key: int,
    params: _MessageParameters,
    aad: bytes,
    parts: tuple[bytes, ...],
    expected: bytes,
    tag: bytes,
    nonce_size: int,
    encrypt: bool,
    generated_check: Callable[[bytes, bytes], bool] | None,
) -> None:
    """Count each byte that differs from its seed, or the full independently matching output."""
    s = objects.session
    capacity = len(expected)
    action = "Encrypt" if encrypt else "Decrypt"
    init, begin, next_part, final = (
        f"C_Message{action}Init",
        obs.operation + "Begin",
        obs.operation + "Next",
        f"C_Message{action}Final",
    )
    multipart = len(parts) > 1
    packed = params.packed
    geometry = params.geometry()
    initial_nonce = ctypes.string_at(geometry[0], nonce_size)
    before_data = initial_nonce
    # Seed with a value that cannot itself satisfy the fixed tag check.
    initial_tag = bytes(value ^ 0xFF for value in tag) if encrypt else tag
    packed.buffer_storage(params.storage_name)[0][: len(tag)] = initial_tag
    parameter_args = (packed.ck.pParameter, packed.ck.ulParameterLen)
    aad_args = (to_ubyte_buf(aad) if aad else None, len(aad))
    mech = mech_simple(obs.mechanism)
    facts: PublicFields = {"completed_steps": 0}
    established = 0
    reported = bytearray()
    active = False
    result_ready = False
    error: CkrAssertionError | None = None
    comparison: Comparison = "not_applicable"
    stage = init

    def parameter_geometry_unverified() -> bool:
        observed = params.geometry()
        nonce = ctypes.string_at(geometry[0], nonce_size)  # Always read original owned storage.
        facts.update(
            iv_pointer_same=observed[0] == geometry[0],
            iv_changed_after_data=nonce != initial_nonce,
            iv_changed_on_data=nonce != before_data,
        )
        length_field = (
            "iv_bits_after_data"
            if obs.mechanism == ck.CKM_CHACHA20_POLY1305
            else "iv_length_after_data"
        )
        facts[length_field] = observed[1]
        if observed != geometry:
            facts["iv_check"] = "unresolved"
            return True
        return False

    try:
        rv = int(getattr(s.raw, init)(s.sh, mech.byref(), key))
        facts["init_ckr"] = rv
        active = rv in (CKR_OK, ck.CKR_PENDING)
        expect_rv(rv, CKR_OK, operation=stage)
        facts["completed_steps"] = 1
        if multipart:
            stage = begin
            rv = int(getattr(s.raw, begin)(s.sh, *parameter_args, *aad_args))
            geometry_unverified = parameter_geometry_unverified()
            expect_rv(rv, CKR_OK, operation=stage)
            facts["completed_steps"] = 2
            if geometry_unverified:
                result_ready = True
                return
            before_data = ctypes.string_at(geometry[0], nonce_size)

        for index, part in enumerate(parts):
            terminal = index == len(parts) - 1
            stage = next_part if multipart else obs.operation
            if multipart:
                facts["aead_next_index"] = index
            prefix = parameter_args if multipart else (*parameter_args, *aad_args)
            suffix = (int(ck.CKF_END_OF_MESSAGE) if terminal else 0,) if multipart else ()
            rest = expected[len(reported) :]
            seed = bytes(value ^ 0xFF for value in rest).ljust(capacity, b"\xa5")
            output = (ck.CK_BYTE * capacity).from_buffer_copy(seed)
            size = ck.CK_ULONG(capacity)
            rv = int(
                getattr(s.raw, stage)(
                    s.sh,
                    *prefix,
                    to_ubyte_buf(part),
                    len(part),
                    output,
                    ctypes.byref(size),
                    *suffix,
                )
            )
            length = defined_output_length(rv, size, capacity)
            if rv != CKR_OK and length is not None:
                facts["aead_required_length"] = length
            geometry_unverified = parameter_geometry_unverified()
            expect_rv(rv, CKR_OK, operation=stage)
            facts["completed_steps"] = index + (3 if multipart else 2)
            if size.value > capacity:
                facts.update(
                    reported_length=len(reported) + size.value, returned_length=established
                )
                if not geometry_unverified:
                    comparison = "mismatch"
                result_ready = True
                return
            chunk = bytes(output[: size.value])
            reported.extend(chunk)
            established += sum(a != b for a, b in zip(chunk, seed, strict=False))
            facts.update(reported_length=len(reported), returned_length=established)
            if geometry_unverified:
                result_ready = True
                return

        final_nonce = ctypes.string_at(geometry[0], nonce_size)
        returned_tag = packed.buffer_bytes(params.storage_name)
        missing_tag = encrypt and returned_tag == initial_tag
        generated_match = (
            not missing_tag
            and generated_check is not None
            and final_nonce != initial_nonce
            and generated_check(final_nonce, bytes(reported) + returned_tag)
        )
        if generated_match:
            facts["returned_length"] = len(reported)
            comparison = "match"
        elif not established and capacity:
            facts["effect"] = "no-output"
            comparison = "mismatch"
        elif missing_tag:
            # The unwritten tag proves a defect even if a ciphertext byte matches its seed.
            facts["effect"] = "incomplete-output"
            comparison = "mismatch"
        elif established != len(reported):
            facts["effect"] = "incomplete-output"
        elif established < capacity:
            facts["effect"] = "incomplete-output"
            comparison = "mismatch"
        elif generated_check is None:
            matches = final_nonce == initial_nonce and reported == expected and returned_tag == tag
            comparison = "match" if matches else "mismatch"
        elif final_nonce != initial_nonce:
            comparison = "mismatch"
        facts.update(
            aead_data_stage=stage,
            aead_data_ckr=rv,
            aead_data_comparison=comparison,
            aead_data_length=facts["returned_length"],
        )
        stage = final
        rv = int(getattr(s.raw, final)(s.sh))
        facts.update(aead_final_stage=final, aead_final_ckr=rv)
        expect_rv(rv, CKR_OK, operation=stage)
        facts["completed_steps"] = len(parts) + (3 if multipart else 2)
        active = False
        result_ready = True
    except CkrAssertionError as exc:
        error = exc
    finally:
        try:
            if active:
                _cancel_message(objects, key, encrypt, facts)
        finally:
            if result_ready:
                obs.complete(comparison=comparison, stage=stage, facts=facts)
            elif error is not None:
                rejects = (
                    _MESSAGE_AUTH_REJECT
                    if not encrypt and stage in (obs.operation, next_part)
                    else ()
                )
                if not obs.refusal_if_measured(
                    error.rv,
                    stage,
                    facts=facts,
                    extra_rejections=rejects,
                    error_context={"call_shape": obs.call_shape, **facts},
                ):
                    raise error


@pytest.mark.parametrize(
    ("vector_id", "direction", "shape", "generated"),
    _MESSAGE_CASES,
    ids=[
        f"{shape}-{direction}-{vector}-{'generated' if generated else 'caller'}"
        for vector, direction, shape, generated in _MESSAGE_CASES
    ],
)
def test_aead_message_public_answer(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    vector_id: str,
    direction: Literal["encrypt", "decrypt"],
    shape: MessageShape,
    generated: bool,
) -> None:
    session = disposable_objects.session
    encrypt = direction == "encrypt"
    action = direction.title()
    operation = f"C_{action}Message"
    if vector_id.startswith("aes_gcm"):
        mechanism, load = CKM_AES_GCM, lambda: aes_vector("gcm", vector_id)
    elif vector_id.startswith("aes_ccm"):
        mechanism, load = ck.CKM_AES_CCM, lambda: _positive_vector("aes_ccm", vector_id)
    else:
        mechanism, load = (
            ck.CKM_CHACHA20_POLY1305,
            lambda: _positive_vector("chacha20_poly1305", vector_id),
        )
    vector = public_vector_or_skip(load, record_property, operation, mechanism, shape)
    key_data, plain, cipher, tag = (
        bytes.fromhex(vector[name])
        for name in ("key_hex", "plaintext_hex", "ciphertext_hex", "tag_hex")
    )
    nonce = bytes.fromhex(vector["params"]["iv_hex"])
    aad = bytes.fromhex(vector["params"]["aad_hex"])
    data, expected = (plain, cipher) if encrypt else (cipher, plain)
    parts = (data[:13], data[13:]) if shape == "message_multipart" else (data,)
    parameters = _pack_message(mechanism, nonce, len(plain), len(tag), generated)
    chacha = mechanism == ck.CKM_CHACHA20_POLY1305
    obs = CryptoObservation(
        operation,
        mechanism,
        {
            "check_method": "independent_implementation" if generated else "known_answer",
            "key_bits": len(key_data) * 8,
            "key_usage": direction,
            "message_length": len(plain),
            "chunk_lengths": [len(part) for part in parts],
            "iv_form": "generated" if generated else "caller",
            "iv_length": len(nonce),
            "iv_capacity": len(nonce),
            "iv_pointer_present": True,
            **({"iv_bits": len(nonce) * 8} if chacha else {}),
            "aad_length": len(aad),
            "aad_pointer_present": bool(aad),
            "tag_bits": len(tag) * 8,
            "tag_layout": "separate",
            "output_capacity": len(plain),
            "output_buffer": "single_known_capacity",
            "mechanism_parameters": "explicit",
        },
        f"host-aesccm-observed-nonce-{vector_id}" if generated else f"bundled-{vector_id}",
        record_property,
        call_shape=shape,
        import_key_encoding="chacha20" if chacha else "aes",
    )
    obs.no_operation_if_unadvertised(session)
    data_calls = (operation + "Begin", operation + "Next") if len(parts) > 1 else (operation,)
    obs.require_functions(
        session,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        f"C_Message{action}Init",
        *data_calls,
        f"C_Message{action}Final",
        check_flag=True,
    )
    key = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            session.raw,
            session.sh,
            ck.CKK_CHACHA20 if chacha else CKK_AES,
            key_data,
            {
                CKA_TOKEN: False,
                CKA_PRIVATE: False,
                CKA_SENSITIVE: True,
                CKA_EXTRACTABLE: False,
                CKA_ENCRYPT: encrypt,
                CKA_DECRYPT: not encrypt,
            },
        ),
    )

    def check_generated_nonce(actual_nonce: bytes, output: bytes) -> bool:
        return AESCCM(key_data, tag_length=len(tag)).encrypt(actual_nonce, plain, aad) == output

    _check_message(
        disposable_objects,
        obs,
        key,
        parameters,
        aad,
        parts,
        expected,
        tag,
        len(nonce),
        encrypt,
        check_generated_nonce if generated else None,
    )
