"""Standard positive key workflows on only newly owned disposable session objects."""

import hashlib

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw.pack_mechanisms import mech_ecdh
from pkcs11_check.raw.recipes import (
    derive_key,
    encrypt_single,
    gen_aes_key,
    import_ec_private_key,
    import_secret_key,
    read_attributes,
    unwrap_key,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_UNAVAILABLE_INFORMATION,
    CK_UNAVAILABLE_INFORMATION_32,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKD_NULL,
    CKK_AES,
    CKK_EC,
    CKK_GENERIC_SECRET,
    CKM_AES_ECB,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP,
    CKM_ECDH1_DERIVE,
    CKM_SHA256_KEY_DERIVATION,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_UNEXTRACTABLE,
    CKR_UNWRAPPING_KEY_SIZE_RANGE,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_WRAPPING_KEY_SIZE_RANGE,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases.characterization._measure import PublicFields, RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)

# Public RFC 3394 section 4.1.
_WRAP_KEK = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
_WRAP_TARGET = bytes.fromhex("00112233445566778899aabbccddeeff")
_WRAPPED = bytes.fromhex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5")
_BLOCK = bytes(range(16))
_SHA_KEY_SOURCE = b"pkcs11-check public derivation input"

_OWNED = {CKA_TOKEN: False, CKA_PRIVATE: False, CKA_SENSITIVE: True, CKA_EXTRACTABLE: False}
_AES_EFFECT = {**_OWNED, CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES, CKA_ENCRYPT: True}
_WRAP_REFUSALS = tuple(
    map(
        int,
        (
            CKR_KEY_NOT_WRAPPABLE,
            CKR_KEY_UNEXTRACTABLE,
            CKR_WRAPPING_KEY_SIZE_RANGE,
            CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
            CK_UNAVAILABLE_INFORMATION,
            CK_UNAVAILABLE_INFORMATION_32,
        ),
    )
)
_UNWRAP_REFUSALS = tuple(
    map(
        int,
        (
            CKR_UNWRAPPING_KEY_SIZE_RANGE,
            CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
            CKR_WRAPPED_KEY_INVALID,
            CKR_WRAPPED_KEY_LEN_RANGE,
        ),
    )
)


def _check_aes_effect(
    objects: OwnedObjects, obs: CryptoObservation, key: int, expected_key: bytes
) -> None:
    """Compare encrypted public bytes without reading the token-side key value."""
    s = objects.session
    facts: PublicFields = {"completed_steps": 1}
    if not s.has_mechanism("CKM_AES_ECB"):
        obs.complete(comparison="not_applicable", facts=facts)
        return
    verifier = Cipher(algorithms.AES(expected_key), modes.ECB()).encryptor()
    expected = verifier.update(_BLOCK) + verifier.finalize()
    try:
        actual = encrypt_single(
            s.raw, s.sh, key, CKM_AES_ECB, _BLOCK, output_size_hint=len(expected)
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), exc.operation or "C_EncryptInit", facts=facts):
            raise
        return
    facts["completed_steps"] = 2
    obs.complete(
        comparison="match" if actual == expected else "mismatch",
        facts=facts,
        stage="C_Encrypt",
    )


def test_aes_wrap_external_rfc3394_answer(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    s = disposable_objects.session
    obs = CryptoObservation(
        operation="C_WrapKey",
        mechanism=CKM_AES_KEY_WRAP,
        parameters={
            "key_bits": 128,
            "target_key_bits": 128,
            "key_usage": "wrap",
            "message_length": len(_WRAP_TARGET),
            "key_encoding": "aes",
            "mechanism_parameters": "null",
            "output_buffer": "single_known_capacity",
        },
        oracle_id="rfc3394-4.1-fixed-kek-and-public-test-target",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(s)
    kek = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(s.raw, s.sh, CKK_AES, _WRAP_KEK, {**_OWNED, CKA_WRAP: True}),
    )
    if kek is None:
        return
    # Deliberately exportable only for this known public test target; it is
    # newly imported as a session object, never selected from the token.
    target_observation = CryptoObservation(
        obs.operation,
        obs.mechanism,
        {**obs.parameters, "key_usage": "wrap_target"},
        obs.oracle_id,
        record_property,
    )
    target = target_observation.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            s.raw,
            s.sh,
            CKK_AES,
            _WRAP_TARGET,
            {**_OWNED, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True},
        ),
    )
    if target is None:
        return
    try:
        actual = wrap_key(
            s.raw, s.sh, kek, target, CKM_AES_KEY_WRAP, output_size_hint=len(_WRAPPED)
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_WrapKey", extra_rejections=_WRAP_REFUSALS):
            raise
        return
    obs.complete(comparison="match" if actual == _WRAPPED else "mismatch")


def test_aes_unwrap_external_rfc3394_and_use_nonextractable_result(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    s = disposable_objects.session
    obs = CryptoObservation(
        operation="C_UnwrapKey",
        mechanism=CKM_AES_KEY_WRAP,
        parameters={
            "key_bits": 128,
            "target_key_bits": 128,
            "key_usage": "unwrap",
            "message_length": len(_WRAPPED),
            "key_encoding": "aes",
            "mechanism_parameters": "null",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id="rfc3394-4.1-external-wrap-host-aes-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(s)
    kek = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(s.raw, s.sh, CKK_AES, _WRAP_KEK, {**_OWNED, CKA_UNWRAP: True}),
    )
    if kek is None:
        return
    try:
        key = disposable_objects.add(
            lambda: unwrap_key(s.raw, s.sh, kek, _WRAPPED, CKM_AES_KEY_WRAP, _AES_EFFECT)
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(
            int(exc.rv), "C_UnwrapKey", extra_rejections=_UNWRAP_REFUSALS
        ):
            raise
        return
    _check_aes_effect(disposable_objects, obs, key, _WRAP_TARGET)


def test_sha256_derive_full_width_and_use_nonextractable_result(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    s = disposable_objects.session
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=CKM_SHA256_KEY_DERIVATION,
        parameters={
            "key_bits": len(_SHA_KEY_SOURCE) * 8,
            "target_key_bits": 256,
            "key_usage": "derive",
            "digest_name": "sha256",
            "key_encoding": "generic-secret",
            "mechanism_parameters": "null",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id="host-sha256-full-output-host-aes-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(s)
    base = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            s.raw, s.sh, CKK_GENERIC_SECRET, _SHA_KEY_SOURCE, {**_OWNED, CKA_DERIVE: True}
        ),
    )
    if base is None:
        return
    try:
        key = disposable_objects.add(
            lambda: derive_key(
                s.raw, s.sh, base, CKM_SHA256_KEY_DERIVATION, {**_AES_EFFECT, CKA_VALUE_LEN: 32}
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_DeriveKey"):
            raise
        return
    _check_aes_effect(disposable_objects, obs, key, hashlib.sha256(_SHA_KEY_SOURCE).digest())


def test_ecdh_p256_null_kdf_derive_and_use_nonextractable_result(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    s = disposable_objects.session
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=CKM_ECDH1_DERIVE,
        parameters={
            "key_bits": 256,
            "target_key_bits": 256,
            "key_usage": "derive",
            "curve": "P-256",
            "key_encoding": "ec-x962-uncompressed",
            "input_form": "peer_point_ckd_null",
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id="host-ecdh-p256-ckd-null-full-output-host-aes-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(s)
    try:
        host = ec.generate_private_key(ec.SECP256R1())
        peer = ec.generate_private_key(ec.SECP256R1()).public_key()
        expected = host.exchange(ec.ECDH(), peer)
    except UnsupportedAlgorithm:
        pytest.skip("Host P-256 prerequisite unavailable; derivation not attempted")
    point = peer.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    packed = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=point)
    base = obs.import_handle(
        disposable_objects,
        lambda: import_ec_private_key(
            s.raw,
            s.sh,
            ec_params=bytes.fromhex("06082a8648ce3d030107"),
            value=host.private_numbers().private_value.to_bytes(32, "big"),
            key_type=int(CKK_EC),
            attrs={**_OWNED, CKA_DERIVE: True},
        ),
    )
    if base is None:
        return
    try:
        key = disposable_objects.add(
            lambda: derive_key(
                s.raw,
                s.sh,
                base,
                CKM_ECDH1_DERIVE,
                {**_AES_EFFECT, CKA_VALUE_LEN: 32},
                mech_param=packed,
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_DeriveKey"):
            raise
        return
    _check_aes_effect(disposable_objects, obs, key, expected)


@pytest.mark.parametrize("bits", (128, 192, 256))
def test_aes_session_keygen_and_readback_public_attributes(
    disposable_objects: OwnedObjects, record_property: RecordProperty, bits: int
) -> None:
    s = disposable_objects.session
    obs = CryptoObservation(
        operation="C_GenerateKey",
        mechanism=CKM_AES_KEY_GEN,
        parameters={
            "target_key_bits": bits,
            "key_usage": "generate",
            "key_encoding": "aes",
            "effect": "public-attributes",
        },
        oracle_id="pkcs11-aes-session-keygen-claimed-metadata-v1",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(s)
    try:
        key = disposable_objects.add(
            lambda: gen_aes_key(s.raw, s.sh, bits=bits, attrs={**_OWNED, CKA_DECRYPT: False})
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(
            int(exc.rv),
            "C_GenerateKey",
            extra_rejections=(int(CKR_ATTRIBUTE_TYPE_INVALID), int(CKR_ATTRIBUTE_SENSITIVE)),
        ):
            raise
        return
    # Never ask for CKA_VALUE. Read only the metadata on the handle we own.
    fields = (CKA_KEY_TYPE, CKA_VALUE_LEN, CKA_TOKEN, CKA_SENSITIVE, CKA_EXTRACTABLE)
    attrs = read_attributes(s.raw, s.sh, key, fields, raw_bool=True, verify_delivery=True)
    facts: PublicFields = {"completed_steps": 1}
    if not all(name in attrs and name not in attrs.unproved_delivery for name in fields):
        observed_refusals = {
            refusal.ckr
            for name, refusal in attrs.refusals.items()
            if name in fields
            and refusal.capacity is None
            and not refusal.malformed
            and refusal.leaked_len is None
        }
        if len(observed_refusals) == 1 and obs.refusal_if_measured(
            observed_refusals.pop(),
            "C_GetAttributeValue",
            facts=facts,
            extra_rejections=(int(CKR_ATTRIBUTE_TYPE_INVALID), int(CKR_ATTRIBUTE_SENSITIVE)),
        ):
            return
        obs.complete(comparison="not_applicable", facts=facts)
        return
    value_len = attrs[CKA_VALUE_LEN]
    key_type = attrs[CKA_KEY_TYPE]
    if (
        type(value_len) is not int
        or value_len in (CK_UNAVAILABLE_INFORMATION, CK_UNAVAILABLE_INFORMATION_32)
        or not 0 <= value_len <= (2**64 - 1) // 8
        or type(key_type) is not int
        or not 0 <= key_type < 2**64
    ):
        obs.complete(comparison="not_applicable", facts=facts)
        return
    facts.update(
        {
            "completed_steps": 2,
            "observed_key_bits": value_len * 8,
            "observed_key_type": key_type,
        }
    )
    for name, fact in (
        (CKA_TOKEN, "observed_token"),
        (CKA_SENSITIVE, "observed_sensitive"),
        (CKA_EXTRACTABLE, "observed_extractable"),
    ):
        value = attrs[name]
        if type(value) is int and value in (0, 1):
            facts[fact] = bool(value)
    correct = (
        value_len == bits // 8
        and key_type == CKK_AES
        and attrs[CKA_TOKEN] == 0
        and attrs[CKA_SENSITIVE] == 1
        and attrs[CKA_EXTRACTABLE] == 0
    )
    obs.complete(
        comparison="match" if correct else "mismatch", facts=facts, stage="C_GetAttributeValue"
    )
