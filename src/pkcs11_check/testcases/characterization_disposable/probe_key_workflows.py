"""Standard positive key workflows on only newly owned disposable session objects."""

import ctypes
import hashlib
from collections.abc import Callable

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import PackedMechanism, _mech_struct, _pack_bytes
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
    CK_PRF_DATA_PARAM,
    CK_SP800_108_BYTE_ARRAY,
    CK_SP800_108_COUNTER_FORMAT,
    CK_SP800_108_DKM_LENGTH,
    CK_SP800_108_DKM_LENGTH_FORMAT,
    CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS,
    CK_SP800_108_ITERATION_VARIABLE,
    CK_SP800_108_KDF_PARAMS,
    CK_UNAVAILABLE_INFORMATION,
    CK_UNAVAILABLE_INFORMATION_32,
    CK_VOID_PTR,
    CKA,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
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
    CKM_SHA256_HMAC,
    CKM_SHA256_KEY_DERIVATION,
    CKM_SP800_108_COUNTER_KDF,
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
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    delivery_unproved,
    refusal_for,
    sentinel_without_ckr,
)
from pkcs11_check.testcases.characterization._measure import PublicFields, RecordProperty
from pkcs11_check.testcases.characterization_disposable._attribute_observation import (
    DeliveryRow,
    clean_refusal_ckr,
    describe_delivery_failure,
    profile_attr_is_delivered,
)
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
_SP800_BASE = bytes(range(32))
_SP800_LABEL = b"SP800-108 test label"
_SP800_CONTEXT = b"SP800-108 test context"
# Independent host AES-128-ECB of _BLOCK with the first 16 bytes of HMAC-SHA256
# over [1]_32be || label || 00 || context || [128]_32be under the public base.
_SP800_AES_BLOCK = bytes.fromhex("789bf568422facbe1c5002b9a4b648d4")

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
    def expected_ciphertext() -> bytes:
        # Single public reference block, not a mode for general encryption.
        verifier = Cipher(algorithms.AES(expected_key), modes.ECB()).encryptor()  # nosec B305
        return verifier.update(_BLOCK) + verifier.finalize()

    _check_known_aes_block(objects, obs, key, expected_ciphertext)


def _check_known_aes_block(
    objects: OwnedObjects,
    obs: CryptoObservation,
    key: int,
    expected_ciphertext: Callable[[], bytes],
) -> None:
    """Compare encrypted public bytes without reading the token-side key value."""
    s = objects.session
    facts: PublicFields = {"completed_steps": 1}
    if not s.has_mechanism("CKM_AES_ECB"):
        obs.complete(comparison="not_applicable", facts=facts)
        return
    expected = expected_ciphertext()
    try:
        actual = encrypt_single(
            s.raw, s.sh, key, CKM_AES_ECB, _BLOCK, output_size_hint=len(expected)
        )
    except CkrAssertionError as exc:
        obs.effect_error(exc, exc.operation or "C_EncryptInit", 1)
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
            "check_method": "known_answer",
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
            "check_method": "known_answer",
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
            "check_method": "independent_implementation",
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


def _sp800_counter_mechanism() -> PackedMechanism:
    """Pack one fixed PRF transcript; all inputs and nested storage are owned."""
    counter = CK_SP800_108_COUNTER_FORMAT(bLittleEndian=False, ulWidthInBits=32)
    length = CK_SP800_108_DKM_LENGTH_FORMAT(
        dkmLengthMethod=CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS,
        bLittleEndian=False,
        ulWidthInBits=32,
    )
    refs = [counter, length]
    data = (CK_PRF_DATA_PARAM * 5)()
    data[0] = CK_PRF_DATA_PARAM(
        CK_SP800_108_ITERATION_VARIABLE,
        ctypes.cast(ctypes.pointer(counter), CK_VOID_PTR),
        ctypes.sizeof(counter),
    )
    for index, value in enumerate((_SP800_LABEL, b"\x00", _SP800_CONTEXT), start=1):
        pointer, size = _pack_bytes(value, refs)
        data[index] = CK_PRF_DATA_PARAM(CK_SP800_108_BYTE_ARRAY, pointer, size)
    data[4] = CK_PRF_DATA_PARAM(
        CK_SP800_108_DKM_LENGTH,
        ctypes.cast(ctypes.pointer(length), CK_VOID_PTR),
        ctypes.sizeof(length),
    )
    params = CK_SP800_108_KDF_PARAMS(
        prfType=CKM_SHA256_HMAC,
        ulNumberOfDataParams=len(data),
        pDataParams=ctypes.cast(data, CK_VOID_PTR),
        ulAdditionalDerivedKeys=0,
        pAdditionalDerivedKeys=None,
    )
    return _mech_struct(CKM_SP800_108_COUNTER_KDF, params, "sp800_108_counter", [*refs, data])


def test_sp800_108_counter_derive_and_use_nonextractable_aes128(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    """One composed positive workflow using no derived-key readback."""
    s = disposable_objects.session
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=CKM_SP800_108_COUNTER_KDF,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": 256,
            "target_key_bits": 128,
            "key_usage": "derive",
            "digest_name": "sha256",
            "context_length": len(_SP800_CONTEXT),
            "message_length": len(_BLOCK),
            "mode": "counter-hmac-be32-dkm-sum-keys-be32",
            "key_encoding": "generic-secret",
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id="sp800-108-counter-hmac-sha256-aes128-host-ecb",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_mechanism(s, CKM_AES_ECB)
    base = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            s.raw, s.sh, CKK_GENERIC_SECRET, _SP800_BASE, {**_OWNED, CKA_DERIVE: True}
        ),
    )
    try:
        key = disposable_objects.add(
            lambda: derive_key(
                s.raw,
                s.sh,
                base,
                CKM_SP800_108_COUNTER_KDF,
                {**_AES_EFFECT, CKA_VALUE_LEN: 16},
                mech_param=_sp800_counter_mechanism(),
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_DeriveKey"):
            raise
        return
    _check_known_aes_block(disposable_objects, obs, key, lambda: _SP800_AES_BLOCK)


def test_ecdh_p256_null_kdf_derive_and_use_nonextractable_result(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    s = disposable_objects.session
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=CKM_ECDH1_DERIVE,
        parameters={
            "check_method": "independent_implementation",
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
        import_key_encoding="ec-private-scalar-oid",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(s)
    try:
        host = ec.generate_private_key(ec.SECP256R1())
        peer = ec.generate_private_key(ec.SECP256R1()).public_key()
        expected = host.exchange(ec.ECDH(), peer)
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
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


def _read_profile_public_metadata(
    session: RawSession,
    handle: int,
    fields: tuple[CKA, ...],
    *,
    label: str,
    raw_bool: bool = False,
) -> tuple[dict[int, object], list[DeliveryRow]]:
    """Project proved delivery and missing-value evidence; never export the raw map."""
    allowed = {CKA_KEY_TYPE, CKA_VALUE_LEN, CKA_TOKEN, CKA_SENSITIVE, CKA_EXTRACTABLE, CKA_LABEL}
    if not fields or set(fields) - allowed:
        raise ValueError("Unreviewed Profile public metadata request")
    attrs = read_attributes(
        session.raw, session.sh, handle, fields, raw_bool=raw_bool, verify_delivery=True
    )
    values: dict[int, object] = {}
    for name in fields:
        # The measurement-only predicate marks every refusal, unavailable
        # sentinel, or unproved delivery as absent. Do not emit a conformance
        # verdict for it or consume bytes until delivery is proved.
        if not profile_attr_is_delivered(attrs, name):
            continue
        value = attr_or_record(
            attrs, name, label=label, inherit_mechanism=False, strict_delivery=True
        )
        if value is not MISSING_ATTRIBUTE:
            values[name] = value
    return values, [
        (
            name,
            refusal_for(attrs, name),
            delivery_unproved(attrs, name),
            sentinel_without_ckr(attrs, name),
        )
        for name in fields
        if name not in values
    ]


@pytest.mark.parametrize("bits", (128, 192, 256))
def test_aes_session_keygen_and_readback_public_attributes(
    disposable_objects: OwnedObjects, record_property: RecordProperty, bits: int
) -> None:
    s = disposable_objects.session
    obs = CryptoObservation(
        operation="C_GenerateKey",
        mechanism=CKM_AES_KEY_GEN,
        parameters={
            "check_method": "public_invariant",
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
    try:
        values, rows = _read_profile_public_metadata(
            s, key, fields, label="generated AES key metadata", raw_bool=True
        )
    except CkrAssertionError as exc:
        obs.effect_error(exc, "C_GetAttributeValue", 1)
        return
    facts: PublicFields = {"completed_steps": 1}
    if rows:
        clean_rv = clean_refusal_ckr(rows)
        if clean_rv is not None:
            if obs.refusal_if_measured(
                clean_rv,
                "C_GetAttributeValue",
                facts=facts,
                extra_rejections=(int(CKR_ATTRIBUTE_TYPE_INVALID), int(CKR_ATTRIBUTE_SENSITIVE)),
            ):
                return
        obs.complete(comparison="not_applicable", facts=facts)
        detail = describe_delivery_failure(rows)
        raise RuntimeError(f"Could not verify required AES key metadata delivery ({detail})")
    value_len = values[CKA_VALUE_LEN]
    key_type = values[CKA_KEY_TYPE]
    if (
        type(value_len) is not int
        or value_len in (CK_UNAVAILABLE_INFORMATION, CK_UNAVAILABLE_INFORMATION_32)
        or not 0 <= value_len <= (2**64 - 1) // 8
        or type(key_type) is not int
        or not 0 <= key_type < 2**64
    ):
        obs.complete(comparison="not_applicable", facts=facts)
        raise RuntimeError("Could not interpret required AES key metadata")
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
        value = values[name]
        if type(value) is int:  # one byte, and every nonzero one means true (v3.2, CK_BBOOL)
            facts[fact] = bool(value)
    correct = (
        value_len == bits // 8
        and key_type == CKK_AES
        and values[CKA_TOKEN] == 0
        and facts.get("observed_sensitive") is True
        and values[CKA_EXTRACTABLE] == 0
    )
    obs.complete(
        comparison="match" if correct else "mismatch", facts=facts, stage="C_GetAttributeValue"
    )
