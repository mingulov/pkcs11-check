"""Standard derivations measured through their new session key's public effect."""

import ctypes
import hashlib
import hmac
from typing import Literal

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import (
    PackedMechanism,
    _mech_struct,
    _pack_bytes,
    mech_hkdf,
    mech_string_data,
    mech_tls_kdf,
    mech_tls_mac,
    mech_ulong,
)
from pkcs11_check.raw.recipes import derive_key, import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable._key_effect import (
    measure_produced_aes_effect,
)
from pkcs11_check.testcases.characterization_disposable._session_guard import (
    FIXED_HASH_DERIVATIONS,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _AES_EFFECT,
    _OWNED,
)
from pkcs11_check.testcases.characterization_disposable.probe_sign import sign_and_check
from pkcs11_check.testcases.characterization_disposable.probe_verify import verify_positive

_PUBLIC_IKM = bytes(range(32))
_AES_BYTES = 16
# RFC 5869 SHA-256, with a full-width 32-byte IKM as required for PKCS #11
# CKK_GENERIC_SECRET. Use the first 16 bytes of the independent reference in
# the ordinary HKDF_DATA example, without importing that test's fixtures.
_HKDF_SALT = bytes(range(13))
_HKDF_INFO = bytes(range(0xF0, 0xFA))
_HKDF_AES_KEY = bytes.fromhex("194109eabd17e0cb6c156d2bcbb8e54f")
#: Base keys that a module may take or not: the type, its name in the report, and the value.
OTHER_BASE_KEYS = {
    "shorter": (ck.CKK_GENERIC_SECRET, "generic-secret", _PUBLIC_IKM[:16]),
    "longer": (ck.CKK_GENERIC_SECRET, "generic-secret", bytes(range(64))),
    "type-hkdf": (ck.CKK_HKDF, "hkdf", _PUBLIC_IKM),
    "type-aes": (ck.CKK_AES, "aes", _PUBLIC_IKM),
}


def _measure_derivation(
    objects: OwnedObjects,
    obs: CryptoObservation,
    expected_key: bytes,
    *,
    params: PackedMechanism | None = None,
    fixture_key: bytes = _PUBLIC_IKM,
    key_type: int = ck.CKK_GENERIC_SECRET,
) -> None:
    session = objects.session
    raw, sh = session.raw, session.sh
    obs.no_operation_if_unadvertised(session)
    obs.require_functions(
        session,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        "C_DeriveKey",
        check_flag=True,
    )
    base = obs.import_handle(
        objects,
        lambda: import_secret_key(raw, sh, key_type, fixture_key, {**_OWNED, ck.CKA_DERIVE: True}),
    )
    _derive_aes(objects, obs, base, expected_key, params)


def _derive_aes(
    objects: OwnedObjects,
    obs: CryptoObservation,
    base: int,
    expected_key: bytes,
    params: PackedMechanism | None,
    *,
    check_method: Literal[
        "known_answer", "independent_implementation"
    ] = "independent_implementation",
) -> None:
    raw, sh = objects.session.raw, objects.session.sh
    try:
        key = objects.add(
            lambda: derive_key(
                raw,
                sh,
                base,
                obs.mechanism,
                {**_AES_EFFECT, ck.CKA_VALUE_LEN: len(expected_key)},
                mech_param=params,
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_DeriveKey"):
            raise
        return
    measure_produced_aes_effect(objects, obs, key, expected_key, check_method=check_method)


def _hkdf_observation(
    record_property: RecordProperty, value: bytes, encoding: str, oracle_id: str
) -> CryptoObservation:
    return CryptoObservation(
        operation="C_DeriveKey",
        mechanism=ck.CKM_HKDF_DERIVE,
        parameters={
            "key_bits": 8 * len(value),
            "target_key_bits": 8 * _AES_BYTES,
            "key_usage": "derive",
            "key_encoding": encoding,
            "digest_name": "sha256",
            "mode": "extract-expand",
            "input_form": "ikm-salt-data-info",
            "salt_length": len(_HKDF_SALT),
            "context_length": len(_HKDF_INFO),
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id=oracle_id,
        record_property=record_property,
        call_shape="sequence",
    )


def _hkdf_params() -> PackedMechanism:
    return mech_hkdf(ck.CKM_HKDF_DERIVE, hash_mech=ck.CKM_SHA256, salt=_HKDF_SALT, info=_HKDF_INFO)


def test_hkdf_derive_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    obs = _hkdf_observation(
        record_property,
        _PUBLIC_IKM,
        "generic-secret",
        "rfc5869-sha256-pkcs11-full-width-ikm-aes128-effect",
    )
    _measure_derivation(disposable_objects, obs, _HKDF_AES_KEY, params=_hkdf_params())


@pytest.mark.parametrize("name", OTHER_BASE_KEYS)
def test_hkdf_derive_from_other_keys(
    disposable_objects: OwnedObjects, record_property: RecordProperty, name: str
) -> None:
    """RFC 5869 takes any base key, the standard only a secret of just the size of the hash."""
    key_type, encoding, value = OTHER_BASE_KEYS[name]
    obs = _hkdf_observation(record_property, value, encoding, "rfc5869-sha256-aes128-effect")
    expected = HKDF(hashes.SHA256(), _AES_BYTES, _HKDF_SALT, _HKDF_INFO).derive(value)
    _measure_derivation(
        disposable_objects,
        obs,
        expected,
        params=_hkdf_params(),
        fixture_key=value,
        key_type=key_type,
    )


@pytest.mark.parametrize("digest", tuple(FIXED_HASH_DERIVATIONS))
def test_hash_derive_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty, digest: str
) -> None:
    # Each fixed-output hash derives one short AES key (the first 16 bytes
    # of the digest). This does not replace the wider SHA-256 control.
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=FIXED_HASH_DERIVATIONS[digest],
        parameters={
            "key_bits": 8 * len(_PUBLIC_IKM),
            "target_key_bits": 8 * _AES_BYTES,
            "key_usage": "derive",
            "key_encoding": "generic-secret",
            "digest_name": digest,
            "mechanism_parameters": "null",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id=f"host-{digest}-leftmost-aes128-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    try:
        # BLAKE2b's named widths are digest-size parameters, not truncations
        # of BLAKE2b-512. This fixture checks the digest prefix for the AES target.
        if digest.startswith("blake2b-"):
            digest_size = int(digest.removeprefix("blake2b-")) // 8
            full = hashlib.blake2b(_PUBLIC_IKM, digest_size=digest_size).digest()
        else:
            full = hashlib.new(digest, _PUBLIC_IKM).digest()
        reference = full[:_AES_BYTES]
    except ValueError:
        obs.not_attempted("host_oracle_unavailable")
    _measure_derivation(disposable_objects, obs, reference)


_SIMPLE_CASES = {
    "base-data": ck.CKM_CONCATENATE_BASE_AND_DATA,
    "data-base": ck.CKM_CONCATENATE_DATA_AND_BASE,
    "base-key": ck.CKM_CONCATENATE_BASE_AND_KEY,
    "xor": ck.CKM_XOR_BASE_AND_DATA,
    "extract": ck.CKM_EXTRACT_KEY_FROM_KEY,
}


@pytest.mark.parametrize("form", tuple(_SIMPLE_CASES))
def test_simple_derive_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty, form: str
) -> None:
    """Check specified operations on fixed inputs via an opaque derived key."""
    mechanism = _SIMPLE_CASES[form]
    base_fixture = bytes(range(32 if form == "extract" else 16))
    other_fixture = bytes(range(80, 96))
    if form == "extract":
        reference = base_fixture[8:24]
    elif form == "xor":
        reference = bytes(a ^ b for a, b in zip(base_fixture, other_fixture, strict=True))
    elif form == "data-base":
        reference = other_fixture + base_fixture
    else:
        reference = base_fixture + other_fixture
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "key_bits": 8 * len(base_fixture),
            "target_key_bits": 8 * len(reference),
            "key_usage": "derive",
            "key_encoding": "generic-secret",
            "mode": "extract-bit-offset-64" if form == "extract" else form,
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id=f"fixed-{form}-aes-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    s = disposable_objects.session
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        "C_DeriveKey",
        check_flag=True,
    )

    def import_fixture(value: bytes) -> int:
        return import_secret_key(
            s.raw, s.sh, ck.CKK_GENERIC_SECRET, value, {**_OWNED, ck.CKA_DERIVE: True}
        )

    base = obs.import_handle(disposable_objects, lambda: import_fixture(base_fixture))
    if form == "base-key":
        other = obs.import_handle(disposable_objects, lambda: import_fixture(other_fixture))
        packed = mech_ulong(mechanism, other)
    elif form == "extract":
        packed = mech_ulong(mechanism, 64)
    else:
        packed = mech_string_data(mechanism, other_fixture)
    _derive_aes(disposable_objects, obs, base, reference, packed)


_SP800_PREFIX = b"pkcs11-check profile\x00sp800-108 positive"
_SP800_CASES = {
    "feedback-empty": (ck.CKM_SP800_108_FEEDBACK_KDF, b"", 16),
    "feedback-iv": (ck.CKM_SP800_108_FEEDBACK_KDF, bytes(range(32)), 16),
    "double-pipeline": (ck.CKM_SP800_108_DOUBLE_PIPELINE_KDF, b"", 32),
}


def _sp800_params(mechanism: ck.CKM, iv: bytes) -> PackedMechanism:
    length = ck.CK_SP800_108_DKM_LENGTH_FORMAT(
        dkmLengthMethod=ck.CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS,
        bLittleEndian=False,
        ulWidthInBits=32,
    )
    keepalive = [length]
    string_ptr, string_n = _pack_bytes(_SP800_PREFIX, keepalive)
    fields = (ck.CK_PRF_DATA_PARAM * 3)(
        ck.CK_PRF_DATA_PARAM(ck.CK_SP800_108_ITERATION_VARIABLE, None, 0),
        ck.CK_PRF_DATA_PARAM(ck.CK_SP800_108_BYTE_ARRAY, string_ptr, string_n),
        ck.CK_PRF_DATA_PARAM(
            ck.CK_SP800_108_DKM_LENGTH,
            ctypes.cast(ctypes.pointer(length), ck.CK_VOID_PTR),
            ctypes.sizeof(length),
        ),
    )
    params: ck.CK_SP800_108_FEEDBACK_KDF_PARAMS | ck.CK_SP800_108_KDF_PARAMS
    if mechanism == ck.CKM_SP800_108_FEEDBACK_KDF:
        feedback = ck.CK_SP800_108_FEEDBACK_KDF_PARAMS()
        feedback.pIV, feedback.ulIVLen = _pack_bytes(iv or None, keepalive)
        params = feedback
    else:
        params = ck.CK_SP800_108_KDF_PARAMS()
    params.prfType = ck.CKM_SHA256_HMAC
    params.ulNumberOfDataParams = len(fields)
    params.pDataParams = ctypes.cast(fields, ck.CK_VOID_PTR)
    params.ulAdditionalDerivedKeys = 0
    params.pAdditionalDerivedKeys = None
    return _mech_struct(mechanism, params, "profile-sp800-108", [*keepalive, fields])


@pytest.mark.parametrize("form", tuple(_SP800_CASES))
def test_sp800_single_output_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty, form: str
) -> None:
    """Compare one opaque output for each standardized optional-counter-free form."""
    mechanism, iv, width = _SP800_CASES[form]
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "key_bits": 8 * len(_PUBLIC_IKM),
            "target_key_bits": 8 * width,
            "key_usage": "derive",
            "key_encoding": "generic-secret",
            "digest_name": "sha256",
            "mode": form,
            "iv_length": len(iv),
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id=f"host-sp800-108-{form}-hmac-sha256-aes-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    fixed = _SP800_PREFIX + (8 * width).to_bytes(4, "big")
    previous = hmac.digest(_PUBLIC_IKM, fixed, "sha256") if form == "double-pipeline" else iv
    expected = hmac.digest(_PUBLIC_IKM, previous + fixed, "sha256")[:width]
    _measure_derivation(disposable_objects, obs, expected, params=_sp800_params(mechanism, iv))


_TLS_EXPORTER_FIXTURE = bytes(range(48))
_TLS_EXPORTER_LABEL = b"EXPORTER-pkcs11-check-profile"
_TLS_CLIENT = bytes(range(32))
_TLS_SERVER = bytes(range(80, 112))


def _tls12_first_block(secret: bytes, seed: bytes) -> bytes:
    a1 = hmac.digest(secret, seed, "sha256")
    return hmac.digest(secret, a1 + seed, "sha256")


@pytest.mark.parametrize("mechanism", (ck.CKM_TLS_KDF, ck.CKM_TLS12_KDF))
@pytest.mark.parametrize("context", (None, b"profile-context"), ids=("no-context", "context"))
def test_tls_exporter_public_effect(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    mechanism: ck.CKM,
    context: bytes | None,
) -> None:
    """Check RFC 5705 TLS 1.2 exporter framing on one fixed, public fixture."""
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "key_bits": 8 * len(_TLS_EXPORTER_FIXTURE),
            "target_key_bits": 128,
            "key_usage": "derive",
            "key_encoding": "generic-secret",
            "digest_name": "sha256",
            "mode": "tls12-exporter-context" if context else "tls12-exporter-no-context",
            "label_length": len(_TLS_EXPORTER_LABEL),
            "context_length": len(context or b""),
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id="rfc5705-tls12-p-hash-sha256-aes128-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    seed = _TLS_EXPORTER_LABEL + _TLS_CLIENT + _TLS_SERVER
    if context is not None:
        seed += len(context).to_bytes(2, "big") + context
    expected = _tls12_first_block(_TLS_EXPORTER_FIXTURE, seed)[:16]
    packed = mech_tls_kdf(
        mechanism,
        ck.CKM_SHA256,
        _TLS_EXPORTER_LABEL,
        _TLS_CLIENT,
        _TLS_SERVER,
        context_data=context,
    )
    _measure_derivation(
        disposable_objects, obs, expected, params=packed, fixture_key=_TLS_EXPORTER_FIXTURE
    )


_TLS_FINISHED_TRANSCRIPT = hashlib.sha256(
    b"public profile TLS1.2 handshake transcript fixture"
).digest()
_TLS_FINISHED_WIDTH = 12


@pytest.mark.parametrize("mechanism", (ck.CKM_TLS_MAC, ck.CKM_TLS12_MAC))
@pytest.mark.parametrize("role", ("server", "client"))
@pytest.mark.parametrize("direction", ("sign", "verify"))
def test_tls_finished_mac_positive(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    mechanism: ck.CKM,
    role: str,
    direction: str,
) -> None:
    """Check the standard TLS 1.2 Finished PRF on a fixed public offline transcript."""
    s = disposable_objects.session
    sign = direction == "sign"
    operation = "C_Sign" if sign else "C_Verify"
    init = "C_SignInit" if sign else "C_VerifyInit"
    data = _TLS_FINISHED_TRANSCRIPT
    obs = CryptoObservation(
        operation=operation,
        mechanism=mechanism,
        parameters={
            "digest_name": "sha256",
            "key_bits": 8 * len(_TLS_EXPORTER_FIXTURE),
            "key_usage": direction,
            "key_encoding": "generic-secret",
            "mode": f"{role}-finished",
            "message_length": len(data),
            "signature_length": _TLS_FINISHED_WIDTH,
            "input_form": "host_digest",
            "mechanism_parameters": "explicit",
            "check_method": "independent_implementation",
        },
        oracle_id="rfc5246-tls12-finished-p-hash-sha256",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        init,
        operation,
        check_flag=True,
    )
    params = mech_tls_mac(
        mechanism, ck.CKM_SHA256, _TLS_FINISHED_WIDTH, 1 if role == "server" else 2
    )
    seed = f"{role} finished".encode("ascii") + data
    expected = _tls12_first_block(_TLS_EXPORTER_FIXTURE, seed)[:_TLS_FINISHED_WIDTH]

    def create() -> int:
        return import_secret_key(
            s.raw,
            s.sh,
            ck.CKK_GENERIC_SECRET,
            _TLS_EXPORTER_FIXTURE,
            {**_OWNED, (ck.CKA_SIGN if sign else ck.CKA_VERIFY): True},
        )

    def compare(actual: bytes) -> None:
        if not hmac.compare_digest(actual, expected):
            raise InvalidSignature

    if sign:
        sign_and_check(disposable_objects, obs, create, params, data, len(expected), compare)
    else:
        verify_positive(disposable_objects, obs, create, params, data, expected)
