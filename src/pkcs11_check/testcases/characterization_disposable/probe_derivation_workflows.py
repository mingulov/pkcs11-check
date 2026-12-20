"""Standard derivations measured through their new session key's public effect."""

import ctypes
import hashlib
import hmac
from typing import Literal

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import (
    PackedMechanism,
    _mech_struct,
    _pack_bytes,
    mech_hkdf,
    mech_string_data,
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

_PUBLIC_IKM = bytes(range(32))
_AES_BYTES = 16
# RFC 5869 SHA-256, with a full-width 32-byte IKM as required for PKCS #11
# CKK_GENERIC_SECRET. Use the first 16 bytes of the independent reference in
# the ordinary HKDF_DATA example, without importing that test's fixtures.
_HKDF_SALT = bytes(range(13))
_HKDF_INFO = bytes(range(0xF0, 0xFA))
_HKDF_AES_KEY = bytes.fromhex("194109eabd17e0cb6c156d2bcbb8e54f")


def _measure_derivation(
    objects: OwnedObjects,
    obs: CryptoObservation,
    expected_key: bytes,
    *,
    params: PackedMechanism | None = None,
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
        lambda: import_secret_key(
            raw, sh, ck.CKK_GENERIC_SECRET, _PUBLIC_IKM, {**_OWNED, ck.CKA_DERIVE: True}
        ),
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


def test_hkdf_derive_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=ck.CKM_HKDF_DERIVE,
        parameters={
            "key_bits": 8 * len(_PUBLIC_IKM),
            "target_key_bits": 8 * _AES_BYTES,
            "key_usage": "derive",
            "key_encoding": "generic-secret",
            "digest_name": "sha256",
            "mode": "extract-expand",
            "input_form": "ikm-salt-data-info",
            "salt_length": len(_HKDF_SALT),
            "context_length": len(_HKDF_INFO),
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id="rfc5869-sha256-pkcs11-full-width-ikm-aes128-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    params = mech_hkdf(
        ck.CKM_HKDF_DERIVE, hash_mech=ck.CKM_SHA256, salt=_HKDF_SALT, info=_HKDF_INFO
    )
    _measure_derivation(disposable_objects, obs, _HKDF_AES_KEY, params=params)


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
