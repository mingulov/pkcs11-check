"""Standard derivations measured through their new session key's public effect."""

import hashlib

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_hkdf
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
    try:
        key = objects.add(
            lambda: derive_key(
                raw,
                sh,
                base,
                obs.mechanism,
                {**_AES_EFFECT, ck.CKA_VALUE_LEN: _AES_BYTES},
                mech_param=params,
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_DeriveKey"):
            raise
        return
    measure_produced_aes_effect(objects, obs, key, expected_key)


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
        # of BLAKE2b-512. PKCS#11 then selects a prefix for the AES target.
        if digest.startswith("blake2b-"):
            digest_size = int(digest.removeprefix("blake2b-")) // 8
            full = hashlib.blake2b(_PUBLIC_IKM, digest_size=digest_size).digest()
        else:
            full = hashlib.new(digest, _PUBLIC_IKM).digest()
        reference = full[:_AES_BYTES]
    except ValueError:
        obs.not_attempted("host_oracle_unavailable")
    _measure_derivation(disposable_objects, obs, reference)
