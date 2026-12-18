"""FIPS 202 SHAKE through PKCS#11 key derivation, not the digest API."""

import hashlib

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import _two_call_output, derive_key, import_secret_key, to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_AES_ECB,
    CKM_SHAKE_128_KEY_DERIVATION,
    CKM_SHAKE_256_KEY_DERIVATION,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)

_PUBLIC_INPUT = bytes(range(32))
_PUBLIC_BLOCK = bytes(range(16))
_OWNED_SECRET = {
    CKA_TOKEN: False,
    CKA_PRIVATE: False,
    CKA_SENSITIVE: True,
    CKA_EXTRACTABLE: False,
}
_SHAPES = {
    "shake128": (CKM_SHAKE_128_KEY_DERIVATION, hashlib.shake_128),
    "shake256": (CKM_SHAKE_256_KEY_DERIVATION, hashlib.shake_256),
}


@pytest.mark.parametrize("shake", tuple(_SHAPES))
@pytest.mark.parametrize("key_bytes", (16, 32), ids=("aes128", "aes256"))
def test_shake_derivation_with_independent_aes_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty, shake: str, key_bytes: int
) -> None:
    """Compare two standard XOF output lengths without reading a key's value.

    PKCS#11 v3.1 §6.32.2 exposes FIPS 202 SHAKE as a key derivation. Its
    parameterless call receives an exact output key type and length through
    the template. Only the deterministic observable AES effect is compared.
    """
    session = disposable_objects.session
    mechanism, host_expand = _SHAPES[shake]
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "key_bits": 8 * len(_PUBLIC_INPUT),
            "key_usage": "derive",
            "key_encoding": "generic-secret",
            "target_key_bits": 8 * key_bytes,
            "digest_name": shake,
            "mechanism_parameters": "null",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id=f"host-fips202-{shake}-aes{key_bytes * 8}-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(session)
    if not session.has_mechanism("CKM_AES_ECB"):
        pytest.skip("CKM_AES_ECB not advertised; SHAKE effect not attempted")
    key_bytes_host = host_expand(_PUBLIC_INPUT).digest(key_bytes)
    # Independent one-block oracle over public deterministic input.
    encryptor = Cipher(algorithms.AES(key_bytes_host), modes.ECB()).encryptor()  # nosec B305
    expected = encryptor.update(_PUBLIC_BLOCK) + encryptor.finalize()
    base = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            session.raw,
            session.sh,
            CKK_GENERIC_SECRET,
            _PUBLIC_INPUT,
            {**_OWNED_SECRET, CKA_DERIVE: True},
        ),
    )
    try:
        derived = disposable_objects.add(
            lambda: derive_key(
                session.raw,
                session.sh,
                base,
                mechanism,
                {
                    **_OWNED_SECRET,
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_VALUE_LEN: key_bytes,
                    CKA_ENCRYPT: True,
                },
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_DeriveKey"):
            raise
        return

    packed = mech_simple(CKM_AES_ECB)
    try:
        expect_rv(
            session.raw.C_EncryptInit(session.sh, packed.byref(), derived),
            CKR_OK,
            operation="C_EncryptInit",
        )
        actual = _two_call_output(
            session.raw,
            "C_Encrypt",
            session.sh,
            to_ubyte_buf(_PUBLIC_BLOCK),
            len(_PUBLIC_BLOCK),
            output_size_hint=len(expected),
        )
    except CkrAssertionError:
        # Retain what returned successfully; an inconclusive effect does not
        # change the earlier derive CKR nor imply that a KAT comparison passed.
        obs.complete(comparison="not_applicable", facts={"completed_steps": 1})
        raise
    obs.complete(
        comparison="match" if actual == expected else "mismatch",
        facts={"completed_steps": 2},
        stage="C_Encrypt",
    )
