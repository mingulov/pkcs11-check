"""Verify fixed signatures supplied at Init on the selected PKCS #11 table."""

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_pss, mech_sign_context
from pkcs11_check.raw.recipes import (
    import_ec_public_key,
    import_pqc_public_key,
    import_rsa_public_key,
    import_secret_key,
)
from pkcs11_check.testcases._eddsa_public_key import der_wrap_eddsa_public_key
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    RecordProperty,
    public_vector_or_skip,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable._message_ops import (
    SignatureForm,
    SignatureShape,
)
from pkcs11_check.testcases.characterization_disposable.probe_message_mac import (
    _VECTORS as _MAC_VECTORS,
)
from pkcs11_check.testcases.characterization_disposable.probe_message_pq import _pure_ml_vector
from pkcs11_check.testcases.characterization_disposable.probe_pq_vectors import (
    _KEYS,
    load_positive_vector,
)
from pkcs11_check.testcases.characterization_disposable.probe_verify import (
    public_vector,
    with_either_point,
)

_VECTORS = {
    "hmac": (ck.CKM_SHA256_HMAC, "hmac-sha256-short"),
    "cmac": (ck.CKM_AES_CMAC, "aes-cmac"),
    "rsa-pkcs": (ck.CKM_SHA256_RSA_PKCS, "rsa2048-rfc7515-a2"),
    "rsa-pss": (ck.CKM_SHA256_RSA_PKCS_PSS, "rsa2048-sha256-mgf-sha256-salt32-msg245"),
    "ecdsa": (ck.CKM_ECDSA_SHA256, "p256-sha256"),
    "ed25519": (ck.CKM_EDDSA, "ed25519-rfc8032-test3"),
    "mldsa": (ck.CKM_ML_DSA, "mldsa65-context"),
    "slhdsa": (ck.CKM_SLH_DSA, "slh-pure-258"),
}
_VERIFY = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_VERIFY: True}


@dataclass(frozen=True)
class _VerificationInput:
    message: bytes
    signature: bytes
    packed: PackedMechanism
    create: Callable[[], int]
    parameters: PublicFields
    #: The public key of an Edwards curve, and how to import it in one of its forms.
    point: tuple[bytes, Callable[[bytes], int]] | None = None


def _mac_input(s: RawSession, vector_id: str) -> _VerificationInput:
    vector = _MAC_VECTORS[vector_id]
    assert vector.answer is not None
    return _VerificationInput(
        vector.data,
        vector.answer,
        mech_simple(vector.mechanism),
        partial(
            import_secret_key,
            s.raw,
            s.sh,
            vector.key_type,
            vector.key,
            {**_VERIFY, ck.CKA_SENSITIVE: True, ck.CKA_EXTRACTABLE: False},
        ),
        {
            "key_type": str(vector.key_type),
            "key_bits": len(vector.key) * 8,
            "key_encoding": "raw-secret-value",
            "tag_bits": len(vector.answer) * 8,
        },
    )


def _classical_input(s: RawSession, mechanism: ck.CKM, vector_id: str) -> _VerificationInput:
    row = public_vector(vector_id)
    params: PublicFields
    create: Callable[[], int]
    packed = mech_simple(mechanism)
    edwards_point = None
    if mechanism in (ck.CKM_SHA256_RSA_PKCS, ck.CKM_SHA256_RSA_PKCS_PSS):
        create = partial(
            import_rsa_public_key,
            s.raw,
            s.sh,
            n=bytes.fromhex(row["n_hex"]),
            e=bytes.fromhex(row["e_hex"]),
            attrs=_VERIFY,
        )
        params = {
            "key_type": "CKK_RSA",
            "key_bits": 2048,
            "key_encoding": "rsa-public-integers",
            "digest_name": "sha256",
        }
        if mechanism == ck.CKM_SHA256_RSA_PKCS_PSS:
            salt = row["salt_length"]
            assert row["digest_name"] == row["mgf_hash"] == "sha256" and salt == 32
            packed = mech_pss(
                mechanism, hash_mech=ck.CKM_SHA256, mgf=ck.CKG_MGF1_SHA256, salt_len=salt
            )
            params.update(mgf_hash="sha256", salt_length=salt)
    else:
        edwards = mechanism == ck.CKM_EDDSA
        point = bytes.fromhex(row["public_hex"])

        def create_point(value: bytes) -> int:
            return import_ec_public_key(
                s.raw,
                s.sh,
                ec_params=encode_named_curve_parameters("Ed25519" if edwards else "P-256"),
                ec_point=value,
                key_type=int(ck.CKK_EC_EDWARDS if edwards else ck.CKK_EC),
                attrs=_VERIFY,
            )

        create = partial(create_point, point if edwards else der_wrap_eddsa_public_key(point))
        edwards_point = (point, create_point) if edwards else None
        params = {
            "key_type": "CKK_EC_EDWARDS" if edwards else "CKK_EC",
            "key_bits": 255 if edwards else 256,
            "key_encoding": "edwards-public-point-oid" if edwards else "ec-public-point-oid",
            "curve": "Ed25519" if edwards else "P-256",
            "point_encoding": "raw" if edwards else "der",
            **({} if edwards else {"digest_name": "sha256"}),
        }
    return _VerificationInput(
        bytes.fromhex(row["message_hex"]),
        bytes.fromhex(row["signature_hex"]),
        packed,
        create,
        params,
        edwards_point,
    )


def _pq_input(s: RawSession, mechanism: ck.CKM, vector_id: str) -> _VerificationInput:
    if mechanism == ck.CKM_ML_DSA:
        vector = _pure_ml_vector(vector_id)
    else:
        vector = load_positive_vector(int(vector_id.removeprefix("slh-pure-")))
    key = _KEYS[vector.parameter_set]
    assert vector.prehash is None and len(vector.signature) == key.signature_width
    return _VerificationInput(
        vector.message,
        vector.signature,
        mech_sign_context(mechanism, context=vector.context)
        if vector.context
        else mech_simple(mechanism),
        partial(
            import_pqc_public_key,
            s.raw,
            s.sh,
            key_type=int(key.key_type),
            value=vector.public,
            parameter_set=int(key.parameter),
            attrs=_VERIFY,
        ),
        {
            "parameter_set": vector.parameter_set,
            "key_type": str(key.key_type),
            "key_encoding": "pq-raw-public-value",
            "context_length": len(vector.context),
        },
    )


@pytest.mark.parametrize("shape", ("single", "multipart"))
@pytest.mark.parametrize("recipe", tuple(_VECTORS))
def test_public_verify_signature_forms(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    recipe: str,
    shape: SignatureShape,
) -> None:
    s = disposable_objects.session
    mechanism, vector_id = _VECTORS[recipe]
    form = SignatureForm("verify", shape, signature_at_init=True)
    if recipe in ("hmac", "cmac"):
        load = partial(_mac_input, s, vector_id)
    elif recipe in ("mldsa", "slhdsa"):
        load = partial(_pq_input, s, mechanism, vector_id)
    else:
        load = partial(_classical_input, s, mechanism, vector_id)
    vector = public_vector_or_skip(load, record_property, form.operation, mechanism, shape)
    split = len(vector.message) // 2
    parts = (
        (vector.message,) if shape == "single" else (vector.message[:split], vector.message[split:])
    )
    obs = CryptoObservation(
        form.operation,
        mechanism,
        {
            **vector.parameters,
            "check_method": "known_answer",
            "fixture": vector_id,
            "key_usage": "verify",
            "input_form": "signature_at_init",
            "mechanism_parameters": "explicit" if vector.packed.ck.pParameter else "null",
            "message_length": len(vector.message),
            "chunk_lengths": [len(part) for part in parts],
            "signature_length": len(vector.signature),
        },
        f"fixed-positive-{vector_id}",
        record_property,
        call_shape=shape,
    )

    def verify(shown: CryptoObservation, create: Callable[[], int]) -> None:
        form.verify_checked(
            disposable_objects, shown, create, vector.packed, parts, vector.signature
        )

    if vector.point is None:
        verify(obs, vector.create)
    else:
        point, create_point = vector.point
        with_either_point(obs, create_point, point, verify)
