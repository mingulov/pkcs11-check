"""Bounded ML-DSA and SLH-DSA message interoperability controls."""

from functools import partial

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_sign_context
from pkcs11_check.raw.recipes import create_object, import_pqc_public_key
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
    OwnedSignatureKey,
    SignatureForm,
    SignatureShape,
)
from pkcs11_check.testcases.characterization_disposable.probe_pq import (
    _DSA_HOST,
    _SIGNATURES,
    MESSAGE,
    _generate,
    _read_public,
    _require,
    _verify,
)
from pkcs11_check.testcases.characterization_disposable.probe_pq_vectors import (
    _KEYS,
    PublicVector,
    load_positive_vector,
)
from pkcs11_check.testcases.characterization_disposable.probe_verify import public_vector

_FORMS = ("single", "multipart", "message", "message_multipart")
_PURE_VERIFY_FORMS = ("single", "message")
_ML_VECTORS = ("mldsa44-empty", "mldsa65-empty", "mldsa65-context", "mldsa87-empty")
_SLH_VECTORS = (258, 33, 98, 120, 148, 309, 405)
_SLH_SIGN = ("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")
_VERIFY = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_VERIFY: True}


def _pure_ml_vector(vector_id: str) -> PublicVector:
    row = public_vector(vector_id)
    return PublicVector(
        row["parameter_set"],
        None,
        bytes.fromhex(row["public_hex"]),
        bytes.fromhex(row["message_hex"]),
        bytes.fromhex(row["context_hex"]),
        bytes.fromhex(row["signature_hex"]),
    )


# Pure Verify takes the complete message in classic and one-shot message calls.
# For the advertised Begin/Next verification path use named Hash variants,
# which specify multipart verification without needing the signature at Init.
_VERIFY_VECTORS = {
    **{vector: (ck.CKM_ML_DSA, None, partial(_pure_ml_vector, vector)) for vector in _ML_VECTORS},
    **{
        f"slh-pure-{vector}": (ck.CKM_SLH_DSA, None, partial(load_positive_vector, vector))
        for vector in _SLH_VECTORS
    },
    "ml-sha256-82": (
        ck.CKM_HASH_ML_DSA_SHA256,
        "SHA2-256",
        partial(load_positive_vector, 82, "ml"),
    ),
    "slh-sha3-256-271": (
        ck.CKM_HASH_SLH_DSA_SHA3_256,
        "SHA3-256",
        partial(load_positive_vector, 271),
    ),
}


def _parts(shape: SignatureShape, message: bytes) -> tuple[bytes, ...]:
    if shape in ("single", "message"):
        return (message,)
    split = len(message) // 2
    return (message[:split], message[split:])


def _pack(mechanism: ck.CKM, context: bytes) -> PackedMechanism:
    return mech_sign_context(mechanism, context=context) if context else mech_simple(mechanism)


def _pair_observation(parameter_set: str, record_property: RecordProperty) -> CryptoObservation:
    recipe = _SIGNATURES[parameter_set]
    return CryptoObservation(
        "C_GenerateKeyPair",
        recipe.generator,
        {
            "parameter_set": parameter_set,
            "key_type": str(recipe.key_type),
            "key_usage": "sign-verify",
        },
        "owned-pq-signature-keypair",
        record_property,
    )


def _parameters(
    parameter_set: str, parts: tuple[bytes, ...], context: bytes, *, sign: bool
) -> PublicFields:
    key = _KEYS[parameter_set]
    length = sum(map(len, parts))
    return {
        "parameter_set": parameter_set,
        "key_type": str(key.key_type),
        "key_usage": "sign" if sign else "verify",
        "message_length": length,
        "input_length": length,
        "chunk_lengths": list(map(len, parts)),
        "context_length": len(context),
        "mechanism_parameters": "explicit" if context else "null",
        "input_form": "provider_message",
        "signature_length": key.signature_width,
        **(
            {"output_capacity": key.signature_width, "output_buffer": "single_known_capacity"}
            if sign
            else {}
        ),
    }


@pytest.mark.parametrize("shape", _FORMS)
@pytest.mark.parametrize("vector_id", _ML_VECTORS)
def test_mldsa_sign_call_forms(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    vector_id: str,
    shape: SignatureShape,
) -> None:
    form = SignatureForm("sign", shape)
    vector = public_vector_or_skip(
        partial(_pure_ml_vector, vector_id), record_property, form.operation, ck.CKM_ML_DSA, shape
    )
    parts = _parts(shape, vector.message)
    key = _KEYS[vector.parameter_set]
    obs = CryptoObservation(
        form.operation,
        ck.CKM_ML_DSA,
        {
            **_parameters(vector.parameter_set, parts, vector.context, sign=True),
            "check_method": "independent_implementation",
            "mode": "pure-hedge-preferred",
            "fixture": vector_id,
        },
        f"host-verifies-{vector_id}-seed-signature",
        record_property,
        call_shape=shape,
        import_key_encoding="mldsa-seed",
    )
    verifier: mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey | None = None
    s = disposable_objects.session

    def create() -> int:
        nonlocal verifier
        try:
            host_key = _DSA_HOST[vector.parameter_set][0].generate()
            verifier = host_key.public_key()
            verifier.verify(
                host_key.sign(vector.message, vector.context), vector.message, vector.context
            )
        except UnsupportedAlgorithm:
            return obs.not_attempted("host_oracle_unavailable")
        return create_object(
            s.raw,
            s.sh,
            {
                ck.CKA_CLASS: ck.CKO_PRIVATE_KEY,
                ck.CKA_KEY_TYPE: ck.CKK_ML_DSA,
                ck.CKA_PARAMETER_SET: key.parameter,
                ck.CKA_SEED: host_key.private_bytes_raw(),
                ck.CKA_TOKEN: False,
                ck.CKA_PRIVATE: False,
                ck.CKA_SIGN: True,
                ck.CKA_SENSITIVE: True,
                ck.CKA_EXTRACTABLE: False,
            },
        )

    def check(actual: bytes) -> bool:
        assert verifier is not None
        if len(actual) != key.signature_width:
            return False
        try:
            verifier.verify(actual, vector.message, vector.context)
        except InvalidSignature:
            return False
        return True

    def acquire() -> int | None:
        """A generated key, if the module refuses one from its seed alone, as it may."""
        nonlocal verifier
        obs.require_functions(s, "C_CreateObject")
        handle = obs.import_or_refusal(disposable_objects, create)
        if handle is not None:
            return handle
        recipe = _SIGNATURES[vector.parameter_set]
        pair = _generate(
            disposable_objects,
            _pair_observation(vector.parameter_set, record_property),
            recipe.parameter,
            ck.CKA_VERIFY,
            ck.CKA_SIGN,
        )
        if pair is None:
            return None
        _, public_cls, width = _DSA_HOST[vector.parameter_set]
        public = _read_public(disposable_objects, obs, pair[0], width, recipe.generator)
        if public is None:
            return None
        verifier = public_cls.from_public_bytes(public)
        return pair[1]

    form.sign_checked(
        disposable_objects,
        obs,
        OwnedSignatureKey(acquire),
        _pack(ck.CKM_ML_DSA, vector.context),
        parts,
        key.signature_width,
        check,
    )


@pytest.mark.parametrize(
    ("vector_id", "shape"),
    [
        pytest.param(vector, shape, id=f"{vector}-{shape}")
        for vector, (_, prehash, _) in _VERIFY_VECTORS.items()
        for shape in (_PURE_VERIFY_FORMS if prehash is None else _FORMS)
    ],
)
def test_pq_verify_call_forms(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    vector_id: str,
    shape: SignatureShape,
) -> None:
    mechanism, prehash, load = _VERIFY_VECTORS[vector_id]
    form = SignatureForm("verify", shape)
    vector = public_vector_or_skip(load, record_property, form.operation, mechanism, shape)
    key = _KEYS[vector.parameter_set]
    if (
        vector.prehash != prehash
        or len(vector.public) != key.public_width
        or len(vector.signature) != key.signature_width
    ):
        raise RuntimeError("The public PQ fixture does not match the requested signature form.")
    parts = _parts(shape, vector.message)
    obs = CryptoObservation(
        form.operation,
        mechanism,
        {
            **_parameters(vector.parameter_set, parts, vector.context, sign=False),
            "check_method": "known_answer",
            "fixture": vector_id,
            **({"digest_name": prehash} if prehash else {}),
        },
        f"fixed-positive-{vector_id}",
        record_property,
        call_shape=shape,
        import_key_encoding="pq-raw-public-value",
    )
    s = disposable_objects.session
    form.verify_checked(
        disposable_objects,
        obs,
        partial(
            import_pqc_public_key,
            s.raw,
            s.sh,
            key_type=int(key.key_type),
            value=vector.public,
            parameter_set=int(key.parameter),
            attrs=_VERIFY,
        ),
        _pack(mechanism, vector.context),
        parts,
        vector.signature,
    )


@pytest.mark.parametrize("shape", _FORMS)
@pytest.mark.parametrize("parameter_set", _SLH_SIGN)
def test_slhdsa_sign_call_forms(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    parameter_set: str,
    shape: SignatureShape,
) -> None:
    """Measure sign delivery, then a separate one-shot same-provider effect."""
    recipe = _SIGNATURES[parameter_set]
    form = SignatureForm("sign", shape)
    parts = _parts(shape, MESSAGE)
    sign = CryptoObservation(
        form.operation,
        recipe.pure,
        {
            **_parameters(parameter_set, parts, b"", sign=True),
            "check_method": "public_invariant",
            "mode": "pure-hedge-preferred",
            "key_encoding": "generated-session-pair",
        },
        "slhdsa-signature-width",
        record_property,
        call_shape=shape,
    )
    verify = CryptoObservation(
        "C_Verify",
        recipe.pure,
        {
            **_parameters(parameter_set, (MESSAGE,), b"", sign=False),
            "check_method": "same_provider_round_trip",
            "key_encoding": "generated-session-pair",
            "fixture": f"slhdsa-sign-{shape}",
        },
        "same-provider-slhdsa-signature-roundtrip",
        record_property,
    )
    public_key = None

    def acquire() -> int | None:
        nonlocal public_key
        _require(disposable_objects, verify, "C_VerifyInit", "C_Verify")
        pair = _generate(
            disposable_objects,
            _pair_observation(parameter_set, record_property),
            recipe.parameter,
            ck.CKA_VERIFY,
            ck.CKA_SIGN,
        )
        if pair is None:
            return None
        public_key, private_key = pair
        return private_key

    actual = form.sign_checked(
        disposable_objects,
        sign,
        OwnedSignatureKey(acquire),
        mech_simple(recipe.pure),
        parts,
        recipe.width,
        lambda value: len(value) == recipe.width,
    )
    if actual is not None:
        assert public_key is not None
        _verify(disposable_objects, verify, public_key, mech_simple(recipe.pure), MESSAGE, actual)
