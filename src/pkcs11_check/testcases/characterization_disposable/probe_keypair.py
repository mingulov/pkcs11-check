"""Use a fresh provider-generated EC key with an independent public verifier."""

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from pkcs11_check.raw.der import decode_ec_point, ecdsa_sig_p1363_to_der
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import _two_call_output, gen_ec_keypair, read_attributes, to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_EC_POINT,
    CKA_EXTRACTABLE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDSA,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    delivery_unproved,
    refusal_for,
    sentinel_without_ckr,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._attribute_observation import (
    clean_refusal_ckr,
    describe_delivery_failure,
    profile_attr_is_delivered,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)

_MESSAGE = b"pkcs11-check public generated EC key witness"
_OWNED_SESSION = {CKA_TOKEN: False, CKA_PRIVATE: False}
_CURVES = {
    "P-256": (ec.SECP256R1(), hashes.SHA256()),
    "P-384": (ec.SECP384R1(), hashes.SHA384()),
}


@pytest.mark.parametrize("curve_name", tuple(_CURVES))
def test_generated_ec_keypair_signs_under_its_own_public_key(
    disposable_objects: OwnedObjects, record_property: RecordProperty, curve_name: str
) -> None:
    s = disposable_objects.session
    curve, hash_algorithm = _CURVES[curve_name]
    width = (curve.key_size + 7) // 8
    obs = CryptoObservation(
        operation="C_GenerateKeyPair",
        mechanism=CKM_EC_KEY_PAIR_GEN,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": curve.key_size,
            "key_usage": "sign-verify",
            "curve": curve_name,
            "key_encoding": "ec-named-curve-oid",
            "point_encoding": "der",
            "message_length": hash_algorithm.digest_size,
            "signature_length": 2 * width,
            "digest_name": hash_algorithm.name,
            "effect": "host-ecdsa-verify",
        },
        oracle_id=f"host-ecdsa-verifies-generated-{curve_name}",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_mechanism(s, CKM_ECDSA)
    try:
        # Check the host curve prerequisite before generating a provider key.
        ec.derive_private_key(1, curve)
        host_digest = hashes.Hash(hash_algorithm)
        host_digest.update(_MESSAGE)
        digest = host_digest.finalize()
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")

    try:
        pub, priv = disposable_objects.add_pair(
            lambda: gen_ec_keypair(
                s.raw,
                s.sh,
                encode_named_curve_parameters(curve.name),
                public_attrs=_OWNED_SESSION,
                private_attrs={**_OWNED_SESSION, CKA_SENSITIVE: True, CKA_EXTRACTABLE: False},
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(
            int(exc.rv), "C_GenerateKeyPair", extra_rejections=(int(CKR_CURVE_NOT_SUPPORTED),)
        ):
            raise
        return

    try:
        delivered = read_attributes(s.raw, s.sh, pub, [CKA_EC_POINT], verify_delivery=True)
        if not profile_attr_is_delivered(delivered, CKA_EC_POINT):
            rows = [
                (
                    CKA_EC_POINT,
                    refusal_for(delivered, CKA_EC_POINT),
                    delivery_unproved(delivered, CKA_EC_POINT),
                    sentinel_without_ckr(delivered, CKA_EC_POINT),
                )
            ]
            refused = clean_refusal_ckr(rows)
            if refused is not None and obs.refusal_if_measured(
                refused,
                "C_GetAttributeValue",
                facts={"completed_steps": 1},
                extra_rejections=(int(CKR_ATTRIBUTE_TYPE_INVALID), int(CKR_ATTRIBUTE_SENSITIVE)),
            ):
                return
            raise RuntimeError(
                "Could not obtain the fresh public EC point for verification "
                f"({describe_delivery_failure(rows)})"
            )
        point = attr_or_record(
            delivered,
            CKA_EC_POINT,
            label="fresh public EC point",
            inherit_mechanism=False,
            strict_delivery=True,
        )
        if point is MISSING_ATTRIBUTE:
            raise RuntimeError("Could not obtain the fresh public EC point for verification")
        if not isinstance(point, bytes):
            raise RuntimeError("Could not obtain the fresh public EC point for verification")
    except CkrAssertionError as exc:
        obs.effect_error(exc, "C_GetAttributeValue", 1)
        return
    except RuntimeError:
        obs.complete(comparison="not_applicable", facts={"completed_steps": 1})
        raise

    try:
        public = ec.EllipticCurvePublicKey.from_encoded_point(curve, decode_ec_point(point))
    except ValueError:
        obs.complete(
            comparison="mismatch", stage="C_GetAttributeValue", facts={"completed_steps": 2}
        )
        return
    packed = mech_simple(CKM_ECDSA)
    try:
        expect_rv(s.raw.C_SignInit(s.sh, packed.byref(), priv), CKR_OK, operation="C_SignInit")
        signature = _two_call_output(
            s.raw, "C_Sign", s.sh, to_ubyte_buf(digest), len(digest), output_size_hint=width * 2
        )
    except CkrAssertionError as exc:
        obs.effect_error(exc, exc.operation or "C_SignInit", 2)
        return

    match = len(signature) == 2 * width
    if match:
        try:
            public.verify(
                ecdsa_sig_p1363_to_der(signature),
                digest,
                ec.ECDSA(utils.Prehashed(hash_algorithm)),
            )
        except InvalidSignature:
            match = False
    obs.complete(
        comparison="match" if match else "mismatch",
        stage="C_Sign",
        facts={"completed_steps": 3, "effect_mechanism_id": int(CKM_ECDSA)},
    )
