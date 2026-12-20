"""Classical signatures on fixed public messages in four PKCS #11 call forms."""

import hmac
from functools import partial

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_pss
from pkcs11_check.raw.recipes import (
    import_ec_private_key,
    import_ec_public_key,
    import_rsa_public_key,
)
from pkcs11_check.testcases._eddsa_public_key import der_wrap_eddsa_public_key
from pkcs11_check.testcases.characterization._measure import RecordProperty, public_vector_or_skip
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable._message_ops import (
    SignatureDirection,
    SignatureForm,
    SignatureShape,
)
from pkcs11_check.testcases.characterization_disposable.probe_rsa import import_key, new_key
from pkcs11_check.testcases.characterization_disposable.probe_verify import public_vector

_RECIPES = {
    "rsa-pkcs-sha256": (ck.CKM_SHA256_RSA_PKCS, "rsa2048-rfc7515-a2"),
    "rsa-pss-sha256": (ck.CKM_SHA256_RSA_PKCS_PSS, "rsa2048-sha256-mgf-sha256-salt32-msg245"),
    "ecdsa-sha256": (ck.CKM_ECDSA_SHA256, "p256-sha256"),
}
_SHA256 = hashes.SHA256()
_PSS_SALT_BYTES = 32
_P256_OID = encode_named_curve_parameters("secp256r1")
_VERIFY = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_VERIFY: True}
_SIGN = {
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
    ck.CKA_SIGN: True,
    ck.CKA_SENSITIVE: True,
    ck.CKA_EXTRACTABLE: False,
}


def _sign_rsa(
    objects: OwnedObjects,
    obs: CryptoObservation,
    form: SignatureForm,
    packed: PackedMechanism,
    message: bytes,
    parts: tuple[bytes, ...],
    width: int,
) -> None:
    pss = obs.mechanism == ck.CKM_SHA256_RSA_PKCS_PSS
    pad = (
        padding.PSS(mgf=padding.MGF1(_SHA256), salt_length=_PSS_SALT_BYTES)
        if pss
        else padding.PKCS1v15()
    )
    verifier: rsa.RSAPublicKey | None = None
    expected: bytes | None = None

    def create() -> int:
        nonlocal verifier, expected
        # Prepare the host control only after the driver checks the selected
        # mechanism and slots. Each case owns a fresh signing key.
        try:
            key = new_key()
            verifier = key.public_key()
            expected = key.sign(message, pad, _SHA256)
            verifier.verify(expected, message, pad, _SHA256)
        except UnsupportedAlgorithm:
            return obs.not_attempted("host_oracle_unavailable")
        return import_key(objects.session, key, ck.CKA_SIGN)

    def check(signature: bytes) -> bool:
        assert verifier is not None and expected is not None
        if len(signature) != width:
            return False
        if not pss:
            return hmac.compare_digest(signature, expected)
        try:
            verifier.verify(signature, message, pad, _SHA256)
        except InvalidSignature:
            return False
        return True

    form.sign_checked(objects, obs, create, packed, parts, width, check)


def _sign_ecdsa(
    objects: OwnedObjects,
    obs: CryptoObservation,
    form: SignatureForm,
    packed: PackedMechanism,
    message: bytes,
    parts: tuple[bytes, ...],
) -> None:
    algorithm = ec.ECDSA(_SHA256)
    verifier: ec.EllipticCurvePublicKey | None = None
    s = objects.session

    def create() -> int:
        nonlocal verifier
        try:
            key = ec.generate_private_key(ec.SECP256R1())
            verifier = key.public_key()
            verifier.verify(key.sign(message, algorithm), message, algorithm)
        except UnsupportedAlgorithm:
            return obs.not_attempted("host_oracle_unavailable")
        return import_ec_private_key(
            s.raw,
            s.sh,
            ec_params=_P256_OID,
            value=key.private_numbers().private_value.to_bytes(32, "big"),
            attrs=_SIGN,
        )

    def check(signature: bytes) -> bool:
        assert verifier is not None
        if len(signature) != 64:
            return False
        # PKCS #11 supplies two unsigned fixed-width integers. The host
        # verifier accepts DER, so translate the representation only.
        der = utils.encode_dss_signature(
            int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        )
        try:
            verifier.verify(der, message, algorithm)
        except InvalidSignature:
            return False
        return True

    form.sign_checked(objects, obs, create, packed, parts, 64, check)


@pytest.mark.parametrize("direction", ("sign", "verify"))
@pytest.mark.parametrize("shape", ("single", "multipart", "message", "message_multipart"))
@pytest.mark.parametrize("recipe", tuple(_RECIPES))
def test_signature_call_forms(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    recipe: str,
    shape: SignatureShape,
    direction: SignatureDirection,
) -> None:
    mechanism, vector_id = _RECIPES[recipe]
    form = SignatureForm(direction, shape)
    row = public_vector_or_skip(
        partial(public_vector, vector_id), record_property, form.operation, mechanism, shape
    )
    message = bytes.fromhex(row["message_hex"])
    signature = bytes.fromhex(row["signature_hex"])
    split = len(message) // 2
    parts = (
        (message[:split], message[split:])
        if shape in ("multipart", "message_multipart")
        else (message,)
    )
    ecdsa = mechanism == ck.CKM_ECDSA_SHA256
    pss = mechanism == ck.CKM_SHA256_RSA_PKCS_PSS
    sign = direction == "sign"
    width = 64 if ecdsa else 256
    packed = (
        mech_pss(
            mechanism, hash_mech=ck.CKM_SHA256, mgf=ck.CKG_MGF1_SHA256, salt_len=_PSS_SALT_BYTES
        )
        if pss
        else mech_simple(mechanism)
    )
    obs = CryptoObservation(
        form.operation,
        mechanism,
        {
            "check_method": "independent_implementation" if sign else "known_answer",
            "key_bits": 256 if ecdsa else 2048,
            "key_type": "CKK_EC" if ecdsa else "CKK_RSA",
            "key_usage": direction,
            "message_length": len(message),
            "input_length": len(message),
            "chunk_lengths": [len(part) for part in parts],
            "signature_length": width,
            "input_form": "provider_message",
            "digest_name": "sha256",
            "mechanism_parameters": "explicit" if pss else "null",
            "output_buffer": "single_known_capacity" if sign else "external_signature",
            **({"output_capacity": width} if sign else {}),
            **({"mgf_hash": "sha256", "salt_length": _PSS_SALT_BYTES} if pss else {}),
            **({"curve": "P-256"} if ecdsa else {}),
            **({"point_encoding": "der"} if ecdsa and not sign else {}),
        },
        f"host-signature-{vector_id}" if sign else f"fixed-positive-{vector_id}",
        record_property,
        call_shape=shape,
        import_key_encoding=(
            ("ec-private-scalar-oid" if sign else "ec-public-point-oid")
            if ecdsa
            else ("rsa-crt-integers" if sign else "rsa-public-integers")
        ),
    )
    if sign:
        if ecdsa:
            _sign_ecdsa(disposable_objects, obs, form, packed, message, parts)
        else:
            _sign_rsa(disposable_objects, obs, form, packed, message, parts, width)
        return

    s = disposable_objects.session
    assert len(signature) == width
    if ecdsa:
        create = partial(
            import_ec_public_key,
            s.raw,
            s.sh,
            ec_params=_P256_OID,
            ec_point=der_wrap_eddsa_public_key(bytes.fromhex(row["public_hex"])),
            attrs=_VERIFY,
        )
    else:
        create = partial(
            import_rsa_public_key,
            s.raw,
            s.sh,
            n=bytes.fromhex(row["n_hex"]),
            e=bytes.fromhex(row["e_hex"]),
            attrs=_VERIFY,
        )
    form.verify_checked(disposable_objects, obs, create, packed, parts, signature)
