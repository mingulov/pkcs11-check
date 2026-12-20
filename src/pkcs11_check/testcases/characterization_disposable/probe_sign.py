"""Provider-signed public messages checked by an independent host verifier."""

import hashlib
from collections.abc import Callable
from typing import Literal

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, padding, rsa, utils

from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_eddsa, mech_pss, mech_sign_context
from pkcs11_check.raw.recipes import (
    create_object,
    import_ec_private_key,
    import_rsa_private_key,
    sign_single,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_PRIVATE,
    CKA_SEED,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKG_MGF1_SHA256,
    CKK_EC,
    CKK_EC_EDWARDS,
    CKK_ML_DSA,
    CKM_ECDSA,
    CKM_ECDSA_SHA3_256,
    CKM_EDDSA,
    CKM_ML_DSA,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS_PSS,
    CKO_PRIVATE_KEY,
    CKP_ML_DSA_65,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)

_MESSAGE = b"pkcs11-check positive public signing workflow v1"
_SIGN_ONLY = {
    CKA_TOKEN: False,
    CKA_PRIVATE: False,
    CKA_SENSITIVE: True,
    CKA_EXTRACTABLE: False,
    CKA_SIGN: True,
}
_MLDSA_CONTEXT = b"pkcs11-check-public-mldsa65"
_MLDSA65_SIGNATURE_BYTES = 3309
_FORM = ("provider_message", "host_digest")


def sign_and_check(
    objects: OwnedObjects,
    obs: CryptoObservation,
    create: Callable[[], int],
    packed: PackedMechanism,
    data: bytes,
    expected_size: int,
    verify_externally: Callable[[bytes], None],
) -> None:
    """Apply the external oracle; a native CKR_OK alone is not a verified signature."""
    s = objects.session
    obj = obs.import_handle(objects, create)
    try:
        actual = sign_single(
            s.raw,
            s.sh,
            obj,
            obs.mechanism,
            data,
            mech_param=packed,
            output_size_hint=expected_size,
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), exc.operation or "C_SignInit"):
            raise
        return

    if len(actual) != expected_size:
        obs.complete(comparison="mismatch")
        return
    try:
        verify_externally(actual)
    except InvalidSignature:
        obs.complete(comparison="mismatch")
    else:
        obs.complete(comparison="match")


@pytest.mark.parametrize("form", _FORM)
def test_rsa_pss_sign_checked_by_host(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    form: Literal["provider_message", "host_digest"],
) -> None:
    s = disposable_objects.session
    raw_form = form == "host_digest"
    mech = CKM_RSA_PKCS_PSS if raw_form else CKM_SHA256_RSA_PKCS_PSS
    data = hashlib.sha256(_MESSAGE).digest() if raw_form else _MESSAGE
    obs = CryptoObservation(
        operation="C_Sign",
        mechanism=mech,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": 2048,
            "key_usage": "sign",
            "message_length": len(data),
            "signature_length": 256,
            "digest_name": "sha256",
            "mgf_hash": "sha256",
            "salt_length": 32,
            "input_form": form,
            "output_buffer": "single_known_capacity",
        },
        oracle_id="host-external-verify-rsa2048-sha256-mgf1sha256-salt32",
        import_key_encoding="rsa-crt-integers",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(s)
    try:
        host_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    public_key = host_key.public_key()
    private = host_key.private_numbers()

    def create() -> int:
        return import_rsa_private_key(
            s.raw,
            s.sh,
            n=private.public_numbers.n.to_bytes(256, "big"),
            e=private.public_numbers.e.to_bytes(3, "big"),
            d=private.d.to_bytes(256, "big"),
            p=private.p.to_bytes(128, "big"),
            q=private.q.to_bytes(128, "big"),
            dmp1=private.dmp1.to_bytes(128, "big"),
            dmq1=private.dmq1.to_bytes(128, "big"),
            iqmp=private.iqmp.to_bytes(128, "big"),
            attrs=_SIGN_ONLY,
        )

    def verify(signature: bytes) -> None:
        pad = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        public_key.verify(signature, _MESSAGE, pad, hashes.SHA256())

    sign_and_check(
        disposable_objects,
        obs,
        create,
        mech_pss(mech, hash_mech=CKM_SHA256, mgf=CKG_MGF1_SHA256, salt_len=32),
        data,
        256,
        verify,
    )


@pytest.mark.parametrize("form", _FORM)
def test_ecdsa_p256_sha3_sign_checked_by_host(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    form: Literal["provider_message", "host_digest"],
) -> None:
    s = disposable_objects.session
    raw_form = form == "host_digest"
    mech = CKM_ECDSA if raw_form else CKM_ECDSA_SHA3_256
    data = hashlib.sha3_256(_MESSAGE).digest() if raw_form else _MESSAGE
    obs = CryptoObservation(
        operation="C_Sign",
        mechanism=mech,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": 256,
            "key_usage": "sign",
            "message_length": len(data),
            "signature_length": 64,
            "curve": "P-256",
            "digest_name": "sha3_256",
            "input_form": form,
            "output_buffer": "single_known_capacity",
        },
        oracle_id="host-external-verify-ecdsa-p256-sha3_256",
        import_key_encoding="ec-private-scalar-oid",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(s)
    try:
        host_key = ec.generate_private_key(ec.SECP256R1())
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    public = host_key.public_key()

    def create() -> int:
        return import_ec_private_key(
            s.raw,
            s.sh,
            ec_params=bytes.fromhex("06082a8648ce3d030107"),
            value=host_key.private_numbers().private_value.to_bytes(32, "big"),
            key_type=int(CKK_EC),
            attrs=_SIGN_ONLY,
        )

    def verify(signature: bytes) -> None:
        wire = utils.encode_dss_signature(
            int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        )
        public.verify(wire, _MESSAGE, ec.ECDSA(hashes.SHA3_256()))

    sign_and_check(disposable_objects, obs, create, mech_simple(mech), data, 64, verify)


@pytest.mark.parametrize("curve", ("Ed25519", "Ed448"))
def test_eddsa_sign_checked_by_host(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    curve: Literal["Ed25519", "Ed448"],
) -> None:
    s = disposable_objects.session
    ed255 = curve == "Ed25519"
    size = 64 if ed255 else 114
    oid = bytes.fromhex("06032b6570" if ed255 else "06032b6571")
    obs = CryptoObservation(
        operation="C_Sign",
        mechanism=CKM_EDDSA,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": 255 if ed255 else 448,
            "key_usage": "sign",
            "message_length": len(_MESSAGE),
            "signature_length": size,
            "curve": curve,
            "context_length": 0,
            "mechanism_parameters": "explicit",
            "input_form": "provider_message",
            "output_buffer": "single_known_capacity",
        },
        oracle_id=f"host-external-verify-{curve.lower()}",
        import_key_encoding="edwards-private-seed-oid",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(s)
    try:
        key_class = ed25519.Ed25519PrivateKey if ed255 else ed448.Ed448PrivateKey
        host_key = key_class.generate()
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    public = host_key.public_key()

    def create() -> int:
        return import_ec_private_key(
            s.raw,
            s.sh,
            ec_params=oid,
            value=host_key.private_bytes_raw(),
            key_type=int(CKK_EC_EDWARDS),
            attrs=_SIGN_ONLY,
        )

    sign_and_check(
        disposable_objects,
        obs,
        create,
        mech_eddsa(CKM_EDDSA),
        _MESSAGE,
        size,
        lambda signature: public.verify(signature, _MESSAGE),
    )


def test_mldsa65_sign_with_context_checked_by_host(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    """Check actual pure ML-DSA-65 output, for one explicit public context."""
    s = disposable_objects.session
    obs = CryptoObservation(
        operation="C_Sign",
        mechanism=CKM_ML_DSA,
        parameters={
            "parameter_set": "ML-DSA-65",
            "key_usage": "sign",
            "key_encoding": "mldsa-seed",
            "message_length": len(_MESSAGE),
            "signature_length": _MLDSA65_SIGNATURE_BYTES,
            "context_length": len(_MLDSA_CONTEXT),
            "mechanism_parameters": "explicit",
            "mode": "pure-hedge-preferred",
            "input_form": "provider_message",
            "output_buffer": "single_known_capacity",
        },
        oracle_id="host-external-verify-mldsa65-seed-context",
        record_property=record_property,
        import_key_encoding="mldsa-seed",
    )
    obs.no_operation_if_unadvertised(s)
    try:
        host_key = mldsa.MLDSA65PrivateKey.generate()
        seed = host_key.private_bytes_raw()
        public = host_key.public_key()
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")

    def create() -> int:
        # PKCS#11 v3.2 distinguishes a 32-byte seed from the expanded CKA_VALUE.
        # Measure just this import representation; never try a fallback.
        return create_object(
            s.raw,
            s.sh,
            {
                **{int(attr): value for attr, value in _SIGN_ONLY.items()},
                CKA_CLASS: CKO_PRIVATE_KEY,
                CKA_KEY_TYPE: CKK_ML_DSA,
                CKA_PARAMETER_SET: CKP_ML_DSA_65,
                CKA_SEED: seed,
            },
        )

    sign_and_check(
        disposable_objects,
        obs,
        create,
        mech_sign_context(CKM_ML_DSA, context=_MLDSA_CONTEXT),
        _MESSAGE,
        _MLDSA65_SIGNATURE_BYTES,
        lambda signature: public.verify(signature, _MESSAGE, _MLDSA_CONTEXT),
    )
