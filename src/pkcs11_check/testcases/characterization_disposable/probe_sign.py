"""Provider-signed public messages checked by an independent host verifier."""

import hashlib
from collections.abc import Callable
from typing import Literal

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, padding, rsa, utils

from pkcs11_check.raw import types_std as ck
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
from pkcs11_check.testcases._ed25519ctx import valid_ed25519ctx
from pkcs11_check.testcases.characterization._measure import PublicFields, RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable.probe_classical_roundtrip import (
    capture_fixed_signature,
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
    verify_externally: Callable[[bytes], str | None],
) -> None:
    """Apply the external oracle; a native CKR_OK alone is not a verified signature.

    The oracle returns the effect to record, if more than one signature is right.
    """
    s = objects.session
    obs.require_functions(s, "C_CreateObject", "C_DestroyObject", "C_SignInit", "C_Sign")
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

    delivery: PublicFields = {"returned_length": len(actual)}
    if len(actual) != expected_size:
        obs.complete(comparison="mismatch", facts=delivery)
        return
    try:
        effect = verify_externally(actual)
    except InvalidSignature:
        obs.complete(comparison="mismatch", facts=delivery)
    else:
        if effect is not None:
            delivery["effect"] = effect
        obs.complete(comparison="match", facts=delivery)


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


# Positive controls corresponding to the widths and MGF/salt contrasts of the
# bundled public Verify rows. Keep this catalog independent of those public keys.
_PSS_SIGN_CONTROLS = {
    "rsa2048-sha224-mgf-sha224-salt0": (2048, "sha224", "sha224", 0),
    "rsa2048-sha224-mgf-sha224-salt20": (2048, "sha224", "sha224", 20),
    "rsa2048-sha256-mgf-sha384-salt32": (2048, "sha256", "sha384", 32),
    "rsa3072-sha256-mgf-sha256-salt32": (3072, "sha256", "sha256", 32),
    "rsa4096-sha384-mgf-sha384-salt48": (4096, "sha384", "sha384", 48),
    "rsa4096-sha512-mgf-sha512-salt32": (4096, "sha512", "sha512", 32),
    "rsa4096-sha512-mgf-sha512-salt64": (4096, "sha512", "sha512", 64),
}
_PSS_DIGESTS: dict[str, tuple[hashes.HashAlgorithm, ck.CKM, ck.CKM, ck.CKG]] = {
    "sha224": (hashes.SHA224(), ck.CKM_SHA224, ck.CKM_SHA224_RSA_PKCS_PSS, ck.CKG_MGF1_SHA224),
    "sha256": (hashes.SHA256(), ck.CKM_SHA256, ck.CKM_SHA256_RSA_PKCS_PSS, ck.CKG_MGF1_SHA256),
    "sha384": (hashes.SHA384(), ck.CKM_SHA384, ck.CKM_SHA384_RSA_PKCS_PSS, ck.CKG_MGF1_SHA384),
    "sha512": (hashes.SHA512(), ck.CKM_SHA512, ck.CKM_SHA512_RSA_PKCS_PSS, ck.CKG_MGF1_SHA512),
}


def _new_pss_host_key(bits: int) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


@pytest.mark.parametrize("form", _FORM)
@pytest.mark.parametrize("recipe_id", tuple(_PSS_SIGN_CONTROLS))
def test_rsa_pss_sign_parameter_control(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    recipe_id: str,
    form: Literal["provider_message", "host_digest"],
) -> None:
    """Check actual signatures with the held digest, MGF, salt, and modulus."""
    s = disposable_objects.session
    bits, digest_name, mgf_name, salt_length = _PSS_SIGN_CONTROLS[recipe_id]
    digest, hash_mech, combined, _ = _PSS_DIGESTS[digest_name]
    mgf_digest, _, _, mgf_id = _PSS_DIGESTS[mgf_name]
    width = bits // 8
    raw_form = form == "host_digest"
    mechanism = CKM_RSA_PKCS_PSS if raw_form else combined
    obs = CryptoObservation(
        operation="C_Sign",
        mechanism=mechanism,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": bits,
            "key_usage": "sign",
            "message_length": len(_MESSAGE),
            "input_length": digest.digest_size if raw_form else len(_MESSAGE),
            "signature_length": width,
            "digest_name": digest_name,
            "mgf_hash": mgf_name,
            "salt_length": salt_length,
            "input_form": form,
            "mechanism_parameters": "explicit",
            "output_capacity": width,
            "output_buffer": "single_known_capacity",
        },
        oracle_id=f"host-verify-pss-{recipe_id}",
        import_key_encoding="rsa-crt-integers",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(s, "C_CreateObject", "C_DestroyObject", "C_SignInit", "C_Sign")
    pad = padding.PSS(mgf=padding.MGF1(mgf_digest), salt_length=salt_length)
    try:
        host = _new_pss_host_key(bits)
        public = host.public_key()

        def verify(signature: bytes) -> None:
            public.verify(signature, _MESSAGE, pad, digest)

        verify(host.sign(_MESSAGE, pad, digest))
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    data = _MESSAGE
    if raw_form:
        hasher = hashes.Hash(digest)
        hasher.update(data)
        data = hasher.finalize()
    private = host.private_numbers()
    half = width // 2

    def create() -> int:
        return import_rsa_private_key(
            s.raw,
            s.sh,
            n=private.public_numbers.n.to_bytes(width, "big"),
            e=private.public_numbers.e.to_bytes(3, "big"),
            d=private.d.to_bytes(width, "big"),
            p=private.p.to_bytes(half, "big"),
            q=private.q.to_bytes(half, "big"),
            dmp1=private.dmp1.to_bytes(half, "big"),
            dmq1=private.dmq1.to_bytes(half, "big"),
            iqmp=private.iqmp.to_bytes(half, "big"),
            attrs=_SIGN_ONLY,
        )

    handle = obs.import_handle(disposable_objects, create)
    capture_fixed_signature(
        disposable_objects,
        obs,
        handle,
        mech_pss(mechanism, hash_mech=hash_mech, mgf=mgf_id, salt_len=salt_length),
        data,
        width,
        verify_externally=verify,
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

    def verify(signature: bytes) -> str | None:
        """PKCS #11 3.2 table 73: this parameter selects Ed25519ctx, plain Ed25519 has none."""
        try:
            public.verify(signature, _MESSAGE)
        except InvalidSignature:
            if ed255 and valid_ed25519ctx(public.public_bytes_raw(), _MESSAGE, signature, b""):
                return "signed-as-ed25519ctx"
            raise
        return "signed-as-ed25519" if ed255 else None

    sign_and_check(
        disposable_objects,
        obs,
        create,
        mech_eddsa(CKM_EDDSA),
        _MESSAGE,
        size,
        verify,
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
            "check_method": "independent_implementation",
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
