"""Positive classical signature measurements with independent host checks."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Literal

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, utils

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import create_object, import_ec_private_key, import_ec_public_key
from pkcs11_check.testcases._eddsa_public_key import der_wrap_eddsa_public_key
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable.probe_sign import sign_and_check
from pkcs11_check.testcases.characterization_disposable.probe_verify import verify_positive

MESSAGE = b"pkcs11-check positive public signing workflow v1"
_DIRECTIONS = ("sign", "verify")
_DIGESTS: dict[str, hashes.HashAlgorithm] = {
    "sha1": hashes.SHA1(),  # nosec B303
    "sha224": hashes.SHA224(),
    "sha256": hashes.SHA256(),
    "sha384": hashes.SHA384(),
    "sha512": hashes.SHA512(),
    "sha3_224": hashes.SHA3_224(),
    "sha3_256": hashes.SHA3_256(),
    "sha3_384": hashes.SHA3_384(),
    "sha3_512": hashes.SHA3_512(),
}
_CURVES: dict[str, tuple[type[ec.EllipticCurve], bytes]] = {
    "P-224": (ec.SECP224R1, bytes.fromhex("06052b81040021")),
    "P-256": (ec.SECP256R1, bytes.fromhex("06082a8648ce3d030107")),
    "P-384": (ec.SECP384R1, bytes.fromhex("06052b81040022")),
    "P-521": (ec.SECP521R1, bytes.fromhex("06052b81040023")),
}
# Cover a combined representative for each uncovered digest, then raw and
# combined pairs for other curves. The existing P-256/SHA3-256 cases remain.
_EC_CASES = (
    *(("P-256", digest, "provider_message") for digest in _DIGESTS if digest != "sha3_256"),
    ("P-256", "sha1", "host_digest"),
    ("P-224", "sha224", "provider_message"),
    ("P-224", "sha224", "host_digest"),
    ("P-384", "sha384", "provider_message"),
    ("P-384", "sha384", "host_digest"),
    ("P-521", "sha512", "provider_message"),
    ("P-521", "sha512", "host_digest"),
)


def _template(sign: bool) -> dict[ck.CKA, bool]:
    base = {ck.CKA_PRIVATE: False, ck.CKA_TOKEN: False}
    if sign:
        return {**base, ck.CKA_SIGN: True, ck.CKA_EXTRACTABLE: False, ck.CKA_SENSITIVE: True}
    return {**base, ck.CKA_VERIFY: True}


def _new_dsa_key() -> dsa.DSAPrivateKey:
    # DSA is a legacy interoperability measurement, not an algorithm recommendation.
    return dsa.generate_private_key(2048)


def _new_ec_key(curve: str) -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(_CURVES[curve][0]())


def _new_edwards_key(curve: str) -> ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey:
    return (
        ed25519.Ed25519PrivateKey.generate()
        if curve == "Ed25519"
        else ed448.Ed448PrivateKey.generate()
    )


def _bigint(value: int) -> bytes:
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def _dispatch_evidence(objects: OwnedObjects, obs: CryptoObservation) -> None:
    s = objects.session
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s, "C_CreateObject", "C_DestroyObject", obs.operation + "Init", obs.operation
    )


def _dss_workflow(
    objects: OwnedObjects,
    obs: CryptoObservation,
    create: Callable[[], int],
    data: bytes,
    width: int,
    external_sign: Callable[[], bytes],
    external_verify: Callable[[bytes], None],
) -> None:
    """Check the exact fixed-width r||s signature, not a separate provider call."""
    packed = mech_simple(obs.mechanism)

    def verify_actual(signature: bytes) -> None:
        exact = utils.encode_dss_signature(
            int.from_bytes(signature[:width], "big"),
            int.from_bytes(signature[width:], "big"),
        )
        external_verify(exact)

    # A host may accept key generation but disable this digest. Check the
    # host oracle before importing a provider object; this control cannot
    # stand in for the provider's actual result in the signing direction.
    try:
        control = external_sign()
        external_verify(control)
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    if obs.operation == "C_Sign":
        sign_and_check(objects, obs, create, packed, data, 2 * width, verify_actual)
        return
    r, s = utils.decode_dss_signature(control)
    external = r.to_bytes(width, "big") + s.to_bytes(width, "big")
    verify_positive(objects, obs, create, packed, data, external)


def _input(digest: str, form: str) -> bytes:
    return hashlib.new(digest, MESSAGE).digest() if form == "host_digest" else MESSAGE


def _mechanism(family: str, digest: str, form: str) -> ck.CKM:
    suffix = "" if form == "host_digest" else "_" + digest.upper()
    result: ck.CKM = getattr(ck, f"CKM_{family}{suffix}")
    return result


@pytest.mark.parametrize(
    "digest,form",
    (("sha256", "host_digest"), *((digest, "provider_message") for digest in _DIGESTS)),
)
@pytest.mark.parametrize("direction", _DIRECTIONS)
def test_dsa_signature(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    digest: str,
    form: Literal["host_digest", "provider_message"],
    direction: Literal["sign", "verify"],
) -> None:
    """One owned DSA key half, with external SHA and signature verification."""
    s = disposable_objects.session
    sign = direction == "sign"
    mech = _mechanism("DSA", digest, form)
    data = _input(digest, form)
    obs = CryptoObservation(
        operation="C_Sign" if sign else "C_Verify",
        mechanism=mech,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": 2048,
            "key_usage": direction,
            "key_type": "CKK_DSA",
            "message_length": len(MESSAGE),
            "input_length": len(data),
            "digest_name": digest,
            "input_form": form,
            **({"output_buffer": "single_known_capacity"} if sign else {}),
        },
        record_property=record_property,
        oracle_id=f"host-dsa2048-{digest}",
        import_key_encoding="dsa-private-integers" if sign else "dsa-public-integers",
    )
    _dispatch_evidence(disposable_objects, obs)
    try:
        host = _new_dsa_key()
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    public = host.public_key()
    numbers = public.public_numbers()
    params = numbers.parameter_numbers
    subgroup_bits = params.q.bit_length()
    width = (subgroup_bits + 7) // 8
    obs.parameters.update(
        parameter_set=f"L{host.key_size}-N{subgroup_bits}", signature_length=2 * width
    )
    usage = _template(sign)

    def create() -> int:
        return create_object(
            s.raw,
            s.sh,
            {
                **{int(kind): value for kind, value in usage.items()},
                ck.CKA_CLASS: ck.CKO_PRIVATE_KEY if sign else ck.CKO_PUBLIC_KEY,
                ck.CKA_KEY_TYPE: ck.CKK_DSA,
                ck.CKA_PRIME: _bigint(params.p),
                ck.CKA_SUBPRIME: _bigint(params.q),
                ck.CKA_BASE: _bigint(params.g),
                ck.CKA_VALUE: _bigint(host.private_numbers().x if sign else numbers.y),
            },
        )

    algorithm = _DIGESTS[digest]
    _dss_workflow(
        disposable_objects,
        obs,
        create,
        data,
        width,
        lambda: host.sign(MESSAGE, algorithm),
        lambda signature: public.verify(signature, MESSAGE, algorithm),
    )


@pytest.mark.parametrize("curve,digest,form", _EC_CASES)
@pytest.mark.parametrize("direction", _DIRECTIONS)
def test_ecdsa_signature(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    curve: str,
    digest: str,
    form: Literal["host_digest", "provider_message"],
    direction: Literal["sign", "verify"],
) -> None:
    """Keep host prehash and provider hashing distinct, with fixed-width signatures."""
    s = disposable_objects.session
    sign = direction == "sign"
    mech = _mechanism("ECDSA", digest, form)
    key_bits = int(curve[2:])
    width = (key_bits + 7) // 8
    data = _input(digest, form)
    obs = CryptoObservation(
        operation="C_Sign" if sign else "C_Verify",
        mechanism=mech,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": key_bits,
            "key_usage": direction,
            "curve": curve,
            "message_length": len(MESSAGE),
            "input_length": len(data),
            "signature_length": 2 * width,
            "digest_name": digest,
            "input_form": form,
            **({"output_buffer": "single_known_capacity"} if sign else {"point_encoding": "der"}),
        },
        oracle_id=f"host-ecdsa-{curve.lower()}-{digest}",
        import_key_encoding="ec-private-scalar-oid" if sign else "ec-public-point-oid",
        record_property=record_property,
    )
    _dispatch_evidence(disposable_objects, obs)
    try:
        host = _new_ec_key(curve)
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    public = host.public_key()
    oid = _CURVES[curve][1]
    usage = _template(sign)

    def create() -> int:
        if sign:
            return import_ec_private_key(
                s.raw,
                s.sh,
                ec_params=oid,
                value=host.private_numbers().private_value.to_bytes(width, "big"),
                attrs=usage,
            )
        point = public.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return import_ec_public_key(
            s.raw, s.sh, ec_params=oid, ec_point=der_wrap_eddsa_public_key(point), attrs=usage
        )

    algorithm = ec.ECDSA(_DIGESTS[digest])
    _dss_workflow(
        disposable_objects,
        obs,
        create,
        data,
        width,
        lambda: host.sign(MESSAGE, algorithm),
        lambda signature: public.verify(signature, MESSAGE, algorithm),
    )


@pytest.mark.parametrize("curve", ("Ed25519", "Ed448"))
def test_eddsa_null_sign(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    curve: Literal["Ed25519", "Ed448"],
) -> None:
    """Measure NULL parameters separately from the existing explicit empty context."""
    s = disposable_objects.session
    is_255 = curve == "Ed25519"
    size = 64 if is_255 else 114
    oid = bytes.fromhex("06032b6570" if is_255 else "06032b6571")
    obs = CryptoObservation(
        operation="C_Sign",
        mechanism=ck.CKM_EDDSA,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": 255 if is_255 else 448,
            "key_usage": "sign",
            "message_length": len(MESSAGE),
            "signature_length": size,
            "curve": curve,
            "context_length": 0,
            "mechanism_parameters": "null",
            "input_form": "provider_message",
            "output_buffer": "single_known_capacity",
        },
        oracle_id=f"host-external-verify-{curve.lower()}",
        import_key_encoding="edwards-private-seed-oid",
        record_property=record_property,
    )
    _dispatch_evidence(disposable_objects, obs)
    try:
        host = _new_edwards_key(curve)
        public = host.public_key()
        public.verify(host.sign(MESSAGE), MESSAGE)
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    sign_and_check(
        disposable_objects,
        obs,
        lambda: import_ec_private_key(
            s.raw,
            s.sh,
            ec_params=oid,
            value=host.private_bytes_raw(),
            key_type=int(ck.CKK_EC_EDWARDS),
            attrs=_template(True),
        ),
        mech_simple(ck.CKM_EDDSA),
        MESSAGE,
        size,
        lambda signature: public.verify(signature, MESSAGE),
    )
