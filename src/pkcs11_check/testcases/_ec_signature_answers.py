"""Judge a signature that a module made with the private EC or Edwards key of a vector.

These vectors have no public key, but the private key gives it. ECDSA takes a new random number for
each signature, so the signature is verified here. EdDSA has only one signature for a key and a
message (RFC 8032), so it is compared with the stored one.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.key_encoding import ec_pkcs8_from_private
from pkcs11_check.raw.types_std import (
    CKK_EC,
    CKK_EC_EDWARDS,
    CKM_ECDSA_SHA1,
    CKM_ECDSA_SHA224,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
)
from pkcs11_check.testcases._ec_export import (
    MalformedSignature,
    coord_len_for_curve,
    judge_wrong_width,
)
from pkcs11_check.testcases._local_verify import ecdsa_local
from pkcs11_check.testcases.conftest import assert_correct

#: The DER forms of the names of the Edwards curves (RFC 8410).
ED25519 = b"\x06\x03\x2b\x65\x70"
ED448 = b"\x06\x03\x2b\x65\x71"

_HASHES: dict[int, hashes.HashAlgorithm] = {
    int(CKM_ECDSA_SHA1): hashes.SHA1(),  # nosec B303
    int(CKM_ECDSA_SHA224): hashes.SHA224(),
    int(CKM_ECDSA_SHA256): hashes.SHA256(),
    int(CKM_ECDSA_SHA384): hashes.SHA384(),
    int(CKM_ECDSA_SHA512): hashes.SHA512(),
}


def key_type_of(ec_params: bytes) -> int:
    """The key type of a curve that a vector names."""
    return int(CKK_EC_EDWARDS if ec_params in (ED25519, ED448) else CKK_EC)


def host_key(ec_params: bytes, scalar: bytes) -> Any:
    """The private key for the library of this computer, or None if it has no such curve."""
    try:
        der = ec_pkcs8_from_private(
            scalar=scalar, ec_params=ec_params, key_type=key_type_of(ec_params)
        )
        return serialization.load_der_private_key(der, None)
    except (UnsupportedAlgorithm, ValueError):
        return None


def judge_signature(
    vector: Mapping[str, Any], signature: bytes, *, mechanism: int, label: str, source: str | None
) -> bool:
    """Fail for a wrong signature. False if this computer cannot tell."""
    ec_params = bytes.fromhex(vector["ec_params_hex"])
    data = bytes.fromhex(vector["input_hex"])
    where: dict[str, Any] = {
        "label": label,
        "operation": "C_Sign",
        "mechanism": ckm_name(mechanism),
    }
    row: dict[str, Any] = {"source": source, "vector_id": str(vector.get("id", "?"))}
    if key_type_of(ec_params) == int(CKK_EC_EDWARDS):
        expected = bytes.fromhex(vector["signature_hex"])
        assert_correct(actual=signature, expected=expected, **where, **row)
        return True
    private = host_key(ec_params, bytes.fromhex(vector["ec_private_scalar_hex"]))
    hash_algorithm = _HASHES.get(int(mechanism))
    if not isinstance(private, ec.EllipticCurvePrivateKey) or hash_algorithm is None:
        return False
    width = coord_len_for_curve(private.curve)
    try:
        genuine = ecdsa_local(private.public_key(), data, signature, hash_algorithm, width)
    except MalformedSignature as exc:
        judge_wrong_width(exc, signature, **where)
    except UnsupportedAlgorithm:
        return False
    if not genuine:
        fail_as(
            "wrong_result",
            kind="crypto",
            summary=f"{label}: the signature is not valid for the public key of {row['vector_id']}",
            **where,
            **row,
        )
    return True
