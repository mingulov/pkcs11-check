"""Published values for ECDH with its key derivation functions and for ECDSA.

The keys and shared secrets on the NIST prime curves are those of RFC 5903 section 8. They
have the cofactor 1, so the cofactor mechanism gives the same values. Curves with the cofactor 2
come from NIST ACVP (KAS-ECC-CDH-Component), and the signatures too (ECDSA-SigVer-1.0).
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.der import encode_ec_point
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_ecdh
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    import_ec_public_key,
    read_attributes,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EC_POINT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKD_BLAKE2B_160_KDF,
    CKD_BLAKE2B_256_KDF,
    CKD_BLAKE2B_384_KDF,
    CKD_BLAKE2B_512_KDF,
    CKD_NULL,
    CKD_SHA1_KDF,
    CKD_SHA1_KDF_SP800,
    CKD_SHA3_224_KDF,
    CKD_SHA3_224_KDF_SP800,
    CKD_SHA3_256_KDF,
    CKD_SHA3_256_KDF_SP800,
    CKD_SHA3_384_KDF,
    CKD_SHA3_384_KDF_SP800,
    CKD_SHA3_512_KDF,
    CKD_SHA3_512_KDF_SP800,
    CKD_SHA224_KDF,
    CKD_SHA224_KDF_SP800,
    CKD_SHA256_KDF,
    CKD_SHA256_KDF_SP800,
    CKD_SHA384_KDF,
    CKD_SHA384_KDF_SP800,
    CKD_SHA512_KDF,
    CKD_SHA512_KDF_SP800,
    CKK_EC,
    CKM_ECDH1_COFACTOR_DERIVE,
    CKM_ECDH1_DERIVE,
    CKM_ECDSA,
    CKM_ECDSA_SHA1,
    CKM_ECDSA_SHA3_224,
    CKM_ECDSA_SHA3_256,
    CKM_ECDSA_SHA3_384,
    CKM_ECDSA_SHA3_512,
    CKM_ECDSA_SHA224,
    CKM_PUB_KEY_FROM_PRIV_KEY,
    CKO_PUBLIC_KEY,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_OK,
    CKR_PUBLIC_KEY_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._known_answers import (
    acvp_selection,
    check_derivation,
    derived_key_attrs,
    value_of,
    without_an_answer,
)
from pkcs11_check.testcases._provisioning import provision_ec_private_key
from pkcs11_check.testcases._signature_policy import (
    judge_refused_genuine,
    require_rejected,
    signature_rejected_or_xfail,
)
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.conftest import assert_correct, classify_refusal

pytestmark = pytest.mark.kat

RFC = "RFC 5903 section 8"

#: Curve: private key of the initiator, private key of the responder, shared secret.
RFC5903 = {
    "secp256r1": (
        "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433",
        "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53",
        "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de",
    ),
    "secp384r1": (
        "099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f160647b67414dce655"
        "e35b538041e649ee3faef896783ab194",
        "41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060855cc9bda0aa2942"
        "e0308312916b8ed2960e4bd55a7448fc",
        "11187331c279962d93d604243fd592cb9d0a926f422e47187521287e7156c5c4"
        "d603135569b9e9d09cf5d4a270f59746",
    ),
    "secp521r1": (
        "0037ade9319a89f4dabdb3ef411aaccca5123c61acab57b5393dce47608172a0"
        "95aa85a30fe1c2952c6771d937ba9777f5957b2639bab072462f68c27a57382d4a52",
        "0145ba99a847af43793fdd0e872e7cdfa16be30fdc780f97bccc3f078380201e"
        "9c677d600b343757a3bdbf2a3163e4c2f869cca7458aa4a4effc311f5cb151685eb9",
        "01144c7d79ae6956bc8edb8e7c787c4521cb086fa64407f97894e5e6b2d79b04"
        "d1427e73ca4baa240a34786859810c06b3c715a3a8cc3151f2bee417996d19f3ddea",
    ),
}

#: Private keys whose raw public point can be read as a DER octet string: the byte after 04, which
#: belongs to x, is the number of bytes that follow it. One of 256 points on a curve is like that.
LOOKS_LIKE_DER = {"secp224r1": 282, "secp256r1": 111, "secp384r1": 94}

_CURVES: dict[str, ec.EllipticCurve] = {
    "secp224r1": ec.SECP224R1(),
    "secp256r1": ec.SECP256R1(),
    "secp384r1": ec.SECP384R1(),
    "secp521r1": ec.SECP521R1(),
}

#: The object identifiers 1.3.132.0.1 and 1.3.132.0.15.
_SMALL_COFACTOR_CURVES = {
    "K-163": bytes.fromhex("06052b81040001"),
    "B-163": bytes.fromhex("06052b8104000f"),
}

_Kdf = Callable[[Any, int, bytes, bytes], bytes]


def _x963(hash_alg: hashes.HashAlgorithm, size: int, info: bytes, secret: bytes) -> bytes:
    """ANSI X9.63 and SEC 1 section 3.6.1: Hash(secret || counter || info)."""
    return X963KDF(hash_alg, size, info).derive(secret)


def _sp800_56a(hash_alg: hashes.HashAlgorithm, size: int, info: bytes, secret: bytes) -> bytes:
    """SP 800-56A: Hash(counter || secret || info)."""
    return ConcatKDFHash(hash_alg, size, info).derive(secret)


def _blake2b(bits: int) -> _Kdf:
    """The same function of SP 800-56A with BLAKE2b, which `cryptography` has for 512 bits only."""

    def derive(_hash: Any, size: int, info: bytes, secret: bytes) -> bytes:
        blocks = range(1, size * 8 // bits + 2)
        parts = (number.to_bytes(4, "big") + secret + info for number in blocks)
        made = (hashlib.blake2b(part, digest_size=bits // 8).digest() for part in parts)
        return b"".join(made)[:size]

    return derive


#: PKCS#11 v3.2, CK_ECDH1_DERIVE_PARAMS: these are not among the functions with shared data, and
#: "Otherwise, pSharedData must be NULL".
WITHOUT_SHARED_DATA = {
    CKD_BLAKE2B_160_KDF: _blake2b(160),
    CKD_BLAKE2B_256_KDF: _blake2b(256),
    CKD_BLAKE2B_384_KDF: _blake2b(384),
    CKD_BLAKE2B_512_KDF: _blake2b(512),
}
KDFS: tuple[tuple[int, _Kdf, hashes.HashAlgorithm | None], ...] = (
    (CKD_SHA1_KDF, _x963, hashes.SHA1()),  # nosec B303
    (CKD_SHA224_KDF, _x963, hashes.SHA224()),
    (CKD_SHA256_KDF, _x963, hashes.SHA256()),
    (CKD_SHA384_KDF, _x963, hashes.SHA384()),
    (CKD_SHA512_KDF, _x963, hashes.SHA512()),
    (CKD_SHA3_224_KDF, _x963, hashes.SHA3_224()),
    (CKD_SHA3_256_KDF, _x963, hashes.SHA3_256()),
    (CKD_SHA3_384_KDF, _x963, hashes.SHA3_384()),
    (CKD_SHA3_512_KDF, _x963, hashes.SHA3_512()),
    (CKD_SHA1_KDF_SP800, _sp800_56a, hashes.SHA1()),  # nosec B303
    (CKD_SHA224_KDF_SP800, _sp800_56a, hashes.SHA224()),
    (CKD_SHA256_KDF_SP800, _sp800_56a, hashes.SHA256()),
    (CKD_SHA384_KDF_SP800, _sp800_56a, hashes.SHA384()),
    (CKD_SHA512_KDF_SP800, _sp800_56a, hashes.SHA512()),
    (CKD_SHA3_224_KDF_SP800, _sp800_56a, hashes.SHA3_224()),
    (CKD_SHA3_256_KDF_SP800, _sp800_56a, hashes.SHA3_256()),
    (CKD_SHA3_384_KDF_SP800, _sp800_56a, hashes.SHA3_384()),
    (CKD_SHA3_512_KDF_SP800, _sp800_56a, hashes.SHA3_512()),
    *((kdf, function, None) for kdf, function in WITHOUT_SHARED_DATA.items()),
)

ECDSA_OF = {
    "SHA-1": CKM_ECDSA_SHA1,
    "SHA2-224": CKM_ECDSA_SHA224,
    "SHA3-224": CKM_ECDSA_SHA3_224,
    "SHA3-256": CKM_ECDSA_SHA3_256,
    "SHA3-384": CKM_ECDSA_SHA3_384,
    "SHA3-512": CKM_ECDSA_SHA3_512,
}


def public_point(curve: str, private: str) -> bytes:
    """The uncompressed public point of a private key on a prime curve."""
    numbers = ec.derive_private_key(int(private, 16), _CURVES[curve]).public_key().public_numbers()
    size = len(private) // 2
    return b"\4" + numbers.x.to_bytes(size, "big") + numbers.y.to_bytes(size, "big")


def _point_der_like(answer: Any, curve: str, private: str) -> bytes:
    """The public point as CKA_EC_POINT holds it: compressed only if ``answer`` is just that."""
    public = ec.derive_private_key(int(private, 16), _CURVES[curve]).public_key()
    compressed = public.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    form = bytes([4, len(compressed)]) + compressed  # shorter than 128 bytes on every curve here
    return form if answer == form else _point_der(public_point(curve, private))


def _point_der(point: bytes) -> bytes:
    """An uncompressed point as CKA_EC_POINT holds it."""
    size = len(point) // 2
    x, y = point[1 : 1 + size], point[1 + size :]
    return encode_ec_point(int.from_bytes(x, "big"), int.from_bytes(y, "big"), size)


def _import_private(rs: Any, config: Any, parameters: bytes, value: bytes) -> int:
    return provision_ec_private_key(
        rs,
        config,
        ec_params=parameters,
        value=value,
        key_type=CKK_EC,
        attrs={CKA_DERIVE: True, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True},
        label="EC key with a known answer",
    )


def _check_ecdh(
    rs: Any,
    config: Any,
    mechanism: int,
    *,
    parameters: bytes,
    private: bytes,
    peer: bytes,
    expected: bytes,
    source: str,
    vector_id: str,
    kdf: int = CKD_NULL,
    info: bytes | None = None,
) -> None:
    key = _import_private(rs, config, parameters, private)
    try:
        choice = None if kdf == CKD_NULL else f"{kdf} with {mechanism}"
        with without_an_answer(f"{mechanism} with {kdf}", choice=choice):
            check_derivation(
                rs,
                lambda: derive_key(
                    rs.raw,
                    rs.sh,
                    base_key=key,
                    mechanism=mechanism,
                    attrs=derived_key_attrs(len(expected)),
                    mech_param=mech_ecdh(mechanism, kdf=kdf, public_data=peer, shared_data=info),
                ),
                expected,
                mechanism=str(mechanism),
                source=source,
                vector_id=vector_id,
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.parametrize("curve", RFC5903)
def test_cofactor_ecdh_on_a_prime_curve(
    p11_module_session: Any, p11_config: Any, curve: str
) -> None:
    rs = p11_module_session
    if not rs.has_mechanism("ECDH1_COFACTOR_DERIVE"):
        pytest.skip("CKM_ECDH1_COFACTOR_DERIVE not supported")
    own, peer, secret = RFC5903[curve]
    _check_ecdh(
        rs,
        p11_config,
        CKM_ECDH1_COFACTOR_DERIVE,
        parameters=encode_named_curve_parameters(curve),
        private=bytes.fromhex(own),
        peer=public_point(curve, peer),
        expected=bytes.fromhex(secret),
        source=RFC,
        vector_id=curve,
    )


@pytest.mark.parametrize("row", acvp_selection("ecdh_cofactor"), ids=lambda row: row["id"])
def test_cofactor_ecdh_on_a_curve_with_the_cofactor_2(
    p11_module_session: Any, p11_config: Any, row: dict[str, Any]
) -> None:
    """Binary curves, which few modules have. No module can announce its curves."""
    rs = p11_module_session
    if not rs.has_mechanism("ECDH1_COFACTOR_DERIVE"):
        pytest.skip("CKM_ECDH1_COFACTOR_DERIVE not supported")
    try:
        _check_ecdh(
            rs,
            p11_config,
            CKM_ECDH1_COFACTOR_DERIVE,
            parameters=_SMALL_COFACTOR_CURVES[row["curve"]],
            private=value_of(row, "privateIut"),
            peer=b"\4" + value_of(row, "publicServerX") + value_of(row, "publicServerY"),
            expected=value_of(row, "z"),
            source="ACVP KAS-ECC-CDH-Component",
            vector_id=row["id"],
        )
    except CkrAssertionError as exc:
        if exc.rv != CKR_CURVE_NOT_SUPPORTED or exc.accepted_before:
            raise
        pytest.skip(f"the token does not have the curve {row['curve']}: CKR_CURVE_NOT_SUPPORTED")


@pytest.mark.parametrize(
    ("kdf", "function", "hash_alg"), KDFS, ids=[str(kdf).removeprefix("CKD_") for kdf, *_ in KDFS]
)
def test_ecdh_with_a_key_derivation_function(
    p11_module_session: Any,
    p11_config: Any,
    p11_interface_version: str,
    kdf: int,
    function: _Kdf,
    hash_alg: hashes.HashAlgorithm | None,
) -> None:
    """The key is longer than each of the hashes, so the counter of the function counts.

    v2.40 allows shared data only with SHA-1. Later versions allow it with each function but
    those with BLAKE2b.
    """
    rs = p11_module_session
    if not rs.has_mechanism("ECDH1_DERIVE"):
        pytest.skip("CKM_ECDH1_DERIVE not supported")
    own, peer, secret = RFC5903["secp256r1"]
    takes_data = p11_interface_version != "2.40" or kdf == CKD_SHA1_KDF
    takes_data = takes_data and kdf not in WITHOUT_SHARED_DATA
    info = b"shared information" if takes_data else None
    _check_ecdh(
        rs,
        p11_config,
        CKM_ECDH1_DERIVE,
        parameters=encode_named_curve_parameters("secp256r1"),
        private=bytes.fromhex(own),
        peer=public_point("secp256r1", peer),
        expected=function(hash_alg, 72, info or b"", bytes.fromhex(secret)),
        source=f"{RFC} and the key derivation in software",
        vector_id=str(kdf),
        kdf=kdf,
        info=info,
    )


def test_shared_data_without_a_key_derivation_function(
    p11_module_session: Any, p11_config: Any
) -> None:
    """With CKD_NULL the shared data must be NULL (PKCS#11 v3.2, CK_ECDH1_DERIVE_PARAMS).

    That is a rule for the caller, so a module that ignores the data only deviates. A key that
    is not the shared secret is wrong.
    """
    rs = p11_module_session
    if not rs.has_mechanism("ECDH1_DERIVE"):
        pytest.skip("CKM_ECDH1_DERIVE not supported")
    own, peer, secret = RFC5903["secp256r1"]
    parameters = encode_named_curve_parameters("secp256r1")
    key = _import_private(rs, p11_config, parameters, bytes.fromhex(own))
    label = "ECDH with CKD_NULL and shared data"

    def derive(info: bytes | None) -> int:
        """Derive, compare the value and return the code."""
        param = mech_ecdh(
            CKM_ECDH1_DERIVE,
            kdf=CKD_NULL,
            public_data=public_point("secp256r1", peer),
            shared_data=info,
        )
        attrs = derived_key_attrs(32)
        try:
            made = derive_key(rs.raw, rs.sh, key, CKM_ECDH1_DERIVE, attrs, mech_param=param)
        except CkrAssertionError as exc:
            return exc.rv
        check_derivation(
            rs,
            lambda: made,
            bytes.fromhex(secret),
            mechanism="CKM_ECDH1_DERIVE",
            source=RFC,
            vector_id="secp256r1" if info is None else label,
        )
        return int(CKR_OK)

    try:
        judge_valid_start(rs, derive(None), "C_DeriveKey", CKM_ECDH1_DERIVE)
        rv = derive(b"shared information")
        if rv == CKR_OK:
            xfail_as(
                "honest_deviation",
                label=label,
                operation="C_DeriveKey",
                mechanism="CKM_ECDH1_DERIVE",
                summary=f"{label}: accepted, and the data ignored",
            )
        classify_refusal(rv, label=label, operation="C_DeriveKey", mechanism="CKM_ECDH1_DERIVE")
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.parametrize("curve", LOOKS_LIKE_DER)
def test_ecdh_with_a_raw_point_that_looks_like_der(
    p11_module_session: Any, p11_config: Any, curve: str
) -> None:
    """v3.2, 6.3.16: "a token MUST be able to accept this value encoded as a raw octet string"."""
    rs = p11_module_session
    if not rs.has_mechanism("ECDH1_DERIVE"):
        pytest.skip("CKM_ECDH1_DERIVE not supported")
    size = (_CURVES[curve].key_size + 7) // 8
    own = bytes(range(1, size + 1))
    private = ec.derive_private_key(int.from_bytes(own, "big"), _CURVES[curve])
    key = _import_private(rs, p11_config, encode_named_curve_parameters(curve), own)
    try:
        for scalar, what in (
            (2, "an ordinary raw point"),
            (LOOKS_LIKE_DER[curve], "a raw point that reads as DER"),
        ):
            other = ec.derive_private_key(scalar, _CURVES[curve])
            peer = public_point(curve, f"{scalar:0{2 * size}x}")
            secret = other.exchange(ec.ECDH(), private.public_key())
            with without_an_answer(
                f"CKM_ECDH1_DERIVE on {curve} with {what}",
                CKR_DOMAIN_PARAMS_INVALID,
                CKR_PUBLIC_KEY_INVALID,
            ):
                check_derivation(
                    rs,
                    lambda: derive_key(
                        rs.raw,
                        rs.sh,
                        base_key=key,
                        mechanism=CKM_ECDH1_DERIVE,
                        attrs=derived_key_attrs(size),
                        mech_param=mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=peer),
                    ),
                    secret,
                    mechanism="CKM_ECDH1_DERIVE",
                    source="ECDH of `cryptography`",
                    vector_id=f"{curve}: {what}",
                )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.parametrize("curve", RFC5903)
def test_public_key_from_a_private_key(
    p11_module_session: Any, p11_config: Any, curve: str
) -> None:
    rs = p11_module_session
    if not rs.has_mechanism("PUB_KEY_FROM_PRIV_KEY"):
        pytest.skip("CKM_PUB_KEY_FROM_PRIV_KEY not supported")
    own = RFC5903[curve][0]
    key = _import_private(rs, p11_config, encode_named_curve_parameters(curve), bytes.fromhex(own))
    public = 0
    label = "CKM_PUB_KEY_FROM_PRIV_KEY: CKA_EC_POINT"
    try:
        with without_an_answer("CKM_PUB_KEY_FROM_PRIV_KEY of an imported key"):
            public = derive_key(
                rs.raw,
                rs.sh,
                base_key=key,
                mechanism=CKM_PUB_KEY_FROM_PRIV_KEY,
                attrs={CKA_CLASS: CKO_PUBLIC_KEY, CKA_KEY_TYPE: CKK_EC, CKA_TOKEN: False},
                mech_param=mech_simple(CKM_PUB_KEY_FROM_PRIV_KEY),
            )
        point = attr_or_record(
            read_attributes(rs.raw, rs.sh, public, [CKA_EC_POINT]),
            CKA_EC_POINT,
            label=label,
            reason="not_operational",
            inherit_mechanism=False,
        )
        if point is MISSING_ATTRIBUTE:
            return
        assert_correct(
            actual=point,
            expected=_point_der_like(point, curve, own),
            label=label,
            operation="C_DeriveKey",
            mechanism="CKM_PUB_KEY_FROM_PRIV_KEY",
            source=RFC,
            vector_id=curve,
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, public)
        destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.parametrize("row", acvp_selection("ecdsa"), ids=lambda row: row["id"])
def test_ecdsa_signature_of_another_implementation(
    p11_module_session: Any, row: dict[str, Any]
) -> None:
    rs, mechanism = p11_module_session, ECDSA_OF[row["hash"]]
    name = str(mechanism)
    if not rs.has_mechanism(name.removeprefix("CKM_")):
        pytest.skip(f"{name} not supported")
    curve = {"P-256": "secp256r1", "P-521": "secp521r1"}[row["curve"]]
    point = b"\4" + value_of(row, "qx") + value_of(row, "qy")
    key = import_ec_public_key(
        rs.raw,
        rs.sh,
        ec_params=encode_named_curve_parameters(curve),
        ec_point=_point_der(point),
        key_type=CKK_EC,
        attrs={CKA_VERIFY: True},
    )
    try:
        accepted = verify_single(
            rs.raw,
            rs.sh,
            key,
            mechanism,
            value_of(row, "message"),
            value_of(row, "r") + value_of(row, "s"),
        )
    except AssertionError as exc:
        if row["valid"]:
            judge_refused_genuine(exc, f"{name}: ACVP signature", vector_id=row["id"])
        accepted = signature_rejected_or_xfail(exc, f"{name}: wrong signature")
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    if row["valid"]:
        require_verified(
            accepted,
            mechanism=mechanism,
            made_by="NIST ACVP",
            source="ACVP ECDSA-SigVer-1.0",
            vector_id=row["id"],
        )
    else:
        require_rejected(accepted, what=f"the wrong signature {row['id']}", mechanism=name)


def test_ecdsa_with_a_digest_shorter_than_the_order(
    p11_module_session: Any, p11_config: Any
) -> None:
    """A digest of 32 bytes with P-521: the module signs for the host, and the reverse."""
    rs, curve = p11_module_session, "secp521r1"
    if not rs.has_mechanism("ECDSA"):
        pytest.skip("CKM_ECDSA not supported")
    digest, prehashed = bytes(range(1, 33)), ec.ECDSA(Prehashed(hashes.SHA256()))
    own = RFC5903[curve][0]
    host = ec.derive_private_key(int(own, 16), _CURVES[curve])
    parameters, size = encode_named_curve_parameters(curve), len(own) // 2
    public = private = 0
    try:
        public = import_ec_public_key(
            rs.raw,
            rs.sh,
            ec_params=parameters,
            ec_point=_point_der(public_point(curve, own)),
            key_type=CKK_EC,
            attrs={CKA_VERIFY: True},
        )
        r, s = decode_dss_signature(host.sign(digest, prehashed))
        genuine = r.to_bytes(size, "big") + s.to_bytes(size, "big")
        try:
            accepted = verify_single(rs.raw, rs.sh, public, CKM_ECDSA, digest, genuine)
        except AssertionError as exc:
            judge_refused_genuine(exc, "CKM_ECDSA: signature of `cryptography`")
        require_verified(accepted, mechanism=CKM_ECDSA, made_by="`cryptography`")
        private = provision_ec_private_key(
            rs,
            p11_config,
            ec_params=parameters,
            value=bytes.fromhex(own),
            key_type=CKK_EC,
            attrs={CKA_SIGN: True},
            label="P-521 key",
        )
        signature = sign_single(rs.raw, rs.sh, private, CKM_ECDSA, digest)
    finally:
        destroy_quietly(rs.raw, rs.sh, private)
        destroy_quietly(rs.raw, rs.sh, public)
    if len(signature) == 2 * size:
        r, s = (int.from_bytes(part, "big") for part in (signature[:size], signature[size:]))
        try:
            host.public_key().verify(encode_dss_signature(r, s), digest, prehashed)
            return
        except InvalidSignature:
            pass
    fail_as(
        "wrong_result",
        kind="crypto",
        label="CKM_ECDSA: P-521 with a digest of 32 bytes",
        operation="C_Sign",
        mechanism="CKM_ECDSA",
        summary="the signature of the module does not verify with `cryptography`",
    )
