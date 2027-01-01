"""Per-family local cryptographic verifiers for cross-checking PKCS#11 signatures.

These functions are pure software oracles — they never touch a PKCS#11 module.
They are intentionally strict:
- PSS salt length is passed in exactly (never AUTO / PKCS1v15).
- ECDSA uses curve-aware coord_len via split_raw_ecdsa.
- MalformedSignature from split_raw_ecdsa is NOT caught here; callers map it.
- ecdsa_der_local is the deliberate exception: DER from a confused module
  may be garbage, so unparseable bytes verify as False (unproved output).
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any, NoReturn

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa, utils

from pkcs11_check import compliance
from pkcs11_check.classification import fail_as
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.parameter_sets import PUBLIC_KEY_BYTES
from pkcs11_check.raw.recipes import read_attributes, verify_single
from pkcs11_check.raw.rv import CkrAssertionError, is_refusal
from pkcs11_check.raw.types_std import (
    CKA_VALUE,
    CKK_ML_DSA,
    CKM,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._capability_claims import _enclosing_test_qualname
from pkcs11_check.testcases._ec_export import MalformedSignature as MalformedSignature  # re-export
from pkcs11_check.testcases._ec_export import judge_wrong_width, split_raw_ecdsa
from pkcs11_check.testcases._signature_policy import (
    MODULE_VERIFY_UNUSABLE_RVS as _MODULE_VERIFY_UNUSABLE_RVS,
)
from pkcs11_check.testcases._signature_policy import (
    judge_refused_genuine,
)


def rsa_pkcs15_local(
    pub: rsa.RSAPublicKey,
    data: bytes,
    sig: bytes,
    hash_alg: hashes.HashAlgorithm,
) -> bool:
    """Verify *sig* over *data* with RSA PKCS#1 v1.5 using *hash_alg*.

    Returns True on valid signature, False on InvalidSignature.
    """
    try:
        pub.verify(sig, data, padding.PKCS1v15(), hash_alg)
        return True
    except InvalidSignature:
        return False


def rsa_pss_local(
    pub: rsa.RSAPublicKey,
    data: bytes,
    sig: bytes,
    hash_alg: hashes.HashAlgorithm | utils.Prehashed,
    mgf_hash: hashes.HashAlgorithm,
    salt_len: int,
) -> bool:
    """Verify *sig* over *data* with RSA-PSS.

    *salt_len* is the EXACT integer salt length used when signing (e.g. 0 or 32).
    This is critical: passing AUTO would reject zero-salt ACVP groups.
    """
    pss_pad = padding.PSS(mgf=padding.MGF1(mgf_hash), salt_length=salt_len)
    try:
        pub.verify(sig, data, pss_pad, hash_alg)
        return True
    except InvalidSignature:
        return False


def rsa_pss_local_any_salt(
    pub: rsa.RSAPublicKey,
    data: bytes,
    sig: bytes,
    hash_alg: hashes.HashAlgorithm,
    mgf_hash: hashes.HashAlgorithm,
) -> bool:
    """Verify RSA-PSS accepting ANY salt length (``PSS.AUTO``).

    Answers "is this a cryptographically valid PSS signature for this key+message,
    regardless of salt length". Used to tell a module that produced a VALID PSS
    signature but did not honor the requested ``saltLen`` (an honest_deviation)
    apart from one that produced a genuinely INVALID signature (wrong_result).
    """
    pss_pad = padding.PSS(mgf=padding.MGF1(mgf_hash), salt_length=padding.PSS.AUTO)
    try:
        pub.verify(sig, data, pss_pad, hash_alg)
        return True
    except InvalidSignature:
        return False


# The COMPLETE MGF1 hash family a PKCS#11 module may use for RSA-PSS -- exactly
# the CKG_MGF1_* enum (SHA1/224/256/384/512 + the SHA3 family). The message digest
# is intrinsic to the signing mechanism (CKM_SHA*_RSA_PKCS_PSS) and is never varied;
# only the MGF1 hash is probed, since that is the parameter a module can silently
# substitute while still producing a cryptographically valid signature. The set
# MUST be complete: an out-of-set but valid MGF would recover as None and let the
# caller false-accuse a crypto break (wrong_result) -- the opposite of the intent.
_PSS_MGF_CANDIDATES: tuple[hashes.HashAlgorithm, ...] = (
    hashes.SHA1(),  # nosec B303
    hashes.SHA224(),
    hashes.SHA256(),
    hashes.SHA384(),
    hashes.SHA512(),
    hashes.SHA3_224(),
    hashes.SHA3_256(),
    hashes.SHA3_384(),
    hashes.SHA3_512(),
)


def rsa_pss_local_recover_mgf(
    pub: rsa.RSAPublicKey,
    data: bytes,
    sig: bytes,
    hash_alg: hashes.HashAlgorithm | utils.Prehashed,
) -> hashes.HashAlgorithm | None:
    """Return the MGF1 hash under which *sig* verifies as RSA-PSS (any salt), or None.

    Tries each standard MGF1 hash (:data:`_PSS_MGF_CANDIDATES`) with ``PSS.AUTO``
    salt. Used to tell a module that produced a VALID PSS signature with a
    non-requested MGF1 hash (an honest_deviation) apart from one whose signature
    is invalid under EVERY standard MGF (a real wrong_result, never masked).
    *hash_alg* is the message digest, intrinsic to the mechanism and never varied.
    """
    for mgf_hash in _PSS_MGF_CANDIDATES:
        pss_pad = padding.PSS(mgf=padding.MGF1(mgf_hash), salt_length=padding.PSS.AUTO)
        try:
            pub.verify(sig, data, pss_pad, hash_alg)
            return mgf_hash
        except InvalidSignature:
            continue
    return None


def ecdsa_der_local(
    pub: ec.EllipticCurvePublicKey,
    data: bytes,
    sig_der: bytes,
    hash_alg: hashes.HashAlgorithm,
) -> bool:
    """Verify a DER-encoded ECDSA signature over *data*.

    Unlike :func:`ecdsa_local` (raw ``r || s`` with a strict length
    contract), DER inputs from a confused module may be truncated or
    garbage: unparseable bytes verify as False (never raise), so callers
    can treat them as unproved output rather than a harness error.
    """
    try:
        pub.verify(sig_der, data, ec.ECDSA(hash_alg))
        return True
    except (InvalidSignature, ValueError):
        return False


def ecdsa_local(
    pub: ec.EllipticCurvePublicKey,
    data: bytes,
    sig_raw: bytes,
    hash_alg: hashes.HashAlgorithm,
    coord_len: int,
) -> bool:
    """Verify a raw (r || s) ECDSA signature over *data*.

    *coord_len* is the byte length of a single coordinate for the curve
    (e.g. 32 for P-256, 48 for P-384, 66 for P-521).

    Raises MalformedSignature (from split_raw_ecdsa) if len(sig_raw) != 2 * coord_len.
    That exception is intentionally not caught here — callers map it to xfail.
    """
    r, s = split_raw_ecdsa(sig_raw, coord_len)
    der = utils.encode_dss_signature(r, s)
    try:
        pub.verify(der, data, ec.ECDSA(hash_alg))
        return True
    except InvalidSignature:
        return False


def dsa_local(
    key: tuple[bytes, bytes, bytes, bytes],
    digest: bytes,
    signature: bytes,
) -> bool:
    """Verify a DSA signature of a digest, FIPS 186-4, 4.7. ``key`` is p, q, g and y.

    Done here, because the host's library will give up DSA. Another length than that of two
    numbers of the size of q raises MalformedSignature, as in ``ecdsa_local``.
    """
    p, q, g, y = (int.from_bytes(each, "big") for each in key)
    r, s = split_raw_ecdsa(signature, len(key[1]))
    if not (0 < r < q and 0 < s < q):
        return False
    hashed = int.from_bytes(digest[: len(key[1])], "big")  # q has whole bytes
    inverse = pow(s, -1, q)
    return pow(g, hashed * inverse % q, p) * pow(y, r * inverse % q, p) % p % q == r


def ecdsa_der_local_prehashed(
    pub: ec.EllipticCurvePublicKey,
    digest: bytes,
    sig_der: bytes,
    hash_alg: hashes.HashAlgorithm,
) -> bool:
    """Verify a DER ECDSA signature over an already-hashed *digest*.

    The CKM_ECDSA-style confusion arm: a module that signs the supplied
    digest bytes directly (no hash step, PKCS#11 v3.2 §6.3.1) escapes
    the hashing oracle, which hashes the digest a second time. Only
    callers whose input length equals the digest size may use this arm;
    anything else is not a digest and stays with the hashing oracle.
    Unparseable bytes verify as False, mirroring :func:`ecdsa_der_local`.
    """
    try:
        pub.verify(sig_der, digest, ec.ECDSA(utils.Prehashed(hash_alg)))
        return True
    except (InvalidSignature, ValueError):
        return False


def ecdsa_local_prehashed(
    pub: ec.EllipticCurvePublicKey,
    digest: bytes,
    sig_raw: bytes,
    hash_alg: hashes.HashAlgorithm,
    coord_len: int,
) -> bool:
    """Verify a raw (r || s) ECDSA signature over an already-hashed *digest*.

    Same contract as :func:`ecdsa_der_local_prehashed` for raw-encoded
    signatures; malformed coordinate splits propagate like :func:`ecdsa_local`.
    """
    r, s = split_raw_ecdsa(sig_raw, coord_len)
    der = utils.encode_dss_signature(r, s)
    try:
        pub.verify(der, digest, ec.ECDSA(utils.Prehashed(hash_alg)))
        return True
    except InvalidSignature:
        return False


type _MLDSAPublicKey = mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey

_ML_DSA_PUBLIC_KEYS: dict[int, type[_MLDSAPublicKey]] = {
    int(CKP_ML_DSA_44): mldsa.MLDSA44PublicKey,
    int(CKP_ML_DSA_65): mldsa.MLDSA65PublicKey,
    int(CKP_ML_DSA_87): mldsa.MLDSA87PublicKey,
}

#: Lengths in bytes, FIPS 204 table 2.
_ML_DSA_SIGNATURE_LENGTHS: dict[int, int] = {
    int(CKP_ML_DSA_44): 2420,
    int(CKP_ML_DSA_65): 3309,
    int(CKP_ML_DSA_87): 4627,
}


def ml_dsa_local(
    parameter_set: int,
    public_key: bytes,
    data: bytes,
    sig: bytes,
    *,
    context: bytes = b"",
    is_mu: bool = False,
) -> bool | None:
    """Verify an ML-DSA signature (FIPS 204).

    ``is_mu`` says that *data* is the message representative mu and not the message. The
    context is then already part of it.
    Returns None if the OpenSSL of this Python has no ML-DSA.
    """
    try:
        key = _ML_DSA_PUBLIC_KEYS[int(parameter_set)].from_public_bytes(public_key)
        if is_mu:
            key.verify_mu(sig, data)
        else:
            key.verify(sig, data, context or None)
    except InvalidSignature:
        return False
    except UnsupportedAlgorithm:
        return None
    return True


#: The last byte of the object identifier of a hash function, 2.16.840.1.101.3.4.2.x, and its
#: output for HashML-DSA. SHAKE128 gives 32 bytes there, and SHAKE256 64.
_PRE_HASHES: dict[str, tuple[int, Callable[[bytes], bytes]]] = {
    "SHA256": (1, lambda data: hashlib.sha256(data).digest()),
    "SHA384": (2, lambda data: hashlib.sha384(data).digest()),
    "SHA512": (3, lambda data: hashlib.sha512(data).digest()),
    "SHA224": (4, lambda data: hashlib.sha224(data).digest()),
    "SHA3_224": (7, lambda data: hashlib.sha3_224(data).digest()),
    "SHA3_256": (8, lambda data: hashlib.sha3_256(data).digest()),
    "SHA3_384": (9, lambda data: hashlib.sha3_384(data).digest()),
    "SHA3_512": (10, lambda data: hashlib.sha3_512(data).digest()),
    "SHAKE128": (11, lambda data: hashlib.shake_128(data).digest(32)),
    "SHAKE256": (12, lambda data: hashlib.shake_256(data).digest(64)),
}


def hash_ml_dsa_mu(
    public_key: bytes, hash_name: str, message: bytes, *, context: bytes = b""
) -> bytes:
    """The message representative mu of HashML-DSA.

    FIPS 204, algorithms 4 and 7. ``ml_dsa_local`` verifies a signature over it.
    """
    last_byte, pre_hash = _PRE_HASHES[hash_name]
    identifier = bytes.fromhex("06096086480165030402") + bytes([last_byte])
    formatted = b"\x01" + bytes([len(context)]) + context + identifier + pre_hash(message)
    of_the_key = hashlib.shake_256(public_key).digest(64)
    return hashlib.shake_256(of_the_key + formatted).digest(64)


def ml_dsa_public_key_length(parameter_set: int) -> int:
    """Length of a public key in bytes, FIPS 204 table 2."""
    return PUBLIC_KEY_BYTES[int(CKK_ML_DSA), int(parameter_set)]


def read_value_if_given(rs: Any, handle: int, *, label: str, secret: bool = False) -> bytes | None:
    """CKA_VALUE of an object in the token, or None if the module does not give it.

    For a caller that can also judge without the value. Only the value of a *secret* may be
    sensitive; any other key without a readable value is recorded, and the caller goes on.
    """
    try:
        attrs = read_attributes(rs.raw, rs.sh, handle, [CKA_VALUE], verify_delivery=True)
    except CkrAssertionError as exc:
        if not is_refusal(exc.rv):
            raise
        return None
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label=f"{label}: CKA_VALUE",
        reason="not_operational",
        inherit_mechanism=False,
        sensitive_is_conformant=secret,
        strict_delivery=True,
    )
    if value is MISSING_ATTRIBUTE:
        return None
    return bytes(value)


def require_ml_dsa_signature(
    parameter_set: int,
    public_key: bytes | None,
    data: bytes,
    sig: bytes,
    *,
    context: bytes = b"",
    is_mu: bool = False,
    label: str,
    mechanism: str,
    key_from: str = "the vector",
    source: str | None = None,
    vector_id: str | None = None,
) -> bool:
    """Fail unless *sig* is a signature over *data* that *public_key* verifies.

    Returns False if that cannot be computed here: this host has no ML-DSA, or the token does
    not give the public key. Then only the length was judged, and a note in the report of the
    test says so. ``key_from`` tells where the key is from.
    """

    def wrong(summary: str) -> NoReturn:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_Sign",
            mechanism=mechanism,
            expected="a signature that the public key verifies",
            actual=f"{len(sig)} bytes",
            summary=f"{label}: {summary}",
            source=source,
            vector_id=vector_id,
        )

    def only_the_length(why: str) -> bool:
        compliance.note(
            f"{label}: {why}: only the length of the signature was judged",
            compliance.ComplianceLevel.STANDARD,
            reference="FIPS 204, table 2",
            test_id=_enclosing_test_qualname(),
        )
        return False

    length = _ML_DSA_SIGNATURE_LENGTHS[int(parameter_set)]
    if len(sig) != length:
        wrong(f"C_Sign gave a signature of {len(sig)} bytes, and not the {length} of FIPS 204")
    if public_key is None:
        return only_the_length(f"no public key can be read from {key_from}")
    key_length = ml_dsa_public_key_length(parameter_set)
    if len(public_key) != key_length:
        return only_the_length(
            f"the public key from {key_from} has {len(public_key)} bytes, and not {key_length}"
        )
    verified = ml_dsa_local(parameter_set, public_key, data, sig, context=context, is_mu=is_mu)
    if verified is None:
        return only_the_length("this host has no ML-DSA")
    if not verified:
        under = " under the given context" if context else ""
        wrong(f"the output of C_Sign does not verify{under} with the public key from {key_from}")
    return True


def fail_own_ml_dsa_verify(
    *,
    label: str,
    mechanism: str,
    host_verified: bool,
    source: str | None = None,
    vector_id: str | None = None,
) -> NoReturn:
    """C_Verify refused the signature that C_Sign of the same module made."""
    if host_verified:
        told = "the signature is right, so C_Verify is wrong"
    else:
        told = "one of the two is wrong, and nothing here can tell which"
    fail_as(
        "self_contradiction",
        kind="crypto",
        label=label,
        operation="C_Verify",
        mechanism=mechanism,
        summary=f"{label}: C_Verify refuses the signature that C_Sign made: {told}",
        source=source,
        vector_id=vector_id,
    )


def verify_roundtrip(
    rs: Any,
    *,
    mechanism: CKM | int,
    data: bytes,
    signature: bytes,
    local: Callable[[], bool],
    module_pub_handle: int,
    mech_param: PackedMechanism | None = None,
    label: str,
) -> None:
    """Judge a ROUNDTRIP signature: local oracle is the always-run authority.

    *local* is a no-arg callable returning True iff the local python-cryptography
    oracle accepts the module-produced *signature*. *module_pub_handle* is the
    handle the module's own C_Verify should use; *verify_single* runs that verify.

    Outcomes:

    1. *local* raises :class:`MalformedSignature` -> :func:`judge_wrong_width`: fail
       ``wrong_result``, or xfail for the DER form of a signature.
    2. *local* returns False -> fail ``wrong_result`` (kind=crypto): the module's
       OWN signature is invalid by cross-verify -- a real crypto break.
    3. module C_Verify raises :class:`CkrAssertionError`:
       - rv in :data:`_MODULE_VERIFY_UNUSABLE_RVS` -> ``return`` (pass): the module
         cannot verify here, so its real result stands; the verify-capability
         finding belongs to a separate test. That excuses no module that did the
         same before, or that lost the key it made.
       - otherwise -> :func:`judge_refused_genuine`: xfail for OPERATION_ACTIVE /
         PARAM_INVALID / etc., unless the module did the same before.
    4. module C_Verify returns False (and *local* accepted) -> fail
       ``self_contradiction`` (kind=crypto): the module rejected a signature the
       local oracle accepts as valid.
    5. local valid AND module valid -> ``return`` (pass).
    """
    try:
        local_ok = local()
    except MalformedSignature as exc:
        judge_wrong_width(exc, signature, label=label, operation="C_Sign")

    if not local_ok:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            summary=f"{label}: module signature INVALID by local cross-verify",
        )

    try:
        mod_ok = verify_single(
            rs.raw,
            rs.sh,
            module_pub_handle,
            mechanism,
            data,
            signature,
            mech_param=mech_param,
        )
    except CkrAssertionError as exc:
        exc.may_be_wrong = False  # the signature is right, as shown above
        if exc.rv in _MODULE_VERIFY_UNUSABLE_RVS and not exc.contradicts:
            return
        judge_refused_genuine(exc, label)

    if not mod_ok:
        fail_as(
            "self_contradiction",
            kind="crypto",
            label=label,
            summary=(
                f"{label}: module C_Verify rejected a signature local cross-verify accepts as valid"
            ),
        )
