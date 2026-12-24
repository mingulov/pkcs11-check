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

from collections.abc import Callable
from typing import Any, NoReturn

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa, utils

from pkcs11_check import compliance
from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.recipes import verify_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKM, CKP_ML_DSA_44, CKP_ML_DSA_65, CKP_ML_DSA_87
from pkcs11_check.testcases._capability_claims import _enclosing_test_qualname
from pkcs11_check.testcases._ec_export import MalformedSignature as MalformedSignature  # re-export
from pkcs11_check.testcases._ec_export import split_raw_ecdsa
from pkcs11_check.testcases._signature_policy import (
    MODULE_VERIFY_UNUSABLE_RVS as _MODULE_VERIFY_UNUSABLE_RVS,
)
from pkcs11_check.testcases._signature_policy import (
    signature_rejected_or_xfail,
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
    hash_alg: hashes.HashAlgorithm,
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
    hash_alg: hashes.HashAlgorithm,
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

#: Length of a signature in bytes, FIPS 204 table 2.
_ML_DSA_SIGNATURE_LENGTHS: dict[int, int] = {
    int(CKP_ML_DSA_44): 2420,
    int(CKP_ML_DSA_65): 3309,
    int(CKP_ML_DSA_87): 4627,
}


def ml_dsa_local(
    parameter_set: int, public_key: bytes, data: bytes, sig: bytes, *, is_mu: bool = False
) -> bool | None:
    """Verify an ML-DSA signature with an empty context (FIPS 204).

    ``is_mu`` says that *data* is the message representative mu and not the message.
    Returns None if the OpenSSL of this Python has no ML-DSA.
    """
    try:
        key = _ML_DSA_PUBLIC_KEYS[int(parameter_set)].from_public_bytes(public_key)
        if is_mu:
            key.verify_mu(sig, data)
        else:
            key.verify(sig, data)
    except InvalidSignature:
        return False
    except UnsupportedAlgorithm:
        return None
    return True


def require_ml_dsa_signature(
    parameter_set: int,
    public_key: bytes,
    data: bytes,
    sig: bytes,
    *,
    is_mu: bool = False,
    label: str,
    mechanism: str,
    source: str | None = None,
    vector_id: str | None = None,
) -> bool:
    """Fail unless *sig* is a signature over *data* that *public_key* verifies.

    Returns False if this host has no ML-DSA. Then only the length was judged, and a note
    in the report of the test says so.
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

    length = _ML_DSA_SIGNATURE_LENGTHS[int(parameter_set)]
    if len(sig) != length:
        wrong(f"the signature has {len(sig)} bytes, and not the {length} of FIPS 204")
    verified = ml_dsa_local(parameter_set, public_key, data, sig, is_mu=is_mu)
    if verified is False:
        wrong("the signature does not verify with the public key")
    if verified is None:
        compliance.note(
            f"{label}: this host has no ML-DSA to verify the signature: only the length was judged",
            compliance.ComplianceLevel.STANDARD,
            reference="FIPS 204, table 2",
            test_id=_enclosing_test_qualname(),
        )
    return verified is True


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

    1. *local* raises :class:`MalformedSignature` -> xfail ``nonspec_reject`` (a
       malformed signature WIDTH is never a crypto fail).
    2. *local* returns False -> fail ``wrong_result`` (kind=crypto): the module's
       OWN signature is invalid by cross-verify -- a real crypto break.
    3. module C_Verify raises :class:`CkrAssertionError`:
       - rv in :data:`_MODULE_VERIFY_UNUSABLE_RVS` -> ``return`` (pass): the module
         cannot verify here, so its real result stands; the verify-capability
         finding belongs to a separate test.
       - otherwise -> :func:`signature_rejected_or_xfail` (-> xfail for
         OPERATION_ACTIVE / PARAM_INVALID / etc.) and ``return``. NEVER re-raise.
    4. module C_Verify returns False (and *local* accepted) -> fail
       ``self_contradiction`` (kind=crypto): the module rejected a signature the
       local oracle accepts as valid.
    5. local valid AND module valid -> ``return`` (pass).
    """
    try:
        local_ok = local()
    except MalformedSignature as exc:
        xfail_as(
            "nonspec_reject",
            kind="metadata",
            label=label,
            summary=f"{label}: module signature has non-spec width: {exc}",
        )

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
        if getattr(exc, "rv", None) in _MODULE_VERIFY_UNUSABLE_RVS:
            return
        signature_rejected_or_xfail(exc, label)
        return

    if not mod_ok:
        fail_as(
            "self_contradiction",
            kind="crypto",
            label=label,
            summary=(
                f"{label}: module C_Verify rejected a signature local cross-verify accepts as valid"
            ),
        )
