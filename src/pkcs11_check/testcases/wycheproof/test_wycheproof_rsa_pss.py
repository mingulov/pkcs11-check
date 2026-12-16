"""Wycheproof RSA-PSS signature verification vectors.

Tests RSA-PSS (PKCS#1 v2.1) across key sizes 2048/3072/4096 with
SHA-1/SHA-224/SHA-256/SHA-384/SHA-512 and varying salt lengths.
"""

from __future__ import annotations

from typing import Any, NoReturn

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check.classification import classify, set_params
from pkcs11_check.raw.pack import mech_pss
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    get_session_info,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_VERIFY,
    CKG_MGF1_SHA1,
    CKG_MGF1_SHA3_224,
    CKG_MGF1_SHA3_256,
    CKG_MGF1_SHA3_384,
    CKG_MGF1_SHA3_512,
    CKG_MGF1_SHA224,
    CKG_MGF1_SHA256,
    CKG_MGF1_SHA384,
    CKG_MGF1_SHA512,
    CKM_RSA_PKCS_PSS,
    CKM_SHA1_RSA_PKCS_PSS,
    CKM_SHA3_224,
    CKM_SHA3_224_RSA_PKCS_PSS,
    CKM_SHA3_256,
    CKM_SHA3_256_RSA_PKCS_PSS,
    CKM_SHA3_384,
    CKM_SHA3_384_RSA_PKCS_PSS,
    CKM_SHA3_512,
    CKM_SHA3_512_RSA_PKCS_PSS,
    CKM_SHA224,
    CKM_SHA224_RSA_PKCS_PSS,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384,
    CKM_SHA384_RSA_PKCS_PSS,
    CKM_SHA512,
    CKM_SHA512_RSA_PKCS_PSS,
    CKM_SHA_1,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_ACTIVE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._operability import (
    Operability,
    not_operational_reason,
    xfail_vacuous_reject,
)
from pkcs11_check.testcases._rsa_pss_operability import (
    pss_combo_operability,
    pss_raw_operability,
    raw_pss_digest,
)
from pkcs11_check.testcases._signature_policy import signature_rejected_or_xfail
from pkcs11_check.testcases.conftest import (
    import_rsa_public_key_negotiated,
    is_known_error,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.wycheproof._key_decoders import pkcs11_bigint_from_hex

pytestmark = pytest.mark.wycheproof

from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached  # noqa: E402

# Cache of RSA key sizes (in bits) that the module rejected on import.
# Populated on first failure; subsequent tests with the same key size skip
# immediately without attempting another C_CreateObject probe.
_UNSUPPORTED_RSA_KEY_SIZES: set[int] = set()

_RSA_PUBLIC_IMPORT_UNSUPPORTED_CKRS = (
    CKR_KEY_SIZE_RANGE,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
)

_RSA_PSS_RUNTIME_REJECT_CKRS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    # Collateral of a stale verify op the provider leaked after a prior
    # reject (spec violation, reported as a FAIL by
    # test_operation_termination.py): the poisoned C_*Init never evaluated
    # THIS vector's signature, so it is a clean non-evaluating reject.
    CKR_OPERATION_ACTIVE,
)

# Canned message for the operational probe -- arbitrary content.
_RsaPssFingerprint = tuple[int, int, int, int, bytes, bytes, bytes, bytes]


def _pkcs11_rsa_pss_fingerprint(test: dict[str, Any]) -> _RsaPssFingerprint | None:
    """Return PKCS#11-visible RSA-PSS verify inputs for duplicate detection."""
    try:
        public_key = test["_group"].get("publicKey", {})
        return (
            int(test["_mechanism"]),
            int(test["_hash_mech"]),
            int(test["_mgf"]),
            int(test["_sLen"]),
            pkcs11_bigint_from_hex(public_key.get("modulus", "")),
            pkcs11_bigint_from_hex(public_key.get("publicExponent", "")),
            bytes.fromhex(test["msg"]),
            bytes.fromhex(test["sig"]),
        )
    except (KeyError, TypeError, ValueError, OverflowError):
        return None


def _canonical_duplicate_id(entries: list[tuple[str, dict[str, Any]]]) -> str:
    """Choose the most PKCS#11-meaningful representative for duplicate vectors."""
    for preferred in ("valid", "acceptable"):
        for vec_id, test in entries:
            if test["result"] == preferred:
                return vec_id
    return entries[0][0]


def _mark_pkcs11_duplicate_vectors(vectors: list[tuple[str, dict[str, Any]]]) -> None:
    groups: dict[_RsaPssFingerprint, list[tuple[str, dict[str, Any]]]] = {}
    for vec_id, test in vectors:
        fingerprint = _pkcs11_rsa_pss_fingerprint(test)
        if fingerprint is not None:
            groups.setdefault(fingerprint, []).append((vec_id, test))
    for entries in groups.values():
        if len(entries) < 2:
            continue
        duplicate_of = _canonical_duplicate_id(entries)
        for vec_id, test in entries:
            if vec_id != duplicate_of:
                test["_pkcs11_duplicate_of"] = duplicate_of


# Map hash names to PKCS#11 mechanisms and hash mechanisms for PSS params
_SHA_MECHANISMS: dict[str, int] = {
    "SHA-1": CKM_SHA1_RSA_PKCS_PSS,
    "SHA-224": CKM_SHA224_RSA_PKCS_PSS,
    "SHA-256": CKM_SHA256_RSA_PKCS_PSS,
    "SHA-384": CKM_SHA384_RSA_PKCS_PSS,
    "SHA-512": CKM_SHA512_RSA_PKCS_PSS,
    "SHA3-224": CKM_SHA3_224_RSA_PKCS_PSS,
    "SHA3-256": CKM_SHA3_256_RSA_PKCS_PSS,
    "SHA3-384": CKM_SHA3_384_RSA_PKCS_PSS,
    "SHA3-512": CKM_SHA3_512_RSA_PKCS_PSS,
}

_SHA_HASH_MECHS: dict[str, int] = {
    "SHA-1": CKM_SHA_1,
    "SHA-224": CKM_SHA224,
    "SHA-256": CKM_SHA256,
    "SHA-384": CKM_SHA384,
    "SHA-512": CKM_SHA512,
    "SHA3-224": CKM_SHA3_224,
    "SHA3-256": CKM_SHA3_256,
    "SHA3-384": CKM_SHA3_384,
    "SHA3-512": CKM_SHA3_512,
}

_SHA_MGFS: dict[str, int] = {
    "SHA-1": CKG_MGF1_SHA1,
    "SHA-224": CKG_MGF1_SHA224,
    "SHA-256": CKG_MGF1_SHA256,
    "SHA-384": CKG_MGF1_SHA384,
    "SHA-512": CKG_MGF1_SHA512,
    "SHA3-224": CKG_MGF1_SHA3_224,
    "SHA3-256": CKG_MGF1_SHA3_256,
    "SHA3-384": CKG_MGF1_SHA3_384,
    "SHA3-512": CKG_MGF1_SHA3_512,
}

# Mechanism display names for availability checking
_MECH_DISPLAY: dict[int, str] = {
    CKM_SHA1_RSA_PKCS_PSS: "SHA1_RSA_PKCS_PSS",
    CKM_SHA224_RSA_PKCS_PSS: "SHA224_RSA_PKCS_PSS",
    CKM_SHA256_RSA_PKCS_PSS: "SHA256_RSA_PKCS_PSS",
    CKM_SHA384_RSA_PKCS_PSS: "SHA384_RSA_PKCS_PSS",
    CKM_SHA512_RSA_PKCS_PSS: "SHA512_RSA_PKCS_PSS",
    CKM_SHA3_224_RSA_PKCS_PSS: "SHA3_224_RSA_PKCS_PSS",
    CKM_SHA3_256_RSA_PKCS_PSS: "SHA3_256_RSA_PKCS_PSS",
    CKM_SHA3_384_RSA_PKCS_PSS: "SHA3_384_RSA_PKCS_PSS",
    CKM_SHA3_512_RSA_PKCS_PSS: "SHA3_512_RSA_PKCS_PSS",
}

# RSA-PSS vector files - standard and parameterized variants that map to
# the existing PKCS#11 PSS mechanism family.
_PSS_FILES = sorted(
    f.name
    for f in WYCHEPROOF_DIR.glob("rsa_pss_*_test.json")
    if f.exists() and "shake" not in f.name
)


def _load_pss_vectors() -> list[tuple[str, dict[str, Any]]]:
    """Load all standard RSA-PSS vectors."""
    vectors = []
    for filename in _PSS_FILES:
        path = WYCHEPROOF_DIR / filename
        if not path.exists():
            continue
        data = load_json_cached(path)
        for group in data["testGroups"]:
            sha = group.get("sha", "")
            mgf_sha = group.get("mgfSha", sha)
            mechanism = _SHA_MECHANISMS.get(sha)
            hash_mech = _SHA_HASH_MECHS.get(sha)
            mgf = _SHA_MGFS.get(mgf_sha)
            if mechanism is None or hash_mech is None or mgf is None:
                continue
            s_len = group.get("sLen", 0)
            for test in group["tests"]:
                test["_group"] = {k: v for k, v in group.items() if k != "tests"}
                test["_mechanism"] = mechanism
                test["_sLen"] = s_len
                test["_sha"] = sha
                test["_mgf_sha"] = mgf_sha
                test["_hash_mech"] = hash_mech
                test["_mgf"] = mgf
                test["_file"] = filename
                vec_id = f"{filename}:tc{test['tcId']}-{test['result']}"
                vectors.append((vec_id, test))
    _mark_pkcs11_duplicate_vectors(vectors)
    return vectors


_ALL_PSS_VECTORS = _load_pss_vectors()


def _xfail_if_rsa_pss_runtime_reject(exc: AssertionError, label: str) -> NoReturn:
    """Classify advertised RSA-PSS parameter/runtime rejects as findings."""
    xfail_if_known_ckr(
        exc,
        _RSA_PSS_RUNTIME_REJECT_CKRS,
        f"{label}: advertised RSA-PSS parameters are not operational",
    )
    raise exc


_CRYPTOGRAPHY_HASHES: dict[str, type[hashes.HashAlgorithm]] = {
    "SHA-1": hashes.SHA1,
    "SHA-224": hashes.SHA224,
    "SHA-256": hashes.SHA256,
    "SHA-384": hashes.SHA384,
    "SHA-512": hashes.SHA512,
    "SHA3-224": hashes.SHA3_224,
    "SHA3-256": hashes.SHA3_256,
    "SHA3-384": hashes.SHA3_384,
    "SHA3-512": hashes.SHA3_512,
}


def _pss_valid_under_auto_salt(
    n: bytes, e: bytes, msg: bytes, sig: bytes, sha: str, mgf_sha: str
) -> bool | None:
    """Reference RSA-PSS verification with the salt length recovered from the signature.

    Discriminates the two acceptance classes of a Wycheproof "invalid" PSS
    vector: a GENUINE signature re-signed with a different salt length than
    the declared ``sLen`` (only producible with the private key; True) versus
    a modified/garbage signature whose acceptance is a padding-check bypass
    (False). Pure public-key math -- the provider is not involved. None when
    the reference backend cannot represent the combo; callers keep the strict
    hard-fail then (a real finding is never masked).
    """
    hash_cls = _CRYPTOGRAPHY_HASHES.get(sha)
    mgf_cls = _CRYPTOGRAPHY_HASHES.get(mgf_sha)
    if hash_cls is None or mgf_cls is None:
        return None
    try:
        pub = rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
        pub.verify(
            sig,
            msg,
            padding.PSS(mgf=padding.MGF1(mgf_cls()), salt_length=padding.PSS.AUTO),
            hash_cls(),
        )
        return True
    except InvalidSignature:
        return False
    except (UnsupportedAlgorithm, ValueError, TypeError):
        return None


def _run_pss_verify_leg(
    rs: Any,
    pub_key: Any,
    vec: dict[str, Any],
    vec_id: str,
    *,
    mechanism: int,
    verify_input: bytes,
    sig: bytes,
    pss_param: Any,
    msg: bytes,
    modulus: bytes,
    exponent: bytes,
    probe: Any,
) -> None:
    """Shared combined/raw PSS verify leg: params, verify, classification.

    ``verify_input`` is the original message for combined mechanisms and
    the externally computed digest for the raw prehashed mechanism;
    ``probe`` is the leg's own operability probe (never the sibling
    leg's, so a broken raw path cannot hide behind a working combined
    roundtrip or vice versa). ``sig`` is decoded by the caller BEFORE
    the public key is imported, so preparation failures never leak
    the imported session object.
    """
    result = vec["result"]
    s_len = vec["_sLen"]

    verified: bool | None = None
    try:
        verified = verify_single(
            rs.raw, rs.sh, pub_key, mechanism, verify_input, sig, mech_param=pss_param
        )
    except AssertionError as exc:
        if result == "valid":
            _xfail_if_rsa_pss_runtime_reject(exc, vec_id)
        # result != "valid": a clean refusal of a non-valid vector. Returning
        # False = clean signature reject; on a NOT_OPERATIONAL combo that reject
        # is vacuous only for "invalid" vectors (the signature was never
        # evaluated) -> xfail.  "acceptable" vectors cleanly refused are a
        # legitimate honest deviation regardless of the combo probe verdict --
        # xfail/re-raise paths inside signature_rejected_or_xfail never reach
        # the downgrade line below.
        signature_rejected_or_xfail(exc, vec_id)
        if result == "invalid":
            xfail_vacuous_reject(
                probe(),
                label=f"{vec_id}: invalid-PSS reject",
            )
        return
    finally:
        destroy_quietly(rs.raw, rs.sh, pub_key)

    # --- outcome classification (probe calls must live here, outside the
    # narrow try/except above, so plain AssertionErrors from the probe are
    # never re-caught and misrouted through _xfail_if_rsa_pss_runtime_reject) ---
    if result == "invalid":
        if verified:
            # Discriminate the acceptance class with a reference auto-salt
            # verification (pure public-key math): a GENUINE signature whose
            # salt length merely differs from the declared sLen is only
            # producible with the private key -- accepting it is salt-length
            # policy leniency (the verifier recovers the salt, RFC 8017),
            # an honest deviation, not a forgery. Anything else that
            # verifies is a padding-check bypass and stays a hard fail.
            if (
                _pss_valid_under_auto_salt(
                    modulus, exponent, msg, sig, vec["_sha"], vec["_mgf_sha"]
                )
                is True
            ):
                classify(
                    "honest_deviation",
                    label=vec_id,
                    summary=(
                        f"{vec_id}: accepted a genuine PSS signature whose salt length "
                        f"differs from the declared sLen={s_len} -- salt-length policy "
                        "not enforced (not forgeable without the private key)"
                    ),
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            classify(
                "accepted_invalid",
                kind="crypto",
                label=vec_id,
                summary=f"Invalid RSA-PSS sig {vec_id} accepted by module",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        # The invalid vector was rejected -- genuine only if the (mech, hash,
        # mgf, sLen) combo actually signs+verifies. A combo that is
        # NOT_OPERATIONAL refuses everything, so the signature was never
        # evaluated -> vacuous reject (xfail). INCONCLUSIVE (keypair staging
        # refused, no combo evidence) leaves the legacy pass untouched.
        xfail_vacuous_reject(
            probe(),
            label=f"{vec_id}: invalid-PSS reject",
        )
        return
    if result == "valid" and not verified:
        combo = probe()
        if combo.status is Operability.NOT_OPERATIONAL:
            classify(
                "not_operational",
                label=vec_id,
                summary=(
                    f"Valid {vec_id} rejected; sign+verify roundtrip with the same "
                    f"(mech, hash, mgf, sLen={s_len}) is not operational ({combo.detail}) "
                    "-- advertised but not operational"
                ),
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        if combo.status is Operability.INCONCLUSIVE:
            classify(
                "honest_deviation",
                label=vec_id,
                summary=(
                    f"Valid {vec_id} rejected; PSS combo probe inconclusive ({combo.detail}) "
                    "-- cannot distinguish deviation from module bug, recorded as xfail"
                ),
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        classify(
            "wrong_result",
            kind="crypto",
            label=vec_id,
            summary=f"Valid RSA-PSS sig {vec_id} rejected by module",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )

    get_session_info(rs.raw, rs.sh)


@pytest.mark.parametrize("vec_id,vec", _ALL_PSS_VECTORS, ids=[v[0] for v in _ALL_PSS_VECTORS])
def test_rsa_pss(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """RSA-PSS signature verification from Wycheproof vectors."""
    rs = p11_module_session
    mechanism = vec["_mechanism"]
    name = _MECH_DISPLAY.get(mechanism, "RSA_PKCS_PSS")
    if not rs.has_mechanism(name):
        pytest.skip(f"{name} not supported")

    if duplicate_of := vec.get("_pkcs11_duplicate_of"):
        pytest.skip(f"Duplicate PKCS#11 RSA-PSS operation input; representative: {duplicate_of}")

    msg = bytes.fromhex(vec["msg"])
    mechanism = vec["_mechanism"]
    group = vec["_group"]
    s_len = vec["_sLen"]
    hash_mech = vec["_hash_mech"]
    mgf = vec["_mgf"]

    pk = group.get("publicKey", {})
    modulus_hex = pk.get("modulus", "")
    exp_hex = pk.get("publicExponent", "")
    if not modulus_hex or not exp_hex:
        pytest.skip("No RSA public key in vector group")

    modulus = pkcs11_bigint_from_hex(modulus_hex)
    exponent = pkcs11_bigint_from_hex(exp_hex)
    key_bits = len(modulus) * 8
    set_params({"rsa_bits": str(key_bits), "hash": str(vec.get("_sha", ""))})

    if key_bits in _UNSUPPORTED_RSA_KEY_SIZES:
        classify(
            "not_operational",
            summary=not_operational_reason(
                f"{name}:key-import",
                f"RSA {key_bits}-bit key import refused (cached)",
            ),
        )

    # Decode + pack before importing the key: preparation failures
    # must never leak the imported session object.
    sig = bytes.fromhex(vec["sig"])
    pss_param = mech_pss(mechanism, hash_mech=hash_mech, mgf=mgf, salt_len=s_len)
    try:
        pub_key = import_rsa_public_key_negotiated(
            rs,
            n=modulus,
            e=exponent,
            attrs={CKA_VERIFY: True},
        )
    except AssertionError as exc:
        if not isinstance(exc, CkrAssertionError):
            raise
        # Only cache permanent key-size rejections, not transient errors.
        if is_known_error(exc, _RSA_PUBLIC_IMPORT_UNSUPPORTED_CKRS):
            _UNSUPPORTED_RSA_KEY_SIZES.add(key_bits)
        classify(
            "not_operational",
            summary=not_operational_reason(
                f"{name}:key-import",
                f"RSA {key_bits}-bit: {ckr_name(exc.rv)}",
            ),
        )

    _run_pss_verify_leg(
        rs,
        pub_key,
        vec,
        vec_id,
        mechanism=mechanism,
        verify_input=msg,
        sig=sig,
        pss_param=pss_param,
        msg=msg,
        modulus=modulus,
        exponent=exponent,
        probe=lambda: pss_combo_operability(rs, mechanism, hash_mech, mgf, s_len),
    )


def _load_raw_pss_vectors() -> list[tuple[str, dict[str, Any]]]:
    """Representatives per combined fingerprint, plus the named tc3s.

    The raw operation input (digest, raw mechanism) differs from the
    combined one (message), so raw execution reuses the same grouping;
    the two issue-named tc3 vectors execute even when deduped to their
    ``_params`` twins in the combined leg.
    """
    representatives = [(vid, t) for vid, t in _ALL_PSS_VECTORS if not t.get("_pkcs11_duplicate_of")]
    forced_ids = {
        "rsa_pss_2048_sha256_mgf1_0_test.json:tc3-valid",
        "rsa_pss_2048_sha256_mgf1_32_test.json:tc3-valid",
    }
    seen = {vid for vid, _ in representatives}
    forced = [(vid, t) for vid, t in _ALL_PSS_VECTORS if vid in forced_ids and vid not in seen]
    return representatives + forced


_RAW_PSS_VECTORS = _load_raw_pss_vectors()


@pytest.mark.parametrize(
    "vec_id,vec", _RAW_PSS_VECTORS, ids=[f"raw:{v[0]}" for v in _RAW_PSS_VECTORS]
)
def test_rsa_pss_raw(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """Raw CKM_RSA_PKCS_PSS verification over the externally computed digest."""
    rs = p11_module_session
    if not rs.has_mechanism("RSA_PKCS_PSS"):
        pytest.skip("RSA_PKCS_PSS not supported")

    msg = bytes.fromhex(vec["msg"])
    group = vec["_group"]
    hash_mech = vec["_hash_mech"]
    mgf = vec["_mgf"]
    s_len = vec["_sLen"]

    pk = group.get("publicKey", {})
    modulus_hex = pk.get("modulus", "")
    exp_hex = pk.get("publicExponent", "")
    if not modulus_hex or not exp_hex:
        pytest.skip("No RSA public key in vector group")

    modulus = pkcs11_bigint_from_hex(modulus_hex)
    exponent = pkcs11_bigint_from_hex(exp_hex)
    key_bits = len(modulus) * 8
    leg_id = f"{vec_id}[raw]"
    set_params({"rsa_bits": str(key_bits), "hash": str(vec.get("_sha", ""))})

    if key_bits in _UNSUPPORTED_RSA_KEY_SIZES:
        classify(
            "not_operational",
            summary=not_operational_reason(
                "RSA_PKCS_PSS:key-import",
                f"RSA {key_bits}-bit key import refused (cached)",
            ),
        )

    # Decode + digest + pack before importing the key (cleanup ordering).
    sig = bytes.fromhex(vec["sig"])
    digest = raw_pss_digest(str(vec["_sha"]), msg)
    pss_param = mech_pss(int(CKM_RSA_PKCS_PSS), hash_mech=hash_mech, mgf=mgf, salt_len=s_len)
    try:
        pub_key = import_rsa_public_key_negotiated(
            rs,
            n=modulus,
            e=exponent,
            attrs={CKA_VERIFY: True},
        )
    except AssertionError as exc:
        if not isinstance(exc, CkrAssertionError):
            raise
        if is_known_error(exc, _RSA_PUBLIC_IMPORT_UNSUPPORTED_CKRS):
            _UNSUPPORTED_RSA_KEY_SIZES.add(key_bits)
        classify(
            "not_operational",
            summary=not_operational_reason(
                "RSA_PKCS_PSS:key-import",
                f"RSA {key_bits}-bit: {ckr_name(exc.rv)}",
            ),
        )

    _run_pss_verify_leg(
        rs,
        pub_key,
        vec,
        leg_id,
        mechanism=int(CKM_RSA_PKCS_PSS),
        verify_input=digest,
        sig=sig,
        pss_param=pss_param,
        msg=msg,
        modulus=modulus,
        exponent=exponent,
        probe=lambda: pss_raw_operability(rs, hash_mech, mgf, s_len, str(vec["_sha"])),
    )
