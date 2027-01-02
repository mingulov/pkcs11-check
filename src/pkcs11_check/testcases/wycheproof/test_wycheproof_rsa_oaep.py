"""Wycheproof RSA-OAEP decryption vectors.

Tests RSA-OAEP across key sizes 2048/3072/4096 with various hash
and MGF combinations. Imports RSA private key, decrypts ciphertext,
compares against expected plaintext.
"""

from __future__ import annotations

from functools import partial
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import classify, set_params
from pkcs11_check.raw.pack import mech_oaep
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKG_MGF1_SHA1,
    CKG_MGF1_SHA224,
    CKG_MGF1_SHA256,
    CKG_MGF1_SHA384,
    CKG_MGF1_SHA512,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA512_224,
    CKM_SHA512_256,
    CKM_SHA_1,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._announced_sizes import classify_refused_before
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._operability import (
    Operability,
    OperabilityResult,
    fail_if_control_is_wrong,
    not_operational_reason,
    probe_operability,
    refused_control,
    xfail_if_start_refused,
    xfail_vacuous_reject,
)
from pkcs11_check.testcases._optional_values import oaep_choice, optional_choice
from pkcs11_check.testcases._provisioning import provision_rsa_private_key
from pkcs11_check.testcases.conftest import (
    assert_correct,
    is_known_error,
    reject_or_classify,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.wycheproof._key_decoders import pkcs11_bigint_from_hex
from pkcs11_check.testcases.wycheproof._origin import identified_rows

pytestmark = pytest.mark.wycheproof

from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached  # noqa: E402

# The kinds of keys that the module refused: size in bits, public exponent, and whether the key has
# more than two primes. The next vectors with such a key do not ask again.
_REFUSED_RSA_KEYS: dict[tuple[int, int, bool], CkrAssertionError] = {}

_RSA_PRIVATE_IMPORT_UNSUPPORTED_CKRS = (
    CKR_KEY_SIZE_RANGE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
)

_RSA_OAEP_RUNTIME_REJECT_CKRS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

_RSA_OAEP_NEGATIVE_REJECT_CKRS = (
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
)

# Map Wycheproof sha names to PKCS#11 hash mechanisms and MGFs for OAEP params
_SHA_HASH_MECHS: dict[str, int] = {
    "SHA-1": CKM_SHA_1,
    "SHA-224": CKM_SHA224,
    "SHA-256": CKM_SHA256,
    "SHA-384": CKM_SHA384,
    "SHA-512": CKM_SHA512,
    # Truncated SHA-512 OAEP hashAlg. PKCS#11 has no CKG_MGF1_SHA512_224/256,
    # so only vectors whose MGF hash *does* have a constant (e.g. mgf1sha1)
    # are runnable; the rest skip cleanly via the param-mapping guard below.
    "SHA-512/224": CKM_SHA512_224,
    "SHA-512/256": CKM_SHA512_256,
}

_SHA_MGFS: dict[str, int] = {
    "SHA-1": CKG_MGF1_SHA1,
    "SHA-224": CKG_MGF1_SHA224,
    "SHA-256": CKG_MGF1_SHA256,
    "SHA-384": CKG_MGF1_SHA384,
    "SHA-512": CKG_MGF1_SHA512,
}

# RSA-OAEP files - same hash and mixed hash/MGF combinations
_OAEP_FILES = [
    # Same hash/MGF
    "rsa_oaep_2048_sha1_mgf1sha1_test.json",
    "rsa_oaep_2048_sha224_mgf1sha224_test.json",
    "rsa_oaep_2048_sha256_mgf1sha256_test.json",
    "rsa_oaep_2048_sha384_mgf1sha384_test.json",
    "rsa_oaep_2048_sha512_mgf1sha512_test.json",
    "rsa_oaep_3072_sha256_mgf1sha256_test.json",
    "rsa_oaep_3072_sha512_mgf1sha512_test.json",
    "rsa_oaep_4096_sha256_mgf1sha256_test.json",
    "rsa_oaep_4096_sha512_mgf1sha512_test.json",
    # Mixed hash/MGF (hash != mgfSha)
    "rsa_oaep_2048_sha224_mgf1sha1_test.json",
    "rsa_oaep_2048_sha256_mgf1sha1_test.json",
    "rsa_oaep_2048_sha384_mgf1sha1_test.json",
    "rsa_oaep_2048_sha512_mgf1sha1_test.json",
    "rsa_oaep_3072_sha256_mgf1sha1_test.json",
    "rsa_oaep_3072_sha512_mgf1sha1_test.json",
    "rsa_oaep_4096_sha256_mgf1sha1_test.json",
    "rsa_oaep_4096_sha512_mgf1sha1_test.json",
    # Truncated SHA-512 hashAlg (mgf1sha1 runs; mgf1sha512_224/256 skip --
    # PKCS#11 has no CKG_MGF1_SHA512_224/256 to express those MGFs)
    "rsa_oaep_2048_sha512_224_mgf1sha1_test.json",
    "rsa_oaep_2048_sha512_224_mgf1sha512_224_test.json",
    "rsa_oaep_3072_sha512_256_mgf1sha1_test.json",
    "rsa_oaep_3072_sha512_256_mgf1sha512_256_test.json",
    "rsa_three_primes_oaep_2048_sha1_mgf1sha1_test.json",
    "rsa_three_primes_oaep_3072_sha224_mgf1sha224_test.json",
    "rsa_three_primes_oaep_4096_sha256_mgf1sha256_test.json",
    # Misc - various parameter combinations in one file
    "rsa_oaep_misc_test.json",
]


# PKCS#11-visible OAEP decryption inputs: (modulus, ciphertext, hashAlg,
# mgf, label). Two vectors that differ only in fields PKCS#11 cannot see drive
# the identical C_Decrypt and are deduplicated (see sibling wycheproof tests).
_OaepFingerprint = tuple[bytes, bytes, str, str, bytes]


def _pkcs11_oaep_fingerprint(test: dict[str, Any]) -> _OaepFingerprint | None:
    """Return PKCS#11-visible RSA-OAEP decrypt inputs for duplicate detection."""
    try:
        pk = test["_group"].get("privateKey", {})
        return (
            pkcs11_bigint_from_hex(pk.get("modulus", "")),
            bytes.fromhex(test["ct"]),
            str(test["_sha"]),
            str(test["_mgfSha"]),
            bytes.fromhex(test.get("label", "")),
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
    groups: dict[_OaepFingerprint, list[tuple[str, dict[str, Any]]]] = {}
    for vec_id, test in vectors:
        fingerprint = _pkcs11_oaep_fingerprint(test)
        if fingerprint is not None:
            groups.setdefault(fingerprint, []).append((vec_id, test))
    for entries in groups.values():
        if len(entries) < 2:
            continue
        duplicate_of = _canonical_duplicate_id(entries)
        for vec_id, test in entries:
            if vec_id != duplicate_of:
                test["_pkcs11_duplicate_of"] = duplicate_of


def _load_oaep_vectors() -> list[tuple[str, dict[str, Any]]]:
    """Load RSA-OAEP vectors - decryption tests with private key."""
    vectors = []
    for filename in _OAEP_FILES:
        path = WYCHEPROOF_DIR / filename
        if not path.exists():
            continue
        data = load_json_cached(path)
        for group in data["testGroups"]:
            sha = group.get("sha", "SHA-1")
            mgf_sha = group.get("mgfSha", sha)
            for test in identified_rows(path, group["tests"]):
                test["_group"] = {k: v for k, v in group.items() if k != "tests"}
                test["_file"] = filename
                test["_sha"] = sha
                test["_mgfSha"] = mgf_sha
                test["_pkcs8_hex"] = group.get("privateKeyPkcs8", "")
                test["_other_prime_infos"] = group.get("privateKey", {}).get("otherPrimeInfos", [])
                vec_id = f"{filename}:tc{test['tcId']}-{test['result']}"
                vectors.append((vec_id, test))
    _mark_pkcs11_duplicate_vectors(vectors)
    return vectors


_ALL_OAEP_VECTORS = _load_oaep_vectors()


# --- Canonical per-combo operability probe (triage H3) ------------------------
# Some modules hard-fail valid SHA-512/224|256 OAEP vectors with
# CKR_ENCRYPTED_DATA_INVALID when the per-hash variant is not implemented.
# One canonical decrypt per (sha, mgf) combo per process decides: combo dead ->
# the valid-vector rejection is "advertised but not operational" (xfail); combo
# works -> a valid-vector rejection is a real correctness finding (fail).
_PROBE_OAEP_MSG = bytes(range(16))

# RFC 8017 EME-OAEP implemented over hashlib: the system OpenSSL refuses some
# spec-legal combos (UnsupportedAlgorithm for SHA-512/224 + MGF1-SHA1), and the
# probe must be able to stage canonical ciphertext for exactly those combos.
_HASHLIB_NAMES = {
    "SHA-1": "sha1",
    "SHA-224": "sha224",
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
    "SHA-512/224": "sha512_224",
    "SHA-512/256": "sha512_256",
}


def _host_hash_available(name: str) -> bool:
    import hashlib

    try:
        hashlib.new(name)
    except ValueError:
        return False
    return True


def _mgf1(seed: bytes, length: int, hash_name: str) -> bytes:
    import hashlib

    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.new(hash_name, seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _oaep_encrypt_rfc8017(
    modulus: bytes, pub_exponent: bytes, msg: bytes, sha: str, mgf_sha: str
) -> bytes | None:
    """Deterministic EME-OAEP + RSAEP (RFC 8017 §7.1.1); None if msg cannot fit."""
    import hashlib

    sha_name = _HASHLIB_NAMES.get(sha)
    mgf_name = _HASHLIB_NAMES.get(mgf_sha)
    if sha_name is None or mgf_name is None:
        return None
    n_int = int.from_bytes(modulus, "big")
    e_int = int.from_bytes(pub_exponent, "big")
    k = (n_int.bit_length() + 7) // 8
    h_len = hashlib.new(sha_name).digest_size
    if len(msg) > k - 2 * h_len - 2:
        return None
    l_hash = hashlib.new(sha_name, b"").digest()
    ps = b"\x00" * (k - len(msg) - 2 * h_len - 2)
    db = l_hash + ps + b"\x01" + msg
    seed = hashlib.new(sha_name, b"pkcs11-check OAEP probe seed").digest()
    masked_db = bytes(a ^ b for a, b in zip(db, _mgf1(seed, k - h_len - 1, mgf_name)))
    masked_seed = bytes(a ^ b for a, b in zip(seed, _mgf1(masked_db, h_len, mgf_name)))
    em = b"\x00" + masked_seed + masked_db
    return pow(int.from_bytes(em, "big"), e_int, n_int).to_bytes(k, "big")


def _oaep_combo_probe(
    rs: Any,
    priv_key: int,
    *,
    modulus: bytes,
    pub_exponent: bytes,
    sha: str,
    mgf_sha: str,
    hash_mech: int,
    mgf: int,
) -> OperabilityResult:
    """Decrypt a spec-truth (RFC 8017 hashlib-made) OAEP ciphertext for this combo."""
    for display_name in (sha, mgf_sha):
        hash_name = _HASHLIB_NAMES.get(display_name)
        if hash_name is None or not _host_hash_available(hash_name):
            return OperabilityResult(
                Operability.INCONCLUSIVE,
                f"host Python hashlib lacks {display_name}; provider was not probed",
            )
    canonical_ct = _oaep_encrypt_rfc8017(modulus, pub_exponent, _PROBE_OAEP_MSG, sha, mgf_sha)
    if canonical_ct is None:
        return OperabilityResult(
            Operability.INCONCLUSIVE,
            f"canonical OAEP staging not possible for {sha}/{mgf_sha} at this key size",
        )
    param = mech_oaep(CKM_RSA_PKCS_OAEP, hash_mech=hash_mech, mgf=mgf, source_data=None)
    try:
        got = decrypt_single(
            rs.raw, rs.sh, priv_key, CKM_RSA_PKCS_OAEP, canonical_ct, mech_param=param
        )
    except CkrAssertionError as exc:
        return refused_control(exc, f"canonical OAEP {sha}/{mgf_sha} decrypt")
    if got != _PROBE_OAEP_MSG:
        return OperabilityResult(
            Operability.WRONG_OUTPUT,
            f"canonical OAEP {sha}/{mgf_sha} decrypt output mismatch",
        )
    return OperabilityResult(Operability.OPERATIONAL, f"canonical OAEP {sha}/{mgf_sha} OK")


def _xfail_if_rsa_oaep_runtime_reject(exc: AssertionError, label: str) -> NoReturn:
    """Classify advertised RSA-OAEP parameter/runtime rejects as findings."""
    if not isinstance(exc, CkrAssertionError):
        raise exc
    xfail_if_known_ckr(
        exc,
        _RSA_OAEP_RUNTIME_REJECT_CKRS,
        f"{label}: advertised RSA-OAEP parameters are not operational",
    )
    raise exc


def _skip_or_xfail_rsa_oaep_private_import_reject(
    exc: AssertionError,
    key_bits: int,
    exponent: int = 65537,
    *,
    is_multiprime: bool = False,
) -> NoReturn:
    """Classify RSA private-key import rejects before Wycheproof OAEP decrypt.

    The key is provisioned through ``provision_rsa_private_key``; a clean
    broad import-failure CKR after negotiation exhaustion on RSA_PKCS_OAEP
    (advertised -- ``has_mechanism`` gate passed upstream) is
    advertised-but-not-operational -> xfail, never skip (import-skip audit A11).
    The runtime-reject branch already
    xfails; non-CKR AssertionErrors propagate as harness/coding-bug findings.
    """
    if not isinstance(exc, CkrAssertionError):
        raise exc
    if is_known_error(exc, _RSA_PRIVATE_IMPORT_UNSUPPORTED_CKRS):
        _REFUSED_RSA_KEYS[key_bits, exponent, is_multiprime] = exc
        classify(
            "not_operational",
            summary=not_operational_reason(
                "RSA_PKCS_OAEP:key-import",
                f"{key_bits}-bit private key: {ckr_name(exc.rv)}"
                if isinstance(exc, CkrAssertionError)
                else f"{key_bits}-bit private key: {exc}",
            ),
        )
    xfail_if_known_ckr(
        exc,
        _RSA_OAEP_RUNTIME_REJECT_CKRS,
        f"RSA private-key import is not operational for OAEP ({key_bits}-bit)",
    )
    raise exc


@pytest.mark.parametrize("vec_id,vec", _ALL_OAEP_VECTORS, ids=[v[0] for v in _ALL_OAEP_VECTORS])
def test_rsa_oaep(
    p11_module_session: Any, p11_config: Any, vec_id: str, vec: dict[str, Any]
) -> None:
    """RSA-OAEP decryption from Wycheproof vectors."""
    rs = p11_module_session
    if not rs.has_mechanism("RSA_PKCS_OAEP"):
        pytest.skip("RSA_PKCS_OAEP not supported")

    if duplicate_of := vec.get("_pkcs11_duplicate_of"):
        pytest.skip(f"Duplicate PKCS#11 RSA-OAEP operation input; representative: {duplicate_of}")

    ct = bytes.fromhex(vec["ct"])
    msg_expected = bytes.fromhex(vec["msg"])
    result = vec["result"]
    group = vec["_group"]
    sha = vec["_sha"]
    mgf_sha = vec["_mgfSha"]
    label = bytes.fromhex(vec.get("label", ""))

    # Build OAEP params
    hash_mech = _SHA_HASH_MECHS.get(sha)
    mgf = _SHA_MGFS.get(mgf_sha)
    if hash_mech is None or mgf is None:
        pytest.skip(f"No OAEP param mapping for sha={sha} mgfSha={mgf_sha}")

    oaep_param = mech_oaep(
        CKM_RSA_PKCS_OAEP,
        hash_mech=hash_mech,
        mgf=mgf,
        source_data=label if label else None,
    )

    pk = group.get("privateKey", {})
    modulus_hex = pk.get("modulus", "")
    exp_hex = pk.get("publicExponent", "")
    priv_exp_hex = pk.get("privateExponent", "")
    if not modulus_hex or not priv_exp_hex:
        pytest.skip("No RSA private key in vector group")

    modulus = pkcs11_bigint_from_hex(modulus_hex)
    pub_exponent = pkcs11_bigint_from_hex(exp_hex)
    priv_exponent = pkcs11_bigint_from_hex(priv_exp_hex)
    prime1 = pkcs11_bigint_from_hex(pk.get("prime1", ""))
    prime2 = pkcs11_bigint_from_hex(pk.get("prime2", ""))
    exp1 = pkcs11_bigint_from_hex(pk.get("exponent1", ""))
    exp2 = pkcs11_bigint_from_hex(pk.get("exponent2", ""))
    coefficient = pkcs11_bigint_from_hex(pk.get("coefficient", ""))
    key_bits = len(modulus) * 8
    set_params({"rsa_bits": str(key_bits), "hash": str(sha)})

    # The PKCS#11-visible CRT fields only contain p and q. Preserve the corpus's
    # exact PKCS#8 for true multi-prime keys instead of reconstructing a two-prime key.
    other_prime_infos = vec.get("_other_prime_infos", pk.get("otherPrimeInfos", []))
    is_multiprime = bool(other_prime_infos) or int.from_bytes(modulus, "big") != (
        int.from_bytes(prime1, "big") * int.from_bytes(prime2, "big")
    )
    pkcs8_hex = vec.get("_pkcs8_hex", group.get("privateKeyPkcs8", ""))
    pkcs8_kwargs: dict[str, Any] = {}
    if is_multiprime and pkcs8_hex:
        pkcs8_kwargs["pkcs8"] = bytes.fromhex(pkcs8_hex)

    exponent = int.from_bytes(pub_exponent, "big")
    if (refused := _REFUSED_RSA_KEYS.get((key_bits, exponent, is_multiprime))) is not None:
        # Cached broad import-reject: same advertised-but-not-operational signal
        # the first failure recorded (import-skip audit A11) -> xfail, not skip.
        classify_refused_before(
            refused,
            not_operational_reason(
                "RSA_PKCS_OAEP:key-import",
                f"{key_bits}-bit private key import not operational (cached)",
            ),
        )

    try:
        priv_key = provision_rsa_private_key(
            rs,
            p11_config,
            n=modulus,
            e=pub_exponent,
            d=priv_exponent,
            p=prime1,
            q=prime2,
            dmp1=exp1,
            dmq1=exp2,
            iqmp=coefficient,
            **pkcs8_kwargs,
            attrs={CKA_DECRYPT: True},
            label="wycheproof RSA-OAEP decrypt KAT",
        )
    except AssertionError as exc:
        _skip_or_xfail_rsa_oaep_private_import_reject(
            exc, key_bits, exponent, is_multiprime=is_multiprime
        )

    plaintext = None
    try:
        with optional_choice(oaep_choice(hash_mech, mgf)):
            plaintext = decrypt_single(
                rs.raw, rs.sh, priv_key, CKM_RSA_PKCS_OAEP, ct, mech_param=oaep_param
            )
    except AssertionError as exc:
        # The control is one valid decryption with the same key and hashes.
        control = partial(
            _oaep_combo_probe,
            rs,
            priv_key,
            modulus=modulus,
            pub_exponent=pub_exponent,
            sha=sha,
            mgf_sha=mgf_sha,
            hash_mech=hash_mech,
            mgf=mgf,
        )
        control_key = f"RSA_OAEP:{key_bits}:{sha}:{mgf_sha}:decrypt"
        if result == "valid":
            fail_if_called_invalid(
                exc,
                label=f"RSA-OAEP {vec_id}",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
            combo = probe_operability(control_key, control)
            if isinstance(exc, CkrAssertionError):
                fail_if_control_is_wrong(
                    combo,
                    label=f"RSA-OAEP {vec_id}",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            if combo.status is Operability.NOT_OPERATIONAL:
                classify(
                    "not_operational",
                    label=vec_id,
                    summary=(
                        f"RSA-OAEP {sha}/{mgf_sha} advertised but not operational "
                        f"({combo.detail}); vector: {exc}"
                    ),
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            _xfail_if_rsa_oaep_runtime_reject(exc, vec_id)
        if not isinstance(exc, CkrAssertionError):
            raise
        xfail_if_start_refused(
            exc,
            label=f"RSA-OAEP:{vec_id}",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
        reject_or_classify(
            exc,
            _RSA_OAEP_NEGATIVE_REJECT_CKRS,
            label=f"RSA-OAEP:{vec_id}",
            kind="crypto",
        )
        xfail_vacuous_reject(
            probe_operability(control_key, control), label=f"RSA-OAEP decrypt {vec_id}"
        )
        return
    finally:
        destroy_quietly(rs.raw, rs.sh, priv_key)

    if result in ("valid", "acceptable") and plaintext is not None:
        assert_correct(
            actual=plaintext,
            expected=msg_expected,
            label=f"RSA-OAEP:C_Decrypt KAT {vec_id}",
            operation="C_Decrypt",
            mechanism="CKM_RSA_PKCS_OAEP",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
    if result == "invalid" and plaintext is not None:
        classify(
            "accepted_invalid",
            kind="crypto",
            label=vec_id,
            summary=f"RSA-OAEP decrypt {vec_id} accepted invalid ciphertext",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
