"""Wycheproof RSA PKCS#1 v1.5 decryption vectors.

Tests RSA PKCS#1 v1.5 decryption (CKM_RSA_PKCS) across key sizes 2048/3072/4096.
Imports RSA private key, decrypts ciphertext, compares against expected plaintext.
"""

from __future__ import annotations

from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import classify, set_mechanism, set_params
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKF_DECRYPT,
    CKM_RSA_PKCS,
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
from pkcs11_check.testcases._operability import not_operational_reason, xfail_if_start_refused
from pkcs11_check.testcases._provisioning import provision_rsa_private_key
from pkcs11_check.testcases.conftest import (
    assert_correct,
    is_known_error,
    reject_or_classify,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.wycheproof._key_decoders import pkcs11_bigint_from_hex
from pkcs11_check.testcases.wycheproof._origin import identified_rows

pytestmark = pytest.mark.wycheproof

from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached  # noqa: E402

# The kinds of keys that the module refused: size in bits and public exponent. The next vectors with
# such a key do not ask again.
_REFUSED_RSA_KEYS: dict[tuple[int, int], CkrAssertionError] = {}

_RSA_PRIVATE_IMPORT_UNSUPPORTED_CKRS = (
    CKR_KEY_SIZE_RANGE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
)

_RSA_PKCS1_DECRYPT_RUNTIME_REJECT_CKRS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

_RSA_PKCS1_NEGATIVE_REJECT_CKRS = (
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
)

_DECRYPT_FILES = [
    "rsa_pkcs1_2048_test.json",
    "rsa_pkcs1_3072_test.json",
    "rsa_pkcs1_4096_test.json",
]


def _load_decrypt_vectors() -> list[tuple[str, dict[str, Any]]]:
    """Load RSA PKCS#1 v1.5 decryption vectors."""
    vectors = []
    for filename in _DECRYPT_FILES:
        path = WYCHEPROOF_DIR / filename
        if not path.exists():
            continue
        data = load_json_cached(path)
        for group in data["testGroups"]:
            for test in identified_rows(path, group["tests"]):
                test["_group"] = {k: v for k, v in group.items() if k != "tests"}
                test["_file"] = filename
                vec_id = f"{filename}:tc{test['tcId']}-{test['result']}"
                vectors.append((vec_id, test))
    return vectors


_ALL_DECRYPT_VECTORS = _load_decrypt_vectors()


def _skip_or_xfail_rsa_pkcs1_private_import_reject(
    exc: AssertionError, key_bits: int, exponent: int = 65537
) -> NoReturn:
    """Classify RSA private-key import rejects before Wycheproof PKCS#1 decrypt.

    The key is provisioned through ``provision_rsa_private_key``; a clean
    broad import-failure CKR after negotiation exhaustion on RSA_PKCS
    (advertised -- ``has_mechanism`` gate passed upstream) is
    advertised-but-not-operational -> xfail, never skip (import-skip audit A12).
    Non-CKR AssertionErrors propagate as
    harness/coding-bug findings.

    RSA has no curve-absence analogue (unlike EC); every clean import-reject CKR
    after the mech gate is treated as "advertised but not operational".
    """
    if not isinstance(exc, CkrAssertionError):
        raise exc
    if is_known_error(exc, _RSA_PRIVATE_IMPORT_UNSUPPORTED_CKRS):
        _REFUSED_RSA_KEYS[key_bits, exponent] = exc
        classify(
            "not_operational",
            summary=not_operational_reason(
                "RSA_PKCS:key-import",
                f"{key_bits}-bit private key: {ckr_name(exc.rv)}"
                if isinstance(exc, CkrAssertionError)
                else f"{key_bits}-bit private key: {exc}",
            ),
        )
    xfail_if_known_ckr(
        exc,
        _RSA_PKCS1_DECRYPT_RUNTIME_REJECT_CKRS,
        f"RSA private-key import is not operational for PKCS#1 decrypt ({key_bits}-bit)",
    )
    raise exc


def _xfail_if_rsa_pkcs1_decrypt_runtime_reject(exc: AssertionError, label: str) -> NoReturn:
    """Classify advertised RSA PKCS#1 decrypt runtime rejects as findings."""
    if not isinstance(exc, CkrAssertionError):
        raise exc
    xfail_if_known_ckr(
        exc,
        _RSA_PKCS1_DECRYPT_RUNTIME_REJECT_CKRS,
        f"{label}: advertised RSA PKCS#1 decrypt is not operational",
    )
    raise exc


@pytest.mark.parametrize(
    "vec_id,vec", _ALL_DECRYPT_VECTORS, ids=[v[0] for v in _ALL_DECRYPT_VECTORS]
)
def test_rsa_pkcs1_decrypt(
    p11_module_session: Any, p11_config: Any, vec_id: str, vec: dict[str, Any]
) -> None:
    """RSA PKCS#1 v1.5 decryption from Wycheproof vectors."""
    rs = p11_module_session
    if not rs.has_mechanism("RSA_PKCS"):
        pytest.skip("RSA_PKCS not supported")
    # Decrypt-flag guard, not mere presence: sign-only CKM_RSA_PKCS modules must
    # not accumulate per-vector findings for a capability they never claimed (GH #7).
    skip_unless_mechanism_flag(rs, "RSA_PKCS", CKF_DECRYPT)

    ct = bytes.fromhex(vec["ct"])
    msg_expected = bytes.fromhex(vec["msg"])
    result = vec["result"]
    set_mechanism("RSA_PKCS", operation="C_Decrypt", expect_success=(result == "valid"))
    group = vec["_group"]

    pk = group.get("privateKey", {})
    modulus_hex = pk.get("modulus", "")
    priv_exp_hex = pk.get("privateExponent", "")
    if not modulus_hex or not priv_exp_hex:
        pytest.skip("No RSA private key in vector group")

    modulus = pkcs11_bigint_from_hex(modulus_hex)
    pub_exponent = pkcs11_bigint_from_hex(pk.get("publicExponent", ""))
    priv_exponent = pkcs11_bigint_from_hex(priv_exp_hex)
    prime1 = pkcs11_bigint_from_hex(pk.get("prime1", ""))
    prime2 = pkcs11_bigint_from_hex(pk.get("prime2", ""))
    exp1 = pkcs11_bigint_from_hex(pk.get("exponent1", ""))
    exp2 = pkcs11_bigint_from_hex(pk.get("exponent2", ""))
    coefficient = pkcs11_bigint_from_hex(pk.get("coefficient", ""))
    key_bits = len(modulus) * 8
    set_params({"rsa_bits": str(key_bits)})

    exponent = int.from_bytes(pub_exponent, "big")
    if (refused := _REFUSED_RSA_KEYS.get((key_bits, exponent))) is not None:
        # Cached broad import-reject: same advertised-but-not-operational signal
        # the first failure recorded (import-skip audit A12) -> xfail, not skip.
        classify_refused_before(
            refused,
            not_operational_reason(
                "RSA_PKCS:key-import",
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
            attrs={CKA_DECRYPT: True},
            label="wycheproof RSA-PKCS1 decrypt KAT",
        )
    except AssertionError as exc:
        _skip_or_xfail_rsa_pkcs1_private_import_reject(exc, key_bits, exponent)

    plaintext = None
    try:
        plaintext = decrypt_single(rs.raw, rs.sh, priv_key, CKM_RSA_PKCS, ct)
    except AssertionError as exc:
        if result == "valid":
            _xfail_if_rsa_pkcs1_decrypt_runtime_reject(exc, vec_id)
        if not isinstance(exc, CkrAssertionError):
            raise
        xfail_if_start_refused(
            exc,
            label=f"RSA-PKCS1:{vec_id}",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
        # Invalid-padding rejection is correct only with one of the two
        # encrypted-data CKRs; other CKRs remain visible deviations.
        reject_or_classify(
            exc,
            _RSA_PKCS1_NEGATIVE_REJECT_CKRS,
            label=f"RSA-PKCS1:{vec_id}",
            kind="crypto",
        )
        return
    finally:
        destroy_quietly(rs.raw, rs.sh, priv_key)

    if result == "valid" and plaintext is not None:
        assert_correct(
            actual=plaintext,
            expected=msg_expected,
            label=f"CKM_RSA_PKCS:C_Decrypt KAT {vec_id}",
            operation="C_Decrypt",
            mechanism="CKM_RSA_PKCS",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
    if result == "invalid" and plaintext is not None:
        # RSA PKCS#1 v1.5 is the canonical Bleichenbacher case. The recommended
        # mitigation (RFC 8017 §7.2.2; "Marvin" 2023) is to NOT reveal padding
        # validity -- return a synthetic plaintext (or reject in constant time),
        # so the API "succeeds" with a value that is NOT the target message. Every
        # conformant provider does this (returning synthetic for all invalid vectors;
        # 0 padding bypasses, probed 2026-06-09). The ONLY break is recovering the
        # actual target message -- that means the padding check was bypassed. So a
        # non-target plaintext is secure, not a finding.
        if plaintext == msg_expected:
            classify(
                "accepted_invalid",
                kind="crypto",
                label=vec_id,
                summary=(
                    f"RSA PKCS#1 decrypt {vec_id} recovered the target message from an "
                    f"invalid-padding ciphertext (padding-check bypass, Bleichenbacher-class break)"
                ),
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
