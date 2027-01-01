"""Wycheproof ML-DSA signing test vectors.

Tests ML-DSA-44, ML-DSA-65, ML-DSA-87 signature generation using
Wycheproof vectors. Complements test_wycheproof_mldsa.py (verify-only).

A vector gives a message, or only the message representative mu that is made from it. The
second kind is for CKM_ML_DSA_EXTERNAL_MU. A signature may be random, so it is not compared
with the one of the vector, but verified with the public key of the vector.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import classify, set_mechanism, set_params
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    import_pqc_private_key,
    sign_single,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_SIGN,
    CKF_SIGN,
    CKK_ML_DSA,
    CKM_ML_DSA,
    CKM_ML_DSA_EXTERNAL_MU,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._error_tuples import DAMAGED_KEY_IN_USE_RVS
from pkcs11_check.testcases._local_verify import require_ml_dsa_signature
from pkcs11_check.testcases._signature_policy import OP_NOT_OPERATIONAL_RVS
from pkcs11_check.testcases.conftest import (
    is_known_error,
    reject_or_classify,
    skip_unless_mechanism_flag,
)
from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached
from pkcs11_check.testcases.wycheproof._origin import identified_rows

pytestmark = [pytest.mark.wycheproof, pytest.mark.pqc]
REQUIRED_MECHANISMS = ["ML_DSA"]


def _load(filename: str) -> list[dict[str, Any]]:
    path = WYCHEPROOF_DIR / filename
    if not path.exists():
        return []
    data = load_json_cached(path)
    vectors = []
    for group in data.get("testGroups", []):
        meta = {k: v for k, v in group.items() if k != "tests"}
        for test in identified_rows(path, group.get("tests", [])):
            test["_group"] = meta
            vectors.append(test)
    return vectors


_PARAM_MAP: dict[int, int] = {
    CKP_ML_DSA_44: CKP_ML_DSA_44,
    CKP_ML_DSA_65: CKP_ML_DSA_65,
    CKP_ML_DSA_87: CKP_ML_DSA_87,
}

# Bare ML-DSA parameter-set labels for per-parameter-set report breakdown.
_MLDSA_PARAM_LABELS: dict[int, str] = {
    CKP_ML_DSA_44: "44",
    CKP_ML_DSA_65: "65",
    CKP_ML_DSA_87: "87",
}

# Only noseed vectors have raw private keys suitable for CKA_VALUE import.
# seed vectors use PKCS8-encoded keys which PKCS#11 can't import directly.
_MLDSA_SIGN_FILES = [
    ("mldsa_44_sign_noseed_test.json", CKP_ML_DSA_44),
    ("mldsa_65_sign_noseed_test.json", CKP_ML_DSA_65),
    ("mldsa_87_sign_noseed_test.json", CKP_ML_DSA_87),
]

# Spec-correct CKRs for a malformed-key import rejection at C_CreateObject.
# CKR_ATTRIBUTE_VALUE_INVALID: the key value attribute is invalid (spec §5.2).
# CKR_TEMPLATE_INCOMPLETE / _INCONSISTENT: template shape errors (spec §11.7).
# CKR_KEY_SIZE_RANGE: key material is the wrong size (covers IncorrectPrivateKeyLength).
# CKR_DATA_INVALID: data is structurally invalid (some modules use this for decode failures).
# Any OTHER clean code (e.g. CKR_DEVICE_ERROR from some modules) is a recorded deviation (xfail).
_MLDSA_PRIVATE_IMPORT_REJECT_CKRS = (
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_DATA_INVALID,
)

_MLDSA_INVALID_PRIVATE_KEY_FLAGS = frozenset(
    {
        "IncorrectPrivateKeyLength",
        "InvalidPrivateKey",
    }
)


def _has_flag(vec: dict[str, Any], flags: frozenset[str]) -> bool:
    return bool(flags.intersection(vec.get("flags", [])))


def _require_complete(vec_id: str, vec: dict[str, Any]) -> None:
    """A row that cannot be signed or checked is an error of the data, and not of a module."""
    if "msg" not in vec and "mu" not in vec:
        raise ValueError(f"{vec_id}: the row has neither msg nor mu, so there is nothing to sign")
    if vec["result"] == "valid" and not vec["_group"].get("publicKey"):
        raise ValueError(f"{vec_id}: a valid row with no public key: its signature is not checked")


def _load_sign_vectors() -> list[tuple[str, dict[str, Any]]]:
    vectors = []
    for filename, parameter_set in _MLDSA_SIGN_FILES:
        for vec in _load(filename):
            vec["_parameter_set"] = parameter_set
            vec["_filename"] = filename
            vec_id = f"{filename}:tc{vec['tcId']}-{vec['result']}"
            _require_complete(vec_id, vec)
            vectors.append((vec_id, vec))
    return vectors


_ALL_SIGN_VECTORS = _load_sign_vectors()


@pytest.mark.parametrize("vec_id,vec", _ALL_SIGN_VECTORS, ids=[v[0] for v in _ALL_SIGN_VECTORS])
def test_mldsa_sign(vec_id: str, vec: dict[str, Any], p11_module_session: Any) -> None:
    """ML-DSA signing from Wycheproof vectors."""
    rs = p11_module_session
    if not rs.has_mechanism("ML_DSA"):
        pytest.skip("ML_DSA not supported")

    group = vec["_group"]
    private_key_hex = group.get("privateKey", "")
    if not private_key_hex:
        private_key_hex = group.get("privateKeyPkcs8", "")
    is_mu = "msg" not in vec
    data = bytes.fromhex(vec["mu"] if is_mu else vec["msg"])
    mechanism = CKM_ML_DSA_EXTERNAL_MU if is_mu else CKM_ML_DSA
    mech_name = "ML_DSA_EXTERNAL_MU" if is_mu else "ML_DSA"
    result = vec["result"]
    private_key_bytes = bytes.fromhex(private_key_hex)
    set_params({"mldsa": _MLDSA_PARAM_LABELS.get(vec.get("_parameter_set", -1), "")})
    set_mechanism(mech_name, operation="C_Sign", expect_success=(result == "valid"))

    if vec.get("ctx", ""):
        # This suite signs without transmitting the vector's context, so the
        # PKCS#11-visible operation differs from the vector: an InvalidContext
        # vector ("context too long") reaches the module as a valid empty-ctx
        # sign and "accepted" would be a false finding. Context vectors --
        # including the over-long reject -- are exercised faithfully via
        # CK_SIGN_ADDITIONAL_CONTEXT in test_wycheproof_mldsa_context.
        pytest.skip("ctx vector not transmitted here; see test_wycheproof_mldsa_context")

    if not private_key_bytes:
        pytest.skip("No private key in vector")
    if not rs.has_mechanism(mech_name):
        pytest.skip(f"the vector has only mu, and the token does not offer CKM_{mech_name}")
    skip_unless_mechanism_flag(rs, int(mechanism), int(CKF_SIGN))

    try:
        priv = import_pqc_private_key(
            rs.raw,
            rs.sh,
            key_type=int(CKK_ML_DSA),
            value=private_key_bytes,
            parameter_set=vec["_parameter_set"],
            attrs={CKA_SIGN: True},
        )
    except CkrAssertionError as exc:
        exc_msg = str(exc)
        # A vector whose invalidity IS the private key (out-of-range s1/s2,
        # wrong length) is correctly rejected at import.  Per the classification
        # model (AGENTS.md table): rejection with the expected spec CKR = pass;
        # rejection with SOME OTHER clean code = xfail (recorded deviation).
        # some modules reject these with CKR_DEVICE_ERROR (a crypto-layer decode
        # failure code); others instead accept the bytes and
        # sign (lenient, handled in the sign branch).  Both are honest; neither
        # is a fail.  reject_or_classify enforces the 3-way model here.
        if result == "invalid" and _has_flag(vec, _MLDSA_INVALID_PRIVATE_KEY_FLAGS):
            reject_or_classify(
                exc,
                _MLDSA_PRIVATE_IMPORT_REJECT_CKRS,
                label=f"{vec_id}: InvalidPrivateKey import reject",
            )
            return
        if is_known_error(exc, _MLDSA_PRIVATE_IMPORT_REJECT_CKRS):
            classify(
                "not_operational",
                label="ML_DSA:private-key-import",
                summary=f"ML_DSA advertised but private-key import is not operational: {exc_msg}",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        raise

    try:
        sig = sign_single(rs.raw, rs.sh, priv, mechanism, data)
        if result == "valid":
            require_ml_dsa_signature(
                vec["_parameter_set"],
                bytes.fromhex(group["publicKey"]),
                data,
                sig,
                is_mu=is_mu,
                label=f"ML_DSA:sign:{vec_id}",
                mechanism=f"CKM_{mech_name}",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        elif _has_flag(vec, _MLDSA_INVALID_PRIVATE_KEY_FLAGS):
            # The module imported malformed key material AND produced a
            # signature: lenient key validation. No forgery and no
            # self-contradiction is provable from this alone (only the key
            # holder shape is wrong), so per the classification model it is a
            # recorded deviation, not a hard fail.
            classify(
                "honest_deviation",
                summary=(
                    f"{vec_id}: lenient private-key validation -- module accepted malformed "
                    f"ML-DSA key material (flags={vec.get('flags', [])}) and signed"
                ),
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        else:
            classify(
                "accepted_invalid",
                kind="crypto",
                summary=f"Invalid ML-DSA sign vector {vec_id} accepted by module",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
    except CkrAssertionError as exc:
        if result == "valid":
            if is_known_error(exc, OP_NOT_OPERATIONAL_RVS):
                classify(
                    "not_operational",
                    label=f"ML_DSA:sign:{vec_id}",
                    actual=exc.rv,
                    summary=f"Valid ML-DSA sign failed {vec_id}: {exc}",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            reject_or_classify(
                exc,
                (),
                label=f"ML_DSA:sign:{vec_id}",
                kind="lifecycle",
            )
        # A malformed private key that made it through import must still be
        # rejected by signing; only exact CKR evidence is routed here.
        damaged = _has_flag(vec, _MLDSA_INVALID_PRIVATE_KEY_FLAGS)
        reject_or_classify(
            exc,
            (*_MLDSA_PRIVATE_IMPORT_REJECT_CKRS, *(DAMAGED_KEY_IN_USE_RVS if damaged else ())),
            label=f"{vec_id}: InvalidPrivateKey sign reject",
            kind="crypto",
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, priv)
