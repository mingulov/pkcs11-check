"""Wycheproof ML-KEM (CRYSTALS-Kyber) test vectors.

Adds decapsulation-style coverage for the available ML-KEM vector families.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import classify, set_params
from pkcs11_check.raw.recipes import (
    AttrReadResult,
    decapsulate_key,
    destroy_quietly,
    import_pqc_private_key,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_ML_KEM,
    CKM_ML_KEM,
    CKO_SECRET_KEY,
    CKP_ML_KEM_512,
    CKP_ML_KEM_768,
    CKP_ML_KEM_1024,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases.conftest import assert_correct, reject_or_classify
from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached
from pkcs11_check.testcases.wycheproof._origin import identified_rows

pytestmark = [
    pytest.mark.wycheproof,
    pytest.mark.pqc,
    pytest.mark.needs_function("C_DecapsulateKey"),
]

# FIPS 203: the ML-KEM shared secret is always 32 bytes. PKCS#11 v3.2 requires the output
# template to carry CKA_VALUE_LEN ("other attributes required by the key type must be
# specified"); strict-but-conformant modules reject its absence.
_ML_KEM_SHARED_SECRET_BYTES = 32

# A module that rejects importing a raw decapsulation key (dk only, no CKA_SEED) is exhibiting
# a spec-permitted operational deviation, not a conformance failure: PKCS#11 v3.2 (ML-KEM
# private key) says "tokens may reject creation requests that only specify one of CKA_SEED /
# CKA_VALUE". The semi_expanded vectors carry only dk, so such a rejection is xfail.
_IMPORT_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

# Clean operational-deviation codes for a decapsulation that does not complete on an advertised
# module (e.g. ML-KEM decaps not operational). Unexpected codes / wrong output still fail.
_DECAPS_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
_INVALID_CIPHERTEXT_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
)

_INVALID_KEY_FLAGS = frozenset(
    {
        "IncorrectDecapsulationKeyLength",
        "InvalidDecapsulationKey",
    }
)

_PARAM_SETS: dict[int, int] = {
    512: CKP_ML_KEM_512,
    768: CKP_ML_KEM_768,
    1024: CKP_ML_KEM_1024,
}

# Only semi_expanded_decaps vectors have dk (decapsulation key) directly.
# The _test.json files require seed->dk derivation which PKCS#11 doesn't support.
_MLKEM_FILES = [
    ("mlkem_512_semi_expanded_decaps_test.json", 512),
    ("mlkem_768_semi_expanded_decaps_test.json", 768),
    ("mlkem_1024_semi_expanded_decaps_test.json", 1024),
]


def _load_mlkem_vectors(filename: str) -> list[dict[str, Any]]:
    """Load ML-KEM Wycheproof vectors."""
    path = WYCHEPROOF_DIR / filename
    if not path.exists():
        return []
    data = load_json_cached(path)
    vectors = []
    for group in data.get("testGroups", []):
        group_meta = {k: v for k, v in group.items() if k != "tests"}
        for test in identified_rows(path, group.get("tests", [])):
            test["_group"] = group_meta
            vectors.append(test)
    return vectors


def _vec_id(v: dict[str, Any]) -> str:
    return f"tc{v['tcId']}-{v['result']}"


def _load_all_mlkem_vectors() -> list[tuple[str, dict[str, Any]]]:
    vectors = []
    for filename, parameter_set in _MLKEM_FILES:
        for vec in _load_mlkem_vectors(filename):
            vec["_filename"] = filename
            vec["_parameter_set"] = parameter_set
            vectors.append((f"{filename}:{_vec_id(vec)}", vec))
    return vectors


_ALL_MLKEM_VECTORS = _load_all_mlkem_vectors()


@pytest.mark.parametrize(
    "vec_id,vec",
    _ALL_MLKEM_VECTORS,
    ids=[v[0] for v in _ALL_MLKEM_VECTORS],
)
def test_mlkem_decaps(vec_id: str, vec: dict[str, Any], p11_module_session: Any) -> None:
    """ML-KEM decapsulation from Wycheproof vectors."""
    rs = p11_module_session
    if not rs.has_mechanism("ML_KEM"):
        pytest.skip("ML_KEM not supported")

    group = vec["_group"]
    private_key_bytes = bytes.fromhex(group.get("privateKey", vec.get("dk", "")))
    ciphertext = bytes.fromhex(vec.get("ct", vec.get("c", "")))
    expected_ss = bytes.fromhex(vec.get("K", vec.get("ss", "")))
    result = vec["result"]
    set_params({"mlkem": str(vec.get("_parameter_set", ""))})

    if not private_key_bytes or not ciphertext:
        pytest.skip("Missing key or ciphertext in vector")

    # Import private key
    param_set = _PARAM_SETS[vec["_parameter_set"]]
    try:
        priv = import_pqc_private_key(
            rs.raw,
            rs.sh,
            key_type=int(CKK_ML_KEM),
            value=private_key_bytes,
            parameter_set=param_set,
            attrs={CKA_DECAPSULATE: True},
        )
    except CkrAssertionError as exc:
        if result == "invalid" and _INVALID_KEY_FLAGS.intersection(vec.get("flags", [])):
            reject_or_classify(
                exc,
                _IMPORT_REJECT_RVS,
                label=f"{vec_id}: invalid decapsulation-key import reject",
                kind="crypto",
            )
            return
        # Valid vector: the module rejected importing the raw decapsulation key (dk only;
        # these vectors carry no CKA_SEED). PKCS#11 v3.2 (ML-KEM private key) permits a token
        # to require both CKA_SEED and CKA_VALUE, so a clean rejection is an operational
        # deviation (xfail), not a conformance failure. Unexpected codes still fail.
        reject_or_classify(
            exc,
            (),
            label=(
                "module rejects raw ML-KEM private-key import with dk only (no CKA_SEED); "
                "PKCS#11 v3.2 permits requiring CKA_SEED"
            ),
            kind="lifecycle",
        )
        raise

    try:
        shared_key = decapsulate_key(
            rs.raw,
            rs.sh,
            priv,
            CKM_ML_KEM,
            ciphertext,
            attrs={
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_AES,
                # Required by strict-but-conformant modules per PKCS#11 v3.2;
                # lenient modules infer it. The ML-KEM shared secret is always 32 bytes.
                CKA_VALUE_LEN: _ML_KEM_SHARED_SECRET_BYTES,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
            },
        )
        try:
            if result == "invalid":
                classify(
                    "accepted_invalid",
                    kind="crypto",
                    summary=f"Invalid ML-KEM decapsulation vector {vec_id} produced a shared key",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            if result == "valid":
                if not expected_ss:
                    raise ValueError(f"{vec_id}: valid vector has no expected shared secret K")
                try:
                    attrs = read_attributes(rs.raw, rs.sh, shared_key, [CKA_VALUE])
                except CkrAssertionError as read_exc:
                    reject_or_classify(
                        read_exc,
                        (),
                        label=f"{vec_id}: derived ML-KEM shared-key readback",
                        kind="lifecycle",
                    )
                    attrs = AttrReadResult()
                shared_value = attr_or_record(
                    attrs,
                    CKA_VALUE,
                    label=f"{vec_id}: derived ML-KEM shared-key readback",
                    reason="honest_deviation",
                    kind="lifecycle",
                    inherit_mechanism=False,
                )
                if shared_value is MISSING_ATTRIBUTE:
                    return
                assert_correct(
                    actual=bytes(shared_value),
                    expected=expected_ss,
                    label=f"ML_KEM:C_DecapsulateKey KAT {vec_id}",
                    operation="C_DecapsulateKey",
                    mechanism="CKM_ML_KEM",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, shared_key)
    except CkrAssertionError as exc:
        if result == "valid":
            # A clean operational-deviation code (module advertises ML-KEM but decaps does
            # not complete for an imported key) is xfail; an unexpected code or wrong output
            # still fails, surfacing real bugs.
            reject_or_classify(
                exc,
                _DECAPS_REJECT_RVS,
                label="ML-KEM decapsulation not operational for an imported decapsulation key",
                kind="lifecycle",
            )
        else:
            reject_or_classify(
                exc,
                _INVALID_CIPHERTEXT_REJECT_RVS,
                label=f"ML_KEM:decaps:{vec_id} invalid vector reject",
                kind="crypto",
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, priv)
