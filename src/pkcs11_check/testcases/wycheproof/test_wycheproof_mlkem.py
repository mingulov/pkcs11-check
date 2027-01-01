"""Wycheproof ML-KEM (CRYSTALS-Kyber) test vectors.

Replays three ML-KEM vector families: decapsulation with a raw decapsulation key
(``semi_expanded_decaps``), decapsulation with a key imported from its seed ``d || z``
(``mlkem_*_test``), and key derivation from the seed (``mlkem_*_keygen_seed_test``).
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import classify, set_params, xfail_as
from pkcs11_check.raw.recipes import (
    AttrReadResult,
    create_object,
    decapsulate_key,
    destroy_quietly,
    import_pqc_private_key,
    read_attributes,
)
from pkcs11_check.raw.rv import (
    NO_REASON_RVS,
    CkrAssertionError,
    ckr_name,
    is_refusal,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SEED,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_ML_KEM,
    CKM_ML_KEM,
    CKO_PRIVATE_KEY,
    CKO_SECRET_KEY,
    CKP_ML_KEM_512,
    CKP_ML_KEM_768,
    CKP_ML_KEM_1024,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_KEY_SIZE_RANGE,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._error_tuples import (
    DAMAGED_KEY_IN_USE_RVS,
    DECAPSULATE_BAD_CIPHERTEXT_RVS,
)
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._pqc_import_policy import (
    ONE_ATTRIBUTE_POLICY_RVS,
    skip_if_import_refused,
)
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

# Codes that refuse the import of an invalid decapsulation key.
_IMPORT_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_INVALID_KEY_FLAGS = frozenset(
    {
        "IncorrectDecapsulationKeyLength",
        "InvalidDecapsulationKey",
    }
)

# PKCS#11 v3.2 4.1.1: the codes for a seed of the wrong length.
_BAD_SEED_REJECT_RVS = (CKR_ATTRIBUTE_VALUE_INVALID, CKR_TEMPLATE_INCONSISTENT)
_SEED_BYTES = 64

_PARAM_SETS: dict[int, int] = {
    512: CKP_ML_KEM_512,
    768: CKP_ML_KEM_768,
    1024: CKP_ML_KEM_1024,
}

# Vectors with the decapsulation key dk itself.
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


# Vectors that give the seed d || z (CKA_SEED) and a ciphertext.
_SEED_FILES = [
    ("mlkem_512_test.json", 512),
    ("mlkem_768_test.json", 768),
    ("mlkem_1024_test.json", 1024),
]

# Vectors that give the seed and the decapsulation key it must derive.
_KEYGEN_SEED_FILES = [
    ("mlkem_512_keygen_seed_test.json", 512),
    ("mlkem_768_keygen_seed_test.json", 768),
    ("mlkem_1024_keygen_seed_test.json", 1024),
]


def _load_all_mlkem_vectors(
    files: list[tuple[str, int]] = _MLKEM_FILES,
) -> list[tuple[str, dict[str, Any]]]:
    vectors = []
    for filename, parameter_set in files:
        for vec in _load_mlkem_vectors(filename):
            vec["_filename"] = filename
            vec["_parameter_set"] = parameter_set
            vectors.append((f"{filename}:{_vec_id(vec)}", vec))
    return vectors


_ALL_MLKEM_VECTORS = _load_all_mlkem_vectors()
_SEED_VECTORS = _load_all_mlkem_vectors(_SEED_FILES)
_KEYGEN_SEED_VECTORS = _load_all_mlkem_vectors(_KEYGEN_SEED_FILES)

# Result of one import of valid key material with only CKA_SEED or only CKA_VALUE, per
# attribute and parameter set: None when it works.
_ONE_ATTRIBUTE_CONTROL: dict[tuple[str, int], int | None] = {}


def _one_attribute_refusal(
    rs: Any, ps_bits: int, attribute: str, material: bytes | None
) -> int | None:
    """Return the CKR of importing valid ``material`` as ``attribute`` alone, None if it works.

    An undefined code is no refusal: it is raised.
    """
    if material is None:  # No vector to tell a policy from a bad key.
        return None
    cached = (attribute, ps_bits)
    if cached not in _ONE_ATTRIBUTE_CONTROL:
        try:
            if attribute == "CKA_SEED":
                key = _import_from_seed(rs, ps_bits, material)
            else:
                key = _import_from_dk(rs, ps_bits, material)
        except CkrAssertionError as exc:
            if exc.rv in NO_REASON_RVS or is_vendor_defined_ckr(exc.rv):
                return int(exc.rv)  # not kept: the next one may work
            if not is_standard_ckr(exc.rv):
                raise
            _ONE_ATTRIBUTE_CONTROL[cached] = int(exc.rv)
        else:
            destroy_quietly(rs.raw, rs.sh, key)
            _ONE_ATTRIBUTE_CONTROL[cached] = None
    return _ONE_ATTRIBUTE_CONTROL[cached]


def _speaks_of_the_template(rv: int) -> bool:
    """Whether ``rv`` can say that the token wants another template or has no such keys."""
    return rv in ONE_ATTRIBUTE_POLICY_RVS or rv == CKR_PARAMETER_SET_NOT_SUPPORTED


def _skip_if_one_attribute_refused(
    rs: Any,
    ps_bits: int,
    attribute: str,
    material: bytes | None,
    refused_with: int,
    *,
    valid: bool = True,
) -> None:
    """Skip when the token refuses even valid ``material`` given as ``attribute`` alone.

    ``refused_with`` is its answer to the key of the test, which is a ``valid`` one or not. If
    that code cannot come from such a rule, the caller has to judge it.
    """
    if not (_speaks_of_the_template(refused_with) if valid else is_refusal(refused_with)):
        return
    rv = _one_attribute_refusal(rs, ps_bits, attribute, material)
    if rv is not None:
        skip_if_import_refused(rv, parameter_set=f"ML-KEM-{ps_bits}", only=attribute)


def _require_control(rs: Any, ps_bits: int, attribute: str, material: bytes | None) -> None:
    """After a bad key was refused as it should: the token must take a right one.

    A token that refuses every private key refuses the bad one too, without looking at it.
    """
    rv = _one_attribute_refusal(rs, ps_bits, attribute, material)
    if rv is None:
        return
    label = f"ML-KEM-{ps_bits} private key from a valid {attribute}"
    xfail_as(
        "not_operational",
        label=label,
        operation="C_CreateObject",
        mechanism="CKM_ML_KEM",
        actual=rv,
        summary=f"{label} is refused too, with {ckr_name(rv)}: the refusal of the bad key "
        "shows nothing (vacuous reject)",
    )


def _import_from_dk(rs: Any, ps_bits: int, dk: bytes) -> int:
    return import_pqc_private_key(
        rs.raw,
        rs.sh,
        key_type=int(CKK_ML_KEM),
        value=dk,
        parameter_set=_PARAM_SETS[ps_bits],
        attrs={CKA_DECAPSULATE: True},
    )


def _dk_of(vec: dict[str, Any]) -> bytes:
    return bytes.fromhex(vec["_group"].get("privateKey", vec.get("dk", "")))


def _control_material(
    vectors: list[tuple[str, dict[str, Any]]], ps_bits: int, attribute: str
) -> bytes | None:
    """Return the seed or dk of the first valid vector of the parameter set."""
    return next(
        (
            bytes.fromhex(vec["seed"]) if attribute == "CKA_SEED" else _dk_of(vec)
            for _, vec in vectors
            if vec["_parameter_set"] == ps_bits and vec["result"] == "valid"
        ),
        None,
    )


def _check_decapsulation(
    rs: Any,
    vec_id: str,
    vec: dict[str, Any],
    priv: int,
    ciphertext: bytes,
    expected_ss: bytes,
) -> None:
    """Decapsulate with ``priv`` and classify the outcome against the vector."""
    result = vec["result"]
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
            # A valid vector has no expected refusal: a code that calls the ciphertext
            # invalid and an undefined one fail, another clean code is xfail.
            fail_if_called_invalid(
                exc,
                label=f"ML-KEM decapsulation {vec_id}",
                holds_valid_key=True,
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
            reject_or_classify(
                exc,
                (),
                label="ML-KEM decapsulation not operational for an imported decapsulation key",
                kind="lifecycle",
                operation="C_DecapsulateKey",
                mechanism="CKM_ML_KEM",
            )
        else:
            damaged = _INVALID_KEY_FLAGS.intersection(vec.get("flags", []))
            reject_or_classify(
                exc,
                (*DECAPSULATE_BAD_CIPHERTEXT_RVS, *(DAMAGED_KEY_IN_USE_RVS if damaged else ())),
                label=f"ML_KEM:decaps:{vec_id} invalid vector reject",
                kind="crypto",
            )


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

    private_key_bytes = _dk_of(vec)
    ciphertext = bytes.fromhex(vec.get("ct", vec.get("c", "")))
    expected_ss = bytes.fromhex(vec.get("K", vec.get("ss", "")))
    result = vec["result"]
    set_params({"mlkem": str(vec.get("_parameter_set", ""))})

    if not private_key_bytes or not ciphertext:
        pytest.skip("Missing key or ciphertext in vector")

    # Import private key
    ps_bits = vec["_parameter_set"]
    try:
        priv = _import_from_dk(rs, ps_bits, private_key_bytes)
    except CkrAssertionError as exc:
        control = _control_material(_ALL_MLKEM_VECTORS, ps_bits, "CKA_VALUE")
        bad_key = result == "invalid" and _INVALID_KEY_FLAGS.intersection(vec.get("flags", []))
        _skip_if_one_attribute_refused(rs, ps_bits, "CKA_VALUE", control, exc.rv, valid=not bad_key)
        if bad_key:
            reject_or_classify(
                exc,
                _IMPORT_REJECT_RVS,
                label=f"{vec_id}: invalid decapsulation-key import reject",
                kind="crypto",
            )
            _require_control(rs, ps_bits, "CKA_VALUE", control)
            return
        # The control dk imports, or its refusal is not one a token may make (a token that
        # requires CKA_SEED too was skipped above): this dk is refused.
        reject_or_classify(
            exc,
            (),
            label=("module rejects raw ML-KEM private-key import with dk only (no CKA_SEED)"),
            kind="lifecycle",
        )
        raise

    try:
        _check_decapsulation(rs, vec_id, vec, priv, ciphertext, expected_ss)
    finally:
        destroy_quietly(rs.raw, rs.sh, priv)


def _import_from_seed(rs: Any, ps_bits: int, seed: bytes, value: bytes | None = None) -> int:
    template: dict[int, Any] = {
        CKA_CLASS: CKO_PRIVATE_KEY,
        CKA_KEY_TYPE: CKK_ML_KEM,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_DECAPSULATE: True,
        CKA_PARAMETER_SET: _PARAM_SETS[ps_bits],
        CKA_SEED: seed,
    }
    if value is not None:
        template[CKA_VALUE] = value
    return create_object(rs.raw, rs.sh, template)


def _reject_valid_seed(exc: CkrAssertionError, vec_id: str) -> None:
    reject_or_classify(
        exc,
        (),
        label=f"{vec_id}: import of a valid ML-KEM seed",
        kind="lifecycle",
        operation="C_CreateObject",
        mechanism="CKM_ML_KEM",
    )


@pytest.mark.parametrize("vec_id,vec", _SEED_VECTORS, ids=[v[0] for v in _SEED_VECTORS])
def test_mlkem_seed_decaps(vec_id: str, vec: dict[str, Any], p11_module_session: Any) -> None:
    """Import CKA_SEED, decapsulate, compare K (includes implicit rejection)."""
    rs = p11_module_session
    if not rs.has_mechanism("ML_KEM"):
        pytest.skip("ML_KEM not supported")

    ps_bits = vec["_parameter_set"]
    set_params({"mlkem": str(ps_bits)})
    seed = bytes.fromhex(vec["seed"])
    ciphertext = bytes.fromhex(vec["c"])
    bad_seed = len(seed) != _SEED_BYTES

    try:
        priv = _import_from_seed(rs, ps_bits, seed)
    except CkrAssertionError as exc:
        control = _control_material(_SEED_VECTORS, ps_bits, "CKA_SEED")
        _skip_if_one_attribute_refused(rs, ps_bits, "CKA_SEED", control, exc.rv, valid=not bad_seed)
        if bad_seed:
            reject_or_classify(
                exc,
                _BAD_SEED_REJECT_RVS,
                label=f"{vec_id}: ML-KEM seed of {len(seed)} bytes",
                kind="crypto",
                operation="C_CreateObject",
                mechanism="CKM_ML_KEM",
            )
            _require_control(rs, ps_bits, "CKA_SEED", control)
        else:
            _reject_valid_seed(exc, vec_id)
        return

    try:
        if bad_seed:
            classify(
                "accepted_invalid",
                kind="crypto",
                label=f"{vec_id}: ML-KEM seed of {len(seed)} bytes",
                operation="C_CreateObject",
                mechanism="CKM_ML_KEM",
                summary=f"{vec_id}: C_CreateObject accepted a {len(seed)}-byte ML-KEM seed",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        _check_decapsulation(rs, vec_id, vec, priv, ciphertext, bytes.fromhex(vec.get("K", "")))
    finally:
        destroy_quietly(rs.raw, rs.sh, priv)


@pytest.mark.parametrize(
    "vec_id,vec", _KEYGEN_SEED_VECTORS, ids=[v[0] for v in _KEYGEN_SEED_VECTORS]
)
def test_mlkem_keygen_seed(vec_id: str, vec: dict[str, Any], p11_module_session: Any) -> None:
    """The key imported from a seed reads back as the decapsulation key of the vector.

    A token that requires CKA_VALUE too gets both. It must read back the value it was given,
    but that shows nothing about the derivation, so a correct readback is a skip.
    """
    rs = p11_module_session
    if not rs.has_mechanism("ML_KEM"):
        pytest.skip("ML_KEM not supported")

    ps_bits = vec["_parameter_set"]
    set_params({"mlkem": str(ps_bits)})
    seed = bytes.fromhex(vec["seed"])
    dk = bytes.fromhex(vec["dk"])

    refusal: int | None = None  # The policy code, when the token got CKA_VALUE too.
    try:
        try:
            priv = _import_from_seed(rs, ps_bits, seed)
        except CkrAssertionError as exc:
            if not _speaks_of_the_template(exc.rv):
                raise
            control = _control_material(_SEED_VECTORS, ps_bits, "CKA_SEED")
            refusal = _one_attribute_refusal(rs, ps_bits, "CKA_SEED", control)
            if refusal not in ONE_ATTRIBUTE_POLICY_RVS:
                if refusal == CKR_PARAMETER_SET_NOT_SUPPORTED:
                    skip_if_import_refused(refusal, parameter_set=f"ML-KEM-{ps_bits}")
                raise
            priv = _import_from_seed(rs, ps_bits, seed, dk)
    except CkrAssertionError as exc:
        _reject_valid_seed(exc, vec_id)
        return

    try:
        source = "a seed" if refusal is None else "its seed and value"
        label = f"{vec_id}: CKA_VALUE of the key imported from {source}"
        try:
            attrs = read_attributes(rs.raw, rs.sh, priv, [CKA_VALUE])
        except CkrAssertionError as exc:
            defined = is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)
            classify(
                "nonspec_reject" if defined else "self_contradiction",
                kind="lifecycle" if defined else "metadata",
                label=label,
                operation="C_GetAttributeValue",
                mechanism=None,
                inherit_mechanism=False,
                actual=exc.rv,
                summary=f"{label} cannot be read ({ckr_name(exc.rv)})",
            )
            return
        value = attr_or_record(
            attrs,
            CKA_VALUE,
            label=label,
            reason="honest_deviation",
            kind="lifecycle",
            inherit_mechanism=False,
        )
        if value is MISSING_ATTRIBUTE:
            return
        if not value:
            # An empty array is an attribute the token does not hold, not a wrong key. What
            # the seed derives is judged by the decapsulation vectors.
            classify(
                "honest_deviation",
                kind="lifecycle",
                label=label,
                operation="C_CreateObject",
                mechanism="CKM_ML_KEM",
                summary=f"{label}: reads back empty",
            )
        if refusal is not None and bytes(value) != dk:
            classify(
                "self_contradiction",
                kind="metadata",
                label=label,
                operation="C_CreateObject",
                mechanism="CKM_ML_KEM",
                summary=f"{label}: reads back altered",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        assert_correct(
            actual=bytes(value),
            expected=dk,
            label=label,
            operation="C_CreateObject",
            mechanism="CKM_ML_KEM",
            source=vec.get("_source"),
            vector_id=vec.get("_vector_id"),
        )
        if refusal is not None:
            skip_if_import_refused(
                refusal,
                parameter_set=f"ML-KEM-{ps_bits}",
                only="CKA_SEED",
                note="derivation not visible: ",
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, priv)
