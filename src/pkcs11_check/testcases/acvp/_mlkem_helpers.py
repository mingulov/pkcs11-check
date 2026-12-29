"""ML-KEM ACVP test helpers - shared utilities for ML-KEM ACVP tests.

This module contains helper functions for loading and processing
NIST ACVP ML-KEM test vectors (FIPS 203).
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.types_std import (
    CKM,
    CKM_ML_KEM,
    CKP_ML_KEM_512,
    CKP_ML_KEM_768,
    CKP_ML_KEM_1024,
)
from pkcs11_check.testcases.acvp._duplicates import mark_duplicate_pkcs11_inputs
from pkcs11_check.testcases.acvp.acvp_loader import hex_field
from pkcs11_check.testcases.data import ACVP_DIR, load_json_cached

# Parameter set mapping
_ML_KEM_PARAM_MAP: dict[str, int] = {
    "ML-KEM-512": int(CKP_ML_KEM_512),
    "ML-KEM-768": int(CKP_ML_KEM_768),
    "ML-KEM-1024": int(CKP_ML_KEM_1024),
}

# Mechanism mapping for ML-KEM (single mechanism, parameter set via CKA_PARAMETER_SET)
_ML_KEM_MECHANISMS: dict[str, CKM] = {
    "ML-KEM-512": CKM_ML_KEM,
    "ML-KEM-768": CKM_ML_KEM,
    "ML-KEM-1024": CKM_ML_KEM,
}


def get_mlkem_mechanism(param_set: str) -> CKM:
    """Get the ML-KEM mechanism for a parameter set.

    Args:
        param_set: Parameter set name ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")

    Returns:
        The CKM_ML_KEM_* mechanism constant
    """
    return _ML_KEM_MECHANISMS[param_set]


def load_mlkem_keygen_vectors(limit: int | None = None) -> list[tuple[str, dict[str, Any]]]:
    """Load ML-KEM KeyGen ACVP vectors.

    Uses internalProjection.json which contains the expected key pairs
    for deterministic key generation testing.
    """
    keygen_dir = ACVP_DIR / "ML-KEM-keyGen-FIPS203"
    internal_file = keygen_dir / "internalProjection.json"
    if not internal_file.exists():
        return []

    data = load_json_cached(internal_file)

    result: list[tuple[str, dict[str, Any]]] = []

    for tg in data.get("testGroups", []):
        param_set = tg.get("parameterSet", "")
        if param_set not in _ML_KEM_PARAM_MAP:
            continue

        for test in tg.get("tests", []):
            tc_id = test.get("tcId", 0)
            # The public and the private key, and the two parts of the seed.
            ek_bytes, dk_bytes = (
                hex_field("ML-KEM-keyGen-FIPS203", test, name) for name in ("ek", "dk")
            )
            d_bytes, z_bytes = (
                hex_field("ML-KEM-keyGen-FIPS203", test, name) if test.get(name) else b""
                for name in "dz"
            )
            vec_data: dict[str, Any] = {
                "param_set": param_set,
                "parameter_set": _ML_KEM_PARAM_MAP[param_set],
                "tc_id": tc_id,
                "ek": ek_bytes,
                "dk": dk_bytes,
                "d": d_bytes,
                "z": z_bytes,
            }
            vec_id = f"ML-KEM-keyGen-{param_set}-tc{tc_id}"
            result.append((vec_id, vec_data))

            if limit is not None and len(result) >= limit:
                return mark_duplicate_pkcs11_inputs(result, lambda item: item["parameter_set"])

    return mark_duplicate_pkcs11_inputs(result, lambda item: item["parameter_set"])


def load_mlkem_encap_vectors(limit: int | None = None) -> list[tuple[str, dict[str, Any]]]:
    """Load ML-KEM Encapsulation ACVP vectors.

    Uses internalProjection.json which contains the public key (ek),
    expected ciphertext (c), shared secret (k), and randomness (m).
    """
    encap_dir = ACVP_DIR / "ML-KEM-encapDecap-FIPS203"
    internal_file = encap_dir / "internalProjection.json"
    if not internal_file.exists():
        return []

    data = load_json_cached(internal_file)

    result: list[tuple[str, dict[str, Any]]] = []

    for tg in data.get("testGroups", []):
        param_set = tg.get("parameterSet", "")
        function = tg.get("function", "")
        if param_set not in _ML_KEM_PARAM_MAP:
            continue
        if function != "encapsulation":
            continue

        for test in tg.get("tests", []):
            tc_id = test.get("tcId", 0)
            # The public key, the ciphertext and the shared secret.
            ek_bytes, c_bytes, k_bytes = (
                hex_field("ML-KEM-encapDecap-FIPS203", test, name) for name in ("ek", "c", "k")
            )
            # The private key for the way back, and the randomness.
            optional = {
                name: hex_field("ML-KEM-encapDecap-FIPS203", test, name)
                for name in ("dk", "m")
                if test.get(name)
            }
            vec_data: dict[str, Any] = {
                "param_set": param_set,
                "parameter_set": _ML_KEM_PARAM_MAP[param_set],
                "tc_id": tc_id,
                "ek": ek_bytes,
                "c": c_bytes,
                "k": k_bytes,
                "m": optional.get("m", b""),
            }
            if "dk" in optional:
                vec_data["dk"] = optional["dk"]
            vec_id = f"ML-KEM-encap-{param_set}-tc{tc_id}"
            result.append((vec_id, vec_data))

            if limit is not None and len(result) >= limit:
                return result

    return result


def load_mlkem_decap_vectors(limit: int | None = None) -> list[tuple[str, dict[str, Any]]]:
    """Load ML-KEM Decapsulation ACVP vectors.

    Uses internalProjection.json which contains the private key (dk),
    ciphertext (c), and expected shared secret (k).
    """
    return _decap_rows("ML-KEM-encapDecap-FIPS203")[:limit]


def load_mlkem_rejection_vectors() -> list[tuple[str, dict[str, Any]]]:
    """Ciphertexts of which only the first part is what ML-KEM makes from the decrypted message.

    FIPS 203 algorithm 18 wants another secret for them. The older set has the other kinds,
    except "m' mismatch": there the public key does not fit the private one. A module with a
    check of the pair refuses such a key, and rightly so. The rows have no judgeable answer.
    """
    rows = _decap_rows("ML-KEM-encapDecap-FIPS203-tr1", "tr1-")
    return [row for row in rows if row[1]["reason"] == "decrypt pass decapsulation fail"]


def _decap_rows(name: str, mark: str = "") -> list[tuple[str, dict[str, Any]]]:
    """The rows of a set for a decapsulation with an expanded key and a known answer."""
    internal_file = ACVP_DIR / name / "internalProjection.json"
    if not internal_file.exists():
        return []
    result: list[tuple[str, dict[str, Any]]] = []
    for tg in load_json_cached(internal_file).get("testGroups", []):
        param_set = tg.get("parameterSet", "")
        if param_set not in _ML_KEM_PARAM_MAP or tg.get("function", "") != "decapsulation":
            continue
        if tg.get("keyFormat", "expanded") != "expanded":
            continue
        for test in tg.get("tests", []):
            tc_id = test.get("tcId", 0)
            dk, c, k = (
                hex_field("ML-KEM-encapDecap-FIPS203", test, name) for name in ("dk", "c", "k")
            )
            vec_data: dict[str, Any] = {
                "param_set": param_set,
                "parameter_set": _ML_KEM_PARAM_MAP[param_set],
                "tc_id": tc_id,
                "dk": dk,
                "c": c,
                "k": k,
                "reason": test.get("reason", ""),
            }
            result.append((f"ML-KEM-decap-{param_set}-{mark}tc{tc_id}", vec_data))
    return result
