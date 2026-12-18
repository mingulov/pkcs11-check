"""Load mechanism KAT vectors from JSON files."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pkcs11_check.raw import types_std as _types_std
from pkcs11_check.testcases.data import load_json_cached

_VECTOR_DIR = Path(__file__).parent / "data" / "mechanism_vectors"


def load_vectors(filename: str) -> list[dict[str, Any]]:
    """Load all vectors from a JSON file."""
    path = _VECTOR_DIR / filename
    if not path.exists():
        return []
    data: dict[str, Any] = load_json_cached(path)
    result: list[dict[str, Any]] = data.get("vectors", [])
    return result


def load_positive_vectors(filename: str) -> list[dict[str, Any]]:
    """Load only positive (expected-pass) vectors."""
    return [v for v in load_vectors(filename) if v.get("type") == "positive"]


def load_negative_vectors(filename: str) -> list[dict[str, Any]]:
    """Load only negative (expected-fail) vectors."""
    return [v for v in load_vectors(filename) if v.get("type") == "negative"]


def available_vector_files() -> list[str]:
    """List all JSON vector files in the data directory."""
    if not _VECTOR_DIR.exists():
        return []
    return sorted(f.name for f in _VECTOR_DIR.glob("*.json"))


def vector_mechanism_id(vec_mech: object) -> int | None:
    """Resolve a vector ``mechanism_name`` to its typed numeric mechanism id.

    Matching is by numeric identity through the typed constants, so true
    aliases sharing an id (CAST128/CAST5) match while distinct mechanisms
    with similar names (ECDSA vs ECDSA_SHA256) do not. Unknown names resolve
    to None (no match).
    """
    if not isinstance(vec_mech, str) or not vec_mech:
        return None
    name = vec_mech if vec_mech.startswith("CKM_") else f"CKM_{vec_mech}"
    value = getattr(_types_std, name, None)
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def vector_row_matches_mechanism(row: Mapping[str, Any], mech_id: int) -> bool:
    """Whether a vector row addresses this mechanism (shared filter).

    The ONE predicate shared by collection (``mac_kat`` selection) and
    execution (the KAT body), so selection can never silently omit a row
    the body would run. A falsy/absent ``mechanism_name`` selects
    (unlabelled rows apply to any entry of the file); otherwise numeric
    identity through the typed constants, so true aliases sharing an id
    match while unknown names never do (S61, tier-2 R1 F3).
    """
    vec_mech = row.get("mechanism_name")
    return not vec_mech or vector_mechanism_id(vec_mech) == int(mech_id)


def is_rsa_public_verify_vector(row: Mapping[str, Any]) -> bool:
    """A stored RSA known answer that needs public verification, not signing."""
    return (
        row.get("key_type") == "asymmetric"
        and row.get("verify_only") is True
        and all(isinstance(row.get(k), str) and row[k] for k in ("n_hex", "e_hex", "signature_hex"))
        and isinstance(row.get("input_hex"), str)
    )


def is_encrypt_kat_vector(row: Mapping[str, Any], mech_id: int) -> bool:
    """A matching symmetric encryption known answer (empty plaintext is allowed)."""
    key = row.get("key_hex")
    return (
        vector_row_matches_mechanism(row, mech_id)
        and isinstance(key, str)
        and bool(key)
        and isinstance(row.get("plaintext_hex"), str)
        and isinstance(row.get("ciphertext_hex"), str)
    )
