"""Registry key sizes stay inside the specification's key value lengths."""

from __future__ import annotations

import pytest

from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY

# Byte lengths of CKA_VALUE in the historical key object tables (PKCS#11 v2.40).
_KEY_BYTES = {
    "CKK_CAST": (1, 8),
    "CKK_CAST3": (1, 8),
    "CKK_CAST128": (1, 16),
    "CKK_IDEA": (16, 16),
    "CKK_CDMF": (8, 8),
    "CKK_SKIPJACK": (12, 12),
    "CKK_BATON": (40, 40),
    "CKK_JUNIPER": (40, 40),
    "CKK_RC2": (1, 128),
    "CKK_RC4": (1, 256),
}


@pytest.mark.parametrize("key_type_name", sorted(_KEY_BYTES))
def test_registry_key_sizes_fit_the_specification(key_type_name: str) -> None:
    from pkcs11_check.raw import types_std

    key_type = int(getattr(types_std, key_type_name))
    low, high = _KEY_BYTES[key_type_name]
    wrong = {
        MECHANISM_NAMES[mech_id]: config.key_sizes
        for mech_id, config in MECHANISM_REGISTRY.items()
        if config.key_type is not None
        and int(config.key_type) == key_type
        and any(not low * 8 <= bits <= high * 8 for bits in config.key_sizes)
    }
    assert wrong == {}
