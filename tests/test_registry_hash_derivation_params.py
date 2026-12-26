"""Hash-based key derivation takes no parameter, so none can be missing. SHA-512/t takes t."""

from __future__ import annotations

from pkcs11_check.testcases import test_mech_negative as neg
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY


def test_no_hash_key_derivation_requires_a_parameter() -> None:
    registered = neg._DERIVE_SHA_KEY_DERIV_MECHS & {int(m) for m in MECHANISM_REGISTRY}
    assert len(registered) >= 13
    assert [
        MECHANISM_REGISTRY[m].notes for m in registered if MECHANISM_REGISTRY[m].param_required
    ] == []
