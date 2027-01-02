"""Hash-based key derivation takes no parameter, so none can be missing. SHA-512/t takes t."""

from __future__ import annotations

from pkcs11_check.testcases._derivation_refusals import DERIVATIONS, _plain
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY


def test_no_hash_key_derivation_requires_a_parameter() -> None:
    without = {mechanism for mechanism, case in DERIVATIONS.items() if case.parameter is _plain}
    assert len(without) >= 13
    assert [
        MECHANISM_REGISTRY[m].notes for m in without if MECHANISM_REGISTRY[m].param_required
    ] == []
