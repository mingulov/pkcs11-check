"""S103: unmapped-name skips are framework constraints, not missing support."""

from __future__ import annotations

from pkcs11_check.core.quality_audit import classify_skip_reason

_UNMAPPED = (
    "CKM_KMAC_128: no code point known to pkcs11-check "
    "(pass --p11-vendor-mechanism KMAC_128=0x00000001 for a vendor mechanism)"
)


def test_unmapped_name_with_vendor_hint_is_framework_constraint() -> None:
    assert classify_skip_reason(_UNMAPPED) == "framework_constraint"


def test_unmapped_name_without_hint_is_framework_constraint() -> None:
    reason = "CKM_KMAC_256: no code point known to pkcs11-check"
    assert classify_skip_reason(reason) == "framework_constraint"


def test_genuine_missing_mechanism_stays_missing_capability() -> None:
    assert classify_skip_reason("mechanism CKM_SHA256 not available") == "missing_capability"
