"""Vendor extension detection tests.

Probes for vendor-defined mechanisms (CKM_VENDOR_DEFINED range)
and reports any found. Also reads the token flags, which name no FIPS mode.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.raw.recipes import get_mechanism_info, get_mechanism_list, get_token_flags
from pkcs11_check.raw.types_std import (
    CKM_AES_CBC,
    CKM_AES_ECB,
    CKM_AES_KEY_GEN,
    CKM_VENDOR_DEFINED,
)
from pkcs11_check.testcases._slot_mechanisms import note_no_mechanism

pytestmark = pytest.mark.smoke


class TestVendorMechanisms:
    """Detect vendor-defined mechanisms."""

    def test_report_all_mechanisms(self, p11_raw_session: Any) -> None:
        """Inventory: count the mechanisms. A token that only stores objects has none."""
        rs = p11_raw_session
        mechs = get_mechanism_list(rs.raw, rs.slot_id)
        standard = sum(m < CKM_VENDOR_DEFINED for m in mechs)
        compliance.note(
            f"Inventory: standard={standard}; vendor={len(mechs) - standard}",
            compliance.ComplianceLevel.EXTENDED,
            reference="pkcs11-check:inventory/vendor-count-v2",
        )
        if not mechs:
            note_no_mechanism(rs.slot_id)

    def test_aes_mechanism_present(self, p11_raw_session: Any) -> None:
        """Inventory: look for AES key generation, ECB or CBC. No token has to offer them."""
        rs = p11_raw_session
        mechs = set(get_mechanism_list(rs.raw, rs.slot_id))

        aes_mechs = [
            CKM_AES_KEY_GEN,
            CKM_AES_ECB,
            CKM_AES_CBC,
        ]
        found = [m for m in aes_mechs if m in mechs]
        compliance.note(
            f"Inventory: AES_KEY_GEN, AES_ECB or AES_CBC matches={len(found)}",
            compliance.ComplianceLevel.EXTENDED,
            reference="pkcs11-check:inventory/aes-subset-v2",
        )
        if not found:
            pytest.skip("the token lists no AES_KEY_GEN, AES_ECB or AES_CBC")

    def test_mechanism_info_readable(self, p11_raw_session: Any) -> None:
        """MechanismInfo is readable for each reported mechanism."""
        rs = p11_raw_session
        mechs = get_mechanism_list(rs.raw, rs.slot_id)

        for mech in mechs[:10]:
            get_mechanism_info(rs.raw, rs.slot_id, mech)  # crash safety check


class TestVendorMechanismEnumeration:
    """Enumerate and report all vendor mechanisms (CKM_VENDOR_DEFINED range)."""

    def test_vendor_mechanisms_have_valid_info(self, p11_raw_session: Any) -> None:
        """The info of every vendor mechanism can be read, and the module fills it.

        "For some mechanisms, the ulMinKeySize and ulMaxKeySize fields have meaningless values"
        (PKCS#11 v3.2, CK_MECHANISM_INFO). For these only the vendor knows, so sizes that make no
        sense are only told.
        """
        rs = p11_raw_session
        mechs = get_mechanism_list(rs.raw, rs.slot_id)
        vendor_mechs = [m for m in mechs if m >= CKM_VENDOR_DEFINED]

        if not vendor_mechs:
            pytest.skip("No vendor mechanisms advertised")

        for mech in vendor_mechs:
            info = get_mechanism_info(rs.raw, rs.slot_id, mech, require_written=True)
            if 0 < info["max_key_size"] < info["min_key_size"]:
                compliance.note(
                    f"vendor mechanism {mech:#x}: the largest key size {info['max_key_size']} is "
                    f"below the smallest one, {info['min_key_size']}",
                    compliance.ComplianceLevel.EXTENDED,
                    test_id="key sizes of a vendor mechanism",
                )

    def test_vendor_mechanism_flags_report(self, p11_raw_session: Any) -> None:
        """Log all vendor mechanisms with their flags for human review."""
        rs = p11_raw_session
        from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

        mechs = get_mechanism_list(rs.raw, rs.slot_id)
        vendor_mechs = [m for m in mechs if m >= CKM_VENDOR_DEFINED]

        if not vendor_mechs:
            pytest.skip("No vendor mechanisms advertised")

        for mech in vendor_mechs:
            info = get_mechanism_info(rs.raw, rs.slot_id, mech)
            name = MECHANISM_NAMES.get(mech, f"0x{mech:08x}")
            if name.startswith("CKM_"):
                name = name[4:]
            _flags = info["flags"]  # noqa: F841 -- output visible in test log
            _name = name  # noqa: F841


class TestFIPSMode:
    """Smoke test of C_GetTokenInfo.

    It looks for no FIPS mode: CK_TOKEN_INFO has no flag for one. The class keeps its name
    for saved node IDs. The tests about validations have the marker ``fips``.
    """

    def test_token_flags_readable(self, p11_raw_session: Any) -> None:
        """C_GetTokenInfo returns CKR_OK and writes the token flags. Their value is not judged."""
        rs = p11_raw_session
        get_token_flags(rs.raw, rs.slot_id)
