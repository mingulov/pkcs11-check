"""Tests for PKCS#11 slot, token, and session management."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.recipes import generate_random, get_mechanism_list
from pkcs11_check.testcases.conftest import skip_unless_generate_random_supported

pytestmark = pytest.mark.smoke


class TestSessionManagement:
    def test_session_is_open(self, p11_raw_session: Any) -> None:
        """Session is usable after fixture setup."""
        rs = p11_raw_session
        assert rs.sh != 0

    def test_generate_random(self, p11_raw_session: Any) -> None:
        """Generate random bytes via the session."""
        rs = p11_raw_session
        # The guard's claimed-size probe draw is sample 1 here: discarding it
        # let a token returning zeros on its first draw pass as nonzero.
        random_bytes = skip_unless_generate_random_supported(rs, length=32)
        assert len(random_bytes) == 32
        assert random_bytes != bytes(32)

    def test_generate_random_different_each_time(self, p11_raw_session: Any) -> None:
        """Two random generations should differ."""
        rs = p11_raw_session
        # Compare draws one and two: discarding the probe compared draws two
        # and three, hiding a token repeating its first output.
        r1 = skip_unless_generate_random_supported(rs, length=32)
        r2 = generate_random(rs.raw, rs.sh, 32)
        assert r1 != r2


class TestMechanismDiscovery:
    def test_slot_has_mechanisms(self, p11_raw_session: Any) -> None:
        """Slot reports available mechanisms."""
        rs = p11_raw_session
        mechanisms = get_mechanism_list(rs.raw, rs.slot_id)
        assert len(mechanisms) > 0

    def test_aes_mechanism_available(self, p11_raw_session: Any) -> None:
        """Local inventory policy: look for 'AES' in a known name, not an operation."""
        rs = p11_raw_session
        mechanisms = get_mechanism_list(rs.raw, rs.slot_id)
        aes_mechs = [m for m in mechanisms if "AES" in MECHANISM_NAMES.get(m, "")]
        compliance.note(
            f"Local inventory policy: names containing AES={len(aes_mechs)}; require at least one",
            compliance.ComplianceLevel.EXTENDED,
            reference="pkcs11-check:inventory/aes-name-v1",
        )
        assert len(aes_mechs) > 0, "Local inventory policy: no known name contains AES"

    def test_rsa_mechanism_available(self, p11_raw_session: Any) -> None:
        """Local inventory policy: look for 'RSA' in a known name, not an operation."""
        rs = p11_raw_session
        mechanisms = get_mechanism_list(rs.raw, rs.slot_id)
        rsa_mechs = [m for m in mechanisms if "RSA" in MECHANISM_NAMES.get(m, "")]
        compliance.note(
            f"Local inventory policy: names containing RSA={len(rsa_mechs)}; require at least one",
            compliance.ComplianceLevel.EXTENDED,
            reference="pkcs11-check:inventory/rsa-name-v1",
        )
        assert len(rsa_mechs) > 0, "Local inventory policy: no known name contains RSA"
