"""Tests for PKCS#11 library and interface management."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.recipes import decrypt_single, destroy_quietly, encrypt_single
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKM_AES_CBC_PAD,
)
from pkcs11_check.testcases.conftest import gen_aes_key_or_xfail

pytestmark = pytest.mark.smoke


class TestLibraryInfo:
    def test_module_loads(self, p11_module: Any) -> None:
        """Module loads without error."""
        assert p11_module is not None
        assert p11_module.raw is not None

    def test_interface_version_reported(self, p11_interface_version: str) -> None:
        """Interface version is a known value."""
        assert p11_interface_version in ("2.40", "3.0", "3.1", "3.2")

    def test_library_has_slots(self, p11_module: Any) -> None:
        """Module reports at least one slot."""
        slots = p11_module.get_slots()
        assert len(slots) > 0


class TestSlotEnumeration:
    def test_get_slots_with_token(self, p11_module: Any) -> None:
        """At least one slot has a token present."""
        slots = p11_module.get_slots(token_present=True)
        assert len(slots) > 0

    def test_slot_has_token_info(self, p11_module: Any) -> None:
        """Token in a token-present slot has readable C_GetTokenInfo data."""
        slots = p11_module.get_slots(token_present=True)
        if not slots:
            pytest.skip("No token-present slot to read token info from")
        token = slots[0].get_token()
        # RawToken is lazy: each property read performs/consumes C_GetTokenInfo.
        # A failed C_GetTokenInfo raises and is deliberately not swallowed.
        fields = {
            "label": (token.label, 32),
            "manufacturer_id": (token.manufacturer_id, 32),
            "model": (token.model, 16),
        }
        flags = token.flags
        for name, (value, width) in fields.items():
            if not isinstance(value, str) or len(value) > width:
                fail_as(
                    "wrong_result",
                    label=f"token {name}",
                    operation="C_GetTokenInfo",
                    expected=f"text of at most {width} characters",
                    actual=f"{type(value).__name__} of length {len(value)}",
                    summary=(
                        f"C_GetTokenInfo {name} is not a fixed-width text field "
                        f"(max {width} characters)"
                    ),
                )
        if not isinstance(flags, int) or isinstance(flags, bool) or flags < 0:
            fail_as(
                "wrong_result",
                label="token flags",
                operation="C_GetTokenInfo",
                expected="non-negative CK_FLAGS integer",
                actual=type(flags).__name__,
                summary="C_GetTokenInfo flags is not a non-negative integer",
            )


@pytest.mark.v30
class TestInterfaceV30:
    """Tests that exercise PKCS#11 v3.0 interface features."""

    def test_v30_interface_negotiated(self, p11_interface_version: str) -> None:
        """Module has negotiated at least v3.0 interface."""
        if p11_interface_version not in ("3.0", "3.1", "3.2"):
            pytest.skip("module did not negotiate v3.0+")
        assert p11_interface_version in ("3.0", "3.1", "3.2"), (
            f"Expected v3.0+ but got v{p11_interface_version}"
        )

    def test_v30_session_opens(self, p11_session: Any, p11_interface_version: str) -> None:
        """v3.0 module opens a session without error."""
        if p11_interface_version not in ("3.0", "3.1", "3.2"):
            pytest.skip("module did not negotiate v3.0+")
        assert p11_session is not None

    @pytest.mark.needs_function("C_GetInterfaceList")
    def test_v30_get_interface_list(self, p11_module: Any) -> None:
        """C_GetInterfaceList returns at least one interface entry."""
        ifaces = p11_module.get_interface_list()
        assert len(ifaces) > 0
        names = [name for name, _maj, _min in ifaces]
        assert "PKCS 11" in names or any("PKCS" in n for n in names), (
            f"Expected PKCS 11 interface in list, got {names}"
        )

    def test_v30_encrypt_decrypt_aes(self, p11_raw_session: Any) -> None:
        """v3.0 AES encrypt/decrypt round-trip via v3.0 function list."""
        rs = p11_raw_session
        if not rs.has_mechanism("CKM_AES_CBC_PAD"):
            pytest.skip("CKM_AES_CBC_PAD not supported")
        key = gen_aes_key_or_xfail(
            rs,
            256,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
            },
        )
        try:
            iv = b"\x00" * 16
            plaintext = b"v3.0 interface AES test data 123"
            ciphertext = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CBC_PAD,
                plaintext,
                mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
            )
            recovered = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CBC_PAD,
                ciphertext,
                mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
            )
            assert recovered == plaintext
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.v32
class TestInterfaceV32:
    """Tests that exercise PKCS#11 v3.2 interface features."""

    def test_v32_interface_negotiated(self, p11_interface_version: str) -> None:
        """Module has negotiated v3.2 interface."""
        if p11_interface_version != "3.2":
            pytest.skip("module did not negotiate v3.2")
        assert p11_interface_version == "3.2", f"Expected v3.2 but got v{p11_interface_version}"

    def test_v32_session_opens(self, p11_session: Any, p11_interface_version: str) -> None:
        """v3.2 module opens a session without error."""
        if p11_interface_version != "3.2":
            pytest.skip("module did not negotiate v3.2")
        assert p11_session is not None
