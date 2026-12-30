"""Large object stress tests.

Verifies that PKCS#11 modules handle large data correctly:
- 1MB CKO_DATA objects
- Large random generation
- Large plaintext encryption
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.recipes import (
    create_object,
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    generate_random,
    input_random_bytes,
    read_attributes,
)
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKM_AES_CBC,
    CKM_AES_ECB,
    CKO_DATA,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._size_limit import large_request
from pkcs11_check.testcases.conftest import (
    gen_aes_key_or_xfail,
    skip_if_data_objects_unsupported,
    skip_unless_generate_random_supported,
)

pytestmark = [pytest.mark.security, pytest.mark.key_is_a_means]


def _unique_label(prefix: str = "large") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _data_object_roundtrip(rs: Any, data: bytes, name: str) -> None:
    """Create a CKO_DATA object with ``data``, compare its value and destroy it."""
    obj = create_object(
        rs.raw,
        rs.sh,
        {
            CKA_CLASS: CKO_DATA,
            CKA_LABEL: _unique_label(),
            CKA_VALUE: data,
            CKA_TOKEN: False,
        },
    )
    try:
        attrs = read_attributes(rs.raw, rs.sh, obj, [CKA_VALUE])
        stored = attr_or_record(
            attrs,
            CKA_VALUE,
            inherit_mechanism=False,
            label=f"CKO_DATA:{name} CKA_VALUE readback",
            reason="not_operational",
        )
        assert stored is MISSING_ATTRIBUTE or stored == data
    finally:
        destroy_quietly(rs.raw, rs.sh, obj)


class TestLargeDataObjects:
    """Test large CKO_DATA object storage."""

    def test_1mb_data_object(self, p11_raw_session: Any) -> None:
        """Create and read back a 1MB CKO_DATA object."""
        rs = p11_raw_session
        skip_if_data_objects_unsupported(rs)
        large_request(
            lambda size: _data_object_roundtrip(rs, b"\xab" * size, "1MB"),
            1024 * 1024,
            "C_CreateObject",
        )

    def test_100kb_data_object(self, p11_raw_session: Any) -> None:
        """Create and read back a 100KB CKO_DATA object."""
        rs = p11_raw_session
        skip_if_data_objects_unsupported(rs)
        data = bytes(range(256)) * 400  # 102,400 bytes
        large_request(
            lambda size: _data_object_roundtrip(rs, data[:size], "100KB"),
            len(data),
            "C_CreateObject",
        )


class TestLargeRandomGeneration:
    """Test large random number generation."""

    def test_generate_100kb_random(self, p11_raw_session: Any) -> None:
        """Generate 100KB of random data via C_GenerateRandom."""
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs)
        rand = large_request(
            lambda size: generate_random(rs.raw, rs.sh, size), 100 * 1024, "C_GenerateRandom"
        )
        assert len(rand) == 100 * 1024

    def test_generate_1kb_random_is_unique(self, p11_raw_session: Any) -> None:
        """Two 1KB random blocks should be different."""
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs, length=1024)
        r1 = generate_random(rs.raw, rs.sh, 1024)
        r2 = generate_random(rs.raw, rs.sh, 1024)
        assert r1 != r2


class TestLargeEncryption:
    """Test encryption of large plaintexts."""

    def test_encrypt_64kb_aes_ecb(self, p11_raw_session: Any) -> None:
        """AES-ECB encrypt/decrypt 64KB data."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256)

        def roundtrip(size: int) -> None:
            data = b"\x42" * size
            ct = encrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, data)
            assert decrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, ct) == data

        try:
            large_request(roundtrip, 65536, "C_Encrypt", "C_Decrypt", mechanism=CKM_AES_ECB)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_encrypt_1mb_aes_cbc(self, p11_raw_session: Any) -> None:
        """AES-CBC encrypt/decrypt 1MB data."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256)
        iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)

        def roundtrip(size: int) -> None:
            data = b"\x99" * size
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CBC,
                data,
                mech_param=mech_bytes(CKM_AES_CBC, iv),
            )
            pt = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CBC,
                ct,
                mech_param=mech_bytes(CKM_AES_CBC, iv),
            )
            assert pt == data

        try:
            large_request(roundtrip, 1024 * 1024, "C_Encrypt", "C_Decrypt", mechanism=CKM_AES_CBC)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
