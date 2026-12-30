"""Buffer management tests - output sizing, boundary conditions.

Tests that operations handle various data sizes correctly, including
empty data, single-byte, block boundaries, and large payloads.
Based on OASIS PKCS#11 conventions for function output.
"""

from __future__ import annotations

import ctypes
import hashlib
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw import key_login
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    digest_single,
    generate_random,
    import_secret_key,
    output_bytes,
    read_attributes,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.rv import ckr_name, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_VALUE,
    CKA_VERIFY,
    CKF_DIGEST,
    CKF_GENERATE_KEY_PAIR,
    CKF_SIGN,
    CKK_AES,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._block_cipher import BlockCipher, block_cipher_or_skip
from pkcs11_check.testcases._host_digest import require_digest
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._named_length import judge_named_length, note_longer_than_exact
from pkcs11_check.testcases._size_limit import large_request
from pkcs11_check.testcases._usable_sizes import gen_aes_key, rsa_len
from pkcs11_check.testcases._well_formed import require_generator, skip_if_no_generator
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_negative_rv,
    gen_rsa_keypair_or_xfail,
    require_operational_aes_keygen,
    skip_unless_generate_random_supported,
    skip_unless_mechanism_flag,
)

pytestmark = [pytest.mark.boundary, pytest.mark.key_is_a_means]

_CIPHER_CALLS = ("C_Encrypt", "C_Decrypt")


def _judge_length_after_a_small_buffer(
    rs: Any, named: int, needed: int, operation: str, mechanism: str
) -> None:
    version = getattr(rs.raw, "interface_version", None)
    note_longer_than_exact(named, needed, version=version, operation=operation, mechanism=mechanism)
    judge_named_length(
        named, needed, after="after CKR_BUFFER_TOO_SMALL", operation=operation, mechanism=mechanism
    )


def _gen_aes_buffer_key(rs: Any) -> tuple[BlockCipher, int]:
    cipher = block_cipher_or_skip(rs)
    require_operational_aes_keygen(rs)
    key = gen_aes_key(
        rs.raw,
        rs.sh,
        128,
        attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True},
    )
    return cipher, key


def _require_sha256(rs: Any) -> None:
    if not rs.has_mechanism("SHA256"):
        pytest.skip("CKM_SHA256 not supported")


def _gen_rsa_sign_buffer_keypair(rs: Any) -> tuple[int, int]:
    if not rs.has_mechanism("SHA256_RSA_PKCS"):
        pytest.skip("CKM_SHA256_RSA_PKCS not supported")
    if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
        pytest.skip("RSA_PKCS_KEY_PAIR_GEN not supported")
    return gen_rsa_keypair_or_xfail(
        rs,
        2048,
        KeyUse.SIGN,
        public_attrs={CKA_VERIFY: True},
        private_attrs={CKA_SIGN: True},
    )


class TestEncryptBufferSizes:
    """Test encryption with various input sizes."""

    def test_single_block(self, p11_raw_session: Any) -> None:
        """Encrypt exactly one AES block (16 bytes)."""
        rs = p11_raw_session
        cipher, key = _gen_aes_buffer_key(rs)
        try:
            pt = b"X" * 16
            ct = cipher.encrypt(rs, key, pt)
            assert len(ct) == 16
            dt = cipher.decrypt(rs, key, ct)
            assert dt == pt
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_two_blocks(self, p11_raw_session: Any) -> None:
        """Encrypt exactly two blocks."""
        rs = p11_raw_session
        cipher, key = _gen_aes_buffer_key(rs)
        try:
            pt = b"Y" * 32
            ct = cipher.encrypt(rs, key, pt)
            assert len(ct) == 32
            dt = cipher.decrypt(rs, key, ct)
            assert dt == pt
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_100_blocks(self, p11_raw_session: Any) -> None:
        """Encrypt 100 blocks (1600 bytes)."""
        rs = p11_raw_session
        cipher, key = _gen_aes_buffer_key(rs)
        try:

            def roundtrip(size: int) -> None:
                ct = cipher.encrypt(rs, key, b"Z" * size)
                assert len(ct) == size
                assert cipher.decrypt(rs, key, ct) == b"Z" * size

            large_request(roundtrip, 1600, *_CIPHER_CALLS, mechanism=cipher.mechanism)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_64kb(self, p11_raw_session: Any) -> None:
        """Encrypt 64KB payload."""
        rs = p11_raw_session
        cipher, key = _gen_aes_buffer_key(rs)
        try:
            pattern = bytes(range(256)) * 256  # 64KB, block-aligned

            def roundtrip(size: int) -> None:
                ct = cipher.encrypt(rs, key, pattern[:size])
                assert len(ct) == size
                assert cipher.decrypt(rs, key, ct) == pattern[:size]

            large_request(roundtrip, 65536, *_CIPHER_CALLS, mechanism=cipher.mechanism)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_1mb(self, p11_raw_session: Any) -> None:
        """Encrypt 1MB payload - tests streaming/chunking."""
        rs = p11_raw_session
        cipher, key = _gen_aes_buffer_key(rs)
        try:

            def roundtrip(size: int) -> None:
                pt = b"\xab" * size
                ct = cipher.encrypt(rs, key, pt)
                assert len(ct) == size
                assert cipher.decrypt(rs, key, ct) == pt

            large_request(roundtrip, 1024 * 1024, *_CIPHER_CALLS, mechanism=cipher.mechanism)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestDigestBufferSizes:
    """Test digest with various input sizes."""

    def test_empty_input(self, p11_raw_session: Any) -> None:
        """SHA-256 of empty data."""
        rs = p11_raw_session
        _require_sha256(rs)
        digest = digest_single(rs.raw, rs.sh, CKM_SHA256, b"")
        require_digest(digest, b"")

    def test_single_byte(self, p11_raw_session: Any) -> None:
        """SHA-256 of single byte."""
        rs = p11_raw_session
        _require_sha256(rs)
        digest = digest_single(rs.raw, rs.sh, CKM_SHA256, b"\x00")
        require_digest(digest, b"\x00")

    def test_exactly_block_size(self, p11_raw_session: Any) -> None:
        """SHA-256 of exactly one SHA-256 block (64 bytes)."""
        rs = p11_raw_session
        _require_sha256(rs)
        digest = digest_single(rs.raw, rs.sh, CKM_SHA256, b"A" * 64)
        require_digest(digest, b"A" * 64)

    def test_block_boundary_minus_one(self, p11_raw_session: Any) -> None:
        """SHA-256 of 63 bytes (one less than block size)."""
        rs = p11_raw_session
        _require_sha256(rs)
        digest = digest_single(rs.raw, rs.sh, CKM_SHA256, b"B" * 63)
        require_digest(digest, b"B" * 63)

    def test_block_boundary_plus_one(self, p11_raw_session: Any) -> None:
        """SHA-256 of 65 bytes (one more than block size)."""
        rs = p11_raw_session
        _require_sha256(rs)
        digest = digest_single(rs.raw, rs.sh, CKM_SHA256, b"C" * 65)
        require_digest(digest, b"C" * 65)

    def test_large_input(self, p11_raw_session: Any) -> None:
        """SHA-256 of 1MB input."""
        rs = p11_raw_session
        _require_sha256(rs)

        def digest_of(size: int) -> None:
            data = b"D" * size
            require_digest(digest_single(rs.raw, rs.sh, CKM_SHA256, data), data)

        large_request(digest_of, 1024 * 1024, "C_Digest", mechanism=CKM_SHA256)


class TestSignBufferSizes:
    """Test signing with various data sizes."""

    def test_sign_empty(self, p11_raw_session: Any) -> None:
        """RSA sign of empty data."""
        rs = p11_raw_session
        pub, priv = _gen_rsa_sign_buffer_keypair(rs)
        try:
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, b"")
            assert len(sig) == rsa_len(priv)
            assert_correct(
                actual=verify_single(rs.raw, rs.sh, pub, CKM_SHA256_RSA_PKCS, b"", sig),
                expected=True,
                label="empty-data RSA signature",
                operation="C_Verify",
                mechanism="CKM_SHA256_RSA_PKCS",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_sign_single_byte(self, p11_raw_session: Any) -> None:
        """RSA sign of single byte."""
        rs = p11_raw_session
        pub, priv = _gen_rsa_sign_buffer_keypair(rs)
        try:
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, b"X")
            assert_correct(
                actual=verify_single(rs.raw, rs.sh, pub, CKM_SHA256_RSA_PKCS, b"X", sig),
                expected=True,
                label="single-byte RSA signature",
                operation="C_Verify",
                mechanism="CKM_SHA256_RSA_PKCS",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_sign_100kb(self, p11_raw_session: Any) -> None:
        """RSA sign of 100KB payload."""
        rs = p11_raw_session
        pub, priv = _gen_rsa_sign_buffer_keypair(rs)
        try:

            def sign_and_verify(size: int) -> None:
                data = b"E" * size
                sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, data)
                assert_correct(
                    actual=verify_single(rs.raw, rs.sh, pub, CKM_SHA256_RSA_PKCS, data, sig),
                    expected=True,
                    label="100KB RSA signature",
                    operation="C_Verify",
                    mechanism="CKM_SHA256_RSA_PKCS",
                )

            large_request(
                sign_and_verify, 100_000, "C_Sign", "C_Verify", mechanism=CKM_SHA256_RSA_PKCS
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestKeyImportBufferSizes:
    """Test key import with various key sizes."""

    def test_aes_128(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        key = import_secret_key(
            rs.raw,
            rs.sh,
            CKK_AES,
            bytes(16),
            attrs={CKA_SENSITIVE: False, CKA_EXTRACTABLE: True},
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key, [CKA_VALUE])
            value = attr_or_record(
                attrs,
                CKA_VALUE,
                label="CKA_VALUE:imported-AES-128",
                reason="not_operational",
                inherit_mechanism=False,
            )
            if value is MISSING_ATTRIBUTE:
                return
            assert value == bytes(16), "the value of an imported AES-128 key comes back changed"
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_aes_192(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        key = import_secret_key(
            rs.raw,
            rs.sh,
            CKK_AES,
            bytes(24),
            attrs={CKA_SENSITIVE: False, CKA_EXTRACTABLE: True},
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key, [CKA_VALUE])
            value = attr_or_record(
                attrs,
                CKA_VALUE,
                label="CKA_VALUE:imported-AES-192",
                reason="not_operational",
                inherit_mechanism=False,
            )
            if value is MISSING_ATTRIBUTE:
                return
            assert value == bytes(24), "the value of an imported AES-192 key comes back changed"
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_aes_256(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        key = import_secret_key(
            rs.raw,
            rs.sh,
            CKK_AES,
            bytes(32),
            attrs={CKA_SENSITIVE: False, CKA_EXTRACTABLE: True},
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key, [CKA_VALUE])
            value = attr_or_record(
                attrs,
                CKA_VALUE,
                label="CKA_VALUE:imported-AES-256",
                reason="not_operational",
                inherit_mechanism=False,
            )
            if value is MISSING_ATTRIBUTE:
                return
            assert value == bytes(32), "the value of an imported AES-256 key comes back changed"
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestRandomBufferSizes:
    """Test C_GenerateRandom with various sizes."""

    def test_1_byte(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs, length=1)
        assert len(generate_random(rs.raw, rs.sh, 1)) == 1

    def test_16_bytes(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs, length=16)
        assert len(generate_random(rs.raw, rs.sh, 16)) == 16

    def test_256_bytes(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs, length=256)
        assert len(generate_random(rs.raw, rs.sh, 256)) == 256

    def test_4096_bytes(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs, length=4096)
        assert len(generate_random(rs.raw, rs.sh, 4096)) == 4096


def _require_buffer_stage(rv: int, *, operation: str, mechanism: str) -> None:
    """Require an accepted Init/Update before any output-buffer probe runs.

    An output-buffer result is only meaningful once the module accepted the
    operation and its input; a refusal must not let a later Final/size probe earn
    credit. The mechanism is advertised and the input valid, so any defined CK_RV
    refusal is "advertised but not operational" (xfail); only an undefined value
    is a failure (the module broke the return-value contract).
    """
    if rv == CKR_OK:
        return
    if not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
        fail_as(
            "self_contradiction",
            kind="metadata",
            label="multipart output-buffer prerequisite",
            operation=operation,
            mechanism=mechanism,
            expected=CKR_OK,
            actual=rv,
            detail={"ckr_validity": "undefined"},
            summary=f"{operation} returned undefined {ckr_name(rv)}; output probe not run",
        )
    xfail_as(
        "not_operational",
        label="multipart output-buffer prerequisite",
        operation=operation,
        mechanism=mechanism,
        expected=CKR_OK,
        actual=rv,
        summary=f"{operation} refused ({ckr_name(rv)}); output probe not run",
    )


def _assert_digest_matches_reference(produced: bytes, msg: bytes) -> None:
    """Compare produced SHA256 bytes against the hashlib reference digest."""
    expected = hashlib.sha256(msg).digest()
    assert produced == expected, (
        f"SHA256 digest mismatch: module output {produced.hex()} != "
        f"reference {expected.hex()} -- size checks alone cannot catch "
        f"state corruption or wrong output"
    )


class TestOutputBufferEdgeCases:
    """Output-buffer edge cases the existing input-size tests skip.

    PKCS#11 two-call probe protocol leaves several behaviors
    implementation-defined; we catalogue them per module and fail on the
    cases the spec is unambiguous about (e.g. state preservation across
    repeated CKR_BUFFER_TOO_SMALL retries).
    """

    def test_digest_final_buffer_too_small_then_correct(self, p11_raw_session: Any) -> None:
        """C_DigestFinal with too-small buffer → CKR_BUFFER_TOO_SMALL,
        then correct-size buffer → CKR_OK with valid digest.

        Spec §5.2: when CKR_BUFFER_TOO_SMALL is returned, the operation
        state is preserved and the caller may retry with a larger buffer.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        skip_unless_mechanism_flag(rs, CKM_SHA256, CKF_DIGEST)

        mech = mech_simple(CKM_SHA256)
        _require_buffer_stage(
            int(rs.raw.C_DigestInit(rs.sh, mech.byref())),
            operation="C_DigestInit",
            mechanism="CKM_SHA256",
        )

        # Feed input
        msg = b"buffer-edge-case-test-vector"
        msg_buf = (ctypes.c_ubyte * len(msg))(*msg)
        _require_buffer_stage(
            int(rs.raw.C_DigestUpdate(rs.sh, msg_buf, len(msg))),
            operation="C_DigestUpdate",
            mechanism="CKM_SHA256",
        )

        # First Final: undersized buffer should return BUFFER_TOO_SMALL
        # with a size that is enough in pulSize.  State must be preserved.
        small_buf = (ctypes.c_ubyte * 8)()
        small_len = CK_ULONG(8)
        rv = int(rs.raw.C_DigestFinal(rs.sh, small_buf, byref(small_len)))
        assert rv == CKR_BUFFER_TOO_SMALL, (
            f"C_DigestFinal with 8-byte buffer for SHA256 returned {ckr_name(rv)}, "
            f"expected CKR_BUFFER_TOO_SMALL"
        )

        # Retry with correct size — state must be preserved per spec.
        out_buf = (ctypes.c_ubyte * 32)()
        out_len = CK_ULONG(32)
        rv = int(rs.raw.C_DigestFinal(rs.sh, out_buf, byref(out_len)))
        assert rv == CKR_OK, (
            f"Retry C_DigestFinal with 32-byte buffer returned {ckr_name(rv)} — "
            f"module failed to preserve operation state across "
            f"CKR_BUFFER_TOO_SMALL"
        )
        assert out_len.value == 32
        _assert_digest_matches_reference(bytes(out_buf)[: out_len.value], msg)
        _judge_length_after_a_small_buffer(rs, small_len.value, 32, "C_DigestFinal", "CKM_SHA256")

    def test_digest_final_preserves_state_across_multiple_retries(
        self, p11_raw_session: Any
    ) -> None:
        """Three sequential CKR_BUFFER_TOO_SMALL retries followed by correct size.

        Operation state must remain intact through repeated too-small
        attempts.  Caller's buffer-size negotiation logic relies on this.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        skip_unless_mechanism_flag(rs, CKM_SHA256, CKF_DIGEST)

        mech = mech_simple(CKM_SHA256)
        _require_buffer_stage(
            int(rs.raw.C_DigestInit(rs.sh, mech.byref())),
            operation="C_DigestInit",
            mechanism="CKM_SHA256",
        )

        msg = b"retry-state-preservation"
        msg_buf = (ctypes.c_ubyte * len(msg))(*msg)
        _require_buffer_stage(
            int(rs.raw.C_DigestUpdate(rs.sh, msg_buf, len(msg))),
            operation="C_DigestUpdate",
            mechanism="CKM_SHA256",
        )

        # Three retries with progressively-larger but still-too-small buffers
        named = []
        for attempt_size in (1, 8, 16):
            buf = (ctypes.c_ubyte * attempt_size)()
            buf_len = CK_ULONG(attempt_size)
            rv = int(rs.raw.C_DigestFinal(rs.sh, buf, byref(buf_len)))
            assert rv == CKR_BUFFER_TOO_SMALL, (
                f"Retry #{attempt_size}: expected CKR_BUFFER_TOO_SMALL, got {ckr_name(rv)}"
            )
            named.append(buf_len.value)

        # Final attempt with correct size: state must still be intact
        out_buf = (ctypes.c_ubyte * 32)()
        out_len = CK_ULONG(32)
        rv = int(rs.raw.C_DigestFinal(rs.sh, out_buf, byref(out_len)))
        assert rv == CKR_OK, (
            f"After 3 retries, correct-size C_DigestFinal returned {ckr_name(rv)} — "
            f"state was not preserved"
        )
        _assert_digest_matches_reference(output_bytes("C_DigestFinal", out_buf, out_len.value), msg)
        for length in named:
            _judge_length_after_a_small_buffer(rs, length, 32, "C_DigestFinal", "CKM_SHA256")

    def test_digest_final_probe_null_buffer_returns_size(self, p11_raw_session: Any) -> None:
        """C_DigestFinal(NULL pBuffer, &pulSize) must populate pulSize.

        Spec §5.2 two-call probe: NULL output buffer returns a size that is
        enough, without writing data, with rv = CKR_OK.  State is preserved.
        The size may be somewhat above the 32 bytes of the digest.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        skip_unless_mechanism_flag(rs, CKM_SHA256, CKF_DIGEST)

        mech = mech_simple(CKM_SHA256)
        _require_buffer_stage(
            int(rs.raw.C_DigestInit(rs.sh, mech.byref())),
            operation="C_DigestInit",
            mechanism="CKM_SHA256",
        )

        msg = b"probe-null-buffer"
        msg_buf = (ctypes.c_ubyte * len(msg))(*msg)
        _require_buffer_stage(
            int(rs.raw.C_DigestUpdate(rs.sh, msg_buf, len(msg))),
            operation="C_DigestUpdate",
            mechanism="CKM_SHA256",
        )

        probe_len = CK_ULONG(0)  # garbage; should be overwritten
        rv = int(rs.raw.C_DigestFinal(rs.sh, None, byref(probe_len)))
        assert rv == CKR_OK, (
            f"C_DigestFinal(NULL, &size) returned {ckr_name(rv)}; "
            "spec says CKR_OK with size populated"
        )

        # State must still be intact: a follow-up Final with real buffer succeeds.
        out_buf = (ctypes.c_ubyte * 32)()
        out_len = CK_ULONG(32)
        rv = int(rs.raw.C_DigestFinal(rs.sh, out_buf, byref(out_len)))
        assert rv == CKR_OK, (
            f"After NULL-buffer probe, real C_DigestFinal returned {ckr_name(rv)} — state was lost"
        )
        assert out_len.value == 32, f"C_DigestFinal reported {out_len.value} bytes for SHA256"
        _assert_digest_matches_reference(bytes(out_buf)[: out_len.value], msg)
        judge_named_length(
            probe_len.value,
            32,
            after="for a query",
            operation="C_DigestFinal",
            mechanism="CKM_SHA256",
        )

    def test_digest_final_with_oversize_buffer_writes_actual_size(
        self, p11_raw_session: Any
    ) -> None:
        """Oversize buffer is accepted; pulSize set to actual written bytes."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        skip_unless_mechanism_flag(rs, CKM_SHA256, CKF_DIGEST)

        mech = mech_simple(CKM_SHA256)
        _require_buffer_stage(
            int(rs.raw.C_DigestInit(rs.sh, mech.byref())),
            operation="C_DigestInit",
            mechanism="CKM_SHA256",
        )

        msg = b"oversize-buffer-test"
        msg_buf = (ctypes.c_ubyte * len(msg))(*msg)
        _require_buffer_stage(
            int(rs.raw.C_DigestUpdate(rs.sh, msg_buf, len(msg))),
            operation="C_DigestUpdate",
            mechanism="CKM_SHA256",
        )

        oversize_buf = (ctypes.c_ubyte * 1024)()
        oversize_len = CK_ULONG(1024)
        rv = int(rs.raw.C_DigestFinal(rs.sh, oversize_buf, byref(oversize_len)))
        assert rv == CKR_OK, f"C_DigestFinal with 1024-byte buffer: {ckr_name(rv)}"
        assert oversize_len.value == 32, (
            f"With oversize buffer, pulSize must reflect actual written bytes (32); "
            f"got {oversize_len.value}"
        )
        _assert_digest_matches_reference(bytes(oversize_buf)[: oversize_len.value], msg)

    def test_sign_final_buffer_too_small_then_correct(self, p11_raw_session: Any) -> None:
        """C_SignFinal with too-small buffer → BUFFER_TOO_SMALL, retry → OK.

        Asymmetric signature sizes (the length of the modulus) make the
        too-small case easy to set up.
        """
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, CKM_SHA256_RSA_PKCS, CKF_SIGN)
        skip_unless_mechanism_flag(rs, CKM_RSA_PKCS_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR)
        pub, priv = _gen_rsa_sign_buffer_keypair(rs)
        size = rsa_len(priv)
        try:
            msg = b"signature-buffer-edge"
            msg_buf = (ctypes.c_ubyte * len(msg))(*msg)

            def start() -> int:
                mech = mech_simple(CKM_SHA256_RSA_PKCS)
                _require_buffer_stage(
                    int(rs.raw.C_SignInit(rs.sh, mech.byref(), priv)),
                    operation="C_SignInit",
                    mechanism="CKM_SHA256_RSA_PKCS",
                )
                key_login.log_in(rs.raw, rs.sh, priv)
                return int(rs.raw.C_SignUpdate(rs.sh, msg_buf, len(msg)))

            rv = start()
            if key_login.wanted(rs.raw, rs.sh, priv, rv):
                rv = start()
            _require_buffer_stage(rv, operation="C_SignUpdate", mechanism="CKM_SHA256_RSA_PKCS")

            # Too-small buffer
            small_buf = (ctypes.c_ubyte * 16)()
            small_len = CK_ULONG(16)
            rv = int(rs.raw.C_SignFinal(rs.sh, small_buf, byref(small_len)))
            assert rv == CKR_BUFFER_TOO_SMALL, (
                f"C_SignFinal with 16-byte buffer for RSA-{8 * size} returned {ckr_name(rv)}, "
                f"expected CKR_BUFFER_TOO_SMALL"
            )

            # Retry with correct size
            sig_buf = (ctypes.c_ubyte * size)()
            sig_len = CK_ULONG(size)
            rv = int(rs.raw.C_SignFinal(rs.sh, sig_buf, byref(sig_len)))
            assert rv == CKR_OK, (
                f"Retry C_SignFinal with {size}-byte buffer returned {ckr_name(rv)} — "
                f"signature state was not preserved across BUFFER_TOO_SMALL"
            )
            assert sig_len.value == size
            _judge_length_after_a_small_buffer(
                rs, small_len.value, size, "C_SignFinal", "CKM_SHA256_RSA_PKCS"
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_generate_random_zero_length_buffer(self, p11_raw_session: Any) -> None:
        """C_GenerateRandom with length=0 must complete cleanly.

        Spec §5.19 doesn't carve out zero-length specifically; it is a
        no-op writing zero bytes.  Some modules return CKR_ARGUMENTS_BAD;
        either is acceptable but a segfault or hang is not.
        """
        rs = p11_raw_session
        buf = (ctypes.c_ubyte * 1)()
        rv = int(rs.raw.C_GenerateRandom(rs.sh, buf, 0))
        skip_if_no_generator(rs, rv)
        # Either CKR_OK (zero-length read is a no-op) or CKR_ARGUMENTS_BAD
        # (some modules treat 0-length as bad arg) is acceptable.
        # Spec §5.19 does not carve out zero-length; allow_ok=True since success is spec-legal.
        classify_negative_rv(
            rv,
            (CKR_ARGUMENTS_BAD,),
            label="C_GenerateRandom zero length",
            allow_ok=True,
        )
        require_generator(rs, rv)
