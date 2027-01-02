"""Mechanism-driven digest tests.

Parametrized by mech_digest_entry -- tests every digest mechanism advertised by
the module that also has a registry config.

Tests:
- test_known_empty: digest of empty input matches Python hashlib (for SHA family)
  or just verifies a non-empty output for other algorithms
- test_length: output length matches expected size for the algorithm
- test_deterministic: same input produces identical digest in two calls

XOF mechanisms (SHAKE-128/256) that require C_DigestXof* are skipped here --
they use a different API not covered by digest_single.
CKM_SHA512_T has a parameter and its own tests in test_sha512_t.py.
"""

from __future__ import annotations

import hashlib
from typing import NoReturn

import pytest

from pkcs11_check.check_evidence import Check, matched, plan_checks, record_check
from pkcs11_check.classification import fail_as
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import digest_single
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKM,
    CKM_BLAKE2B_160,
    CKM_BLAKE2B_256,
    CKM_BLAKE2B_384,
    CKM_BLAKE2B_512,
    CKM_ML_DSA_EXTERNAL_MU_GEN,
    CKM_RIPEMD128,
    CKM_RIPEMD160,
    CKM_SHA3_224,
    CKM_SHA3_256,
    CKM_SHA3_384,
    CKM_SHA3_512,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA512_224,
    CKM_SHA512_256,
    CKM_SHA_1,
)
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import make_mech_param_or_skip
from pkcs11_check.testcases.mechanism_registry import MechConfig

pytestmark = [pytest.mark.mechanism_coverage, pytest.mark.digest]

# Standalone SHAKE-128/256 are XOF digests (C_DigestXof*, not the standard C_Digest path)
# and are UNNUMBERED in the current spec (only the SHAKE KDF mechanisms have CKM values), so
# they are detected by NAME rather than a made-up ID -- correct the moment types_std defines them.
_XOF_DIGEST_NAMES = frozenset({"CKM_SHAKE_128", "CKM_SHAKE_256"})

# Map CKM mech_id -> expected output length in bytes (None = unknown/variable)
_KNOWN_OUTPUT_LENGTHS: dict[int, int] = {
    int(CKM_SHA_1): 20,
    int(CKM_SHA224): 28,
    int(CKM_SHA256): 32,
    int(CKM_SHA384): 48,
    int(CKM_SHA512): 64,
    int(CKM_SHA512_224): 28,
    int(CKM_SHA512_256): 32,
    int(CKM_SHA3_224): 28,
    int(CKM_SHA3_256): 32,
    int(CKM_SHA3_384): 48,
    int(CKM_SHA3_512): 64,
    int(CKM_RIPEMD128): 16,
    int(CKM_RIPEMD160): 20,
    int(CKM_BLAKE2B_160): 20,
    int(CKM_BLAKE2B_256): 32,
    int(CKM_BLAKE2B_384): 48,
    int(CKM_BLAKE2B_512): 64,
    int(CKM_ML_DSA_EXTERNAL_MU_GEN): 64,
}

# Map CKM mech_id -> hashlib algorithm name (for known-answer verification via Python)
_HASHLIB_BY_MECH: dict[int, str] = {
    int(CKM_SHA_1): "sha1",
    int(CKM_SHA224): "sha224",
    int(CKM_SHA256): "sha256",
    int(CKM_SHA384): "sha384",
    int(CKM_SHA512): "sha512",
    int(CKM_SHA3_224): "sha3_224",
    int(CKM_SHA3_256): "sha3_256",
    int(CKM_SHA3_384): "sha3_384",
    int(CKM_SHA3_512): "sha3_512",
}


def _digest_or_xfail(
    rs: RawSession, entry: MechEntry, data: bytes, check: Check, name: str
) -> bytes | None:
    """Digest, or classify a clean refusal at the claim layer.

    Returns None for the sanctioned validation-policy refusal -- callers must
    end the test (PASS; the compliance note carries the evidence).
    """
    try:
        parameter = make_mech_param_or_skip(entry)
        return digest_single(rs.raw, rs.sh, CKM(entry.mech_id), data, mech_param=parameter)
    except AssertionError as exc:
        if isinstance(exc, CkrAssertionError):
            record_check("digest", name, check, "refused", reason=ckr_name(exc.rv))
        if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:digest"):
            return None
        raise AssertionError("unreachable") from exc  # claim_refusal_passes xfails/raises


def _check_not_xof(entry: MechEntry) -> None:
    """Skip XOF mechanisms that require C_DigestXof* (SHAKE-128/256)."""
    if entry.mech_name in _XOF_DIGEST_NAMES:
        pytest.skip(
            f"{entry.mech_name}: XOF mechanism requires C_DigestXof* (v3.1), not tested here"
        )


def _check_not_parameterised(entry: MechEntry, config: MechConfig) -> None:
    """Skip mechanisms that require parameters we can't build generically (e.g. SHA-512/t)."""
    if config.param_required and config.param_recipe.style == "none":
        pytest.skip(
            f"{entry.mech_name}: param_required=True but recipe style 'none' -- "
            "cannot create test params generically"
        )


def _decode_digest_hex(value: object) -> bytes:
    if not isinstance(value, str) or len(value) % 2:
        raise ValueError("digest vector field is not even-length hex")
    if any(char not in "0123456789abcdefABCDEF" for char in value):
        raise ValueError("digest vector field is not hexadecimal")
    return bytes.fromhex(value)


def _fail_invalid_digest_vector(vec: dict[str, object], config: MechConfig) -> NoReturn:
    fail_as(
        "harness_error",
        label="digest vector schema",
        source=config.vector_file,
        vector_id=str(vec.get("id", "unknown")),
        summary="selected digest vector has invalid input_hex/digest_hex",
    )


class TestMechDigest:
    """Digest tests for every advertised digest mechanism with a registry config."""

    def test_known_empty(
        self, p11_module_session: RawSession, mech_digest_entry: MechEntry
    ) -> None:
        """Digest of empty input: verify against hashlib for known algorithms,
        or just check output is non-empty for others."""
        rs = p11_module_session
        entry = mech_digest_entry
        config = entry.config
        if config is None:
            pytest.skip(f"{entry.mech_name}: no registry config")

        _check_not_xof(entry)
        _check_not_parameterised(entry, config)

        plan_checks(1)
        digest = _digest_or_xfail(rs, entry, b"", "reference_bytes", "empty")
        if digest is None:
            return

        hashlib_name = _HASHLIB_BY_MECH.get(entry.mech_id)
        expected: bytes | None = None
        if hashlib_name is not None:
            try:
                expected = hashlib.new(hashlib_name, b"").digest()
            except ValueError:
                pass  # hashlib doesn't know this algorithm -- just check non-empty
        if expected is not None:
            same = digest == expected
            record_check("digest", "empty", "reference_bytes", matched(same), reference="hashlib")
            assert same, (
                f"{entry.mech_name}: empty-input digest mismatch. "
                f"Got {digest.hex()!r}, expected {expected.hex()!r}"
            )
        else:
            record_check(
                "digest",
                "empty",
                "reference_bytes",
                "not_checked",
                reference="hashlib",
                reason="reference_unavailable",
            )
            record_check("digest", "empty", "presence", matched(len(digest) > 0))
            assert len(digest) > 0, f"{entry.mech_name}: empty digest output is zero bytes"

    def test_length(self, p11_module_session: RawSession, mech_digest_entry: MechEntry) -> None:
        """Output length matches expected for the algorithm."""
        rs = p11_module_session
        entry = mech_digest_entry
        config = entry.config
        if config is None:
            pytest.skip(f"{entry.mech_name}: no registry config")

        _check_not_xof(entry)
        _check_not_parameterised(entry, config)

        data = b"length check input data for pkcs11"
        plan_checks(1)
        digest = _digest_or_xfail(rs, entry, data, "length", "short text")
        if digest is None:
            return

        expected_len = _KNOWN_OUTPUT_LENGTHS.get(entry.mech_id)
        if expected_len is not None:
            record_check(
                "digest",
                "short text",
                "length",
                matched(len(digest) == expected_len),
                actual_length=len(digest),
                expected_length=expected_len,
            )
            assert len(digest) == expected_len, (
                f"{entry.mech_name}: output length {len(digest)} != expected {expected_len}"
            )
        else:
            # Unknown algorithm -- just verify output is non-empty
            record_check("digest", "short text", "length", "not_checked", reason="length_unknown")
            record_check("digest", "short text", "presence", matched(len(digest) > 0))
            assert len(digest) > 0, f"{entry.mech_name}: digest output is zero bytes"

    def test_deterministic(
        self, p11_module_session: RawSession, mech_digest_entry: MechEntry
    ) -> None:
        """Same input produces same digest in two consecutive calls."""
        rs = p11_module_session
        entry = mech_digest_entry
        config = entry.config
        if config is None:
            pytest.skip(f"{entry.mech_name}: no registry config")

        _check_not_xof(entry)
        _check_not_parameterised(entry, config)

        data = b"deterministic digest test input"
        plan_checks(1)
        d1 = _digest_or_xfail(rs, entry, data, "same_output", "short text")
        if d1 is None:
            return
        d2 = _digest_or_xfail(rs, entry, data, "same_output", "short text")
        if d2 is None:
            return
        record_check("digest", "short text", "same_output", matched(d1 == d2))
        assert d1 == d2, (
            f"{entry.mech_name}: two digests of same input differ: {d1.hex()!r} vs {d2.hex()!r}"
        )


class TestMechDigestKAT:
    """Known-answer digest tests from pre-generated vectors."""

    def test_kat_vector(self, p11_module_session: RawSession, mech_digest_entry: MechEntry) -> None:
        """Digest known inputs -- verify output matches pre-computed vectors."""
        rs = p11_module_session
        entry = mech_digest_entry
        config = entry.config
        if config is None or not config.vector_file:
            pytest.skip("No KAT vectors for this mechanism")
        if config.input_constraint != "digest_only":
            pytest.skip(f"{entry.mech_name}: KAT vectors are not digest vectors")

        _check_not_xof(entry)
        _check_not_parameterised(entry, config)

        from pkcs11_check.testcases.mechanism_vectors import load_positive_vectors

        vectors = load_positive_vectors(config.vector_file)
        short_mech_name = entry.mech_name.removeprefix("CKM_")
        digest_mech_names = (f"CKM_{short_mech_name}", short_mech_name)
        selected_vectors = [
            vec
            for vec in vectors
            if not vec.get("mechanism_name") or vec.get("mechanism_name") in digest_mech_names
        ]
        if not selected_vectors:
            pytest.skip(f"No compatible digest vectors in {config.vector_file}")

        plan_checks(len(selected_vectors))
        names: set[str] = set()
        for number, vec in enumerate(selected_vectors):
            name = str(vec.get("id") or f"#{number}")
            while name in names:  # A supplied name can look like a suffix.
                name = f"{name} #{number}"  # Two vectors never count as one.
            names.add(name)
            try:
                input_bytes = _decode_digest_hex(vec.get("input_hex"))
                expected = _decode_digest_hex(vec.get("digest_hex"))
            except ValueError:
                record_check(
                    "digest",
                    name,
                    "reference_bytes",
                    "not_checked",
                    reference=config.vector_file,
                    reason="invalid_vector",
                )
                _fail_invalid_digest_vector(vec, config)
            digest = _digest_or_xfail(rs, entry, input_bytes, "reference_bytes", name)
            if digest is None:
                return
            same = digest == expected
            record_check(
                "digest",
                name,
                "reference_bytes",
                matched(same),
                reference=config.vector_file,
            )
            assert same, (
                f"KAT digest mismatch for {vec.get('id', '?')}: "
                f"got {digest.hex()!r}, expected {expected.hex()!r}"
            )
