"""Does this slot digest the public message 'abc' correctly in two call shapes?"""

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import digest_multipart, digest_single
from pkcs11_check.raw.types_std import CKM_SHA256
from pkcs11_check.testcases.conftest import assert_correct

# RFC 6234 section 8.5, SHA256 test 1. No test keys, PINs or token objects.
_ABC_SHA256 = bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


def _compare(actual: bytes, operation: str) -> None:
    assert_correct(
        actual=actual,
        expected=_ABC_SHA256,
        operation=operation,
        mechanism="CKM_SHA256",
        label="SHA-256 of abc",
        source="RFC 6234, SHA256 test 1",
    )


def test_sha256_abc_single(p11_public_raw_session: RawSession) -> None:
    """One-shot SHA-256 of exactly three public octets."""
    s = p11_public_raw_session
    if not s.has_mechanism("CKM_SHA256"):
        pytest.skip("SHA-256 not advertised for this slot; operation not attempted")
    _compare(digest_single(s.raw, s.sh, CKM_SHA256, b"abc"), "C_Digest")


def test_sha256_abc_stream_1_2(p11_public_raw_session: RawSession) -> None:
    """SHA-256 of the same 'abc' split into the updates 'a' then 'bc'."""
    s = p11_public_raw_session
    if not s.has_mechanism("CKM_SHA256"):
        pytest.skip("SHA-256 not advertised for this slot; operation not attempted")
    _compare(digest_multipart(s.raw, s.sh, CKM_SHA256, (b"a", b"bc")), "C_DigestFinal")
