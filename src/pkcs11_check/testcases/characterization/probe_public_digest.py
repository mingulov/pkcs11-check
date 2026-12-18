"""Does this slot digest the public message 'abc' correctly in two call shapes?"""

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import digest_multipart, digest_single
from pkcs11_check.raw.types_std import CKM_SHA256
from pkcs11_check.testcases.characterization._digest import (
    _require_digest_mechanism,
    observe_digest,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty

# RFC 6234 section 8.5, SHA256 test 1. No test keys, PINs or token objects.
_ABC_SHA256 = bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
_ORACLE = "rfc6234-sha256-abc"


def test_sha256_abc_single(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """One-shot SHA-256 of exactly three public octets."""
    s = p11_public_raw_session
    # observe_digest repeats this gate; the explicit call stays because the
    # capability-guard audit recognizes only named guard calls in the test body.
    _require_digest_mechanism(s, CKM_SHA256, record_property=record_property, operation="C_Digest")
    observe_digest(
        s,
        record_property,
        mechanism=CKM_SHA256,
        chunks=(b"abc",),
        shape="single",
        profile="common",
        oracle_id=_ORACLE,
        expected=_ABC_SHA256,
        run_digest=lambda: digest_single(s.raw, s.sh, CKM_SHA256, b"abc"),
    )


def test_sha256_abc_stream_1_2(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """SHA-256 of the same 'abc' split into the updates 'a' then 'bc'."""
    s = p11_public_raw_session
    observe_digest(
        s,
        record_property,
        mechanism=CKM_SHA256,
        chunks=(b"a", b"bc"),
        shape="multipart",
        profile="common",
        oracle_id=_ORACLE,
        expected=_ABC_SHA256,
        run_digest=lambda: digest_multipart(s.raw, s.sh, CKM_SHA256, (b"a", b"bc")),
    )
