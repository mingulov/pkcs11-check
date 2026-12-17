"""Does this slot digest the public message 'abc' correctly in two call shapes?"""

from collections.abc import Callable

import pytest

from pkcs11_check import classification
from pkcs11_check.core.characterization.native_outcomes import PROPERTY, REFUSALS
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import digest_multipart, digest_single
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKM_SHA256

# RFC 6234 section 8.5, SHA256 test 1. No test keys, PINs or token objects.
_ABC_SHA256 = bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
_ORACLE = "RFC 6234, Section 8.5, SHA256 test 1"
RecordProperty = Callable[[str, dict[str, str]], None]


def _observe(
    session: RawSession,
    operation: str,
    run_digest: Callable[[], bytes],
    record_property: RecordProperty,
) -> None:
    if not session.has_mechanism("CKM_SHA256"):
        pytest.skip("SHA-256 not advertised for this slot; operation not attempted")
    try:
        actual = run_digest()
    except CkrAssertionError as exc:
        ckr = ckr_name(exc.rv)
        if ckr not in REFUSALS:
            raise
        record_property(PROPERTY, {"result": REFUSALS[ckr], "ckr": ckr})
        return
    if actual == _ABC_SHA256:
        record_property(PROPERTY, {"result": "demonstrated"})
    else:
        # Keep the existing crypto finding without raising a conformance verdict
        # on this measurement-only test. A recorded mismatch is not correct output.
        classification.record_as(
            "wrong_result",
            kind="crypto",
            operation=operation,
            mechanism="CKM_SHA256",
            spec_ref=_ORACLE,
            source=_ORACLE,
            label="SHA-256 of abc",
            summary="SHA-256 of abc: output does not match known answer",
        )
        record_property(PROPERTY, {"result": "mismatch"})


def test_sha256_abc_single(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """One-shot SHA-256 of exactly three public octets."""
    s = p11_public_raw_session
    _observe(s, "C_Digest", lambda: digest_single(s.raw, s.sh, CKM_SHA256, b"abc"), record_property)


def test_sha256_abc_stream_1_2(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """SHA-256 of the same 'abc' split into the updates 'a' then 'bc'."""
    s = p11_public_raw_session
    _observe(
        s,
        "C_DigestFinal",
        lambda: digest_multipart(s.raw, s.sh, CKM_SHA256, (b"a", b"bc")),
        record_property,
    )
