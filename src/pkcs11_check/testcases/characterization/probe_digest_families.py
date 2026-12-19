"""Fixed public digest answers for additional standard mechanisms."""

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import digest_multipart, digest_single
from pkcs11_check.testcases.characterization._digest import observe_digest
from pkcs11_check.testcases.characterization._digest_vectors import DigestShape
from pkcs11_check.testcases.characterization._measure import RecordProperty

# Frozen results of hashlib over b"abc". The BLAKE2b digest size is an
# algorithm parameter. Never take a prefix of a different hash output.
_ANSWERS: dict[str, tuple[ck.CKM, str]] = {
    "md5": (ck.CKM_MD5, "900150983cd24fb0d6963f7d28e17f72"),
    "sha1": (ck.CKM_SHA_1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
    "ripemd160": (ck.CKM_RIPEMD160, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    "sha512_224": (ck.CKM_SHA512_224, "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"),
    "sha512_256": (
        ck.CKM_SHA512_256,
        "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
    ),
    "blake2b_160": (ck.CKM_BLAKE2B_160, "384264f676f39536840523f284921cdc68b6846b"),
    "blake2b_256": (
        ck.CKM_BLAKE2B_256,
        "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
    ),
    "blake2b_384": (
        ck.CKM_BLAKE2B_384,
        "6f56a82c8e7ef526dfe182eb5212f7db9df1317e57815dbda46083fc30f54ee6"
        "c66ba83be64b302d7cba6ce15bb556f4",
    ),
    "blake2b_512": (
        ck.CKM_BLAKE2B_512,
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
        "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
    ),
}


@pytest.mark.parametrize("algorithm", tuple(_ANSWERS))
@pytest.mark.parametrize("shape", ("single", "multipart"))
def test_digest_public_abc(
    p11_public_raw_session: RawSession,
    record_property: RecordProperty,
    algorithm: str,
    shape: DigestShape,
) -> None:
    """Compare the same public message with one or two data calls."""
    s = p11_public_raw_session
    mechanism, expected = _ANSWERS[algorithm]
    chunks = (b"abc",) if shape == "single" else (b"a", b"bc")

    def run() -> bytes:
        if shape == "single":
            return digest_single(s.raw, s.sh, mechanism, chunks[0])
        return digest_multipart(s.raw, s.sh, mechanism, chunks)

    observe_digest(
        s,
        record_property,
        mechanism=mechanism,
        chunks=chunks,
        shape=shape,
        profile="common",
        oracle_id=f"fixed-{algorithm}-abc",
        expected=bytes.fromhex(expected),
        run_digest=run,
    )
