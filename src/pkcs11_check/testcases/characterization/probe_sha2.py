"""SHA-2 operation and exact block-boundary observations, on public bytes only."""

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.types_std import CKM_SHA224, CKM_SHA256, CKM_SHA384, CKM_SHA512
from pkcs11_check.testcases.characterization._digest_vectors import (
    DigestFamily,
    DigestShape,
    compare_abc,
    compare_boundary,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty

_SHA2 = (
    DigestFamily(CKM_SHA224, "sha224", 64),
    DigestFamily(CKM_SHA256, "sha256", 64),
    DigestFamily(CKM_SHA384, "sha384", 128),
    DigestFamily(CKM_SHA512, "sha512", 128),
)
# SHA-256 'abc' is already the original two exact cases, not cloned here.
_COMMON_EXTRA = (_SHA2[0], _SHA2[2], _SHA2[3])


@pytest.mark.parametrize("algorithm", _COMMON_EXTRA, ids=[a.hash_name for a in _COMMON_EXTRA])
@pytest.mark.parametrize("shape", ("single", "multipart"))
def test_sha2_common_abc(
    p11_public_raw_session: RawSession,
    record_property: RecordProperty,
    algorithm: DigestFamily,
    shape: DigestShape,
) -> None:
    compare_abc(p11_public_raw_session, record_property, algorithm, shape)


@pytest.mark.parametrize("algorithm", _SHA2, ids=[a.hash_name for a in _SHA2])
@pytest.mark.parametrize("offset", (-1, 0, 1), ids=("below", "at", "above"))
def test_sha2_block_boundaries(
    p11_public_raw_session: RawSession,
    record_property: RecordProperty,
    algorithm: DigestFamily,
    offset: int,
) -> None:
    compare_boundary(p11_public_raw_session, record_property, algorithm, offset)
