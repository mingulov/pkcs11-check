"""SHA-3 operation and exact sponge-rate-boundary observations, on public bytes."""

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.types_std import CKM_SHA3_224, CKM_SHA3_256, CKM_SHA3_384, CKM_SHA3_512
from pkcs11_check.testcases.characterization._digest_vectors import (
    DigestFamily,
    DigestShape,
    compare_abc,
    compare_boundary,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty

_SHA3 = (
    DigestFamily(CKM_SHA3_224, "sha3_224", 144),
    DigestFamily(CKM_SHA3_256, "sha3_256", 136),
    DigestFamily(CKM_SHA3_384, "sha3_384", 104),
    DigestFamily(CKM_SHA3_512, "sha3_512", 72),
)


@pytest.mark.parametrize("algorithm", _SHA3, ids=[a.hash_name for a in _SHA3])
@pytest.mark.parametrize("shape", ("single", "multipart"))
def test_sha3_common_abc(
    p11_public_raw_session: RawSession,
    record_property: RecordProperty,
    algorithm: DigestFamily,
    shape: DigestShape,
) -> None:
    compare_abc(p11_public_raw_session, record_property, algorithm, shape)


@pytest.mark.parametrize("algorithm", _SHA3, ids=[a.hash_name for a in _SHA3])
@pytest.mark.parametrize("offset", (-1, 0, 1), ids=("below", "at", "above"))
def test_sha3_rate_boundaries(
    p11_public_raw_session: RawSession,
    record_property: RecordProperty,
    algorithm: DigestFamily,
    offset: int,
) -> None:
    compare_boundary(p11_public_raw_session, record_property, algorithm, offset)
