"""NIST ACVP hash (SHA) test vectors - SHA-1, SHA-2, SHA-3, SHAKE.

Tests digest operations using official NIST ACVP vectors.
Requires: pkcs11-check fetch-data acvp

Skips gracefully if ACVP vectors not cloned or mechanism unavailable.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.draft33 import CKM_SHAKE_128, CKM_SHAKE_256
from pkcs11_check.raw.recipes import digest_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM,
    CKM_SHA3_224,
    CKM_SHA3_256,
    CKM_SHA3_384,
    CKM_SHA3_512,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA_1,
)
from pkcs11_check.testcases._draft import draft_mechanism_or_skip
from pkcs11_check.testcases._error_tuples import DIGEST_RUNTIME_REJECT_RVS
from pkcs11_check.testcases._xof import Xof
from pkcs11_check.testcases.acvp._digest_cases import digest_cases
from pkcs11_check.testcases.acvp.acvp_loader import ACVP_AVAILABLE, load_acvp_vectors
from pkcs11_check.testcases.conftest import (
    assert_correct,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.kat, pytest.mark.acvp]

if not ACVP_AVAILABLE:
    pytest.skip(
        "ACVP vectors not cloned (run: pkcs11-check fetch-data acvp)",
        allow_module_level=True,
    )


# ACVP algorithm name -> (CKM mechanism, mechanism name string, hash_len_bytes)
_ALG_MAP: dict[str, tuple[Any, str, int]] = {
    # SHA-2 family (if ACVP data available)
    "SHA-1-1.0": (CKM_SHA_1, "SHA_1", 20),
    "SHA2-224-1.0": (CKM_SHA224, "SHA224", 28),
    "SHA2-256-1.0": (CKM_SHA256, "SHA256", 32),
    "SHA2-384-1.0": (CKM_SHA384, "SHA384", 48),
    "SHA2-512-1.0": (CKM_SHA512, "SHA512", 64),
    # SHA-3 family
    "SHA3-224-2.0": (CKM_SHA3_224, "SHA3_224", 28),
    "SHA3-256-2.0": (CKM_SHA3_256, "SHA3_256", 32),
    "SHA3-384-2.0": (CKM_SHA3_384, "SHA3_384", 48),
    "SHA3-512-2.0": (CKM_SHA3_512, "SHA3_512", 64),
}


_SHAKE_ALG_MAP: dict[str, CKM] = {
    "SHAKE-128-1.0": CKM_SHAKE_128,
    "SHAKE-256-1.0": CKM_SHAKE_256,
}


def _load_hash_vectors() -> list[tuple[str, dict[str, Any]]]:
    """Load hash ACVP vectors from all supported algorithms.

    PKCS#11 digest() takes full bytes only. ACVP vectors may have partial-bit
    messages (where len % 8 != 0). This loader skips partial-bit vectors since
    PKCS#11 cannot express them.

    Returns list of (vec_id, vec_dict) tuples where vec_id is
    '<algorithm>-tc<tcId>' for parametrize.
    """
    result = []
    for alg_name, (mech, mech_name, hash_len) in _ALG_MAP.items():
        rows = load_acvp_vectors(alg_name)
        for vec_id, case in digest_cases(alg_name, rows, digest_bytes=hash_len, limit=20):
            case.update(mech=mech, mech_name=mech_name, hash_len=hash_len)
            result.append((vec_id, case))
    return result


def _load_shake_vectors() -> list[tuple[str, dict[str, Any]]]:
    """Select byte-aligned one-shot SHAKE cases at their requested output lengths."""
    result = []
    for alg_name, mechanism in _SHAKE_ALG_MAP.items():
        rows = load_acvp_vectors(alg_name)
        for vec_id, case in digest_cases(alg_name, rows, digest_bytes=None, limit=15):
            case.update(mechanism=mechanism, mech_name=str(mechanism))
            result.append((vec_id, case))
    return result


_ALL_HASH_VECTORS = _load_hash_vectors()
_SHAKE_VECTORS = _load_shake_vectors()


@pytest.mark.parametrize("vec_id,vec", _ALL_HASH_VECTORS, ids=[v[0] for v in _ALL_HASH_VECTORS])
def test_acvp_hash(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """Hash digest from NIST ACVP vectors.

    Compares PKCS#11 digest output against official NIST ACVP expected results
    for SHA-1, SHA-2, and SHA-3 families.
    """
    rs = p11_module_session
    mech_name: str = vec["mech_name"]

    # Check mechanism availability
    if not rs.has_mechanism(mech_name):
        pytest.skip(f"{mech_name} not supported")

    mech: Any = vec["mech"]
    msg: bytes = vec["msg"]
    expected_md: bytes = vec["expected_md"]

    try:
        digest = digest_single(rs.raw, rs.sh, mech, msg)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(
            exc,
            DIGEST_RUNTIME_REJECT_RVS,
            f"{mech_name} advertised but digest is not operational for {vec_id}",
        )

    assert_correct(
        actual=digest,
        expected=expected_md,
        label=f"{mech_name}:C_Digest KAT {vec_id}",
        operation="C_Digest",
        mechanism=mech_name,
        source=vec.get("_source"),
        vector_id=vec.get("_vector_id"),
    )


@pytest.mark.needs_function("C_DigestXofInit")
@pytest.mark.needs_function("C_DigestXofUpdate")
@pytest.mark.needs_function("C_DigestXofFinal")
@pytest.mark.parametrize("vec_id,vec", _SHAKE_VECTORS, ids=[v[0] for v in _SHAKE_VECTORS])
def test_acvp_shake(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """SHAKE XOF (extendable-output function) from NIST ACVP vectors.

    SHAKE produces variable-length output based on the requested output length.
    The ACVP vectors specify outLen in bits, which we convert to bytes for
    the PKCS#11 digest operation.
    """
    rs = p11_module_session
    mechanism = draft_mechanism_or_skip(rs, vec["mechanism"])
    message = vec["msg"]
    digest = Xof(rs, mechanism).feed(*filter(None, (message,))).final(vec["out_len_bytes"])
    assert_correct(
        actual=digest,
        expected=vec["expected_md"],
        label=f"{mechanism}:C_DigestXofFinal KAT {vec_id}",
        operation="C_DigestXofFinal",
        mechanism=str(mechanism),
        source=vec.get("_source"),
        vector_id=vec.get("_vector_id"),
    )
