"""NIST ACVP SHA-512/256 known-answer vectors, scoped to this input family."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKM_SHA512_256
from pkcs11_check.testcases.acvp._truncated_sha2_runner import (
    project_truncated_sha2_cases,
    run_truncated_digest,
)
from pkcs11_check.testcases.acvp.acvp_loader import load_acvp_vectors, require_acvp_vectors

pytestmark = [pytest.mark.kat, pytest.mark.acvp]

require_acvp_vectors()
_VECTORS = project_truncated_sha2_cases(
    "SHA2-512-256-1.0",
    load_acvp_vectors("SHA2-512-256-1.0"),
    digest_bytes=32,
)


@pytest.mark.parametrize("vec_id,vector", _VECTORS, ids=[row[0] for row in _VECTORS])
def test_acvp_sha512_256(p11_module_session: Any, vec_id: str, vector: dict[str, Any]) -> None:
    run_truncated_digest(
        p11_module_session, vec_id, vector, mechanism=CKM_SHA512_256, name="SHA512_256"
    )
