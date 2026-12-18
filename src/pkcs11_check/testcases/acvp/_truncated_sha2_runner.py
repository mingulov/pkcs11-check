"""Known-answer runner shared by the separate truncated SHA-512 leaves."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.raw.recipes import digest_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_FUNCTION_NOT_SUPPORTED, CKR_MECHANISM_INVALID, CKR_OK
from pkcs11_check.testcases.acvp._digest_cases import digest_cases
from pkcs11_check.testcases.acvp.acvp_loader import has_acvp_inputs
from pkcs11_check.testcases.conftest import assert_correct


def project_truncated_sha2_cases(
    algorithm: str, rows: list[dict[str, Any]], *, digest_bytes: int
) -> list[tuple[str, dict[str, Any]]]:
    """Distinguish a missing optional pair from an empty paired corpus."""
    if not rows:
        if has_acvp_inputs(algorithm):
            raise ValueError(f"{algorithm} has no paired cases")
        pytest.skip(f"{algorithm} not fetched", allow_module_level=True)
    projected = digest_cases(algorithm, rows, digest_bytes=digest_bytes, limit=20)
    if not projected:
        pytest.skip(f"{algorithm} has no byte-aligned direct cases", allow_module_level=True)
    return projected


def run_truncated_digest(
    session: Any, case_id: str, vector: dict[str, Any], *, mechanism: Any, name: str
) -> None:
    if not session.has_mechanism(name):
        pytest.skip(f"{name} not supported")
    try:
        actual = digest_single(session.raw, session.sh, mechanism, vector["msg"])
    except CkrAssertionError as exc:
        # The simple recipe's output calls carry C_Digest explicitly; an
        # unlabelled return-value assertion is the C_DigestInit check.
        operation = exc.operation or "C_DigestInit"
        clean_refusal = operation == "C_DigestInit" and exc.rv in (
            CKR_FUNCTION_NOT_SUPPORTED,
            CKR_MECHANISM_INVALID,
        )
        classify(
            "not_operational" if clean_refusal else "oracle",
            kind="crypto",
            label=f"{name}:digest",
            operation=operation,
            mechanism=name,
            expected=CKR_OK,
            actual=exc.rv,
            source=vector["_source"],
            vector_id=vector["_vector_id"],
            detail={"observed_operation": operation},
            summary=f"{operation} failed for {case_id}: {exc}",
        )
        raise
    assert_correct(
        actual=actual,
        expected=vector["expected_md"],
        label=f"{name}:C_Digest KAT {case_id}",
        operation="C_Digest",
        mechanism=name,
        source=vector["_source"],
        vector_id=vector["_vector_id"],
    )
