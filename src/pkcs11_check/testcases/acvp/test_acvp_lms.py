"""NIST ACVP LMS signature verification vectors, as HSS signatures with one level.

PKCS #11 has no mechanism for LMS alone. An HSS key with one level is the LMS key after the
number 1, and its signature is the LMS signature after the number 0 (RFC 8554, sections 6.1
and 6.2), so CKM_HSS verifies the same signatures.

Requires: pkcs11-check fetch-data acvp
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.testcases._stateful_known_answer import (
    HSS,
    VERIFY_FUNCTIONS,
    check_published_signature,
)
from pkcs11_check.testcases.acvp.acvp_loader import (
    load_acvp_vectors,
    require_acvp_vectors,
    require_explicit_test_passed,
)

pytestmark = [pytest.mark.pqc, pytest.mark.kat, pytest.mark.acvp]

require_acvp_vectors()

_ONE_LEVEL = (1).to_bytes(4, "big")
_NO_SIGNED_KEYS = bytes(4)


def _load() -> list[Any]:
    return [
        pytest.param(
            {
                "public_key": _ONE_LEVEL + bytes.fromhex(vector["group"]["publicKey"]),
                "message": bytes.fromhex(vector["input"]["message"]),
                "signature": _NO_SIGNED_KEYS + bytes.fromhex(vector["input"]["signature"]),
                "genuine": require_explicit_test_passed(
                    algorithm, vector["input"]["tcId"], vector["expected"]
                ),
                "source": vector["_source"],
                "vector_id": vector["_vector_id"],
            },
            id=f"{algorithm}-tc{vector['input']['tcId']}",
        )
        for algorithm in ("LMS-sigVer-1.0", "LMS-sigVer-SP800-208")
        for vector in load_acvp_vectors(algorithm)
    ]


class TestLmsSigVer:
    """CKM_HSS with the public key and the signature of an LMS vector."""

    @pytest.mark.parametrize("function", VERIFY_FUNCTIONS)
    @pytest.mark.parametrize("vector", _load())
    def test_acvp_lms_sigver(
        self, p11_module_session: Any, vector: dict[str, Any], function: str
    ) -> None:
        """A genuine signature is accepted, a changed one is refused."""
        label = f"{vector['source']} {vector['vector_id']}"
        check_published_signature(p11_module_session, function, scheme=HSS, label=label, **vector)
