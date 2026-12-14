"""S097: the differential "KAT" scope is suite-path based, not oracle based.

Pins today's compatible behavior honestly: the basic ECDH exercise and
the RSA size exercise carry no stored expected bytes, yet their suite
paths fall inside the deterministic-KAT filter. A stricter policy must
key on declared expectation kind, not on directory (see lane report).
"""

from __future__ import annotations

import inspect

from pkcs11_check.core.differential import is_kat_nodeid


def test_ecdh_basic_exercise_inside_kat_scope_by_path() -> None:
    nodeid = (
        "src/pkcs11_check/testcases/acvp/test_acvp_ecdh.py"
        "::TestEcdhKeyAgreement::test_ecdh_key_agreement_basic[P-256]"
    )
    assert is_kat_nodeid(nodeid)


def test_rsa_size_exercise_inside_kat_scope_by_path() -> None:
    nodeid = (
        "src/pkcs11_check/testcases/acvp/test_acvp_rsa_keygen.py"
        "::TestRsaKeygen::test_rsa_keygen_by_size[2048]"
    )
    assert is_kat_nodeid(nodeid)


def test_ecdh_basic_takes_no_vector_parameter() -> None:
    from pkcs11_check.testcases.acvp.test_acvp_ecdh import TestEcdhKeyAgreement

    params = inspect.signature(TestEcdhKeyAgreement.test_ecdh_key_agreement_basic).parameters
    assert "vec" not in params
    assert "vector" not in params
