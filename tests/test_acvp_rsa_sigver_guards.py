"""How the ACVP tests for RSA signatures judge what C_Verify answers.

Some modules do not take SHA-1 and answer CKR_SIGNATURE_INVALID for every genuine SHA-1
signature. That says the signature is forged, which is wrong, also if it is the answer to
all of them. A module that does not take a hash or a key size has codes that say so.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.testcases._operability import reset_operability_cache
from pkcs11_check.testcases.acvp import test_acvp_rsa as acvp_rsa


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    reset_operability_cache()


_NO_VECTORS = "ACVP vectors not available (run `pkcs11-check fetch-data acvp`)"


class _Session:
    raw = object()
    sh = 1

    def has_mechanism(self, _name: str) -> bool:
        return True

    def has_mechanism_flag(self, _mech: object, _flag: int) -> bool:
        return True


def _valid_vectors(mech_name: str) -> list[tuple[str, dict[str, Any]]]:
    hits = [
        (vid, v)
        for vid, v in acvp_rsa._PKCS15_VER
        if v["mech_name"] == mech_name and v["expected_pass"]
    ]
    if len(hits) < 2:
        pytest.skip(_NO_VECTORS)
    return hits


def _wire(monkeypatch: pytest.MonkeyPatch, verify_fn: Any) -> None:
    monkeypatch.setattr(acvp_rsa, "import_rsa_public_key_negotiated", lambda *_a, **_k: 1)
    monkeypatch.setattr(acvp_rsa, "verify_single", verify_fn)
    monkeypatch.setattr(acvp_rsa, "destroy_quietly", lambda *_a, **_k: None)


def test_a_refused_class_of_genuine_signatures_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    vec_id, vec = _valid_vectors("SHA1_RSA_PKCS")[1]
    _wire(monkeypatch, lambda *_a, **_k: False)

    with pytest.raises(pytest.fail.Exception, match="called a genuine signature invalid"):
        acvp_rsa.TestRsaSigVer().test_rsa_pkcs15_verify(_Session(), vec_id, vec)


def test_one_refused_genuine_signature_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    vecs = _valid_vectors("SHA1_RSA_PKCS")
    vec_id, vec = vecs[1]
    _wire(monkeypatch, lambda *a, **_k: a[4] != vec["message"])

    acvp_rsa.TestRsaSigVer().test_rsa_pkcs15_verify(_Session(), *vecs[0])
    with pytest.raises(pytest.fail.Exception, match="called a genuine signature invalid"):
        acvp_rsa.TestRsaSigVer().test_rsa_pkcs15_verify(_Session(), vec_id, vec)


def test_invalid_acceptance_still_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Accepting an invalid signature stays a hard fail regardless of the probe."""
    hit = next(
        ((vid, v) for vid, v in acvp_rsa._PKCS15_VER if not v["expected_pass"]),
        None,
    )
    if hit is None:
        pytest.skip(_NO_VECTORS)
    vec_id, vec = hit
    _wire(monkeypatch, lambda *_a, **_k: True)

    with pytest.raises(pytest.fail.Exception, match="ACCEPTED INVALID"):
        acvp_rsa.TestRsaSigVer().test_rsa_pkcs15_verify(_Session(), vec_id, vec)
