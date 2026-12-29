"""The nonce tests look at r only if the signatures are right: zeros instead of s are a fault."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from pkcs11_check.testcases._ec_export import nist_curve
from pkcs11_check.testcases.security import test_nonce_quality as subject
from tests.test_unnamed_refusals import outcome

_KEY = ec.generate_private_key(ec.SECP256R1())
_CASES = {
    "reuse": subject.TestECDSANonceReuse().test_nonce_reuse_p256,
    "messages": subject.TestECDSANonceReuse().test_different_messages_different_r,
    "determinism": subject.TestECDSADeterminism().test_deterministic_check,
    "distribution": subject.TestECDSAPublicRDistribution().test_public_r_distribution,
}


def _sign(digest: bytes) -> bytes:
    der = _KEY.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    return b"".join(n.to_bytes(32) for n in utils.decode_dss_signature(der))


@pytest.mark.parametrize("name", _CASES)
@pytest.mark.parametrize("wrong", [False, True])
def test_a_signature_that_does_not_verify_is_a_fault(
    monkeypatch: pytest.MonkeyPatch, name: str, wrong: bool
) -> None:
    def sign_single(_raw: Any, _sh: int, _key: int, _mechanism: int, digest: bytes) -> bytes:
        signature = _sign(digest)
        # r is right and new each time, s is another number.
        return signature[:32] + bytes(31) + b"\x05" if wrong else signature

    curve = nist_curve("secp256r1")
    monkeypatch.setattr(subject, "nist_curve", lambda _of: curve)
    monkeypatch.setattr(subject, "gen_nist_keypair_or_xfail", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(subject, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(subject, "sign_single", sign_single)
    monkeypatch.setattr(subject, "read_ec_public_key_or_xfail", lambda *_a, **_k: _KEY.public_key())
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    assert outcome(lambda: _CASES[name](rs)) == ("fail" if wrong else "pass")
