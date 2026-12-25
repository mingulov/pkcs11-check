"""The low-s test looks at (r, s) only after the host has verified the signature."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from pkcs11_check import classification
from pkcs11_check.testcases.security import test_ecdsa_low_s as subject
from tests._skip_assert import assert_runs

NO_SKIP_OR_XFAIL = True

_KEY = ec.derive_private_key(0x1234567, ec.SECP256R1())
_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _signature(low: bool) -> bytes:
    algorithm = ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    r, s = utils.decode_dss_signature(_KEY.sign(subject._DATA, algorithm))
    s = min(s, _ORDER - s) if low else max(s, _ORDER - s)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _run(monkeypatch: pytest.MonkeyPatch, signature: bytes, accepts: Any) -> list[str]:
    notes: list[str] = []
    classification.clear()
    monkeypatch.setattr(subject, "gen_nist_keypair_or_xfail", lambda *_a, **_k: (3, 4))
    monkeypatch.setattr(
        subject, "read_ec_public_key_or_xfail", lambda *_a, **_k: _KEY.public_key(), raising=False
    )
    monkeypatch.setattr(subject, "sign_single", lambda *_a, **_k: signature)
    monkeypatch.setattr(subject, "verify_single", lambda *a, **_k: accepts(a[5]))
    monkeypatch.setattr(subject, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(subject, "note", lambda text, *_a, **_k: notes.append(text))
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    assert_runs(subject.TestEcdsaLowSPosture().test_low_s_and_malleability, rs)
    return notes


@pytest.mark.parametrize("low", [True, False])
def test_correct_module_passes(low: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    signature = _signature(low)
    notes = _run(monkeypatch, signature, lambda _sig: True)
    assert ("low-s signature" in notes[0], "accepted" in notes[1]) == (low, True)
    # A module that accepts only its own signature has a real check of the twin.
    notes = _run(monkeypatch, signature, lambda sig: sig == signature)
    assert "rejected" in notes[1]
    assert classification.get_records() == []


@pytest.mark.parametrize("position", [0, 31, 32, 63])
def test_wrong_signature_fails_without_a_note(
    position: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    wrong = bytearray(_signature(True))
    wrong[position] ^= 1
    with pytest.raises(pytest.fail.Exception, match="does not verify"):
        _run(monkeypatch, bytes(wrong), lambda _sig: True)
    (record,) = classification.get_records()
    assert (record.reason, record.kind, record.operation) == ("wrong_result", "crypto", "C_Sign")


def test_module_that_rejects_every_signature_has_no_malleability_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(pytest.fail.Exception, match="own signature"):
        _run(monkeypatch, _signature(True), lambda _sig: False)
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "crypto")
    assert record.operation == "C_Verify"
