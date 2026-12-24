"""Regression tests for Wycheproof ML-DSA sign-vector classification.

NSS fresh run 2026-06-09, two mis-classifications found in test_mldsa_sign:

1. ``ctx`` vectors not exercised faithfully: the suite signs with
   ``sign_single(... CKM_ML_DSA, msg)`` and never transmits ``vec["ctx"]``, so
   an InvalidContext vector ("context too long", tc5) reaches the module as a
   perfectly valid (msg, empty-ctx) sign — "accepted" is then a false finding.
   Context vectors (including the over-long reject) are properly exercised by
   test_wycheproof_mldsa_context via CK_SIGN_ADDITIONAL_CONTEXT; here they must
   SKIP as covered-elsewhere duplicates.

2. Malformed-key invalid vectors (IncorrectPrivateKeyLength/InvalidPrivateKey)
   that the module imports AND signs with: lenient key-material validation —
   an honest deviation (no forgery, no self-contradiction) -> xfail
   (recorded), not a hard fail. Acceptance of any OTHER invalid sign vector
   class stays a hard fail.

3. Vectors that give ``mu`` and no ``msg`` (issue #330) were signed as an empty message with
   CKM_ML_DSA. They need CKM_ML_DSA_EXTERNAL_MU. And a valid vector passed with any output that
   was not empty: now the signature must verify with the public key of the vector.
"""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.wycheproof import test_wycheproof_mldsa_sign as mldsa_sign
from tests._skip_assert import assert_skips

_NO_VECTORS = "Wycheproof vectors not available (run `pkcs11-check fetch-data wycheproof`)"


class _Session:
    raw = object()
    sh = 1

    def has_mechanism(self, name: str) -> bool:
        return name == "ML_DSA"


def _vec(vec_id: str) -> dict[str, Any]:
    hit = next((v for cid, v in mldsa_sign._ALL_SIGN_VECTORS if cid == vec_id), None)
    if hit is None:
        pytest.skip(_NO_VECTORS)
    return hit


def _wire_sign_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mldsa_sign, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(mldsa_sign, "sign_single", lambda *_a, **_k: b"\xab" * 64)
    monkeypatch.setattr(mldsa_sign, "destroy_quietly", lambda *_a, **_k: None)


def test_context_vector_skips_as_covered_elsewhere(monkeypatch: pytest.MonkeyPatch) -> None:
    """An InvalidContext vector must skip: ctx is never transmitted here."""
    vec_id = "mldsa_44_sign_noseed_test.json:tc5-invalid"
    vec = _vec(vec_id)
    assert "InvalidContext" in vec.get("flags", [])
    _wire_sign_ok(monkeypatch)

    assert_skips(mldsa_sign.test_mldsa_sign, vec_id, vec, _Session(), match="mldsa_context")


def test_valid_vector_with_nonempty_ctx_skips_as_covered_elsewhere(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Any vector carrying a non-empty ctx is exercised by the context suite."""
    hit = next(
        (
            (cid, v)
            for cid, v in mldsa_sign._ALL_SIGN_VECTORS
            if v.get("ctx", "") and v["result"] == "valid"
        ),
        None,
    )
    if hit is None:
        pytest.skip(_NO_VECTORS)
    vec_id, vec = hit
    _wire_sign_ok(monkeypatch)

    assert_skips(mldsa_sign.test_mldsa_sign, vec_id, vec, _Session(), match="mldsa_context")


def test_malformed_key_signed_is_recorded_deviation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Lenient import+sign of malformed key material is an xfail, not a fail."""
    vec_id = "mldsa_44_sign_noseed_test.json:tc50-invalid"
    vec = _vec(vec_id)
    assert "IncorrectPrivateKeyLength" in vec.get("flags", [])
    _wire_sign_ok(monkeypatch)

    with pytest.raises(pytest.xfail.Exception, match="lenient"):
        mldsa_sign.test_mldsa_sign(vec_id, vec, _Session())


def test_other_invalid_acceptance_still_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """An accepted invalid vector outside the recognized classes stays a fail."""
    hit = next(
        (
            (cid, v)
            for cid, v in mldsa_sign._ALL_SIGN_VECTORS
            if v["result"] == "invalid"
            and not v.get("ctx", "")
            and not mldsa_sign._has_flag(v, mldsa_sign._MLDSA_INVALID_PRIVATE_KEY_FLAGS)
            and "InvalidContext" not in v.get("flags", [])
        ),
        None,
    )
    if hit is None:
        pytest.skip("no non-key non-ctx invalid sign vector in data set")
    vec_id, vec = hit
    _wire_sign_ok(monkeypatch)

    with pytest.raises(pytest.fail.Exception, match="accepted by module"):
        mldsa_sign.test_mldsa_sign(vec_id, vec, _Session())


def test_plain_sign_assertion_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    """A local signing/binding assertion must not become an invalid-vector pass."""
    vec_id = "mldsa_44_sign_noseed_test.json:tc1-valid"
    vec = _vec(vec_id)
    monkeypatch.setattr(mldsa_sign, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(
        mldsa_sign,
        "sign_single",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("binding bug")),
    )
    monkeypatch.setattr(mldsa_sign, "destroy_quietly", lambda *_a, **_k: None)

    with pytest.raises(AssertionError, match="binding bug"):
        mldsa_sign.test_mldsa_sign(vec_id, vec, _Session())


_KEY = mldsa.MLDSA44PrivateKey.generate()
_MU = bytes(range(64))


class _Token(_Session):
    """Signs right, or as ``fault`` says, and remembers what it was asked for."""

    def __init__(self, *mechanisms: str, fault: str = "") -> None:
        self.mechanisms, self.fault = mechanisms, fault
        self.calls: list[tuple[int, bytes]] = []

    def has_mechanism(self, name: str) -> bool:
        return name in self.mechanisms

    def sign(self, _raw: Any, _sh: int, _key: int, mechanism: int, data: bytes) -> bytes:
        self.calls.append((int(mechanism), data))
        if self.fault == "other data":
            data = bytes(64) if len(data) == 64 else data + b"."
        if mechanism == ck.CKM_ML_DSA_EXTERNAL_MU:
            signature = _KEY.sign_mu(data)
        else:
            signature = _KEY.sign(data)
        return signature[:-1] if self.fault == "short" else signature


def _made(**fields: Any) -> dict[str, Any]:
    group = {"privateKey": "00", "publicKey": _KEY.public_key().public_bytes_raw().hex()}
    return {
        "tcId": 1,
        "result": "valid",
        "flags": [],
        "_parameter_set": ck.CKP_ML_DSA_44,
        "_group": group,
        **fields,
    }


def _sign_with(token: _Token, monkeypatch: pytest.MonkeyPatch, vec: dict[str, Any]) -> None:
    classification.clear()
    monkeypatch.setattr(mldsa_sign, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(mldsa_sign, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(mldsa_sign, "sign_single", token.sign)
    mldsa_sign.test_mldsa_sign("made:tc1", vec, token)


@pytest.mark.parametrize("message", [b"", b"a message", _MU])
def test_a_message_is_signed_as_a_message(message: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    """Also an empty one that the vector states, and one with the length of mu."""
    token = _Token("ML_DSA", "ML_DSA_EXTERNAL_MU")
    _sign_with(token, monkeypatch, _made(msg=message.hex(), mu=_MU.hex()))
    assert token.calls == [(int(ck.CKM_ML_DSA), message)]


def test_a_vector_without_a_message_signs_its_mu(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token("ML_DSA", "ML_DSA_EXTERNAL_MU")
    _sign_with(token, monkeypatch, _made(mu=_MU.hex(), flags=["Internal"]))
    assert token.calls == [(int(ck.CKM_ML_DSA_EXTERNAL_MU), _MU)]


def test_without_the_mechanism_such_a_vector_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token("ML_DSA")
    vec = _made(mu=_MU.hex(), flags=["Internal"])
    assert_skips(_sign_with, token, monkeypatch, vec, match="CKM_ML_DSA_EXTERNAL_MU")
    assert not token.calls


@pytest.mark.parametrize("fault", ["other data", "short"])
@pytest.mark.parametrize("fields", [{"msg": "00"}, {"mu": _MU.hex()}], ids=["message", "mu"])
def test_a_wrong_signature_is_a_wrong_result(
    fault: str, fields: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _Token("ML_DSA", "ML_DSA_EXTERNAL_MU", fault=fault)
    with pytest.raises(pytest.fail.Exception, match="does not verify"):
        _sign_with(token, monkeypatch, _made(**fields))
    (record,) = classification.get_records()
    assert record.reason == "wrong_result" and record.kind == "crypto"
    classification.clear()


def test_no_vector_of_the_data_loses_its_input(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each valid vector has a message or a mu, and its own signature is right for it."""
    checked = 0
    for vec_id, vec in mldsa_sign._ALL_SIGN_VECTORS:
        if vec["result"] != "valid" or vec.get("ctx", ""):
            continue
        token = _Token("ML_DSA", "ML_DSA_EXTERNAL_MU")

        def answer(*args: Any, token: _Token = token, vec: dict[str, Any] = vec) -> bytes:
            token.calls.append((int(args[3]), args[4]))
            return bytes.fromhex(vec["sig"])

        monkeypatch.setattr(mldsa_sign, "import_pqc_private_key", lambda *_a, **_k: 1)
        monkeypatch.setattr(mldsa_sign, "destroy_quietly", lambda *_a, **_k: None)
        monkeypatch.setattr(mldsa_sign, "sign_single", answer)
        mldsa_sign.test_mldsa_sign(vec_id, vec, token)
        wanted = (ck.CKM_ML_DSA, vec["msg"]) if "msg" in vec else (0x403C, vec["mu"])
        assert token.calls == [(int(wanted[0]), bytes.fromhex(wanted[1]))]
        checked += 1
    if not checked:
        pytest.skip(_NO_VECTORS)
    assert checked == 199
