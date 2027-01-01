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

from contextlib import nullcontext
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from pkcs11_check import classification, compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _local_verify
from pkcs11_check.testcases.wycheproof import test_wycheproof_mldsa_sign as mldsa_sign
from tests._skip_assert import assert_runs, assert_skips

_NO_VECTORS = "Wycheproof vectors not available (run `pkcs11-check fetch-data wycheproof`)"


class _Session:
    raw = object()
    sh = 1

    def has_mechanism(self, name: str) -> bool:
        return name == "ML_DSA"

    def has_mechanism_flag(self, _mechanism: int, _flag: int) -> bool:
        return True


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


@pytest.mark.parametrize(
    ("rv", "right"), [(ck.CKR_FUNCTION_FAILED, True), (ck.CKR_GENERAL_ERROR, False)]
)
def test_a_damaged_key_is_found_when_it_is_used(
    monkeypatch: pytest.MonkeyPatch, rv: int, right: bool
) -> None:
    """C_Sign has no code for a damaged key."""
    vec_id = "mldsa_44_sign_noseed_test.json:tc50-invalid"
    vec = _vec(vec_id)
    _wire_sign_ok(monkeypatch)

    def refuse(*_args: Any, **_more: Any) -> bytes:
        raise CkrAssertionError("refused", int(rv))

    monkeypatch.setattr(mldsa_sign, "sign_single", refuse)
    with nullcontext() if right else pytest.raises(pytest.xfail.Exception, match="sign reject"):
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

    def __init__(self, *mechanisms: str, fault: str = "", no_sign_flag: int = 0) -> None:
        self.mechanisms, self.fault, self.no_sign_flag = mechanisms, fault, no_sign_flag
        self.calls: list[tuple[int, bytes]] = []

    def has_mechanism(self, name: str) -> bool:
        return name in self.mechanisms

    def has_mechanism_flag(self, mechanism: int, flag: int) -> bool:
        return not (mechanism == self.no_sign_flag and flag == ck.CKF_SIGN)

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
    compliance.clear_notes()
    monkeypatch.setattr(mldsa_sign, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(mldsa_sign, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(mldsa_sign, "sign_single", token.sign)
    mldsa_sign.test_mldsa_sign("made:tc1", vec, token)


@pytest.mark.parametrize("message", [b"", b"a message", _MU])
def test_a_message_is_signed_as_a_message(message: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    """Also an empty one that the vector states, and one with the length of mu."""
    token = _Token("ML_DSA", "ML_DSA_EXTERNAL_MU")
    assert_runs(_sign_with, token, monkeypatch, _made(msg=message.hex(), mu=_MU.hex()))
    assert token.calls == [(int(ck.CKM_ML_DSA), message)]
    assert not compliance.get_notes()


def test_a_vector_without_a_message_signs_its_mu(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token("ML_DSA", "ML_DSA_EXTERNAL_MU")
    assert_runs(_sign_with, token, monkeypatch, _made(mu=_MU.hex(), flags=["Internal"]))
    assert token.calls == [(int(ck.CKM_ML_DSA_EXTERNAL_MU), _MU)]
    assert classification._active_mechanism == "ML_DSA_EXTERNAL_MU"


def test_without_the_mechanism_such_a_vector_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token("ML_DSA")
    vec = _made(mu=_MU.hex(), flags=["Internal"])
    assert_skips(_sign_with, token, monkeypatch, vec, match="CKM_ML_DSA_EXTERNAL_MU")
    assert not token.calls


_FIELDS = pytest.mark.parametrize(
    ("mechanism", "fields"),
    [(ck.CKM_ML_DSA, {"msg": "00"}), (ck.CKM_ML_DSA_EXTERNAL_MU, {"mu": _MU.hex()})],
    ids=["message", "mu"],
)


@_FIELDS
def test_a_mechanism_that_is_not_for_signing_is_skipped(
    mechanism: int, fields: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    token = _Token("ML_DSA", "ML_DSA_EXTERNAL_MU", no_sign_flag=mechanism)
    assert_skips(_sign_with, token, monkeypatch, _made(**fields), match="CKF_SIGN")
    assert not token.calls
    other = {"msg": "00"} if "mu" in fields else {"mu": _MU.hex()}
    assert_runs(_sign_with, token, monkeypatch, _made(**other))


@pytest.mark.parametrize("host_has_ml_dsa", [True, False])
@pytest.mark.parametrize(
    ("fault", "told"),
    [("other data", "does not verify"), ("short", "2419 bytes, and not the 2420")],
)
@_FIELDS
def test_a_wrong_signature_is_a_wrong_result(
    mechanism: int,
    fields: dict[str, str],
    fault: str,
    told: str,
    host_has_ml_dsa: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _Token("ML_DSA", "ML_DSA_EXTERNAL_MU", fault=fault)
    if not host_has_ml_dsa:
        _without_ml_dsa(monkeypatch)
        if fault == "other data":  # only a host with ML-DSA can see this one
            assert_runs(_sign_with, token, monkeypatch, _made(**fields))
            assert len(compliance.get_notes()) == 1
            return
    with pytest.raises(pytest.fail.Exception, match=told):
        _sign_with(token, monkeypatch, _made(**fields))
    (record,) = classification.get_records()
    assert (record.reason, record.kind, record.operation) == ("wrong_result", "crypto", "C_Sign")
    assert record.mechanism == MECHANISM_NAMES[int(mechanism)]
    classification.clear()


def _without_ml_dsa(monkeypatch: pytest.MonkeyPatch) -> None:
    class _NoKey:
        @staticmethod
        def from_public_bytes(_data: bytes) -> Any:
            raise UnsupportedAlgorithm("no ML-DSA here")

    keys = dict.fromkeys(_local_verify._ML_DSA_PUBLIC_KEYS, _NoKey)
    monkeypatch.setattr(_local_verify, "_ML_DSA_PUBLIC_KEYS", keys)


def test_a_host_without_ml_dsa_judges_the_length_and_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _without_ml_dsa(monkeypatch)
    assert_runs(_sign_with, _Token("ML_DSA"), monkeypatch, _made(msg="00"))
    (note,) = compliance.get_notes()
    assert "only the length" in note.description
    assert note.test_id == "test_mldsa_sign"
    assert not classification.get_records()


@pytest.mark.parametrize(
    ("change", "told"),
    [
        (lambda row, _group: row.pop("msg"), "tc7-valid: .* neither msg nor mu"),
        (lambda _row, group: group.update(publicKey=None), "tc7-valid: .* no public key"),
        (lambda _row, group: group.pop("publicKey"), "tc7-valid: .* no public key"),
    ],
)
def test_an_incomplete_row_is_refused_when_it_is_loaded(
    change: Any, told: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    vec = _made(msg="00", tcId=7)
    monkeypatch.setattr(mldsa_sign, "_load", lambda _filename: [vec])
    assert len(mldsa_sign._load_sign_vectors()) == 3
    change(vec, vec["_group"])
    with pytest.raises(ValueError, match=told):
        mldsa_sign._load_sign_vectors()


def test_an_invalid_row_needs_no_public_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """A private key of a wrong length has none, and such a row is about the refusal."""
    vec = _made(msg="00", result="invalid", flags=["IncorrectPrivateKeyLength"])
    vec["_group"]["publicKey"] = None
    monkeypatch.setattr(mldsa_sign, "_load", lambda _filename: [vec])
    assert len(mldsa_sign._load_sign_vectors()) == 3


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
        assert_runs(mldsa_sign.test_mldsa_sign, vec_id, vec, token)
        wanted = (ck.CKM_ML_DSA, vec["msg"]) if "msg" in vec else (0x403C, vec["mu"])
        assert token.calls == [(int(wanted[0]), bytes.fromhex(wanted[1]))]
        checked += 1
    if not checked:
        pytest.skip(_NO_VECTORS)
    assert checked == 199
