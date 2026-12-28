"""Classification meta-tests for test_pqc_sign ML-DSA sign leg (Phase 5 P1b).

The ML-DSA produce-leg guards previously ``pytest.xfail``-ed on *any*
AssertionError, hiding a non-CKR failure. They now xfail only on a known clean
reject CKR; a non-CKR error propagates.
"""

from __future__ import annotations

from typing import Any

import pytest
from _pytest.outcomes import XFailed

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import test_pqc_sign as tps


class _RawSession:
    raw = object()
    sh = 1
    slot_id = 0

    @staticmethod
    def has_mechanism(_n: str) -> bool:
        return True


def _patch(monkeypatch: pytest.MonkeyPatch, *, sign_exc: BaseException) -> None:
    monkeypatch.setattr(tps, "_generate_ml_dsa_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(tps, "destroy_quietly", lambda *_a, **_k: None)

    def _raise(*_a: Any, **_k: Any) -> bytes:
        raise sign_exc

    monkeypatch.setattr(tps, "sign_single", _raise)


def test_ml_dsa_sign_clean_ckr_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    exc = CkrAssertionError("CKR_FUNCTION_NOT_SUPPORTED", int(CKR_FUNCTION_NOT_SUPPORTED))
    _patch(monkeypatch, sign_exc=exc)
    with pytest.raises(XFailed):
        tps.TestMLDSASignVerify().test_sign_and_verify(_RawSession())


def test_ml_dsa_sign_non_ckr_error_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, sign_exc=AssertionError("python decoder bug, no CKR"))
    with pytest.raises(AssertionError, match="decoder bug") as ei:
        tps.TestMLDSASignVerify().test_sign_and_verify(_RawSession())
    assert not isinstance(ei.value, XFailed)


_RANDOM, _FIXED = "hedged", "deterministic"
_ML, _SLH = tps.TestMLDSAHedgeVariants, tps.TestSLHDSAHedgeVariants


def _token(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    """A token that makes only signatures of this kind, whatever the parameter asks for."""
    made: list[bytes] = []

    def sign(*_args: Any, **_kwargs: Any) -> bytes:
        made.append(b"s")
        return b"signature" + (bytes([len(made)]) if kind == _RANDOM else b"")

    for name in ("_generate_ml_dsa_keypair", "_generate_slh_dsa_keypair"):
        monkeypatch.setattr(tps, name, lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(tps, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(tps, "sign_single", sign)
    monkeypatch.setattr(tps, "verify_single", lambda *_a, **_k: True)


@pytest.mark.parametrize("tests", [_ML, _SLH], ids=["ML-DSA", "SLH-DSA"])
@pytest.mark.parametrize("kind", [_RANDOM, _FIXED])
@pytest.mark.parametrize("asked", [_RANDOM, _FIXED])
def test_a_token_that_ignores_the_wanted_variant_fails(
    monkeypatch: pytest.MonkeyPatch, tests: Any, kind: str, asked: str
) -> None:
    """v3.2: "must produce a hedged signature or fail". Both kinds verify in the same way."""
    _token(monkeypatch, kind)
    test = tests().test_hedge_required if asked == _RANDOM else tests().test_deterministic_required
    classification.clear()
    if kind == asked:
        test(_RawSession())
        assert not classification.get_records()
        return
    with pytest.raises(pytest.fail.Exception):
        test(_RawSession())
    (record,) = classification.get_records()
    assert (record.outcome, record.operation) == ("fail", "C_Sign")


@pytest.mark.parametrize("tests", [_ML, _SLH], ids=["ML-DSA", "SLH-DSA"])
@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (CKR_MECHANISM_PARAM_INVALID, pytest.skip.Exception),
        # The standard names no code for this refusal, but these do not say what is wrong.
        (CKR_FUNCTION_FAILED, pytest.xfail.Exception),
        (CKR_ARGUMENTS_BAD, pytest.xfail.Exception),
        (CKR_FUNCTION_NOT_SUPPORTED, pytest.xfail.Exception),
        (CKR_SIGNATURE_INVALID, CkrAssertionError),
    ],
)
def test_a_token_may_refuse_a_variant(
    monkeypatch: pytest.MonkeyPatch, tests: Any, code: int, wanted: type[BaseException]
) -> None:
    _token(monkeypatch, _RANDOM)

    def refuse(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("refused", int(code), "C_SignInit")

    monkeypatch.setattr(tps, "sign_single", refuse)
    for name in ("test_hedge_required", "test_deterministic_required"):
        with pytest.raises(wanted) as caught:
            getattr(tests(), name)(_RawSession())
        assert type(caught.value) is wanted
        if wanted is not CkrAssertionError:
            assert ckr_name(code) in str(caught.value)


@pytest.mark.parametrize("kind", [_RANDOM, _FIXED])
def test_without_a_parameter_the_token_may_choose(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    _token(monkeypatch, kind)
    classification.clear()
    tps.TestMLDSASignVerify().test_two_signatures_differ(_RawSession())
    assert not classification.get_records()
