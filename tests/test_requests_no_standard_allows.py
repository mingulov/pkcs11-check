"""PBKDF2 without an iteration, a parameter for ML-KEM, which has none, and a search by a date."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_kem, test_object_search_patterns
from pkcs11_check.testcases import test_pbe_known_answers as pbe
from pkcs11_check.testcases.ckr import test_ckr_digest
from tests._note_assert import notes_of
from tests._scripted_objects import ObjectStore, session

_BAD_PARAMETER = int(ck.CKR_MECHANISM_PARAM_INVALID)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _answers(
    monkeypatch: pytest.MonkeyPatch, module: Any, name: str, codes: list[int]
) -> list[int]:
    """``name`` answers with ``codes`` one after the other; the handles that were destroyed."""
    left, destroyed = list(codes), list[int]()

    def call(*_args: Any, **_kwargs: Any) -> Any:
        rv = left.pop(0)
        if rv:
            raise CkrAssertionError("refused", rv, operation="C_X")
        return (7, b"text") if module is test_kem else 7

    monkeypatch.setattr(module, name, call)
    monkeypatch.setattr(module, "destroy_quietly", lambda _r, _s, key: destroyed.append(key))
    return destroyed


def _session() -> Any:
    return SimpleNamespace(
        raw=None,
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda *_a: True,
    )


def _pbkdf2(monkeypatch: pytest.MonkeyPatch, codes: list[int]) -> list[int]:
    destroyed = _answers(monkeypatch, pbe, "gen_secret_key", codes)
    pbe.test_pbkdf2_without_an_iteration(_session())
    return destroyed


def _kem(monkeypatch: pytest.MonkeyPatch, codes: list[int]) -> list[int]:
    destroyed = _answers(monkeypatch, test_kem, "encapsulate_key", codes)
    monkeypatch.setattr(test_kem, "_generate_ml_kem_keypair", lambda *_args, **_kwargs: (1, 2))
    test_kem.TestMLKEMNegative().test_mechanism_with_a_parameter(_session())
    return destroyed


@pytest.mark.parametrize("run", [_pbkdf2, _kem])
def test_a_refusal_after_a_good_request_passes(run: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    assert 7 in run(monkeypatch, [0, _BAD_PARAMETER])


def test_an_acceptance_is_noticed(monkeypatch: pytest.MonkeyPatch) -> None:
    """No key follows from zero iterations; a parameter too many can be ignored, with a note."""
    with pytest.raises(pytest.fail.Exception):
        _pbkdf2(monkeypatch, [0, 0])
    (text,) = notes_of(_kem, monkeypatch, [0, 0])
    assert "CKM_ML_KEM with a parameter" in text


class _Digest:
    """Takes the mechanism with its parameter and digests; ``wrong`` spoils the result."""

    def __init__(self, init: int = 0, wrong: bool = False) -> None:
        self.init, self.wrong = init, wrong

    def C_DigestInit(self, _session: int, _mech: Any) -> int:  # noqa: N802
        return self.init

    def C_Digest(self, _session: int, data: Any, size: int, out: Any, _length: Any) -> int:  # noqa: N802
        text = bytes(data[:size]) + (b"!" if self.wrong else b"")
        out[:32] = hashlib.sha256(text).digest()
        return 0


@pytest.mark.parametrize(
    ("raw", "verdict"),
    [
        (_Digest(_BAD_PARAMETER), None),
        (_Digest(wrong=True), pytest.fail.Exception),
    ],
    ids=["refused", "used"],
)
def test_a_parameter_for_a_digest(raw: Any, verdict: type[BaseException] | None) -> None:
    run = test_ckr_digest.TestDigestInitErrors().test_mechanism_param_invalid
    where = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _name: True)
    if verdict is None:
        run(where, False)
        return
    with pytest.raises(verdict):
        run(where, False)


def test_a_parameter_that_a_digest_ignores() -> None:
    run = test_ckr_digest.TestDigestInitErrors().test_mechanism_param_invalid
    where = SimpleNamespace(raw=_Digest(), sh=1, has_mechanism=lambda _name: True)
    (text,) = notes_of(run, where, False)
    assert "CKM_SHA256" in text


@pytest.mark.parametrize("run", [_pbkdf2, _kem])
@pytest.mark.parametrize("codes", [[int(ck.CKR_FUNCTION_FAILED)], [0, int(ck.CKR_FUNCTION_FAILED)]])
def test_a_module_that_refuses_the_good_request_is_not_called_right(
    run: Any, codes: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        run(monkeypatch, codes)


class _IgnoresDates(ObjectStore):
    def matches(self, wanted: Any) -> list[int]:
        return super().matches({k: v for k, v in wanted.items() if k != int(ck.CKA_START_DATE)})


def test_a_search_compares_the_dates() -> None:
    test = test_object_search_patterns.TestSearchByID().test_find_private_key_by_date
    test(session(ObjectStore()))
    with pytest.raises(pytest.fail.Exception, match="CKA_START_DATE"):
        test(session(_IgnoresDates()))
