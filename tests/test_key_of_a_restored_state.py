# ruff: noqa: N802 - the functions of a module
"""C_SetOperationState with a key that is not needed, and with the key of a signature."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_operation_state as subject
from tests._scripted_objects import ObjectStore, session
from tests._skip_assert import assert_skips, assert_xfails

_KEY = ec.generate_private_key(ec.SECP256R1())
_OK, _UNSAVEABLE = int(ck.CKR_OK), int(ck.CKR_STATE_UNSAVEABLE)


class _Module(ObjectStore):
    """Its state is the kind of the operation and the data until now."""

    def __init__(
        self, fault: str = "", answer: int = int(ck.CKR_KEY_NOT_NEEDED), save: int = _OK
    ) -> None:
        super().__init__(fault)
        self.answer, self.save = answer, save
        self.active: bytes | None = None

    def C_DigestInit(self, _sh: int, _mechanism: Any) -> int:
        self.active = b"D"
        return _OK

    def C_SignInit(self, _sh: int, _mechanism: Any, _key: int) -> int:
        self.active = b"S"
        return _OK

    def C_DigestUpdate(self, _sh: int, data: Any, size: int) -> int:
        assert self.active is not None
        if self.fault == "forgets" and self.active[:1] == b"S" and self.restored:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        self.active += bytes(data[:size])
        return _OK

    C_SignUpdate = C_DigestUpdate
    restored = False

    def C_GetOperationState(self, _sh: int, out: Any, size: Any) -> int:
        assert self.active is not None
        if self.save != _OK:
            return self.save
        if out is not None:
            out[: len(self.active)] = self.active
        size._obj.value = len(self.active)
        return _OK

    def C_SetOperationState(
        self, _sh: int, state: Any, size: int, encryption: int, authentication: int
    ) -> int:
        given = bytes(state[:size])
        if self.fault == "refuses all":
            return int(ck.CKR_SAVED_STATE_INVALID)
        if encryption and self.fault != "takes any key":
            return self.answer
        assert bool(authentication) == (given[:1] == b"S")
        self.restored = True
        if self.fault != "does nothing":
            self.active = given
        return _OK

    def C_DigestFinal(self, _sh: int, out: Any, size: Any) -> int:
        assert self.active is not None
        out[:32] = hashlib.sha256(self.active[1:]).digest()
        self.active = None
        return _OK

    def C_SignFinal(self, _sh: int, out: Any, size: Any) -> int:
        assert self.active is not None
        r, s = decode_dss_signature(_KEY.sign(self.active[1:], ec.ECDSA(hashes.SHA256())))
        out[:64] = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        size._obj.value = 64
        self.active = None
        return _OK


@pytest.fixture(autouse=True)
def _keys(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    classification.clear()

    def pair(rs: Any, **_kwargs: Any) -> tuple[int, int]:
        rs.raw.objects.update({7: {}, 8: {}})
        return 7, 8

    curve = SimpleNamespace(host=ec.SECP256R1(), size=32)
    monkeypatch.setattr(subject, "gen_nist_keypair_or_xfail", pair)
    monkeypatch.setattr(subject, "nist_curve", lambda _key: curve)
    monkeypatch.setattr(subject, "read_ec_public_key_or_xfail", lambda *_a: _KEY.public_key())
    yield
    classification.clear()


def _run(module: _Module, name: str, *absent: str) -> None:
    rs = session(module)
    rs.has_mechanism = lambda each: each not in absent
    rs.has_mechanism_flag = lambda each, _flag: each not in absent
    test = subject.TestKeyOfARestoredState()
    try:
        if name == "digest":
            test.test_digest_state_with_a_key(rs)
        else:
            test.test_signature_state_goes_on(rs)
    finally:
        assert module.active is None  # every operation is ended
        assert not module.objects


def _digest(module: _Module, *absent: str) -> None:
    _run(module, "digest", *absent)


def _signature(module: _Module, *absent: str) -> None:
    _run(module, "signature", *absent)


_BOTH = pytest.mark.parametrize("run", [_digest, _signature])


@_BOTH
def test_a_correct_module_passes(run: Callable[..., None]) -> None:
    run(_Module())
    assert classification.get_records() == []


def test_a_key_that_is_taken_although_not_needed_is_a_failure() -> None:
    with pytest.raises(pytest.fail.Exception, match="must reject"):
        _digest(_Module("takes any key"))
    assert classification.get_records()[-1].reason == "accepted_invalid"


def test_another_code_for_the_key_is_a_deviation() -> None:
    assert_xfails(_digest, _Module(answer=int(ck.CKR_SAVED_STATE_INVALID)))
    assert classification.get_records()[-1].reason == "nonspec_reject"


@_BOTH
def test_a_state_that_is_never_restored_shows_nothing(run: Callable[..., None]) -> None:
    assert_xfails(run, _Module("refuses all"))
    assert classification.get_records()[-1].operation == "C_SetOperationState"


@_BOTH
@pytest.mark.parametrize("code", [_UNSAVEABLE, int(ck.CKR_FUNCTION_NOT_SUPPORTED)])
def test_a_token_may_save_no_state(run: Callable[..., None], code: int) -> None:
    assert_skips(run, _Module(save=code))


@_BOTH
def test_another_refusal_to_save_is_told(run: Callable[..., None]) -> None:
    assert_xfails(run, _Module(save=int(ck.CKR_FUNCTION_FAILED)))


@_BOTH
def test_an_undefined_code_is_a_failure(run: Callable[..., None]) -> None:
    with pytest.raises(pytest.fail.Exception):
        run(_Module(save=0x7FFF1234))


def test_a_restore_that_does_nothing_is_a_failure() -> None:
    with pytest.raises(pytest.fail.Exception, match="not one of the data"):
        _signature(_Module("does nothing"))
    assert classification.get_records()[-1].reason == "wrong_result"


def test_an_operation_that_is_gone_after_the_restore_is_a_failure() -> None:
    with pytest.raises(pytest.fail.Exception, match="then returned"):
        _signature(_Module("forgets"))
    assert classification.get_records()[-1].reason == "self_contradiction"


def test_without_the_mechanism_nothing_is_tried() -> None:
    assert_skips(_digest, _Module(), "SHA256")
    assert_skips(_signature, _Module(), int(ck.CKM_ECDSA_SHA256))
