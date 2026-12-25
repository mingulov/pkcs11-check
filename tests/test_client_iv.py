"""A token may refuse every IV of the client for an encryption and make its own."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _generated_iv as giv
from pkcs11_check.testcases import test_authenticated_wrap, test_mech_message
from pkcs11_check.testcases._client_iv import message_params, with_any_iv
from tests import test_message_encrypt_aead_checks as messages

_REFUSALS = (ck.CKR_ARGUMENTS_BAD, ck.CKR_MECHANISM_PARAM_INVALID)


@pytest.fixture(autouse=True)
def _clear() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    messages.operations._ended.clear()
    yield
    C.clear()
    compliance.clear_notes()
    messages.operations._ended.clear()


class _Token:
    """Answers by the generator, and remembers the generators that it was asked with."""

    def __init__(self, client: int, own: int) -> None:
        self.answers = {ck.CKG_NO_GENERATE: client, ck.CKG_GENERATE: own}
        self.asked: list[int] = []

    def __call__(self, generator: ck.CKG) -> int:
        self.asked.append(generator)
        return int(self.answers[generator])


def _ask(token: _Token, function: str = "C_EncryptMessage", **options: Any) -> int:
    return with_any_iv(function, ck.CKM_AES_GCM, token, int, **options)


def test_a_token_that_takes_the_iv_gets_one_question() -> None:
    token = _Token(ck.CKR_OK, ck.CKR_DEVICE_ERROR)
    assert [_ask(token), _ask(token)] == [ck.CKR_OK] * 2
    assert token.asked == [ck.CKG_NO_GENERATE] * 2
    # The IV was right, so a later refusal is about something else.
    token.answers[ck.CKG_NO_GENERATE] = ck.CKR_MECHANISM_PARAM_INVALID
    assert _ask(token) == ck.CKR_MECHANISM_PARAM_INVALID
    assert ck.CKG_GENERATE not in token.asked
    assert not compliance.get_notes()


@pytest.mark.parametrize("refusal", _REFUSALS)
@pytest.mark.parametrize("works", [ck.CKR_OK, ck.CKR_BUFFER_TOO_SMALL])
def test_the_first_refusal_decides_for_the_token(refusal: int, works: int) -> None:
    token = _Token(refusal, works)
    assert [_ask(token) for _ in range(3)] == [works] * 3
    assert token.asked == [ck.CKG_NO_GENERATE, *[ck.CKG_GENERATE] * 3]
    (told,) = compliance.get_notes()
    assert "C_EncryptMessage (CKM_AES_GCM) refuses an IV of the client" in told.description
    # Keys are wrapped by another function, which may have another rule.
    assert _ask(_Token(ck.CKR_OK, ck.CKR_DEVICE_ERROR), "C_WrapKeyAuthenticated") == ck.CKR_OK


@pytest.mark.parametrize("own", _REFUSALS)
def test_a_token_that_refuses_both_keeps_its_first_answer(own: int) -> None:
    token = _Token(ck.CKR_MECHANISM_PARAM_INVALID, own)
    assert [_ask(token), _ask(token)] == [ck.CKR_MECHANISM_PARAM_INVALID] * 2
    assert not compliance.get_notes()


def test_another_refusal_is_no_reason_to_ask_again() -> None:
    token = _Token(ck.CKR_DEVICE_ERROR, ck.CKR_OK)
    assert _ask(token) == ck.CKR_DEVICE_ERROR
    assert token.asked == [ck.CKG_NO_GENERATE]


def test_an_init_that_does_not_look_at_the_iv_proves_nothing() -> None:
    assert _ask(_Token(ck.CKR_OK, ck.CKR_OK), proves=False) == ck.CKR_OK
    assert _ask(_Token(ck.CKR_MECHANISM_PARAM_INVALID, ck.CKR_OK)) == ck.CKR_OK


@pytest.mark.parametrize("case", [giv.GCM, giv.CCM], ids=lambda case: case.name)
def test_the_parameters_hold_iv_and_tag(case: giv.AeadCase) -> None:
    packed = message_params(case, b"i" * 12, data_len=5, tag=b"t" * 16, generator=ck.CKG_GENERATE)
    assert packed.buffer_bytes(case.iv_buffer) == b"i" * 12
    assert packed.buffer_bytes(case.tag_buffer) == b"t" * 16


# --- the tests of one message in test_mech_message


def _message_session(monkeypatch: pytest.MonkeyPatch, module: messages.Module) -> Any:
    flags = int(ck.CKF_MESSAGE_ENCRYPT | ck.CKF_MESSAGE_DECRYPT | ck.CKF_MULTI_MESSAGE)
    monkeypatch.setattr(recipes, "get_mechanism_info", lambda *_a: {"flags": flags})
    monkeypatch.setattr(recipes, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(recipes, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(test_mech_message, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(test_mech_message, "import_secret_key_negotiated", lambda *_a, **_k: 7)
    names = {name for name in dir(module) if name.startswith("C_")}
    module.available_function_names = lambda: names  # type: ignore[attr-defined]
    return SimpleNamespace(raw=module, sh=1, slot_id=0, has_mechanism=lambda _name: True)


def _in_parts(rs: Any) -> None:
    test_mech_message.TestMessageEncrypt().test_message_encrypt_multipart_aes_gcm(rs)


def _there_and_back(rs: Any) -> None:
    request: Any = SimpleNamespace(node=SimpleNamespace(user_properties=[]))
    test_mech_message.TestMessageEncrypt().test_message_encrypt_decrypt_aes_gcm(rs, request)
    ((_name, evidence),) = request.node.user_properties
    assert evidence["agreement"] == "matched"


class _OwnIv(messages._OwnIv):
    """Its size query does not count as a message, and looks at the parameters as well."""

    looks_at_queries = True

    def _message(self, way: str, *args: Any) -> int:
        if args[6] is not None:
            return super()._message(way, *args)
        if self.looks_at_queries and (rv := self._own_iv(way, args[0])):
            return rv
        args[7]._obj.value = args[5]
        return int(ck.CKR_OK)


@pytest.mark.parametrize("test", [_in_parts, _there_and_back])
@pytest.mark.parametrize("change", ["", "the init looks", "queries say nothing"])
def test_one_message_with_an_iv_of_the_module(
    monkeypatch: pytest.MonkeyPatch, test: Any, change: str
) -> None:
    module = _OwnIv(giv.GCM)
    module.looks_at = "init" if change == "the init looks" else "message"
    module.looks_at_queries = change != "queries say nothing"
    rs = _message_session(monkeypatch, module)
    test(rs)
    assert not module.active
    assert module.refusals == 1
    test(rs)
    assert module.refusals == 1
    assert not C.get_records()


@pytest.mark.parametrize("test", [_in_parts, _there_and_back])
def test_a_wrong_iv_is_found(monkeypatch: pytest.MonkeyPatch, test: Any) -> None:
    """The module encrypts with another IV than the one that it reports."""

    class Faulty(_OwnIv):
        reports_iv = False

        def _work(self, way: str, param: Any, *args: Any, **options: Any) -> bytes | None:
            if way != "Encrypt":
                return super()._work(way, param, *args, **options)
            iv_ptr = self._fields(param)[0]
            given = ctypes.string_at(iv_ptr, 12)
            ctypes.memmove(iv_ptr, self.iv, 12)
            result = super()._work(way, param, *args, **options)
            ctypes.memmove(iv_ptr, given, 12)
            return result

    with pytest.raises((AssertionError, InvalidTag)):
        test(_message_session(monkeypatch, Faulty(giv.GCM)))


# --- the test of the associated data in test_authenticated_wrap


@pytest.mark.parametrize("ignores_aad", [False, True])
def test_a_wrap_with_an_iv_of_the_module(
    monkeypatch: pytest.MonkeyPatch, ignores_aad: bool
) -> None:
    value, keys, generators = b"v" * 16, iter([10, 11]), []
    cipher = AESGCM(b"w" * 32)

    def wrap(*_args: Any, aad: bytes, mech_param: Any) -> bytes:
        generators.append(int(mech_param.params.ivGenerator))
        if generators[-1] != ck.CKG_GENERATE:
            raise CkrAssertionError("refused", int(ck.CKR_MECHANISM_PARAM_INVALID))
        ctypes.memmove(mech_param.params.pIv, b"own iv, 12 b", 12)
        sealed = cipher.encrypt(b"own iv, 12 b", value, b"" if ignores_aad else aad)
        ctypes.memmove(mech_param.params.pTag, sealed[-16:], 16)
        return sealed[:-16]

    def unwrap(*args: Any, aad: bytes, mech_param: Any, **_options: Any) -> int:
        iv = ctypes.string_at(mech_param.params.pIv, 12)
        tag = ctypes.string_at(mech_param.params.pTag, 16)
        try:
            assert cipher.decrypt(iv, args[3] + tag, b"" if ignores_aad else aad) == value
        except InvalidTag:
            raise CkrAssertionError("refused", int(ck.CKR_AEAD_DECRYPT_FAILED)) from None
        return 12

    module = test_authenticated_wrap
    monkeypatch.setattr(module, "gen_aes_key", lambda *_a, **_k: next(keys))
    monkeypatch.setattr(module, "read_attributes", lambda *_a: {ck.CKA_VALUE: value})
    monkeypatch.setattr(module, "input_random_bytes", lambda *_a, **_k: (b"i" * 12, False))
    monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(module, "wrap_key_authenticated", wrap)
    monkeypatch.setattr(module, "unwrap_key_authenticated", unwrap)
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda name: name == "AES_GCM")
    test = module.TestAuthenticatedWrapAAD().test_aes_gcm_unwrap_with_different_aad_rejected
    if ignores_aad:
        with pytest.raises(pytest.fail.Exception):
            test(rs, "3.2", object())
        assert "accepted_invalid" in [each.reason for each in C.get_records()]
    else:
        test(rs, "3.2", object())
        assert not C.get_records()
    assert generators == [ck.CKG_NO_GENERATE, ck.CKG_GENERATE]
