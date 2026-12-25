"""A token may refuse a secret key that anybody can read. Its secrets are compared all the same."""

from __future__ import annotations

import hmac
from collections.abc import Callable, Iterator, Mapping
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import AttrReadResult
from pkcs11_check.testcases import _block_cipher, _hidden_secret, test_kem
from pkcs11_check.testcases._hidden_secret import hides_values, new_secret
from tests.test_genuine_data import refusal, verdict
from tests.test_ml_kem_with_the_host import _HOST_OPENS, _MODULE_OPENS, _KemToken
from tests.test_vendor_code_sites import gives, replace

_READABLE = {
    ck.CKA_CLASS: ck.CKO_SECRET_KEY,
    ck.CKA_KEY_TYPE: ck.CKK_AES,
    ck.CKA_SENSITIVE: False,
    ck.CKA_EXTRACTABLE: True,
    ck.CKA_VALUE_LEN: 32,
}


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    _block_cipher.reset_block_cipher_choice()
    yield
    C.clear()
    compliance.clear_notes()
    _block_cipher.reset_block_cipher_choice()


class _Maker:
    """Takes the templates that ``takes`` likes, and remembers all of them."""

    def __init__(self, takes: Callable[[Mapping[int, Any]], bool], code: int) -> None:
        self.takes, self.code = takes, code
        self.asked: list[Mapping[int, Any]] = []

    def __call__(self, attrs: Mapping[int, Any]) -> int:
        self.asked.append(attrs)
        if not self.takes(attrs):
            raise refusal(self.code, "C_EncapsulateKey")
        return 7


_REFUSALS = [ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_ATTRIBUTE_VALUE_INVALID]


def test_a_token_that_gives_readable_keys_is_asked_once() -> None:
    maker = _Maker(lambda attrs: attrs[ck.CKA_VALUE_LEN] == 32, ck.CKR_TEMPLATE_INCONSISTENT)
    assert new_secret(_READABLE, maker) == (7, _READABLE)
    with pytest.raises(AssertionError):  # it is about the length, as the first key showed
        new_secret({**_READABLE, ck.CKA_VALUE_LEN: 16}, maker)
    assert len(maker.asked) == 2
    assert not hides_values()
    assert not compliance.get_notes()


@pytest.mark.parametrize("code", _REFUSALS)
@pytest.mark.parametrize(
    ("key_type", "use"), [(ck.CKK_AES, ck.CKA_ENCRYPT), (ck.CKK_GENERIC_SECRET, ck.CKA_SIGN)]
)
def test_the_first_refusal_decides_for_the_token(code: int, key_type: int, use: int) -> None:
    maker = _Maker(lambda attrs: ck.CKA_SENSITIVE not in attrs, code)
    asked = {**_READABLE, ck.CKA_KEY_TYPE: key_type}
    for _ in range(3):
        made, taken = new_secret(asked, maker)
        assert made == 7
        assert taken[use] is True
        assert taken[ck.CKA_VALUE_LEN] == 32
    assert len(maker.asked) == 4
    assert hides_values()
    assert len(compliance.get_notes()) == 1


def test_a_token_that_also_refuses_the_use() -> None:
    maker = _Maker(lambda attrs: len(attrs) == 3, ck.CKR_TEMPLATE_INCONSISTENT)
    _made, taken = new_secret(_READABLE, maker)
    assert set(taken) == {ck.CKA_CLASS, ck.CKA_KEY_TYPE, ck.CKA_VALUE_LEN}


def test_a_token_that_refuses_everything_keeps_its_first_answer() -> None:
    maker = _Maker(lambda _attrs: False, ck.CKR_TEMPLATE_INCONSISTENT)
    with pytest.raises(AssertionError, match="C_EncapsulateKey refused"):
        new_secret(_READABLE, maker)
    assert not hides_values()


@pytest.mark.parametrize(
    ("attrs", "code"),
    [
        (_READABLE, ck.CKR_DEVICE_ERROR),
        ({**_READABLE, ck.CKA_SENSITIVE: True}, ck.CKR_TEMPLATE_INCONSISTENT),
        ({ck.CKA_VALUE_LEN: 32}, ck.CKR_TEMPLATE_INCONSISTENT),
    ],
)
def test_other_refusals_are_not_asked_again(attrs: Mapping[int, Any], code: int) -> None:
    maker = _Maker(lambda _attrs: False, code)
    with pytest.raises(AssertionError):
        new_secret(attrs, maker)
    assert len(maker.asked) == 1


# --- the ML-KEM tests


class _Strict(_KemToken):
    """Refuses CKA_SENSITIVE false, and hides the value of each new secret key.

    Faults: "another secret" from C_DecapsulateKey, "same secret" whatever the ciphertext is,
    "no use" of the new keys.
    """

    def __init__(self, *faults: str) -> None:
        super().__init__(*faults)
        self.lengths: dict[int, int] = {}
        self.types: dict[int, int] = {}

    def _new(self, handle: int, attrs: Mapping[int, Any]) -> int:
        length = attrs.get(ck.CKA_VALUE_LEN, 32)
        self.values[handle] = self.values[handle][:length]
        self.lengths[handle], self.types[handle] = length, attrs[ck.CKA_KEY_TYPE]
        return handle

    def _check(self, attrs: Mapping[int, Any], function: str) -> None:
        if attrs.get(ck.CKA_SENSITIVE) is False:
            raise refusal(int(ck.CKR_TEMPLATE_INCONSISTENT), function)

    def encapsulate(self, *args: Any, attrs: Any, **_kwargs: Any) -> tuple[int, bytes]:
        self._check(attrs, "C_EncapsulateKey")
        if args[2] == 1:
            secret, ciphertext = self.key.public_key().encapsulate()
            return self._new(self._keep(secret), attrs), ciphertext
        handle, ciphertext = super().encapsulate(*args)
        return self._new(handle, attrs), ciphertext

    def decapsulate(self, *args: Any, attrs: Any, **_kwargs: Any) -> int:
        self._check(attrs, "C_DecapsulateKey")
        handle = super().decapsulate(*args)
        if "another secret" in self.faults:
            self.values[handle] = self.values[handle][::-1]
        if "same secret" in self.faults:
            self.values[handle] = bytes(32)
        return self._new(handle, attrs)

    def read(self, _raw: Any, _sh: int, handle: int, wanted: Any, **_kw: Any) -> AttrReadResult:
        if handle not in self.lengths:
            return super().read(_raw, _sh, handle, wanted)
        known = {ck.CKA_VALUE_LEN: self.lengths[handle], ck.CKA_KEY_TYPE: self.types[handle]}
        result = AttrReadResult()
        for attribute in wanted:
            if attribute in known:
                result[attribute] = known[attribute]
        return result

    def _allowed(self, function: str) -> None:
        if "no use" in self.faults:
            raise refusal(int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED), function)

    def encrypt(self, _raw: Any, _sh: int, key: int, _mech: int, data: bytes, **_kw: Any) -> bytes:
        self._allowed("C_EncryptInit")
        context = Cipher(algorithms.AES(self.values[key]), modes.ECB()).encryptor()  # nosec B305
        return context.update(data) + context.finalize()

    def sign(self, _raw: Any, _sh: int, key: int, _mech: int, data: bytes) -> bytes:
        self._allowed("C_SignInit")
        return hmac.digest(self.values[key], data, "sha256")

    def has_mechanism(self, name: str) -> bool:
        return name in ("ML_KEM", "AES_ECB", "SHA256_HMAC")


def _strict(monkeypatch: pytest.MonkeyPatch, *faults: str) -> _Strict:
    token = _Strict(*faults)
    replace(
        monkeypatch,
        test_kem,
        gen_keypair=token.generate,
        read_attributes=token.read,
        import_pqc_public_key=token.load,
        encapsulate_key=token.encapsulate,
        decapsulate_key=token.decapsulate,
        destroy_quietly=gives(None),
        has_function=gives(True),
    )

    def told(raw: Any, sh: int, handle: int, attribute: int) -> Any:
        return token.read(raw, sh, handle, [attribute]).get(attribute)

    monkeypatch.setattr(test_kem, "told_attribute", told)
    monkeypatch.setattr(_hidden_secret, "told_attribute", told)
    monkeypatch.setattr(_hidden_secret, "sign_single", token.sign)
    monkeypatch.setattr(_block_cipher, "encrypt_single", token.encrypt)
    return token


_ROUND = test_kem.TestMLKEMEncapsulateDecapsulate()
_OPENED = test_kem.TestMLKEMDecapsulation()
_KEYS = test_kem.TestMLKEMKeyDerivation()
_COMPARING: dict[str, Callable[[Any], None]] = {
    "round trip": _ROUND.test_encapsulate_decapsulate_shared_secret_matches,
    "host to module": _MODULE_OPENS,
    "AES-128": lambda rs: _OPENED.test_decapsulate_aes_key_sizes(rs, 16),
    "AES-256": lambda rs: _OPENED.test_decapsulate_aes_key_sizes(rs, 32),
}
_ALL = {
    **_COMPARING,
    "module to host": lambda rs: _HOST_OPENS(rs, "ML_KEM_768"),
    "wrong key": _ROUND.test_decapsulate_with_wrong_key_fails_or_differs,
    "generic secret": _OPENED.test_decapsulate_generic_secret,
    "makes AES-128": _KEYS.test_encapsulate_produces_aes128_key,
    "makes AES-256": _KEYS.test_encapsulate_produces_aes256_key,
}


@pytest.mark.parametrize("name", [name for name in _ALL if name != "wrong key"])
def test_a_token_that_hides_its_secrets_passes(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    token = _strict(monkeypatch)
    _ALL[name](token)
    assert C.get_records() == []


@pytest.mark.parametrize("name", list(_COMPARING))
def test_another_secret_is_found(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    token = _strict(monkeypatch, "another secret")
    assert verdict(lambda: _COMPARING[name](token)) == ("fail", "wrong_result")
    assert C.get_records()[-1].severity == "CRITICAL"


def test_the_same_secret_for_every_key_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _strict(monkeypatch)
    # The other key pair of the fake is the same one, so the "wrong" key opens the ciphertext.
    assert verdict(lambda: _ALL["wrong key"](token)) == ("fail", "wrong_result")


def test_a_ciphertext_that_is_not_checked_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _strict(monkeypatch, "does not check")
    assert verdict(lambda: _MODULE_OPENS(token)) == ("fail", "accepted_invalid")


def test_a_wrong_length_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _strict(monkeypatch)
    new = token._new

    def longer(handle: int, attrs: Mapping[int, Any]) -> int:
        new(handle, attrs)
        token.lengths[handle] = 24
        return handle

    monkeypatch.setattr(token, "_new", longer)
    assert verdict(lambda: _ALL["makes AES-128"](token)) == ("fail", "wrong_result")


@pytest.mark.parametrize("name", list(_COMPARING))
def test_keys_that_can_do_nothing_are_not_compared(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    token = _strict(monkeypatch, "no use")
    with pytest.raises(pytest.skip.Exception, match="not compared: .*C_EncryptInit"):
        _COMPARING[name](token)
