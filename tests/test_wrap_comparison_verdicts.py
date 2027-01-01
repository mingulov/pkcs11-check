"""What test_wrap_with_another_implementation.py says about a right and about a wrong module.

The module here is made of software. It reads its parameters out of the structures of the calls,
so a parameter that the test packs for the module and one that it gives to the host must agree.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from functools import cache
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM
from cryptography.hazmat.primitives.keywrap import (
    aes_key_unwrap_with_padding,
    aes_key_wrap_with_padding,
)

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_AES_CTR_PARAMS,
    CK_CCM_PARAMS,
    CK_CCM_WRAP_PARAMS,
    CK_GCM_PARAMS,
    CK_GCM_WRAP_PARAMS,
    CK_RSA_AES_KEY_WRAP_PARAMS,
    CK_RSA_PKCS_OAEP_PARAMS,
    CKA_CLASS,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKG_MGF1_SHA256,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_CCM,
    CKM_AES_CTR,
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKM_RSA_AES_KEY_WRAP,
    CKM_RSA_PKCS,
    CKM_RSA_X_509,
    CKM_SHA256,
    CKO_PRIVATE_KEY,
    CKR_DATA_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
)
from pkcs11_check.testcases import _usable_sizes, _wrap_keys, test_rsa_extended
from pkcs11_check.testcases import test_wrap_with_another_implementation as tested
from pkcs11_check.testcases._wrap_keys import WrapKeys

_KEK = bytes(range(32))
_VALUE = bytes(range(0x11, 0x21))
_HOST_KEY = bytes(range(0x30, 0x40))
_WRAPPING, _ORDINARY, _PUBLIC, _PRIVATE, _OPENED = 1, 2, 3, 4, 5
_AES = tested._AES_CASES
_RSA = tested._RSA_CASES
#: Stands for the tests that wrap a private key and have no other parameter.
_PRIVATE_KEY = SimpleNamespace(name="private key")


@cache
def _rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


@cache
def _another_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


def _encoded(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _struct(packed: Any, kind: Any) -> Any:
    assert packed.ck.ulParameterLen == ctypes.sizeof(kind)
    return ctypes.cast(packed.ck.pParameter, ctypes.POINTER(kind)).contents


class _Module:
    """A module of software. ``bugs`` say what it does wrong, in both directions alike."""

    def __init__(self, *bugs: str) -> None:
        self.bugs = frozenset(bugs)
        self.opened = b""
        self.key = _rsa_key()
        self.fills = False

    def _aead(self, packed: Any, opens: bool = False) -> tuple[Any, bytes]:
        gcm = packed.ck.mechanism == CKM_AES_GCM
        old = bool(self.bugs & {"older parameters", "broken with older parameters"})
        kinds = (CK_GCM_PARAMS, CK_GCM_WRAP_PARAMS) if gcm else (CK_CCM_PARAMS, CK_CCM_WRAP_PARAMS)
        if packed.ck.ulParameterLen != ctypes.sizeof(kinds[0] if old else kinds[1]):
            code = int(CKR_MECHANISM_PARAM_INVALID)
            raise CkrAssertionError("refused", code, "C_WrapKey")
        if "broken with older parameters" in self.bugs:
            raise CkrAssertionError("broken", int(CKR_DEVICE_ERROR), "C_WrapKey")
        params = _struct(packed, kinds[0] if old else kinds[1])
        if opens and not gcm and bool(params.ulDataLen) != bool(old or "older CCM" in self.bugs):
            # "Set the message/data length ulDataLen to Zero" (v3.2, 6.13.5), and before the length
            code = int(CKR_DATA_INVALID if params.ulDataLen else CKR_WRAPPED_KEY_INVALID)
            raise CkrAssertionError("refused", code, "C_UnwrapKey")
        pointer = params.pIv if gcm else params.pNonce
        length = params.ulIvLen if gcm else params.ulNonceLen
        iv = ctypes.string_at(pointer, length)
        return (AESGCM(_KEK) if gcm else AESCCM(_KEK, tag_length=16)), iv

    def _cipher(self, packed: Any) -> Cipher[Any]:
        mechanism = packed.ck.mechanism
        if mechanism == CKM_AES_ECB:
            assert packed.ck.ulParameterLen == 0
            return Cipher(algorithms.AES(_KEK), modes.ECB())  # nosec B305
        if mechanism == CKM_AES_CTR:
            block = bytes(_struct(packed, CK_AES_CTR_PARAMS).cb)
            return Cipher(algorithms.AES(_KEK), modes.CTR(self._iv(block)))
        iv = ctypes.string_at(packed.ck.pParameter, packed.ck.ulParameterLen)
        return Cipher(algorithms.AES(_KEK), modes.CBC(self._iv(iv)))

    def _iv(self, iv: bytes) -> bytes:
        return bytes(len(iv)) if "no IV" in self.bugs else iv

    def _oaep(self, params: Any) -> padding.OAEP:
        sha256 = params.hashAlg == CKM_SHA256 and "always SHA-1" not in self.bugs
        assert (params.hashAlg == CKM_SHA256) == (params.mgf == CKG_MGF1_SHA256)
        used: Any = hashes.SHA256() if sha256 else hashes.SHA1()  # nosec B303
        return padding.OAEP(padding.MGF1(used), used, None)

    def _padding(self, packed: Any) -> Any:
        if packed.ck.mechanism == CKM_RSA_PKCS:
            return padding.PKCS1v15()
        return self._oaep(_struct(packed, CK_RSA_PKCS_OAEP_PARAMS))

    def _hybrid(self, packed: Any) -> padding.OAEP:
        params = _struct(packed, CK_RSA_AES_KEY_WRAP_PARAMS)
        assert params.ulAESKeyBits == 256
        kind = ctypes.POINTER(CK_RSA_PKCS_OAEP_PARAMS)
        return self._oaep(ctypes.cast(params.pOAEPParams, kind).contents)

    def wrap(
        self, _raw: Any, _sh: int, wrapping: int, key: int, mechanism: int, **given: Any
    ) -> bytes:
        self._refuse("C_WrapKey")
        packed, value = given["mech_param"], _VALUE
        if key == _PRIVATE:
            assert mechanism == CKM_RSA_AES_KEY_WRAP
            value = _encoded(self.key)
        elif mechanism == CKM_RSA_AES_KEY_WRAP and "only private keys" in self.bugs:
            raise CkrAssertionError("refused", int(CKR_KEY_NOT_WRAPPABLE), "C_WrapKey")
        else:
            assert key == _ORDINARY
        assert packed.ck.mechanism == mechanism
        if "itself" in self.bugs:
            value = _encoded(_another_rsa_key()) if key == _PRIVATE else value[:-1] + b"\0"
        if wrapping == _PUBLIC:
            public = tested._host_rsa_key(2048).public_key()
            if mechanism == CKM_RSA_X_509:
                numbers = public.public_numbers()
                size = 256
                block = value.ljust(size - 1, b"\0") if "front" in self.bugs else value
                size += "a zero in front" in self.bugs
                return pow(int.from_bytes(block, "big"), numbers.e, numbers.n).to_bytes(size, "big")
            if mechanism == CKM_RSA_AES_KEY_WRAP:
                middle = b"k" * (16 if "small temporary key" in self.bugs else 32)
                first = public.encrypt(middle, self._hybrid(packed))
                return first + aes_key_wrap_with_padding(middle, value)
            return public.encrypt(value, self._padding(packed))
        if mechanism in (CKM_AES_GCM, CKM_AES_CCM):
            aead, iv = self._aead(packed)
            return bytes(aead.encrypt(iv, value, None))
        if mechanism == CKM_AES_CBC_PAD:
            value += b"\x10" * 16
        elif "a block too much" in self.bugs:
            value += bytes(16)
        cipher = self._cipher(packed).encryptor()
        return cipher.update(value) + cipher.finalize()

    def unwrap(
        self, _raw: Any, _sh: int, unwrapping: int, blob: bytes, mechanism: int, **given: Any
    ) -> int:
        self._refuse("C_UnwrapKey")
        packed, size = given["mech_param"], given["attrs"].get(CKA_VALUE_LEN)
        zeros = mechanism in (CKM_AES_ECB, CKM_AES_CBC) and self.fills
        assert (size is not None) == (mechanism == CKM_RSA_X_509 or zeros)
        private = given["attrs"][CKA_CLASS] == CKO_PRIVATE_KEY
        hybrid = mechanism == CKM_RSA_AES_KEY_WRAP
        assert hybrid or not private
        if hybrid and not private and "only private keys" in self.bugs:
            raise CkrAssertionError("refused", int(CKR_TEMPLATE_INCONSISTENT), "C_UnwrapKey")
        try:
            value = self._open(unwrapping, blob, mechanism, packed, size)
        except ValueError:
            code = int(CKR_WRAPPED_KEY_INVALID)
            raise CkrAssertionError("refused", code, "C_UnwrapKey") from None
        self.opened = value
        if "itself" in self.bugs and not private:
            self.opened = value[:-1] + bytes([value[-1] ^ 1])
        return _OPENED

    def _open(self, unwrapping: int, blob: bytes, mechanism: int, packed: Any, size: Any) -> bytes:
        if unwrapping == _PRIVATE:
            if mechanism == CKM_RSA_X_509:
                numbers = self.key.private_numbers()
                number = pow(int.from_bytes(blob, "big"), numbers.d, numbers.public_numbers.n)
                block = number.to_bytes(256, "big")
                return block[:size] if "front" in self.bugs else block[-size:]
            if mechanism == CKM_RSA_AES_KEY_WRAP:
                middle = self.key.decrypt(blob[:256], self._hybrid(packed))
                return aes_key_unwrap_with_padding(middle, blob[256:])
            return self.key.decrypt(blob, self._padding(packed))
        if mechanism in (CKM_AES_GCM, CKM_AES_CCM):
            aead, iv = self._aead(packed, opens=True)
            return bytes(aead.decrypt(iv, blob, None))
        cipher = self._cipher(packed).decryptor()
        value = cipher.update(blob) + cipher.finalize()
        return value[: -value[-1]] if mechanism == CKM_AES_CBC_PAD else value[:size]

    def _refuse(self, function: str) -> None:
        if "refuses" in self.bugs:
            raise CkrAssertionError("refused", int(CKR_FUNCTION_FAILED), function)

    def sign(self, _raw: Any, _sh: int, key: int, _mechanism: int, data: bytes, **_: Any) -> bytes:
        assert key == _OPENED
        opened = serialization.load_der_private_key(self.opened, None)
        assert isinstance(opened, rsa.RSAPrivateKey)
        signed = opened.sign(data, padding.PKCS1v15(), hashes.SHA256())
        return bytes(256) if "itself" in self.bugs else signed

    def compared(self, _rs: Any, key: int, value: bytes) -> tuple[bytes, bytes] | None:
        if "tells nothing" in self.bugs:
            return None
        return (_VALUE if key == _ORDINARY else self.opened), value


@pytest.fixture(autouse=True)
def _nothing_left() -> Iterator[None]:
    for forget in (C.clear, clear_notes, _usable_sizes.reset_usable_sizes):
        forget()
    yield
    for forget in (C.clear, clear_notes, _usable_sizes.reset_usable_sizes):
        forget()


@pytest.fixture
def outcomes(monkeypatch: pytest.MonkeyPatch) -> Callable[..., dict[str, str]]:
    """What the tests of the file say about a module with these faults."""

    def run(
        *bugs: str,
        cases: Any = (*_AES, *_RSA, _PRIVATE_KEY),
        value: bytes | None = _KEK,
        host_key: bytes = _HOST_KEY,
    ) -> dict[str, str]:
        module = _Module(*bugs)
        module.fills = len(host_key) % 16 != 0
        keys = WrapKeys(_WRAPPING, value, _ORDINARY, _VALUE, host_key)
        store: Any = SimpleNamespace(keys=lambda _rs: keys)
        for name, stand_in in {
            "wrap_key": module.wrap,
            "unwrap_key": module.unwrap,
            "value_or_cipher": module.compared,
            "skip_unless_mechanism_flag": lambda *_args: None,
            "destroy_quietly": lambda *_args: None,
            "import_rsa_public_key_negotiated": lambda *_args, **_given: _PUBLIC,
            "gen_rsa_keypair_or_xfail": lambda *_args, **_given: (_PUBLIC, _PRIVATE),
            "read_rsa_public_key_or_xfail": lambda *_args, **_given: module.key.public_key(),
        }.items():
            monkeypatch.setattr(tested, name, stand_in)
        monkeypatch.setattr(_wrap_keys, "sign_single", module.sign)
        raw = SimpleNamespace(C_GetInfo=lambda _info: 0)  # a module of an older version
        rs = SimpleNamespace(raw=raw, sh=1, slot_id=0, has_mechanism=lambda _name: True)
        found = {}
        for case in cases:
            tests: Any = tested.TestAes() if case in _AES else tested.TestRsa()
            if case is _PRIVATE_KEY:
                tests = tested.TestPrivateKey()
            for short, test in (
                ("wrap", tests.test_host_opens_the_wrapped_key),
                ("unwrap", tests.test_module_opens_a_key_wrapped_by_the_host),
            ):
                try:
                    if case is _PRIVATE_KEY:
                        test(rs)
                    elif case in _RSA and short == "unwrap":
                        test(rs, case)
                    else:
                        test(rs, store, case)
                    outcome = "pass"
                except pytest.skip.Exception:
                    outcome = "skip"
                except pytest.xfail.Exception:
                    outcome = "xfail"
                except pytest.fail.Exception:
                    outcome = C.get_records()[-1].reason
                found[f"{case.name} {short}"] = outcome
        return found

    return run


def _all(outcome: str, cases: Any = (*_AES, *_RSA, _PRIVATE_KEY)) -> dict[str, str]:
    return {f"{case.name} {way}": outcome for case in cases for way in ("wrap", "unwrap")}


def test_a_right_module_passes(outcomes: Any) -> None:
    assert outcomes() == _all("pass")
    assert get_notes() == []


@pytest.mark.parametrize("size", [16, 24, 32])
def test_a_key_that_zeros_make_longer_is_opened_with_its_length(outcomes: Any, size: int) -> None:
    """ECB and CBC wrap 24 bytes as 32, and those are a valid AES key too."""
    cases = [case for case in _AES if case.name != "AES_CTS"]
    found = outcomes(cases=cases, host_key=bytes(range(0x30, 0x30 + size)))
    assert {name: end for name, end in found.items() if name.endswith("unwrap")} == {
        f"{case.name} unwrap": "pass" for case in cases
    }


def test_a_module_that_only_agrees_with_itself_fails(outcomes: Any) -> None:
    assert outcomes("itself") == _all("wrong_result")


def test_the_iv_and_the_hash_of_the_caller_count(outcomes: Any) -> None:
    found = outcomes("no IV")
    wrong = {name for name, outcome in found.items() if outcome == "wrong_result"}
    with_iv = ("AES_CBC", "AES_CBC_PAD", "AES_CTR", "AES_CTS")
    assert wrong == {f"{name} {way}" for name in with_iv for way in ("wrap", "unwrap")}
    C.clear()
    found = outcomes("always SHA-1", cases=_RSA)
    wrong = {name.rsplit(" ", 1)[0] for name, outcome in found.items() if outcome == "wrong_result"}
    assert wrong == {"RSA_PKCS_OAEP with SHA-256", "RSA_AES_KEY_WRAP"}


def test_raw_rsa_takes_the_end_of_the_block(outcomes: Any) -> None:
    found = outcomes("front", cases=_RSA)
    assert found == {
        **_all("pass", _RSA),
        "RSA_X_509 wrap": "wrong_result",
        "RSA_X_509 unwrap": "wrong_result",
    }


def test_older_parameters_are_the_second_choice(outcomes: Any) -> None:
    assert outcomes("older parameters", cases=_AES) == _all("pass", _AES)
    assert [note.description.split()[:3] for note in get_notes()] == [
        [function, "with", name]
        for name in ("CKM_AES_GCM", "CKM_AES_CCM")
        for function in ("C_WrapKey", "C_UnwrapKey")
    ]


def test_the_length_for_ccm_is_the_second_choice(outcomes: Any) -> None:
    """The length was wanted for C_UnwrapKey before version 3.2, which wants a zero."""
    cases = [case for case in _AES if case.name == "AES_CCM"]
    assert outcomes(cases=cases) == _all("pass", cases)
    assert get_notes() == []
    assert outcomes("older CCM", cases=cases) == _all("pass", cases)
    assert [note.description.split()[:3] for note in get_notes()] == [
        ["C_UnwrapKey", "with", "CKM_AES_CCM"]
    ]


def test_an_error_with_the_older_parameters_is_not_lost(outcomes: Any) -> None:
    """The first answer was a refusal, and the second one says that the token is broken."""
    cases = [case for case in _AES if case.older is not None]
    outcomes("broken with older parameters", cases=cases)
    assert [record.actual_ckr for record in C.get_records()] == ["CKR_DEVICE_ERROR"] * 4


@pytest.mark.parametrize(
    ("bug", "wrong"),
    [
        ("a block too much", {"AES_ECB wrap", "AES_CBC wrap", "AES_CTR wrap", "AES_CTS wrap"}),
        ("a zero in front", {"RSA_X_509 wrap"}),
        ("small temporary key", {"RSA_AES_KEY_WRAP wrap", "private key wrap"}),
    ],
)
def test_the_wrapped_key_has_the_form_of_the_standard(
    outcomes: Any, bug: str, wrong: set[str]
) -> None:
    """The host could open these, and another application need not be so patient."""
    found = outcomes(bug)
    assert {name for name, outcome in found.items() if outcome == "wrong_result"} == wrong


def test_the_hybrid_mechanism_is_for_private_keys(outcomes: Any) -> None:
    """The standard promises CKM_RSA_AES_KEY_WRAP for "a target asymmetric key" only."""
    found = outcomes("only private keys")
    assert found == {
        **_all("pass"),
        "RSA_AES_KEY_WRAP wrap": "skip",
        "RSA_AES_KEY_WRAP unwrap": "skip",
    }


def test_a_refusal_is_an_expected_failure(outcomes: Any) -> None:
    hybrid = dict.fromkeys(("RSA_AES_KEY_WRAP wrap", "RSA_AES_KEY_WRAP unwrap"), "skip")
    assert outcomes("refuses") == {**_all("xfail"), **hybrid}


def test_what_cannot_be_compared_is_said(outcomes: Any) -> None:
    assert outcomes(cases=_AES, value=None) == _all("skip", _AES)
    assert outcomes("tells nothing", cases=_RSA) == _all("pass", _RSA)
    assert all("was not compared" in note.description for note in get_notes())
    assert get_notes() != []


@pytest.mark.parametrize(
    ("before", "after", "outcome"),
    [(b"k" * 16, b"k" * 16, "pass"), (b"k" * 16, b"j" * 16, "fail"), (None, b"k" * 16, "note")],
)
def test_the_unwrapped_key_is_the_wrapped_one(
    monkeypatch: pytest.MonkeyPatch, before: bytes | None, after: bytes, outcome: str
) -> None:
    values = {1: before, 2: after}
    monkeypatch.setattr(_wrap_keys, "read_value_if_given", lambda _rs, key, **_given: values[key])

    def check() -> None:
        _wrap_keys.check_same_key(None, 1, 2, "CKM_AES_KEY_WRAP_KWP")

    if outcome == "fail":
        with pytest.raises(pytest.fail.Exception, match="another one than the wrapped key"):
            check()
    else:
        check()
    assert len(get_notes()) == (outcome == "note")


_OLDER_TESTS = [
    name for name in dir(test_rsa_extended.TestRSAAESKeyWrap) if name.startswith("test_")
]


@pytest.mark.parametrize("name", _OLDER_TESTS)
@pytest.mark.parametrize(
    ("code", "ended"),
    [
        (int(CKR_KEY_NOT_WRAPPABLE), pytest.skip.Exception),
        (int(CKR_DEVICE_ERROR), pytest.xfail.Exception),
    ],
)
def test_a_secret_key_need_not_be_wrapped(
    monkeypatch: pytest.MonkeyPatch, name: str, code: int, ended: Any
) -> None:
    def refuse(*_args: Any, **_given: Any) -> bytes:
        raise CkrAssertionError("refused", code, "C_WrapKey")

    for each, stand_in in {
        "_rsa_keypair": lambda *_args, **_given: (_PUBLIC, _PRIVATE),
        "_make_extractable_aes": lambda *_args: _ORDINARY,
        "read_attributes": lambda *_args: {CKA_VALUE: _VALUE},
        "wrap_key": refuse,
        "destroy_quietly": lambda *_args: None,
    }.items():
        monkeypatch.setattr(test_rsa_extended, each, stand_in)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    test: Any = getattr(test_rsa_extended.TestRSAAESKeyWrap(), name)
    with pytest.raises(ended):
        test(*((rs, None) if "p11_config" in test.__code__.co_varnames else (rs,)))
