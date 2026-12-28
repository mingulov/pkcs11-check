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
from cryptography.hazmat.primitives import hashes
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
    CKA_VALUE_LEN,
    CKG_MGF1_SHA256,
    CKM_AES_CBC_PAD,
    CKM_AES_CCM,
    CKM_AES_CTR,
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKM_RSA_AES_KEY_WRAP,
    CKM_RSA_PKCS,
    CKM_RSA_X_509,
    CKM_SHA256,
    CKR_FUNCTION_FAILED,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_WRAPPED_KEY_INVALID,
)
from pkcs11_check.testcases import _usable_sizes, _wrap_keys
from pkcs11_check.testcases import test_wrap_with_another_implementation as tested
from pkcs11_check.testcases._wrap_keys import WrapKeys

_KEK = bytes(range(32))
_VALUE = bytes(range(0x11, 0x21))
_HOST_KEY = bytes(range(0x30, 0x40))
_WRAPPING, _ORDINARY, _PUBLIC, _PRIVATE, _OPENED = 1, 2, 3, 4, 5
_AES = tested._AES_CASES
_RSA = tested._RSA_CASES


@cache
def _rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


def _struct(packed: Any, kind: Any) -> Any:
    assert packed.ck.ulParameterLen == ctypes.sizeof(kind)
    return ctypes.cast(packed.ck.pParameter, ctypes.POINTER(kind)).contents


class _Module:
    """A module of software. ``bugs`` say what it does wrong, in both directions alike."""

    def __init__(self, *bugs: str) -> None:
        self.bugs = frozenset(bugs)
        self.opened = b""
        self.key = _rsa_key()

    def _aead(self, packed: Any) -> tuple[Any, bytes]:
        gcm = packed.ck.mechanism == CKM_AES_GCM
        old = "older parameters" in self.bugs
        kinds = (CK_GCM_PARAMS, CK_GCM_WRAP_PARAMS) if gcm else (CK_CCM_PARAMS, CK_CCM_WRAP_PARAMS)
        if packed.ck.ulParameterLen != ctypes.sizeof(kinds[0] if old else kinds[1]):
            code = int(CKR_MECHANISM_PARAM_INVALID)
            raise CkrAssertionError("refused", code, "C_WrapKey")
        params = _struct(packed, kinds[0] if old else kinds[1])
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
        assert key == _ORDINARY
        packed, value = given["mech_param"], _VALUE
        assert packed.ck.mechanism == mechanism
        if "itself" in self.bugs:
            value = value[:-1] + bytes([value[-1] ^ 1])
        if wrapping == _PUBLIC:
            public = tested._host_rsa_key(2048).public_key()
            if mechanism == CKM_RSA_X_509:
                numbers = public.public_numbers()
                size = 256
                block = value.ljust(size - 1, b"\0") if "front" in self.bugs else value
                return pow(int.from_bytes(block, "big"), numbers.e, numbers.n).to_bytes(size, "big")
            if mechanism == CKM_RSA_AES_KEY_WRAP:
                first = public.encrypt(b"k" * 32, self._hybrid(packed))
                return first + aes_key_wrap_with_padding(b"k" * 32, value)
            return public.encrypt(value, self._padding(packed))
        if mechanism in (CKM_AES_GCM, CKM_AES_CCM):
            aead, iv = self._aead(packed)
            return bytes(aead.encrypt(iv, value, None))
        if mechanism == CKM_AES_CBC_PAD:
            value += b"\x10" * 16
        cipher = self._cipher(packed).encryptor()
        return cipher.update(value) + cipher.finalize()

    def unwrap(
        self, _raw: Any, _sh: int, unwrapping: int, blob: bytes, mechanism: int, **given: Any
    ) -> int:
        self._refuse("C_UnwrapKey")
        packed, size = given["mech_param"], given["attrs"].get(CKA_VALUE_LEN)
        assert (size is not None) == (mechanism == CKM_RSA_X_509)
        try:
            value = self._open(unwrapping, blob, mechanism, packed, size)
        except ValueError:
            code = int(CKR_WRAPPED_KEY_INVALID)
            raise CkrAssertionError("refused", code, "C_UnwrapKey") from None
        self.opened = value
        if "itself" in self.bugs:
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
            aead, iv = self._aead(packed)
            return bytes(aead.decrypt(iv, blob, None))
        cipher = self._cipher(packed).decryptor()
        value = cipher.update(blob) + cipher.finalize()
        return value[: -value[-1]] if mechanism == CKM_AES_CBC_PAD else value

    def _refuse(self, function: str) -> None:
        if "refuses" in self.bugs:
            raise CkrAssertionError("refused", int(CKR_FUNCTION_FAILED), function)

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

    def run(*bugs: str, cases: Any = (*_AES, *_RSA), value: bytes | None = _KEK) -> dict[str, str]:
        module = _Module(*bugs)
        keys = WrapKeys(_WRAPPING, value, _ORDINARY, _VALUE, _HOST_KEY)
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
        rs, found = SimpleNamespace(raw=None, sh=1, slot_id=0), {}
        for case in cases:
            tests: Any = tested.TestAes() if case in _AES else tested.TestRsa()
            for short, test in (
                ("wrap", tests.test_host_opens_the_wrapped_key),
                ("unwrap", tests.test_module_opens_a_key_wrapped_by_the_host),
            ):
                try:
                    if case in _RSA and short == "unwrap":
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


def _all(outcome: str, cases: Any = (*_AES, *_RSA)) -> dict[str, str]:
    return {f"{case.name} {way}": outcome for case in cases for way in ("wrap", "unwrap")}


def test_a_right_module_passes(outcomes: Any) -> None:
    assert outcomes() == _all("pass")
    assert get_notes() == []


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
        for name in ("AES_GCM", "AES_CCM")
        for function in ("C_WrapKey", "C_UnwrapKey")
    ]


def test_a_refusal_is_an_expected_failure(outcomes: Any) -> None:
    assert outcomes("refuses") == _all("xfail")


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
