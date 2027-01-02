# ruff: noqa: N802 - the functions of a module
"""An error for data that are wrong on purpose contradicts nothing, whatever the test says.

A module that refuses a forgery with CKR_DEVICE_ERROR gives the wrong code, and no more. The
rule "it did the same with as much data" compares it with a good request, so it needs to know
that the data are good. The call layer finds that out, and here no test helps it: each case goes
through the plain helper that calls every refusal "not operational".
"""

from __future__ import annotations

import ctypes
import hashlib
import mmap
from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import operations, recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_bytes, mech_ctr, mech_eddsa, mech_gcm, mech_simple
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import conftest as shared
from pkcs11_check.testcases._message_operation import end_message, start_message
from pkcs11_check.testcases._signature_policy import vendor_code_xfails
from tests._scripted_objects import through_the_call_layer

ERROR = int(ck.CKR_DEVICE_ERROR)
_EC = bytes.fromhex("06082a8648ce3d030107")


def _read(pointer: Any, length: Any) -> bytes:
    return ctypes.string_at(pointer, int(getattr(length, "value", length))) if pointer else b""


class Module:
    """Signs and encrypts with a hash. Whatever does not fit gets CKR_DEVICE_ERROR."""

    def __init__(self) -> None:
        self.next, self.secret = 10, {}
        self.key, self.parameter, self.data, self.sealed = 0, b"", b"", b""
        #: From now on also what fits gets the error.
        self.tired = False

    def _make(self, *places: Any) -> int:
        for place in places:
            self.next += 1
            place._obj.value = self.next
            self.secret[self.next] = b"%d" % (self.next if len(places) == 1 else self.next // 2)
        return 0

    def C_GenerateKey(self, *args: Any) -> int:
        return self._make(args[-1])

    def C_GenerateKeyPair(self, *args: Any) -> int:
        self.next += self.next % 2 == 0
        return self._make(args[-2], args[-1])

    def C_DestroyObject(self, *_args: Any) -> int:
        return 0

    def C_SessionCancel(self, *_args: Any) -> int:
        return 0

    def _init(self, _session: int, mechanism: Any, key: int, *_more: Any) -> int:
        found = mechanism._obj
        self.parameter = b""
        if found.pParameter:
            # A structure has addresses; here every buffer that belongs to it counts.
            parts = operations._parts_of(found)
            self.parameter = repr(
                [
                    operations._numbers_in(part)
                    if isinstance(part, ctypes.Structure)
                    else bytes(part)
                    for part in parts[1:]
                ]
            ).encode()
        self.key, self.data = key, b""
        return 0

    C_SignInit = C_VerifyInit = C_EncryptInit = C_DecryptInit = _init

    def _tag(self, data: bytes) -> bytes:
        return hashlib.sha256(self.secret[self.key] + self.parameter + data).digest()

    @staticmethod
    def _give(result: bytes, out: Any, length: Any) -> int:
        length._obj.value = len(result)
        if out:
            ctypes.memmove(out, result, len(result))
        return 0

    def C_Sign(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:
        return self._give(self._tag(_read(data, size)), out, length)

    def C_SignUpdate(self, _s: int, data: Any, size: int) -> int:
        self.data += _read(data, size)
        return 0

    C_VerifyUpdate = C_SignUpdate

    def C_SignFinal(self, _s: int, out: Any, length: Any) -> int:
        return self._give(self._tag(self.data), out, length)

    def _judge(self, good: bool) -> int:
        return 0 if good and not self.tired else ERROR

    def C_Verify(self, _s: int, data: Any, size: int, signature: Any, length: int) -> int:
        return self._judge(self._tag(_read(data, size)) == _read(signature, length))

    def C_VerifyFinal(self, _s: int, signature: Any, length: int) -> int:
        return self._judge(self._tag(self.data) == _read(signature, length))

    def C_Encrypt(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:
        plain = _read(data, size)
        return self._give(plain + self._tag(plain), out, length)

    def C_Decrypt(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:
        plain, tag = _read(data, size)[:-32], _read(data, size)[-32:]
        if (code := self._judge(self._tag(plain) == tag)) != 0:
            return code
        return self._give(plain, out, length)


@pytest.fixture(name="module")
def _module() -> Module:
    C.clear()
    return Module()


@pytest.fixture(name="raw")
def _raw(module: Module) -> Any:
    return through_the_call_layer(module)


def _verdict(call: Callable[[], object]) -> str:
    C.clear()
    try:
        call()
    except CkrAssertionError as exc:
        with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
            shared.xfail_if_known_ckr(exc, (ck.CKR_DEVICE_ERROR,), "refused")
        return C.get_records()[-1].outcome
    return "pass"


def _mac_key(raw: Any) -> tuple[int, int]:
    key = recipes.gen_aes_key(raw, 1, 256, attrs={ck.CKA_SIGN: True, ck.CKA_VERIFY: True})
    return key, key


def _pair(raw: Any) -> tuple[int, int]:
    return recipes.gen_ec_keypair(raw, 1, _EC)


_keys = pytest.mark.parametrize("make", [_mac_key, _pair])
_DATA = b"some data to sign"


def _verify(raw: Any, key: int, data: bytes, signature: bytes, **more: Any) -> str:
    parameter = more.get("parameter")
    return _verdict(
        lambda: recipes.verify_single(
            raw, 1, key, ck.CKM_ECDSA, data, signature, mech_param=parameter
        )
    )


def _context(text: bytes) -> Any:
    return mech_eddsa(ck.CKM_ECDSA, context_data=text)


@_keys
def test_a_forgery_after_a_good_signature(module: Module, raw: Any, make: Any) -> None:
    public, private = make(raw)
    signature = recipes.sign_single(raw, 1, private, ck.CKM_ECDSA, _DATA)
    assert _verify(raw, public, _DATA, signature) == "pass"
    assert _verify(raw, public, _DATA[::-1], signature) == "xfail"  # other data, as long
    assert _verify(raw, public, _DATA, signature[::-1]) == "xfail"
    assert _verify(raw, public, _DATA[:-1], signature) == "xfail"
    other, _ = make(raw)
    assert _verify(raw, other, _DATA, signature) == "xfail"
    assert _verify(raw, public, _DATA, signature, parameter=_context(b"abc")) == "xfail"
    module.tired = True  # the control: a good one is refused now
    assert _verify(raw, public, _DATA, signature) == "fail"
    assert rv.DID_AS_MUCH in C.get_records()[-1].summary


@_keys
def test_a_new_good_signature(module: Module, raw: Any, make: Any) -> None:
    """Nobody has checked it before: the module made it, with the key that belongs to this one."""
    public, private = make(raw)
    signature = recipes.sign_single(raw, 1, private, ck.CKM_ECDSA, _DATA)
    assert _verify(raw, public, _DATA, signature) == "pass"
    module.tired = True
    public, private = make(raw)
    signature = recipes.sign_single(raw, 1, private, ck.CKM_ECDSA, _DATA[:-1])
    assert _verify(raw, public, _DATA[:-1], signature) == "fail"
    assert _verify(raw, public, _DATA[1:], signature) == "xfail"


def test_a_signature_in_parts(module: Module, raw: Any) -> None:
    key, _ = _mac_key(raw)
    parts = [b"one ", b"two ", b"three"]
    signature = recipes.sign_multipart(raw, 1, key, ck.CKM_AES_CMAC, parts)

    def verify(*sent: bytes) -> str:
        return _verdict(
            lambda: recipes.verify_multipart(raw, 1, key, ck.CKM_AES_CMAC, sent, signature)
        )

    assert verify(*parts) == "pass"
    assert verify(b"one ", b"two ", b"THREE") == "xfail"
    module.tired = True
    assert verify(b"one two ", b"three") == "fail"  # the same data, cut in another way


@pytest.mark.parametrize("name", ["context", "iv", "gcm", "ctr"])
def test_another_context_or_iv(module: Module, raw: Any, name: str) -> None:
    """The data of the parameter are compared: they decide whether the rest is right."""

    def parameter(seed: int) -> Any:
        data = bytes([seed]) * 16
        return {
            "context": lambda: mech_eddsa(ck.CKM_AES_CBC, context_data=data),
            "iv": lambda: mech_bytes(ck.CKM_AES_CBC, data),
            "gcm": lambda: mech_gcm(ck.CKM_AES_GCM, data[:12], aad=data),
            "ctr": lambda: mech_ctr(ck.CKM_AES_CTR, 128, data),
        }[name]()

    key = recipes.gen_aes_key(raw, 1, 256)
    ciphertext = recipes.encrypt_single(raw, 1, key, 1, _DATA, mech_param=parameter(1))

    def decrypt(data: bytes, seed: int) -> str:
        return _verdict(
            lambda: recipes.decrypt_single(raw, 1, key, 1, data, mech_param=parameter(seed))
        )

    assert decrypt(ciphertext, 1) == "pass"
    assert decrypt(ciphertext, 2) == "xfail"
    assert decrypt(ciphertext[:-1] + b"?", 1) == "xfail"
    module.tired = True
    assert decrypt(ciphertext, 1) == "fail"


def test_a_vector_from_elsewhere(module: Module, raw: Any) -> None:
    """The module did not make it. It is good if the module took it, or if the test says so."""
    key, _ = _mac_key(raw)
    signature = hashlib.sha256(module.secret[key] + _DATA).digest()
    other = hashlib.sha256(module.secret[key] + _DATA[1:]).digest()
    assert _verify(raw, key, _DATA, signature) == "pass"
    module.tired = True
    assert _verify(raw, key, _DATA, signature) == "fail"
    assert _verify(raw, key, _DATA[1:], other) == "xfail"

    def declared() -> None:
        C.set_mechanism("CKM_ECDSA", "C_Verify", expect_success=True)
        recipes.verify_single(raw, 1, key, ck.CKM_ECDSA, _DATA[1:], other)

    assert _verdict(declared) == "fail"


def test_what_a_test_took_counts_only_there(
    module: Module, raw: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With a process for each test nobody else would know it, and the verdict must be the same."""
    key, _ = _mac_key(raw)
    signature = hashlib.sha256(module.secret[key] + _DATA).digest()
    assert _verify(raw, key, _DATA, signature) == "pass"
    module.tired = True
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "another.py::test (call)")
    assert _verify(raw, key, _DATA, signature) == "xfail"


def test_a_handle_that_is_used_again(module: Module, raw: Any) -> None:
    key, _ = _mac_key(raw)
    signature = recipes.sign_single(raw, 1, key, ck.CKM_ECDSA, _DATA)
    assert _verify(raw, key, _DATA, signature) == "pass"
    recipes.destroy_quietly(raw, 1, key)
    module.next -= 1
    assert _mac_key(raw) == (key, key)
    module.secret[key] = b"another"
    assert _verify(raw, key, _DATA, signature) == "xfail"


def test_a_test_that_says_that_the_data_are_wrong(module: Module, raw: Any) -> None:
    """Also if the call layer takes them for good ones."""
    key, _ = _mac_key(raw)
    signature = recipes.sign_single(raw, 1, key, ck.CKM_ECDSA, _DATA)
    assert _verify(raw, key, _DATA, signature) == "pass"
    module.tired = True

    def call() -> None:
        with vendor_code_xfails("a change", mechanism="CKM_ECDSA"):
            recipes.verify_single(raw, 1, key, ck.CKM_ECDSA, _DATA, signature)

    assert _verdict(call) == "xfail"


def test_a_wild_pointer_is_not_followed() -> None:
    mechanism = ck.CK_MECHANISM(int(ck.CKM_AES_CBC), 0xDEADBEEF, 16)
    assert operations._data_of(ctypes.byref(mechanism)) is None
    assert operations._data_of(mech_simple(ck.CKM_ECDSA).byref()) is not None
    buffer = (ctypes.c_ubyte * 4)()
    assert operations._bytes_at((buffer, 5), 0) is None
    assert operations._bytes_at((ctypes.c_void_p(16), 5), 0) is None


def test_a_large_buffer_is_read_in_place_and_a_larger_one_not_at_all() -> None:
    """Only the last page is touched here."""
    size = operations._MOST_DATA
    with mmap.mmap(-1, size + 1) as memory:
        buffer = (ctypes.c_ubyte * (size + 1)).from_buffer(memory)
        buffer[size - 1] = 7
        found = operations._bytes_at((0, buffer, size), 1)
        assert found is not None
        assert (len(found), found[-1]) == (size, 7)
        assert operations._bytes_at((0, buffer, size + 1), 1) is None
        del buffer, found


@pytest.mark.parametrize(
    ("sizes", "verdicts"),
    [([68], "fail fail fail"), ([60, 40], "fail xfail fail"), ([60, 41], "xfail xfail xfail")],
)
def test_very_much_data_are_not_compared(
    module: Module, raw: Any, monkeypatch: pytest.MonkeyPatch, sizes: list[int], verdicts: str
) -> None:
    """To read 4 GiB takes seconds. Nothing is known about them then, so nobody is blamed.

    The ciphertext of this module is 32 bytes longer than the data.
    """
    monkeypatch.setattr(operations, "_MOST_DATA", 100)
    parts = [bytes(range(size)) for size in sizes]
    data = b"".join(parts)
    key, _ = _mac_key(raw)
    signature = recipes.sign_single(raw, 1, key, ck.CKM_ECDSA, data)
    of_parts = recipes.sign_multipart(raw, 1, key, ck.CKM_AES_CMAC, parts)
    ciphertext = recipes.encrypt_single(raw, 1, key, ck.CKM_AES_ECB, data)

    def each() -> list[str]:
        return [
            _verify(raw, key, data, signature),
            _verdict(lambda: recipes.decrypt_single(raw, 1, key, ck.CKM_AES_ECB, ciphertext)),
            _verdict(
                lambda: recipes.verify_multipart(raw, 1, key, ck.CKM_AES_CMAC, parts, of_parts)
            ),
        ]

    assert each() == ["pass"] * 3
    module.tired = True
    assert each() == verdicts.split()


def test_every_call_that_judges_data_is_in_a_table() -> None:
    """A function that is new in the standard must not be compared by its length alone."""
    judges = {name for name in operations.DOES if "Verify" in name or "Decrypt" in name}
    checked = {name for name, uses in operations._USES.items() if not uses.makes}
    tables = (checked, operations._NO_VERDICT, operations._NOT_JUDGED)
    assert set().union(*tables) == judges
    assert sum(map(len, tables)) == len(judges)
    assert operations._NOT_JUDGED == {"C_DecryptMessageNext", "C_VerifyMessageNext"}


class _Messages:
    """`C_MessageEncryptFinal` is right. A failed `C_Encrypt` leaves its operation active."""

    message = classic = False

    def C_MessageEncryptInit(self, *_args: Any) -> int:
        if self.message or self.classic:
            return int(ck.CKR_OPERATION_ACTIVE)
        self.message = True
        return 0

    def C_MessageEncryptFinal(self, _session: int) -> int:
        self.message = self.stays
        return 0

    def C_EncryptInit(self, *_args: Any) -> int:
        self.classic = True
        return 0

    def C_Encrypt(self, *_args: Any) -> int:
        return int(ck.CKR_GENERAL_ERROR)

    def C_SessionCancel(self, *_args: Any) -> int:
        self.message = self.classic = False
        return 0

    stays = False


@pytest.mark.parametrize("stays", [False, True])
def test_the_operation_that_stays_active(stays: bool) -> None:
    """The end of the messages is blamed only if nothing else was started after it."""
    module = _Messages()
    module.stays = stays
    raw, mech = through_the_call_layer(module), mech_simple(ck.CKM_AES_GCM)
    C.clear()
    assert start_message(raw, 1, "C_MessageEncryptInit", mech, 5) == 0
    assert end_message(raw, 1, "C_MessageEncryptFinal") == 0
    if not stays:
        raw.C_EncryptInit(1, mech.byref(), 5)
        raw.C_Encrypt(1, None, 0, None, None)
    assert start_message(raw, 1, "C_MessageEncryptInit", mech, 5) == 0
    assert [each.operation for each in C.get_records()] == ["C_MessageEncryptFinal"] * stays
