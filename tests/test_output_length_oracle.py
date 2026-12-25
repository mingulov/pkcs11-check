"""The output length probe finds an output that is not complete, and passes one that is.

The module of these tests computes the ciphers from their definition. The lengths are small.
"""

from __future__ import annotations

import ctypes
import mmap
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_VALUE,
    CKK_AES,
    CKM_AES_CFB8,
    CKM_AES_CFB128,
    CKM_AES_CTR,
    CKM_AES_OFB,
    CKM_CHACHA20,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_OK,
    CK_C_Encrypt,
)
from pkcs11_check.testcases._probes import output_length, random_length

pytestmark = pytest.mark.skipif(
    not hasattr(mmap, "MAP_ANONYMOUS"), reason="the probe needs POSIX mmap"
)

_LENGTH = (1 << 16) + 8
_SAMPLE_AT = 1 << 12
_KEY = bytes(range(100, 132))
_MODES = {
    "ctr": CKM_AES_CTR,
    "ofb": CKM_AES_OFB,
    "cfb128": CKM_AES_CFB128,
    "cfb8": CKM_AES_CFB8,
    "chacha20": CKM_CHACHA20,
}
_ALL = [(name, encrypt) for name in _MODES for encrypt in (True, False)]


@pytest.fixture(autouse=True)
def _small(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(output_length, "OVERSIZE_WRITE_LEN", _LENGTH)
    monkeypatch.setattr(output_length, "PROBE_OFFSET", _SAMPLE_AT)
    monkeypatch.setattr(random_length, "_PROBE_OFFSET", _SAMPLE_AT)


def _output(name: str, encrypt: bool, key: bytes = _KEY) -> bytes:
    """What an input of zeros gives, from the start on."""
    iv, nonce = output_length._AES_IV, output_length._CHACHA20_NONCE
    if name == "chacha20":
        cipher: Any = Cipher(algorithms.ChaCha20(key, bytes(4) + nonce), None)
        return bytes(cipher.encryptor().update(bytes(_LENGTH)))
    if name == "ctr":
        return Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor().update(bytes(_LENGTH))
    block = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # nosec B305
    step = 1 if name == "cfb8" else 16
    made, register = bytearray(), iv
    while len(made) < _LENGTH:
        stream = block.update(register)[:step]
        made += stream
        # OFB feeds the stream back, CFB the ciphertext: the output, or the zeros of the input.
        register = register[step:] + (stream if encrypt or name == "ofb" else bytes(step))
    return bytes(made[:_LENGTH])


def _run(
    name: str, encrypt: bool, written: bytes, capsys: pytest.CaptureFixture[str], **say: Any
) -> dict[str, str]:
    """Let the module write ``written``; returns the lines of the probe."""

    def operate(_sh: int, _data: Any, size: int, output: Any, told: Any) -> int:
        assert size == told[0] == _LENGTH
        ctypes.memmove(output, written, len(written))
        return int(CKR_OK)

    typed = CK_C_Encrypt(operate)
    raw = SimpleNamespace(Init=lambda *_args: CKR_OK, C_Encrypt=typed, C_Decrypt=typed)
    if name == "chacha20":
        mech, _refs = output_length._make_chacha20_mech()
    elif name == "ctr":
        mech, _refs = output_length._make_aes_ctr_mech()
    else:
        mech, _refs = output_length._make_aes_iv16_mech(_MODES[name])
    op_fn = "C_Encrypt" if encrypt else "C_Decrypt"
    value = say.get("value", _KEY)
    output_length._run_oracle(raw, 1, init_fn="Init", op_fn=op_fn, mech=mech, key=2, value=value)
    return dict(line.split(":", 1) for line in capsys.readouterr().out.splitlines())


@pytest.mark.parametrize(("name", "encrypt"), _ALL)
def test_a_whole_output_is_right(
    name: str, encrypt: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    chained = name == "ofb" or (encrypt and name in ("cfb128", "cfb8"))
    whole = _output(name, encrypt)

    said = _run(name, encrypt, whole, capsys)
    assert said["UNDERFILL"] == "0"
    assert said["END"].split()[0] == ("follows" if chained else "right")
    assert int(said["OUT_LEN"], 0) == _LENGTH

    said = _run(name, encrypt, whole, capsys, value=None)
    assert (said["UNDERFILL"], said["END"].split()[0]) == ("0", "written")


_FAULTS = {
    "length cut to 32 bits": (lambda out: out[:8], "1", "unwritten"),
    "stops after some data": (lambda out: out[: _SAMPLE_AT * 2], "0", "unwritten"),
    "last 8 bytes missing": (lambda out: out[:-8], "0", "unwritten"),
    "a wrong byte near the end": (
        lambda out: out[:-3] + bytes([out[-3] ^ 1]) + out[-2:],
        "0",
        "wrong",
    ),
    "a wrong block at the end": (lambda out: out[:-24] + b"\x01" * 24, "0", "wrong"),
}


@pytest.mark.parametrize("fault", _FAULTS)
@pytest.mark.parametrize(("name", "encrypt"), _ALL)
def test_an_output_that_is_not_complete_is_found(
    name: str, encrypt: bool, fault: str, capsys: pytest.CaptureFixture[str]
) -> None:
    spoil, underfill, state = _FAULTS[fault]
    said = _run(name, encrypt, spoil(_output(name, encrypt)), capsys)
    assert (said["UNDERFILL"], said["END"].split()[0]) == (underfill, state)


@pytest.mark.parametrize(("name", "encrypt"), _ALL)
@pytest.mark.parametrize("fault", list(_FAULTS)[:3])
def test_a_missing_end_is_found_without_the_value_of_the_key(
    name: str, encrypt: bool, fault: str, capsys: pytest.CaptureFixture[str]
) -> None:
    spoil, underfill, state = _FAULTS[fault]
    said = _run(name, encrypt, spoil(_output(name, encrypt)), capsys, value=None)
    assert (said["UNDERFILL"], said["END"].split()[0]) == (underfill, state)


@pytest.mark.parametrize("name", ["ctr", "chacha20"])
def test_a_gap_in_the_middle_is_found_where_the_place_can_be_computed(
    name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    whole = _output(name, True)
    said = _run(name, True, whole[:4096] + whole[: _LENGTH - 4096], capsys)
    assert said["END"].split()[0] == "wrong"


def test_zeros_are_not_an_output_but_for_one_mode(capsys: pytest.CaptureFixture[str]) -> None:
    """AES-CFB8 decrypts zeros to zeros with one key in 256: that module is right."""
    said = _run("ctr", True, bytes(_LENGTH), capsys, value=None)
    assert (said["UNDERFILL"], said["END"].split()[0]) == ("1", "unwritten")

    keys = (number.to_bytes(32, "big") for number in range(1 << 16))
    key = next(each for each in keys if _first_byte(each) == 0)
    whole = _output("cfb8", False, key)
    assert whole[16:] == bytes(_LENGTH - 16)
    said = _run("cfb8", False, whole, capsys, value=key)
    assert (said["UNDERFILL"], said["END"].split()[0]) == ("0", "right")
    said = _run("cfb8", False, whole, capsys, value=None)
    assert (said["UNDERFILL"], said["END"].split()[0]) == ("0", "written")


def _first_byte(key: bytes) -> int:
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(bytes(16))[0]  # nosec B305


# --- the value of the key -------------------------------------------------------------------


class _Keys:
    """Stands in for the recipes: ``refuses`` names the requests that fail, with their code."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, **refuses: int) -> None:
        self.refuses, self.asked = refuses, []
        for name in ("gen_aes_key", "import_secret_key", "told_attribute", "destroy_quietly"):
            monkeypatch.setattr(output_length, name, getattr(self, name))

    def _answer(self, what: str, function: str, given: Any) -> Any:
        self.asked.append(what)
        expect_rv(self.refuses.get(what, int(CKR_OK)), CKR_OK, operation=function)
        return given

    def gen_aes_key(self, _raw: Any, _sh: int, _bits: int, **kwargs: Any) -> Any:
        readable = CKA_EXTRACTABLE in (kwargs.get("attrs") or {})
        return self._answer("readable" if readable else "plain", "C_GenerateKey", 5)

    def import_secret_key(self, *_args: Any, **_kwargs: Any) -> Any:
        return self._answer("imported", "C_CreateObject", 6)

    def told_attribute(self, _raw: Any, _sh: int, _key: int, attribute: int) -> Any:
        assert attribute == CKA_VALUE
        return None if "kept" in self.refuses else _KEY

    def destroy_quietly(self, _raw: Any, _sh: int, key: int) -> None:
        self.asked.append(f"destroyed {key}")


_NO = int(CKR_ATTRIBUTE_VALUE_INVALID)


@pytest.mark.parametrize(
    ("refuses", "asked", "found"),
    [
        ({}, ["readable"], (5, _KEY)),
        ({"readable": _NO}, ["readable", "imported"], (6, bytes(range(32)))),
        ({"kept": 0}, ["readable", "destroyed 5", "imported"], (6, bytes(range(32)))),
        ({"readable": _NO, "imported": _NO}, ["readable", "imported", "plain"], (5, None)),
    ],
    ids=["readable", "imported", "kept", "plain"],
)
def test_the_value_of_the_key_is_known_where_the_module_allows_it(
    monkeypatch: pytest.MonkeyPatch,
    refuses: dict[str, int],
    asked: list[str],
    found: tuple[int, bytes | None],
) -> None:
    keys = _Keys(monkeypatch, **refuses)
    assert output_length._setup_key(None, 1, CKK_AES) == found
    assert keys.asked == asked


def test_a_module_without_a_key_ends_the_setup_as_before(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _Keys(monkeypatch, readable=_NO, imported=_NO, plain=_NO)
    with pytest.raises(output_length._SetupXfailError):
        output_length._setup_key(None, 1, CKK_AES)
    assert "SETUP_XFAIL:AES key generation rejected" in capsys.readouterr().out


def test_a_device_error_of_the_import_is_not_passed_over(monkeypatch: pytest.MonkeyPatch) -> None:
    keys = _Keys(monkeypatch, readable=_NO, imported=int(CKR_DEVICE_ERROR))
    with pytest.raises(CkrAssertionError):
        output_length._setup_key(None, 1, CKK_AES)
    assert keys.asked == ["readable", "imported"]


# --- random data ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("written", "underfill"),
    [
        (b"\x5a" * _LENGTH, 0),
        (b"\x5a" * 8, 1),
        (b"\x5a" * (_LENGTH - 8), 1),
        (b"\x5a" * (_LENGTH - 8) + bytes(8), 1),
    ],
    ids=["all", "length cut to 32 bits", "last 8 bytes missing", "last 8 bytes zero"],
)
def test_random_data_have_to_be_there_up_to_the_end(
    capsys: pytest.CaptureFixture[str], written: bytes, underfill: int
) -> None:
    def generate(_sh: int, output: Any, _length: int) -> int:
        ctypes.memmove(output, written, len(written))
        return int(CKR_OK)

    ctx: Any = SimpleNamespace(raw=SimpleNamespace(C_GenerateRandom=generate), sh=1)
    random_length._run_generate_random(ctx, {"length": _LENGTH})
    assert f"UNDERFILL:{underfill}" in capsys.readouterr().out
