# ruff: noqa: N802 - the functions of a module
"""A test with wrong RSA data has one result, whatever modulus the module made.

The module here looks at the size of the number first and gives another code for it than for
bad padding, as many modules do. Two keys are at the ends of what a modulus can be.
"""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _oaep, _rsa_range
from pkcs11_check.testcases import test_rsa_oaep as oaep
from pkcs11_check.testcases import test_verify_signature as verify_signature
from pkcs11_check.testcases.ckr import test_ckr_decrypt as ckr_decrypt
from tests.test_unnamed_refusals import outcome
from tests.test_vendor_code_sites import gives, replace

NO_SKIP_OR_XFAIL = True

SMALLEST = (1 << 2047) + 1
LARGEST = (1 << 2048) - 3
PADDING = int(ck.CKR_ENCRYPTED_DATA_INVALID)
#: The faults of a module: it takes a number that is too large, or data without padding.
ACCEPTS_LARGE, ACCEPTS_ALL = "large", "all"


class Module:
    def __init__(self, modulus: int, *, range_code: int, fault: str = "") -> None:
        self.modulus, self.range_code, self.fault = modulus, range_code, fault
        self.signature = b""

    def C_DecryptInit(self, *_args: Any) -> int:
        return 0

    def _judge(self, data: bytes, bad: int) -> int:
        if self.fault == ACCEPTS_ALL:
            return 0
        if int.from_bytes(data, "big") >= self.modulus:
            return 0 if self.fault == ACCEPTS_LARGE else self.range_code
        return bad

    def C_Decrypt(self, _s: int, data: Any, size: int, _out: Any, length: Any) -> int:
        length._obj.value = 5
        return self._judge(ctypes.string_at(data, size), PADDING)

    def C_VerifySignatureInit(self, _s: int, _m: Any, _k: int, sig: Any, size: int) -> int:
        self.signature = ctypes.string_at(sig, size)
        return 0

    def C_VerifySignature(self, *_args: Any) -> int:
        return self._judge(self.signature, int(ck.CKR_SIGNATURE_INVALID))


def _run(monkeypatch: pytest.MonkeyPatch, test: Any, module: Module) -> str:
    made = iter(range(0xFC, 0, -0x15))

    def number(*_args: Any, **_more: Any) -> bytes:
        """What a key with a large modulus makes: often above the modulus of another key."""
        return bytes([next(made)]) + bytes(255)

    for place in (_oaep, oaep, verify_signature, ckr_decrypt):
        replace(
            monkeypatch,
            place,
            **{
                name: value
                for name, value in {
                    "gen_rsa_keypair_or_xfail": gives((1, 2)),
                    "gen_rsa_keypair": gives((1, 2)),
                    "destroy_quietly": gives(None),
                    "encrypt_single": number,
                    "sign_single": number,
                    "judge_valid_start": gives(None),
                    "skip_unless_mechanism_flag": gives(None),
                }.items()
                if hasattr(place, name)
            },
        )
    monkeypatch.setattr(test.__self__, "_skip_unless_available", gives(None), raising=False)
    rs = SimpleNamespace(raw=module, sh=1, has_mechanism=gives(True))
    more = (False,) if test.__self__.__class__.__module__ == ckr_decrypt.__name__ else ()
    return outcome(lambda: test(rs, *more))


def _owner(place: Any, name: str) -> Any:
    (owner,) = {each for each in vars(place).values() if name in getattr(each, "__dict__", {})}
    return getattr(owner(), name)


BELOW = [
    _owner(ckr_decrypt, "test_rsa_oaep_garbage"),
    _owner(oaep, "test_wrong_key_decrypt_fails"),
    _owner(verify_signature, "test_verify_signature_wrong_key"),
]
ABOVE = _owner(ckr_decrypt, "test_rsa_oaep_ciphertext_above_modulus")


@pytest.mark.parametrize("modulus", [SMALLEST, LARGEST], ids=["smallest", "largest"])
@pytest.mark.parametrize("range_code", [int(ck.CKR_FUNCTION_FAILED), int(ck.CKR_OK)])
@pytest.mark.parametrize("test", BELOW)
def test_only_the_padding_is_judged(
    monkeypatch: pytest.MonkeyPatch, test: Any, range_code: int, modulus: int
) -> None:
    """The answer to a number that is too large does not show in these tests."""
    assert _run(monkeypatch, test, Module(modulus, range_code=range_code)) == "pass"


@pytest.mark.parametrize("modulus", [SMALLEST, LARGEST], ids=["smallest", "largest"])
@pytest.mark.parametrize("test", BELOW)
def test_data_without_padding_are_accepted(
    monkeypatch: pytest.MonkeyPatch, test: Any, modulus: int
) -> None:
    module = Module(modulus, range_code=PADDING, fault=ACCEPTS_ALL)
    assert _run(monkeypatch, test, module) == "fail"


@pytest.mark.parametrize("modulus", [SMALLEST, LARGEST], ids=["smallest", "largest"])
@pytest.mark.parametrize(
    ("code", "fault", "wanted"),
    [
        (PADDING, "", "pass"),
        # "It may be best to treat these return values equivalently" (v3.2, section 5.1.8).
        (int(ck.CKR_ENCRYPTED_DATA_LEN_RANGE), "", "pass"),
        (int(ck.CKR_GENERAL_ERROR), "", "xfail"),
        (PADDING, ACCEPTS_LARGE, "fail"),
    ],
)
def test_a_number_above_the_modulus(
    monkeypatch: pytest.MonkeyPatch, code: int, fault: str, wanted: str, modulus: int
) -> None:
    module = Module(modulus, range_code=code, fault=fault)
    assert _run(monkeypatch, ABOVE, module) == wanted


def test_the_two_sides() -> None:
    assert int.from_bytes(_rsa_range.above_every_modulus(256), "big") > LARGEST
    lowered = _rsa_range.lower_below_every_modulus(b"\xff" * 256)
    assert int.from_bytes(lowered, "big") < SMALLEST
    assert not _rsa_range.is_below_every_modulus(SMALLEST.to_bytes(256, "big"))


def test_a_module_that_never_gives_a_smaller_number_ends() -> None:
    asked: list[int] = []

    def make(attempt: int) -> bytes:
        asked.append(attempt)
        return b"\xff" * 256

    assert _rsa_range.make_below_every_modulus(make) == b"\xff" * 256
    assert len(asked) == 40
