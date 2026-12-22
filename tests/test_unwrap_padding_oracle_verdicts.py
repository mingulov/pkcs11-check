"""The unwrap padding test must see a leak, and must not blame a module without one."""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

import ctypes
import hashlib
import secrets
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from pkcs11_check.classification import get_records
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_MODULUS,
    CKR_DATA_INVALID,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases.security import test_unwrap_padding_oracle as subject

NO_SKIP_OR_XFAIL = True

_KEY = rsa.generate_private_key(65537, 2048).private_numbers()
_N, _E = _KEY.public_numbers.n, _KEY.public_numbers.e
_BAD = int(CKR_WRAPPED_KEY_INVALID)
_OTHERS = (
    CKR_DATA_INVALID,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_WRAPPED_KEY_LEN_RANGE,
)


class _Module:
    """Unwraps with a real RSA key; ``behaviour`` names what it does with a bad block."""

    def __init__(self, behaviour: str) -> None:
        self.behaviour = behaviour
        self.calls = 0
        self.objects: dict[int, bytes] = {}
        self.handles = 100

    def C_UnwrapKey(self, _session: Any, *args: Any) -> int:
        _mech, key, wrapped, size, _attrs, _count, out = args
        assert key == 2
        self.calls += 1
        number = int.from_bytes(bytes(wrapped[:size]), "big")
        first, second = pow(number, _KEY.dmp1, _KEY.p), pow(number, _KEY.dmq1, _KEY.q)
        number = second + _KEY.q * (_KEY.iqmp * (first - second) % _KEY.p)
        rv, value = self._open(number.to_bytes(256, "big"))
        if rv == CKR_OK:
            self.handles += 1
            self.objects[self.handles] = value
            out._obj.value = self.handles
        return rv

    def _open(self, block: bytes) -> tuple[int, bytes]:
        padding, separator, value = block[2:].partition(b"\x00")
        prefix = block[:2] == b"\x00\x02"
        good = prefix and bool(separator) and len(padding) >= 8
        if self.behaviour == "refuses all" or (
            self.behaviour == "breaks" and self.calls > 2 * subject._SAMPLES + 3
        ):
            return int(CKR_DEVICE_ERROR), b""
        if good:
            return int(CKR_OK), bytes(31) if self.behaviour == "wrong key" else value
        return self._bad(block, prefix, value)

    def _bad(self, block: bytes, prefix: bool, value: bytes) -> tuple[int, bytes]:
        random = hashlib.shake_256(block)
        chance = random.digest(1)[0]
        match self.behaviour:
            case "tells the prefix":
                return (int(CKR_ENCRYPTED_DATA_INVALID) if prefix else _BAD), b""
            case "tells the prefix, not always":
                unsure = chance < 40
                return (int(CKR_DATA_INVALID) if prefix and not unsure else _BAD), b""
            case "many codes for the prefix" if prefix:
                return int(_OTHERS[chance % len(_OTHERS)]), b""
            case "implicit for the prefix only":
                return (int(CKR_OK), random.digest(32)) if prefix else (_BAD, b"")
            case "short padding is good" if prefix and value:
                return int(CKR_OK), value
            case "no separator is good" if prefix:
                return int(CKR_OK), block[10:]
            case "implicit":
                return int(CKR_OK), random.digest(16 + chance)
            case "implicit, refuses some keys":
                if chance < 12:
                    return int(CKR_WRAPPED_KEY_LEN_RANGE), b""
                return int(CKR_OK), random.digest(16 + chance)
            case "implicit, short keys":
                return int(CKR_OK), random.digest(chance % 24)
            case "accepts a few" if chance < 80:
                return int(CKR_OK), random.digest(32)
            case "always the same key":
                return int(CKR_OK), bytes(16)
            case "undefined code":
                return 0x7777, b""
            case "other code for short padding" if prefix and value:
                return int(CKR_WRAPPED_KEY_LEN_RANGE), b""
            case "two codes at random":
                return int(secrets.choice((CKR_FUNCTION_FAILED, CKR_DATA_INVALID))), b""
            case "starts up" if self.calls == 2:
                return int(CKR_FUNCTION_FAILED), b""
        return _BAD, b""

    def C_DestroyObject(self, _session: Any, handle: Any) -> int:
        self.objects.pop(int(handle), None)
        return int(CKR_OK)


def _run(monkeypatch: pytest.MonkeyPatch, behaviour: str, *, readable: bool = True) -> _Module:
    module = _Module(behaviour)

    def read(_raw: Any, _session: Any, handle: int, attrs: list[Any]) -> dict[Any, Any]:
        if CKA_MODULUS in attrs:
            return {}
        return {attrs[0]: module.objects[handle]} if readable else {}

    monkeypatch.setattr(subject, "gen_rsa_keypair_or_xfail", lambda *_args, **_options: (1, 2))
    monkeypatch.setattr(
        subject, "_read_rsa_public_numbers_or_xfail", lambda *_args, **_options: (_N, _E, 256)
    )
    monkeypatch.setattr(subject, "read_attributes", read)
    session: Any = SimpleNamespace(raw=module, sh=1, has_mechanism_flag=lambda *_args: True)
    try:
        subject.test_unwrap_does_not_tell_how_the_padding_is_bad(session)
    finally:
        assert not module.objects  # Every key that it made is gone again.
    assert module.calls == 2 * subject._SAMPLES + 4
    return module


@pytest.mark.parametrize(
    "behaviour",
    ["same code", "implicit", "implicit, refuses some keys", "implicit, short keys"],
)
def test_a_module_without_a_leak_passes(monkeypatch: pytest.MonkeyPatch, behaviour: str) -> None:
    for _ in range(3):
        _run(monkeypatch, behaviour)


@pytest.mark.parametrize(
    ("behaviour", "reason", "kind"),
    [
        ("tells the prefix", "oracle", "crypto"),
        ("tells the prefix, not always", "oracle", "crypto"),
        ("many codes for the prefix", "oracle", "crypto"),
        ("implicit for the prefix only", "oracle", "crypto"),
        ("short padding is good", "accepted_invalid", "crypto"),
        ("no separator is good", "accepted_invalid", "crypto"),
        ("wrong key", "wrong_result", "crypto"),
        ("undefined code", "self_contradiction", "metadata"),
    ],
)
def test_a_leak_or_a_wrong_key_fails(
    monkeypatch: pytest.MonkeyPatch, behaviour: str, reason: str, kind: str
) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, behaviour)
    record = get_records()[-1]
    assert (record.reason, record.kind) == (reason, kind)
    assert (record.operation, record.mechanism) == ("C_UnwrapKey", "CKM_RSA_PKCS")


@pytest.mark.parametrize(
    ("behaviour", "reason", "text"),
    [
        ("refuses all", "not_operational", "before the bad ones was refused"),
        ("breaks", "not_operational", "after the bad ones was refused"),
        ("always the same key", "honest_deviation", "nor visibly an unrelated key"),
        ("accepts a few", "honest_deviation", "nor visibly an unrelated key"),
        ("other code for short padding", "honest_deviation", "only the padding was too short"),
        ("starts up", "honest_deviation", "differ a little"),
    ],
)
def test_what_proves_nothing_is_recorded(
    monkeypatch: pytest.MonkeyPatch, behaviour: str, reason: str, text: str
) -> None:
    with pytest.raises(pytest.xfail.Exception, match=text):
        _run(monkeypatch, behaviour)
    assert get_records()[-1].reason == reason


def test_keys_that_cannot_be_read_prove_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception, match="nor visibly"):
        _run(monkeypatch, "implicit", readable=False)


def test_codes_at_random_are_no_oracle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both categories get both codes, so the code says nothing about the block."""
    _run(monkeypatch, "two codes at random")


def test_nothing_forces_a_length_on_the_new_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """With a length, a module refuses a correct block for a reason that is no leak."""
    sizes: list[tuple[int, int]] = []
    real = _Module.C_UnwrapKey

    def unwrap(self: _Module, session: Any, *args: Any) -> int:
        attrs, count = args[4], args[5]
        sizes.extend((int(attrs[i].type), int(attrs[i].ulValueLen)) for i in range(count))
        return real(self, session, *args)

    monkeypatch.setattr(_Module, "C_UnwrapKey", unwrap)
    _run(monkeypatch, "same code")
    assert {kind for kind, _size in sizes} == {0x000, 0x001, 0x100, 0x103, 0x162}
    assert {size for _kind, size in sizes} == {1, ctypes.sizeof(CK_ULONG)}
