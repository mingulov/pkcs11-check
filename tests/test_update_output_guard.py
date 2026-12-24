"""C_EncryptUpdate and C_DecryptUpdate with a one-byte buffer: correct and faulty modules."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
)
from pkcs11_check.testcases._probes import _ffi_length_state_guards as guards
from pkcs11_check.testcases.security import test_ffi_length_boundary


class _Module:
    """A toy cipher (XOR 0xA5). ``mode`` says what the update does with a short buffer."""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.kept = b""
        self.finals = 0

    def _init(self, _sh: int, _mech: Any, _key: int) -> int:
        if self.finals and "active" in self.mode:
            return CKR_OPERATION_ACTIVE
        self.kept = b""
        return CKR_OK

    def _one_step(self, _sh: int, data: Any, size: int, out: Any, out_len: Any) -> int:
        if self.finals and self.mode == "one-step-refused":
            return CKR_FUNCTION_NOT_SUPPORTED
        if self.finals and self.mode == "one-step-error":
            return CKR_DEVICE_ERROR
        for i in range(size):
            out[i] = data[i] ^ 0xA5
        out_len._obj.value = size
        return CKR_OK

    def _update(self, _sh: int, data: Any, size: int, out: Any, out_len: Any) -> int:
        length = out_len._obj
        if out is None:
            length.value = 32
            return CKR_OK
        result = bytes(data[i] ^ 0xA5 for i in range(size))
        if self.mode == "too-small":
            length.value = 16
            return CKR_BUFFER_TOO_SMALL
        if self.mode == "refused":
            return CKR_DEVICE_ERROR
        given = 1 if self.mode in ("one-byte", "one-byte-lost") else 0
        ctypes.memmove(out, result, 17 if self.mode == "overflow" else given)
        length.value = 16 if self.mode == "long-length" else given
        self.kept = result[given:]
        if "lost" in self.mode:
            self.kept = b""
        elif self.mode == "wrong":
            self.kept = bytes(16)
        return CKR_OK

    def _final(self, _sh: int, out: Any, out_len: Any) -> int:
        self.finals += 1
        if self.mode == "final-refused":
            return CKR_DEVICE_ERROR
        ctypes.memmove(out, self.kept, len(self.kept))
        out_len._obj.value = len(self.kept)
        return CKR_OK

    C_EncryptInit = C_DecryptInit = _init
    C_Encrypt = C_Decrypt = _one_step
    C_EncryptUpdate = C_DecryptUpdate = _update
    C_EncryptFinal = C_DecryptFinal = _final


def _judge(
    mode: str, side: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> _Module:
    module = _Module(mode)
    mech = SimpleNamespace(byref=lambda: None)
    monkeypatch.setattr(guards, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(guards, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(
        guards, "probe_block_cipher", lambda _ctx: SimpleNamespace(packed=lambda: mech)
    )
    probe = getattr(guards, f"_run_{side.lower()}_update_guard")
    probe(SimpleNamespace(raw=module, sh=1), {})
    test_ffi_length_boundary.TestUpdateOutputGuard._classify_update_guard(
        capsys.readouterr().out, f"C_{side}Update", side
    )
    return module


@pytest.mark.parametrize("side", ["Encrypt", "Decrypt"])
@pytest.mark.parametrize(("mode", "finals"), [("too-small", 0), ("kept", 1), ("one-byte", 1)])
def test_correct_module_passes(
    mode: str,
    finals: int,
    side: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert _judge(mode, side, monkeypatch, capsys).finals == finals


@pytest.mark.parametrize("side", ["Encrypt", "Decrypt"])
@pytest.mark.parametrize(
    ("mode", "message"),
    [
        ("lost", "gave out 0 bytes for a block of 16: data is lost"),
        ("one-byte-lost", "gave out 1 bytes for a block of 16: data is lost"),
        ("lost-active", "data is lost"),
        ("active", "then the same C_.*Init as before returned CKR_OPERATION_ACTIVE"),
        ("one-step-error", "reports a fault of its own"),
        ("wrong", "is not the one-step result"),
        ("long-length", "reported 16 bytes in a 1-byte buffer"),
        ("final-refused", "the output is lost"),
        ("overflow", "wrote past the requested output length"),
    ],
)
def test_faulty_module_fails(
    mode: str,
    message: str,
    side: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises((AssertionError, pytest.fail.Exception), match=message):
        _judge(mode, side, monkeypatch, capsys)


@pytest.mark.parametrize("mode", ["refused", "one-step-refused"])
def test_nothing_to_compare_is_an_expected_failure(
    mode: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _judge(mode, "Encrypt", monkeypatch, capsys)
