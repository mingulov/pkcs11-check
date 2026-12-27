"""The probe of CKM_AES_KEY_WRAP_PAD tells its parent about every clean refusal of the start."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._probes import aes_keywrap_pad as probe
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal


def _start(monkeypatch: pytest.MonkeyPatch, answer: int) -> None:
    table = ctypes.create_string_buffer(8192)
    raw = RawPKCS11(funclist_ptr=ctypes.addressof(table))
    raw._funcs["C_EncryptInit"] = lambda *_a: int(answer)
    monkeypatch.setattr(probe, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(probe, "destroy_quietly", lambda *_a: None)
    ctx: Any = SimpleNamespace(raw=raw, sh=1)
    probe._main(ctx, {})


@pytest.mark.parametrize("answer", [ck.CKR_MECHANISM_PARAM_INVALID, ck.CKR_KEY_SIZE_RANGE])
def test_a_refusal_that_the_probe_does_not_know_is_told(
    monkeypatch: pytest.MonkeyPatch, answer: int
) -> None:
    with pytest.raises(CkrAssertionError) as refused:
        _start(monkeypatch, answer)
    assert is_clean_refusal(refused.value)
    assert refused.value.called == "C_EncryptInit"
    assert refused.value.mechanism == ck.CKM_AES_KEY_WRAP_PAD


def test_a_known_refusal_is_a_setup_that_failed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _start(monkeypatch, ck.CKR_MECHANISM_INVALID)
    assert "SETUP_XFAIL:C_EncryptInit(CKM_AES_KEY_WRAP_PAD) rejected" in capsys.readouterr().out


def test_an_undefined_answer_is_no_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(CkrAssertionError) as refused:
        _start(monkeypatch, 0x7ABC)
    assert not is_clean_refusal(refused.value)
