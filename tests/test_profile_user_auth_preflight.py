"""Strict auth preflight ownership on inert callbacks; no dynamic library is loaded."""

# The Python double deliberately presents the native ABI spellings.
# ruff: noqa: N802

from pathlib import Path

import pytest

from pkcs11_check.core.doctor_probe import probe_login
from pkcs11_check.raw import bootstrap
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11


class _Fake:
    def __init__(
        self, *, initialized=ck.CKR_OK, login=ck.CKR_OK, public_after_login=False, cleanup=ck.CKR_OK
    ):
        self.calls = []
        self.initialized = initialized
        self.login = login
        self.public_after_login = public_after_login
        self.cleanup = cleanup

    def C_Initialize(self, _reserved):
        self.calls.append("initialize")
        return self.initialized

    def C_OpenSession(self, slot, flags, _app, _notify, session):
        assert slot == 44 and flags == ck.CKF_SERIAL_SESSION
        self.calls.append("open")
        session._obj.value = 11
        return ck.CKR_OK

    def C_GetSessionInfo(self, sh, info):
        assert sh == 11
        self.calls.append("info")
        state = (
            ck.CKS_RO_USER_FUNCTIONS
            if "login" in self.calls and not self.public_after_login
            else ck.CKS_RO_PUBLIC_SESSION
        )
        info._obj.slotID = 44
        info._obj.flags = ck.CKF_SERIAL_SESSION
        info._obj.state = state
        return ck.CKR_OK

    def C_Login(self, sh, user_type, _pin, _length):
        assert sh == 11 and user_type == ck.CKU_USER
        self.calls.append("login")
        return self.login

    def C_Logout(self, sh):
        assert sh == 11
        self.calls.append("logout")
        return self.cleanup

    def C_CloseSession(self, sh):
        assert sh == 11
        self.calls.append("close")
        return self.cleanup

    def C_Finalize(self, _reserved):
        self.calls.append("finalize")
        return ck.CKR_OK


@pytest.mark.parametrize(
    ("case", "status", "calls"),
    [
        (
            {"initialized": ck.CKR_CRYPTOKI_ALREADY_INITIALIZED},
            "error",
            ["initialize"],
        ),
        (
            {"login": ck.CKR_PIN_INCORRECT, "cleanup": ck.CKR_GENERAL_ERROR},
            "pin_incorrect",
            ["initialize", "open", "info", "login", "close", "finalize"],
        ),
        (
            {"public_after_login": True},
            "error",
            ["initialize", "open", "info", "login", "info", "logout", "close", "finalize"],
        ),
        (
            {"cleanup": ck.CKR_GENERAL_ERROR},
            "error",
            ["initialize", "open", "info", "login", "info", "logout", "close", "finalize"],
        ),
    ],
)
def test_strict_profile_preflight_preserves_auth_ownership_and_cleanup(
    monkeypatch, case, status, calls
):
    raw = _Fake(**case)
    monkeypatch.setattr(bootstrap, "get_slot_ids", lambda *_a, **_kw: [44])
    monkeypatch.setattr(RawPKCS11, "from_lib", lambda *_a, **_kw: raw)
    probe = probe_login(Path("nonexistent-inert"), "2.40", 0, b"fixture", fresh_public_session=True)
    assert probe.status == status
    assert raw.calls == calls
    assert "fixture" not in probe.detail


def test_a_failed_login_says_what_to_check(monkeypatch):
    raw = _Fake(login=ck.CKR_FUNCTION_FAILED)
    monkeypatch.setattr(bootstrap, "get_slot_ids", lambda *_a, **_kw: [44])
    monkeypatch.setattr(RawPKCS11, "from_lib", lambda *_a, **_kw: raw)
    probe = probe_login(Path("nonexistent-inert"), "2.40", 0, b"fixture", fresh_public_session=True)
    assert probe.status == "error"
    assert "CKR_FUNCTION_FAILED" in probe.detail and "the PIN may be wrong" in probe.detail
