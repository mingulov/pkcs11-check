"""C_SessionCancel legs assert the flags=0 no-op and the digest-flag cancel (fw#125).

PKCS#11 v3.0 Sec. 5.6.5: ``flags`` selects CK_MECHANISM_INFO operation bits to
cancel; with no flags set the session state is not modified and CKR_OK is
returned. The old single test called with flags=0 yet required a fresh
DigestInit afterwards -- spec-impossible, failing conformant modules
(kryoptic: ``CANCEL:OK`` + ``REDIGEST:0x00000090``). The split legs pin the
stdout-to-verdict mapping with canned probe output (no live module).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKF_DIGEST, CKR_OPERATION_ACTIVE
from pkcs11_check.testcases import test_v30_session

_SessionCancel = test_v30_session.TestSessionCancel


def _config() -> Any:
    return SimpleNamespace(module="/tmp/fake-module.so", pin=None, slot=None, interface="auto")


def _canned(monkeypatch: pytest.MonkeyPatch, stdout: str, seen: dict[str, Any]) -> None:
    def fake_run(p11_config: Any, *, cancel_flags: int) -> tuple[int, str, str]:
        seen["flags"] = cancel_flags
        return 0, stdout, ""

    monkeypatch.setattr(test_v30_session, "_run_cancel_after_digest_probe", fake_run)


def test_digest_flag_leg_cancels_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125 leg 1: CKF_DIGEST cancel is requested and a fresh DigestInit passes."""
    seen: dict[str, Any] = {}
    _canned(monkeypatch, "CANCEL:OK\nREDIGEST:OK", seen)
    _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess(_config())
    assert seen["flags"] == int(CKF_DIGEST)


def test_digest_flag_leg_reports_ignored_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125 leg 1: cancel OK but digest still active means the flag was ignored."""
    seen: dict[str, Any] = {}
    _canned(monkeypatch, "CANCEL:OK\nREDIGEST:0x00000090", seen)
    with pytest.raises(AssertionError, match="did not cancel"):
        _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess(_config())


def test_flags_zero_leg_leaves_digest_active(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125 leg 2: flags=0 cancel is requested and the digest stays active."""
    seen: dict[str, Any] = {}
    _canned(monkeypatch, "CANCEL:OK\nREDIGEST:0x00000090", seen)
    _SessionCancel().test_cancel_flags_zero_leaves_digest_active_subprocess(_config())
    assert seen["flags"] == 0
    assert CKR_OPERATION_ACTIVE == 0x90


def test_flags_zero_leg_reports_cancel_on_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125 leg 2: a fresh DigestInit after flags=0 means state was modified."""
    seen: dict[str, Any] = {}
    _canned(monkeypatch, "CANCEL:OK\nREDIGEST:OK", seen)
    with pytest.raises(AssertionError, match="flags=0"):
        _SessionCancel().test_cancel_flags_zero_leaves_digest_active_subprocess(_config())


def test_cancel_legs_skip_when_digest_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125: both legs skip (not fail) when the probe cannot start a digest."""
    for method in (
        _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess,
        _SessionCancel().test_cancel_flags_zero_leaves_digest_active_subprocess,
    ):
        seen: dict[str, Any] = {}
        _canned(monkeypatch, "SKIP:C_DigestInit=0x00000070", seen)
        with pytest.raises(pytest.skip.Exception):
            method(_config())
