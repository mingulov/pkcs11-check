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
from typing import Any, cast

import pytest

from pkcs11_check.raw.types_std import (
    CKF_DIGEST,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
)
from pkcs11_check.testcases import test_v30_session
from pkcs11_check.testcases._probes import v30_session
from tests._skip_assert import assert_skips, assert_xfails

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
    with pytest.raises(pytest.fail.Exception, match="did not cancel"):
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
    with pytest.raises(pytest.fail.Exception, match="flags=0"):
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


def test_legs_forward_their_cancel_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125: each leg passes its flags through run_probe (kills M1)."""
    seen: dict[str, Any] = {}

    def fake_run_probe(
        probe: str,
        params: dict[str, Any],
        *,
        pin: str | None = None,
        timeout: int = 15,
        coverage: str = "session",
        interface: str | None = None,
    ) -> Any:
        seen["probe"] = probe
        seen["flags"] = params["cancel_flags"]
        return SimpleNamespace(returncode=0, stdout=seen["stdout"], stderr="")

    monkeypatch.setattr(test_v30_session, "run_probe", fake_run_probe)
    seen["stdout"] = "CANCEL:OK\nREDIGEST:OK"
    _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess(_config())
    assert seen["probe"] == "v30_session"
    assert seen["flags"] == int(CKF_DIGEST)
    seen["stdout"] = "CANCEL:OK\nREDIGEST:0x00000090"
    _SessionCancel().test_cancel_flags_zero_leaves_digest_active_subprocess(_config())
    assert seen["flags"] == 0


class _CancelFlagsRaw:
    """Fake RawPKCS11 capturing C_SessionCancel flags (fw#125 M2/M6)."""

    def __init__(self, redigest_rv: int) -> None:
        self.redigest_rv = redigest_rv
        self.cancel_flags: list[int] = []
        self._digests = 0

    def C_Initialize(self, _p: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_OpenSession(  # noqa: N802
        self, _slot: int, _flags: int, _app: Any, _notify: Any, phandle: Any
    ) -> int:
        phandle._obj.value = 7
        return int(CKR_OK)

    def C_DigestInit(self, _sh: int, _mech: Any) -> int:  # noqa: N802
        self._digests += 1
        return int(CKR_OK) if self._digests == 1 else self.redigest_rv

    def C_SessionCancel(self, _sh: int, flags: int) -> int:  # noqa: N802
        self.cancel_flags.append(int(flags))
        return int(CKR_OK)

    def C_CloseSession(self, _sh: int) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_Finalize(self, _p: Any) -> int:  # noqa: N802
        return int(CKR_OK)


def _run_probe_with_extra(
    monkeypatch: pytest.MonkeyPatch, raw: _CancelFlagsRaw, extra: dict[str, Any]
) -> str:
    monkeypatch.delenv("_P11CHECK_PIN", raising=False)
    monkeypatch.setattr(v30_session, "_negotiate_v30", lambda _ctx: raw)
    monkeypatch.setattr(v30_session, "get_slot_ids", lambda _raw: [5])
    out: list[str] = []
    monkeypatch.setattr("builtins.print", lambda *a: out.append(" ".join(map(str, a))))
    v30_session._cancel_after_digest_init(cast(Any, SimpleNamespace()), extra)
    return "\n".join(out)


def test_probe_forwards_cancel_flags_to_module(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125: the probe passes cancel_flags to C_SessionCancel (kills M2)."""
    for flags, redigest in ((int(CKF_DIGEST), int(CKR_OK)), (0, int(CKR_OPERATION_ACTIVE))):
        raw = _CancelFlagsRaw(redigest)
        out = _run_probe_with_extra(monkeypatch, raw, {"slot_index": 0, "cancel_flags": flags})
        assert raw.cancel_flags == [flags]
        assert "CANCEL:OK" in out


def test_probe_defaults_to_flags_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125: a missing cancel_flags extra means 0 (pins the default, kills M6)."""
    raw = _CancelFlagsRaw(int(CKR_OPERATION_ACTIVE))
    out = _run_probe_with_extra(monkeypatch, raw, {"slot_index": 0})
    assert raw.cancel_flags == [0]
    assert "CANCEL:OK" in out


def test_digest_flag_leg_skips_when_module_cannot_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """fw#125: CANCEL_FAILED on the digest leg skips (conformant inability)."""
    assert CKR_OPERATION_CANCEL_FAILED == 0x202
    seen: dict[str, Any] = {}
    _canned(monkeypatch, "CANCEL:0x00000202", seen)
    assert_skips(
        _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess,
        _config(),
        match="cannot cancel",
    )


def test_digest_flag_leg_xfails_on_fresh_init_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """codex #131: fresh-init DEVICE_ERROR xfails (cancel unproven, not survival)."""
    seen: dict[str, Any] = {}
    _canned(monkeypatch, "CANCEL:OK\nREDIGEST:0x00000030", seen)
    assert_xfails(
        _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess,
        _config(),
        match="unproven",
    )


def test_digest_flag_leg_fails_on_undefined_redigest_rv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """codex #131: an undefined fresh-init RV fails (return-value contract)."""
    seen: dict[str, Any] = {}
    _canned(monkeypatch, "CANCEL:OK\nREDIGEST:0x00009999", seen)
    with pytest.raises(pytest.fail.Exception, match="undefined CK_RV"):
        _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess(_config())


def test_flags_zero_leg_xfails_on_nonconformant_cancel_rv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """fw#125: flags=0 cancel RVs other than OK route through _handle_cancel_rv."""
    seen: dict[str, Any] = {}
    _canned(monkeypatch, "CANCEL:0x00000091", seen)
    assert_xfails(
        _SessionCancel().test_cancel_flags_zero_leaves_digest_active_subprocess,
        _config(),
        match="flags-0",
    )
