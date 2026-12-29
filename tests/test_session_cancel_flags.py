"""C_SessionCancel legs assert the flags=0 no-op and the digest-flag cancel (fw#125).

PKCS#11 v3.0 Sec. 5.6.5: ``flags`` selects CK_MECHANISM_INFO operation bits to
cancel; with no flags set the session state is not modified and CKR_OK is
returned. The verdict comes from the digest itself: it goes on, or it is gone. A
second C_DigestInit proves neither, because a module may let it replace an active
digest. The stand-in module at the top runs through the real probe and the real
judgement; the canned probe output below pins single markers.
"""

from __future__ import annotations

import ctypes
import hashlib
from types import SimpleNamespace
from typing import Any, cast

import pytest

from pkcs11_check.raw.types_std import (
    CKF_DIGEST,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import test_v30_session
from pkcs11_check.testcases._probes import v30_session
from tests._skip_assert import assert_skips, assert_xfails
from tests.test_unnamed_refusals import outcome

_SessionCancel = test_v30_session.TestSessionCancel


def _config() -> Any:
    return SimpleNamespace(module="/tmp/fake-module.so", pin=None, slot=None, interface="auto")


def _canned(monkeypatch: pytest.MonkeyPatch, stdout: str, seen: dict[str, Any]) -> None:
    def fake_run(p11_config: Any, *, cancel_flags: int) -> tuple[int, str, str]:
        seen["flags"] = cancel_flags
        return 0, stdout, ""

    monkeypatch.setattr(test_v30_session, "_run_cancel_after_digest_probe", fake_run)


def test_digest_flag_leg_reports_ignored_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125 leg 1: cancel OK but digest still active means the flag was ignored."""
    seen: dict[str, Any] = {}
    _canned(monkeypatch, "CANCEL:OK\nUPDATE:0x00000091\nREDIGEST:0x00000090", seen)
    with pytest.raises(pytest.fail.Exception, match="did not cancel"):
        _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess(_config())


def test_cancel_legs_skip_when_digest_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125: both legs skip (not fail) when the probe cannot start a digest."""
    for method in (
        _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess,
        _SessionCancel().test_cancel_flags_zero_leaves_digest_active_subprocess,
    ):
        seen: dict[str, Any] = {}
        _canned(monkeypatch, "INIT:0x00000070", seen)
        with pytest.raises(pytest.skip.Exception):
            method(_config())


@pytest.mark.parametrize(
    ("code", "expected"), [("0x00000030", "xfail"), ("0x00123456", "fail")], ids=["device", "none"]
)
def test_a_digest_that_does_not_start_is_no_missing_digest(
    monkeypatch: pytest.MonkeyPatch, code: str, expected: str
) -> None:
    for method in (
        _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess,
        _SessionCancel().test_cancel_flags_zero_leaves_digest_active_subprocess,
    ):
        _canned(monkeypatch, f"INIT:{code}", {})
        assert outcome(lambda method=method: method(_config())) == expected  # type: ignore[misc]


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
    seen["stdout"] = "CANCEL:OK\nUPDATE:0x00000091\nREDIGEST:OK\nMORE:OK\nFINAL:OK\nRESULT:RIGHT"
    _SessionCancel().test_cancel_digest_flag_after_digest_init_subprocess(_config())
    assert seen["probe"] == "v30_session"
    assert seen["flags"] == int(CKF_DIGEST)
    seen["stdout"] = "CANCEL:OK\nUPDATE:OK\nFINAL:OK\nRESULT:RIGHT"
    _SessionCancel().test_cancel_flags_zero_leaves_digest_active_subprocess(_config())
    assert seen["flags"] == 0


class _DigestModule:
    """A stand-in module with a real SHA-256 digest and one chosen way to cancel it.

    ``fault`` is what C_SessionCancel does wrong. ``init_replaces``: a C_DigestInit replaces an
    active digest instead of CKR_OPERATION_ACTIVE.
    """

    def __init__(self, fault: str = "", *, init_replaces: bool = False) -> None:
        self.fault = fault
        self.init_replaces = init_replaces
        self.cancel_flags: list[int] = []
        self.calls: list[str] = []
        self._data: dict[int, bytes | None] = {}

    def C_Initialize(self, _p: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_OpenSession(  # noqa: N802
        self, _slot: int, _flags: int, _app: Any, _notify: Any, phandle: Any
    ) -> int:
        self.calls.append("open")
        phandle._obj.value = len(self._data) + 7
        self._data[phandle._obj.value] = None
        return int(CKR_OK)

    def C_DigestInit(self, sh: int, _mech: Any) -> int:  # noqa: N802
        self.calls.append("init")
        if self._data[sh] is not None and not self.init_replaces:
            return int(CKR_OPERATION_ACTIVE)
        self._data[sh] = getattr(self, "_left", b"")
        return int(CKR_OK)

    def C_DigestUpdate(self, sh: int, data: Any, length: int) -> int:  # noqa: N802
        self.calls.append("update")
        active = self._data[sh]
        if active is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self._data[sh] = active + bytes(data[:length])
        return int(CKR_OK)

    def C_DigestFinal(self, sh: int, out: Any, out_len: Any) -> int:  # noqa: N802
        self.calls.append("final")
        active = self._data[sh]
        if active is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self._data[sh] = None
        extra = b"!" if self.fault == "digest-always-wrong" else b""
        ctypes.memmove(out, hashlib.sha256(active + extra).digest(), 32)
        out_len._obj.value = 32
        return int(CKR_OK)

    def C_SessionCancel(self, sh: int, flags: int) -> int:  # noqa: N802
        self.cancel_flags.append(int(flags))
        cancels = bool(flags & CKF_DIGEST)
        if self.fault == "ignores-the-flag":
            cancels = False
        elif self.fault == "always-ends-the-digest":
            cancels = True
        elif self.fault == "drops-the-data":
            self._data[sh] = b""
        elif self.fault == "keeps-the-data":
            self._left = self._data[sh]
        if cancels:
            self._data[sh] = None
        return int(CKR_OK)

    def C_CloseSession(self, sh: int) -> int:  # noqa: N802
        del self._data[sh]
        return int(CKR_OK)

    def C_Finalize(self, _p: Any) -> int:  # noqa: N802
        return int(CKR_OK)


def _run_probe_with_extra(
    monkeypatch: pytest.MonkeyPatch, raw: _DigestModule, extra: dict[str, Any]
) -> str:
    monkeypatch.delenv("_P11CHECK_PIN", raising=False)
    monkeypatch.setattr(v30_session, "_negotiate_v30", lambda _ctx: raw)
    monkeypatch.setattr(v30_session, "get_slot_ids", lambda _raw: [5])
    out: list[str] = []
    monkeypatch.setattr("builtins.print", lambda *a: out.append(" ".join(map(str, a))))
    v30_session._cancel_after_digest_init(cast(Any, SimpleNamespace()), extra)
    return "\n".join(out)


_ZERO = "test_cancel_flags_zero_leaves_digest_active_subprocess"
_DIGEST = "test_cancel_digest_flag_after_digest_init_subprocess"


def _judge(monkeypatch: pytest.MonkeyPatch, raw: _DigestModule, leg: str) -> None:
    """Run the real probe on the stand-in and the real judgement on what it printed."""

    def run(_config: Any, *, cancel_flags: int) -> tuple[int, str, str]:
        with monkeypatch.context() as patch:
            extra = {"slot_index": 0, "cancel_flags": cancel_flags}
            return 0, _run_probe_with_extra(patch, raw, extra), ""

    monkeypatch.setattr(test_v30_session, "_run_cancel_after_digest_probe", run)
    getattr(_SessionCancel(), leg)(_config())


@pytest.mark.parametrize("init_replaces", [False, True])
@pytest.mark.parametrize(("leg", "flags"), [(_ZERO, 0), (_DIGEST, int(CKF_DIGEST))])
def test_a_right_module_passes(
    monkeypatch: pytest.MonkeyPatch, leg: str, flags: int, init_replaces: bool
) -> None:
    """Also one whose C_DigestInit replaces an active digest. No control is needed."""
    raw = _DigestModule(init_replaces=init_replaces)
    _judge(monkeypatch, raw, leg)
    assert raw.cancel_flags == [flags]
    assert raw.calls.count("open") == 1


@pytest.mark.parametrize("init_replaces", [False, True])
@pytest.mark.parametrize(
    ("leg", "fault"),
    [
        (_ZERO, "always-ends-the-digest"),
        (_ZERO, "drops-the-data"),
        (_DIGEST, "ignores-the-flag"),
        (_DIGEST, "keeps-the-data"),
    ],
)
def test_a_wrong_cancel_is_found(
    monkeypatch: pytest.MonkeyPatch, leg: str, fault: str, init_replaces: bool
) -> None:
    """Whatever the module does with a second C_DigestInit."""
    raw = _DigestModule(fault, init_replaces=init_replaces)
    if fault == "keeps-the-data":
        # The control runs on the same module, which has to be right without a cancel.
        close = raw.C_CloseSession
        monkeypatch.setattr(
            raw, "C_CloseSession", lambda sh: (setattr(raw, "_left", b""), close(sh))[1]
        )
    with pytest.raises(pytest.fail.Exception, match="C_SessionCancel"):
        _judge(monkeypatch, raw, leg)


@pytest.mark.parametrize("leg", [_ZERO, _DIGEST])
def test_a_digest_that_is_never_right_does_not_blame_the_cancel(
    monkeypatch: pytest.MonkeyPatch, leg: str
) -> None:
    raw = _DigestModule("digest-always-wrong")
    with pytest.raises(pytest.xfail.Exception, match="without a cancel either"):
        _judge(monkeypatch, raw, leg)
    assert raw.calls.count("open") == 2


def test_probe_defaults_to_flags_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """fw#125: a missing cancel_flags extra means 0 (pins the default, kills M6)."""
    raw = _DigestModule()
    out = _run_probe_with_extra(monkeypatch, raw, {"slot_index": 0})
    assert raw.cancel_flags == [0]
    assert out.splitlines() == ["CANCEL:OK", "UPDATE:OK", "FINAL:OK", "RESULT:RIGHT"]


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
    _canned(monkeypatch, "CANCEL:OK\nUPDATE:0x00000091\nREDIGEST:0x00000030", seen)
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
    _canned(monkeypatch, "CANCEL:OK\nUPDATE:0x00000091\nREDIGEST:0x00009999", seen)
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


def test_a_module_error_during_the_digest_is_no_proof_against_the_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CKR_DEVICE_ERROR says nothing about the cancel: an expected failure, no accusation."""
    _canned(monkeypatch, "CANCEL:OK\nUPDATE:0x00000030\nRESULT:WRONG\nCONTROL:RIGHT", seen := {})
    assert_xfails(getattr(_SessionCancel(), _ZERO), _config(), match="flags=0")
    assert seen["flags"] == 0


def test_a_digest_that_cannot_take_data_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first C_DigestUpdate fails: no cancel was tried, and that is no pass."""
    _canned(monkeypatch, "BEFORE:0x00000054", {})
    assert_xfails(getattr(_SessionCancel(), _ZERO), _config(), match="before C_SessionCancel")


@pytest.mark.parametrize("right", [True, False])
def test_the_digest_after_a_cancel_has_to_be_right(
    monkeypatch: pytest.MonkeyPatch, right: bool
) -> None:
    """32 bytes are not enough: the value has to be the hash of the data."""
    raw = SimpleNamespace(
        available_function_names=lambda: {"C_SessionCancel"},
        C_SessionCancel=lambda _sh, _flags: int(CKR_OK),
        C_DigestInit=lambda *_args: int(CKR_OK),
        C_DigestUpdate=lambda *_args: int(CKR_OK),
    )
    rs: Any = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _name: True)
    monkeypatch.setattr(
        test_v30_session,
        "digest_single",
        lambda _raw, _sh, _mech, data: hashlib.sha256(data if right else b"").digest(),
    )
    if right:
        _SessionCancel().test_cancel_leaves_session_usable(rs)
        return
    with pytest.raises(pytest.fail.Exception):
        _SessionCancel().test_cancel_leaves_session_usable(rs)
