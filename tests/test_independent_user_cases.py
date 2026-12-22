"""Private authenticated ordinary cases, using recording-only fake PKCS#11 calls."""

# ruff: noqa: N802 -- fake raw functions implement the fixed PKCS#11 names.

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import SecretStr

from pkcs11_check.core.characterization.profile_auth import (
    PROFILE_USER_PYTEST_OPTION,
    ProfileAuthenticationError,
)
from pkcs11_check.core.cleanup_evidence import CLEANUP_EVIDENCE_ENV, read_cleanup_evidence
from pkcs11_check.core.private_target_attestation import (
    prepare_target_attestation,
    publish_target_attestation,
)
from pkcs11_check.core.target_runtime import (
    TARGET_ATTEST_NONCE_ENV,
    TARGET_REQUEST_ENV,
    PrivateTargetProof,
    bind_request_module,
    child_target_environment,
    private_target_request,
)
from pkcs11_check.core.target_selection import ResolvedTarget, SlotObservation, TargetSelector
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError

_LOGOUT = "independent_user_logout"
_DESTROY = "independent_session_data_destroy"
_CLOSE = "session_close"


class RecordingRaw:
    def __init__(self) -> None:
        self.events = []
        self.state = ck.CKS_RO_PUBLIC_SESSION
        self.login_rv = int(ck.CKR_OK)
        self.destroy_rv = 0
        self.logout_rv = 0
        self.value = None
        self.bad_readback = False
        self.call_log = {}

    def reset_call_log(self):
        self.call_log.clear()

    def reset_used_mechanisms(self):
        pass

    def C_GetSessionInfo(self, handle, ref):
        assert handle == 5
        self.events.append("status")
        data = ctypes.cast(ref, ctypes.POINTER(ck.CK_SESSION_INFO)).contents
        data.slotID, data.state, data.flags, data.ulDeviceError = (
            0,
            self.state,
            ck.CKF_SERIAL_SESSION,
            0,
        )
        return int(ck.CKR_OK)

    def C_Login(self, handle, user, _pin, size):
        assert handle == 5 and user == ck.CKU_USER and size > 0
        self.events.append("user")
        if self.login_rv == ck.CKR_OK:
            self.state = ck.CKS_RO_USER_FUNCTIONS
        return self.login_rv

    def C_CreateObject(self, handle, attributes, count, ref):
        assert handle == 5 and self.state == ck.CKS_RO_USER_FUNCTIONS
        self.events.append("create")
        fields = {
            int(row.type): ctypes.string_at(row.pValue, row.ulValueLen)
            for row in attributes[:count]
        }
        assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == b"\0"
        assert int.from_bytes(fields[ck.CKA_CLASS], sys.byteorder) == ck.CKO_DATA
        self.value = fields[ck.CKA_VALUE]
        assert 0 < len(self.value) < 64
        ctypes.cast(ref, ctypes.POINTER(ck.CK_OBJECT_HANDLE)).contents.value = 19
        return int(ck.CKR_OK)

    def C_GetAttributeValue(self, handle, obj, attributes, count):
        assert (handle, obj, count) == (5, 19, 1)
        assert self.state == ck.CKS_RO_USER_FUNCTIONS
        self.events.append("read")
        attr = attributes[0]
        assert attr.type == ck.CKA_VALUE and attr.ulValueLen == len(self.value)
        bytes_out = b"!" * len(self.value) if self.bad_readback else self.value
        ctypes.memmove(attr.pValue, bytes_out, len(bytes_out))
        return int(ck.CKR_OK)

    def C_DestroyObject(self, handle, obj):
        assert (handle, obj) == (5, 19) and self.state == ck.CKS_RO_USER_FUNCTIONS
        self.events.append("destroy")
        return self.destroy_rv

    def C_Logout(self, handle):
        assert handle == 5 and self.state == ck.CKS_RO_USER_FUNCTIONS
        self.events.append("logout")
        self.state = ck.CKS_RO_PUBLIC_SESSION
        return self.logout_rv

    def C_CloseSession(self, handle):
        assert handle == 5
        self.events.append("close")
        return int(ck.CKR_OK)


@pytest.fixture(autouse=True)
def no_provider_or_process(monkeypatch: pytest.MonkeyPatch):
    from pkcs11_check import fixtures

    def refuse(*_args, **_kwargs):
        pytest.fail("A recording-only ordinary case tried to load a provider or dispatch a child")

    monkeypatch.setattr(fixtures, "load_module", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


@pytest.fixture
def setup_recorded_auth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from pkcs11_check.testcases.characterization import _independent_user as auth

    cwd = tmp_path / "unit-toy"
    cwd.mkdir(mode=0o700)
    monkeypatch.chdir(cwd)
    path = cwd / "target-attestation.json"
    sidecar = cwd / "report.jsonl.cleanup.jsonl"
    selector = TargetSelector(slot=0)
    module_path = tmp_path / "inert-module-record"
    module_path.write_bytes(b"fixture metadata only; never loaded\n")
    binding = (
        bind_request_module(private_target_request(selector), module_path, "auto"),
        PrivateTargetProof(0, 0, ("slot-id", "token"), "a" * 64),
    )
    ticket = prepare_target_attestation(path, binding)
    for name, value in child_target_environment({}, binding=binding).items():
        monkeypatch.setenv(name, value)
    # The generic env builder strips ambient attestation values; the parent
    # applies its newly prepared ticket after creating the envelope.
    for name, value in ticket.environment().items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, str(sidecar))
    raw = RecordingRaw()
    cfg = SimpleNamespace(
        module=module_path,
        interface="auto",
        slot=0,
        pin=SecretStr("fixture-owned-value"),
        so_pin=None,
    )
    module = SimpleNamespace(bound_slot=(0, 0), raw=raw)
    control = SimpleNamespace(
        opted_in=True,
        args=(PROFILE_USER_PYTEST_OPTION,),
        publish=True,
        opened_slot=0,
    )
    config = SimpleNamespace(
        getoption=lambda *_args, **_kwargs: control.opted_in,
        invocation_params=SimpleNamespace(),
    )

    def getfixturevalue(name):
        if name == "p11_config":
            return cfg
        assert name == "p11_module"
        raw.events.append("module")
        if control.publish:
            target = ResolvedTarget(
                selector, 0, 0, SlotObservation(raw_id=0, token="recorded-disposable")
            )
            publish_target_attestation(ticket.environment(), binding, target)
        return module

    request = SimpleNamespace(config=config, getfixturevalue=getfixturevalue)
    config.invocation_params.args = control.args

    def open_session(actual_module, actual_cfg, *, public_only):
        assert (actual_module, actual_cfg, public_only) == (module, cfg, True)
        raw.events.append("open")
        return raw, 5, control.opened_slot, False

    monkeypatch.setattr(auth, "_open_raw_session", open_session)
    return request, raw, cfg, control, sidecar


def test_read_only_case_has_one_owned_login_and_durable_close(setup_recorded_auth):
    from pkcs11_check.testcases.characterization.worker_user_session import (
        test_owned_read_only_user_session as check,
    )

    request, raw, _, _, sidecar = setup_recorded_auth
    check(request)
    assert raw.events == [
        "module",
        "open",
        "status",
        "user",
        "status",
        "status",
        "logout",
        "close",
    ]
    state = read_cleanup_evidence(sidecar, owner_pid=os.getpid())
    assert state.outcomes == {_LOGOUT: "ok", _CLOSE: "ok"}
    assert not (state.contradictory or state.dangling_kinds or state.failed_kinds)
    assert "fixture-owned-value" not in sidecar.read_text()


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("no-option", []),
        ("env-only-option", []),
        ("no-binding", []),
        ("no-ticket", []),
        ("no-pin", []),
        ("so-pin", []),
        ("missing-observed-ticket", ["module"]),
        ("wrong-slot", ["module", "open", "close"]),
        ("borrowed-session", ["module", "open", "status", "close"]),
        ("already-logged-result", ["module", "open", "status", "user", "close"]),
    ],
)
def test_independent_user_refusal_cannot_begin_application_work(
    setup_recorded_auth, monkeypatch: pytest.MonkeyPatch, case: str, expected: list[str]
):
    from pkcs11_check.testcases.characterization.worker_session_data import (
        test_owned_session_data_roundtrip as check,
    )

    request, raw, cfg, control, sidecar = setup_recorded_auth
    if case == "no-option":
        control.opted_in = False
    elif case == "env-only-option":
        request.config.invocation_params.args = ()
    elif case == "no-binding":
        monkeypatch.delenv(TARGET_REQUEST_ENV)
    elif case == "no-ticket":
        monkeypatch.delenv(TARGET_ATTEST_NONCE_ENV)
    elif case == "no-pin":
        cfg.pin = SecretStr("")
    elif case == "so-pin":
        cfg.so_pin = SecretStr("fake-not-used")
    elif case == "missing-observed-ticket":
        control.publish = False
    elif case == "wrong-slot":
        control.opened_slot = 8
    elif case == "borrowed-session":
        raw.state = ck.CKS_RO_USER_FUNCTIONS
    elif case == "already-logged-result":
        raw.login_rv = int(ck.CKR_USER_ALREADY_LOGGED_IN)

    with pytest.raises(ProfileAuthenticationError):
        check(request)
    assert raw.events == expected
    state = read_cleanup_evidence(sidecar, owner_pid=os.getpid())
    assert state.outcomes == ({_CLOSE: "ok"} if "open" in expected else {})


@pytest.mark.parametrize(
    "mode", ["positive", "readback-mismatch", "destroy-refusal", "destroy-untyped"]
)
def test_data_case_checks_owned_small_roundtrip_and_preserves_teardown(setup_recorded_auth, mode):
    from pkcs11_check.testcases.characterization.worker_session_data import (
        test_owned_session_data_roundtrip as check,
    )

    request, raw, _, _, sidecar = setup_recorded_auth
    if mode == "readback-mismatch":
        raw.bad_readback = True
    elif mode == "destroy-refusal":
        raw.destroy_rv = int(ck.CKR_FUNCTION_FAILED)
    elif mode == "destroy-untyped":
        raw.destroy_rv = False
    if mode == "positive":
        check(request)
    else:
        with pytest.raises((AssertionError, CkrAssertionError, ProfileAuthenticationError)):
            check(request)
    assert raw.events == [
        "module",
        "open",
        "status",
        "user",
        "status",
        "create",
        "read",
        "destroy",
        "logout",
        "close",
    ]
    observed = read_cleanup_evidence(sidecar, owner_pid=os.getpid())
    assert not observed.contradictory and not observed.dangling_kinds
    assert observed.outcomes == {
        _DESTROY: "ok" if mode in {"positive", "readback-mismatch"} else "error",
        _LOGOUT: "ok",
        _CLOSE: "ok",
    }
    assert (
        observed.details[_DESTROY].get("rv")
        == {
            "positive": 0,
            "readback-mismatch": 0,
            "destroy-refusal": int(ck.CKR_FUNCTION_FAILED),
            "destroy-untyped": None,
        }[mode]
    )


def test_logout_boolean_is_not_positive_and_close_still_runs(setup_recorded_auth, monkeypatch):
    from pkcs11_check.core.characterization import profile_auth
    from pkcs11_check.testcases.characterization.worker_user_session import (
        test_owned_read_only_user_session as check,
    )

    request, raw, _, _, sidecar = setup_recorded_auth

    def untyped_logout(obj, handle):
        assert obj.C_Logout(handle) == 0
        return False

    monkeypatch.setattr(profile_auth, "logout_quietly", untyped_logout)
    with pytest.raises(ProfileAuthenticationError):
        check(request)
    assert raw.events[-2:] == ["logout", "close"]
    observed = read_cleanup_evidence(sidecar, owner_pid=os.getpid())
    assert observed.outcomes == {_LOGOUT: "error", _CLOSE: "ok"}
    assert observed.details[_LOGOUT].get("rv") is None


def test_unexpected_login_error_is_redacted_before_returned_to_reports(
    setup_recorded_auth, monkeypatch
):
    from pkcs11_check.testcases.characterization.worker_user_session import (
        test_owned_read_only_user_session as check,
    )

    request, raw, _, _, sidecar = setup_recorded_auth

    def transport_refused(*_args):
        raw.events.append("user")
        raise OSError("fixture-owned-value must never reach an error record")

    monkeypatch.setattr(raw, "C_Login", transport_refused)
    with pytest.raises(
        ProfileAuthenticationError, match="USER session setup was not confirmed"
    ) as result:
        check(request)
    assert "fixture-owned-value" not in str(result.value)
    assert result.value.__suppress_context__
    assert raw.events == ["module", "open", "status", "user", "close"]
    assert read_cleanup_evidence(sidecar, owner_pid=os.getpid()).outcomes == {_CLOSE: "ok"}
