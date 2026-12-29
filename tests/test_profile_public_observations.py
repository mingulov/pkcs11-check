"""Provider-free accounting for public session and random observations."""

import ctypes
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock

import pytest

from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.core.characterization.profile_auth import profile_user_measurement
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_SESSION_HANDLE,
    CKF_RNG,
    CKF_SERIAL_SESSION,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_RANDOM_NO_RNG,
    CKR_SESSION_COUNT,
    CKS_LAST_VALIDATION_OK,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_SO_FUNCTIONS,
    CKS_RW_USER_FUNCTIONS,
)
from pkcs11_check.report.profile import main
from pkcs11_check.testcases.characterization import (
    probe_public_platform,
    probe_public_random,
    probe_public_session,
)
from tests.test_characterization_native_profile import capture
from tests.test_provider_profile_smoke_gate import _session_info


def _report_attempt(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    node: str,
    properties: list[tuple[str, object]],
    outcome: str = "passed",
) -> tuple[dict[str, Any], str]:
    path = capture(
        tmp_path / "report.jsonl",
        [
            {"$report_type": "SessionStart"},
            *[
                {
                    "$report_type": "TestReport",
                    "nodeid": "testcases/characterization/" + node,
                    "when": stage,
                    "outcome": outcome if stage == "call" else "passed",
                    "user_properties": properties if stage == "call" else [],
                }
                for stage in ("setup", "call", "teardown")
            ],
            {"$report_type": "SessionFinish", "exitstatus": int(outcome == "failed")},
        ],
    )
    args = ["--report", f"fixture={path}"]
    assert main([*args, "--json"]) == 0
    profile = json.loads(capsys.readouterr().out)["profiles"]["fixture"]
    assert profile["source"]["invalid_observations"] == 0
    [attempt] = profile["attempts"]
    assert main(args) == 0
    return attempt, capsys.readouterr().out


@pytest.mark.parametrize("location", ["parameters", "context"])
def test_session_state_retains_legacy_integer_bound(location: str) -> None:
    observation = _session_info(int(CKS_RO_PUBLIC_SESSION))
    observation[location]["session_state"] = 2**53 - 1
    assert valid_observation(observation)
    observation[location]["session_state"] = 2**53
    assert not valid_observation(observation)


@pytest.mark.parametrize(
    "state",
    [
        CKS_RO_PUBLIC_SESSION,
        CKS_RO_USER_FUNCTIONS,
        CKS_RW_PUBLIC_SESSION,
        CKS_RW_USER_FUNCTIONS,
        CKS_RW_SO_FUNCTIONS,
        CKS_LAST_VALIDATION_OK,
    ],
)
def test_defined_session_states_are_accepted_in_both_metadata_locations(state: int) -> None:
    observation = _session_info(int(state))
    assert valid_observation(observation)
    observation["parameters"]["session_state"] = observation["context"].pop("session_state")
    assert valid_observation(observation)


def test_legacy_session_state_receipt_still_replays(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    observation = _session_info(int(CKS_RO_PUBLIC_SESSION))
    attempt, rendered = _report_attempt(
        tmp_path,
        capsys,
        "probe_public_session.py::test_public_session_info",
        [(OBSERVATION_PROPERTY, observation)],
    )
    assert attempt["observations"] == [observation]
    assert '"session_state": 0' in rendered.split("recorded facts=", 1)[1]


@pytest.mark.parametrize(
    ("authenticated", "state", "comparison"),
    [
        (False, CKS_RO_PUBLIC_SESSION, "match"),
        (True, CKS_RO_PUBLIC_SESSION, "mismatch"),
        (True, CKS_RO_USER_FUNCTIONS, "match"),
        (True, None, "not_applicable"),
    ],
)
def test_session_receipt_separates_expected_state_from_returned_flags_and_state(
    authenticated: bool,
    state: int | None,
    comparison: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    flags = int(CKF_SERIAL_SESSION) | (1 << 30)
    if state is None:
        get_info = Mock(
            side_effect=CkrAssertionError(
                "synthetic refusal", CKR_FUNCTION_NOT_SUPPORTED, "C_GetSessionInfo"
            )
        )
    else:
        fields = {"slot_id": 17, "flags": flags, "state": state}
        get_info = Mock(return_value=SimpleNamespace(fields=fields, samples=(fields,), ckrs=(0,)))
    monkeypatch.setattr(probe_public_session, "read_session_samples", get_info)
    properties: list[tuple[str, object]] = []
    raw = Mock(spec=RawPKCS11)
    raw.available_function_names.return_value = {"C_GetSessionInfo"}
    with profile_user_measurement(authenticated):
        probe_public_session.test_public_session_info(
            RawSession(raw, 3, 17), lambda k, v: properties.append((k, v))
        )
    attempt, rendered = _report_attempt(
        tmp_path, capsys, "probe_public_session.py::test_public_session_info", properties
    )
    [fact] = attempt["observations"]
    assert attempt["collection"] == "passed"
    expected_state = int(CKS_RO_USER_FUNCTIONS if authenticated else CKS_RO_PUBLIC_SESSION)
    assert fact["parameters"] == {"requested_serial": True, "requested_rw": False}
    assert fact["context"]["expected_session_state"] == expected_state
    assert fact["oracle"]["comparison"] == comparison
    assert fact["context"]["returned_stage"] == "C_GetSessionInfo"
    if state is None:
        assert fact["ckr"] == int(CKR_FUNCTION_NOT_SUPPORTED)
        assert fact["behavior"] == "refused"
        assert "session_flags" not in fact["context"] and "session_state" not in fact["context"]
    else:
        assert fact["ckr"] == 0
        assert fact["context"]["session_state"] == state
        assert fact["context"]["session_flags"] == flags
        assert fact["context"]["observed_serial"] is True
        assert fact["context"]["observed_rw"] is False
        assert f'"session_flags": {flags}' in rendered
    assert f'"expected_session_state": {expected_state}' in rendered


@pytest.mark.parametrize("open_ckr", [0, CKR_SESSION_COUNT, CKR_FUNCTION_NOT_SUPPORTED])
def test_additional_open_reports_requested_flags_even_without_confirmed_close(
    open_ckr: int,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    raw = Mock(spec=RawPKCS11)
    opened = Mock(return_value=32)
    if open_ckr:
        opened.side_effect = CkrAssertionError("synthetic refusal", open_ckr, "C_OpenSession")
    closed = Mock(return_value=None)
    monkeypatch.setattr(probe_public_platform, "open_session", opened)
    monkeypatch.setattr(probe_public_platform, "close_session_quietly", closed)
    properties: list[tuple[str, object]] = []
    session = RawSession(raw, 3, 17)
    if open_ckr:
        probe_public_platform.test_second_public_session(
            session, lambda k, v: properties.append((k, v))
        )
        closed.assert_not_called()
    else:
        with pytest.raises(RuntimeError, match="could not confirm close"):
            probe_public_platform.test_second_public_session(
                session, lambda k, v: properties.append((k, v))
            )
        closed.assert_called_once_with(raw, 32)
    opened.assert_called_once_with(raw, 17, CKF_SERIAL_SESSION)
    attempt, rendered = _report_attempt(
        tmp_path,
        capsys,
        "probe_public_platform.py::test_second_public_session",
        properties,
        "passed" if open_ckr else "failed",
    )
    [fact] = attempt["observations"]
    assert attempt["collection"] == ("passed" if open_ckr else "failed")
    assert fact["operation"] == fact["context"]["returned_stage"] == "C_OpenSession"
    assert fact["ckr"] == open_ckr
    assert fact["parameters"] == {"requested_serial": True, "requested_rw": False}
    assert "observed_serial" not in fact["context"] and "observed_rw" not in fact["context"]
    assert '"requested_rw": false' in rendered


@pytest.mark.parametrize(
    ("token_flag", "callable_entry", "reason"),
    [
        (None, True, "token_flag_unproven"),
        (True, False, "function_entry_point_unavailable"),
    ],
)
def test_random_non_attempt_keeps_the_blocking_prerequisite(
    token_flag: bool | None,
    callable_entry: bool,
    reason: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def token_info(slot: int, ptr: Any) -> int:
        assert slot == 17
        if token_flag is not None:
            ptr._obj.flags = CKF_RNG if token_flag else 0
        return 0

    generate = Mock(return_value=int(CKR_RANDOM_NO_RNG))
    available = {"C_GetTokenInfo", "C_GenerateRandom"} if callable_entry else {"C_GetTokenInfo"}
    raw = cast(
        RawPKCS11,
        SimpleNamespace(
            C_GetTokenInfo=token_info,
            C_GenerateRandom=generate,
            available_function_names=lambda: available,
        ),
    )
    properties: list[tuple[str, object]] = []
    with pytest.raises(pytest.skip.Exception):
        probe_public_random.test_advertised_random_return(
            RawSession(raw, 3, 17), lambda k, v: properties.append((k, v))
        )
    generate.assert_not_called()
    attempt, rendered = _report_attempt(
        tmp_path,
        capsys,
        "probe_public_random.py::test_advertised_random_return",
        properties,
        "skipped",
    )
    assert attempt["observations"] == []
    assert attempt["admission"]["operation_attempted"] is False
    assert attempt["admission"]["reason"] == reason
    assert reason in rendered


@pytest.mark.parametrize(("rv", "behavior"), [(0, "returned"), (CKR_RANDOM_NO_RNG, "refused")])
def test_random_callable_request_keeps_exact_return_without_comparison(
    rv: int,
    behavior: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def token_info(slot: int, ptr: Any) -> int:
        assert slot == 17
        ptr._obj.flags = CKF_RNG
        return 0

    def generate(session: int, out: Any, requested: int) -> int:
        assert session == 3 and len(out) == requested == 16
        return int(rv)

    available = Mock(return_value={"C_GenerateRandom"})
    raw = cast(
        RawPKCS11,
        SimpleNamespace(
            C_GetTokenInfo=token_info, C_GenerateRandom=generate, available_function_names=available
        ),
    )
    properties: list[tuple[str, object]] = []
    probe_public_random.test_advertised_random_return(
        RawSession(raw, 3, 17), lambda k, v: properties.append((k, v))
    )
    available.assert_called_once_with()
    attempt, rendered = _report_attempt(
        tmp_path, capsys, "probe_public_random.py::test_advertised_random_return", properties
    )
    [fact] = attempt["observations"]
    assert attempt["admission"] is None and attempt["collection"] == "passed"
    assert fact["operation"] == fact["context"]["returned_stage"] == "C_GenerateRandom"
    assert fact["ckr"] == rv and fact["behavior"] == behavior
    assert fact["parameters"] == {"requested_bytes": 16}
    assert fact["oracle"] is None
    assert f" {ckr_name(rv)};" in rendered and '"requested_bytes": 16' in rendered


@pytest.mark.parametrize("authenticated", [False, True])
@pytest.mark.parametrize("out_handle", [None, 0, 3, 32, 0x1FF, "partial", "half"])
def test_additional_open_never_closes_unconfirmed_or_borrowed_handles(
    authenticated,
    out_handle,
    tmp_path,
    capsys,
):
    if out_handle == "half" and ctypes.sizeof(CK_SESSION_HANDLE) == 4:
        pytest.skip("two bytes of a 32-bit handle may equal the pattern by chance")

    def open_session(slot, flags, application, notify, output):
        assert (slot, flags, application, bool(notify)) == (17, CKF_SERIAL_SESSION, None, False)
        if isinstance(out_handle, str):
            from ctypes import memmove, sizeof

            written = 1 if out_handle == "partial" else sizeof(output._obj) // 2
            memmove(output, bytes([0x20]) + bytes(written - 1), written)
        elif out_handle is not None:
            output._obj.value = out_handle
        return 0

    closed = Mock(return_value=0)
    raw = cast(RawPKCS11, SimpleNamespace(C_OpenSession=open_session, C_CloseSession=closed))
    properties = []
    with profile_user_measurement(authenticated):
        probe_public_platform.test_second_public_session(
            RawSession(raw, 3, 17), lambda k, v: properties.append((k, v))
        )
    owned = out_handle in (32, 0x1FF)
    assert closed.call_args_list == ([((out_handle,), {})] if owned else [])
    attempt, _ = _report_attempt(
        tmp_path,
        capsys,
        "probe_public_platform.py::test_second_public_session",
        properties,
    )
    opened = attempt["observations"][0]
    assert opened["ckr"] == 0
    assert opened["context"]["session_handle_confirmed"] is owned
    assert len(attempt["observations"]) == (2 if owned else 1)
    assert attempt["collection"] == ("passed" if owned else "inconclusive")


@pytest.mark.parametrize(
    ("expected_slot", "slot", "state", "device_error", "comparison"),
    [
        (17, 17, None, 29, "not_applicable"),
        (0, None, 0, 29, "not_applicable"),
        (0, 0, 0, 0, "match"),
        (17, 17, 0, 29, "match"),
        (17, 17, 1, None, "mismatch"),
    ],
)
def test_session_uses_written_fields_only(
    expected_slot,
    slot,
    state,
    device_error,
    comparison,
    tmp_path,
    capsys,
):
    def get_info(handle, out):
        assert handle == 3
        assert type(out._obj).__name__ == "CK_SESSION_INFO"
        for field, value in {
            "slotID": slot,
            "state": state,
            "flags": CKF_SERIAL_SESSION,
            "ulDeviceError": device_error,
        }.items():
            if value is not None:
                setattr(out._obj, field, value)
        return 0

    raw = cast(
        RawPKCS11,
        SimpleNamespace(
            C_GetSessionInfo=get_info, available_function_names=lambda: {"C_GetSessionInfo"}
        ),
    )
    properties = []
    probe_public_session.test_public_session_info(
        RawSession(raw, 3, expected_slot), lambda k, v: properties.append((k, v))
    )
    attempt, _ = _report_attempt(
        tmp_path,
        capsys,
        "probe_public_session.py::test_public_session_info",
        properties,
    )
    [fact] = attempt["observations"]
    assert fact["ckr"] == 0
    assert fact["oracle"]["comparison"] == comparison
    assert fact["context"].get("session_state") == state
    assert fact["context"].get("device_error") == device_error
    assert fact["context"].get("slot_consistent") is (
        None if slot is None else slot == expected_slot
    )
    assert fact["context"]["observed_serial"] is True


@pytest.mark.parametrize("rv", [0x30, int(CKR_FUNCTION_NOT_SUPPORTED)])
def test_session_confirmation_retains_first_read_and_classifies_second(tmp_path, capsys, rv):
    attempts = iter((0, rv))

    def get_info(handle, out):
        result = next(attempts)
        if not result:
            out._obj.slotID = 17
            out._obj.state = 0
            out._obj.flags = CKF_SERIAL_SESSION
        return result

    raw = cast(
        RawPKCS11,
        SimpleNamespace(
            C_GetSessionInfo=get_info, available_function_names=lambda: {"C_GetSessionInfo"}
        ),
    )
    properties = []

    def observe():
        probe_public_session.test_public_session_info(
            RawSession(raw, 3, 17), lambda k, v: properties.append((k, v))
        )

    if rv == 0x30:
        with pytest.raises(CkrAssertionError, match="CKR_DEVICE_ERROR"):
            observe()
    else:
        observe()
    samples = dict(properties)["pkcs11_profile_fields_v1"]["samples"]
    assert [sample["ckr"] for sample in samples] == [0, rv]
    assert samples[0]["fields"]["session_state"] == 0
    attempt, _ = _report_attempt(
        tmp_path,
        capsys,
        "probe_public_session.py::test_public_session_info",
        properties,
        "failed" if rv == 0x30 else "passed",
    )
    if rv == 0x30:
        assert attempt["measurement_error"]["ckr"] == rv
        assert attempt["measurement_error"]["operation"] == "C_GetSessionInfo"
        assert attempt["collection"] != "passed"
    else:
        assert attempt["observations"][0]["context"]["metadata_confirmation_ckr"] == rv
