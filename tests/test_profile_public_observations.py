"""Provider-free accounting for public session and random observations."""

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
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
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
        get_info = Mock(return_value={"slot_id": 17, "flags": flags, "state": state})
    monkeypatch.setattr(probe_public_session, "get_session_info", get_info)
    properties: list[tuple[str, object]] = []
    with profile_user_measurement(authenticated):
        probe_public_session.test_public_session_info(
            RawSession(Mock(spec=RawPKCS11), 3, 17), lambda k, v: properties.append((k, v))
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
    assert f"CKR=0x{rv:x}" in rendered and '"requested_bytes": 16' in rendered
