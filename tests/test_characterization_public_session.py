"""Provider-free regression tests for existing and public session ownership."""

from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from pkcs11_check import fixtures
from pkcs11_check.core.characterization.admission import PREREQUISITE_PROPERTY, valid_prerequisite
from pkcs11_check.core.characterization.fields import FIELD_PROPERTY, valid_fields
from pkcs11_check.raw import bootstrap
from pkcs11_check.raw.types_std import CKF_RW_SESSION, CKF_SERIAL_SESSION, CKU_USER


@pytest.mark.parametrize("public", [False, True])
def test_shared_open_owns_only_its_login(monkeypatch, public) -> None:
    raw = Mock()
    pin = Mock()
    pin.get_secret_value.return_value = "inert-example"
    config = SimpleNamespace(rv_trace=False, slot=0, pin=pin)
    module = SimpleNamespace(raw=raw)
    slots = Mock(return_value=[17])
    monkeypatch.setattr(bootstrap, "get_slot_ids", slots)
    opened = Mock(return_value=4)
    logged = Mock()
    monkeypatch.setattr(bootstrap, "open_session", opened)
    monkeypatch.setattr(bootstrap, "login_user", logged)
    if public:
        result = fixtures._open_raw_session(module, config, public_only=True)
    else:
        result = fixtures._open_raw_session(module, config)
    slots.assert_called_once_with(raw, token_present=True)
    assert (result[1], result[2], result[3]) == (4, 17, not public)
    opened.assert_called_once_with(
        raw, 17, CKF_SERIAL_SESSION if public else CKF_SERIAL_SESSION | CKF_RW_SESSION
    )
    if public:
        pin.get_secret_value.assert_not_called()
        logged.assert_not_called()
    else:
        assert logged.call_args_list == [call(raw, 4, CKU_USER, b"inert-example")]


@pytest.mark.parametrize("profile_flag", [False, True])
def test_ordinary_public_fixture_closes_without_logging_out(
    monkeypatch, tmp_path, profile_flag
) -> None:
    from pkcs11_check.core.characterization.profile_auth import PROFILE_USER_PYTEST_OPTION

    request = Mock()
    request.config.getoption.return_value = profile_flag
    request.config.invocation_params.args = (PROFILE_USER_PYTEST_OPTION,) if profile_flag else ()
    request.node.path = tmp_path / "test_ordinary.py"
    raw = Mock(call_log={})
    config = SimpleNamespace(rv_trace=False)
    opened = Mock(return_value=(raw, 4, 17, False))
    closed = Mock()
    monkeypatch.setattr(fixtures, "_open_or_reinit", opened)
    monkeypatch.setattr(fixtures, "_teardown_session", closed)
    session = fixtures.p11_public_raw_session.__wrapped__(Mock(), config, request)
    value = next(session)
    assert value.sh == 4 and value.slot_id == 17
    assert opened.call_args.kwargs == {"public_only": True}
    session.close()
    closed.assert_called_once_with(raw, 4, False, fixture_name="p11_public_raw_session")


@pytest.mark.parametrize(
    ("authenticated", "state_name", "expected"),
    [
        (False, "CKS_RO_PUBLIC_SESSION", "match"),
        (False, "CKS_RO_USER_FUNCTIONS", "mismatch"),
        (True, "CKS_RO_USER_FUNCTIONS", "match"),
        (True, "CKS_RO_PUBLIC_SESSION", "mismatch"),
    ],
)
def test_profile_observes_session_state_without_hiding_mismatch(
    authenticated: bool, state_name: str, expected: str
) -> None:
    from pkcs11_check.core.characterization.profile_auth import profile_user_measurement
    from pkcs11_check.raw import types_std
    from pkcs11_check.testcases.characterization import probe_public_session

    state = int(getattr(types_std, state_name))

    def info(handle, out) -> int:
        assert handle == 4
        out._obj.slotID = 17
        out._obj.flags = CKF_SERIAL_SESSION
        out._obj.state = state
        out._obj.ulDeviceError = 0
        return 0

    raw = Mock(C_GetSessionInfo=info)
    raw.available_function_names.return_value = {"C_GetSessionInfo"}
    target = fixtures.RawSession(raw, 4, 17)
    properties = []
    with profile_user_measurement(authenticated):
        probe_public_session.test_public_session_info(
            target, lambda k, v: properties.append((k, v))
        )
    [(field_name, evidence), (name, fact)] = properties
    assert field_name == FIELD_PROPERTY and valid_fields(evidence)
    assert evidence["operation"] == "C_GetSessionInfo"
    [sample] = evidence["samples"]
    assert sample["ckr"] == 0 and sample["fields"]["session_state"] == state
    assert name == "pkcs11_characterization_v2"
    assert fact["behavior"] == "returned"
    assert fact["context"]["expected_session_state"] == (
        types_std.CKS_RO_USER_FUNCTIONS if authenticated else types_std.CKS_RO_PUBLIC_SESSION
    )
    assert fact["context"]["session_state"] == state
    assert fact["context"].get("user_authenticated", False) is authenticated
    assert fact["oracle"] == {
        "id": "pkcs11-ro-session-slot-flags-state-v2",
        "comparison": expected,
    }


def test_a_module_without_the_function_gets_a_reason_in_the_report() -> None:
    from pkcs11_check.testcases.characterization import probe_public_session

    raw = Mock()
    raw.available_function_names.return_value = {"C_OpenSession"}
    properties = []
    with pytest.raises(pytest.skip.Exception):
        probe_public_session.test_public_session_info(
            fixtures.RawSession(raw, 4, 17), lambda k, v: properties.append((k, v))
        )
    [(name, reason)] = properties
    assert name == PREREQUISITE_PROPERTY and valid_prerequisite(reason)
    assert reason["reason"] == "function_entry_point_unavailable"
    raw.C_GetSessionInfo.assert_not_called()
