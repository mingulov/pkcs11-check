"""Strict auth preflight ownership on inert callbacks; no dynamic library is loaded."""

# The Python double deliberately presents the native ABI spellings.
# ruff: noqa: N802

import ctypes
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check import fixtures
from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization import profile_auth
from pkcs11_check.core.characterization.profile_auth import ProfileAuthenticationError
from pkcs11_check.core.doctor_probe import probe_login
from pkcs11_check.raw import bootstrap
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization import _profile_session


class _Fake:
    def __init__(
        self,
        *,
        initialized=ck.CKR_OK,
        login=ck.CKR_OK,
        public_after_login=False,
        cleanup=ck.CKR_OK,
        info=None,
        missing=(),
        logout=None,
    ):
        self.logout = cleanup if logout is None else logout
        self.missing = set(missing)
        self.info = info
        self.calls = []
        self.initialized = initialized
        self.login = login
        self.public_after_login = public_after_login
        self.cleanup = cleanup

    def available_function_names(self):
        return {name for name in dir(type(self)) if name.startswith("C_")} - self.missing

    def __getattribute__(self, name):
        if name.startswith("C_") and name in object.__getattribute__(self, "missing"):
            raise AttributeError(f"{name} not available in this module")
        return object.__getattribute__(self, name)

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
        if self.info is not None:
            answer, slot, flags, before, after = self.info
            info._obj.slotID, info._obj.flags = slot, flags
            info._obj.state = after if "login" in self.calls else before
            return answer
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
        return self.logout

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


_READ_ONLY = int(ck.CKF_SERIAL_SESSION)
_READ_WRITE = int(ck.CKF_SERIAL_SESSION | ck.CKF_RW_SESSION)


@pytest.mark.parametrize("disposable", [False, True])
@pytest.mark.parametrize(
    ("info", "measured"),
    [
        # read/write although read-only was asked for
        ((0, 44, _READ_WRITE, ck.CKS_RW_PUBLIC_SESSION, ck.CKS_RW_USER_FUNCTIONS), True),
        # logged in before any login
        ((0, 44, _READ_ONLY, ck.CKS_RO_USER_FUNCTIONS, ck.CKS_RO_USER_FUNCTIONS), True),
        # still public after a login that worked
        ((0, 44, _READ_ONLY, ck.CKS_RO_PUBLIC_SESSION, ck.CKS_RO_PUBLIC_SESSION), True),
        # no such function
        ((ck.CKR_FUNCTION_NOT_SUPPORTED, 44, 0, 0, 0), True),
        # a slot number that no slot has
        ((0, 11, _READ_ONLY, ck.CKS_RO_PUBLIC_SESSION, ck.CKS_RO_USER_FUNCTIONS), True),
        # any other failure, and another slot, stop it on every target
        ((ck.CKR_DEVICE_ERROR, 44, 0, 0, 0), False),
        ((0, 45, _READ_ONLY, ck.CKS_RO_PUBLIC_SESSION, ck.CKS_RO_USER_FUNCTIONS), False),
    ],
)
def test_an_odd_session_state_stops_only_a_profile_of_a_target_that_is_not_disposable(
    monkeypatch, info, measured, disposable
):
    raw = _Fake(info=info)
    monkeypatch.setattr(bootstrap, "get_slot_ids", lambda *_a, **_kw: [44, 45])
    monkeypatch.setattr(RawPKCS11, "from_lib", lambda *_a, **_kw: raw)
    probe = probe_login(
        Path("nonexistent-inert"),
        "2.40",
        0,
        b"fixture",
        fresh_public_session=True,
        disposable=disposable,
    )
    assert probe.status == ("ok" if measured and disposable else "error")
    assert ("login" in raw.calls) >= (probe.status == "ok")
    assert raw.calls[-2:] == ["close", "finalize"]


@pytest.mark.parametrize("disposable", [False, True])
def test_a_module_without_these_two_functions_is_measured_on_a_disposable_target(
    monkeypatch, disposable
):
    """Closing the last session ends the login too, so nothing is left open without C_Logout."""
    raw = _Fake(missing=("C_GetSessionInfo", "C_Logout"))
    monkeypatch.setattr(bootstrap, "get_slot_ids", lambda *_a, **_kw: [44])
    monkeypatch.setattr(RawPKCS11, "from_lib", lambda *_a, **_kw: raw)
    probe = probe_login(
        Path("nonexistent-inert"),
        "2.40",
        0,
        b"fixture",
        fresh_public_session=True,
        disposable=disposable,
    )
    if disposable:
        assert probe.status == "ok", probe.detail
        assert raw.calls == ["initialize", "open", "login", "close", "finalize"]
    else:
        assert probe.status == "error"
        assert "the module has no C_GetSessionInfo" in probe.detail
        assert "login" not in raw.calls


@pytest.mark.parametrize(
    "module", [{"missing": ("C_Logout",)}, {"logout": ck.CKR_FUNCTION_NOT_SUPPORTED}]
)
def test_a_module_without_logout_is_only_closed(monkeypatch, module):
    raw = _Fake(**module)
    monkeypatch.setattr(bootstrap, "get_slot_ids", lambda *_a, **_kw: [44])
    monkeypatch.setattr(RawPKCS11, "from_lib", lambda *_a, **_kw: raw)
    probe = probe_login(Path("nonexistent-inert"), "2.40", 0, b"fixture", fresh_public_session=True)
    assert probe.status == "ok", probe.detail
    assert raw.calls[-2:] == ["close", "finalize"]


def test_an_unexpected_error_of_the_check_has_a_name(monkeypatch):
    raw = _Fake()
    monkeypatch.setattr(raw, "C_Login", lambda *_a: 1 // 0)
    monkeypatch.setattr(bootstrap, "get_slot_ids", lambda *_a, **_kw: [44])
    monkeypatch.setattr(RawPKCS11, "from_lib", lambda *_a, **_kw: raw)
    probe = probe_login(Path("nonexistent-inert"), "2.40", 0, b"fixture", fresh_public_session=True)
    assert probe.status == "error"
    assert "ZeroDivisionError" in probe.detail and "fixture" not in probe.detail


def test_a_wrong_answer_of_c_finalize_does_not_undo_a_login(monkeypatch):
    """Each test process reports C_Finalize itself; the login of this one worked."""
    raw = _Fake()
    raw.C_Finalize = lambda _reserved: ck.CKR_ARGUMENTS_BAD
    monkeypatch.setattr(bootstrap, "get_slot_ids", lambda *_a, **_kw: [44])
    monkeypatch.setattr(RawPKCS11, "from_lib", lambda *_a, **_kw: raw)
    probe = probe_login(Path("nonexistent-inert"), "2.40", 0, b"fixture", fresh_public_session=True)
    assert probe.status == "ok"


def test_a_failed_login_says_what_to_check(monkeypatch):
    raw = _Fake(login=ck.CKR_FUNCTION_FAILED)
    monkeypatch.setattr(bootstrap, "get_slot_ids", lambda *_a, **_kw: [44])
    monkeypatch.setattr(RawPKCS11, "from_lib", lambda *_a, **_kw: raw)
    probe = probe_login(Path("nonexistent-inert"), "2.40", 0, b"fixture", fresh_public_session=True)
    assert probe.status == "error"
    assert "CKR_FUNCTION_FAILED" in probe.detail and "the PIN may be wrong" in probe.detail


@pytest.mark.parametrize("disposable", [False, True])
def test_the_session_of_a_case_follows_the_same_rule(monkeypatch, disposable):
    raw = _Fake(info=(0, 44, _READ_WRITE, ck.CKS_RW_PUBLIC_SESSION, ck.CKS_RW_USER_FUNCTIONS))
    raw.call_log = {}
    raw.reset_call_log = raw.reset_used_mechanisms = lambda: None
    monkeypatch.setattr(
        _profile_session, "_open_raw_session", lambda *_a, **_k: (raw, 11, 44, False)
    )
    monkeypatch.setattr(_profile_session, "_record_fixture_cleanup", lambda *_a, **_k: None)
    request = SimpleNamespace(
        node=SimpleNamespace(user_properties=[]),
        config=SimpleNamespace(stash=pytest.Stash(), getoption=lambda *_a, **_k: False),
    )
    session = _profile_session.profile_ro_session(
        None,
        P11TestConfig(module=Path("nonexistent-inert"), pin="fixture"),
        authenticated=True,
        disposable=disposable,
        fixture_name="fixture",
        request=request,
    )
    if disposable:
        with session as opened:
            assert opened.sh == 11
        assert raw.calls == ["info", "login", "info", "logout", "close"]
    else:
        with pytest.raises(ProfileAuthenticationError, match="public RO serial"), session:
            pass
        assert raw.calls == ["info", "close"]


def test_no_later_case_of_a_process_repeats_a_login_that_failed(monkeypatch):
    """Each try can cost one of the tries that the token allows."""
    raw = _Fake(login=ck.CKR_PIN_INCORRECT)
    raw.call_log = {}
    raw.reset_call_log = raw.reset_used_mechanisms = lambda: None
    opened: list[int] = []
    monkeypatch.setattr(
        _profile_session,
        "_open_raw_session",
        lambda *_a, **_k: opened.append(11) or (raw, 11, 44, False),
    )
    monkeypatch.setattr(_profile_session, "_record_fixture_cleanup", lambda *_a, **_k: None)
    config = SimpleNamespace(stash=pytest.Stash(), getoption=lambda *_a, **_k: False)
    for text in ("login returned CKR_PIN_INCORRECT", "not tried again"):
        request = SimpleNamespace(node=SimpleNamespace(user_properties=[]), config=config)
        session = _profile_session.profile_ro_session(
            None,
            P11TestConfig(module=Path("nonexistent-inert"), pin="fixture"),
            authenticated=True,
            disposable=True,
            fixture_name="fixture",
            request=request,
        )
        with pytest.raises(ProfileAuthenticationError, match=text), session:
            pass
        assert request.node.user_properties
    assert raw.calls.count("login") == 1 and opened == [11]


_FILE = "src/pkcs11_check/testcases/characterization/probe_public_digest.py"


@pytest.mark.parametrize(
    ("target", "outcomes", "stops"),
    [
        (f"{_FILE}::test_a", {"test_a": ["passed"]}, False),
        (f"{_FILE}::test_a", {"test_a": ["passed", "passed"]}, True),
        (f"{_FILE}::test_a", {"test_b": ["passed"]}, True),
        (_FILE, {"test_a": ["passed"], "test_b": ["skipped"]}, False),
        (_FILE, {"test_a": ["passed"], "test_b": ["failed"]}, True),
        (_FILE, {}, True),
        (_FILE.replace("digest", "hash"), {"test_a": ["passed"]}, True),
    ],
)
def test_every_case_of_a_process_has_to_have_its_login(tmp_path, target, outcomes, stops):
    report = tmp_path / "report.jsonl"
    rows = [
        {
            "$report_type": "TestReport",
            "when": "setup",
            "nodeid": f"{_FILE}::{name}",
            "outcome": outcome,
        }
        for name, each in outcomes.items()
        for outcome in each
    ]
    report.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    assert profile_auth.profile_user_setup_unverified(report, target) is stops


def _cases(monkeypatch, *, disposable=True):
    """A function that runs one case of a process, and what the module was asked for.

    ``case(breaks=True)`` leaves a module that answers CKR_GENERAL_ERROR until C_Initialize,
    as OP-TEE does after its trusted application ended.
    """
    raw = _Fake()
    raw.call_log = {}
    raw.reset_call_log = raw.reset_used_mechanisms = lambda: None
    works = [True]

    def unless_broken(real):
        return lambda *args: real(*args) if works[0] else ck.CKR_GENERAL_ERROR

    raw.C_Logout, raw.C_CloseSession = map(unless_broken, (raw.C_Logout, raw.C_CloseSession))

    def open_session(*_args, **_kwargs):
        if not works[0]:
            raise CkrAssertionError("C_GetSlotList", rv=ck.CKR_GENERAL_ERROR)
        return raw, 11, 44, False

    def reinitialize(**_kwargs):
        raw.calls.append("again")
        works[0] = True

    module = SimpleNamespace(reinitialize=reinitialize, reinit_count=1)
    for place in (_profile_session, fixtures):
        monkeypatch.setattr(place, "_open_raw_session", open_session)
    monkeypatch.setattr(_profile_session, "_record_fixture_cleanup", lambda *_a, **_k: None)
    config = SimpleNamespace(stash=pytest.Stash(), getoption=lambda *_a, **_k: False)

    def case(*, breaks=False):
        request = SimpleNamespace(node=SimpleNamespace(user_properties=[]), config=config)
        with _profile_session.profile_ro_session(
            module,
            P11TestConfig(module=Path("nonexistent-inert"), pin="fixture"),
            authenticated=True,
            disposable=disposable,
            fixture_name="fixture",
            request=request,
        ):
            works[0] = works[0] and not breaks

    return case, raw.calls, works


def test_a_module_that_stops_working_is_initialized_again(monkeypatch):
    case, calls, _works = _cases(monkeypatch)
    with pytest.raises(ProfileAuthenticationError, match="logout"):
        case(breaks=True)
    with pytest.warns(UserWarning, match="reconnected"):
        case()
    case()
    assert calls.count("again") == 1 and calls.count("login") == 3


@pytest.mark.parametrize("disposable", [True, False])
def test_a_module_that_never_worked_is_not_initialized_again(monkeypatch, disposable):
    case, calls, works = _cases(monkeypatch, disposable=disposable)
    if not disposable:  # the other profiles leave a module as it is, also after a good start
        with pytest.raises(ProfileAuthenticationError, match="logout"):
            case(breaks=True)
    works[0] = False
    with pytest.raises(ValueError, match="CKR_GENERAL_ERROR"):
        case()
    assert "again" not in calls


@pytest.mark.parametrize("disposable", [True, False])
def test_a_refused_session_is_no_failed_login(monkeypatch, tmp_path, disposable):
    """No PIN was sent, so the later cases can go on."""
    raw = _Fake()
    raw.call_log = {}
    raw.reset_call_log = raw.reset_used_mechanisms = lambda: None
    answers = [ck.CKR_SESSION_COUNT, ck.CKR_OK]

    def open_session(*_args, **_kwargs):
        if (rv := answers.pop(0)) != ck.CKR_OK:
            raise CkrAssertionError("Unexpected CK_RV", rv=rv, operation="C_OpenSession")
        return raw, 11, 44, False

    monkeypatch.setattr(_profile_session, "_open_raw_session", open_session)
    monkeypatch.setattr(_profile_session, "_record_fixture_cleanup", lambda *_a, **_k: None)
    config = SimpleNamespace(stash=pytest.Stash(), getoption=lambda *_a, **_k: False)
    nodes = [SimpleNamespace(user_properties=[]) for _ in range(2)]

    def session(node):
        return _profile_session.profile_ro_session(
            None,
            P11TestConfig(module=Path("nonexistent-inert"), pin="fixture"),
            authenticated=True,
            disposable=disposable,
            fixture_name="fixture",
            request=SimpleNamespace(node=node, config=config),
        )

    with pytest.raises(ValueError) as refused, session(nodes[0]):
        pass
    assert "C_OpenSession returned CKR_SESSION_COUNT" in str(refused.value)
    assert "login" not in str(refused.value) and "login" not in raw.calls
    with session(nodes[1]):
        pass
    assert raw.calls.count("login") == 1

    def stops(properties):
        report = tmp_path / "report.jsonl"
        rows = [
            {
                "$report_type": "TestReport",
                "when": "setup",
                "nodeid": f"{_FILE}::{name}",
                "outcome": outcome,
                "user_properties": each,
            }
            for name, outcome, each in (("test_a", "failed", properties), ("test_b", "passed", []))
        ]
        report.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return profile_auth.profile_user_setup_unverified(report, _FILE)

    assert not stops([list(each) for each in nodes[0].user_properties])
    assert stops([[profile_auth.PROFILE_USER_SETUP_FAILURE, True]]) and stops([])


def test_an_error_of_the_module_after_the_login_still_stops(monkeypatch):
    raw = _Fake()
    monkeypatch.setattr(
        _profile_session, "_open_raw_session", lambda *_a, **_k: (raw, 11, 44, False)
    )
    monkeypatch.setattr(_profile_session, "_record_fixture_cleanup", lambda *_a, **_k: None)

    def login(*_args):
        raise CkrAssertionError("Unexpected CK_RV", rv=ck.CKR_DEVICE_ERROR, operation="C_Login")

    raw.C_Login = login
    request = SimpleNamespace(
        node=SimpleNamespace(user_properties=[]),
        config=SimpleNamespace(stash=pytest.Stash(), getoption=lambda *_a, **_k: False),
    )
    with (
        pytest.raises(ProfileAuthenticationError, match="could not be verified"),
        _profile_session.profile_ro_session(
            None,
            P11TestConfig(module=Path("nonexistent-inert"), pin="fixture"),
            authenticated=True,
            disposable=True,
            fixture_name="fixture",
            request=request,
        ),
    ):
        pass
    assert request.node.user_properties == [(profile_auth.PROFILE_USER_SETUP_FAILURE, True)]


class _Token:
    """A token whose login belongs to the application, as the standard says."""

    def __init__(self, *, always_user=False, most_sessions=9):
        self.always_user, self.most_sessions = always_user, most_sessions
        self.open, self.user, self.next, self.calls = [], False, 10, []
        self.call_log = {}
        self.reset_call_log = self.reset_used_mechanisms = lambda: None

    def available_function_names(self):
        return {"C_OpenSession", "C_GetSessionInfo", "C_Login", "C_Logout", "C_CloseSession"}

    def C_OpenSession(self, _slot, _flags, _app, _notify, session):
        if len(self.open) >= self.most_sessions:
            return ck.CKR_SESSION_COUNT
        self.next += 1
        self.open.append(self.next)
        session._obj.value = self.next
        self.calls.append("open")
        return ck.CKR_OK

    def C_GetSessionInfo(self, sh, info):
        if sh not in self.open:
            return ck.CKR_SESSION_HANDLE_INVALID
        info._obj.slotID, info._obj.flags = 44, ck.CKF_SERIAL_SESSION
        user = self.user or self.always_user
        info._obj.state = ck.CKS_RO_USER_FUNCTIONS if user else ck.CKS_RO_PUBLIC_SESSION
        return ck.CKR_OK

    def C_Login(self, sh, _user, _pin, _length):
        assert sh in self.open and not self.user
        self.user = True
        self.calls.append("login")
        return ck.CKR_OK

    def C_Logout(self, sh):
        assert sh in self.open
        self.user = False
        self.calls.append("logout")
        return ck.CKR_OK

    def C_CloseSession(self, sh):
        self.open.remove(sh)
        self.user = self.user and bool(self.open)
        self.calls.append("close")
        return ck.CKR_OK


def _run_with_one_login(monkeypatch, token, cases, *, one_login=True):
    """Run the cases of one process. Each is a function that gets the token."""
    module, ends = SimpleNamespace(reinit_count=0), []

    def open_session(*_args, **_kwargs):
        handle = ck.CK_SESSION_HANDLE()
        rv = token.C_OpenSession(44, 0, None, None, ctypes.byref(handle))
        if rv != ck.CKR_OK:
            raise CkrAssertionError("C_OpenSession", rv=rv)
        return token, handle.value, 44, False

    monkeypatch.setattr(_profile_session, "_open_raw_session", open_session)
    monkeypatch.setattr(_profile_session, "_open_or_reinit", open_session)
    monkeypatch.setattr(_profile_session, "_record_fixture_cleanup", lambda *_a, **_k: None)
    config = SimpleNamespace(stash=pytest.Stash(), getoption=lambda *_a, **_k: one_login)
    session = SimpleNamespace(addfinalizer=ends.append)
    for case in cases:
        request = SimpleNamespace(
            node=SimpleNamespace(user_properties=[]), config=config, session=session
        )
        with _profile_session.profile_ro_session(
            module,
            P11TestConfig(module=Path("nonexistent-inert"), pin="fixture"),
            authenticated=True,
            disposable=True,
            fixture_name="fixture",
            request=request,
        ) as rs:
            assert token.user, "no case may run without a login"
            case(token, module, rs)
    for end in ends:
        end()
    assert not token.open and not token.user
    return token.calls.count("login")


def _nothing(_token, _module, _rs):
    pass


def _logs_out(token, _module, rs):
    token.C_Logout(rs.sh)
    token.calls.append("the case ends")


def _starts_again(token, module, _rs):
    """C_Finalize and C_Initialize: no session is left, and the handles begin again."""
    token.open, token.user, token.next = [], False, 10
    module.reinit_count += 1
    token.open.append(11)
    token.next = 11


@pytest.mark.parametrize(
    ("cases", "token", "one_login", "logins"),
    [
        ([_nothing] * 5, {}, True, 1),
        ([_nothing] * 5, {}, False, 5),
        ([_nothing, _nothing, _logs_out, _nothing, _nothing], {}, True, 2),
        ([_nothing] * 3, {"always_user": True}, True, 3),
        ([_nothing] * 3, {"most_sessions": 1}, True, 3),
    ],
    ids=["once", "each", "after a logout", "a module that always says USER", "one session"],
)
def test_the_cases_share_a_login_only_while_the_module_confirms_it(
    monkeypatch, cases, token, one_login, logins
):
    assert _run_with_one_login(monkeypatch, _Token(**token), cases, one_login=one_login) == logins


def test_a_kept_session_from_before_a_new_start_is_never_closed(monkeypatch):
    """Its handle can belong to another session then."""
    token = _Token()
    kept = profile_auth.KeptLogin()
    handle = ck.CK_SESSION_HANDLE()
    token.C_OpenSession(44, 0, None, None, ctypes.byref(handle))
    kept.before_login(token, handle.value, 44)
    token.C_Login(handle.value, ck.CKU_USER, b"", 0)
    assert kept.keep(token, handle.value, 44, 0)
    before = list(token.calls)
    assert not kept.is_logged_in(token, handle.value, 44, 1)
    assert token.calls == before and not kept.end()
