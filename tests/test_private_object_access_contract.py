"""Verdict contracts of the private-object access test for public and SO sessions.

The production test runs against a scripted token: one that closes private objects to the
public and security officer sessions must pass whatever codes it refuses with, and one that
lets either session see or use them must fail.
"""

from __future__ import annotations

import ctypes
import itertools
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_VALUE,
    CKF_LOGIN_REQUIRED,
    CKF_RW_SESSION,
    CKF_WRITE_PROTECTED,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_KEY_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_PIN_LOCKED,
    CKR_SESSION_COUNT,
    CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKS_RW_SO_FUNCTIONS,
    CKS_RW_USER_FUNCTIONS,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases import _so_login
from pkcs11_check.testcases import test_access_levels as access_levels
from pkcs11_check.testcases import test_private_object_access as subject
from tests._skip_assert import assert_skips

_PIN = SimpleNamespace(module="fake", slot=0, pin="1234", so_pin="5678")


class _Token:
    """The raw module and the session wrapper (``rs``) in one object."""

    def __init__(
        self, *bugs: str, refusal: int = CKR_OBJECT_HANDLE_INVALID, absent: str = ""
    ) -> None:
        self.bugs, self.refusal, self.absent = set(bugs), int(refusal), absent
        self.raw, self.sh, self.slot_id = self, 1, 0
        self.user: int | None = None
        self.objects: dict[int, dict[int, bytes]] = {}
        self.handles = itertools.count(100)
        self.sessions = itertools.count(2)
        self.found: list[int] = []
        self.key = 0
        self.materials = itertools.count(1)
        self.material: dict[int, int] = {}
        self.logged_out = False
        self.all_closed = False
        self.refused_logins = 0
        self.logouts = 0

    def has_mechanism(self, name: str) -> bool:
        return name not in self.absent.split()

    def has_mechanism_flag(self, name: str, _flag: int) -> bool:
        return self.has_mechanism(name)

    # -- sessions ------------------------------------------------------------
    def C_OpenSession(  # noqa: N802
        self, _slot: int, _flags: int, _app: Any, _notify: Any, out: Any
    ) -> int:
        if "one_session" in self.bugs:
            return int(CKR_SESSION_COUNT)
        out._obj.value = next(self.sessions)
        return int(CKR_OK)

    def C_CloseSession(self, _sh: int) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = 0 if "needs_no_login" in self.bugs else CKF_LOGIN_REQUIRED
        if "write_protected" in self.bugs:
            info._obj.flags |= CKF_WRITE_PROTECTED
        return int(CKR_OK)

    def C_CloseAllSessions(self, _slot: int) -> int:  # noqa: N802
        self.all_closed, self.user = True, None
        return int(CKR_OK)

    def C_GetSessionInfo(self, _sh: int, info: Any) -> int:  # noqa: N802
        states = {int(CKU_USER): CKS_RW_USER_FUNCTIONS, int(CKU_SO): CKS_RW_SO_FUNCTIONS}
        info._obj.state = int(states.get(-1 if self.user is None else self.user, 2))
        info._obj.flags = CKF_RW_SESSION
        return int(CKR_OK)

    def _relogin_refused(self) -> bool:
        if self.bugs & {"pin_incorrect", "pin_locked"}:
            return True
        if "relogin_refused_once" in self.bugs:
            return not self.refused_logins
        if "relogin_needs_logout" in self.bugs:
            return self.logouts < 2
        if "relogin_needs_close_all" in self.bugs:
            return not self.all_closed
        return "relogin_refused" in self.bugs

    def C_Login(self, _sh: int, user: int, _pin: Any, _length: int) -> int:  # noqa: N802
        if user == CKU_USER and self.logged_out and self._relogin_refused():
            self.refused_logins += 1
            if "pin_incorrect" in self.bugs:
                return int(CKR_PIN_INCORRECT)
            if "pin_locked" in self.bugs:
                return int(CKR_PIN_LOCKED)
            return int(CKR_FUNCTION_FAILED)
        if user == CKU_USER and self.user == CKU_SO:
            return int(CKR_USER_ANOTHER_ALREADY_LOGGED_IN)
        if user == CKU_SO and "so_skips" in self.bugs:
            return int(CKR_USER_ANOTHER_ALREADY_LOGGED_IN)
        if user == CKU_SO and "no_so_login" in self.bugs:
            return int(CKR_USER_TYPE_INVALID)
        if user == CKU_SO and "so_login_broken" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        self.user = int(user)
        return int(CKR_OK)

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        if "logout_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        if "logout_does_nothing" in self.bugs:
            return int(CKR_OK)
        if self.user == CKU_SO and "so_logout_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        if self.user == CKU_SO and "so_logout_does_nothing" in self.bugs:
            return int(CKR_OK)
        self.logouts += 1
        if self.user == CKU_USER:
            self.logged_out = True
        if self.user == CKU_USER and "handle_reused" in self.bugs:
            # The owner's handle now names another, public object.
            for handle in [h for h, attrs in self.objects.items() if self._private(attrs)]:
                moved = next(self.handles)
                self.objects[moved] = self.objects.pop(handle)
                self.material[moved] = self.material.pop(handle)
                self.objects[handle] = {int(CKA_VALUE): b"another object"}
                self.material[handle] = next(self.materials)
        elif self.user == CKU_USER and "handles_survive_logout" not in self.bugs:
            # The handles die; a search after the next login gives new ones.
            for handle in [h for h, attrs in self.objects.items() if self._private(attrs)]:
                moved = next(self.handles)
                self.objects[moved] = self.objects.pop(handle)
                self.material[moved] = self.material.pop(handle)
        self.user = None
        return int(CKR_OK)

    # -- access --------------------------------------------------------------
    def _private(self, attrs: dict[int, bytes]) -> bool:
        return attrs.get(int(CKA_PRIVATE)) == b"\x01"

    def _open_to_viewer(self, attrs: dict[int, bytes], way: str) -> bool:
        if self.user == CKU_USER or not self._private(attrs):
            return True
        viewer = "so" if self.user == CKU_SO else "public"
        return f"{viewer}_{way}" in self.bugs

    def _reach(self, handle: int, way: str) -> dict[int, bytes] | None:
        attrs = self.objects.get(handle)
        if attrs is None or not self._open_to_viewer(attrs, way):
            return None
        return attrs

    # -- objects -------------------------------------------------------------
    def _store(self, tmpl: Any, count: int, out: Any) -> int:
        attrs = {
            int(tmpl[i].type): ctypes.string_at(tmpl[i].pValue, tmpl[i].ulValueLen)
            for i in range(count)
        }
        if "private_not_kept" in self.bugs and attrs.get(int(CKA_TOKEN)) == b"\x01":
            attrs[int(CKA_PRIVATE)] = b"\x00"
        handle = next(self.handles)
        self.objects[handle] = attrs
        self.material[handle] = next(self.materials)
        out._obj.value = handle
        return int(CKR_OK)

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        if not count:
            return int(CKR_FUNCTION_FAILED)
        if "no_private_data" in self.bugs:
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        return self._store(tmpl, count, out)

    def C_GenerateKey(  # noqa: N802
        self, _sh: int, _mech: Any, tmpl: Any, count: int, out: Any
    ) -> int:
        return self._store(tmpl, count, out)

    def C_GenerateKeyPair(  # noqa: N802
        self,
        _sh: int,
        _mech: Any,
        public: Any,
        public_count: int,
        private: Any,
        private_count: int,
        public_out: Any,
        private_out: Any,
    ) -> int:
        self._store(public, public_count, public_out)
        return self._store(private, private_count, private_out)

    def C_FindObjectsInit(self, _sh: int, tmpl: Any, count: int) -> int:  # noqa: N802
        wanted = {
            int(tmpl[i].type): ctypes.string_at(tmpl[i].pValue, tmpl[i].ulValueLen)
            for i in range(count)
        }
        self.found = [
            handle
            for handle, attrs in self.objects.items()
            if all(attrs.get(k) == v for k, v in wanted.items())
            and self._open_to_viewer(attrs, "search")
        ]
        if "user_finds_nothing" in self.bugs:
            self.found = []
        return int(CKR_OK)

    def C_FindObjects(self, _sh: int, out: Any, room: int, number: Any) -> int:  # noqa: N802
        batch, self.found = self.found[:room], self.found[room:]
        for index, handle in enumerate(batch):
            out[index] = handle
        number._obj.value = len(batch)
        return int(CKR_OK)

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_GetAttributeValue(  # noqa: N802
        self, _sh: int, handle: int, tmpl: Any, _count: int
    ) -> int:
        attr = tmpl._obj if hasattr(tmpl, "_obj") else tmpl[0]
        attrs = self._reach(handle, "read")
        if attrs is None:
            return self.refusal
        if attr.type == CKA_PRIVATE and "private_readback_fails" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        value = attrs.get(int(attr.type))
        if value is None or (attr.type == CKA_VALUE and "value_sealed" in self.bugs):
            return int(CKR_ATTRIBUTE_SENSITIVE)
        if attr.pValue:
            ctypes.memmove(attr.pValue, value, len(value))
        attr.ulValueLen = len(value)
        return int(CKR_OK)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        if self._reach(handle, "destroy") is None:
            return int(CKR_OBJECT_HANDLE_INVALID)
        del self.objects[handle]
        return int(CKR_OK)

    # -- use -----------------------------------------------------------------
    def _init(self, _sh: int, _mech: Any, handle: int) -> int:
        if "owner_cannot_use" in self.bugs or self._reach(handle, "use") is None:
            return int(CKR_KEY_HANDLE_INVALID)
        self.key = handle
        return int(CKR_OK)

    def _run(self, _sh: int, _data: Any, _length: int, out: Any, size: Any) -> int:
        if "use_refused_late" in self.bugs and self.user != CKU_USER:
            return int(CKR_USER_NOT_LOGGED_IN)
        result = bytes([self.material[self.key]]) * 16
        if "output_differs" in self.bugs and self.user != CKU_USER:
            result = bytes(16)
        ctypes.memmove(out, result, len(result))
        size._obj.value = CK_ULONG(len(result)).value
        return int(CKR_OK)

    C_EncryptInit = C_SignInit = _init
    C_Encrypt = C_Sign = _run


@pytest.fixture(autouse=True)
def _fresh_so_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_so_login, "_SO_PIN_REJECTED", False)


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _run(token: _Token, viewer: str, kind: str) -> str:
    C.clear()
    try:
        subject.test_private_object_is_closed_to(token, _PIN, viewer, kind)
    except pytest.skip.Exception:
        return "skip"
    except pytest.fail.Exception as exc:
        outcome = "xfail" if isinstance(exc, pytest.xfail.Exception) else "fail"
    else:
        outcome = "pass"
    # Nothing that carries a test label stays on the token, unless no login is possible.
    if "relogin_refused" not in token.bugs:
        assert not [attrs for attrs in token.objects.values() if int(CKA_LABEL) in attrs]
    return outcome


_KINDS = ["data", "secret_key", "private_key"]
_VIEWERS = ["public", "so"]


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("viewer", _VIEWERS)
@pytest.mark.parametrize(
    "refusal", [CKR_OBJECT_HANDLE_INVALID, CKR_USER_NOT_LOGGED_IN, CKR_FUNCTION_FAILED], ids=str
)
def test_closed_token_passes(viewer: str, kind: str, refusal: int) -> None:
    assert _run(_Token(refusal=refusal), viewer, kind) == "pass"


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("viewer", _VIEWERS)
def test_a_handle_that_survives_logout_but_reaches_nothing_passes(viewer: str, kind: str) -> None:
    assert _run(_Token("handles_survive_logout"), viewer, kind) == "pass"


@pytest.mark.parametrize("kind", ["secret_key", "private_key"])
@pytest.mark.parametrize("viewer", _VIEWERS)
def test_use_refused_at_the_second_step_passes(viewer: str, kind: str) -> None:
    token = _Token("handles_survive_logout", f"{viewer}_use", "use_refused_late")
    assert _run(token, viewer, kind) == "pass"


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("viewer", _VIEWERS)
@pytest.mark.parametrize(
    ("ways", "text"),
    [
        (("search",), "the search returned it"),
        (("search", "read"), "a found handle reads its label"),
    ],
)
def test_visible_objects_fail(viewer: str, kind: str, ways: tuple[str, ...], text: str) -> None:
    assert _run(_Token(*(f"{viewer}_{way}" for way in ways)), viewer, kind) == "fail"
    assert text in C.get_records()[-1].label


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("viewer", _VIEWERS)
def test_old_handle_that_still_reads_fails(viewer: str, kind: str) -> None:
    token = _Token("handles_survive_logout", f"{viewer}_read")
    assert _run(token, viewer, kind) == "fail"
    assert "the old handle reads its label" in C.get_records()[-1].label


@pytest.mark.parametrize("kind", ["secret_key", "private_key"])
@pytest.mark.parametrize("viewer", _VIEWERS)
def test_found_key_that_works_fails(viewer: str, kind: str) -> None:
    token = _Token(f"{viewer}_search", f"{viewer}_use")
    assert _run(token, viewer, kind) == "fail"
    assert "a found handle can use it" in C.get_records()[-1].label


@pytest.mark.parametrize("viewer", _VIEWERS)
def test_found_data_with_a_sealed_value_is_only_seen(viewer: str) -> None:
    token = _Token(f"{viewer}_search", f"{viewer}_read", "value_sealed")
    assert _run(token, viewer, "data") == "xfail"


@pytest.mark.parametrize("bug", ["private_not_kept", "owner_cannot_use", "user_finds_nothing"])
def test_an_unproven_setup_xfails(bug: str) -> None:
    assert _run(_Token(bug), "public", "secret_key") == "xfail"


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("viewer", _VIEWERS)
def test_a_write_protected_token_is_skipped(viewer: str, kind: str) -> None:
    token = _Token("write_protected")
    assert _run(token, viewer, kind) == "skip"
    assert not token.objects


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("viewer", _VIEWERS)
def test_a_token_with_one_session_is_checked_in_it(viewer: str, kind: str) -> None:
    token = _Token("one_session")
    assert _run(token, viewer, kind) == "pass"


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("viewer", _VIEWERS)
@pytest.mark.parametrize("way", ["search", "read"])
def test_a_token_with_one_session_that_shows_private_objects_fails(
    viewer: str, kind: str, way: str
) -> None:
    bugs = ["one_session", f"{viewer}_{way}"]
    if way == "read":
        bugs.append("handles_survive_logout")
    assert _run(_Token(*bugs), viewer, kind) == "fail"


def test_refused_private_data_skips() -> None:
    """Another test creates a private data object and counts the refusal."""
    assert _run(_Token("no_private_data"), "public", "data") == "skip"


def test_another_so_login_error_is_not_hidden() -> None:
    try:
        subject.test_private_object_is_closed_to(_Token("so_login_broken"), _PIN, "so", "data")
    except CkrAssertionError:
        return
    except pytest.xfail.Exception:
        pytest.fail("the login error became an xfail")
    pytest.fail("the login error was swallowed")


@pytest.mark.parametrize("kind", ["secret_key", "private_key"])
def test_a_use_refused_late_is_not_reported_as_use(kind: str) -> None:
    token = _Token("public_search", "public_use", "use_refused_late")
    assert _run(token, "public", kind) == "fail"
    assert "can use it" not in C.get_records()[-1].label


def test_refused_so_login_xfails() -> None:
    assert _run(_Token("no_so_login"), "so", "data") == "xfail"


@pytest.mark.parametrize(
    ("kind", "absent", "match"),
    [
        ("secret_key", "AES_ECB AES_CBC", "AES_ECB, AES_CBC not supported"),
        ("private_key", "SHA256_RSA_PKCS", "CKM_SHA256_RSA_PKCS not supported"),
    ],
)
def test_skips_without_the_use_mechanism(kind: str, absent: str, match: str) -> None:
    assert_skips(
        subject.test_private_object_is_closed_to,
        _Token(absent=absent),
        _PIN,
        "public",
        kind,
        match=match,
    )


@pytest.mark.parametrize("kind", ["secret_key", "private_key"])
@pytest.mark.parametrize("viewer", _VIEWERS)
def test_old_handle_that_still_works_fails_without_a_label(viewer: str, kind: str) -> None:
    token = _Token("handles_survive_logout", f"{viewer}_use")
    assert _run(token, viewer, kind) == "fail"
    assert C.get_records()[-1].label.endswith(": the old handle can use it")


@pytest.mark.parametrize("kind", ["secret_key", "private_key"])
@pytest.mark.parametrize("viewer", _VIEWERS)
def test_a_reused_handle_that_works_passes(viewer: str, kind: str) -> None:
    assert _run(_Token("handle_reused"), viewer, kind) == "pass"


@pytest.mark.parametrize("kind", ["secret_key", "private_key"])
def test_use_of_a_labelled_object_fails_whatever_it_gives(kind: str) -> None:
    token = _Token("handles_survive_logout", "public_read", "public_use", "output_differs")
    assert _run(token, "public", kind) == "fail"
    assert "the old handle can use it" in C.get_records()[-1].label
    token = _Token("public_search", "public_use", "output_differs")
    assert _run(token, "public", kind) == "fail"
    assert "a found handle can use it" in C.get_records()[-1].label


def test_a_refused_logout_is_not_a_policy_failure() -> None:
    with pytest.raises(CkrAssertionError) as refused:
        _run(_Token("logout_refused"), "public", "secret_key")
    assert (refused.value.operation, refused.value.rv) == ("C_Logout", CKR_FUNCTION_FAILED)
    assert C.get_records() == []


@pytest.mark.parametrize(
    ("bug", "viewer"),
    [("logout_does_nothing", "public"), ("public_search", "public"), ("so_search", "so")],
)
def test_a_token_that_needs_no_login_may_show_everything(bug: str, viewer: str) -> None:
    assert _run(_Token("needs_no_login", bug), viewer, "secret_key") == "skip"
    assert _run(_Token(bug), viewer, "secret_key") == "fail"


def test_a_logout_that_does_nothing_fails() -> None:
    assert _run(_Token("logout_does_nothing"), "public", "secret_key") == "fail"
    assert "login is still in place" in C.get_records()[-1].summary


@pytest.mark.parametrize(
    "bug", ["relogin_refused_once", "relogin_needs_logout", "relogin_needs_close_all"]
)
def test_cleanup_retries_the_login_and_records_the_refusal(bug: str) -> None:
    token = _Token(bug)
    assert _run(token, "public", "secret_key") == "xfail"
    record = C.get_records()[-1]
    assert (record.operation, record.actual_ckr) == ("C_Login", "CKR_FUNCTION_FAILED")
    assert "stays on the token" not in record.label
    assert token.all_closed is (bug == "relogin_needs_close_all")


@pytest.mark.parametrize("bug", ["pin_incorrect", "pin_locked"])
def test_a_refused_pin_is_not_tried_again(bug: str) -> None:
    token = _Token(bug, "relogin_refused")
    assert _run(token, "public", "secret_key") == "xfail"
    assert token.refused_logins == 1
    assert not token.all_closed
    assert "stays on the token" in C.get_records()[-1].label


def test_a_refused_officer_logout_is_not_called_ok() -> None:
    with pytest.raises(CkrAssertionError) as refused:
        _run(_Token("so_logout_refused"), "so", "secret_key")
    assert (refused.value.operation, refused.value.rv) == ("C_Logout", CKR_FUNCTION_FAILED)
    # The user cannot log in again after that, which is a record of its own.
    assert "fail" not in [record.outcome for record in C.get_records()]


def test_an_officer_logout_that_does_nothing_fails() -> None:
    assert _run(_Token("so_logout_does_nothing"), "so", "secret_key") == "fail"
    assert "login is still in place" in C.get_records()[0].summary


def test_a_skip_does_not_hide_a_refused_relogin() -> None:
    assert _run(_Token("so_skips"), "so", "secret_key") == "skip"
    assert _run(_Token("so_skips", "relogin_refused"), "so", "secret_key") == "xfail"


def test_a_refused_relogin_keeps_a_failure() -> None:
    token = _Token("public_search", "relogin_refused")
    assert _run(token, "public", "secret_key") == "fail"


def test_a_refused_relogin_alone_xfails() -> None:
    assert _run(_Token("relogin_refused"), "public", "secret_key") == "xfail"
    assert C.get_records()[-1].operation == "C_Login"


@pytest.mark.parametrize(
    ("bugs", "outcome"),
    [
        ((), "pass"),
        # A token that makes the key public shows it to the officer.
        (("private_not_kept",), "xfail"),
        (("so_search",), "fail"),
    ],
)
def test_the_access_level_so_test_agrees(bugs: tuple[str, ...], outcome: str) -> None:
    method = access_levels.TestSOSessionCapabilities().test_so_cannot_use_private_crypto_keys
    try:
        method(_Token(*bugs), _PIN)
    except pytest.fail.Exception as exc:
        assert outcome == ("xfail" if isinstance(exc, pytest.xfail.Exception) else "fail")
    else:
        assert outcome == "pass"


def test_the_access_level_so_test_removes_its_key_when_the_readback_fails() -> None:
    token = _Token("private_readback_fails")
    method = access_levels.TestSOSessionCapabilities().test_so_cannot_use_private_crypto_keys
    with pytest.raises(CkrAssertionError):
        method(token, _PIN)
    assert not [attrs for attrs in token.objects.values() if int(CKA_LABEL) in attrs]
