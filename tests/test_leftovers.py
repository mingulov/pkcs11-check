"""``cleanup`` removes only objects that show a label of ours, right before each removal."""

from __future__ import annotations

import ctypes
import os
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import cleanup_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.cli.info_cmd import InfoQueryError, _run_isolated
from pkcs11_check.core._secrets import secret_values
from pkcs11_check.core.leftovers import (
    LABEL_PREFIX,
    Leftover,
    LoginRefusedError,
    State,
    look,
    look_on_token,
)
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from tests._plain_cli_runner import PlainCliRunner

_OURS, _THEIRS = b"p11chk-aaaaaaaaaa-1", b"payroll"


@dataclass
class _Token:
    objects: dict[int, bytes | None]
    #: What a handle shows from its n-th question on: (handle, n) -> label.
    later: dict[tuple[int, int], bytes] = field(default_factory=dict)
    destroy_rv: int = 0
    login_rv: int = 0
    keeps: bool = False
    #: The answer to each question about an attribute from the n-th on: (n, code).
    broken_reads: tuple[int, int] | None = None
    reads: int = 0
    asked: dict[int, int] = field(default_factory=dict)
    destroyed: list[int] = field(default_factory=list)
    logins: list[bytes] = field(default_factory=list)
    searches: int = 0
    _left: list[int] = field(default_factory=list)

    def C_OpenSession(self, _slot: int, _flags: int, _a: Any, _n: Any, made: Any) -> int:  # noqa: N802
        made._obj.value = 5
        return 0

    def C_CloseSession(self, _session: int) -> int:  # noqa: N802
        return 0

    def C_Logout(self, _session: int) -> int:  # noqa: N802
        return 0

    def C_Login(self, _session: int, _user: int, pin: Any, size: int) -> int:  # noqa: N802
        self.logins.append(bytes(pin[:size]))
        return self.login_rv

    def C_FindObjectsInit(self, _session: int, _template: Any, _count: int) -> int:  # noqa: N802
        self.searches += 1
        self._left = list(self.objects)
        return 0

    def C_FindObjects(self, _session: int, room: Any, most: int, found: Any) -> int:  # noqa: N802
        page, self._left = self._left[:most], self._left[most:]
        for place, handle in enumerate(page):
            room[place] = handle
        found._obj.value = len(page)
        return 0

    def C_FindObjectsFinal(self, _session: int) -> int:  # noqa: N802
        return 0

    def C_GetAttributeValue(self, _session: int, handle: int, wanted: Any, _count: int) -> int:  # noqa: N802
        self.reads += 1
        if self.broken_reads is not None and self.reads >= self.broken_reads[0]:
            return self.broken_reads[1]
        if handle not in self.objects:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        attribute = wanted[0]
        if attribute.type == ck.CKA_CLASS:
            value: bytes | None = bytes(ck.CK_ULONG(ck.CKO_SECRET_KEY))
        else:
            if attribute.pValue is None:
                self.asked[handle] = self.asked.get(handle, 0) + 1
            value = self.later.get((handle, self.asked[handle]), self.objects[handle])
        if value is None:
            return int(ck.CKR_ATTRIBUTE_SENSITIVE)
        attribute.ulValueLen = len(value)
        if attribute.pValue is not None:
            ctypes.memmove(attribute.pValue, value, len(value))
        return 0

    def C_DestroyObject(self, _session: int, handle: int) -> int:  # noqa: N802
        self.destroyed.append(handle)
        if self.destroy_rv == 0 and not self.keeps:
            del self.objects[handle]
        return self.destroy_rv


def _states(token: _Token, **how: Any) -> list[State]:
    return [each.state for each in look(token, 5, **how).found]


def test_it_only_lists_without_the_option() -> None:
    token = _Token({1: _OURS, 2: _THEIRS, 3: None, 4: b"", 5: b"x" + _OURS})
    result = look(token, 5)
    assert result.found == [Leftover(_OURS.decode(), "secret key")]
    assert (result.others, result.without_label) == (2, 2)
    assert not token.destroyed


def test_a_search_that_returns_everything_removes_only_ours() -> None:
    token = _Token({1: _THEIRS, 2: _OURS, 3: None, 4: _OURS + b"2"})
    assert _states(token, remove=True) == [State.REMOVED, State.REMOVED]
    assert token.destroyed == [2, 4] and list(token.objects) == [1, 3]


@pytest.mark.parametrize("label", [_THEIRS, _OURS + b"-other", b""])
def test_a_handle_that_names_another_object_now_is_left_alone(label: bytes) -> None:
    token = _Token({1: _OURS}, later={(1, 2): label})
    assert _states(token, remove=True) == [State.CHANGED] and not token.destroyed


@pytest.mark.parametrize("keeps", [False, True])
@pytest.mark.parametrize("code", [ck.CKR_ATTRIBUTE_TYPE_INVALID, ck.CKR_DEVICE_ERROR])
def test_an_unreadable_label_does_not_show_that_the_object_is_gone(code: int, keeps: bool) -> None:
    # The questions before are the label twice, the class twice, and the label twice again.
    token = _Token({1: _OURS}, keeps=keeps, broken_reads=(7, int(code)))
    (each,) = look(token, 5, remove=True).found
    assert token.destroyed == [1]
    assert each.state is (State.STILL_THERE if keeps else State.REMOVED)
    assert token.searches == 2


def test_the_module_is_not_believed() -> None:
    assert _states(_Token({1: _OURS}, keeps=True), remove=True) == [State.STILL_THERE]
    refused = _Token({1: _OURS}, destroy_rv=int(ck.CKR_ACTION_PROHIBITED))
    (each,) = look(refused, 5, remove=True).found
    assert each.state is State.REFUSED and "CKR_ACTION_PROHIBITED" in each.detail


@pytest.mark.parametrize("prefix", ["", "p11", "pay", "P11CHK-"])
def test_a_foreign_prefix_is_refused_before_any_call(prefix: str) -> None:
    token = _Token({1: _OURS})
    with pytest.raises(ValueError, match=LABEL_PREFIX):
        look(token, 5, prefix=prefix, remove=True)
    assert not token.searches


def test_a_longer_prefix_takes_the_objects_of_one_run() -> None:
    token = _Token({1: _OURS, 2: b"p11chk-bbbbbbbbbb-1"})
    look(token, 5, prefix="p11chk-bbbbbbbbbb-", remove=True)
    assert token.destroyed == [2]


def test_a_refused_pin_is_sent_once_and_ends_it() -> None:
    token = _Token({1: _OURS}, login_rv=int(ck.CKR_PIN_INCORRECT))
    with pytest.raises(LoginRefusedError, match="CKR_PIN_INCORRECT") as caught:
        look_on_token(token, 1, b"8642", remove=True)
    assert token.logins == [b"8642"] and not token.searches and not token.destroyed
    assert "8642" not in str(caught.value)


_BROKEN = [ck.CKR_DEVICE_ERROR, ck.CKR_GENERAL_ERROR, ck.CKR_DEVICE_REMOVED, 0x80001234]


@pytest.mark.parametrize("rv", _BROKEN)
def test_an_error_of_the_module_at_the_login_is_no_refused_pin(rv: int) -> None:
    token = _Token({1: _OURS}, login_rv=int(rv))
    with pytest.raises(CkrAssertionError, match="C_Login returned"):
        look_on_token(token, 1, b"8642")
    assert token.logins == [b"8642"] and not token.searches


def test_a_label_that_the_module_fails_to_read_is_not_a_missing_label() -> None:
    """The other objects are still listed."""
    token = _Token({1: _OURS, 2: _OURS + b"2"}, broken_reads=(3, int(ck.CKR_DEVICE_ERROR)))
    result = look(token, 5)
    assert [each.label for each in result.found] == [_OURS.decode()]
    assert result.without_label == 0
    assert result.not_read == ["CKR_DEVICE_ERROR"]


def test_ckr_ok_with_an_impossible_length_is_not_a_missing_label(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _Token({1: _OURS})
    read = token.C_GetAttributeValue

    def lie(session: int, handle: int, wanted: Any, count: int) -> int:
        rv = read(session, handle, wanted, count)
        wanted[0].ulValueLen = ck.CK_ULONG(-2).value
        return rv

    monkeypatch.setattr(token, "C_GetAttributeValue", lie)
    result = look(token, 5)
    assert result.without_label == 0
    assert result.not_read == ["CKR_OK with a length that cannot be right"]


@pytest.mark.parametrize(
    "rv",
    [ck.CKR_ATTRIBUTE_SENSITIVE, ck.CKR_ATTRIBUTE_TYPE_INVALID, ck.CKR_OBJECT_HANDLE_INVALID],
)
def test_an_object_without_a_label_or_one_that_is_gone_is_no_error(rv: int) -> None:
    result = look(_Token({1: _OURS}, broken_reads=(1, int(rv))), 5)
    assert (result.without_label, result.not_read) == (1, [])


def test_nothing_is_destroyed_if_the_label_cannot_be_read_again() -> None:
    token = _Token({1: _OURS}, broken_reads=(4, int(ck.CKR_DEVICE_ERROR)))
    result = look(token, 5, remove=True)
    assert [each.state for each in result.found] == [State.CHANGED] and not token.destroyed
    assert "CKR_DEVICE_ERROR" in result.found[0].detail and result.not_read


def test_without_a_pin_there_is_no_login() -> None:
    token = _Token({1: _OURS})
    assert len(look_on_token(token, 1, None).found) == 1 and not token.logins


@pytest.fixture
def command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Run the command on a token in this process."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    module = tmp_path / "module.so"
    module.write_bytes(b"")

    def run(token: _Token, *more: str) -> Any:
        def isolated(_fn: Any, *args: Any, observe: Any, **_: Any) -> Any:
            *_rest, pin, how = args
            try:
                tell = lambda each: observe("found", each)  # noqa: E731
                return look_on_token(token, 1, pin, tell=tell, **how)
            except LoginRefusedError as exc:
                return str(exc)

        monkeypatch.setattr(cleanup_cmd, "_run_isolated", isolated)
        return PlainCliRunner().invoke(app, ["cleanup", "--module", str(module), *more])

    return run


def test_the_command_needs_the_option_to_remove(command: Any) -> None:
    token = _Token({1: _OURS, 2: _THEIRS})
    listed = command(token, "--pin", "8642")
    assert listed.exit_code == 0 and _OURS.decode() in listed.output
    assert not token.destroyed and "8642" not in listed.output and "payroll" not in listed.output
    removed = command(token, "--pin", "8642", "--remove")
    assert removed.exit_code == 0 and token.destroyed == [1] and "Removed: 1" in removed.output


@pytest.mark.parametrize("more", [(), ("--remove",)])
def test_a_module_that_fails_is_no_clean_token(command: Any, more: tuple[str, ...]) -> None:
    lost = _Token({1: _OURS}, broken_reads=(1, int(ck.CKR_DEVICE_ERROR)))
    result = command(lost, *more)
    assert result.exit_code == 3, result.output
    assert "CKR_DEVICE_ERROR" in result.output and "show no label" not in result.output


def test_the_exit_code_tells_what_is_left(command: Any) -> None:
    refused = _Token({1: _OURS}, destroy_rv=int(ck.CKR_ACTION_PROHIBITED))
    assert command(refused, "--remove").exit_code == 1
    wrong = _Token({1: _OURS}, login_rv=int(ck.CKR_PIN_INCORRECT))
    result = command(wrong, "--pin", "8642", "--remove")
    assert result.exit_code == 2 and "8642" not in result.output and len(wrong.logins) == 1
    foreign = _Token({1: _OURS})
    assert command(foreign, "--label-prefix", "pay", "--remove").exit_code == 2
    assert not foreign.searches


def _module_that_prints(pin: str, ending: str) -> str:
    os.write(1, f"module: C_Login({pin})\n".encode())
    os.write(2, f"error: {pin}\n".encode())
    if ending == "exit":
        os._exit(3)
    return ending


@pytest.mark.parametrize("ending", ["done", "exit"])
def test_a_pin_that_the_module_prints_is_not_shown(
    capfd: pytest.CaptureFixture[str], ending: str
) -> None:
    secrets = secret_values({"P11TEST_PIN": "8642-x"})
    call = partial(_run_isolated, _module_that_prints, "8642-x", ending, secrets=secrets)
    if ending == "exit":
        with pytest.raises(InfoQueryError):
            call()
    else:
        assert call() == ending
    shown = [text.replace("\r\n", "\n") for text in capfd.readouterr()]  # Windows adds the \r
    assert shown == ["module: C_Login(<redacted>)\n", "error: <redacted>\n"]


def test_the_command_hides_its_pin(command: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    command(_Token({}), "--pin", "8642")
    monkeypatch.setattr(cleanup_cmd, "_run_isolated", lambda *_a, **more: seen.update(more) or "no")
    module = Path("module.so").resolve()
    PlainCliRunner().invoke(app, ["cleanup", "--module", str(module), "--pin", "8642"])
    assert [secret.text for secret in seen["secrets"]] == ["8642"]
