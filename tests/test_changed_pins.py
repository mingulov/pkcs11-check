"""A destructive test changes the PIN of the token: nothing may use up the tries of a real one.

The other PIN looks like the given one, the old one comes back, and if it does not, the run ends
before another login. Scripted tokens stand in for the module.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped, XFailed
from pydantic import SecretStr

from pkcs11_check import classification, fixtures
from pkcs11_check.core import changed_pins
from pkcs11_check.core.provider_workers import WORKER_ENV
from pkcs11_check.raw import bootstrap
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _changed_pin, _so_login, test_access_levels, test_so_pin
from pkcs11_check.testcases._changed_pin import other_pin_like, run_null_pin_probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from tests.test_run_supervision import posix
from tests.test_shard_worker import (  # noqa: F401  # fixtures
    _build_plan,
    _invoke,
    _preserve_env,
    _receipt,
    qe3_so,
)

OK, INVALID = int(ck.CKR_OK), int(ck.CKR_PIN_INVALID)
WRITER, READER = int(ck.CKF_RW_SESSION), int(ck.CKF_PROTECTED_AUTHENTICATION_PATH)
USER, SO = int(ck.CKU_USER), int(ck.CKU_SO)
PIN, SO_PIN = b"739182", b"56785678"


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    monkeypatch.setattr(changed_pins, "_stopped", None)
    monkeypatch.setattr(_so_login, "_SO_PIN_REJECTED", False)
    monkeypatch.setenv(changed_pins.FOLDER_ENV, str(tmp_path))
    monkeypatch.delenv(WORKER_ENV, raising=False)
    classification.clear()
    yield
    classification.clear()


@posix
def test_the_folder_is_private_and_comes_with_the_first_text(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    folder = changed_pins.new_folder()
    assert folder.parent == tmp_path and folder != changed_pins.new_folder()
    monkeypatch.setenv(changed_pins.FOLDER_ENV, str(folder))
    changed_pins.clear()
    changed_pins.process_ended(os.environ)
    assert changed_pins.left(folder) == [] and not changed_pins.run_is_over(os.environ)
    assert not folder.exists()
    changed_pins.note("text")
    assert folder.stat().st_mode & 0o077 == 0 and changed_pins.left(folder) == ["text"]


# --- the other PIN ---


@pytest.mark.parametrize("pin", ["1234", "739182", "0", "12", "abcd", "Ab-1xY", "a" * 64])
def test_the_other_pin_has_the_length_and_the_kinds_of_the_given_one(pin: str) -> None:
    for _ in range(50):
        new = other_pin_like(pin.encode(), 1, 255).decode()
        assert len(new) == len(pin) and new[0] != pin[0]
        for kind in (str.isdigit, str.islower, str.isupper):
            assert [kind(char) for char in new] == [kind(char) for char in pin]


@pytest.mark.parametrize(
    ("shortest", "longest", "length"), [(4, 8, 6), (8, 12, 8), (4, 5, 5), (0, 0, 6), (6, 0, 6)]
)
def test_the_other_pin_keeps_to_the_limits_of_the_token(
    shortest: int, longest: int, length: int
) -> None:
    assert len(other_pin_like(PIN, shortest, longest)) == length


def _runs(pin: str) -> bool:
    return any(_changed_pin._in_a_row(pin[end - 3 : end]) for end in range(3, len(pin) + 1))


@pytest.mark.parametrize("pin", ["1234", "----", "Ab12", "9" * 40])
def test_the_other_pin_is_not_easy_to_guess(pin: str) -> None:
    assert _runs("7111") and _runs("1234") and _runs("9876") and not _runs("1357")
    for _ in range(100):
        new = other_pin_like(pin.encode()).decode()
        half = len(new) // 2
        assert not _runs(new) and new[:half] != new[half:]


# --- the change and the way back ---


class Token:
    """Counts the wrong tries. ``refuse`` names the calls that do not take the former PIN."""

    def __init__(self, *refuse: str, change: int = OK, late: bool = False) -> None:
        self.pins = {USER: PIN, SO: SO_PIN}
        self.refuse, self.change, self.late = refuse, change, late
        self.who: int | None = None
        self.wrong = 0
        self.asked: list[str] = []
        self.sent: list[bytes] = []
        self.flags, self.session = 0, WRITER

    def C_GetTokenInfo(self, _slot: int, ref: Any) -> int:  # noqa: N802
        ref._obj.flags = self.flags
        ref._obj.ulMinPinLen, ref._obj.ulMaxPinLen = 4, 255
        return OK

    def C_GetSessionInfo(self, _sh: int, ref: Any) -> int:  # noqa: N802
        ref._obj.flags = self.session
        return OK

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        self.who = None
        return OK

    def C_Login(self, _sh: int, user: int, pin: Any, _length: int) -> int:  # noqa: N802
        if bytes(pin) != self.pins[int(user)]:
            self.wrong += 1
            return int(ck.CKR_PIN_INCORRECT)
        self.who = int(user)
        return OK

    def _set(self, name: str, pin: bytes) -> None:
        self.asked.append(name)
        self.sent.append(pin)
        former = pin == PIN
        answer = INVALID if former and name in self.refuse else OK if former else self.change
        if answer == OK and former and "lie" in self.refuse and name == "C_SetPIN":
            return
        if answer == OK or (self.late and not former):
            self.pins[USER] = pin
        if answer != OK:
            raise CkrAssertionError(f"Unexpected CK_RV from {name}", answer)

    def set_pin(self, _raw: Any, _sh: int, old: bytes, new: bytes) -> None:
        assert old == self.pins[USER], "a wrong try"
        self._set("C_SetPIN", new)

    def init_pin(self, _raw: Any, _sh: int, new: bytes) -> None:
        assert self.who == SO
        self._set("C_InitPIN", new)


def _run(monkeypatch: pytest.MonkeyPatch, token: Token, which: str, so_pin: bytes | None) -> None:
    from pkcs11_check.raw import recipes

    for module in (_so_login, test_access_levels, test_so_pin):
        monkeypatch.setattr(module, "raw_open_session", lambda *_a: 2)
        monkeypatch.setattr(module, "close_session_quietly", lambda *_a: None)
    monkeypatch.setattr(
        "pkcs11_check.testcases._further_session.open_session", lambda *_a, **_k: 2, raising=False
    )
    for module in (recipes, _changed_pin, test_so_pin):
        monkeypatch.setattr(module, "set_pin", token.set_pin)
        monkeypatch.setattr(module, "init_pin", token.init_pin, raising=False)
    monkeypatch.setattr(test_so_pin, "gen_aes_key", lambda *_a: 5)
    monkeypatch.setattr(test_so_pin, "destroy_quietly", lambda *_a: None)
    config = SimpleNamespace(pin=PIN.decode(), so_pin=so_pin.decode() if so_pin else None, slot=0)
    rs = SimpleNamespace(raw=token, slot_id=7, sh=1)
    if which == "C_SetPIN":
        test_so_pin.TestSetPIN().test_set_pin_changes_pin(rs, config)
    else:
        test_access_levels.TestSOSessionCapabilities().test_so_can_init_pin(rs, config)


BOTH = pytest.mark.parametrize("which", ["C_SetPIN", "C_InitPIN"])


@BOTH
def test_the_former_pin_is_back_after_the_test(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, which: str
) -> None:
    token = Token()
    _run(monkeypatch, token, which, SO_PIN)
    assert (token.pins[USER], token.wrong) == (PIN, 0)
    assert token.asked == [which, "C_SetPIN"]
    assert token.sent[0].isdigit() and len(token.sent[0]) == len(PIN)
    assert not list(tmp_path.iterdir()) and changed_pins.why_stopped() is None


@BOTH
def test_the_officer_sets_a_pin_that_the_user_may_not_repeat(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, which: str
) -> None:
    token = Token("C_SetPIN")
    _run(monkeypatch, token, which, SO_PIN)
    assert (token.pins[USER], token.wrong) == (PIN, 0)
    assert token.asked[-2:] == ["C_SetPIN", "C_InitPIN"]
    assert not list(tmp_path.iterdir()) and changed_pins.why_stopped() is None


@pytest.mark.parametrize(
    ("which", "so_pin"), [("C_SetPIN", SO_PIN), ("C_SetPIN", None), ("C_InitPIN", SO_PIN)]
)
def test_a_pin_that_stays_changed_ends_the_run_and_is_named(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, which: str, so_pin: bytes | None
) -> None:
    token = Token("C_SetPIN", "C_InitPIN")
    _run(monkeypatch, token, which, so_pin)
    assert token.wrong == 0 and token.asked.count("C_InitPIN") <= 2
    [text] = changed_pins.left(tmp_path)
    assert f"is {token.pins[USER].decode()} now" in text and "slot 0" in text
    assert PIN.decode() not in text and SO_PIN.decode() not in text
    reason = changed_pins.why_stopped()
    assert reason and token.pins[USER].decode() not in reason  # only the command names it
    monkeypatch.delenv(changed_pins.FOLDER_ENV)
    assert token.pins[USER].decode() in str(changed_pins.why_stopped())  # pytest without it


@pytest.mark.parametrize(
    ("known", "so_pin", "wrong", "stops"),
    [
        ("configured", None, 0, False),
        ("other", None, 0, False),
        ("unknown", SO_PIN, 0, True),
        ("unknown", None, 0, True),
        ("raises", SO_PIN, 0, True),
    ],
)
def test_other_processes_change_the_pin(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    known: str,
    so_pin: bytes | None,
    wrong: int,
    stops: bool,
) -> None:
    """No login of this process tries to find out which PIN the token has."""
    token = Token()
    monkeypatch.setattr(_changed_pin, "set_pin", token.set_pin)
    monkeypatch.setattr(_changed_pin, "init_pin", token.init_pin)
    monkeypatch.setattr(_so_login, "raw_open_session", lambda *_a: 2)
    monkeypatch.setattr(_so_login, "close_session_quietly", lambda *_a: None)
    monkeypatch.setattr(
        "pkcs11_check.testcases._further_session.open_session", lambda *_a, **_k: 2, raising=False
    )
    rs = SimpleNamespace(raw=token, slot_id=7, sh=1)
    config = SimpleNamespace(pin=PIN.decode(), so_pin=so_pin and so_pin.decode(), slot=0)

    def change(new: bytes) -> str:
        assert "may be" in changed_pins.left(tmp_path)[0]  # if this process ends right now
        if known == "raises":
            raise InterruptedError
        if known != "configured":
            token.pins[USER] = new
        return known

    ended = pytest.raises(InterruptedError) if known == "raises" else contextlib.nullcontext()
    with ended, _changed_pin.ChangedPin(rs, config, PIN) as pin:
        pin.set_elsewhere(change)
    assert token.wrong == wrong and (changed_pins.why_stopped() is not None) == stops
    assert bool(changed_pins.left(tmp_path)) == stops
    assert stops or token.pins[USER] == PIN
    if known == "unknown":
        assert not token.sent and token.who is None
        assert "--pin" not in changed_pins.left(tmp_path)[0]


def test_a_module_that_only_claims_to_set_the_former_pin_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = Token("lie")
    with pytest.raises(Failed, match="C_SetPIN returned CKR_OK, but C_Login refuses"):
        _run(monkeypatch, token, "C_SetPIN", SO_PIN)
    assert (token.pins[USER], token.wrong) == (PIN, 1)
    assert changed_pins.why_stopped() is None


@BOTH
def test_a_refused_change_costs_no_try(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, which: str
) -> None:
    token = Token(change=INVALID)
    with pytest.raises(Skipped):
        _run(monkeypatch, token, which, SO_PIN)
    assert token.wrong == 0 and token.asked == [which]
    assert not list(tmp_path.iterdir())


LIES = (
    ck.CKR_PIN_INCORRECT,
    ck.CKR_PIN_LOCKED,
    ck.CKR_SESSION_READ_ONLY,
    ck.CKR_TOKEN_NOT_INITIALIZED,
    ck.CKR_USER_NOT_LOGGED_IN,
)


@BOTH
@pytest.mark.parametrize("answer", LIES, ids=str)
def test_a_change_that_denies_the_login_before_it_fails(
    monkeypatch: pytest.MonkeyPatch, which: str, answer: int
) -> None:
    with pytest.raises(Failed, match=f"{which} returned CKR_.* right after a login that worked"):
        _run(monkeypatch, Token(change=int(answer)), which, SO_PIN)


@BOTH
@pytest.mark.parametrize(
    ("answer", "flags", "state", "end"),
    [
        (ck.CKR_FUNCTION_NOT_SUPPORTED, 0, WRITER, Skipped),
        (ck.CKR_PIN_TOO_WEAK, 0, WRITER, Skipped),
        (ck.CKR_SESSION_READ_ONLY, 0, 0, Skipped),
        (ck.CKR_ARGUMENTS_BAD, READER, WRITER, Skipped),
        (ck.CKR_ARGUMENTS_BAD, 0, WRITER, XFailed),
        (0x1234, 0, WRITER, CkrAssertionError),
    ],
)
def test_other_refusals_of_a_change(
    monkeypatch: pytest.MonkeyPatch, which: str, answer: int, flags: int, state: int, end: Any
) -> None:
    token = Token(change=int(answer))
    token.flags, token.session = flags, state
    if flags and which == "C_InitPIN":
        pytest.skip("so_session sends no SO PIN to such a token")
    with pytest.raises(end):
        _run(monkeypatch, token, which, SO_PIN)


@pytest.mark.parametrize("late", [False, True], ids=["not-changed", "changed-all-the-same"])
def test_after_an_error_of_the_device_the_pin_is_checked_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, late: bool
) -> None:
    token = Token(change=int(ck.CKR_FUNCTION_FAILED), late=late)
    with pytest.raises(XFailed):
        _run(monkeypatch, token, "C_SetPIN", SO_PIN)
    assert token.wrong == int(late)
    assert (changed_pins.why_stopped() is not None) is late
    assert len(changed_pins.left(tmp_path)) == int(late)


class _Stop(BaseException):
    """Like a time limit that ends the call."""


@pytest.mark.parametrize("former", [False, True], ids=["change", "restore"])
def test_a_test_that_is_cut_off_ends_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, former: bool
) -> None:
    class Slow(Token):
        def _set(self, name: str, pin: bytes) -> None:
            if (pin == PIN) is former:
                raise _Stop
            super()._set(name, pin)

    token = Slow()
    with pytest.raises(_Stop):
        _run(monkeypatch, token, "C_SetPIN", SO_PIN)
    assert token.wrong == 0 and changed_pins.why_stopped() is not None
    (text,) = changed_pins.left(tmp_path)
    assert "may be" in text and "it still has the configured one" in text
    assert "--pin" not in text  # it can be a wrong try


# --- calls with a NULL PIN ---


_USER, _OFFICER = SecretStr(PIN.decode()), SecretStr(SO_PIN.decode())


def _probe(
    monkeypatch: pytest.MonkeyPatch, *answers: str, so: bool = True, which: str = "init_pin_null"
) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    left = list(answers)

    def run(_probe: str, params: dict[str, Any], **options: Any) -> ProbeResult:
        calls.append({**params, **options})
        return ProbeResult(returncode=0, stdout=left.pop(0).replace(" ", "\n"), stderr="")

    monkeypatch.setattr(_changed_pin, "run_probe", run)
    config = SimpleNamespace(
        module="m.so", slot=3, pin=SecretStr(PIN.decode()), so_pin=SecretStr(SO_PIN.decode())
    )
    run_null_pin_probe(which, config, so=so)
    assert not left
    return calls


WRONG, UNSET = int(ck.CKR_PIN_INCORRECT), int(ck.CKR_USER_PIN_NOT_INITIALIZED)


@pytest.mark.parametrize("so", [True, False])
def test_good_logins_follow_a_null_pin(monkeypatch: pytest.MonkeyPatch, so: bool) -> None:
    [call] = _probe(monkeypatch, "rv=7 so_login_after=0 user_login_after=0 logins_done=1", so=so)
    assert call["pins_after"] == (PIN.decode(), SO_PIN.decode() if so else None)
    assert call["pin"] is None and PIN.decode() not in str(call["which"])
    assert changed_pins.why_stopped() is None


def test_a_probe_that_died_is_followed_by_one_that_logs_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _probe(monkeypatch, "", "so_login_after=0 user_login_after=0 logins_done=1")
    assert [call["which"] for call in calls] == ["init_pin_null", "good_logins"]
    assert changed_pins.why_stopped() is None


@pytest.mark.parametrize(
    "answer",
    [
        f"rv=0 user_login_after={WRONG} logins_done=1",
        f"rv=0 so_login_after=0 user_login_after={UNSET} logins_done=1",
        f"rv=0 so_login_after={int(ck.CKR_SESSION_HANDLE_INVALID)} logins_done=1",
        f"rv=7 user_login_after={WRONG} logins_done=1",
    ],
)
def test_a_null_pin_that_changed_a_pin_ends_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: str
) -> None:
    _probe(monkeypatch, answer)
    assert changed_pins.why_stopped() is not None
    [text] = changed_pins.left(tmp_path)
    assert "slot 3" in text and PIN.decode() not in text and SO_PIN.decode() not in text


def test_no_null_pin_without_a_configured_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    """A token with a PIN reader would ask somebody for the PIN."""
    monkeypatch.setattr(_changed_pin, "run_probe", lambda *_a, **_k: pytest.fail("sent"))
    with pytest.raises(Skipped):
        run_null_pin_probe("login_null_pin", SimpleNamespace(pin=None, so_pin=_OFFICER), so=False)


def test_an_so_pin_that_is_configured_wrong_is_sent_once(monkeypatch: pytest.MonkeyPatch) -> None:
    _probe(monkeypatch, f"rv=7 so_login_after={WRONG} logins_done=1")
    assert changed_pins.why_stopped() is None and _so_login.so_pin_refused()


# --- the run ---

# Every process of the command gets the answer of a working module from the capability check.
SITE = """
from pkcs11_check.core import preflight
from pkcs11_check.core.process_check import ProcessCheck
def ready(*args, output_path=None, **kwargs):
    manifest = preflight.CapabilityManifest(
        status="ok", module_path="dummy.so", requested_interface="auto",
        interface_version="3.2", slot_index=0, slot_count=1, mechanisms=[],
    )
    if output_path is not None:
        preflight.save_manifest(output_path, manifest)
    yield
    return manifest
preflight.run_preflight_subprocess = ProcessCheck(ready)
"""
TEXT = "The user PIN in slot 0 is 8024 now"
FIRST = f"""
import os, time
from pathlib import Path
from pkcs11_check.core import changed_pins, child_progress

def test_change():
    child_progress.note_module_load()
    changed_pins.note({TEXT!r})
    Path("started").touch()
    END

def test_next():
    Path("next").touch()
"""
LATER = "from pathlib import Path\ndef test_later():\n    Path('later').touch()\n"
ENDS = {
    "kept": f"changed_pins.give_up({TEXT!r})",
    "died": "os._exit(9)",
    "restored": "changed_pins.clear()",
}


def _command(folder: Path, end: str, *args: str) -> tuple[list[str], dict[str, str]]:
    (folder / "site").mkdir()
    (folder / "tmp").mkdir()
    (folder / "site" / "sitecustomize.py").write_text(SITE, encoding="utf-8")
    (folder / "dummy.so").write_text("", encoding="utf-8")
    (folder / "test_a.py").write_text(FIRST.replace("END", end), encoding="utf-8")
    (folder / "test_b.py").write_text(LATER, encoding="utf-8")
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join([str(folder / "site"), os.environ.get("PYTHONPATH", "")]),
        **dict.fromkeys(("TMPDIR", "TMP", "TEMP"), str(folder / "tmp")),
    }
    env.pop(changed_pins.FOLDER_ENV, None)
    command = [sys.executable, "-m", "pkcs11_check", "test", "--module", "dummy.so"]
    report = ["-o", "json", "--output-file", "out/results.json"]
    return [*command, *report, *args, "test_a.py", "test_b.py"], env


def _tell(folder: Path, end: str, *args: str) -> tuple[int, str, dict[str, Any]]:
    command, env = _command(folder, end, *args)
    done = subprocess.run(
        command,
        cwd=folder,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=240,
        check=False,
    )
    results = folder / "out" / "results.json"
    assert results.exists(), done.stderr
    left = [path.name for path in (folder / "tmp").iterdir() if "pins" in path.name]
    assert not left
    summary = json.loads(results.read_text(encoding="utf-8"))["summary"]
    return done.returncode, done.stderr, summary


@pytest.mark.parametrize(
    ("isolation", "end"),
    [("auto", "died"), ("file", "kept"), ("test", "kept"), ("none", "kept"), ("none", "died")],
)
def test_no_test_runs_after_a_pin_that_stayed_changed(
    tmp_path: Path, isolation: str, end: str
) -> None:
    code, said, summary = _tell(tmp_path, ENDS[end], "--isolation", isolation)
    assert code == 2 and said.count(TEXT) == 1, said
    assert summary["incomplete"] is True
    assert not (tmp_path / "next").exists() and not (tmp_path / "later").exists()


@pytest.mark.parametrize("isolation", ["file", "none"])
def test_a_run_whose_pin_is_back_goes_on(tmp_path: Path, isolation: str) -> None:
    code, said, summary = _tell(tmp_path, ENDS["restored"], "--isolation", isolation)
    assert code == 0 and TEXT not in said, said
    assert summary["passed"] == 3 and not summary.get("incomplete")


@pytest.mark.parametrize("isolation", ["file", "none"])
def test_a_remark_of_a_test_process_is_at_the_end_of_the_run(
    tmp_path: Path, isolation: str
) -> None:
    """It changes nothing else, and each is said once."""
    remark = "changed_pins.remark('Something was [not] looked for')\n    " * 2
    end = f"changed_pins.clear()\n    {remark}"
    code, said, summary = _tell(tmp_path, end, "--isolation", isolation)
    assert code == 0 and summary["passed"] == 3 and not summary.get("incomplete")
    assert said.count("Something was [not] looked for") == 1, said
    assert "Something" in said.splitlines()[-1]


# --- the common login ---


@pytest.mark.parametrize(
    ("answer", "before", "stops"),
    [
        (ck.CKR_PIN_INCORRECT, "command", True),
        (ck.CKR_PIN_LOCKED, "process", True),
        (ck.CKR_PIN_INCORRECT, "", False),  # the user can have given a wrong one
        (ck.CKR_DEVICE_ERROR, "process", False),
    ],
)
def test_a_good_pin_that_is_refused_later_is_not_sent_again(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: int, before: str, stops: bool
) -> None:
    raw = SimpleNamespace(C_Login=lambda *_args: OK)
    config = SimpleNamespace(pin=SecretStr(PIN.decode()), slot=0, rv_trace=False)
    module: Any = SimpleNamespace(raw=raw)
    for name, value in (("slot_positions", [1]), ("resolve_slot_id", 1), ("open_session", 5)):
        monkeypatch.setattr(bootstrap, name, lambda *_a, value=value, **_k: value)
    monkeypatch.setattr(fixtures, "_teardown_session", lambda *_a, **_k: None)
    monkeypatch.setattr(changed_pins, "_accepted", False)
    monkeypatch.delenv(changed_pins.ACCEPTED_ENV, raising=False)
    if before == "command":
        monkeypatch.setenv(changed_pins.ACCEPTED_ENV, "1")
    elif before:
        assert fixtures._open_raw_session(module, config)[3]  # type: ignore[arg-type]
    raw.C_Login = lambda *_args: int(answer)
    with pytest.raises(CkrAssertionError):
        fixtures._open_raw_session(module, config)  # type: ignore[arg-type]
    texts = changed_pins.left(tmp_path)
    assert (changed_pins.why_stopped() is not None) == bool(texts) == stops
    if stops:
        assert "C_Login returned CKR_PIN_" in texts[0] and PIN.decode() not in texts[0]


@pytest.mark.parametrize("isolation", ["auto", "file", "test", "none"])
def test_no_test_logs_in_after_a_good_pin_was_refused(tmp_path: Path, isolation: str) -> None:
    end = "changed_pins.clear(); changed_pins.accepted(); changed_pins.refused('CKR_X', 'test_1')"
    code, said, summary = _tell(tmp_path, end, "--isolation", isolation)
    assert code == 2 and said.count("C_Login returned CKR_X before test_1") == 1, said
    assert summary["incomplete"] is True
    assert not (tmp_path / "next").exists() and not (tmp_path / "later").exists()


@posix
@pytest.mark.parametrize("isolation", ["file", "none"])
def test_ctrl_c_during_the_change_names_the_pin(tmp_path: Path, isolation: str) -> None:
    command, env = _command(tmp_path, "time.sleep(200)", "--isolation", isolation)
    process = subprocess.Popen(
        command,
        cwd=tmp_path,
        env=env,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        start_new_session=True,
    )
    limit = time.monotonic() + 120
    while not (tmp_path / "started").exists():
        assert time.monotonic() < limit and process.poll() is None
        time.sleep(0.05)
    os.killpg(process.pid, signal.SIGINT)
    said = process.communicate(timeout=120)[1]
    assert process.returncode != 0 and said.count(TEXT) == 1, said
    assert not (tmp_path / "later").exists()
    assert not [path for path in (tmp_path / "tmp").iterdir() if "pins" in path.name]


def _workers(folder: Path) -> list[str]:
    text = "".join(
        f'[[worker]]\nid = "{name}"\nslot = 0\nenv = {{ DEMO = "{name}" }}\nindependent = true\n'
        for name in ("a", "b")
    )
    (folder / "w.toml").write_text(text, encoding="utf-8")
    return ["--worker-config", str(folder / "w.toml"), "--workers", "2"]


def test_the_text_names_the_worker(tmp_path: Path) -> None:
    code, said, summary = _tell(tmp_path, ENDS["kept"], *_workers(tmp_path))
    assert code == 2 and summary["incomplete"] is True, said
    assert f"worker a: {TEXT}" in said or f"worker b: {TEXT}" in said
    assert not (tmp_path / "next").exists()


@pytest.mark.parametrize("workers", [False, True], ids=["one", "two-workers"])
def test_a_planned_shard_is_incomplete(
    tmp_path: Path,
    qe3_so: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    workers: bool,
) -> None:
    monkeypatch.delenv(changed_pins.FOLDER_ENV)
    monkeypatch.chdir(tmp_path)
    root = tmp_path / "root"
    root.mkdir()
    (root / "test_a.py").write_text(FIRST.replace("END", ENDS["kept"]), encoding="utf-8")
    nodes = ("test_a.py::test_change", "test_a.py::test_next")
    _build_plan(tmp_path, qe3_so, root, nodes=nodes, affinity_groups=(("test_a.py", nodes),))
    result, attempt = _invoke(tmp_path, root, qe3_so, extra=_workers(tmp_path) if workers else ())
    assert result.exit_code == 2, result.output
    receipt = _receipt(attempt)
    assert (receipt.state, receipt.terminal_reason) == ("incomplete", "pin_changed")
