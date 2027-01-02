"""A wrong SO PIN is tried once in a run, before the first test, as the user PIN is.

A locked SO PIN is often final, and every test file runs in a process of its own.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli._login_refusals import login_refusal
from pkcs11_check.cli._selection import may_use_so_pin
from pkcs11_check.cli.app import app
from pkcs11_check.config import P11TestConfig
from pkcs11_check.core import doctor_probe
from pkcs11_check.core._run_state import FileRunResult, FileRunState, save_run_state
from pkcs11_check.core.doctor_probe import LoginProbe, probe_login
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import TargetNotConfirmedError
from pkcs11_check.raw.rv import ckr_name
from tests._plain_cli_runner import PlainCliRunner
from tests.test_write_protection import PROTECTED, SLOT, LoginToken

OK = int(ck.CKR_OK)
USER, SO = int(ck.CKU_USER), int(ck.CKU_SO)
SO_PIN = "87654321"
SUITE = Path(test_cmd.__file__).parent.parent / "testcases"


class _Token(LoginToken):
    def __init__(self, flags: int = 0, user: int = OK, so: int = OK, session: int = OK) -> None:
        super().__init__(writer=session)
        self.flags, self.answers = flags, {USER: user, SO: so}
        self.said: list[Any] = []

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = self.flags
        return OK

    def C_Login(self, _sh: int, user: int, pin: Any, _size: int) -> int:  # noqa: N802
        self.said.append((int(user), bytes(pin)))
        return self.answers[int(user)]

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        self.said.append("logout")
        return OK


def _probe(monkeypatch: pytest.MonkeyPatch, token: _Token, pin: bytes = b"1234") -> LoginProbe:
    monkeypatch.setattr(RawPKCS11, "from_lib", classmethod(lambda *_a, **_k: token.raw))
    monkeypatch.setattr("pkcs11_check.raw.bootstrap.slot_positions", lambda *_a, **_k: [SLOT])
    return probe_login(Path("m.so"), "auto", 0, pin, so_pin=SO_PIN.encode())


_USER_LOGIN = [(USER, b"1234"), "logout"]
_SO_LOGIN = (SO, SO_PIN.encode())


@pytest.mark.parametrize("found", ["the token of before", "a new token", None])
def test_no_pin_goes_to_a_token_that_took_the_place_of_another(
    monkeypatch: pytest.MonkeyPatch, found: str | None
) -> None:
    token = _Token()
    _probe(monkeypatch, token)
    token.said.clear()
    read = SimpleNamespace(identity=found)
    monkeypatch.setattr("pkcs11_check.core.target_binding.read_token", lambda *_a, **_k: read)

    def probe() -> LoginProbe:
        return probe_login(
            Path("m.so"), "auto", 0, b"1234", expected_identity="the token of before"
        )

    if found == "the token of before":
        assert probe() == LoginProbe("ok") and token.said == _USER_LOGIN
    else:
        with pytest.raises(TargetNotConfirmedError, match="another token"):
            probe()
        assert token.said == []


def test_a_right_so_pin_costs_one_login_after_the_user_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _Token()
    assert _probe(monkeypatch, token) == LoginProbe("ok")
    assert token.said == [*_USER_LOGIN, _SO_LOGIN, "logout"]


READER = int(ck.CKF_PROTECTED_AUTHENTICATION_PATH)
BAD_ARGUMENTS = int(ck.CKR_ARGUMENTS_BAD)


@pytest.mark.parametrize(
    ("flags", "answer", "status"),
    [
        (READER, BAD_ARGUMENTS, "pin_unusable"),
        (READER, OK, "ok"),  # it sets the flag and takes the PIN of the call
        (READER, int(ck.CKR_DEVICE_ERROR), "error"),
        (0, BAD_ARGUMENTS, "error"),
    ],
)
def test_a_token_that_takes_the_pin_only_at_its_reader_ends_the_run(
    monkeypatch: pytest.MonkeyPatch, flags: int, answer: int, status: str
) -> None:
    token = _Token(flags=flags, user=answer)
    found = _probe(monkeypatch, token)
    assert found.status == status
    assert [each for each in token.said if each != "logout" and each[0] == USER] == [
        (USER, b"1234")
    ]
    refusal = login_refusal(found, 0)
    assert (refusal is not None and "at its own reader" in refusal) is (status == "pin_unusable")


def test_a_token_without_a_user_ends_the_run_with_one_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The same answer about the security officer does not, see below."""
    token = _Token(user=int(ck.CKR_USER_TYPE_INVALID))
    found = _probe(monkeypatch, token)
    assert found.status == "pin_unusable" and "(CKR_USER_TYPE_INVALID)" in found.detail
    assert _SO_LOGIN not in token.said
    refusal = login_refusal(found, 0)
    assert refusal is not None and "run without a PIN" in refusal


def test_a_token_without_a_user_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token(so=int(ck.CKR_PIN_INCORRECT))
    assert _probe(monkeypatch, token, b"").status == "so_pin_incorrect"
    assert token.said == [_SO_LOGIN]


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (ck.CKR_PIN_INCORRECT, "so_pin_incorrect"),
        (ck.CKR_PIN_LEN_RANGE, "so_pin_incorrect"),
        (ck.CKR_PIN_LOCKED, "so_pin_locked"),
        (ck.CKR_PIN_EXPIRED, "so_pin_unusable"),
        # Not about the PIN: the tests judge it.
        (ck.CKR_USER_TYPE_INVALID, "ok"),
        (ck.CKR_SESSION_READ_ONLY_EXISTS, "ok"),
        (ck.CKR_USER_ANOTHER_ALREADY_LOGGED_IN, "ok"),
        (ck.CKR_DEVICE_ERROR, "ok"),
    ],
    ids=str,
)
def test_what_the_one_so_login_finds(
    monkeypatch: pytest.MonkeyPatch, answer: int, status: str
) -> None:
    token = _Token(so=int(answer))
    assert _probe(monkeypatch, token).status == status
    assert token.said == [*_USER_LOGIN, _SO_LOGIN]


@pytest.mark.parametrize(
    ("answer", "may_be_the_pin"),
    [
        (ck.CKR_FUNCTION_FAILED, True),
        (ck.CKR_GENERAL_ERROR, True),
        (ck.CKR_DEVICE_ERROR, True),
        (0x1234, True),
        (0x80000001, True),
        (ck.CKR_FUNCTION_NOT_SUPPORTED, False),
        (ck.CKR_SESSION_HANDLE_INVALID, False),
    ],
    ids=str,
)
def test_a_login_that_fails_without_a_reason(
    monkeypatch: pytest.MonkeyPatch, answer: int, may_be_the_pin: bool
) -> None:
    """Some modules give a wrong PIN such a code, so the warning has to say what to check."""
    found = _probe(monkeypatch, _Token(user=int(answer)))
    assert found.status == "error"
    assert ckr_name(int(answer)) in found.detail
    assert ("the PIN may be wrong" in found.detail) is may_be_the_pin


@pytest.mark.parametrize(
    ("options", "status"),
    [
        ({"flags": int(ck.CKF_PROTECTED_AUTHENTICATION_PATH)}, "ok"),
        ({"flags": int(ck.CKF_SO_PIN_FINAL_TRY)}, "ok"),
        ({"flags": int(ck.CKF_SO_PIN_LOCKED)}, "so_pin_locked"),
        ({"session": PROTECTED, "flags": int(ck.CKF_WRITE_PROTECTED)}, "ok"),
        ({"user": int(ck.CKR_PIN_INCORRECT)}, "pin_incorrect"),
    ],
    ids=["PIN reader", "one try left", "locked", "write-protected", "wrong user PIN"],
)
def test_where_no_so_pin_is_sent(
    monkeypatch: pytest.MonkeyPatch, options: dict[str, int], status: str
) -> None:
    token = _Token(**options)
    assert _probe(monkeypatch, token).status == status
    assert _SO_LOGIN not in token.said


def test_the_so_pin_goes_to_the_probe_in_the_environment_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    given: list[tuple[list[str], str]] = []

    def stop(command: list[str], *, env: dict[str, str], **_options: Any) -> Any:
        given.append((command, env["P11TEST_SO_PIN"]))
        raise OSError("not started")

    monkeypatch.setattr(subprocess, "Popen", stop)
    monkeypatch.setenv("P11TEST_SO_PIN", "of the run")
    for options in ({"so_pin": SO_PIN.encode()}, {}):
        with pytest.raises(OSError, match="not started"):
            doctor_probe.run_login_probe_subprocess(
                Path("m.so"), interface="auto", slot=0, pin=b"1234", timeout=5, **options
            )
    assert [pin for _, pin in given] == [SO_PIN, ""]  # `doctor` does not try it
    assert not any(SO_PIN in part for command, _ in given for part in command)


# -- the command --------------------------------------------------------------------------


class _Run:
    def __init__(self, answer: LoginProbe) -> None:
        self.answer, self.logins, self.runs = answer, [], 0  # type: ignore[var-annotated]

    def login(self, _module: Path, **options: Any) -> LoginProbe:
        self.logins.append((options["pin"], options.get("so_pin")))
        return self.answer

    def units(self, *_args: Any, **_options: Any) -> int:
        self.runs += 1
        return 0


def _test(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: str, *arguments: str, detail: str = ""
) -> tuple[_Run, Any]:
    run = _Run(LoginProbe(answer, detail))
    monkeypatch.chdir(tmp_path)
    Path("m.so").write_bytes(b"")
    manifest = CapabilityManifest("ok", "m.so", "auto", "3.0", 0, 1, [])

    def preflight(_module: Path, *, output_path: Path, **_options: Any) -> CapabilityManifest:
        output_path.write_text(json.dumps(asdict(manifest)), encoding="utf-8")
        return manifest

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", preflight)
    monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", run.login)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", run.units)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", lambda *_a, **_k: ["a unit"])
    options = ["--module", "m.so", "--isolation", "file", "--ignore-disabled-tests"]
    return run, PlainCliRunner().invoke(app, ["test", *options, *arguments])


@pytest.mark.parametrize("source", ["option", "variable", "file"])
@pytest.mark.parametrize(
    ("answer", "says"),
    [("so_pin_incorrect", "SO PIN incorrect for slot 0"), ("so_pin_locked", "SO PIN locked")],
)
def test_a_wrong_so_pin_ends_the_run_with_one_message(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, source: str, answer: str, says: str
) -> None:
    arguments = ["--so-pin", SO_PIN] if source == "option" else []
    if source == "variable":
        monkeypatch.setenv("P11TEST_SO_PIN", SO_PIN)
    if source == "file":
        (tmp_path / "pkcs11_check.toml").write_text(f'so_pin = "{SO_PIN}"\n', encoding="utf-8")
    run, result = _test(monkeypatch, tmp_path, answer, "--destructive", *arguments)
    assert result.exit_code == 2 and run.runs == 0
    assert run.logins == [(b"", SO_PIN.encode())]
    assert result.output.count(says) == 1 and SO_PIN not in result.output
    assert "--so-pin or P11TEST_SO_PIN" in " ".join(result.output.split())


@pytest.mark.parametrize("answer", ["so_pin_incorrect", "so_pin_locked"])
def test_an_ordinary_run_does_not_check_the_so_pin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: str
) -> None:
    """Only destructive tests log in with it, so a wrong or locked one stops nothing."""
    run, result = _test(monkeypatch, tmp_path, answer, "--so-pin", SO_PIN)
    assert result.exit_code == 0 and run.runs == 1, result.output
    assert run.logins == []


@pytest.mark.parametrize("left", [True, False])
def test_a_resumed_run_checks_the_so_pin_only_for_the_files_that_are_left(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, left: bool
) -> None:
    done, open_ = str(SUITE / "test_so_pin.py"), str(SUITE / "test_digest.py")
    if left:
        done, open_ = open_, done
    result = FileRunResult(target=done, status="passed", returncode=0, duration_s=0.0)
    state = tmp_path / "state.json"
    save_run_state(state, FileRunState(units=[done, open_], fingerprint="x", results=[result]))
    options = ["--destructive", "--resume", "--state-file", str(state), "--so-pin", SO_PIN]
    run, _ = _test(monkeypatch, tmp_path, "ok", *options, done, open_)
    assert run.logins == ([(b"", SO_PIN.encode())] if left else [])


@pytest.mark.parametrize(
    ("target", "tried"),
    [("test_digest.py", False), ("test_so_pin.py", True), ("test_so_pin.py::TestSOLogin", True)],
)
def test_the_so_pin_is_checked_only_if_a_selected_test_can_use_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, target: str, tried: bool
) -> None:
    arguments = ["--destructive", "--so-pin", SO_PIN, "--pin", "1234", str(SUITE / target)]
    run, result = _test(monkeypatch, tmp_path, "ok", *arguments)
    assert result.exit_code == 0, result.output
    assert run.logins == [(b"1234", SO_PIN.encode() if tried else None)] and run.runs == 1


def test_a_folder_counts_with_all_its_test_files() -> None:
    assert may_use_so_pin([str(SUITE)]) and not may_use_so_pin([])
    assert may_use_so_pin([str(SUITE / "x509")]) and not may_use_so_pin([str(SUITE / "interop")])


def test_a_run_of_everything_checks_the_so_pin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    run, _ = _test(monkeypatch, tmp_path, "ok", "--destructive", "--so-pin", SO_PIN)
    assert run.logins == [(b"", SO_PIN.encode())]


@pytest.mark.parametrize("detail", ["never set on this token", "expired"])
def test_a_user_pin_that_cannot_be_used_ends_the_run_with_one_message(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, detail: str
) -> None:
    run, result = _test(
        monkeypatch, tmp_path, "pin_unusable", "--pin", "98765", detail=f"{detail} (CKR_X)"
    )
    assert result.exit_code == 2 and run.runs == 0
    assert result.output.count(f"PIN for slot 0: {detail} (CKR_X)") == 1
    assert "98765" not in result.output


@pytest.mark.parametrize("name", ["CKR_USER_PIN_NOT_INITIALIZED", "CKR_PIN_EXPIRED"])
def test_the_name_of_the_code_is_said(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    probe = _probe(monkeypatch, _Token(user=int(getattr(ck, name))))
    assert probe.status == "pin_unusable" and f"({name})" in probe.detail


@pytest.mark.parametrize("name", ["pin", "so_pin"])
@pytest.mark.parametrize("source", ["option", "variable"])
def test_a_pin_that_is_no_text_is_refused_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str, source: str
) -> None:
    pin = "12\udcff34"  # how Python gives the byte FF of an argument or a variable
    option, variable = f"--{name.replace('_', '-')}", f"P11TEST_{name.upper()}"
    arguments = [option, pin] if source == "option" else []
    if source == "variable":
        monkeypatch.setitem(os.environ, variable, "x")  # restored afterwards
        monkeypatch.setattr(os, "environ", {**os.environ, variable: pin})
    run, result = _test(monkeypatch, tmp_path, "ok", *arguments)
    assert result.exit_code == 2 and not run.logins and run.runs == 0
    said = " ".join(result.output.split())
    assert f"{option if source == 'option' else variable}: the PIN is not UTF-8 text" in said
    assert "34" not in result.output


def test_a_pin_from_the_c_locale_is_put_together() -> None:
    split = "Pässwörd".encode().decode("ascii", "surrogateescape")
    config = P11TestConfig(module=Path("m.so"), pin=split, so_pin=split)  # type: ignore[arg-type]
    for pin in (config.pin, config.so_pin):
        assert pin is not None and pin.get_secret_value() == "Pässwörd"


# -- no PIN in what the probe says ---------------------------------------------------------


@pytest.mark.parametrize(
    ("one", "other"),
    [
        ("1234", "12345678"),
        ("5678", "12345678"),
        ("3456", "12345678"),
        ("1234", "1234"),
        ("", "12345678"),
        (" ", "12345678"),
        ("red", "12345678"),
        ("act", "redacted"),
        ("a.*b[", "1|2"),
    ],
    ids=[
        *("prefix", "suffix", "middle", "equal", "empty", "blank", "in the mark", "both in it"),
        "signs of a pattern",
    ],
)
@pytest.mark.parametrize("turned", [False, True])
def test_no_part_of_either_pin_is_left(one: str, other: str, turned: bool) -> None:
    """Removed one after the other, the shorter one would leave a part of the longer one."""
    pins = [one.encode(), other.encode()]
    if turned:
        pins.reverse()
    said = f"user={one}, so={other}." if one.strip() else f"so={other}."
    clean = "user=<redacted>, so=<redacted>." if one.strip() else "so=<redacted>."
    assert doctor_probe._scrub_pin(said.encode(), *pins) == clean.encode()
    assert doctor_probe._scrub_pin_text(said, *pins) == clean


@pytest.mark.parametrize("errors", ["replace", "surrogateescape"])
def test_a_pin_that_is_no_text_is_found_in_every_spelling(errors: str) -> None:
    pins = (b"12\xff4", b"12\xff4\xfe78")
    said = "|".join(pin.decode("utf-8", errors) for pin in pins)
    assert doctor_probe._scrub_pin_text(said, *pins) == "<redacted>|<redacted>"
    assert doctor_probe._scrub_pin(b"|".join(pins), *pins) == b"<redacted>|<redacted>"


@pytest.mark.parametrize(
    "said",
    [
        "00000000  31 32 33 34 35 36 37 38                          12345678",
        "pin = 0x31, 0x32, 0x33, 0x34",
        "3132333435363738",
        r"\x31\x32\x33\x34",
    ],
)
def test_the_bytes_of_a_pin_are_hidden_as_in_every_output(said: str) -> None:
    """A call log shows them so, and `doctor` is run to report a module that ends at the login."""
    for pins in ([b"1234", b"12345678"], [b"12345678", b"1234"]):
        for hidden in (
            doctor_probe._scrub_pin(said.encode(), *pins).decode(),
            doctor_probe._scrub_pin_text(said, *pins),
        ):
            assert "<redacted>" in hidden
            assert not re.search(r"31.{0,4}32|1234", hidden)


def test_the_output_of_the_probe_shows_no_part_of_a_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    """Through the real way: the result line, and the error output if there is none."""
    real = subprocess.Popen
    result = json.dumps({"status": "error", "detail": "tried 1234 and 12345678"})
    for script in (
        f"print({result!r})",
        "import sys; sys.stderr.write('tried 1234 and 12345678')",
    ):
        monkeypatch.setattr(
            subprocess,
            "Popen",
            lambda _command, _script=script, **options: real(
                [sys.executable, "-c", _script], **options
            ),
        )
        probe = doctor_probe.run_login_probe_subprocess(
            Path("m.so"), interface="auto", slot=0, pin=b"1234", timeout=60, so_pin=b"12345678"
        )
        assert probe.detail == "tried <redacted> and <redacted>"


@pytest.mark.parametrize("asked", [True, False])
def test_the_option_for_pytest_in_the_environment_counts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, asked: bool
) -> None:
    """Pytest reads it in each test process, so the run and --show-config do not deny it."""
    monkeypatch.setenv("PYTEST_ADDOPTS", "--p11-destructive -q" if asked else "-k p11-destructive")
    run, result = _test(monkeypatch, tmp_path, "so_pin_locked", "--so-pin", SO_PIN)
    assert result.exit_code == (2 if asked else 0), result.output
    assert run.logins == ([(b"", SO_PIN.encode())] if asked else [])

    shown = PlainCliRunner().invoke(app, ["test", "--module", "m.so", "--show-config"])
    assert shown.exit_code == 0, shown.output
    (row,) = [line for line in shown.output.splitlines() if " destructive " in line]
    assert ("true" in row.lower()) is asked
    assert ("PYTEST_ADDOPTS has --p11-destructive" in shown.output) is asked


def test_a_setting_that_does_not_enable_destructive_tests_is_not_shown_as_active(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("P11TEST_DESTRUCTIVE", "1")
    shown = PlainCliRunner().invoke(app, ["test", "--module", "m.so", "--show-config"])
    (row,) = [line for line in shown.output.splitlines() if " destructive " in line]
    assert "false" in row.lower()
    assert "only --destructive applies" in " ".join(shown.output.split())
