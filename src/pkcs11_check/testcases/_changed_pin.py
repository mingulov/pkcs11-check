"""Change the user PIN of the token for a test, and set the old one back. Nothing else may.

A wrong PIN can lock a real token for good, so a login is only sent with a PIN that the module
has accepted before, and a PIN that cannot be set back ends the run (`core.changed_pins`).
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from contextlib import ExitStack
from ctypes import byref
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel
from pkcs11_check.compliance import note as compliance_note
from pkcs11_check.core import changed_pins
from pkcs11_check.raw.recipes import init_pin, set_pin
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_SESSION_INFO,
    CK_TOKEN_INFO,
    CK_UTF8CHAR,
    CKF_RW_SESSION,
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_LOCKED,
    CKR_PIN_TOO_WEAK,
    CKR_SESSION_READ_ONLY,
    CKR_TOKEN_NOT_INITIALIZED,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKU_USER,
)
from pkcs11_check.testcases._further_session import further_or_own_session
from pkcs11_check.testcases._login_state import log_out, skip_at_pin_reader
from pkcs11_check.testcases._probes._good_logins import (
    PIN_NOT_CHANGED,
    PIN_POLICY,
    PIN_REFUSED,
)
from pkcs11_check.testcases._probes.runner import ProbeResult, run_probe
from pkcs11_check.testcases._so_login import (
    end_without_flags,
    note_so_pin_refused,
    resolve_so_pin,
    so_session,
    xfail_without_officer,
)
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import xfail_if_known_ckr
from pkcs11_check.testcases.security.conftest import printed_number

_DIGITS, _LOWER, _UPPER, _OTHER = (
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "-_.+",
)

_RUNTIME = (CKR_DEVICE_ERROR, CKR_FUNCTION_FAILED, CKR_GENERAL_ERROR)

#: The token does not have the function, or its rules do not allow this PIN.
_ABSENT = (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_TOO_WEAK,
    CKR_TOKEN_WRITE_PROTECTED,
)
#: Not true in a read/write session after a good login.
_DENIES_THE_LOGIN = (
    CKR_PIN_INCORRECT,
    CKR_PIN_LOCKED,
    CKR_SESSION_READ_ONLY,
    CKR_TOKEN_NOT_INITIALIZED,
    CKR_USER_NOT_LOGGED_IN,
)

WAY_OUT = (
    "The run stops, because each further login with the configured PIN would be a wrong try. "
    "Set the PIN of the token back before the next run"
)


def _in_a_row(pin: str) -> bool:
    """Whether ``pin`` ends with three equal or neighbouring characters: 555, 456, 654."""
    a, b, c = (ord(char) for char in pin[-3:])
    return b - a == c - b and abs(b - a) <= 1


def other_pin_like(pin: bytes, shortest: int = 0, longest: int = 0) -> bytes:
    """Another PIN with the length and the kinds of characters of ``pin``: digits stay digits.

    A token may allow only digits, or refuse a PIN that is easy to guess. The length changes
    only if it is outside of what the token says. ``longest`` 0 means that it says nothing. The
    first character always differs, because some tokens compare only the first ones. Nothing but
    the shape is taken from ``pin``: a message may name the new one.
    """

    def kind(byte: int) -> str:
        char = chr(byte)
        if not char.isascii() or char.islower():
            return _LOWER
        return _DIGITS if char.isdigit() else _UPPER if char.isupper() else _OTHER

    kinds = [kind(byte) for byte in pin]
    length = max(len(kinds), shortest)
    if longest >= max(shortest, 1):
        length = min(length, longest)
    kinds = (kinds + [kinds[-1]] * length)[:length]
    half = length // 2
    while True:
        new = ""
        for chars in kinds:
            allowed = [
                char
                for char in chars
                if (new or ord(char) != pin[0]) and (len(new) < 2 or not _in_a_row(new + char))
            ]
            new += secrets.choice(allowed)
        if half < 2 or new[:half] != new[half : 2 * half]:  # not the same half twice
            return new.encode()


def _login(rs: Any, sh: int, pin: bytes) -> int:
    rs.raw.C_Logout(sh)
    rv = int(rs.raw.C_Login(sh, CKU_USER, (CK_UTF8CHAR * len(pin))(*pin), len(pin)))
    return int(CKR_OK) if rv == CKR_USER_ALREADY_LOGGED_IN else rv  # as for login_user


def judge_refused_change(rs: Any, sh: int, exc: CkrAssertionError, function: str) -> NoReturn:
    """The verdict for a refused change of the PIN after the login that it needs worked in ``sh``.

    A token without the function, or with rules that the new PIN does not meet, is a skip. An
    answer that denies the login or the PIN that the module has just accepted is a fault.
    """
    label = f"{function} with the right PIN of a logged-in user"
    read_only = False
    if exc.rv == CKR_SESSION_READ_ONLY:
        info = CK_SESSION_INFO()
        known = rs.raw.C_GetSessionInfo(sh, byref(info)) == CKR_OK
        read_only = known and not info.flags & CKF_RW_SESSION
    if exc.rv == CKR_ARGUMENTS_BAD:
        skip_at_pin_reader(rs)  # it does not take a PIN in the call
    if exc.rv in _ABSENT or read_only:
        pytest.skip(f"{function} not usable with configured token policy: {exc}")
    if exc.rv in _DENIES_THE_LOGIN:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=label,
            operation=function,
            mechanism=None,
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=exc.rv,
            summary=f"{function} returned {ckr_name(exc.rv)} right after a login that worked",
        )
    xfail_if_known_ckr(exc, (*_RUNTIME, CKR_ARGUMENTS_BAD), f"{function} rejected a valid change")
    raise exc


class ChangedPin:
    """The user PIN of the token while a test uses another one; the old one is back at the end."""

    def __init__(self, rs: Any, p11_config: Any, old: bytes) -> None:
        info = CK_TOKEN_INFO()
        known = rs.raw.C_GetTokenInfo(rs.slot_id, byref(info)) == CKR_OK
        limits = (int(info.ulMinPinLen), int(info.ulMaxPinLen)) if known else (0, 0)
        # Not more than PKCS#11 tokens really use: a token can also say "not known" here.
        self.new = other_pin_like(old, *(limits if limits[0] <= 255 else (0, 0)))
        self._rs, self._config, self._old = rs, p11_config, old
        self._where = f"The user PIN in slot {getattr(p11_config, 'slot', 0)}"
        self._accepted = False
        self._new_works = True
        self._claimed = False  # C_SetPIN said that the former PIN is back, but it is not

    def set(self, sh: int, change: Callable[[bytes], None]) -> None:
        """Call ``change`` with the new PIN. A refusal goes on to the caller."""
        name = self.new.decode()
        maybe = self._maybe()
        changed_pins.note(maybe)
        try:
            change(self.new)
        except CkrAssertionError as exc:
            if exc.rv not in PIN_NOT_CHANGED:
                self._check_old(sh, f"after a change to {name} that returned {ckr_name(exc.rv)}")
            if changed_pins.why_stopped() is None:
                changed_pins.clear()
            raise
        except BaseException:  # a time limit or Ctrl-C: nobody knows how far the call came
            changed_pins.give_up(maybe)
            raise
        self._is_changed()

    def _maybe(self) -> str:
        name = self.new.decode()
        return (
            f"{self._where} may be {name} now: the test ended while it changed the PIN. If the "
            f"token refuses {name}, it still has the configured one. {WAY_OUT}."
        )

    def _is_changed(self) -> None:
        name = self.new.decode()
        self._now = (
            f"{self._where} is {name} now: the test ended before it had set the configured PIN "
            f"back. {WAY_OUT}, or give --pin {name}."
        )
        changed_pins.note(self._now)
        self._accepted = True

    def set_elsewhere(self, change: Callable[[bytes], str]) -> None:
        """Let other processes change the PIN to the new one, and set it back if they can.

        ``change`` tells which PIN the token has after that: ``configured``, ``other`` (the new
        one), or anything else if nobody knows. The run ends then, as each login could be a wrong
        try.
        """
        maybe = self._maybe()
        changed_pins.note(maybe)
        try:
            now = change(self.new)
        except BaseException:
            changed_pins.give_up(maybe)
            raise
        if now == "configured":
            changed_pins.clear()
            return
        if now == "other":
            self._is_changed()
        else:
            changed_pins.give_up(maybe)

    def login(self, sh: int) -> int:
        """The answer to a login with the new PIN, which the module has accepted before."""
        assert self._accepted
        log_out(self._rs, sh)  # a login that is still there would answer for the new PIN
        rv = _login(self._rs, sh, self.new)
        self._new_works = rv not in (CKR_PIN_INCORRECT, CKR_PIN_LOCKED)
        return rv

    def _log_in_with_old(self, sh: int) -> int:
        rv = _login(self._rs, sh, self._old)
        self._rs.raw.C_Logout(sh)
        return rv

    def _check_old(self, sh: int, when: str) -> None:
        """Log in with the configured PIN; the run ends if the token refuses it."""
        rv = self._log_in_with_old(sh)
        if rv in PIN_REFUSED:
            changed_pins.give_up(
                f"{self._where} is not the configured one: C_Login returned {ckr_name(rv)} "
                f"{when}. {WAY_OUT}."
            )

    def __enter__(self) -> ChangedPin:
        return self

    def __exit__(self, kind: object, primary: BaseException | None, trace: object) -> None:
        if not self._accepted:
            return
        with ExitStack() as stack:
            try:
                sh = stack.enter_context(further_or_own_session(self._rs))
            except AssertionError:
                sh = self._rs.sh  # the changed PIN must not stay
            try:
                finding = self._restore(sh)
            except BaseException:
                changed_pins.give_up(self._now)
                raise
        if primary is None and finding is not None:
            self._judge(finding)

    def _restore(self, sh: int) -> CkrAssertionError | None:
        """Set the configured PIN back, and check it with a login. Returns what was wrong.

        If the token does not take its former PIN from the user, the security officer sets it.
        """
        name = self.new.decode()
        tried: list[str] = []
        finding: CkrAssertionError | None = None
        if self._new_works:
            self._now = self._maybe()  # if the test ends within this call
            changed_pins.note(self._now)
            try:
                set_pin(self._rs.raw, sh, self.new, self._old)
            except CkrAssertionError as exc:
                tried.append(f"C_SetPIN returned {ckr_name(exc.rv)}")
                finding = None if exc.rv in PIN_POLICY else exc
            else:
                rv = self._log_in_with_old(sh)
                if rv == CKR_OK:
                    changed_pins.clear()
                    return None
                text = f"C_SetPIN returned CKR_OK, but C_Login then {ckr_name(rv)}"
                tried.append(text)
                finding, self._claimed = CkrAssertionError(text, rv), True
        else:
            tried.append("C_Login refuses the new PIN")
        if self._officer_sets_old(sh, tried):
            changed_pins.clear()
            compliance_note(
                "The user could not set the former PIN again, so the security officer did: "
                + "; ".join(tried),
                ComplianceLevel.STANDARD,
                reference="PKCS#11 C_SetPIN",
            )
        else:
            changed_pins.give_up(
                f"{self._where} {'may be' if self._claimed else 'is'} {name} now. "
                "A destructive test changed the PIN, and the "
                f"token does not take the configured one back: {'; '.join(tried)}. "
                f"{WAY_OUT}, or give --pin {name}."
            )
        return finding

    def _officer_sets_old(self, sh: int, tried: list[str]) -> bool:
        if resolve_so_pin(self._config)[0] is None:
            tried.append("no SO PIN is configured for C_InitPIN")
            return False
        self._rs.raw.C_Logout(sh)
        try:
            with so_session(self._rs, self._config) as officer:
                init_pin(self._rs.raw, officer, self._old)
        except CkrAssertionError as exc:
            tried.append(f"C_InitPIN by the security officer: {ckr_name(exc.rv)}")
            return False
        except (pytest.skip.Exception, pytest.xfail.Exception) as exc:
            tried.append(f"no C_InitPIN by the security officer: {exc}")
            return False
        rv = self._log_in_with_old(sh)
        if rv != CKR_OK:
            tried.append(f"C_InitPIN returned CKR_OK, but C_Login then {ckr_name(rv)}")
        return rv == CKR_OK

    def _judge(self, finding: CkrAssertionError) -> None:
        if not self._claimed or finding.rv not in PIN_REFUSED:
            xfail_if_known_ckr(finding, _RUNTIME, "C_SetPIN back to the former PIN")
            raise finding
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label="C_SetPIN back to the former PIN",
            operation="C_Login",
            mechanism=None,
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=finding.rv,
            summary="C_SetPIN returned CKR_OK, but C_Login refuses the PIN that it set: "
            f"{ckr_name(finding.rv)}",
        )


def run_null_pin_probe(which: str, p11_config: Any, *, so: bool) -> ProbeResult:
    """Run a probe that gives a PIN function a NULL argument, then log in with the right PINs.

    A module can count such a call as a wrong try, or accept it and change a PIN. The logins
    reset the counter, and show the second. ``so``: the call is one of the security officer.
    Nothing is sent to a token that has few tries left, or does not say it.
    If the probe could not log in as that one and the module did not come to the NULL argument,
    it is a skip, or an expected failure for a token without a security officer.
    """
    user = pin_from_config(p11_config)
    if user is None:  # a PIN reader may also ask somebody for the PIN
        pytest.skip("No PIN configured: no good login would follow the call")
    so_pin = resolve_so_pin(p11_config)[0] if so else None
    where = f"slot {getattr(p11_config, 'slot', 0)}"
    changed_pins.note(
        f"A PIN of the token in {where} may be another one now: a test process ended while a "
        f"destructive test called a PIN function with a NULL argument. {WAY_OUT}."
    )

    def run(which: str, so_pin: bytes | None) -> ProbeResult:
        return run_probe(
            "ffi_null_pointer",
            {"module_path": str(p11_config.module), "slot_id": p11_config.slot, "which": which},
            pin=None,
            pins_after=(user, so_pin.decode("utf-8") if so_pin is not None else None),
            interface=getattr(p11_config, "interface", "auto"),
        )

    result = run(which, so_pin)
    logins = result.stdout
    officer_rv = printed_number(logins, "officer_login")
    refused = officer_rv in PIN_REFUSED  # before the call: the PIN is not sent again
    if printed_number(logins, "logins_done") is None:  # it ended in the call
        logins = run("good_logins", None if refused else so_pin).stdout
    rv = printed_number(result.stdout, "rv")
    accepted = rv == CKR_OK and which != "login_null_pin"
    user_rv = printed_number(logins, "user_login_after")
    so_rv = printed_number(logins, "so_login_after")
    if refused or (so_rv in PIN_REFUSED and not accepted):
        note_so_pin_refused()  # it may be configured wrong: no test of this process repeats it
    lost = [
        f"C_Login of the {role} returned {ckr_name(answer)}"
        for role, answer, sure in (("user", user_rv, True), ("security officer", so_rv, accepted))
        if answer is not None
        and ((answer in PIN_REFUSED and sure) or (accepted and answer != CKR_OK))
    ]
    if lost:
        changed_pins.give_up(
            f"The token in {where} does not take a configured PIN after a destructive test "
            f"called a PIN function with a NULL argument ({which}): {'; '.join(lost)}. "
            f"{WAY_OUT}."
        )
    else:
        changed_pins.clear()
    flags_rv = printed_number(result.stdout, "flags_rv")
    if result.returncode == 0 and flags_rv is not None:
        if flags_rv != CKR_OK:
            end_without_flags(flags_rv)
        role = "SO" if so else "user"
        pytest.skip(
            f"the token shows few tries left for the {role} PIN, and a module can count this "
            "call as a wrong one"
        )
    if result.returncode == 0 and rv in (None, CKR_USER_NOT_LOGGED_IN, CKR_PIN_INCORRECT):
        if printed_number(result.stdout, "pin_reader") == 1:
            pytest.skip("the token takes the SO PIN at its own reader")
        if refused:
            pytest.skip("the token refuses the configured SO PIN")
        xfail_without_officer(officer_rv)
    return result


__all__ = [
    "PIN_REFUSED",
    "ChangedPin",
    "judge_refused_change",
    "other_pin_like",
    "run_null_pin_probe",
]
