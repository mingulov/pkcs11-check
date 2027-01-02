"""Crash-safe token/login probe for `pkcs11-check doctor`.

Runs in a short-lived subprocess (so a buggy module that segfaults on login is
diagnosed, not fatal). Maps C_OpenSession / C_Login return values to the three
newcomer cliffs: wrong PIN, locked PIN, and an unrecognized/uninitialized token.
Before a run of `test` it can check the SO PIN as well. The PINs are read from the
P11TEST_PIN and P11TEST_SO_PIN env vars, never an argv (no `ps` leak), and are never
written to output.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import subprocess
import sys
import time
import warnings
from collections.abc import Callable, Generator, Iterable
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from pkcs11_check.core import child_progress, module_end
from pkcs11_check.core._secrets import Secret, hide_pins
from pkcs11_check.core.child_output import child_output
from pkcs11_check.core.crash_codes import (
    AT_THE_END,
    ctypes_access_violation_code,
    death_text,
    is_crash_returncode,
    is_external_kill,
    text_of_end,
)
from pkcs11_check.core.preflight import (
    PreflightCounters,
    append_preflight_evidence,
    collect_preflight_counters,
    preflight_child_env,
)
from pkcs11_check.core.process_check import ProcessCheck
from pkcs11_check.core.process_log import note_end_of
from pkcs11_check.core.time_factor import slow_module_advice
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV, TargetNotConfirmedError
from pkcs11_check.raw.rv import ckr_name, gives_no_reason, is_standard_ckr
from pkcs11_check.raw.write_protection import FLAG_MISSING, REASON

if TYPE_CHECKING:
    from pkcs11_check.raw.api import RawPKCS11


TOKEN_NOT_INITIALIZED = (
    "not recognized / not initialized — initialize it "
    "(softhsm2-util --init-token / certutil -N / pkcs11-tool --init-token)"
)


@dataclass(frozen=True)
class LoginProbe:
    """Result of the token/login probe."""

    #: ok | pin_incorrect | pin_locked | pin_unusable | token_not_recognized |
    #: target_unconfirmed | error | crashed | timeout; the first three with ``so_`` in
    #: front if they are about the SO PIN
    status: str
    detail: str = ""
    returncode: int | None = None
    #: The token refused a read/write session as write-protected, and opened a read-only one.
    write_protected: bool = False
    #: What the module did after it had answered, in C_Finalize or when the process ended, if
    #: that was a crash or an exit of its own. The answer counts all the same.
    died_at_end: str | None = None


def _probe_profile_login(
    raw: RawPKCS11,
    slot: int,
    pin: bytes,
    expected_slot_id: int | None = None,
    *,
    disposable: bool = False,
) -> LoginProbe:
    """One strict login on verified public RO state; owned cleanup only."""
    from pkcs11_check.core.characterization.profile_auth import (
        ProfileAuthenticationError,
        attempt_profile_user_login,
        cleanup_profile_session,
        require_profile_ro_state,
    )
    from pkcs11_check.raw.bootstrap import (
        UnconfirmedSessionHandleError,
        confirmed_session_handle,
        resolve_slot_id,
        session_handle_output,
        slot_positions,
    )
    from pkcs11_check.raw.types_std import (
        CK_NOTIFY,
        CKF_SERIAL_SESSION,
        CKR_OK,
        CKR_PIN_INCORRECT,
        CKR_PIN_LOCKED,
        CKR_TOKEN_NOT_RECOGNIZED,
    )

    slot_ids = slot_positions(raw, token_present=True)
    if not 0 <= slot < len(slot_ids):
        return LoginProbe("error", "Profile slot no longer has a present token.")
    try:
        slot_id = resolve_slot_id(slot_ids, slot)
    except ValueError:
        return LoginProbe("error", "Selected slot not confirmed; reselect the intended token.")
    assert slot_id is not None
    if expected_slot_id is not None and slot_id != expected_slot_id:
        return LoginProbe("error", "Selected slot changed since discovery; reselect the token.")
    sess = session_handle_output()
    rv = raw.C_OpenSession(slot_id, int(CKF_SERIAL_SESSION), None, CK_NOTIFY(), ctypes.byref(sess))
    if rv == CKR_TOKEN_NOT_RECOGNIZED:
        return LoginProbe("token_not_recognized", "C_OpenSession returned CKR_TOKEN_NOT_RECOGNIZED")
    if rv != CKR_OK:
        return LoginProbe("error", f"C_OpenSession returned 0x{rv:08x}")

    try:
        confirmed_session_handle(sess.value)
    except UnconfirmedSessionHandleError as exc:
        return LoginProbe("error", str(exc))
    owns_login = False
    result = LoginProbe("error", "Profile USER state was not verified.")
    try:
        rv = attempt_profile_user_login(raw, sess.value, slot_id, pin, disposable=disposable)
        if rv == CKR_OK:
            owns_login = True
            require_profile_ro_state(
                raw, sess.value, slot_id, authenticated=True, disposable=disposable
            )
            result = LoginProbe("ok")
        else:
            status = {
                int(CKR_PIN_INCORRECT): "pin_incorrect",
                int(CKR_PIN_LOCKED): "pin_locked",
                int(CKR_TOKEN_NOT_RECOGNIZED): "token_not_recognized",
            }.get(rv, "error")
            result = _unclear_login(rv) if status == "error" else LoginProbe(status, _said(rv))
    except ProfileAuthenticationError as exc:
        result = LoginProbe("error", str(exc))
    except Exception as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
        # Only the kind of the error: its text could hold what the module or the call had.
        kind = type(exc).__name__
        result = LoginProbe("error", f"Profile USER preflight could not be verified ({kind}).")
    finally:
        try:
            cleanup_profile_session(raw, sess.value, owns_login=owns_login)
        except ProfileAuthenticationError as exc:
            if result.status == "ok":
                result = LoginProbe("error", str(exc))
    return result


#: C_Login with a NULL PIN would make the token ask somebody for it, so it is never tried.
NO_USER = (
    "the token has no user who could log in (CKR_USER_TYPE_INVALID); run without a PIN to test "
    "what needs no login"
)
PIN_AT_READER = (
    "the token refuses the PIN of the call (CKR_ARGUMENTS_BAD) and wants it at its own reader "
    "(CKF_PROTECTED_AUTHENTICATION_PATH), which a run cannot use; run without a PIN to test "
    "what needs no login"
)


def _said(rv: int) -> str:
    return f"C_Login returned {ckr_name(rv)} (0x{rv:08x})"


def _unclear_login(rv: int) -> LoginProbe:
    """The login failed with a code that is not about the PIN.

    Some modules answer a wrong PIN with an error that gives no reason, or one of their own.
    """
    names_a_reason = is_standard_ckr(rv) and not gives_no_reason(rv)
    return LoginProbe("error", _said(rv) + ("" if names_a_reason else "; the PIN may be wrong"))


def _pin_refusal(rv: int) -> LoginProbe | None:
    """What an answer of C_Login says about the PIN, or None if it says nothing."""
    from pkcs11_check.raw.types_std import (
        CKR_PIN_EXPIRED,
        CKR_PIN_INCORRECT,
        CKR_PIN_INVALID,
        CKR_PIN_LEN_RANGE,
        CKR_PIN_LOCKED,
        CKR_USER_PIN_NOT_INITIALIZED,
    )

    if rv == int(CKR_PIN_INCORRECT):
        return LoginProbe("pin_incorrect")
    if rv in (int(CKR_PIN_INVALID), int(CKR_PIN_LEN_RANGE)):
        # Meant for functions that set a PIN, but it is a wrong PIN all the same.
        return LoginProbe("pin_incorrect", f"C_Login returned {ckr_name(rv)}")
    if rv == int(CKR_PIN_LOCKED):
        return LoginProbe("pin_locked")
    if rv == int(CKR_USER_PIN_NOT_INITIALIZED):
        return LoginProbe("pin_unusable", f"never set on this token ({ckr_name(rv)})")
    if rv == int(CKR_PIN_EXPIRED):
        return LoginProbe("pin_unusable", f"expired, it must be changed first ({ckr_name(rv)})")
    return None


def _check_so_pin(raw: RawPKCS11, session: int, slot_id: int, so_pin: bytes) -> LoginProbe | None:
    """Log in once as security officer; what is wrong with the SO PIN, or None.

    ``session`` is a read/write one, the only one of this process, and nobody is logged in:
    a token may refuse the login otherwise. Nothing is sent where a PIN reader would ask
    somebody, or where the token has one try left or does not say how many: the tests do not
    log in then either.
    Any answer that is not about the PIN is left to the tests.
    """
    from pkcs11_check.raw.types_std import (
        CK_TOKEN_INFO,
        CKF_PROTECTED_AUTHENTICATION_PATH,
        CKF_SO_PIN_FINAL_TRY,
        CKF_SO_PIN_LOCKED,
        CKR_OK,
        CKU_SO,
    )

    info = CK_TOKEN_INFO()
    if raw.C_GetTokenInfo(slot_id, ctypes.byref(info)) != int(CKR_OK):
        return None
    if info.flags & (CKF_PROTECTED_AUTHENTICATION_PATH | CKF_SO_PIN_FINAL_TRY):
        return None
    if info.flags & CKF_SO_PIN_LOCKED:
        return LoginProbe("so_pin_locked", "CKF_SO_PIN_LOCKED")
    rv = raw.C_Login(session, int(CKU_SO), (ctypes.c_ubyte * len(so_pin))(*so_pin), len(so_pin))
    if rv == int(CKR_OK):
        raw.C_Logout(session)
        return None
    refusal = _pin_refusal(rv)
    return refusal and LoginProbe(f"so_{refusal.status}", refusal.detail)


def probe_login(
    module: Path,
    interface: str,
    slot: int,
    pin: bytes,
    *,
    so_pin: bytes = b"",
    fresh_public_session: bool = False,
    disposable: bool = False,
    expected_slot_id: int | None = None,
    expected_identity: str | None = None,
    answered: Callable[[LoginProbe], None] | None = None,
    finalized: Callable[[LoginProbe], None] | None = None,
) -> LoginProbe:
    """Open the session that the tests use and attempt a single C_Login, mapping the result.

    Without a PIN only the session is tried. With ``so_pin`` a single login as security
    officer follows, unless the user PIN was refused. No PIN is sent if the token is not the
    one of ``expected_identity`` (``fresh_public_session`` does not look at it). ``disposable``
    lets a Profile accept a session state that the module reports wrongly. ``answered``
    gets the result before C_Finalize, from which the module may not return, and ``finalized``
    gets it after a C_Finalize that worked.
    """
    from pkcs11_check.raw.api import RawPKCS11
    from pkcs11_check.raw.types_std import CKR_OK

    raw = RawPKCS11.from_lib(str(module), interface=interface)
    initialized = raw.C_Initialize(None)
    if fresh_public_session:
        if initialized != CKR_OK:
            return LoginProbe("error", f"Fresh C_Initialize returned 0x{initialized:08x}")
        try:
            return _probe_profile_login(raw, slot, pin, expected_slot_id, disposable=disposable)
        finally:
            raw.C_Finalize(None)  # Each test process reports a wrong answer of this call.
    result: LoginProbe | None = None
    try:
        result = _ask_for_login(
            raw,
            slot,
            pin,
            so_pin=so_pin,
            expected_slot_id=expected_slot_id,
            expected_identity=expected_identity,
        )
        if answered is not None:
            answered(result)
        return result
    finally:
        try:
            if initialized == CKR_OK and raw.C_Finalize(None) == CKR_OK:
                if result is not None and finalized is not None:
                    finalized(result)
        except (AttributeError, OSError, ctypes.ArgumentError) as exc:
            if ctypes_access_violation_code(exc) is not None:
                raise
            pass  # finalize is best-effort during a probe


def _ask_for_login(
    raw: RawPKCS11,
    slot: int,
    pin: bytes,
    *,
    so_pin: bytes,
    expected_slot_id: int | None,
    expected_identity: str | None,
) -> LoginProbe:
    """The questions of `probe_login` to an initialized module."""
    from pkcs11_check.raw.bootstrap import (
        UnconfirmedSessionHandleError,
        confirmed_session_handle,
        resolve_slot_id,
        session_handle_output,
        slot_positions,
        target_not_confirmed,
    )
    from pkcs11_check.raw.types_std import (
        CK_NOTIFY,
        CK_TOKEN_INFO,
        CKF_PROTECTED_AUTHENTICATION_PATH,
        CKF_RW_SESSION,
        CKF_SERIAL_SESSION,
        CKF_WRITE_PROTECTED,
        CKR_ARGUMENTS_BAD,
        CKR_OK,
        CKR_TOKEN_NOT_RECOGNIZED,
        CKR_TOKEN_WRITE_PROTECTED,
        CKR_USER_TYPE_INVALID,
        CKU_USER,
    )

    slot_ids = slot_positions(raw, token_present=True)
    if not 0 <= slot < len(slot_ids):
        return LoginProbe(
            "error",
            f"slot index {slot} out of range ({len(slot_ids)} token-present slots)",
        )
    try:
        slot_id = resolve_slot_id(slot_ids, slot)
    except ValueError:
        return LoginProbe("error", "Selected slot not confirmed; reselect the intended token.")
    assert slot_id is not None
    if expected_slot_id is not None and slot_id != expected_slot_id:
        return LoginProbe("error", "Selected slot changed since discovery; reselect the token.")
    if expected_identity is not None:
        from pkcs11_check.core.target_binding import read_token

        if read_token(raw, slot_id, with_slot_info=False).identity != expected_identity:
            raise target_not_confirmed(
                "another token is in the slot now, or its label and serial number "
                "could not be read; no PIN was sent"
            )
    sess = session_handle_output()
    kind = "read/write"
    rv = raw.C_OpenSession(
        slot_id, int(CKF_SERIAL_SESSION | CKF_RW_SESSION), None, CK_NOTIFY(), ctypes.byref(sess)
    )
    protected = LoginProbe("ok")
    if rv == int(CKR_TOKEN_WRITE_PROTECTED):
        info = CK_TOKEN_INFO()
        known = raw.C_GetTokenInfo(slot_id, ctypes.byref(info)) == int(CKR_OK)
        missing = known and not info.flags & CKF_WRITE_PROTECTED
        protected = LoginProbe(
            "ok", REASON + (FLAG_MISSING if missing else ""), write_protected=True
        )
        sess = session_handle_output()
        kind = "read-only"
        rv = raw.C_OpenSession(
            slot_id, int(CKF_SERIAL_SESSION), None, CK_NOTIFY(), ctypes.byref(sess)
        )
    if rv == int(CKR_TOKEN_NOT_RECOGNIZED):
        return LoginProbe("token_not_recognized", "C_OpenSession returned CKR_TOKEN_NOT_RECOGNIZED")
    if rv != int(CKR_OK):
        return LoginProbe(
            "error",
            f"C_OpenSession returned {ckr_name(rv)} (0x{rv:08x}) for a {kind} session,"
            " which the tests need",
        )
    try:
        confirmed_session_handle(sess.value)
    except UnconfirmedSessionHandleError as exc:
        return LoginProbe("error", str(exc))
    rv = int(CKR_OK)
    if pin:
        pin_buf = (ctypes.c_ubyte * len(pin))(*pin)
        rv = raw.C_Login(sess.value, int(CKU_USER), pin_buf, len(pin))
    refusal = _pin_refusal(rv)
    if rv == int(CKR_USER_TYPE_INVALID):
        refusal = LoginProbe("pin_unusable", NO_USER)
    info = CK_TOKEN_INFO()
    at_reader = (
        rv == int(CKR_ARGUMENTS_BAD)
        and raw.C_GetTokenInfo(slot_id, ctypes.byref(info)) == int(CKR_OK)
        and bool(info.flags & CKF_PROTECTED_AUTHENTICATION_PATH)
    )
    try:
        if pin and rv == int(CKR_OK):
            raw.C_Logout(sess.value)
        if so_pin and refusal is None and not protected.write_protected:
            refusal = _check_so_pin(raw, sess.value, slot_id, so_pin)
        raw.C_CloseSession(sess.value)
    except (AttributeError, OSError, ctypes.ArgumentError) as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
        pass  # cleanup of the probe session is best-effort
    if refusal is not None:
        return refusal
    if rv == int(CKR_OK):
        return protected
    if rv == int(CKR_TOKEN_NOT_RECOGNIZED):
        return LoginProbe("token_not_recognized")
    if at_reader:
        return LoginProbe("pin_unusable", PIN_AT_READER)
    return _unclear_login(rv)


_REDACTED = "<redacted>"


def _real_pins(pins: Iterable[bytes]) -> set[bytes]:
    """An empty or blank PIN would match everywhere and hides nothing."""
    return {pin for pin in pins if pin and not pin.isspace()}


def _scrub_pin(data: bytes, *pins: bytes) -> bytes:
    """Redact the PINs from raw child pipe bytes (R24-2).

    Runs BEFORE text decoding: decoding first would mangle the evidence
    (universal newlines rewrite carriage returns, errors=replace swaps
    invalid bytes for U+FFFD), letting fragments of an exotic PIN leak
    past an exact match. An empty or blank PIN scrubs nothing (no-op,
    never corrupts or mangles).
    """
    text = data.decode("utf-8", "surrogateescape")
    spellings = {pin.decode("utf-8", "surrogateescape") for pin in _real_pins(pins)}
    return _scrub(text, spellings, pins).encode("utf-8", "surrogateescape")


def _scrub_pin_text(detail: str, *pins: bytes) -> str:
    """Redact the PINs from a decoded JSON detail (R25-1).

    Stdout parses intact (bytes-scrubbing it would rewrite JSON
    structure, including the verdict status itself); the decoded
    diagnostic detail is scrubbed over every spelling the PIN bytes can
    take as text (plain, errors=replace, surrogateescape), since
    JSON-escaped bytes reappear decoded. Defense in depth: today's
    child details are our own static strings.
    """
    # Valid text has the same spelling in both.
    spellings = {
        pin.decode("utf-8", errors)
        for pin in _real_pins(pins)
        for errors in ("replace", "surrogateescape")
    }
    return _scrub(detail, spellings, pins)


def _scrub(text: str, spellings: set[str], pins: Iterable[bytes]) -> str:
    """Hide the PINs as in every other output, and here also a short one inside other text.

    `hide_pins` knows the bytes of a PIN in a dump and as escapes. The rest goes in one pass,
    the longest first. One after the other, a PIN that is a part of another one would leave
    the rest of it, and the second pass could also match inside the mark of the first.
    """
    if not spellings:
        return text
    secrets = {Secret(pin.decode("utf-8", "replace"), pin) for pin in _real_pins(pins)}
    hidden = hide_pins(text, {secret for secret in secrets if len(secret.data) > 3})
    found = re.compile("|".join(map(re.escape, sorted(spellings, key=len, reverse=True))))
    return _REDACTED.join(found.sub(_REDACTED, part) for part in hidden.split(_REDACTED))


@ProcessCheck
def run_login_probe_subprocess(
    module: Path,
    *,
    interface: str,
    slot: int,
    pin: bytes,
    timeout: int,
    counters: PreflightCounters | None = None,
    fresh_public_session: bool = False,
    disposable: bool = False,
    expected_slot_id: int | None = None,
    target_binding: str | None = None,
    expected_identity: str | None = None,
    so_pin: bytes = b"",
) -> Generator[None, None, LoginProbe]:
    """Run the login probe in a fresh subprocess (crash survival).

    ``target_binding`` makes the child re-confirm a URI selection before it opens
    a session. ``expected_identity`` does it for a slot number: it is the digest of the
    token information that the preflight found there.

    ``counters`` engages counter collection for the probe child (the
    test-path U1 probe, preflight unit / attempt 1); ``None`` (doctor)
    keeps today's uncounted behavior with a scrubbed child env.
    Collection never alters the returned verdict and never raises:
    evidence failures warn.
    """
    env = preflight_child_env(counters)
    env["P11TEST_PIN"] = pin.decode("utf-8", "surrogateescape")
    env["P11TEST_SO_PIN"] = so_pin.decode("utf-8", "surrogateescape")  # empty: not tried
    if target_binding is not None:
        env[TARGET_BINDING_ENV] = target_binding
    cmd = [
        sys.executable,
        "-m",
        "pkcs11_check.core.doctor_probe",
        "--module",
        str(module),
        "--interface",
        interface,
        "--slot",
        str(slot),
    ]
    if expected_slot_id is not None:
        cmd.extend(["--expected-slot-id", str(expected_slot_id)])
    if expected_identity is not None:
        cmd.extend(["--expected-identity", expected_identity])
    if fresh_public_session:
        cmd.append("--fresh-public-session")
    if disposable:
        cmd.append("--disposable")
    # Output goes to files, so a process that the module leaves behind cannot
    # hold back the verdict of a probe that has ended.
    with child_output() as files:
        ends = time.monotonic() + timeout
        process = subprocess.Popen(cmd, stdout=files.stdout, stderr=files.stderr, env=env)
        raw_pid = getattr(process, "pid", None)
        child_pid = raw_pid if isinstance(raw_pid, int) else None
        written: tuple[Any, Any] = (None, None)
        try:
            yield
            written = process.communicate(timeout=max(0.0, ends - time.monotonic()))
            returncode: int | None = process.returncode
            timed_out = False
        except subprocess.TimeoutExpired:
            process.kill()
            returncode = process.wait()
            timed_out = True
        except BaseException:
            # run() parity: Ctrl-C and any error kill the direct child instead of
            # orphaning it, and propagate (no verdict on an aborted probe).
            process.kill()
            process.wait()
            raise
        raw_out, raw_err = (
            value.encode() if isinstance(value, str) else value for value in files.read(written)
        )
    note_end_of(process)
    # Bytes: stderr is scrubbed as raw bytes first (decoding
    # would mangle exotic PINs past exact-match); stdout parses intact
    # (scrubbing it would rewrite JSON structure, including the verdict
    # status) and only its diagnostic detail is scrubbed after parsing.
    # Both decode lossily so provider bytes never lose the verdict (F18).
    out = raw_out.decode("utf-8", errors="replace")
    err = _scrub_pin(raw_err, pin, so_pin).decode("utf-8", errors="replace")

    def _retain(status: str, reason: str | None) -> None:
        # Mirror of run_preflight_subprocess._retain (kept local so the
        # shipped manifest flow stays untouched); keep in sync.
        if counters is None:
            return
        try:
            records, commit = collect_preflight_counters(
                counters,
                child_pid=child_pid,
                returncode=returncode,
                timed_out=timed_out,
                manifest_status=status,
                manifest_reason=reason,
            )
        except Exception as exc:  # noqa: BLE001 -- counters never fail the probe; warn
            warnings.warn(
                f"login probe counter evidence not collected: {exc}",
                UserWarning,
                stacklevel=2,
            )
            return
        try:
            append_preflight_evidence(counters.evidence_path, records)
        except OSError as exc:
            warnings.warn(
                f"login probe counter evidence not retained: {exc}",
                UserWarning,
                stacklevel=2,
            )
            return
        commit()

    answer, step = _last_answer(out, returncode, pin, so_pin)
    if timed_out and answer is not None and step == "unload":
        # The test processes meet this once, and then no longer unload the module.
        _retain("ok", None)
        text = module_end.text_of("unload", None, timeout, None)
        return replace(answer, died_at_end=text)
    if timed_out:
        # Our own format string (ints only): nothing to scrub, and scrubbing
        # here would redact the timeout seconds on a numeric-PIN collision.
        detail = f"login probe timed out after {timeout}s; {slow_module_advice()}"
        if answer is not None:
            waits = step == "C_Finalize"
            where = "C_Finalize did not return" if waits else "the process did not end"
            detail = (
                f"{where} within {timeout}s, after the login had been checked; "
                f"{slow_module_advice()}"
            )
        _retain("timeout", detail)
        if answer is not None and answer.status != "ok":
            return answer
        # Each test process would wait there as long as this one did.
        return LoginProbe("timeout", detail, returncode)
    assert returncode is not None
    crashed = is_crash_returncode(returncode)
    # The strict login of a Profile is complete only with its own C_Finalize.
    if crashed and (answer is None or fresh_public_session or is_external_kill(returncode)):
        detail = f"login probe {death_text(returncode)}"
        _retain("crashed", detail)
        return LoginProbe("crashed", detail, returncode)
    if answer is not None:
        _retain("ok", None)
        if step is not None or returncode != 0:
            where = {"C_Finalize": "in C_Finalize", "unload": "while it was unloaded"}.get(
                str(step), AT_THE_END
            )
            answer = replace(answer, died_at_end=text_of_end(returncode, where, err))
        return answer
    if not crashed and _module_ended_process(out):
        detail = f"the module ended the process of the login check with exit code {returncode}"
        _retain("crashed", detail)
        return LoginProbe("crashed", detail, returncode)
    detail = (
        "Profile login probe returned no verified diagnostic."
        if fresh_public_session
        else err.strip()[-200:] or "no probe result"
    )
    _retain("error", detail)
    return LoginProbe("error", detail, returncode)


def _last_answer(
    out: str, returncode: int | None, *pins: bytes
) -> tuple[LoginProbe | None, str | None]:
    """The last result that the child wrote, and the step of its end that had not returned then."""
    for line in reversed(out.strip().splitlines()):
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and "status" in payload:
            answer = LoginProbe(
                str(payload["status"]),
                _scrub_pin_text(str(payload.get("detail", "")), *pins),
                returncode,
                write_protected=payload.get("write_protected") is True,
            )
            return answer, payload.get("closing")
    return None, None


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="PKCS#11 token/login probe")
    parser.add_argument("--module", required=True)
    parser.add_argument("--interface", default="auto")
    parser.add_argument("--slot", type=int, default=0)
    parser.add_argument("--fresh-public-session", action="store_true")
    parser.add_argument("--disposable", action="store_true")
    parser.add_argument("--expected-slot-id", type=int)
    parser.add_argument("--expected-identity")
    return parser.parse_args()


def main() -> None:
    """Subprocess entry point: probe and print the result as one JSON line."""
    args = _parse_args()
    module_end.begin()
    pin, so_pin = (
        os.environ.get(name, "").encode("utf-8", "surrogateescape")
        for name in ("P11TEST_PIN", "P11TEST_SO_PIN")
    )
    _say_who_runs("module")
    try:
        result = probe_login(
            Path(args.module),
            interface=args.interface,
            slot=args.slot,
            pin=pin,
            fresh_public_session=args.fresh_public_session,
            disposable=args.disposable,
            expected_slot_id=args.expected_slot_id,
            expected_identity=args.expected_identity,
            so_pin=so_pin,
            answered=lambda answer: _write(answer, closing="C_Finalize"),
            finalized=_unload,
        )
    except TargetNotConfirmedError as exc:
        result = LoginProbe("target_unconfirmed", str(exc))
    except BaseException:
        _say_who_runs("check")  # a fault of the check itself must not be laid on the module
        raise
    _write(result)


def _unload(result: LoginProbe) -> None:
    def tell(step: child_progress.ClosingStep) -> None:
        if step == "unload":
            _write(result, closing=step)

    module_end.unload(tell)


def _say_who_runs(who: Literal["module", "check"]) -> None:
    """Who is to blame if the process ends now without an answer."""
    sys.stdout.write("\n" + json.dumps({"running": who}) + "\n")
    sys.stdout.flush()


def _module_ended_process(out: str) -> bool:
    """Whether the module, not the check itself, ended a child that gave no answer."""
    said = [line.strip() for line in out.splitlines()]
    return json.dumps({"running": "module"}) in said and (
        json.dumps({"running": "check"}) not in said
    )


def _write(result: LoginProbe, closing: str | None = None) -> None:
    """One line for the parent, at once: the module may end the process in the next step."""
    line = asdict(result) if closing is None else {**asdict(result), "closing": closing}
    # On a line of its own, also after a text of the module that has no line end.
    sys.stdout.write("\n" + json.dumps(line) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
