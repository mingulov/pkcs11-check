"""A token that needs a login, tested without a PIN.

``CKF_LOGIN_REQUIRED`` is set "if there are some cryptographic functions that a user MUST be
logged in to perform" (PKCS#11 v3.2, C_GetTokenInfo). Such a token may refuse nearly every
use of a key with ``CKR_USER_NOT_LOGGED_IN``. Without a PIN that tells about the settings and
nothing about the module, so a test that ends there is skipped, see `excuse`. That needs all
of these:

* no user PIN is configured, in no layer of the settings;
* the token sets ``CKF_LOGIN_REQUIRED``;
* nobody was logged in, neither at the refusal nor earlier in the test;
* the standard gives this code to the function, see `MAY_NEED_A_LOGIN`.

Whatever works without a login is tested and counts. Tests about the login itself have the
marker ``login_state`` and keep their verdicts. With a PIN, nothing here does anything.
"""

from __future__ import annotations

import ctypes
import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from . import known_state
from .rv import CkrAssertionError, ckr_name, last_call
from .types_std import (
    CK_TOKEN_INFO,
    CKF_LOGIN_REQUIRED,
    CKR_OK,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
)
from .verdict_code import End, ended_with

if TYPE_CHECKING:
    from .api import RawPKCS11

REASON = "no user PIN is configured, and the token requires a login (CKF_LOGIN_REQUIRED)"
CODE = "CKR_USER_NOT_LOGGED_IN"

#: Set for probe processes: no user PIN is configured, so tell the parent about refusals.
NO_PIN_ENV = "_P11CHECK_NO_PIN"

#: The functions that list CKR_USER_NOT_LOGGED_IN among their return values (PKCS#11 v3.2).
MAY_NEED_A_LOGIN = frozenset(
    {
        "C_CopyObject",
        "C_CreateObject",
        "C_DecapsulateKey",
        "C_Decrypt",
        "C_DecryptFinal",
        "C_DecryptInit",
        "C_DecryptMessage",
        "C_DecryptMessageBegin",
        "C_DecryptMessageNext",
        "C_DecryptUpdate",
        "C_DeriveKey",
        "C_DigestInit",
        "C_EncapsulateKey",
        "C_EncryptInit",
        "C_EncryptMessageBegin",
        "C_GenerateKey",
        "C_GenerateKeyPair",
        "C_GenerateRandom",
        "C_InitPIN",
        "C_Logout",
        "C_MessageDecryptFinal",
        "C_MessageDecryptInit",
        "C_MessageEncryptInit",
        "C_MessageSignFinal",
        "C_MessageSignInit",
        "C_MessageVerifyInit",
        "C_SeedRandom",
        "C_SetAttributeValue",
        "C_Sign",
        "C_SignEncryptUpdate",
        "C_SignFinal",
        "C_SignInit",
        "C_SignMessage",
        "C_SignMessageBegin",
        "C_SignMessageNext",
        "C_SignRecover",
        "C_SignRecoverInit",
        "C_SignUpdate",
        "C_UnwrapKey",
        "C_UnwrapKeyAuthenticated",
        "C_VerifyInit",
        "C_VerifyMessageBegin",
        "C_VerifyRecoverInit",
        "C_VerifySignatureInit",
        "C_WrapKey",
        "C_WrapKeyAuthenticated",
    }
)

#: A test that has failed may still call these. After any other call it went on.
_CLEANUP = frozenset(
    {
        "C_CloseAllSessions",
        "C_CloseSession",
        "C_DestroyObject",
        "C_Finalize",
        "C_FindObjectsFinal",
        "C_GetTokenInfo",
        "C_SessionCancel",
    }
)


@dataclass
class _State:
    #: No user PIN is configured. Only then anything is watched.
    no_pin: bool = False
    #: This is a probe process: its parent judges.
    telling: bool = False
    #: The token flags by slot, once they are needed.
    flags: dict[int, int] = field(default_factory=dict)
    #: The slot of the last refusal of each function. Some answers serve several tests.
    ever_refused: dict[str, int] = field(default_factory=dict)
    # What happened in the current test.
    refused: list[tuple[str, int]] = field(default_factory=list)
    #: The last call but for the cleanup was refused so.
    refused_last: bool = False
    #: The code came where no missing PIN explains it, or somebody logged in.
    unexplained: bool = False


_state = _State()


def configured(*, pin: bool, telling: bool = False) -> None:
    """Whether a user PIN is configured. Called once, before the first test."""
    _state.no_pin, _state.telling = not pin, telling


def is_watching() -> bool:
    """Whether no user PIN is configured."""
    return _state.no_pin


def flags_known(slot_id: int, flags: int) -> None:
    """The check before the run read the token flags, so nobody has to ask again."""
    _state.flags[slot_id] = flags


def seen(raw: RawPKCS11, function: str, args: tuple[Any, ...], rv: int) -> None:
    """The call layer reports each call, if no user PIN is configured."""
    if rv != CKR_USER_NOT_LOGGED_IN:
        if function in ("C_Login", "C_LoginUser") and rv in (CKR_OK, CKR_USER_ALREADY_LOGGED_IN):
            _unexplained(function)
        if function not in _CLEANUP:
            _state.refused_last = False
        return
    session = getattr(args[0], "value", args[0]) if args else None
    slot = known_state.sessions.get(session, (None,))[0] if isinstance(session, int) else None
    if function not in MAY_NEED_A_LOGIN or slot is None or slot in known_state.logins:
        _unexplained(function)
        return
    if slot not in _state.flags:  # now, because a test may finalize the module before it ends
        _read_flags(raw, slot)
    _state.refused.append((function, slot))
    _state.refused_last = True
    _state.ever_refused[function] = slot
    _tell(refused=[function, slot])


def _unexplained(function: str) -> None:
    _state.unexplained = True
    _tell(unexplained=[function, 0])


def excuse(exc: BaseException | None) -> str | None:
    """Why the test that ended with ``exc`` is skipped, or None if it is not."""
    if not _state.no_pin or exc is None:
        return None
    end = ended_with(exc)
    if end is None and type(exc) is AssertionError and _state.refused_last and CODE in str(exc):
        end = End(exc, CODE)  # a bare `assert rv == CKR_OK`
    if end is None:
        return None
    if (text := getattr(end.error, "_needs_a_login", None)) is not None:
        return str(text)
    if end.code != CODE or CODE in end.expected or _state.unexplained:
        return None
    if _state.refused:
        function, slot = _state.refused[-1]
    elif end.function in _state.ever_refused:
        function, slot = end.function, _state.ever_refused[end.function]
    else:
        return None
    if not _state.flags.get(slot, 0) & CKF_LOGIN_REQUIRED:
        return None
    text = f"{REASON} ({function}: {CODE})"
    # pytest raises the error of a shared fixture again for its other tests.
    setattr(end.error, "_needs_a_login", text)
    return text


def _read_flags(raw: RawPKCS11, slot: int) -> None:
    info = CK_TOKEN_INFO()
    before = last_call.seen
    try:
        rv = raw.C_GetTokenInfo(slot, ctypes.byref(info))
    except AttributeError:
        return  # this module has no such function, so nothing says that it needs a login
    finally:
        last_call.seen = before  # the test goes on with the answer to its own call
    if rv == CKR_OK:
        _state.flags[slot] = int(info.flags)
        _tell(flags=[slot, _state.flags[slot]])


def end_of_test() -> None:
    _state.refused, _state.refused_last, _state.unexplained = [], False, False


def forget_everything() -> None:
    """Test hook: behave like a new process."""
    global _state
    _state = _State()


# -- probe processes: the child tells what happened, the parent judges --------------------

_LINE = "WITHOUT_LOGIN:"
_END_LINE = "ENDED_WITHOUT_LOGIN:"


def _tell(**what: object) -> None:
    if _state.telling:
        # One write, so that threads do not mix their lines.
        print(f"{_LINE}{json.dumps(what)}\n", end="", flush=True)


def tell_the_end(exc: CkrAssertionError) -> bool:
    """Tell the parent that the probe stopped for want of a login, if it did."""
    if not _state.telling or exc.rv != CKR_USER_NOT_LOGGED_IN:
        return False
    if _state.unexplained or not _state.refused:
        return False
    print(_END_LINE + json.dumps(exc.called or exc.operation), flush=True)
    return True


def take_from_probe(stdout: str) -> str:
    """Note what a probe process told. Returns its output without those lines."""
    kept = []
    for line in stdout.splitlines(keepends=True):
        if not line.startswith(_LINE):
            kept.append(line)
            continue
        try:
            ((what, (first, second)),) = json.loads(line.removeprefix(_LINE)).items()
        except (ValueError, TypeError, AttributeError):
            continue  # cut off by a crash, which has its own verdict
        if what == "refused":
            _state.refused.append((first, second))
        elif what == "flags":
            _state.flags[first] = second
        else:
            _state.unexplained = True
    return "".join(kept)


def refusal_from(stdout: str) -> CkrAssertionError | None:
    """The refusal that ended a probe process, if that is all it reported."""
    lines = [line for line in stdout.splitlines() if line.strip()]
    if len(lines) != 1 or not lines[0].startswith(_END_LINE):
        return None
    try:
        function = json.loads(lines[0].removeprefix(_END_LINE))
    except ValueError:
        return None
    rv = int(CKR_USER_NOT_LOGGED_IN)
    return CkrAssertionError(f"probe process: {function} returned {ckr_name(rv)}", rv, function)


__all__ = [
    "CODE",
    "MAY_NEED_A_LOGIN",
    "NO_PIN_ENV",
    "REASON",
    "configured",
    "end_of_test",
    "excuse",
    "flags_known",
    "forget_everything",
    "is_watching",
    "refusal_from",
    "seen",
    "take_from_probe",
    "tell_the_end",
]
