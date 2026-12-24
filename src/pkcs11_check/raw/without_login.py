"""A token that needs a login, tested without a PIN.

``CKF_LOGIN_REQUIRED`` is set "if there are some cryptographic functions that a user MUST be
logged in to perform" (PKCS#11 v3.2, C_GetTokenInfo). Such a token may refuse nearly every
use of a key with ``CKR_USER_NOT_LOGGED_IN``. Without a PIN that tells about the settings and
nothing about the module, so a test that ends there is skipped, see `excuse`. That needs all
of these:

* no user PIN is configured, in no layer of the settings;
* the token sets ``CKF_LOGIN_REQUIRED``;
* nobody was logged in, neither at the refusal nor earlier in the test;
* the module did not do the same thing without a login earlier in the run;
* the standard gives this code to the function, see `MAY_NEED_A_LOGIN`.

Whatever works without a login is tested and counts. Tests about the login itself have the
marker ``login_state`` and keep their verdicts. With a PIN, nothing here does anything.
"""

from __future__ import annotations

import ctypes
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NamedTuple

from . import known_state
from .probe_lines import take, take_only, tell
from .rv import (
    CkrAssertionError,
    Kind,
    ckr_name,
    last_call,
    note_kind_accepted,
    request_digest,
    same_was_accepted,
)
from .types_std import (
    CK_TOKEN_INFO,
    CKF_LOGIN_REQUIRED,
    CKR_OK,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
)
from .verdict_code import End, ended_with, hides_a_finding

if TYPE_CHECKING:
    from .api import RawPKCS11

REASON = "no user PIN is configured, and the token requires a login (CKF_LOGIN_REQUIRED)"
CODE = "CKR_USER_NOT_LOGGED_IN"
_WORKED = "worked without a login"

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

#: Of `MAY_NEED_A_LOGIN`, those that get no template. The call layer knows what they were
#: asked for; the template of the others is known to their recipe, see `CkrAssertionError`.
_WITHOUT_TEMPLATE = frozenset(
    name for name in MAY_NEED_A_LOGIN if name.endswith("Init") or "Random" in name
) | {"C_WrapKey", "C_WrapKeyAuthenticated"}


class _Refusal(NamedTuple):
    function: str
    slot: int
    #: What was asked for, see `_kind`.
    asked: str | None = None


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
    #: What the operations that are active were started with, by session and `_operation`.
    started: dict[tuple[int, object], object] = field(default_factory=dict)
    # What happened in the current test.
    refused: list[_Refusal] = field(default_factory=list)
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
    session: Any = getattr(args[0], "value", args[0]) if args else None
    slot = known_state.sessions.get(session, (None,))[0] if isinstance(session, int) else None
    if function not in MAY_NEED_A_LOGIN or slot in known_state.logins:
        slot = None
    asked = None if slot is None else _kind(function, session, slot, started=rv == CKR_OK)
    if rv == CKR_OK and asked is not None and all(args):  # else it may only ask for a length
        if note_kind_accepted((_WORKED, asked)):
            _tell(worked=asked)
    if rv != CKR_USER_NOT_LOGGED_IN:
        if function in ("C_Login", "C_LoginUser") and rv in (CKR_OK, CKR_USER_ALREADY_LOGGED_IN):
            _unexplained(function)
        if function not in _CLEANUP:
            _state.refused_last = False
        return
    if slot is None:
        _unexplained(function)
        return
    if slot not in _state.flags:  # now, because a test may finalize the module before it ends
        _read_flags(raw, slot)
    _state.refused.append(_Refusal(function, slot, asked))
    _state.refused_last = True
    _state.ever_refused[function] = slot
    _tell(refused=[function, slot, asked])


def _operation(function: str) -> object:
    """What ``C_SignInit``, ``C_Sign``, ``C_SignUpdate`` and ``C_SignFinal`` have in common."""
    verb = re.search("Sign|Verify|Encrypt|Decrypt|Digest", function)
    kinds = [word in function for word in ("Message", "Recover", "Signature")]
    return (verb[0], *kinds) if verb else function


def _kind(function: str, session: int, slot: int, *, started: bool) -> str | None:
    """What a call without a login asked for, or None if that is not known.

    Function, mechanism, and type, size and use of the keys. More is not needed: without a
    login there are only public objects, and none of them is more protected than another.
    """
    if function in _WITHOUT_TEMPLATE and last_call.seen is not None:
        what: object = tuple(last_call.seen[0][:3])
        if started:
            _state.started[session, _operation(function)] = what
    elif (what := _state.started.get((session, _operation(function)))) is None:
        return None
    another_token = known_state.tested_slot not in (None, slot)
    return request_digest((function, what, another_token))


def _unexplained(function: str) -> None:
    _state.unexplained = True
    _tell(unexplained=[function, 0])


def excuse(exc: BaseException | None) -> str | None:
    """Why the test that ended with ``exc`` is skipped, or None if it is not."""
    if not _state.no_pin or exc is None:
        return None
    end = _ended_with(exc)
    if end is None:
        return None
    if (text := getattr(end.error, "_needs_a_login", None)) is not None:
        return str(text)
    if end.code != CODE or CODE in end.expected or _state.unexplained:
        return None
    if _state.refused:
        function, slot, _asked = _state.refused[-1]
    elif end.function in _state.ever_refused:
        function, slot = end.function, _state.ever_refused[end.function]
    else:
        return None
    if not _state.flags.get(slot, 0) & CKF_LOGIN_REQUIRED or _worked_before(end.error):
        return None
    text = f"{REASON} ({function}: {CODE})"
    # pytest raises the error of a shared fixture again for its other tests.
    setattr(end.error, "_needs_a_login", text)
    return text


def _ended_with(exc: BaseException) -> End | None:
    end = ended_with(exc)
    if end is None and type(exc) is AssertionError and _state.refused_last and CODE in str(exc):
        return None if hides_a_finding(exc, CODE) else End(exc, CODE)  # `assert rv == CKR_OK`
    return end


def _worked_before(error: BaseException) -> bool:
    """Whether the module did without a login what it refused in this test.

    A False is noted for the end of the run: another process may have seen it work.
    """
    kinds: list[Kind] = [(_WORKED, each.asked) for each in _state.refused if each.asked]
    exact = getattr(error, "without_login", None)
    if exact is not None:
        kinds.append(exact)
    return any([same_was_accepted(kind) for kind in kinds])  # a list: each is noted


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

LINE = "WITHOUT_LOGIN:"
END_LINE = "ENDED_WITHOUT_LOGIN:"


def _tell(**what: object) -> None:
    if _state.telling:
        tell(LINE, what)


def tell_the_end(exc: AssertionError) -> bool:
    """Tell the parent that the probe stopped for want of a login, if it did."""
    if not _state.telling or _state.unexplained or not _state.refused:
        return False
    end = _ended_with(exc)
    if end is None or end.code != CODE:
        return False
    named = getattr(exc, "called", None) or getattr(exc, "operation", None)
    tell(END_LINE, named or _state.refused[-1].function)
    return True


def take_from_probe(stdout: str) -> str:
    """Note what a probe process told. Returns its output without those lines."""
    told, rest = take(LINE, stdout)
    for line in told:
        ((what, value),) = line.items()
        if what == "refused":
            _state.refused.append(_Refusal(*value))
        elif what == "worked":
            note_kind_accepted((_WORKED, value))
        elif what == "flags":
            _state.flags[value[0]] = value[1]
        else:
            _state.unexplained = True
    return rest


def refusal_from(stdout: str) -> CkrAssertionError | None:
    """The refusal that ended a probe process, if that is all it reported."""
    if (function := take_only(END_LINE, stdout)) is None:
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
