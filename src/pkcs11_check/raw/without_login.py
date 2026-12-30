"""A token that needs a login, tested without a PIN.

``CKF_LOGIN_REQUIRED`` is set "if there are some cryptographic functions that a user MUST be
logged in to perform" (PKCS#11 v3.2, C_GetTokenInfo). Such a token may refuse nearly every
use of a key with ``CKR_USER_NOT_LOGGED_IN``. Without a PIN that tells about the settings and
nothing about the module, so a test that ends there is skipped, see `excuse`. That needs all
of these:

* no user PIN is configured, in no layer of the settings;
* the token sets ``CKF_LOGIN_REQUIRED``;
* nobody was logged in, neither at the refusal nor earlier in the test;
* the module did not do the same thing without a login at any time in the run;
* the standard gives this code to the function, see `MAY_NEED_A_LOGIN`.

Whatever works without a login is tested and counts. Tests about the login itself have the
marker ``login_state`` and keep their verdicts. With a PIN, only random numbers that came
without a login are noted, for the test that asks for some after a logout.
"""

from __future__ import annotations

import ctypes
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NamedTuple

from . import known_state
from .pack import describe_template
from .probe_lines import take, take_only, tell
from .rv import (
    ASSUMED_NEVER,
    CkrAssertionError,
    Kind,
    ckr_name,
    ever_accepted,
    last_call,
    note_kind_accepted,
    note_request,
    request_digest,
)
from .types_std import (
    CK_TOKEN_INFO,
    CKF_LOGIN_REQUIRED,
    CKF_TOKEN_INITIALIZED,
    CKF_USER_PIN_INITIALIZED,
    CKR_OK,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
)
from .verdict_code import End, code_of, ended_with, hides_a_finding

if TYPE_CHECKING:
    from .api import RawPKCS11

REASON = "no user PIN is configured, and the token requires a login (CKF_LOGIN_REQUIRED)"
AT_READER = (
    "no user PIN is configured, and the token wants it at its own reader "
    "(CKF_PROTECTED_AUTHENTICATION_PATH), which a run cannot use. If the module also takes the "
    "PIN of the call, set P11TEST_PIN or give --pin."
)
CODE = "CKR_USER_NOT_LOGGED_IN"
_WORKED = "worked without a login"

#: Set for probe processes: no user PIN is configured, so tell the parent about refusals. It
#: has the token flags that are known.
NO_PIN_ENV = "_P11CHECK_NO_PIN"

#: The functions that list CKR_USER_NOT_LOGGED_IN among their return values (PKCS#11 v3.2, and
#: the draft of 3.3 for those that end with "Atomic").
MAY_NEED_A_LOGIN = frozenset(
    {
        "C_CopyObject",
        "C_CreateObject",
        "C_DecapsulateKey",
        "C_Decrypt",
        "C_DecryptAtomic",
        "C_DecryptFinal",
        "C_DecryptInit",
        "C_DecryptMessage",
        "C_DecryptMessageBegin",
        "C_DecryptMessageNext",
        "C_DecryptUpdate",
        "C_DeriveKey",
        "C_DigestAtomic",
        "C_DigestInit",
        "C_EncapsulateKey",
        "C_EncryptAtomic",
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
        "C_SignAtomic",
        "C_SignEncryptUpdate",
        "C_SignFinal",
        "C_SignInit",
        "C_SignMessage",
        "C_SignMessageBegin",
        "C_SignMessageNext",
        "C_SignRecover",
        "C_SignRecoverAtomic",
        "C_SignRecoverInit",
        "C_SignUpdate",
        "C_UnwrapKey",
        "C_UnwrapKeyAuthenticated",
        "C_VerifyAtomic",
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

#: Where the functions that get a template have it among their arguments. Its size is next.
_TEMPLATE_ARGS: dict[str, tuple[int, ...]] = {
    "C_CopyObject": (2,),
    "C_CreateObject": (1,),
    "C_DecapsulateKey": (3,),
    "C_DeriveKey": (3,),
    "C_EncapsulateKey": (3,),
    "C_GenerateKey": (2,),
    "C_GenerateKeyPair": (2, 4),
    "C_SetAttributeValue": (2,),
    "C_UnwrapKey": (5,),
    "C_UnwrapKeyAuthenticated": (5,),
}

#: Of `MAY_NEED_A_LOGIN`, those that say what they want without a template. The others go on
#: with an operation.
_WITHOUT_TEMPLATE = frozenset(
    name for name in MAY_NEED_A_LOGIN if name.endswith(("Init", "Atomic")) or "Random" in name
) | {"C_WrapKey", "C_WrapKeyAuthenticated"}

#: They may change whether the token wants a login at all.
_CHANGE_THE_TOKEN = frozenset({"C_InitPIN", "C_InitToken", "C_SetPIN"})
_LOGIN_FLAGS = int(CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED)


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
    #: The slots of `flags` for which nothing has changed the token since.
    fresh: set[int] = field(default_factory=set)
    #: The run has destructive tests: an earlier process may have changed the token.
    may_have_changed: bool = False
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


def environment() -> dict[str, str]:
    """What a probe process has to know, as environment variables."""
    if not _state.no_pin:
        return {}
    # In a destructive run a probe may use a token of its own in this slot.
    known = {} if _state.may_have_changed else {slot: _state.flags[slot] for slot in _state.fresh}
    return {NO_PIN_ENV: json.dumps(known)}


def probe_started(environ: Mapping[str, str]) -> None:
    """This is a probe process, and ``environ`` has what `environment` of its parent gave."""
    told = environ.get(NO_PIN_ENV)
    configured(pin=told is None, telling=True)
    for slot, flags in json.loads(told or "{}").items():
        flags_known(int(slot), flags)


def is_watching() -> bool:
    """Whether no user PIN is configured."""
    return _state.no_pin


def token_may_have_changed() -> None:
    """The run has destructive tests: what was read before it is not true for all its files."""
    _state.may_have_changed = True


def flags_known(slot_id: int, flags: int) -> None:
    """The check before the run read the token flags, so nobody has to ask again."""
    if not _state.may_have_changed:
        _state.flags[slot_id] = flags
        _state.fresh.add(slot_id)


def seen(raw: RawPKCS11, function: str, args: tuple[Any, ...], rv: int) -> None:
    """The call layer reports each call, if no user PIN is configured."""
    session = _number(args[0]) if args else -1
    slot = known_state.sessions.get(session, (None,))[0]
    if function not in MAY_NEED_A_LOGIN or slot in known_state.logins:
        slot = None
    asked = None
    if slot is not None and rv in (CKR_OK, CKR_USER_NOT_LOGGED_IN):
        # The flags now, because a test may finalize the module before it ends.
        if slot not in _state.fresh:
            _read_flags(raw, slot)
        asked = _kind(function, args, session, slot, started=rv == CKR_OK)
    if rv == CKR_OK:
        if asked is not None and not _may_ask_for_a_length(function, args):
            if note_kind_accepted((_WORKED, asked)):
                _tell(worked=asked)
        if function in _CHANGE_THE_TOKEN:
            _changed()
    if rv != CKR_USER_NOT_LOGGED_IN:
        if function in ("C_Login", "C_LoginUser") and rv in (CKR_OK, CKR_USER_ALREADY_LOGGED_IN):
            _unexplained(function)
        if function not in _CLEANUP:
            _state.refused_last = False
        return
    if slot is None:
        _unexplained(function)
        return
    _state.refused.append(_Refusal(function, slot, asked))
    _state.refused_last = True
    _state.ever_refused[function] = slot
    _tell(refused=[function, slot, asked])


def random_worked(args: tuple[Any, ...]) -> None:
    """The call layer reports that random numbers came, if a user PIN is configured."""
    # In a destructive run somebody may have made the token anew since.
    if len(args) == 3 and args[1] and _number(args[2]) and not _state.may_have_changed:
        if (kind := _random_without_login(args[0])) is not None:
            note_kind_accepted(kind)


def random_never_worked(session: Any) -> bool:
    """Whether the token gave no random numbers without a login in this run.

    A True is noted for the end of the run, as in `_worked_before`.
    """
    kind = _random_without_login(session)
    if kind is None or kind in ever_accepted:
        return False
    note_request(ASSUMED_NEVER, kind)
    return True


def _random_without_login(session: Any) -> Kind | None:
    slot = known_state.sessions.get(_number(session), (None,))[0]
    if slot is None or slot in known_state.logins:
        return None
    return _WORKED, "random numbers", known_state.tested_slot not in (None, slot)


def _number(value: Any) -> int:
    value = getattr(value, "value", value)
    return value if isinstance(value, int) else -1


def _changed() -> None:
    _state.fresh.clear()
    _tell(changed=0)


def _may_ask_for_a_length(function: str, args: tuple[Any, ...]) -> bool:
    """Whether an argument is missing that may be the output. An empty template is none."""
    places = [place for first in _TEMPLATE_ARGS.get(function, ()) for place in (first, first + 1)]
    if function in ("C_DecryptAtomic", "C_EncryptAtomic"):
        places += (3, 4)  # associated data, only for some mechanisms
    return not all(each for place, each in enumerate(args) if place not in places)


def _operation(function: str) -> object:
    """What ``C_SignInit``, ``C_Sign``, ``C_SignUpdate`` and ``C_SignFinal`` have in common."""
    verb = re.search("Sign|Verify|Encrypt|Decrypt|Digest", function)
    kinds = [word in function for word in ("Message", "Recover", "Signature")]
    return (verb[0], *kinds) if verb else function


def _kind(
    function: str, args: tuple[Any, ...], session: int, slot: int, *, started: bool
) -> str | None:
    """What a call without a login asked for, or None if that is not known.

    Function, mechanism, and type, size and use of the keys, and what a template says. More is
    not needed: without a login there are only public objects, and none of them is more
    protected than another. The flags of the token are part of it, as a token without a user
    PIN may want no login.
    """
    what: object
    if function in _TEMPLATE_ARGS:
        what = _with_template(function, args, session)
    elif function in _WITHOUT_TEMPLATE and last_call.seen is not None:
        what = tuple(last_call.seen[0][:3])
        if started and not function.endswith("Atomic"):  # that is start and end in one call
            _state.started[session, _operation(function)] = what
    else:
        what = _state.started.get((session, _operation(function)))
    if what is None or slot not in _state.fresh:
        return None
    another_token = known_state.tested_slot not in (None, slot)
    return request_digest((function, what, another_token, _state.flags[slot] & _LOGIN_FLAGS))


def _with_template(function: str, args: tuple[Any, ...], session: int) -> object:
    """What a call with templates asked for."""
    templates = [describe_template(*args[at : at + 2]) for at in _TEMPLATE_ARGS[function]]
    if last_call.seen is None or None in templates:
        return None
    asked = last_call.seen[0]
    about: tuple[object, ...] | None = None
    if function == "C_SetAttributeValue":  # what is known now is what it made of the object
        its = asked.about
        about = its and (its.object_class, its.object_type, its.token, its.private)
    elif function == "C_CopyObject":
        its_source = known_state.facts_of(session, _number(args[1]))
        about = its_source and its_source[:4]  # the same facts
    if about is None and function in ("C_SetAttributeValue", "C_CopyObject"):
        return None
    writable = known_state.sessions[session][1]
    return (asked.mechanism, asked.keys, about, templates, writable)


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
    if not _state.flags.get(slot, 0) & CKF_LOGIN_REQUIRED or _worked_before():
        return None
    text = f"{REASON} ({function}: {CODE})"
    # pytest raises the error of a shared fixture again for its other tests.
    setattr(end.error, "_needs_a_login", text)
    return text


def is_excused(record: Any) -> bool:
    """Whether a verdict that an excused test noted before its end is about the same refusal."""
    return code_of(record) == CODE and CODE not in (record.expected_ckr or ())


def _ended_with(exc: BaseException) -> End | None:
    end = ended_with(exc)
    if end is None and type(exc) is AssertionError and _state.refused_last and CODE in str(exc):
        return None if hides_a_finding(exc, CODE) else End(exc, CODE)  # `assert rv == CKR_OK`
    return end


def _worked_before() -> bool:
    """Whether the module did without a login what it refused in this test.

    A False is noted for the end of the run: another process may see it work, or a later test.
    """
    kinds: list[Kind] = [(_WORKED, each.asked) for each in _state.refused if each.asked]
    if any(kind in ever_accepted for kind in kinds):
        return True
    note_request(ASSUMED_NEVER, *kinds)
    return False


def _read_flags(raw: RawPKCS11, slot: int) -> None:
    info = CK_TOKEN_INFO()
    try:
        with last_call.kept():
            rv = raw.C_GetTokenInfo(slot, ctypes.byref(info))
    except AttributeError:
        return  # this module has no such function, so nothing says that it needs a login
    if rv == CKR_OK:
        _state.flags[slot] = int(info.flags)
        _state.fresh.add(slot)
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
            _state.fresh.add(value[0])
        elif what == "changed":
            _state.fresh.clear()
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
    "environment",
    "excuse",
    "flags_known",
    "forget_everything",
    "is_excused",
    "is_watching",
    "probe_started",
    "random_never_worked",
    "random_worked",
    "refusal_from",
    "seen",
    "take_from_probe",
    "token_may_have_changed",
    "tell_the_end",
]
