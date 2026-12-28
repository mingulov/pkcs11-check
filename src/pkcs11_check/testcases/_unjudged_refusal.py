"""One verdict for a clean refusal that a test did not judge itself.

Tests judge what they check. Many also need something first: a key, a cipher, a
key pair with several uses. Modules differ in what they offer, so such a step
may be refused by a correct module. This is the only place that decides what an
unjudged refusal means; it looks at what the module did, never at who made it.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Literal, NamedTuple, NoReturn

import pytest

from pkcs11_check.classification import (
    MISSING_FUNCTIONS,
    REFUSED_SIZE,
    REFUSED_USES,
    Classification,
    RefusedSize,
    record_as,
)
from pkcs11_check.core.missing_functions import tag
from pkcs11_check.core.provisioning_events import record_provisioning_event
from pkcs11_check.raw.api import ckm_name, mechanism_flag_name
from pkcs11_check.raw.probe_lines import take_only
from pkcs11_check.raw.rv import (
    ABOUT_OBJECTS,
    ASSUMED_NEW,
    ASSUMED_UNUSED,
    Asked,
    CkrAssertionError,
    Kind,
    ObjectCall,
    SizeAsked,
    ckr_name,
    ever_accepted,
    is_refusal,
    is_vendor_defined_ckr,
    note_accepted,
    note_kind_accepted,
    note_request,
    note_works,
    refusal_name,
    refused_mechanisms,
    same_was_accepted,
    unsupported_functions,
    was_accepted,
    worked_in,
)
from pkcs11_check.raw.types_std import (
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_UNWRAPPING_KEY_SIZE_RANGE,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPING_KEY_SIZE_RANGE,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
    CKU_USER,
)
from pkcs11_check.testcases import _parameter_sets
from pkcs11_check.testcases._announced_sizes import may_be_about_the_size
from pkcs11_check.testcases._import_negotiation import (
    IMPORT_STORAGE_SHAPE_REJECTS,
    RefusedImportError,
)
from pkcs11_check.testcases._mechanism_requirements import FLAG_OF_FUNCTION
from pkcs11_check.testcases._size_limit import signs_no_such_length

#: Calls that make a key or start an operation with it. Sessions, logins, searches
#: and attribute reads are not here: every module must serve them. Only a module that has no
#: search at all (CKR_FUNCTION_NOT_SUPPORTED) is excused, see ``ABOUT_OBJECTS``.
_MAKES_KEY = frozenset(
    {"C_GenerateKey", "C_GenerateKeyPair", "C_DeriveKey", "C_UnwrapKey", "C_WrapKey"}
    | {"C_CopyObject", "C_EncapsulateKey", "C_DecapsulateKey"}
    | {"C_WrapKeyAuthenticated", "C_UnwrapKeyAuthenticated"}
)
_STARTS_USE = frozenset(
    {"C_EncryptInit", "C_DecryptInit", "C_DigestInit", "C_SignInit", "C_VerifyInit"}
    | {"C_DigestXofInit"}
    | {"C_SignRecoverInit", "C_VerifyRecoverInit", "C_VerifySignatureInit"}
    | {"C_MessageEncryptInit", "C_MessageDecryptInit", "C_MessageSignInit"}
    | {"C_MessageVerifyInit"}
)

#: Calls that go on with an operation in parts. A module may have none of them. It did start
#: the operation then, which it can do in one call, so nothing contradicts that.
_GOES_ON = frozenset(
    {"C_EncryptUpdate", "C_DecryptUpdate", "C_DigestUpdate", "C_DigestKey", "C_DigestXofUpdate"}
    | {"C_SignUpdate", "C_VerifyUpdate", "C_VerifySignatureUpdate"}
    | {"C_DigestEncryptUpdate", "C_DecryptDigestUpdate"}
    | {"C_SignEncryptUpdate", "C_DecryptVerifyUpdate"}
    | {"C_EncryptMessageBegin", "C_EncryptMessageNext"}
    | {"C_DecryptMessageBegin", "C_DecryptMessageNext"}
    | {"C_SignMessageBegin", "C_SignMessageNext", "C_VerifyMessageBegin", "C_VerifyMessageNext"}
)
#: The end of such an operation, and the call that gives it data. A module that takes data in
#: parts and has no end for them is at fault.
_ENDS_PARTS = {
    f"{family}Final": f"{family}Update"
    for family in (
        *("C_Encrypt", "C_Decrypt", "C_Digest", "C_DigestXof"),
        *("C_Sign", "C_Verify", "C_VerifySignature"),
    )
}

#: Codes that only the functions for wrapped keys have. They say that this key cannot wrap or
#: unwrap that one here, for example because of its type or size, or by a rule of the token.
_WRAP_REFUSALS = frozenset(
    {CKR_KEY_NOT_WRAPPABLE, CKR_WRAPPING_KEY_SIZE_RANGE, CKR_WRAPPING_KEY_TYPE_INCONSISTENT}
)
_UNWRAP_REFUSALS = frozenset({CKR_UNWRAPPING_KEY_SIZE_RANGE, CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT})
_OWN_REFUSALS = {
    "C_WrapKey": _WRAP_REFUSALS,
    "C_WrapKeyAuthenticated": _WRAP_REFUSALS,
    "C_UnwrapKey": _UNWRAP_REFUSALS,
    "C_UnwrapKeyAuthenticated": _UNWRAP_REFUSALS,
    "C_DecapsulateKey": _UNWRAP_REFUSALS,
}

#: What a correct token may say to a valid copy or change: its policy forbids it. The standard
#: lists the codes for both functions. A copy may be refused with any clean code, as may all
#: the calls above. Of a change, which most tests make to an ordinary label, only these are.
_POLICY_REFUSALS = {
    "C_CopyObject": frozenset({CKR_ACTION_PROHIBITED}),
    "C_SetAttributeValue": frozenset(
        {CKR_ACTION_PROHIBITED, CKR_ATTRIBUTE_READ_ONLY, CKR_OPERATION_NOT_VALIDATED}
    ),
}
#: Clean refusals of an import that are about its type, size, curve or parameter set, or about
#: the policy of the token. The standard lists CKR_KEY_SIZE_RANGE and CKR_KEY_TYPE_INCONSISTENT
#: for other functions only, but it has no better code for a size or a type of key that the
#: token does not have.
_IMPORT_LIMITS = frozenset(
    {CKR_KEY_TYPE_INCONSISTENT, CKR_KEY_SIZE_RANGE}
    | {CKR_CURVE_NOT_SUPPORTED, CKR_DOMAIN_PARAMS_INVALID}
    | {CKR_PARAMETER_SET_NOT_SUPPORTED, CKR_ACTION_PROHIBITED, CKR_OPERATION_NOT_VALIDATED}
)

_WITHOUT_KEY = frozenset({"C_DigestInit", "C_DigestXofInit"})
#: The origins of a key that the module made by itself, see `_refuses_the_use`.
_GENERATES_KEY = frozenset({"C_GenerateKey", "C_GenerateKeyPair"})

Verdict = tuple[Literal["skip", "xfail"], str]
#: Whether the token sets a flag for a mechanism, or None if that is not known.
HasFlag = Callable[[int, int], bool | None]
#: Why the token never offered a key of this size, for the named mechanism if there is one. None
#: if it did, or if that is not known. See `_announced_sizes`.
NeverOffered = Callable[[SizeAsked, str | None], str | None]


def is_clean_refusal(exc: BaseException) -> bool:
    """Whether the module cleanly refused a valid request, going by the call itself.

    A module that accepted the same request earlier does offer it. Its
    refusal then comes from what happened in between, which is what a test may be
    looking for. A refusal during the cleanup after another error does not replace
    that error either.
    """
    if not isinstance(exc, CkrAssertionError):
        return False
    if exc.called is not None and exc.operation not in (None, exc.called):
        return False  # the code of one call, judged after another
    earlier: BaseException | None = exc
    while earlier is not None:
        if not _says_no(earlier):
            return False
        earlier = earlier.__context__
    return True


def refuses_import(rv: int) -> bool:
    """Whether C_CreateObject cleanly refused an object with ``rv``, or does not exist."""
    return (
        rv == CKR_FUNCTION_NOT_SUPPORTED
        or rv in IMPORT_STORAGE_SHAPE_REJECTS
        or rv in _IMPORT_LIMITS
    )


def _says_no(exc: BaseException) -> bool:
    """Whether ``exc`` is a refusal of a valid request with a code that means just that."""
    if not isinstance(exc, CkrAssertionError) or not exc.wanted_ok:
        return False
    if signs_no_such_length(exc) and exc.is_more_than_worked():
        return True  # the same with less data is no contradiction
    if exc.accepted_before:
        return False
    function = exc.called or exc.operation
    if function in ABOUT_OBJECTS and exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
        return True
    if exc.operation == "C_CreateObject":
        return refuses_import(exc.rv)
    if exc.rv == CKR_FUNCTION_NOT_SUPPORTED and lacks_parts(function):
        return True
    if signs_no_such_length(exc):
        return True
    if exc.rv == CKR_KEY_FUNCTION_NOT_PERMITTED:
        return _refuses_the_use(function, exc.mechanism, getattr(exc, "key_made_by", None))
    if exc.rv in _POLICY_REFUSALS.get(function or "", ()):
        return True
    if exc.rv in _OWN_REFUSALS.get(function or "", ()):
        return True
    if function == "C_SetAttributeValue":
        return is_vendor_defined_ckr(exc.rv)
    return is_refusal(exc.rv) and function in _MAKES_KEY | _STARTS_USE


def lacks_parts(function: str | None) -> bool:
    """Whether CKR_FUNCTION_NOT_SUPPORTED from ``function`` means "no operations in parts".

    Not if the module has the function, going by what it did before in this process.
    """
    if function in _ENDS_PARTS:
        return function not in worked_in and _ENDS_PARTS[function] not in worked_in
    return function in _GOES_ON and function not in worked_in


def _refuses_the_use(function: str | None, mechanism: int | None, origin: str | None) -> bool:
    """Whether CKR_KEY_FUNCTION_NOT_PERMITTED only means "I do not do this".

    It may for a key that the module generated. With an imported key the module accepted the
    use in the template, so the code breaks a promise; an unknown ``origin`` counts as that.
    A digest has no key at all.

    It also has to be the only answer so far for this function and mechanism. Once the module
    has accepted the mechanism, it contradicts itself and stays a failure. That is known for
    this process, for its probes (see `note_uses_in_probe`) and for the other processes of a
    run.
    """
    if function not in _STARTS_USE - _WITHOUT_KEY or origin not in _GENERATES_KEY:
        return False
    if function is None or mechanism is None:
        return False
    return not was_accepted(Asked(function, mechanism), int(CKR_MECHANISM_INVALID))


def note_uses_in_probe(path: str) -> None:
    """Note the functions that worked in a probe process, and the uses of keys accepted there.

    ``path`` is the report of the calls that a probe leaves for its parent. A probe that
    crashed leaves none, so what it did before is not known.
    """
    try:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return
    rows = report.get("call_counters") if isinstance(report, dict) else None
    for row in rows if isinstance(rows, list) else ():
        if not isinstance(row, list) or len(row) not in (4, 5):
            continue
        # The fifth place, for the mechanism, is only there if the call had one.
        _module, function, code, _count, mechanism = (*row, None)[:5]
        if type(code) is not int or not isinstance(function, str):
            continue
        if code == CKR_MECHANISM_INVALID and type(mechanism) is int:
            refused_mechanisms.add((function, mechanism))
        if code == CKR_FUNCTION_NOT_SUPPORTED:
            unsupported_functions.add(function)
        if code != CKR_OK:
            continue
        note_works(function)
        if function in _STARTS_USE and type(mechanism) is int:
            note_accepted(Asked(function, mechanism))
        elif function in FLAG_OF_FUNCTION and type(mechanism) is int:
            note_kind_accepted((_USED_IN_PROBE, function, mechanism))


#: Kind of a call other than a start of an operation that a probe process had accepted. Only
#: the question for a missing flag looks at it.
_USED_IN_PROBE = "used in a probe"


_ABOUT_A_REFUSAL = ("not_operational", "nonspec_reject", "honest_deviation")


def lacks_flag_for(function: str | None, mechanism: int, has_flag: HasFlag) -> str | None:
    """The reason of a skip after ``function`` refused ``mechanism`` with CKR_MECHANISM_INVALID.

    The code says that the mechanism cannot be used with this function. If the flag for that
    use is not set either, the token does not offer it. None if the flag is set or not known.
    Only for a refusal: what the module does without the flag is judged by its result.
    """
    flag = FLAG_OF_FUNCTION.get(function or "")
    if flag is None or has_flag(mechanism, flag) is not False:
        return None
    uses: tuple[Kind, ...] = ((function, mechanism), (_USED_IN_PROBE, function, mechanism))
    if not ever_accepted.isdisjoint(uses):
        return None
    note_request(ASSUMED_UNUSED, *uses)
    return (
        f"{function}: the token does not offer {ckm_name(mechanism)} for this, "
        f"{mechanism_flag_name(flag)} is not set"
    )


def refused_without_flag(record: Classification | None, has_flag: HasFlag) -> str | None:
    """The same for an expected failure ``record`` that a test gave itself.

    If it may be about several refused calls, the flag must be missing for each of them. None
    if the module accepted one of the mechanisms for the same function before in the run.
    """
    if record is None or record.reason not in _ABOUT_A_REFUSAL:
        return None
    uses: tuple[Asked, ...] = getattr(record, REFUSED_USES, ())
    reasons: list[str] = []
    for use in uses:
        if use.mechanism is None:
            return None
        reason = lacks_flag_for(use.function, use.mechanism, has_flag)
        if reason is None:
            return None
        reasons.append(reason)
    return "; ".join(reasons) or None


def refused_size_never_offered(
    record: Classification | None, never_offered: NeverOffered
) -> str | None:
    """The reason of a skip after a test gave an expected failure ``record`` for a key size.

    None if the token announces the size. Only for a refusal that the test calls "advertised but
    not operational": a test that wants a refusal of the size may expect one certain code.
    """
    refused: RefusedSize | None = getattr(record, REFUSED_SIZE, None)
    if record is None or refused is None:
        return None
    if not may_be_about_the_size(refused.asked.function, refused.rv):
        return None
    text = never_offered(refused.asked, record.mechanism)
    if text is not None:
        note_request(ASSUMED_NEW, *refused.unless_before)
    return text


def refused_without_function(record: Classification | None) -> str | None:
    """The reason of a skip after a test gave an expected failure ``record`` for a missing function.

    None if the function worked before in this process, or if the record may be about a function
    that is not in `ABOUT_OBJECTS`. What the call was about is not said: a test that sends a bad
    request and gets this code cannot tell which part the module does not know.
    """
    if record is None or record.reason not in _ABOUT_A_REFUSAL:
        return None
    functions: tuple[str, ...] = getattr(record, MISSING_FUNCTIONS, ())
    if not functions or any(each not in ABOUT_OBJECTS or each in worked_in for each in functions):
        return None
    return f"{functions[0]} is not supported by the module {tag(ObjectCall(functions[0]))}"


def judge(
    exc: BaseException,
    offers: Callable[[int], bool | None],
    has_flag: HasFlag = lambda _mechanism, _flag: None,
    never_offered: NeverOffered = lambda _asked, _named: None,
) -> Verdict | None:
    """Return the verdict and its text, or None if ``exc`` must stay a failure.

    ``offers`` tells whether the token lists a mechanism, or None if unknown.
    """
    if not isinstance(exc, CkrAssertionError) or not is_clean_refusal(exc):
        return None
    if (absent := _parameter_sets.skip_reason(exc)) is not None:
        return "skip", absent
    if exc.key_size is not None and may_be_about_the_size(exc.key_size.function, exc.rv):
        if (other_sizes := never_offered(exc.key_size, None)) is not None:
            return "skip", other_sizes
    if exc.operation == "C_CreateObject" and exc.rv != CKR_FUNCTION_NOT_SUPPORTED:
        return _refused_import(exc)
    function, code = exc.called or exc.operation, int(exc.rv)
    name = None if exc.mechanism is None else ckm_name(exc.mechanism)
    if code == CKR_MECHANISM_INVALID and exc.mechanism is not None and name is not None:
        # A probe process asked its own token; the parent may have no session at all.
        offered = getattr(exc, "offered", None)
        if (offers(exc.mechanism) if offered is None else offered) is False:
            return "skip", f"{function}: the token does not offer {name}"
        flagged = getattr(exc, "flagged", None)
        known: HasFlag = has_flag if flagged is None else lambda _mechanism, _flag: flagged
        if (reason := lacks_flag_for(function, exc.mechanism, known)) is not None:
            return "skip", reason
    if code == CKR_FUNCTION_NOT_SUPPORTED and exc.mechanism is None:
        return "skip", f"{function} is not supported by the module"
    what = function if name is None else f"{function}({name})"
    return _expected(
        exc,
        function,
        label=f"{what} refused",
        mechanism=name,
        text=f"{what} refused a valid request with {refusal_name(code)}; the test stopped there",
    )


def missing_function(exc: BaseException | None) -> CkrAssertionError | None:
    """The refusal that led to ``exc``, if it is CKR_FUNCTION_NOT_SUPPORTED about an object."""
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, CkrAssertionError):
            if exc.missing is not None:
                return exc
            if not isinstance(exc, RefusedImportError):  # that one only sums up others
                return None
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return None


def record_worked_before(kind: ObjectCall) -> Classification:
    """Record that the module says it lacks what it accepted earlier in the run."""
    function = kind.function
    return record_as(
        "self_contradiction",
        kind="lifecycle",
        label=f"{function} stopped working",
        operation=function,
        mechanism=None,
        inherit_mechanism=False,
        expected="CKR_OK",
        actual=CKR_FUNCTION_NOT_SUPPORTED,
        summary=f"the module accepted this earlier in the run, and now says: {tag(kind)}",
    )


def probe_session(pin: str | None) -> tuple[object, ...]:
    """The state of the session that a probe process with `Level.LOGIN` works in.

    For the `ObjectCall` of a refusal that a probe tells only by its code.
    """
    return (-1, True, None if pin is None else int(CKU_USER))


class MissingCall(NamedTuple):
    """A call for which the module said that it has no function."""

    call: ObjectCall
    #: The module had accepted the same before. The end of the run looks at the later tests.
    worked: bool


def missing_call(call: ObjectCall) -> MissingCall:
    """Judge the refusal of ``call`` now, for a test that skips because of it, or a later one.

    This is also where the end of the run is told of it: the refusal came in this test, and
    what an earlier file had accepted counts from here.
    """
    return MissingCall(call, same_was_accepted(call))


def missing_call_behind(exc: BaseException) -> MissingCall | None:
    """The call that the module has no function for, if that led to the skip ``exc``."""
    refusal = missing_function(exc)
    if refusal is None or refusal.missing is None:
        return None
    return MissingCall(refusal.missing, refusal.accepted_before)


def skip_missing(reason: str, first: MissingCall, *others: MissingCall) -> NoReturn:
    """Skip a test that needs one of these calls, for which the module says it has no function.

    For an answer that came as a plain code or is remembered. A skip that is raised while
    a `CkrAssertionError` is handled gets the same treatment from the plugin.

    The reason names one call, because `describe_missing_functions` counts the test once: the
    one that worked before, which is the finding, or the first.
    """
    named = next((each for each in (first, *others) if each.worked), first)
    if named.worked:
        record_worked_before(named.call)
    pytest.skip(f"{reason} {tag(named.call)}")


_ANOTHER_PROCESS = object()
REFUSED_CALL_MARKER = "REFUSED_CALL:"


def refused_call_line(
    exc: CkrAssertionError, offered: bool | None, flagged: bool | None = None
) -> str:
    """The line with which a probe process tells its parent what was refused.

    ``offered`` and ``flagged`` tell whether the token lists the mechanism, and whether it sets
    the flag for this function. None if that is not known.
    """
    facts = {
        "function": exc.called or exc.operation,
        "mechanism": exc.mechanism,
        "rv": int(exc.rv),
        "offered": offered,
        "flagged": flagged,
        "key_made_by": getattr(exc, "key_made_by", None),
        "missing": exc.missing,
        "key_size": exc.key_size,
    }
    return REFUSED_CALL_MARKER + json.dumps(facts)


def refused_call_from(stdout: str) -> CkrAssertionError | None:
    """Rebuild the refusal that ended a probe process, if that is all it reported."""
    facts = take_only(REFUSED_CALL_MARKER, stdout)
    try:
        function, mechanism, rv = facts["function"], facts["mechanism"], int(facts["rv"])
    except (ValueError, KeyError, TypeError):
        return None
    exc = CkrAssertionError(f"probe process: {function} returned {ckr_name(rv)}", rv, function)
    exc.called, exc.mechanism, exc.wanted_ok = function, mechanism, True
    if function in ABOUT_OBJECTS and rv == CKR_FUNCTION_NOT_SUPPORTED:
        exc.missing = _call_from(facts.get("missing")) or ObjectCall(function)
        exc.accepted_before = same_was_accepted(exc.missing)
    else:
        # The key of the probe is unknown here, so only a mechanism as a whole can contradict.
        exc.accepted_before = was_accepted(Asked(function, mechanism, (_ANOTHER_PROCESS,)), rv)
    if isinstance(size := facts.get("key_size"), list) and len(size) == len(SizeAsked._fields):
        exc.key_size = SizeAsked._make(size)
    setattr(exc, "offered", facts.get("offered"))
    setattr(exc, "flagged", facts.get("flagged"))
    setattr(exc, "key_made_by", facts.get("key_made_by"))
    return exc if is_clean_refusal(exc) else None


def _call_from(facts: object) -> ObjectCall | None:
    """The `ObjectCall` that `refused_call_line` wrote as a JSON list."""
    if not isinstance(facts, list) or len(facts) != len(ObjectCall._fields):
        return None
    return ObjectCall._make(tuple(each) if isinstance(each, list) else each for each in facts)


def _refused_import(exc: CkrAssertionError) -> Verdict:
    if not isinstance(exc, RefusedImportError):  # that one is counted where it is raised
        record_provisioning_event("import", "refused_import")
    code = f" with {refusal_name(exc.rv)}" if is_vendor_defined_ckr(exc.rv) else ""
    return _expected(
        exc,
        "C_CreateObject",
        label="object import refused",
        mechanism=None,
        text=f"object import refused{code}; the test could not start its operation: {exc}",
    )


def _expected(
    exc: CkrAssertionError, function: str | None, *, label: str, mechanism: str | None, text: str
) -> Verdict:
    record = record_as(
        "not_operational",
        label=label,
        operation=function,
        mechanism=mechanism,
        inherit_mechanism=False,
        actual=exc.rv,
        summary=text,
        detail={"remembered": bool(getattr(exc, "remembered", False))},
    )
    setattr(exc, "_pkcs11_check_classification", record)
    return "xfail", text
