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
from typing import Literal, NoReturn

import pytest

from pkcs11_check.classification import record_as
from pkcs11_check.core.missing_functions import tag
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import (
    ABOUT_OBJECTS,
    Asked,
    CkrAssertionError,
    Kind,
    ckr_name,
    gives_no_reason,
    is_refusal,
    is_vendor_defined_ckr,
    note_accepted,
    refusal_name,
    same_was_accepted,
    was_accepted,
)
from pkcs11_check.raw.types_std import (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._import_negotiation import (
    IMPORT_STORAGE_SHAPE_REJECTS,
    RefusedImportError,
)
from pkcs11_check.testcases._probes._emit import _RV_TRACE_MARKER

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

_WITHOUT_KEY = frozenset({"C_DigestInit", "C_DigestXofInit"})
#: The origins of a key that the module made by itself, see `_refuses_the_use`.
_GENERATES_KEY = frozenset({"C_GenerateKey", "C_GenerateKeyPair"})

Verdict = tuple[Literal["skip", "xfail"], str]


def is_clean_refusal(exc: BaseException) -> bool:
    """Whether the module cleanly refused a valid request, going by the call itself.

    Then another route is worth a try. The verdict asks `is_excusable`.

    A module that accepted the same request earlier does offer it. Its
    refusal then comes from what happened in between, which is what a test may be
    looking for. A refusal during the cleanup after another error does not replace
    that error either.
    """
    return _refused_a_valid_request(exc, reason_needed=True)


def is_excusable(exc: BaseException) -> bool:
    """`is_clean_refusal`, or the same with an error that gives no reason.

    No test judged ``exc``. Its code does not matter then: the module failed to serve a valid
    request, and nothing shows that it ever did.
    """
    return _refused_a_valid_request(exc, reason_needed=False)


def _refused_a_valid_request(exc: BaseException, *, reason_needed: bool) -> bool:
    if not isinstance(exc, CkrAssertionError):
        return False
    if exc.called is not None and exc.operation not in (None, exc.called):
        return False  # the code of one call, judged after another
    earlier: BaseException | None = exc
    while earlier is not None:
        if not _says_no(earlier, reason_needed=reason_needed):
            return False
        earlier = earlier.__context__
    return True


def refuses_import(rv: int) -> bool:
    """Whether C_CreateObject cleanly refused an object with ``rv``, or does not exist."""
    return rv == CKR_FUNCTION_NOT_SUPPORTED or rv in IMPORT_STORAGE_SHAPE_REJECTS


def _says_no(exc: BaseException, *, reason_needed: bool) -> bool:
    """Whether ``exc`` is a refusal of a valid request, with a code that means just that.

    Without ``reason_needed`` it may also be one that gives no reason (`gives_no_reason`).
    """
    if not isinstance(exc, CkrAssertionError) or not exc.wanted_ok or exc.accepted_before:
        return False
    function = exc.called or exc.operation
    if function in ABOUT_OBJECTS and exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
        return True
    no_reason = not reason_needed and gives_no_reason(exc.rv)
    if exc.operation == "C_CreateObject":
        return no_reason or refuses_import(exc.rv)
    if exc.rv == CKR_KEY_FUNCTION_NOT_PERMITTED:
        return _refuses_the_use(function, exc.mechanism, getattr(exc, "key_made_by", None))
    return (no_reason or is_refusal(exc.rv)) and function in _MAKES_KEY | _STARTS_USE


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
    """Note the uses of keys that the module accepted in a probe process.

    ``path`` is the report of the calls that a probe leaves for its parent. A probe that
    crashed leaves none, so what it did before is not known.
    """
    try:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return
    rows = report.get("call_counters") if isinstance(report, dict) else None
    for row in rows if isinstance(rows, list) else ():
        if not isinstance(row, list) or len(row) != 5:
            continue
        _module, function, code, _count, mechanism = row
        if type(code) is not int or code != CKR_OK or not isinstance(function, str):
            continue
        if function in _STARTS_USE and type(mechanism) is int:
            note_accepted(Asked(function, mechanism))
        elif function in ABOUT_OBJECTS and function != "C_CreateObject":
            note_accepted(Asked(function, None))


def judge(exc: BaseException, offers: Callable[[int], bool | None]) -> Verdict | None:
    """Return the verdict and its text, or None if ``exc`` must stay a failure.

    ``offers`` tells whether the token lists a mechanism, or None if unknown.
    """
    if not isinstance(exc, CkrAssertionError) or not is_excusable(exc):
        return None
    if exc.operation == "C_CreateObject" and exc.rv != CKR_FUNCTION_NOT_SUPPORTED:
        return _refused_import(exc)
    function, code = exc.called or exc.operation, int(exc.rv)
    name = None if exc.mechanism is None else ckm_name(exc.mechanism)
    if code == CKR_MECHANISM_INVALID and exc.mechanism is not None and name is not None:
        # A probe process asked its own token; the parent may have no session at all.
        offered = getattr(exc, "offered", None)
        if (offers(exc.mechanism) if offered is None else offered) is False:
            return "skip", f"{function}: the token does not offer {name}"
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
    """The refusal CKR_FUNCTION_NOT_SUPPORTED about an object that led to ``exc``, if any."""
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, CkrAssertionError) and exc.missing is not None:
            return exc
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return None


def record_worked_before(kind: Kind) -> None:
    """Record that the module says it lacks what it accepted earlier in the run."""
    function = str(kind[0])
    record_as(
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


def skip_missing(reason: str, kind: Kind) -> NoReturn:
    """Skip a test that needs ``kind``, for which the module answered that it has no function.

    For an answer that came as a plain code or is remembered. A skip that is raised while
    a `CkrAssertionError` is handled gets the same treatment from the plugin.
    """
    if same_was_accepted(kind):
        record_worked_before(kind)
    pytest.skip(f"{reason} {tag(kind)}")


_ANOTHER_PROCESS = object()
_REFUSED_CALL_MARKER = "REFUSED_CALL:"


def refused_call_line(exc: CkrAssertionError, offered: bool | None) -> str:
    """The line with which a probe process tells its parent what was refused."""
    facts = {
        "function": exc.called or exc.operation,
        "mechanism": exc.mechanism,
        "rv": int(exc.rv),
        "offered": offered,
        "key_made_by": getattr(exc, "key_made_by", None),
    }
    return _REFUSED_CALL_MARKER + json.dumps(facts)


def refused_call_from(stdout: str) -> CkrAssertionError | None:
    """Rebuild the refusal that ended a probe process, if that is all it reported.

    Any other line may be an observation of the module that nobody has judged yet.
    """
    lines = [line for line in stdout.splitlines() if line.strip()]
    lines = [line for line in lines if not line.startswith(_RV_TRACE_MARKER)]
    if len(lines) != 1 or not lines[0].startswith(_REFUSED_CALL_MARKER):
        return None
    try:
        facts = json.loads(lines[0].removeprefix(_REFUSED_CALL_MARKER))
        function, mechanism, rv = facts["function"], facts["mechanism"], int(facts["rv"])
    except (ValueError, KeyError, TypeError):
        return None
    exc = CkrAssertionError(f"probe process: {function} returned {ckr_name(rv)}", rv, function)
    exc.called, exc.mechanism, exc.wanted_ok = function, mechanism, True
    if function in ABOUT_OBJECTS and rv == CKR_FUNCTION_NOT_SUPPORTED:
        exc.missing = (function, None)
    # The key of the probe is unknown here, so only a mechanism as a whole can contradict.
    exc.accepted_before = was_accepted(Asked(function, mechanism, (_ANOTHER_PROCESS,)), rv)
    setattr(exc, "offered", facts.get("offered"))
    setattr(exc, "key_made_by", facts.get("key_made_by"))
    return exc if is_excusable(exc) else None


def _refused_import(exc: CkrAssertionError) -> Verdict:
    if not isinstance(exc, RefusedImportError):  # that one is counted where it is raised
        from pkcs11_check.testcases._provisioning import record_provisioning_event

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
