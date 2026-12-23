"""One verdict for a clean refusal that a test did not judge itself.

Tests judge what they check. Many also need something first: a key, a cipher, a
key pair with several uses. Modules differ in what they offer, so such a step
may be refused by a correct module. This is the only place that decides what an
unjudged refusal means; it looks at what the module did, never at who made it.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Literal

from pkcs11_check.classification import record_as
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import Asked, CkrAssertionError, ckr_name, was_accepted
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._import_negotiation import (
    IMPORT_STORAGE_SHAPE_REJECTS,
    RefusedImportError,
)
from pkcs11_check.testcases._probes._emit import _RV_TRACE_MARKER

#: Calls that make a key or start an operation with it. Sessions, logins, searches
#: and attribute reads are not here: every module must serve them.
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

#: Codes that say "I do not do this". Device, memory and general errors, invalid
#: handles, and verdicts about data or signatures say something else. So does
#: CKR_KEY_FUNCTION_NOT_PERMITTED: the module made that key for this use.
_REFUSALS = frozenset(
    int(code)
    for code in (
        CKR_ARGUMENTS_BAD,
        CKR_ATTRIBUTE_READ_ONLY,
        CKR_ATTRIBUTE_TYPE_INVALID,
        CKR_ATTRIBUTE_VALUE_INVALID,
        CKR_CURVE_NOT_SUPPORTED,
        CKR_DOMAIN_PARAMS_INVALID,
        CKR_FUNCTION_NOT_SUPPORTED,
        CKR_KEY_SIZE_RANGE,
        CKR_KEY_TYPE_INCONSISTENT,
        CKR_MECHANISM_INVALID,
        CKR_MECHANISM_PARAM_INVALID,
        CKR_TEMPLATE_INCOMPLETE,
        CKR_TEMPLATE_INCONSISTENT,
    )
)

Verdict = tuple[Literal["skip", "xfail"], str]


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


def _says_no(exc: BaseException) -> bool:
    """Whether ``exc`` is a refusal of a valid request with a code that means just that."""
    if not isinstance(exc, CkrAssertionError) or not exc.wanted_ok or exc.accepted_before:
        return False
    if exc.operation == "C_CreateObject":
        return exc.rv in IMPORT_STORAGE_SHAPE_REJECTS
    function = exc.called or exc.operation
    return int(exc.rv) in _REFUSALS and function in _MAKES_KEY | _STARTS_USE


def judge(exc: BaseException, offers: Callable[[int], bool | None]) -> Verdict | None:
    """Return the verdict and its text, or None if ``exc`` must stay a failure.

    ``offers`` tells whether the token lists a mechanism, or None if unknown.
    """
    if not isinstance(exc, CkrAssertionError) or not is_clean_refusal(exc):
        return None
    if exc.operation == "C_CreateObject":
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
        text=f"{what} refused a valid request with {ckr_name(code)}; the test stopped there",
    )


_ANOTHER_PROCESS = object()
_REFUSED_CALL_MARKER = "REFUSED_CALL:"


def refused_call_line(exc: CkrAssertionError, offered: bool | None) -> str:
    """The line with which a probe process tells its parent what was refused."""
    facts = {
        "function": exc.called or exc.operation,
        "mechanism": exc.mechanism,
        "rv": int(exc.rv),
        "offered": offered,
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
    # The key of the probe is unknown here, so only a mechanism as a whole can contradict.
    exc.accepted_before = was_accepted(Asked(function, mechanism, (_ANOTHER_PROCESS,)), rv)
    setattr(exc, "offered", facts.get("offered"))
    return exc if is_clean_refusal(exc) else None


def _refused_import(exc: CkrAssertionError) -> Verdict:
    if not isinstance(exc, RefusedImportError):  # that one is counted where it is raised
        from pkcs11_check.testcases._provisioning import record_provisioning_event

        record_provisioning_event("import", "refused_import")
    return _expected(
        exc,
        "C_CreateObject",
        label="object import refused",
        mechanism=None,
        text=f"object import refused; the test could not start its operation: {exc}",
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
