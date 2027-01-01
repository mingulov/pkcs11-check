"""Judge that a module answered CKR_GENERAL_ERROR, if no result of the test does.

PKCS#11 v3.2 section 5.1.1 keeps this code for "some horrible, unrecoverable error", after which
"the computer and/or token is in an inconsistent state". A client that gives up then is right. A
wrong length or parameter is no such error, and has codes of its own. So a test that only wants a
refusal, whatever its code, is not simply passed: that is a refusal with another code than the one
for it. This is done in one place for all tests.

The calls of a probe process get a note only. Many of them break the rules for a caller on purpose,
for example with a length that no memory has, and the standard says nothing about the answer then.
"""

from __future__ import annotations

from pkcs11_check.classification import get_records, record_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw import operations
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import general_errors
from pkcs11_check.testcases._mechanism_requirements import FLAG_OF_FUNCTION

_REFERENCE = "PKCS#11 v3.2 section 5.1.1"
_NAME = "CKR_GENERAL_ERROR"
#: How many mechanisms a note names.
_NAMED = 4
#: The functions that take data, a mechanism or a template, which can be wrong. An error of
#: another one, such as C_Initialize, may be the answer to a mutex that did not work.
_TAKE_INPUT = (
    FLAG_OF_FUNCTION.keys()
    | operations.DOES.keys()
    | {"C_CopyObject", "C_CreateObject", "C_SetAttributeValue"}
)


def _is_said(function: str, failure: str) -> bool:
    """Whether the text of the failure, or a record about ``function``, names the code."""
    if _NAME in failure:
        return True
    return any(
        _NAME in f"{record.actual_ckr} {record.summary}"
        and (record.operation == function or not (record.operation or "").startswith("C_"))
        for record in get_records()
    )


def judge_general_errors(failure: str = "", *, is_green: bool = False) -> None:
    """Record each function that answered CKR_GENERAL_ERROR in the current test.

    ``failure`` is the text with which the test failed. A test that ``is_green`` took the code as
    a refusal, which is the one of a wrong request with a code that is not for it. Otherwise the
    result of the test comes first, and a note is enough.
    """
    by_function: dict[str, list[str]] = {}
    here: set[str] = set()
    for (function, mechanism), in_this_process in general_errors.items():
        names = by_function.setdefault(function, [])
        names += [ckm_name(mechanism)] if mechanism is not None else []
        here |= {function} if in_this_process else set()
    general_errors.clear()
    for function, names in by_function.items():
        if function not in _TAKE_INPUT or _is_said(function, failure):
            continue
        more = f" and {len(names) - _NAMED} more" if len(names) > _NAMED else ""
        what = f" ({', '.join(names[:_NAMED])}{more})" if names else ""
        text = (
            f"{function}{what} answered {_NAME}. The standard has this code for an error that "
            "nobody can recover from, so a client may give up the token. A wrong length, "
            "parameter or key has a code of its own, such as CKR_DATA_LEN_RANGE or "
            "CKR_MECHANISM_PARAM_INVALID"
        )
        if is_green and function in here:
            record_as(
                "nonspec_reject",
                kind="metadata",
                label=f"{function}: {_NAME} for a refusal",
                operation=function,
                mechanism=names[0] if len(names) == 1 else None,
                inherit_mechanism=False,
                actual=_NAME,
                spec_ref=_REFERENCE,
                summary=text,
                detail={"mechanisms": names},
            )
        else:
            note(text, ComplianceLevel.NOT_RECOMMENDED, reference=_REFERENCE, test_id=function)
