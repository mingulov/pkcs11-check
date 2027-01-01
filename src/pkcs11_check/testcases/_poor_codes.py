"""Say that a module answered CKR_GENERAL_ERROR, if no result of the test says it.

PKCS#11 v3.2 section 5.1.1 keeps this code for "some horrible, unrecoverable error", after which
"the computer and/or token is in an inconsistent state". A client that gives up then is right. A
wrong length or parameter is no such error, and has codes of its own. Any function may return the
code, so this is a remark and no verdict. It is made in one place for all tests, also for those
that only want a refusal, whatever its code.
"""

from __future__ import annotations

from pkcs11_check.classification import get_records
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw import operations
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import general_errors
from pkcs11_check.testcases._mechanism_requirements import FLAG_OF_FUNCTION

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


def note_general_errors(failure: str = "") -> None:
    """Add a note for each function that answered CKR_GENERAL_ERROR in the current test.

    ``failure`` is the text with which the test failed.
    """
    by_function: dict[str, list[str]] = {}
    for function, mechanism in general_errors:
        names = by_function.setdefault(function, [])
        names += [ckm_name(mechanism)] if mechanism is not None else []
    for function, names in by_function.items():
        if function in _TAKE_INPUT and not _is_said(function, failure):
            more = f" and {len(names) - _NAMED} more" if len(names) > _NAMED else ""
            what = f" ({', '.join(names[:_NAMED])}{more})" if names else ""
            note(
                f"{function}{what} answered {_NAME}. The standard has this code for an error that "
                "nobody can recover from, so a client may give up the token. A wrong length, "
                "parameter or key has a code of its own, such as CKR_DATA_LEN_RANGE or "
                "CKR_MECHANISM_PARAM_INVALID",
                ComplianceLevel.NOT_RECOMMENDED,
                reference="PKCS#11 v3.2 section 5.1.1",
                test_id=function,
            )
    general_errors.clear()
