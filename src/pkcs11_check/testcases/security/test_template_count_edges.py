"""Honorable empty/minimal template-count edges: ulCount=0 must not crash.

PKCS#11 calls that take (pTemplate, ulCount) must handle ulCount=0 (an empty
request) gracefully -- never crash. This is a *valid* input (an attacker cannot
be blamed: zero attributes is a legal request), so a crash here is unambiguously
a module bug. Un-honorable huge counts are deliberately NOT tested (they would
over-read the caller's own short array -> harness-induced UB).
"""

from __future__ import annotations

from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.raw.recipes import create_object, destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_CLASS,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_DATA,
    CKR_OK,
)
from pkcs11_check.testcases._attempts import Attempts
from pkcs11_check.testcases._genuine_data import record_replaced
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases.conftest import classify_negative_rv, classify_refusal

pytestmark = pytest.mark.security


def _own_object(rs: Any) -> int:
    """A session object of this test, or 0 if the module refuses to make one."""
    attrs: dict[int, Any] = {
        CKA_CLASS: CKO_DATA,
        CKA_TOKEN: False,
        CKA_LABEL: new_object_label(),
        CKA_VALUE: b"an object for a request without attributes",
    }
    try:
        return create_object(rs.raw, rs.sh, attrs)
    except CkrAssertionError as exc:
        record_replaced(rs, exc, "a data object of this test", "any object that it found")
        return 0


def _found_object(rs: Any) -> int:
    """Any object that the session sees. Without one the test is skipped."""
    found = (CK_OBJECT_HANDLE * 1)()
    n = CK_ULONG(0)
    answers = {"C_FindObjectsInit": rs.raw.C_FindObjectsInit(rs.sh, None, 0)}
    if answers["C_FindObjectsInit"] == CKR_OK:
        answers["C_FindObjects"] = rs.raw.C_FindObjects(rs.sh, found, 1, byref(n))
        answers["C_FindObjectsFinal"] = rs.raw.C_FindObjectsFinal(rs.sh)
    with Attempts() as attempts:
        for function, answer in answers.items():
            # A search that is refused does not show that there is no object.
            if answer != CKR_OK:
                with attempts.one():
                    label = f"{function} of all objects"
                    classify_negative_rv(answer, (), label=label, operation=function)
    if n.value < 1:
        pytest.skip("no object available to query")
    return int(found[0])


def test_get_attribute_value_zero_count_no_crash(p11_raw_session: Any) -> None:
    """C_GetAttributeValue with ulCount=0 on a valid object must not crash."""
    rs = p11_raw_session
    own = _own_object(rs)
    try:
        # ulCount=0, NULL template: a valid empty request.
        rv = rs.raw.C_GetAttributeValue(rs.sh, own or _found_object(rs), None, 0)
    finally:
        if own:
            destroy_quietly(rs.raw, rs.sh, own)
    # No crash => we reached here. Any rv is acceptable; CKR_OK is the spec-normal.
    if rv != CKR_OK:
        classify_negative_rv(rv, (), label="C_GetAttributeValue(ulCount=0)", allow_ok=True)


def test_find_objects_init_zero_count_no_crash(p11_raw_session: Any) -> None:
    """C_FindObjectsInit with an empty (ulCount=0) template must not crash."""
    rs = p11_raw_session
    rv = rs.raw.C_FindObjectsInit(rs.sh, None, 0)  # find-all
    if rv == CKR_OK:
        rs.raw.C_FindObjectsFinal(rs.sh)
    # Reaching here without a crash is the assertion; allow any clean rv.
    classify_refusal(
        rv, label="C_FindObjectsInit(ulCount=0)", allow_ok=True, operation="C_FindObjectsInit"
    )
    if rv != CKR_OK:
        classify_negative_rv(rv, (), label="C_FindObjectsInit(ulCount=0)", allow_ok=True)
