"""The login ends with the last session.

PKCS#11 v3.2, 5.6.2: if C_CloseSession "closes the last session between the application and the
token, the login state of the token for the application returns to public sessions", and 5.6.3 says
the same of C_CloseAllSessions. `test_two_slots` asks the same while another token is in use.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.bootstrap import close_session_quietly, login_user, open_session, usual_flags
from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.recipes import create_object, destroy_labeled, find_objects
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_VALUE,
    CKF_RW_SESSION,
    CKO_DATA,
    CKR_OK,
    CKU_USER,
)
from pkcs11_check.testcases._further_session import READ_WRITE
from pkcs11_check.testcases._login_state import (
    PUBLIC_STATES,
    USER_STATES,
    fail_if_private_without_login,
    require_state,
)
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases.conftest import get_pin_bytes

pytestmark = pytest.mark.access


def _private_object(rs: Any, label: str) -> bool:
    """Whether the token took a private object. Without one, the state alone is judged."""
    if not usual_flags(rs.slot_id) & CKF_RW_SESSION:
        return False  # the token is write-protected
    wanted: dict[int, Any] = {
        CKA_CLASS: CKO_DATA,
        CKA_TOKEN: True,
        CKA_PRIVATE: True,
        CKA_LABEL: label.encode(),
    }
    try:
        create_object(rs.raw, rs.sh, {**wanted, CKA_VALUE: b"private"})
    except CkrAssertionError as exc:
        if not is_clean_refusal(exc):
            raise
        return False
    return True


@pytest.mark.parametrize("function", ["C_CloseSession", "C_CloseAllSessions"])
def test_the_login_ends_with_the_last_session(
    p11_raw_session: Any, p11_config: Any, function: str
) -> None:
    """A session that is opened after that is a public one and sees no private object."""
    rs, pin = p11_raw_session, get_pin_bytes(p11_config)
    if pin is None:
        pytest.skip("No PIN configured: there is no login that could end")
    raw, label = rs.raw, new_object_label()
    search = template_from_dict({CKA_LABEL: label.encode()})
    # The run has more sessions on the token. Now the one of this test is the only one.
    expect_rv(raw.C_CloseAllSessions(rs.slot_id), CKR_OK, operation="C_CloseAllSessions")
    rs.sh = open_session(raw, rs.slot_id, READ_WRITE)
    stored = False
    try:
        login_user(raw, rs.sh, CKU_USER, pin)
        require_state(rs, rs.sh, USER_STATES, label="C_GetSessionInfo after C_Login")
        stored = _private_object(rs, label)
        is_found = stored and bool(find_objects(raw, rs.sh, search))
        given = rs.sh if function == "C_CloseSession" else rs.slot_id
        expect_rv(getattr(raw, function)(given), CKR_OK, operation=function)
        rs.sh = open_session(raw, rs.slot_id, READ_WRITE)
        require_state(
            rs, rs.sh, PUBLIC_STATES, label=f"a new session after {function} closed the last one"
        )
        if is_found:
            fail_if_private_without_login(rs, find_objects(raw, rs.sh, search))
    finally:
        if stored:
            login_user(raw, rs.sh, CKU_USER, pin)
            destroy_labeled(raw, rs.sh, find_objects(raw, rs.sh, search), label)
        close_session_quietly(raw, rs.sh)
