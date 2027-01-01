"""Message functions that work although C_GetMechanismInfo does not say so.

PKCS#11 v3.2, table "Mechanism Information Flags": CKF_MESSAGE_ENCRYPT and the three like it are
"True if the mechanism can be used with" C_MessageEncryptInit and so on, and CKF_MULTI_MESSAGE is
"True if the mechanism can be used with C_*MessageBegin". So a missing flag says that the call
does not work. An application that reads the flags never uses what the module has, and tests that
read them are skipped. Nothing is unsafe, so this is no failure.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import raise_strongest, record_as
from pkcs11_check.fixtures import RawSession
from pkcs11_check.plugin import _ensure_mechanism_catalog
from pkcs11_check.raw.api import mechanism_flag_name
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_MULTI_MESSAGE,
    CKM,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._message_case import (
    DIRECTIONS,
    NOTHING,
    Direction,
    MessageCase,
    message_case,
)
from pkcs11_check.testcases._message_operation import end_message, start_message
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import make_mech_param_or_skip

pytestmark = [pytest.mark.message_based, pytest.mark.v30]

#: How many names stand in the text. All of them are in the details of the record.
_NAMED = 8


def _may_start(rs: Any, entry: MechEntry, direction: Direction) -> bool:
    """Whether the start with no key at all is refused for another reason than the mechanism."""
    packed = make_mech_param_or_skip(entry) or mech_simple(CKM(entry.mech_id))
    rv = start_message(rs.raw, rs.sh, direction.init, packed, 0)
    if rv == CKR_OK:
        end_message(rs.raw, rs.sh, direction.final)
    return rv not in (
        CKR_MECHANISM_INVALID,
        CKR_MECHANISM_PARAM_INVALID,
        CKR_FUNCTION_NOT_SUPPORTED,
    )


def _works(case: MessageCase) -> tuple[bool, bool]:
    """Whether one whole message works, and one in parts."""
    rs, direction = case.rs, case.direction
    rv = start_message(rs.raw, rs.sh, direction.init, case.packed, case.key)
    end_message(rs.raw, rs.sh, direction.final)
    if rv != CKR_OK:
        return False, False
    for parameter in dict.fromkeys((case.parameter.length, 0)):
        given = case.parameter if parameter else NOTHING
        rv, output = case.one(given)
        if rv == CKR_OK:
            parts = hasattr(rs.raw, direction.begin) and hasattr(rs.raw, direction.next)
            in_parts = parts and case.in_parts(given) == (direction.next, CKR_OK)
            return case.is_right(output) is not False, in_parts
    return False, False


def _without_flags(rs: Any, entries: list[MechEntry], direction: Direction) -> dict[int, list[str]]:
    """The mechanisms that work, by the flag that they lack."""
    lacking: dict[int, list[str]] = {direction.flag: [], int(CKF_MULTI_MESSAGE): []}
    for entry in entries:
        named, multi = entry.flags & direction.flag, entry.flags & int(CKF_MULTI_MESSAGE)
        if named and multi:
            continue
        try:
            if not named and not _may_start(rs, entry, direction):
                continue
            with message_case(rs, entry, direction) as case:
                whole, in_parts = _works(case)
        except (  # audit-ok: keys and classic functions are judged by the tests of the mechanism
            pytest.skip.Exception,
            pytest.xfail.Exception,
            CkrAssertionError,
        ):
            continue
        if whole and not named:
            lacking[direction.flag].append(f"CKM_{entry.mech_name}")
        if in_parts and not multi:
            lacking[int(CKF_MULTI_MESSAGE)].append(f"CKM_{entry.mech_name}")
    return lacking


@pytest.mark.needs_function("C_MessageEncryptInit")
@pytest.mark.parametrize("direction", DIRECTIONS, ids=lambda each: each.name.lower())
def test_works_without_its_flag(
    p11_module_session: RawSession, request: pytest.FixtureRequest, direction: Direction
) -> None:
    """Each mechanism that works with the message functions has the flags that say so."""
    rs = p11_module_session
    for name in (direction.init, direction.message, direction.final):
        if not hasattr(rs.raw, name):
            pytest.skip(f"{name} is not in the function list of the module")
    catalog = _ensure_mechanism_catalog(request.config)
    if catalog is None:
        pytest.skip("the mechanisms of the module are not known")
    entries = [
        entry
        for entry in catalog.all_entries()
        if entry.config is not None
        and entry.info_error is None
        # What the classic functions do not do with a mechanism, those for messages do not either.
        and entry.flags & (direction.classic | direction.flag)
    ]
    records = []
    for flag, names in _without_flags(rs, entries, direction).items():
        if not names:
            continue
        multi = flag == CKF_MULTI_MESSAGE
        function = direction.begin if multi else direction.message
        more = f" and {len(names) - _NAMED} more" if len(names) > _NAMED else ""
        records.append(
            record_as(
                "undeclared_capability",
                kind="metadata",
                label=f"{mechanism_flag_name(flag)} is missing for {function}",
                operation="C_GetMechanismInfo",
                inherit_mechanism=False,
                spec_ref="PKCS#11 v3.2 table Mechanism Information Flags",
                summary=f"{function} works, but C_GetMechanismInfo has no "
                f"{mechanism_flag_name(flag)} for {', '.join(names[:_NAMED])}{more}. An "
                "application that reads the flags does not use it, and tests that need the "
                "flag are skipped",
                detail={"mechanisms": names},
            )
        )
    raise_strongest(records)
