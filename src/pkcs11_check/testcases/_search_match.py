"""Does a search give the object that was asked for, and not another one?

PKCS#11 v3.2 section 5.7.7: "The matching criterion is an exact byte-for-byte match with all
attributes in the template." A module that ignores an attribute of the template finds the
right object too, together with others, and an application then takes a wrong key. So such a
test holds a second object that differs in the searched attribute.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.recipes import destroy_quietly, find_objects, told_attribute
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS


@contextmanager
def wanted_and_other(rs: Any, make: Callable[[int], int]) -> Iterator[tuple[int, int | None]]:
    """Give the objects ``make(0)`` and ``make(1)`` and destroy them.

    PKCS#11 sets no minimum for the number of objects. If the token has no room for the
    second one it is None, with a note, and `check_search` tests with the first one alone.
    """
    handles = [make(0)]
    try:
        try:
            handles.append(make(1))
        except CkrAssertionError as exc:
            if exc.rv not in NO_ROOM_RVS:
                raise
            note(
                f"the token has room for 1 of 2 objects ({ckr_name(exc.rv)}): "
                "the search was tested with one object",
                ComplianceLevel.STANDARD,
            )
        yield handles[0], handles[1] if len(handles) > 1 else None
    finally:
        for handle in handles:
            destroy_quietly(rs.raw, rs.sh, handle)


def judge_public_object_without_login(found: Sequence[int]) -> None:
    """An expected failure if a search without a login did not find a public token object.

    A search finds the objects that the session can view (section 5.7.7), and only those with
    CKA_PRIVATE=CK_TRUE need a login before that. A token that hides the others breaks an
    application that reads certificates or public keys before it asks for the PIN.
    """
    if not found:
        xfail_as(
            "honest_deviation",
            label="public token object in a public session",
            operation="C_FindObjects",
            inherit_mechanism=False,
            summary="a search without a login did not find a token object that was made with "
            "CKA_PRIVATE=CK_FALSE; only private objects need a login",
        )


def check_search(
    rs: Any,
    attribute: int,
    value: Any,
    *,
    finds: Sequence[int] = (),
    leaves_out: Sequence[int] = (),
    within: Mapping[int, Any] | None = None,
) -> None:
    """Search for ``attribute`` = ``value``: all of ``finds``, none of ``leaves_out``.

    ``within`` are further attributes of the template, which all these objects match.
    Attributes are read only after an object is missing.
    """
    asked = {**(within or {}), attribute: value}
    known = (*finds, *leaves_out)
    try:
        found = find_objects(rs.raw, rs.sh, template_from_dict(asked), known=known)
    except CkrAssertionError as exc:
        names = " and ".join(ATTR_NAMES.get(int(each), f"0x{int(each):x}") for each in asked)
        exc.args = (f"{exc} (search by {names})",)
        raise
    name = ATTR_NAMES[int(attribute)]
    facts: dict[str, Any] = {
        "kind": "metadata",
        "label": f"C_FindObjects by {name}",
        "detail": {"finds": list(finds), "leaves_out": list(leaves_out), "found": found},
    }
    if wrong := [handle for handle in leaves_out if handle in found]:
        fail_as(
            "wrong_result",
            operation="C_FindObjects",
            inherit_mechanism=False,
            expected=f"only objects with the searched {name}",
            actual=f"{len(wrong)} object(s) with another {name}",
            summary=f"the search by {name} returned an object with another {name}",
            **facts,
        )
    for handle in finds:
        if handle in found:
            continue
        told = told_attribute(rs.raw, rs.sh, handle, attribute)
        if told is None:
            xfail_as(
                "not_operational",
                operation="C_FindObjects",
                inherit_mechanism=False,
                summary=f"the search by {name} did not return the object made with this value, "
                f"and the module does not tell its {name}",
                **facts,
            )
        kept = _as_bytes(told) == _as_bytes(value)
        fail_as(
            "wrong_result",
            operation="C_FindObjects" if kept else "C_GetAttributeValue",
            inherit_mechanism=False,
            expected=f"the object with the searched {name}",
            actual="not found" if kept else f"the object has another {name} than it was made with",
            summary=f"the search by {name} did not return the object "
            + (f"that has this {name}" if kept else f"made with it: its {name} is another one"),
            **facts,
        )


def _as_bytes(value: Any) -> Any:
    return value.encode() if isinstance(value, str) else value


def check_selects(
    rs: Any,
    attribute: int,
    value: Any,
    other_value: Any,
    objects: tuple[int, int | None],
    *,
    within: Mapping[int, Any] | None = None,
) -> None:
    """The search for ``value`` gives the first of the objects and not the second one.

    ``objects`` come from `wanted_and_other`, the second one with ``other_value``. Without
    it a search for ``other_value`` must not give the first one.
    """
    wanted, other = objects
    left_out = () if other is None else (other,)
    check_search(rs, attribute, value, finds=(wanted,), leaves_out=left_out, within=within)
    if other is None:
        check_search(rs, attribute, other_value, leaves_out=(wanted,), within=within)
