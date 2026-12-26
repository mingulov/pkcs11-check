"""Find, and on request remove, what earlier runs left on a token.

A run that crashed or was ended cannot destroy its objects. The labels that the tests make begin
with ``LABEL_PREFIX``. Only an object that shows such a label itself is listed, and it has to show
the same label again directly before it is destroyed: a search may ignore what it was asked for,
and a module may give the number of a dead object to another one.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any

from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    login_user,
    logout_quietly,
    open_session,
)
from pkcs11_check.raw.pack import attr_bool, template
from pkcs11_check.raw.recipes import find_objects_exhaustive
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.same_object import read_or_none
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_LABEL,
    CKA_TOKEN,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKO_CERTIFICATE,
    CKO_DATA,
    CKO_DOMAIN_PARAMETERS,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_OK,
    CKU_USER,
)

#: What every label that the tests make for an object of their own begins with.
LABEL_PREFIX = "p11chk-"

_CLASSES = {
    int(CKO_DATA): "data object",
    int(CKO_CERTIFICATE): "certificate",
    int(CKO_PUBLIC_KEY): "public key",
    int(CKO_PRIVATE_KEY): "private key",
    int(CKO_SECRET_KEY): "secret key",
    int(CKO_DOMAIN_PARAMETERS): "domain parameters",
}


class LoginRefusedError(Exception):
    """The token did not take the PIN. It was sent once, and must not be sent again."""


class State(StrEnum):
    FOUND = "found"
    REMOVED = "removed"
    REFUSED = "refused"
    STILL_THERE = "still there"
    CHANGED = "left alone"


@dataclass(frozen=True)
class Leftover:
    """One object that showed a label of ours."""

    label: str
    kind: str
    state: State = State.FOUND
    detail: str = ""


@dataclass
class Leftovers:
    found: list[Leftover] = field(default_factory=list)
    #: Objects of the token with a label of somebody else.
    others: int = 0
    #: Objects that showed no label, so nobody can tell whose they are.
    without_label: int = 0


def is_ours(prefix: str) -> bool:
    """Whether every label that begins with ``prefix`` is one of the tests."""
    return prefix.startswith(LABEL_PREFIX)


def _kind(raw: Any, session: int, handle: int) -> str:
    value = read_or_none(raw, session, handle, CKA_CLASS)
    number = None if value is None else int.from_bytes(value, sys.byteorder)
    return "object" if number is None else _CLASSES.get(number, f"object of class 0x{number:x}")


def _remove(raw: Any, session: int, handle: int, label: bytes, found: Leftover) -> Leftover:
    if read_or_none(raw, session, handle, CKA_LABEL) != label:
        return replace(found, state=State.CHANGED, detail="it no longer shows this label")
    rv = int(raw.C_DestroyObject(session, handle))
    if rv != CKR_OK:
        return replace(
            found, state=State.REFUSED, detail=f"C_DestroyObject returned {ckr_name(rv)}"
        )
    if read_or_none(raw, session, handle, CKA_LABEL) == label:
        return replace(found, state=State.STILL_THERE, detail="C_DestroyObject returned CKR_OK")
    return replace(found, state=State.REMOVED)


def look(
    raw: Any,
    session: int,
    *,
    prefix: str = LABEL_PREFIX,
    remove: bool = False,
    tell: Callable[[Leftover], None] = lambda _: None,
) -> Leftovers:
    """The token objects whose label begins with ``prefix``. ``tell`` gets each one at once."""
    if not is_ours(prefix):
        raise ValueError(f"the prefix must begin with {LABEL_PREFIX}")
    wanted, result = prefix.encode(), Leftovers()
    ours: dict[int, bytes] = {}
    for handle in dict.fromkeys(
        find_objects_exhaustive(raw, session, template(attr_bool(CKA_TOKEN, True)))
    ):
        label = read_or_none(raw, session, handle, CKA_LABEL)
        if not label:
            result.without_label += 1
        elif label.startswith(wanted):
            ours[handle] = label
        else:
            result.others += 1
    for handle, label in ours.items():
        each = Leftover(label.decode("utf-8", "replace"), _kind(raw, session, handle))
        if remove:
            each = _remove(raw, session, handle, label, each)
        result.found.append(each)
        tell(each)
    return result


def look_on_token(raw: Any, slot_id: int, pin: bytes | None, **how: Any) -> Leftovers:
    """`look` in a session of its own. Without a PIN it sees only what everybody may see."""
    flags = int(CKF_SERIAL_SESSION) | (int(CKF_RW_SESSION) if how.get("remove") else 0)
    session = open_session(raw, slot_id, flags)
    logged_in = False
    try:
        if pin:
            try:
                login_user(raw, session, int(CKU_USER), pin)
            except CkrAssertionError as exc:
                raise LoginRefusedError(f"C_Login returned {ckr_name(exc.rv)}") from None
            logged_in = True
        return look(raw, session, **how)
    finally:
        if logged_in:
            logout_quietly(raw, session)
        close_session_quietly(raw, session)
