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
from pkcs11_check.raw.same_object import read_or_none, read_with_code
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
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_PIN_EXPIRED,
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_LOCKED,
    CKR_USER_PIN_NOT_INITIALIZED,
    CKU_USER,
)

#: What every label that the tests make for an object of their own begins with.
LABEL_PREFIX = "p11chk-"

# An object without a label, one that hides it, and one that is gone. Any other code is an error
# of the module, which says nothing about the object.
_NO_LABEL = (CKR_ATTRIBUTE_TYPE_INVALID, CKR_ATTRIBUTE_SENSITIVE, CKR_OBJECT_HANDLE_INVALID)

# With any other code nothing is known about the PIN.
_REFUSED_PIN = (
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_EXPIRED,
    CKR_PIN_LOCKED,
    CKR_USER_PIN_NOT_INITIALIZED,
)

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
    #: The code of each try to read a label at which the module failed.
    not_read: list[str] = field(default_factory=list)

    def label_of(self, raw: Any, session: int, handle: int) -> tuple[bytes | None, str]:
        """The label that the object shows, and the code if the module failed to read it."""
        rv, label = read_with_code(raw, session, handle, CKA_LABEL)
        if label is not None or rv in _NO_LABEL:
            return label, ""
        problem = ckr_name(rv)
        if rv == CKR_OK:
            problem += " with a length that cannot be right"
        self.not_read.append(problem)
        return None, problem


def is_ours(prefix: str) -> bool:
    """Whether every label that begins with ``prefix`` is one of the tests."""
    return prefix.startswith(LABEL_PREFIX)


def _kind(raw: Any, session: int, handle: int) -> str:
    value = read_or_none(raw, session, handle, CKA_CLASS)
    number = None if value is None else int.from_bytes(value, sys.byteorder)
    return "object" if number is None else _CLASSES.get(number, f"object of class 0x{number:x}")


def _remove(
    raw: Any, session: int, handle: int, label: bytes, found: Leftover, result: Leftovers
) -> Leftover:
    now, failure = result.label_of(raw, session, handle)
    if now != label:
        why = (
            f"C_GetAttributeValue returned {failure}"
            if failure
            else "it no longer shows this label"
        )
        return replace(found, state=State.CHANGED, detail=why)
    rv = int(raw.C_DestroyObject(session, handle))
    if rv != CKR_OK:
        return replace(
            found, state=State.REFUSED, detail=f"C_DestroyObject returned {ckr_name(rv)}"
        )
    # Only an invalid handle shows that the object is gone. An object may also hide its label
    # from now on, and some modules answer with another code; then a search decides.
    if read_with_code(raw, session, handle, CKA_LABEL)[0] != CKR_OBJECT_HANDLE_INVALID and (
        handle in _token_objects(raw, session)
    ):
        return replace(found, state=State.STILL_THERE, detail="C_DestroyObject returned CKR_OK")
    return replace(found, state=State.REMOVED)


def _token_objects(raw: Any, session: int) -> list[int]:
    return find_objects_exhaustive(raw, session, template(attr_bool(CKA_TOKEN, True)))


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
    for handle in dict.fromkeys(_token_objects(raw, session)):
        label, failure = result.label_of(raw, session, handle)
        if failure:
            continue
        if not label:
            result.without_label += 1
        elif label.startswith(wanted):
            ours[handle] = label
        else:
            result.others += 1
    for handle, label in ours.items():
        each = Leftover(label.decode("utf-8", "replace"), _kind(raw, session, handle))
        if remove:
            each = _remove(raw, session, handle, label, each, result)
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
                text = f"C_Login returned {ckr_name(exc.rv)}"
                if exc.rv not in _REFUSED_PIN:
                    raise CkrAssertionError(text, exc.rv) from None
                raise LoginRefusedError(text) from None
            logged_in = True
        return look(raw, session, **how)
    finally:
        if logged_in:
            logout_quietly(raw, session)
        close_session_quietly(raw, session)
