"""The place and the text of a finding of `red_zones`."""

from __future__ import annotations

from typing import Any, NamedTuple

from . import metadata_std
from .forbidden_pages import Hit


class Behind(NamedTuple):
    """The memory behind the declared length of a large output buffer."""

    place: int
    declared: int


class PointedTo(NamedTuple):
    """Something that a template or a mechanism points to."""

    place: int
    #: The field with the pointer, or the type of the attribute. None if it was not placed.
    field: str | int | None = None


class Value(NamedTuple):
    """The buffer for the value of an attribute."""

    attribute: int


class Field(NamedTuple):
    """A field of a row in the template of C_GetAttributeValue."""

    attribute: int
    name: str


class Found(NamedTuple):
    how: str
    what: Any
    size: int
    #: Bytes that have changed, and the first and last of them. Next to a buffer they are
    #: numbered from it, and the nearest is 1.
    changed: int
    first: int
    last: int
    #: The change reaches to the end of what was looked at.
    further: bool = False
    #: A page nobody may touch has told it. Then the number of the bytes is not known, and their
    #: place only if something else than zeros was written.
    page: Hit | None = None


def name_place(name: str, what: Any) -> str:
    from .api import constant_name

    if isinstance(what, Value):
        return f"the buffer for {constant_name(what.attribute, 'CKA_')}"
    if isinstance(what, Field):
        return f"{what.name} of {constant_name(what.attribute, 'CKA_')} in its template"
    place = what.place if isinstance(what, Behind | PointedTo) else what
    where = f"argument {place + 1} ({metadata_std.FUNCTION_SIGNATURES[name][place]})"
    if not isinstance(what, PointedTo):
        return where
    where = f"data that {where} points to"
    if what.field is None:
        return where
    if isinstance(what.field, int):
        return f"{where} for {constant_name(what.field, 'CKA_')}"
    return f"{where} with {what.field}"


def name_access(hit: Hit, side: str, where: str) -> str:
    """What an access was, as far as a page tells it. ``side`` is "" for the buffer itself."""
    if hit.access == "read":
        return f"read {side} {where}" if side else f"read {where}"
    return f"wrote {side or 'to'} {where}"


def describe(found: Found, where: str, is_pin: bool) -> str:
    how, what, size, count, first, last, further, page = found
    has = "" if is_pin else f", which has {size} byte{'' if size == 1 else 's'}"
    if page is not None:
        did = name_access(page, how, f"{where}{has}")
        if page.access != "write":
            return f"{did}: the application may have no memory there"
        if first == last:
            return f"{did}: byte {first} {how} it changed"
        return f"{did}: bytes {how} it, between byte {first} and byte {last}, changed"
    if isinstance(what, Field):
        return f"changed {where}, and may only change ulValueLen there"
    if how == "changed":
        text = f"changed {where}, which is no output of this call"
        return text if is_pin else f"{text}: {count} of {size} bytes, the first at offset {first}"
    if how == "not written":
        missing = f"{count} of them"
        if count == size:
            missing = "any of them"
        elif count == size - first:
            missing = f"the last {missing}"
        else:
            missing += f", the first at offset {first}"
        return f"reported {size} bytes of output in {where} and did not write {missing}"
    changed = f"byte {first} {how} it" if count == 1 else f"{count} bytes {how} it"
    if count > 1:
        changed += f", between byte {first} and byte {last}{' or further' if further else ''},"
    return f"wrote {how} {where}{has}: {changed} changed"
