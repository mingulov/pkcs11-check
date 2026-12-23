"""Objects that the module accepted, for the later test files of the same run.

Each test file has its own process, and a module may stop taking objects between two of
them. When an import is refused, an object that was accepted earlier in the run is sent
again: a module that only dislikes a value, size or attribute still takes that one.

No secret is ever written down. For a secret key another ordinary value of its size will do.
Other objects are only told about if their class is public by its nature.
"""

from __future__ import annotations

import datetime
import json
import os
from collections.abc import Mapping
from typing import Any

from .known_state import session_state
from .rv import ever_accepted, objects_are_shared, run_objects, share_object
from .types_std import (
    CKA_CHECK_VALUE,
    CKA_CLASS,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_CERTIFICATE,
    CKO_DATA,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
)

_MOST_BYTES = 16384
#: Sizes of one class and key type in one state that a process tells about. The nearest one is used.
_MOST_SIZES = 4

_PUBLIC = (CKO_CERTIFICATE, CKO_DATA, CKO_PUBLIC_KEY)

_told: dict[tuple[Any, ...], set[int]] = {}


def forget_told_objects() -> None:
    """Test hook: behave like a new process."""
    _told.clear()


def ordinary_value(size: int) -> bytes:
    """An unremarkable key of ``size`` bytes: no weak key, odd parity for DES."""
    seven = ((37 * i + 41) & 0xFE for i in range(size))
    return bytes(b | (1 - b.bit_count() % 2) for b in seven)


def looks_random(value: bytes) -> bool:
    """Whether nothing about ``value`` itself, such as repeated bytes, invites a refusal."""
    return len(set(value)) * 4 > len(value)


def object_size(attrs: Mapping[Any, Any]) -> int:
    """The length of the longest value: the size of a key, whatever its type."""
    return max(
        (len(v) for a, v in attrs.items() if isinstance(v, bytes) and a not in (CKA_ID, CKA_LABEL)),
        default=0,
    )


def _written(value: Any) -> Any:
    """``value`` of an attribute as JSON takes it. The kinds are those of ``pack.attr_auto``."""
    if isinstance(value, bytes | bytearray | memoryview):
        return {"hex": bytes(value).hex()}
    if isinstance(value, datetime.date):
        return value.strftime("%Y%m%d")
    if isinstance(value, list | tuple):
        return [int(each) for each in value]
    if isinstance(value, str | bool):
        return value
    return int(value)


def _entry(attrs: Mapping[Any, Any], size: int) -> dict[str, Any] | None:
    """What is written down about ``attrs``, or None if it could not be sent again."""
    kept = {attr: value for attr, value in attrs.items() if attr != CKA_CHECK_VALUE}
    length = None
    if kept.get(CKA_CLASS) == CKO_SECRET_KEY:
        value = kept.pop(CKA_VALUE, None)
        if not isinstance(value, bytes) or not looks_random(value):
            return None
        length = len(value)
    elif kept.get(CKA_CLASS) not in _PUBLIC or kept.get(CKA_TOKEN):
        return None  # a token object may still exist then, and be refused as a duplicate
    try:
        pairs = [[int(attr), _written(value)] for attr, value in kept.items()]
    except TypeError:
        return None
    return {"process": os.getpid(), "size": size, "secret": length, "attrs": pairs}


def note_object(session: int, attrs: Mapping[Any, Any]) -> None:
    """The module accepted ``attrs`` in C_CreateObject."""
    if not objects_are_shared():
        return
    state, size = session_state(session), object_size(attrs)
    kind = (state, attrs.get(CKA_CLASS), attrs.get(CKA_KEY_TYPE))
    sizes = _told.setdefault(kind, set())
    if state is None or size in sizes or len(sizes) >= _MOST_SIZES:
        return
    entry = _entry(attrs, size)
    if entry is None:
        return
    line = json.dumps({**entry, "state": state})
    if len(line) <= _MOST_BYTES:
        sizes.add(size)
        share_object(line)


def _may_exist(entry: Mapping[str, Any], its: Mapping[Any, Any]) -> bool:
    """Whether this process may have an object like this one, which makes it a duplicate."""
    from .recipes import describe_request

    if entry["secret"] is not None:
        return False  # it is sent with another value
    return entry["process"] == os.getpid() or (
        ("C_CreateObject", describe_request(its)) in ever_accepted
    )


def find_object(session: int, attrs: Mapping[Any, Any]) -> dict[Any, Any] | None:
    """The accepted object of this run most like ``attrs``, for a session in the same state.

    Without one of its key type, any object of its class will do.
    """
    found = []
    state = session_state(session)
    for line in run_objects():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if state is None or entry["state"] != list(state):
            continue
        its = {
            attr: bytes.fromhex(value["hex"]) if isinstance(value, dict) else value
            for attr, value in entry["attrs"]
        }
        if its.get(CKA_CLASS) == attrs.get(CKA_CLASS) and not _may_exist(entry, its):
            found.append((entry, its))
    key_type = attrs.get(CKA_KEY_TYPE)
    found = [each for each in found if each[1].get(CKA_KEY_TYPE) == key_type] or found
    if not found:
        return None
    size = object_size(attrs)
    entry, its = min(found, key=lambda each: abs(int(each[0]["size"]) - size))
    if entry["secret"] is not None:
        its[CKA_VALUE] = ordinary_value(entry["secret"])
    return its
